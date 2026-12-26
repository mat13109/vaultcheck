#include "backend.h"
#include "portalfilepicker.h"

#include <QCoreApplication>
#include <QDir>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <sys/prctl.h>
#include <signal.h>
#include <utility>

namespace {
QString describe(const QString &code) {
    if (code == "encrypted")
        return Backend::tr("Encrypted export. Choose a plaintext Bitwarden JSON or CSV. Never enter your master password here.");
    if (code == "read")
        return Backend::tr("Cannot read this file. Select a regular, local file instead of a link.");
    if (code == "format")
        return Backend::tr("Invalid or incomplete export. Choose a Bitwarden JSON, CSV or ZIP file.");
    if (code == "zip")
        return Backend::tr("Choose a Bitwarden ZIP with one top-level JSON file.");
    if (code == "empty")
        return Backend::tr("No login passwords found. Empty passwords and other item types are skipped.");
    if (code == "excluded")
        return Backend::tr("No login passwords left to check after skipping Recycle Bin and its subfolders.");
    if (code == "size")
        return Backend::tr("Export too large. Try a smaller batch or see the limits in the guide.");
    if (code == "isolation")
        return Backend::tr("Could not isolate the scanner. No files were opened.");
    if (code == "dependencies")
        return Backend::tr("Scanner libraries unavailable. Reinstall the pinned dependencies.");
    return Backend::tr("The scan could not finish. No results were saved.");
}

QProcess *newWorker(QObject *parent) {
    auto *worker = new QProcess(parent);
    worker->setStandardErrorFile(QProcess::nullDevice());
    QProcessEnvironment env;
    env.insert("LANG", "C.UTF-8");
    worker->setProcessEnvironment(env);
    worker->setChildProcessModifier([] { prctl(PR_SET_PDEATHSIG, SIGKILL); });
    const QDir folder(QCoreApplication::applicationDirPath());
    const QString script = folder.absoluteFilePath(folder.dirName() == "bin" ?
        "../share/vaultcheck/audit.py" : "audit.py");
    worker->setWorkingDirectory(QFileInfo(script).absolutePath());
    worker->setProgram("/usr/bin/python3");
    worker->setArguments({"-I", "-B", "-S", script});
    return worker;
}

void startWorker(QProcess *worker, const QJsonObject &request) {
    // Paths and the local marker key travel through a private pipe.
    worker->start();
    worker->write(QJsonDocument(request).toJson(QJsonDocument::Compact));
    worker->closeWriteChannel();
}

void stopWorker(QProcess *&worker) {
    if (!worker)
        return;
    auto *process = std::exchange(worker, nullptr);
    process->disconnect(process->parent());
    if (process->state() != QProcess::NotRunning) {
        QObject::connect(process, &QProcess::finished, process, &QObject::deleteLater);
        process->kill();
    } else {
        process->deleteLater();
    }
}
}

Backend::Backend(FilePicker *picker, const QString &stateDirectory, const QString &secretTool)
    : m_picker(picker ? picker : new PortalFilePicker(this)), m_store(stateDirectory, secretTool) {
    connect(m_picker, &FilePicker::openSelected, this, [this](const QList<QUrl> &urls) {
        emit picked(urls);
    });
    connect(m_picker, &FilePicker::failed, this, &Backend::failed);
}

Backend::~Backend() {
    stopWorker(m_worker);
    stopWorker(m_nameWorker);
}

void Backend::choose() {
    if (!busy())
        m_picker->openExports();
}

void Backend::test() {
    if (!busy())
        run({}, false, true);
}

void Backend::scan(const QList<QUrl> &urls, bool online) {
    if (busy() || urls.isEmpty())
        return;
    QStringList paths;
    for (const QUrl &url : urls) {
        if (!url.isLocalFile() || !url.host().isEmpty() || url.hasQuery() || url.hasFragment()) {
            failed(describe("read"));
            return;
        }
        paths << url.toLocalFile();
    }
    paths.removeDuplicates();
    run(paths, online, false);
}

void Backend::clear() {
    stopWorker(m_worker);
    hideName();
    m_paths.clear();
    m_nameTags.clear();
    m_demo = false;
    m_store.reset();
    m_markers.clear();
    m_pending.clear();
    m_report.clear();
    m_error.clear();
    m_stage.clear();
    m_fraction = 0;
    emit changed();
    emit settlementChanged();
}

void Backend::hideName() {
    if (m_revealed.isEmpty())
        return;
    stopWorker(m_nameWorker);
    m_revealed.clear();
    emit revealedChanged();
}

void Backend::revealName(const QString &ref) {
    hideName();
    if (!m_nameTags.contains(ref))
        return;
    m_revealed["ref"] = ref;
    auto *worker = m_nameWorker = newWorker(this);
    auto finish = [this, worker](bool ok) {
        m_revealed["title"] = ok ? QJsonDocument::fromJson(worker->readAllStandardOutput()).object()["name"].toString()
                                 : QString();
        stopWorker(m_nameWorker);
        emit revealedChanged();
    };
    connect(worker, &QProcess::errorOccurred, this, [finish] { finish(false); });
    connect(worker, &QProcess::finished, this, [finish](int code, QProcess::ExitStatus status) {
        finish(!code && status == QProcess::NormalExit);
    });
    startWorker(worker, {{"paths", QJsonArray::fromStringList(m_paths)}, {"reveal", ref},
                         {"key", m_store.key()}, {"tag", m_nameTags.value(ref)}});
    emit revealedChanged();
}

QVariantMap Backend::settled() const {
    QVariantMap result;
    for (auto it = m_markers.cbegin(); it != m_markers.cend(); ++it) {
        if (m_store.contains(it.value()))
            result.insert(it.key(), true);
    }
    return result;
}

void Backend::setSettled(const QString &ref, bool value) {
    if (busy() || saving() || !m_markers.contains(ref))
        return;
    m_store.set(m_markers.value(ref), value, [this] { emit settlementChanged(); });
    if (saving())
        emit settlementChanged();
}

void Backend::failed(const QString &message) {
    clear();
    m_error = message;
    emit changed();
}

void Backend::run(const QStringList &paths, bool online, bool sample) {
    clear();
    m_demo = sample;
    m_stage = "reading";
    auto *worker = m_worker = newWorker(this);
    connect(worker, &QProcess::readyReadStandardOutput, this, &Backend::receive);
    connect(worker, &QProcess::errorOccurred, this, [this] { failed(describe("internal")); });
    connect(worker, &QProcess::finished, this, [this, paths](int code, QProcess::ExitStatus status) {
        receive();
        if (code || status != QProcess::NormalExit || !m_pending.contains("report")) {
            const int file = m_pending.value("file").toInt();
            const auto cause = describe(m_pending.value("error").toString());
            failed(file && paths.size() > 1 ? tr("File %1 · %2").arg(file).arg(cause) : cause);
            return;
        }
        m_report = m_pending.value("report").toMap();
        QVariantList rows = m_report.value("rows").toList();
        for (auto &row : rows) {
            auto item = row.toMap();
            const auto marker = item.take("marker").toString();
            if (!marker.isEmpty())
                m_markers.insert(item.value("ref").toString(), marker);
            if (item.contains("nameTag"))
                m_nameTags.insert(item.value("ref").toString(), item.take("nameTag").toString());
            row = item;
        }
        if (!m_nameTags.isEmpty())
            m_paths = paths;
        m_report["rows"] = rows;
        m_report["files"] = paths.size();
        m_pending.clear();
        m_worker->deleteLater();
        m_worker = nullptr;
        emit settlementChanged();
        emit changed();
    });
    auto start = [this, worker, paths, online, sample] {
        startWorker(worker, {{"paths", QJsonArray::fromStringList(paths)}, {"online", online},
                             {"demo", sample}, {"key", m_store.key()}});
    };
    if (sample)
        start();
    else
        m_store.open(start);
    emit changed();
}

void Backend::receive() {
    while (m_worker && m_worker->canReadLine()) {
        auto msg = QJsonDocument::fromJson(m_worker->readLine()).object();
        if (msg.contains("stage")) {
            m_stage = msg["stage"].toString();
            m_fraction = msg["done"].toDouble() / qMax(1, msg["total"].toInt());
            emit changed();
        } else {
            m_pending = msg.toVariantMap();
        }
    }
}
