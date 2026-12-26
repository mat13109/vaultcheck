#include "settlements.h"

#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLockFile>
#include <QProcess>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QSaveFile>
#include <QStandardPaths>
#include <QTimer>
#include <QUuid>
#include <memory>

namespace {
bool isToken(const QString &value) {
    static const QRegularExpression token("^[0-9a-f]{64}$");
    return token.match(value).hasMatch();
}
}

Settlements::Settlements(const QString &directory, const QString &secretTool)
    : m_path(QDir(directory.isEmpty() ? QStandardPaths::writableLocation(QStandardPaths::StateLocation)
                                      : directory).filePath("settled.json")),
      m_tool(secretTool) {}

void Settlements::reset() {
    if (m_process) {
        m_process->disconnect(this);
        m_process->kill();
        m_process->deleteLater();
        m_process = nullptr;
    }
    m_items.clear();
    m_key.clear();
    m_id.clear();
    m_temporary = false;
}

void Settlements::open(std::function<void()> done) {
    // A scan alone creates neither a file nor a keyring entry.
    quint32 words[8];
    QRandomGenerator::system()->fillRange(words);
    m_key = QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(words), sizeof words).toHex());
    if (!QFile::exists(m_path)) {
        done();
        return;
    }
    if (!read()) {
        m_temporary = true;
        done();
        return;
    }
    keyring(false, [this, done](bool ok) {
        m_temporary = !ok;
        if (!ok)
            m_items.clear();
        done();
    });
}

void Settlements::set(const QString &marker, bool settled, std::function<void()> done) {
    auto apply = [this, marker, settled, done] {
        if (settled)
            m_items.insert(marker);
        else
            m_items.remove(marker);
        if (!m_temporary && !m_key.isEmpty() && !write())
            m_temporary = true;
        done();
    };
    if (m_temporary || m_key.isEmpty()) { // The sample report never opens the store.
        apply();
        return;
    }
    // Merge edits from other windows. A different key requires another scan.
    auto lock = std::make_shared<QLockFile>(m_path + ".lock");
    if (!QDir().mkpath(QFileInfo(m_path).absolutePath()) || !lock->tryLock() ||
        (m_id.isEmpty() ? QFile::exists(m_path) : !read())) {
        m_temporary = true;
        apply();
    } else if (m_id.isEmpty()) {
        m_id = QUuid::createUuid().toString(QUuid::WithoutBraces);
        keyring(true, [this, lock, apply](bool ok) {
            m_temporary = !ok;
            apply();
        });
    } else {
        apply();
    }
}

void Settlements::keyring(bool store, std::function<void(bool)> done) {
    auto *process = m_process = new QProcess(this);
    auto finish = [this, process, store, done](bool ok) {
        if (ok && !store) {
            const auto key = QString::fromLatin1(process->readAllStandardOutput().trimmed());
            ok = isToken(key);
            if (ok)
                m_key = key;
        }
        process->disconnect(this);
        process->deleteLater();
        m_process = nullptr;
        done(ok);
    };
    connect(process, &QProcess::errorOccurred, this, [finish](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart)
            finish(false);
    });
    connect(process, &QProcess::finished, this, [finish](int code, QProcess::ExitStatus status) {
        finish(!code && status == QProcess::NormalExit);
    });
    QTimer::singleShot(30000, process, &QProcess::kill);
    QStringList args = store ? QStringList{"store", "--label=Vaultcheck"} : QStringList{"lookup"};
    args << "application" << "vaultcheck" << "key-id" << m_id;
    process->setStandardErrorFile(QProcess::nullDevice());
    process->start(m_tool, args);
    if (store)
        process->write(m_key.toLatin1());
    process->closeWriteChannel();
}

bool Settlements::read() {
    QFile file(m_path);
    if (!QFileInfo(file).isFile() || !file.open(QIODevice::ReadOnly))
        return false;
    const auto data = QJsonDocument::fromJson(file.readAll()).object();
    const auto id = data["keyId"].toString();
    if (QUuid(id).isNull() || (!m_id.isEmpty() && id != m_id) || !data["items"].isArray())
        return false;
    QSet<QString> items;
    for (const auto &value : data["items"].toArray()) {
        if (!isToken(value.toString()))
            return false;
        items.insert(value.toString());
    }
    m_id = id;
    m_items = std::move(items);
    return true;
}

bool Settlements::write() const {
    const QJsonObject data{{"keyId", m_id}, {"items", QJsonArray::fromStringList(m_items.values())}};
    const auto bytes = QJsonDocument(data).toJson(QJsonDocument::Compact);
    QSaveFile file(m_path);
    file.setDirectWriteFallback(false);
    return file.open(QIODevice::WriteOnly) && file.setPermissions(QFile::ReadOwner | QFile::WriteOwner)
        && file.write(bytes) == bytes.size() && file.commit();
}
