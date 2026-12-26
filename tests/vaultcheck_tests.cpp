#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalServer>
#include <QLocalSocket>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickItem>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QRegularExpression>
#include <QTemporaryDir>
#include <QtTest>

#include "backend.h"
#include "filepicker.h"
#include <QMimeData>
#include <QDropEvent>
#include "theme.h"
#include "translator.h"

namespace {
class TestPicker : public FilePicker {
public:
    QList<QUrl> chosen;
    void openExports() override { emit openSelected(chosen); }
};


bool write(const QString &path, const QByteArray &contents) {
    QFile file(path);
    return file.open(QIODevice::WriteOnly) && file.write(contents) == contents.size();
}

// Exercise the real keyring client protocol without touching the desktop keyring.
QString fakeKeyring(const QTemporaryDir &dir) {
    const auto path = dir.filePath("secret-tool");
    write(path, R"sh(#!/bin/bash
set -eu
cd "$(dirname "$0")"
case "$1" in
    store)  [[ "$3 $4 $5" = "application vaultcheck key-id" ]] && cat > "$6" ;;
    lookup) [[ "$2 $3 $4" = "application vaultcheck key-id" ]] && cat "$5" ;;
    *) exit 1 ;;
esac
)sh");
    QFile::setPermissions(path, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
    return path;
}

int lines(const QString &path) {
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? file.readAll().count('\n') : 0;
}

// The window's item with this objectName. What a Repeater, ListView or Loader
// makes isn't a QObject child of the window, so findChild never finds it; walk
// the items instead. Popups aren't items: find those with findChild.
QQuickItem *item(QQuickItem *from, const QString &name) {
    for (auto *child : from->childItems()) {
        if (child->objectName() == name)
            return child;
        if (auto *found = item(child, name))
            return found;
    }
    return nullptr;
}

// A hyprctl that answers with response.json beside it and counts its calls.
QString fakeHyprctl(const QString &directory) {
    const QString command = directory + "/hyprctl";
    write(command, "#!/bin/bash\necho >> '" + directory.toUtf8() + "/calls'\ncat '" + directory.toUtf8()
                       + "/response.json'\n");
    QFile::setPermissions(command, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
    return command;
}

QJsonObject readCatalog(const QString &path) {
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? QJsonDocument::fromJson(file.readAll()).object() : QJsonObject();
}

// The placeholders in a text, sorted: %1 to %99, and the count (%n, %Ln).
QStringList placeholders(const QString &text) {
    static const QRegularExpression placeholder("%L?(?:[1-9][0-9]?|n)");
    QStringList found;
    for (auto it = placeholder.globalMatch(text); it.hasNext();)
        found << it.next().captured();
    found.sort();
    return found;
}

// Every text the sources hand to qsTr() or tr(), and whether a call passes it
// a count. It walks the code a token at a time, so a string never hides a
// comment or the other way round, C++'s adjacent literals join, and QML's
// single quotes count. A text that isn't a literal can't be in a catalog.
QMap<QString, bool> translatables(const QString &folder, QStringList *problems) {
    QMap<QString, bool> found;
    for (const QFileInfo &info : QDir(folder).entryInfoList({"*.qml", "*.js", "*.cpp", "*.h"}, QDir::Files)) {
        QFile file(info.filePath());
        if (!file.open(QIODevice::ReadOnly))
            continue;
        const QString code = QString::fromUtf8(file.readAll());
        qsizetype i = 0;
        auto literal = [&](QString *text) {
            const QChar quote = code[i++];
            for (; i < code.size() && code[i] != quote; ++i) {
                if (code[i] == '\\' && i + 1 < code.size()) {
                    const QChar escaped = code[++i];
                    const int digits = escaped == 'u' ? 4 : escaped == 'x' ? 2 : 0;
                    bool hex = false;
                    const ushort unit = code.mid(i + 1, digits).toUShort(&hex, 16);
                    if (digits && hex) {
                        *text += QChar(unit);
                        i += digits;
                    } else {
                        *text += escaped == 'n' ? QChar('\n') : escaped == 't' ? QChar('\t') : escaped;
                    }
                } else {
                    *text += code[i];
                }
            }
            ++i;
        };
        auto skipSpace = [&] {
            while (i < code.size() && code[i].isSpace())
                ++i;
        };
        while (i < code.size()) {
            const QChar c = code[i];
            if (code.mid(i, 2) == "//") {
                i = code.indexOf('\n', i);
                if (i < 0)
                    break;
            } else if (code.mid(i, 2) == "/*") {
                i = code.indexOf("*/", i + 2);
                if (i < 0)
                    break;
                i += 2;
            } else if (c == '"' || c == '\'') {
                QString skipped;
                literal(&skipped);
            } else if (c.isLetter() || c == '_') {
                const qsizetype start = i;
                while (i < code.size() && (code[i].isLetterOrNumber() || code[i] == '_'))
                    ++i;
                const QString word = code.mid(start, i - start);
                skipSpace();
                if ((word != "qsTr" && word != "tr") || i >= code.size() || code[i] != '(')
                    continue;
                ++i;
                skipSpace();
                if (i >= code.size() || (code[i] != '"' && code[i] != '\'')) {
                    *problems << info.fileName() + ": not a literal: " + code.mid(start, 40);
                    continue;
                }
                QString text;
                do {
                    literal(&text);
                    skipSpace();
                } while (i < code.size() && code[i] == '"');
                // The arguments after the text, to the call's closing parenthesis.
                int depth = 0, commas = 0;
                while (i < code.size()) {
                    const QChar d = code[i];
                    if (d == '"' || d == '\'') {
                        QString skipped;
                        literal(&skipped);
                        continue;
                    }
                    if (d == '(' || d == '[' || d == '{')
                        ++depth;
                    else if ((d == ')' || d == ']' || d == '}') && depth-- == 0)
                        break;
                    else if (d == ',' && depth == 0)
                        ++commas;
                    ++i;
                }
                found[text] = found.value(text) || commas >= 2;
            } else {
                ++i;
            }
        }
    }
    return found;
}

} // namespace

class VaultcheckTests : public QObject {
    Q_OBJECT

private slots:
    void initTestCase() { QQuickStyle::setStyle("Material"); }

    void workerSelfTest() {
        Backend backend;
        backend.test();
        QTRY_VERIFY(!backend.busy());
        QCOMPARE(backend.error(), QString());
        QCOMPARE(backend.report()["rows"].toList().size(), 6);
        QVERIFY(backend.demo());
        backend.clear();
        QVERIFY(backend.report().isEmpty());
    }

    void cancellationStopsWorkerAndAllowsRetry() {
        Backend backend;
        backend.test();
        QVERIFY(backend.busy());
        backend.clear();
        QVERIFY(!backend.busy());
        QVERIFY(!backend.demo());
        backend.test();
        QTRY_VERIFY(!backend.busy());
        QVERIFY(backend.error().isEmpty());
        QVERIFY(backend.demo());
        QCOMPARE(backend.report()["distinct"].toInt(), 5);
    }

    void rejectsRemoteUrlsAndEncryptedFiles() {
        QTemporaryDir directory;
        Backend backend(nullptr, directory.path());
        backend.scan({QUrl("https://example.invalid/export.json")});
        QVERIFY(!backend.busy() && !backend.error().isEmpty());
        QString path = directory.path() + "/export.json";
        QVERIFY(write(path, R"({"encrypted":true,"data":"hidden"})"));
        backend.scan({QUrl::fromLocalFile(path)});
        QTRY_VERIFY(!backend.busy());
        QVERIFY(backend.error().contains("Encrypted"));
        QVERIFY(!backend.error().contains("hidden"));
        QVERIFY(backend.report().isEmpty());
    }

    void revealStaysSeparateAndClearsWithReport() {
        QTemporaryDir dir;
        const auto vault = dir.filePath("sample.csv");
        QVERIFY(write(vault, "type,name,login_password\nlogin,example,example\nlogin,Store,example\n"));
        Backend backend(nullptr, dir.path(), fakeKeyring(dir));
        backend.scan({QUrl::fromLocalFile(vault)});
        QTRY_VERIFY(!backend.busy());
        const auto report = backend.report();
        const auto bytes = QJsonDocument::fromVariant(report).toJson();
        QVERIFY(!bytes.contains("example") && !bytes.contains("nameTag"));
        backend.revealName("2");
        QVERIFY(backend.revealed().isEmpty());
        backend.revealName("1");
        QTRY_COMPARE(backend.revealed()["title"].toString(), "example");
        QCOMPARE(backend.report(), report);
        backend.revealName("1");
        backend.hideName();
        QVERIFY(backend.revealed().isEmpty());
        QVERIFY(QFile::remove(vault));
        backend.revealName("1");
        QTRY_VERIFY(backend.revealed().contains("title"));
        QVERIFY(backend.revealed()["title"].toString().isEmpty());
        QCOMPARE(backend.report(), report);
        backend.revealName("1");
        backend.clear();
        backend.revealName("1");
        QTRY_VERIFY(backend.findChildren<QProcess *>().isEmpty());
        QVERIFY(backend.revealed().isEmpty() && backend.report().isEmpty());
    }

    void settlementsSurviveRescanAndFollowOnlyTheSameLogin() {
        QTemporaryDir dir;
        const auto tool = fakeKeyring(dir);
        const auto vault = dir.filePath("synthetic.csv");
        const auto file = dir.filePath("state/settled.json");
        const auto url = QUrl::fromLocalFile(vault);
        const QByteArray header = "folder,type,name,login_username,login_password\n";
        const QByteArray mail = "Work,login,Mail,a@example.invalid,fictional!\n";
        const QByteArray other = "Home,login,Mail,a@example.invalid,fictional!\n";
        QVERIFY(write(vault, header + mail + other));
        {
            Backend backend(nullptr, dir.filePath("state"), tool);
            backend.scan({url});
            QTRY_VERIFY(!backend.busy());
            QVERIFY(backend.error().isEmpty());
            QVERIFY(!backend.report()["rows"].toList().first().toMap().contains("marker"));
            backend.setSettled("unused", true);
            QVERIFY(!QFile::exists(file));
            backend.setSettled("1", true);
            QTRY_VERIFY(!backend.saving());
            QVERIFY(!backend.temporary());
            QCOMPARE(backend.settled().keys(), QStringList{"1"});
        }
        QFile saved(file);
        QVERIFY(saved.open(QIODevice::ReadOnly));
        QVERIFY(!(saved.permissions() & (QFile::ReadGroup | QFile::ReadOther)));
        const auto bytes = saved.readAll();
        const auto json = QJsonDocument::fromJson(bytes).object();
        QCOMPARE(json["items"].toArray().size(), 1);
        QVERIFY(!bytes.contains("Mail") && !bytes.contains("Work") && !bytes.contains("example.invalid"));
        QVERIFY(!bytes.contains("fictional!") && !bytes.contains("synthetic.csv"));
        QFile key(dir.filePath(json["keyId"].toString()));
        QVERIFY(key.open(QIODevice::ReadOnly));
        const auto keyData = key.readAll();
        QCOMPARE(keyData.size(), 64);
        QVERIFY(!bytes.contains(keyData));
        Backend backend(nullptr, dir.filePath("state"), tool);
        QVERIFY(write(vault, header + other + mail));
        backend.scan({url});
        QTRY_VERIFY(!backend.busy());
        QCOMPARE(backend.settled().keys(), QStringList{"2"});
        QVERIFY(write(vault, header + other + "Work,login,Mail,a@example.invalid,different!\n"));
        backend.scan({url});
        QTRY_VERIFY(!backend.busy());
        QVERIFY(backend.settled().isEmpty());
        QVERIFY(write(vault, header + mail));
        backend.scan({url});
        QTRY_VERIFY(!backend.busy());
        QCOMPARE(backend.settled().keys(), QStringList{"1"});
        backend.setSettled("1", false);
        QVERIFY(backend.settled().isEmpty());
        backend.scan({url});
        QTRY_VERIFY(!backend.busy());
        QVERIFY(!backend.temporary() && backend.settled().isEmpty());
        QCOMPARE(readCatalog(file)["items"].toArray().size(), 0);
    }

    void inaccessibleSettlementsAreTemporaryAndDoNotOverwrite() {
        QTemporaryDir dir;
        const auto vault = dir.filePath("synthetic.csv");
        const auto file = dir.filePath("settled.json");
        QVERIFY(write(vault, "type,name,login_password\nlogin,Phone,example!\n"));
        const auto url = QUrl::fromLocalFile(vault);
        Backend backend(nullptr, dir.path(), dir.filePath("missing"));
        backend.scan({url});
        QTRY_VERIFY(!backend.busy());
        backend.setSettled("1", true);
        QTRY_VERIFY(!backend.saving());
        QVERIFY(backend.temporary());
        QVERIFY(!QFile::exists(file));
        QCOMPARE(backend.settled().keys(), QStringList{"1"});
        QVERIFY(write(file, "broken"));
        backend.scan({url});
        QTRY_VERIFY(!backend.busy());
        QVERIFY(backend.temporary() && backend.settled().isEmpty());
        backend.setSettled("1", true);
        QCOMPARE(backend.settled().keys(), QStringList{"1"});
        QFile check(file);
        QVERIFY(check.open(QIODevice::ReadOnly));
        QCOMPARE(check.readAll(), "broken");
    }

    void themeFallsBack() {
        QTemporaryDir dir;
        Theme theme(dir.path());
        QCOMPARE(theme.accent(), QColor("#FFD60A"));
        QCOMPARE(theme.accentForeground(), QColor("black"));
        QVERIFY(!theme.light());
        QCOMPARE(theme.radius(), 0);
    }

    void themeReadsThePalette() {
        QTemporaryDir dir;
        QVERIFY(QDir(dir.path()).mkpath("theme"));
        QVERIFY(write(dir.path() + "/theme/colors.toml", "mode = \"light\"\n"
                                                         "theme_type = \"dark\"\n"
                                                         "accent = \"#112233\"\n"
                                                         "bg = #fafafa # paper\n"
                                                         "foreground = '#202020'\n"
                                                         "color1 = \"#aa0000\"\n"));

        Theme theme(dir.path());
        QCOMPARE(theme.accent(), QColor("#112233"));
        QCOMPARE(theme.accentForeground(), QColor("white"));
        QCOMPARE(theme.background(), QColor("#fafafa"));
        QCOMPARE(theme.foreground(), QColor("#202020"));
        QCOMPARE(theme.colors().value("red").value<QColor>(), QColor("#aa0000"));
        QVERIFY(theme.light());
    }

    void themeAsksHyprlandAgainOnlyWhenItReloads() {
        // The fake Hyprland lives outside the theme directory, whose changes
        // the Theme also follows.
        QTemporaryDir dir, hypr;
        const QString command = fakeHyprctl(hypr.path());
        QVERIFY(write(hypr.filePath("response.json"), "{\"int\":4}"));
        QLocalServer events;
        QVERIFY(events.listen(hypr.filePath("events.sock")));

        // Once on start, and once more when the event socket connects.
        Theme theme(dir.path(), nullptr, command, events.fullServerName());
        QTRY_VERIFY(events.hasPendingConnections());
        QLocalSocket *hyprland = events.nextPendingConnection();
        QTRY_COMPARE(lines(hypr.filePath("calls")), 2);
        QTRY_COMPARE(theme.radius(), 4);

        QVERIFY(write(hypr.filePath("response.json"), "{\"int\":10}"));
        QTest::qWait(300);
        QCOMPARE(lines(hypr.filePath("calls")), 2);
        // Events arrive in pieces; only a whole configreloaded line counts.
        hyprland->write("activewindow>>kitty,~\nconfigrel");
        hyprland->flush();
        QTest::qWait(100);
        QCOMPARE(lines(hypr.filePath("calls")), 2);
        hyprland->write("oaded>>\n");
        QTRY_COMPARE(theme.radius(), 10);
        QCOMPARE(lines(hypr.filePath("calls")), 3);
    }

    void themeReachesHyprlandOnceItListens() {
        QTemporaryDir dir, hypr;
        const QString command = fakeHyprctl(hypr.path());
        QVERIFY(write(hypr.filePath("response.json"), "{\"int\":4}"));
        Theme theme(dir.path(), nullptr, command, hypr.filePath("events.sock"));
        QTRY_COMPARE(theme.radius(), 4);

        QVERIFY(write(hypr.filePath("response.json"), "{\"int\":8}"));
        QLocalServer events;
        QVERIFY(events.listen(hypr.filePath("events.sock")));
        QTRY_VERIFY_WITH_TIMEOUT(events.hasPendingConnections(), 5000);
        QTRY_COMPARE(theme.radius(), 8);
    }

    void translatorFallsBackToEnglish() {
        QTemporaryDir dir;
        Translator translator(dir.path() + "/language", dir.path());
        QCOMPARE(translator.language(), QString("en"));
        QVERIFY(translator.translate("Main", "Save").isNull());
    }

    void translatorFollowsTheLanguageFile() {
        QTemporaryDir dir;
        QVERIFY(write(dir.path() + "/language", "pt-BR\n"));
        QVERIFY(write(dir.path() + "/pt.json", R"({"Save": "Guardar", "Open": "Abrir"})"));
        QVERIFY(write(dir.path() + "/pt-BR.json", R"({"Save": "Salvar"})"));

        Translator translator(dir.path() + "/language", dir.path());
        QCOMPARE(translator.language(), QString("pt-BR"));
        QCOMPARE(translator.translate("Main", "Save"), QString("Salvar"));
        QCOMPARE(translator.translate("Main", "Open"), QString("Abrir"));
        QVERIFY(translator.translate("Main", "Quit").isNull());
    }

    void translatorSeesAFirstPick() {
        // Before the first pick there is no ~/.config/omarchy to watch.
        QTemporaryDir dir;
        QVERIFY(write(dir.path() + "/da.json", R"({"Save": "Gem"})"));
        Translator translator(dir.path() + "/omarchy/language", dir.path());
        QVERIFY(QDir(dir.path()).mkpath("omarchy"));
        QVERIFY(write(dir.path() + "/omarchy/language", "da\n"));
        QTRY_COMPARE(translator.translate("Main", "Save"), QString("Gem"));
    }

    void translatorPicksPluralForms() {
        QTemporaryDir dir;
        QVERIFY(write(dir.path() + "/language", "ru\n"));
        QVERIFY(write(dir.path() + "/en.json", R"({"%n clips": {"one": "%n clip", "other": "%n clips"},
                                                   "%n files": {"one": "%n file", "other": "%n files"}})"));
        QVERIFY(write(dir.path() + "/ru.json", R"({"%n clips": {"one": "%n клип", "few": "%n клипа", "many": "%n клипов", "other": "%n клипа"}})"));

        Translator translator(dir.path() + "/language", dir.path());
        QCOMPARE(translator.translate("Main", "%n clips", nullptr, 21), QString("%n клип"));
        QCOMPARE(translator.translate("Main", "%n clips", nullptr, 22), QString("%n клипа"));
        QCOMPARE(translator.translate("Main", "%n clips", nullptr, 25), QString("%n клипов"));
        // An untranslated counted string falls back to English, with English rules.
        QCOMPARE(translator.translate("Main", "%n files", nullptr, 21), QString("%n files"));
    }

    void englishCatalogListsEveryString() {
        // en.json is what translators work from: every text the sources
        // translate is in it, as itself or, when counted, as its English
        // plural forms, and nothing else is.
        const QString sources = QFileInfo(QFINDTESTDATA("../src/Main.qml")).absolutePath();
        QStringList problems;
        const QMap<QString, bool> used = translatables(sources, &problems);
        const QJsonObject english = readCatalog(sources + "/i18n/en.json");
        for (auto it = used.begin(); it != used.end(); ++it) {
            const QJsonValue value = english.value(it.key());
            if (value.isUndefined())
                problems << "missing from en.json: " + it.key();
            else if (it.value() && (value.toObject().keys() != QStringList{"one", "other"}
                                    || value.toObject().value("other").toString() != it.key()))
                problems << "counted, so needs its one and other forms: " + it.key();
            else if (!it.value() && value.toString() != it.key())
                problems << "should be itself: " + it.key();
        }
        for (const QString &key : english.keys())
            if (!used.contains(key))
                problems << "in en.json but no source translates it: " + key;
        QVERIFY2(problems.isEmpty(), qPrintable(problems.join('\n')));
    }

    void catalogsMatchTheEnglishOne() {
        // A catalog may lack a string (it shows in English meanwhile), but what
        // it has translates something in en.json, with the same placeholders,
        // and a counted string has every form its language uses.
        const QString folder = QFileInfo(QFINDTESTDATA("../src/i18n/en.json")).absolutePath();
        const QJsonObject english = readCatalog(folder + "/en.json");
        QStringList problems;
        for (const QFileInfo &file : QDir(folder).entryInfoList({"*.json"}, QDir::Files)) {
            const QString code = file.completeBaseName();
            const QJsonObject catalog = readCatalog(file.filePath());
            if (catalog.isEmpty())
                problems << code + ": not a JSON object, or empty";
            // Some languages reach a form only at a million ("many" in French).
            QSet<QString> categories{"other", Translator::pluralCategory(code, 1000000)};
            for (long long n = 0; n <= 1000; ++n)
                categories << Translator::pluralCategory(code, n);
            for (auto it = catalog.begin(); it != catalog.end(); ++it) {
                const QString where = code + ": " + it.key() + ": ";
                const QJsonValue source = english.value(it.key());
                if (source.isUndefined()) {
                    problems << where + "not in en.json";
                } else if (source.isString()) {
                    if (!it.value().isString() || it.value().toString().isEmpty())
                        problems << where + "needs a translation";
                    else if (placeholders(it.value().toString()) != placeholders(it.key()))
                        problems << where + "has other placeholders than the English";
                } else {
                    const QJsonObject forms = it.value().toObject();
                    const QStringList wanted = placeholders(source.toObject().value("other").toString());
                    for (const QString &category : categories)
                        if (forms.value(category).toString().isEmpty())
                            problems << where + "needs its " + category + " form";
                    // A form other than "other" may say its number in words.
                    for (auto form = forms.begin(); form != forms.end(); ++form) {
                        const QStringList has = placeholders(form.value().toString());
                        QStringList needed = wanted;
                        if (form.key() != "other")
                            needed.removeIf([&](const QString &p) { return p.endsWith('n') && !has.contains(p); });
                        if (has != needed)
                            problems << where + form.key() + " has other placeholders than the English";
                    }
                }
            }
        }
        QVERIFY2(problems.isEmpty(), qPrintable(problems.join('\n')));
    }

    void windowLoadsAndAnswersTheKeyboard() {
        // A temp language and theme, so the test never depends on the desktop's.
        QTemporaryDir dir;
        Translator translator(dir.path() + "/language");
        QCoreApplication::installTranslator(&translator);
        Theme theme(dir.path());
        TestPicker picker;
        Backend backend(&picker, dir.path(), fakeKeyring(dir));
        const auto example = dir.path() + "/test vault.csv";
        QVERIFY(write(example, "folder,type,name,login_password\n,login,mail@example.test,aTestOnly!\n"
                               ",login,Games aTestOnly!,aTestOnly!\n"
                               "Recycle Bin/Child,login,Ignore,aTestOnly!\n"));
        picker.chosen = {QUrl::fromLocalFile(example)};

        QQmlApplicationEngine engine;
        QStringList warnings;
        connect(&engine, &QQmlEngine::warnings, this, [&](const QList<QQmlError> &errors) {
            for (const auto &error : errors)
                warnings << error.toString();
        });
        engine.rootContext()->setContextProperty("translator", &translator);
        engine.rootContext()->setContextProperty("theme", &theme);
        engine.rootContext()->setContextProperty("backend", &backend);
        engine.load(QUrl("qrc:/Main.qml"));
        QVERIFY(!engine.rootObjects().isEmpty());
        auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().first());
        QVERIFY(window);
        QVERIFY(QTest::qWaitForWindowExposed(window));
        window->requestActivate();
        QVERIFY(QTest::qWaitForWindowActive(window));

        auto *button = item(window->contentItem(), "pick");
        QVERIFY(button);
        QTest::mouseClick(window, Qt::LeftButton, Qt::NoModifier, button->mapToScene(button->boundingRect().center()).toPoint());
        QTRY_VERIFY(!backend.busy());
        QVERIFY(backend.error().isEmpty());
        QCOMPARE(backend.report()["rows"].toList().size(), 2);
        QCOMPARE(backend.report()["excluded"].toInt(), 1);
        QVERIFY(!backend.report()["online"].toBool());
        auto *list = item(window->contentItem(), "items");
        QVERIFY(list);
        auto click = [&](const QString &name) {
            // Wait for the new delegates to get their final positions before clicking.
            QSignalSpy frame(window, &QQuickWindow::frameSwapped);
            window->update();
            QVERIFY(frame.wait());
            auto *target = item(window->contentItem(), name);
            QVERIFY2(target && target->isVisible(), qPrintable(name));
            QTest::mouseClick(window, Qt::LeftButton, Qt::NoModifier,
                              target->mapToScene(target->boundingRect().center()).toPoint());
        };
        QTRY_VERIFY(item(list, "title1") && item(list, "title2"));
        QCOMPARE(item(list, "title1")->property("text").toString(), "mail@example.test");
        QCOMPARE(item(list, "title2")->property("text").toString(), "Games ••••");
        QVERIFY(!item(list, "reveal1")->isVisible());
        QVERIFY(!QJsonDocument::fromVariant(backend.report()).toJson().contains("aTestOnly!"));
        click("reveal2");
        QTRY_COMPARE(item(list, "title2")->property("text").toString(), "Games aTestOnly!");
        QVERIFY(!QJsonDocument::fromVariant(backend.report()).toJson().contains("aTestOnly!"));
        click("reveal2");
        QCOMPARE(item(list, "title2")->property("text").toString(), "Games ••••");
        click("reveal2");
        QTRY_COMPARE(backend.revealed()["title"].toString(), "Games aTestOnly!");
        click("showNames");
        QTRY_VERIFY(backend.revealed().isEmpty());
        QTRY_VERIFY(item(list, "title2"));
        QCOMPARE(item(list, "title2")->property("text").toString(), "Private item");
        QVERIFY(!item(list, "reveal2")->isVisible());
        click("showNames");
        QTRY_VERIFY(item(list, "title2"));
        QCOMPARE(item(list, "title2")->property("text").toString(), "Games ••••");
        click("reveal2");
        QTRY_COMPARE(backend.revealed()["title"].toString(), "Games aTestOnly!");
        QTest::keyClick(window, Qt::Key_Escape);
        QTRY_VERIFY(backend.revealed().isEmpty());
        QTRY_VERIFY(item(list, "settle1"));
        click("settle1");
        QTRY_COMPARE(list->property("count").toInt(), 1);
        QCOMPARE(backend.settled().keys(), QStringList{"1"});
        click("category1");
        QTRY_COMPARE(list->property("count").toInt(), 1);
        click("category5");
        QTRY_COMPARE(list->property("count").toInt(), 2);
        click("category6");
        QTRY_COMPARE(list->property("count").toInt(), 1);
        QTRY_VERIFY(item(list, "settle1"));
        QCOMPARE(item(list, "settle1")->property("text").toString(), "Restore");
        click("settle1");
        QTRY_COMPARE(list->property("count").toInt(), 0);
        click("category0");
        QTRY_COMPARE(list->property("count").toInt(), 2);
        QTest::keyClick(window, Qt::Key_F, Qt::ControlModifier);
        QTRY_VERIFY(item(window->contentItem(), "search")->hasActiveFocus());
        QTest::keyClick(window, Qt::Key_G);
        QTRY_COMPARE(item(window->contentItem(), "items")->property("count").toInt(), 1);
        QTest::keyClick(window, Qt::Key_Escape);
        QTRY_VERIFY(!item(window->contentItem(), "search")->hasActiveFocus());
        QTest::keyClick(window, Qt::Key_Escape);
        QTRY_VERIFY(backend.report().isEmpty());

        QMimeData mime;
        mime.setUrls(picker.chosen);
        QDragEnterEvent enter(QPointF(200, 200), Qt::CopyAction, &mime, Qt::LeftButton, Qt::NoModifier);
        QCoreApplication::sendEvent(window, &enter);
        QDropEvent drop({200, 200}, Qt::CopyAction, &mime, Qt::LeftButton, Qt::NoModifier);
        QCoreApplication::sendEvent(window, &drop);
        QVERIFY(drop.isAccepted());
        QTRY_VERIFY(!backend.busy());
        QCOMPARE(backend.report()["rows"].toList().size(), 2);
        QTest::keyClick(window, Qt::Key_Escape);
        QTRY_VERIFY(backend.report().isEmpty());
        QTest::keyClick(window, Qt::Key_T);
        QTRY_VERIFY(!backend.busy());
        QVERIFY(backend.demo());
        QTRY_COMPARE(list->property("count").toInt(), 5);
        auto *filter = item(window->contentItem(), "category1");
        QVERIFY(filter);
        QTest::mouseClick(window, Qt::LeftButton, Qt::NoModifier, filter->mapToScene(filter->boundingRect().center()).toPoint());
        QTRY_COMPARE(list->property("count").toInt(), 2);
        QTRY_VERIFY(item(list, "settle1"));
        click("settle1");
        QTRY_COMPARE(list->property("count").toInt(), 1);
        QCOMPARE(readCatalog(dir.filePath("settled.json"))["items"].toArray().size(), 0);
        QTest::keyClick(window, Qt::Key_Escape);
        QTRY_VERIFY(backend.report().isEmpty());
        QCOMPARE(button->property("contentItem").value<QQuickItem *>()->property("color").value<QColor>(),
                 theme.accentForeground());

        // The first save can finish asynchronously while the user is deep in a list.
        QVERIFY(QFile::remove(dir.filePath("settled.json")));
        QByteArray batch = "type,name,login_password\n";
        for (int i = 1; i <= 45; ++i)
            batch += "login,Item" + QByteArray::number(i) + ",weak\n";
        QVERIFY(write(example, batch));
        backend.scan(picker.chosen);
        QTRY_COMPARE(list->property("count").toInt(), 45);
        QVERIFY(QMetaObject::invokeMethod(list, "positionViewAtIndex", Q_ARG(int, 20), Q_ARG(int, 0)));
        QTRY_VERIFY(item(list, "settle22"));
        click("settle22");
        QTRY_COMPARE(list->property("count").toInt(), 44);
        QTRY_VERIFY(item(list, "settle23"));
        QVERIFY(list->property("contentY").toReal() > 1000);
        QTest::keyClick(window, Qt::Key_Escape);
        QTRY_VERIFY(backend.report().isEmpty());

        auto *help = window->findChild<QObject *>("help");
        QTest::keyClick(window, '?');
        QTRY_VERIFY(help->property("opened").toBool());
        // A Material popup animates out: `opened` drops at once, `visible` after.
        QTest::keyClick(window, Qt::Key_Escape);
        QTRY_VERIFY(!help->property("visible").toBool());

        QVERIFY2(warnings.isEmpty(), qPrintable(warnings.join('\n')));
        QCoreApplication::removeTranslator(&translator);
    }
};

QTEST_MAIN(VaultcheckTests)
#include "vaultcheck_tests.moc"
