#include <QCoreApplication>
#include <QDBusConnection>
#include <QDBusObjectPath>
#include <QFileInfo>
#include <QProcess>
#include <QTemporaryDir>
#include <QTimer>

// On a private session bus, make the same caller identity check as the desktop
// portal. An in-process TestPicker never crosses the process boundary.
class Portal : public QObject {
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.freedesktop.portal.FileChooser")

public:
    QProcess window;
    bool called = false;
    bool identified = false;

public slots:
    QDBusObjectPath OpenFile(const QString &, const QString &, const QVariantMap &) {
        called = true;
        identified = QFileInfo(QString("/proc/%1/root").arg(window.processId())).isDir();
        return QDBusObjectPath("/org/freedesktop/portal/desktop/request/test");
    }
};

int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    QTemporaryDir home;
    auto bus = QDBusConnection::sessionBus();
    Portal portal;
    if (argc != 2 || !home.isValid() ||
        !bus.registerService("org.freedesktop.portal.Desktop") ||
        !bus.registerObject("/org/freedesktop/portal/desktop", &portal, QDBusConnection::ExportAllSlots))
        return 2;

    QProcessEnvironment env;
    env.insert("HOME", home.path());
    env.insert("DBUS_SESSION_BUS_ADDRESS", qEnvironmentVariable("DBUS_SESSION_BUS_ADDRESS"));
    env.insert("QT_QPA_PLATFORM", "offscreen");
    env.insert("QT_QUICK_BACKEND", "software");
    env.insert("OMARCHY_LOOK_SCREENSHOT", home.filePath("window.png"));
    env.insert("OMARCHY_LOOK_KEYS", "Ctrl+O");
    env.insert("OMARCHY_LOOK_DELAY_MS", "100");
    portal.window.setProcessEnvironment(env);
    QObject::connect(&portal.window, &QProcess::finished, &app, &QCoreApplication::quit);
    QTimer::singleShot(8000, &app, &QCoreApplication::quit);
    portal.window.start(app.arguments().at(1), QStringList{});
    app.exec();

    if (!portal.called)
        qWarning("Choose exports never reached the private test portal");
    else if (!portal.identified)
        qWarning("The portal could not identify the Vaultcheck window through /proc");
    return !portal.identified || portal.window.state() != QProcess::NotRunning || portal.window.exitCode() != 0;
}

#include "portal_test.moc"
