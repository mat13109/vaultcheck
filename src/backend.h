#pragma once

#include <QProcess>
#include <QUrl>
#include <QVariantMap>

class FilePicker;

class Backend : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(bool demo READ demo NOTIFY changed)
    Q_PROPERTY(QString error READ error NOTIFY changed)
    Q_PROPERTY(QString stage READ stage NOTIFY changed)
    Q_PROPERTY(double fraction READ fraction NOTIFY changed)
    Q_PROPERTY(QVariantMap report READ report NOTIFY changed)

public:
    explicit Backend(FilePicker *picker = nullptr);
    ~Backend() override;
    bool busy() const { return m_worker; }
    bool demo() const { return m_demo; }
    QString error() const { return m_error; }
    QString stage() const { return m_stage; }
    double fraction() const { return m_fraction; }
    QVariantMap report() const { return m_report; }

    Q_INVOKABLE void choose();
    Q_INVOKABLE void scan(const QList<QUrl> &urls, bool online = false);
    Q_INVOKABLE void test();
    Q_INVOKABLE void clear();

signals:
    void changed();
    void picked(const QList<QUrl> &urls);

private:
    void run(const QStringList &paths, bool online, bool sample);
    void receive();
    void failed(const QString &message);
    FilePicker *m_picker;
    QProcess *m_worker = nullptr;
    QString m_error, m_stage;
    double m_fraction = 0;
    bool m_demo = false;
    QVariantMap m_report, m_pending;
};
