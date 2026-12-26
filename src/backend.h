#pragma once

#include <QProcess>
#include <QUrl>
#include <QVariantMap>
#include "settlements.h"

class FilePicker;

class Backend : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(bool demo READ demo NOTIFY changed)
    Q_PROPERTY(QString error READ error NOTIFY changed)
    Q_PROPERTY(QString stage READ stage NOTIFY changed)
    Q_PROPERTY(double fraction READ fraction NOTIFY changed)
    Q_PROPERTY(QVariantMap report READ report NOTIFY changed)
    Q_PROPERTY(QVariantMap revealed READ revealed NOTIFY revealedChanged)
    Q_PROPERTY(QVariantMap settled READ settled NOTIFY settlementChanged)
    Q_PROPERTY(bool saving READ saving NOTIFY settlementChanged)
    Q_PROPERTY(bool temporary READ temporary NOTIFY settlementChanged)

public:
    explicit Backend(FilePicker *picker = nullptr, const QString &stateDirectory = {},
                     const QString &secretTool = "/usr/bin/secret-tool");
    ~Backend() override;
    bool busy() const { return m_worker; }
    bool demo() const { return m_demo; }
    QString error() const { return m_error; }
    QString stage() const { return m_stage; }
    double fraction() const { return m_fraction; }
    QVariantMap report() const { return m_report; }
    QVariantMap revealed() const { return m_revealed; }
    QVariantMap settled() const;
    bool saving() const { return !busy() && m_store.pending(); }
    bool temporary() const { return m_store.temporary(); }

    Q_INVOKABLE void choose();
    Q_INVOKABLE void scan(const QList<QUrl> &urls, bool online = false);
    Q_INVOKABLE void test();
    Q_INVOKABLE void clear();
    Q_INVOKABLE void revealName(const QString &ref);
    Q_INVOKABLE void hideName();
    Q_INVOKABLE void setSettled(const QString &ref, bool value);

signals:
    void changed();
    void revealedChanged();
    void settlementChanged();
    void picked(const QList<QUrl> &urls);

private:
    void run(const QStringList &paths, bool online, bool sample);
    void receive();
    void failed(const QString &message);
    FilePicker *m_picker;
    QProcess *m_worker = nullptr;
    QProcess *m_nameWorker = nullptr;
    QStringList m_paths;
    QHash<QString, QString> m_nameTags;
    QVariantMap m_revealed;
    QString m_error, m_stage;
    double m_fraction = 0;
    bool m_demo = false;
    Settlements m_store;
    QHash<QString, QString> m_markers;
    QVariantMap m_report, m_pending;
};
