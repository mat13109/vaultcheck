#pragma once

#include <QObject>
#include <QSet>
#include <functional>

class QProcess;

// Keep the signing key in Secret Service and only opaque markers in the state file.
class Settlements : public QObject {
public:
    Settlements(const QString &directory, const QString &secretTool);
    void reset();
    void open(std::function<void()> done);
    void set(const QString &marker, bool settled, std::function<void()> done);
    bool contains(const QString &marker) const { return m_items.contains(marker); }
    QString key() const { return m_key; }
    bool temporary() const { return m_temporary; }
    bool pending() const { return m_process; }

private:
    void keyring(bool store, std::function<void(bool)> done);
    bool read();
    bool write() const;
    QString m_path, m_tool, m_key, m_id;
    QSet<QString> m_items;
    QProcess *m_process = nullptr;
    bool m_temporary = false;
};
