// Adapted from Omacut (MIT, David Heinemeier Hansson), commit 56d9140.
#pragma once

#include <QList>
#include <QObject>
#include <QUrl>

class FilePicker : public QObject {
    Q_OBJECT

public:
    explicit FilePicker(QObject *parent = nullptr) : QObject(parent) {}
    virtual ~FilePicker() = default;

    virtual void openExports() = 0;
signals:
    void openSelected(const QList<QUrl> &urls);
    void failed(const QString &message);
};
