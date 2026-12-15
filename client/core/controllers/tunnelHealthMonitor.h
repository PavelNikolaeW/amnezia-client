#pragma once

#include <QHostAddress>
#include <QObject>
#include <QTimer>

class QSslSocket;

class TunnelHealthMonitor : public QObject
{
    Q_OBJECT

public:
    explicit TunnelHealthMonitor(QObject *parent = nullptr);
    void start(const QHostAddress &tunnelAddress);
    void stop();

signals:
    void unavailable();

private slots:
    void checkRoute();
    void finishProbe(bool success);

private:
    void clearSocket();

    QTimer m_timer;
    QSslSocket *m_socket = nullptr;
    QHostAddress m_tunnelAddress;
    int m_failures = 0;
    int m_endpoint = 0;
};
