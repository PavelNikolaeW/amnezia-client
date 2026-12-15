#include "tunnelHealthMonitor.h"

#include <QNetworkInformation>
#include <QNetworkProxy>
#include <QSslSocket>
#include <QUdpSocket>
#include <iterator>

namespace
{
    constexpr int probeTimeoutMs = 5000;
    constexpr int retryDelayMs = 5000;
    constexpr int healthyIntervalMs = 45000;
    constexpr int failureThreshold = 3;

    struct Endpoint
    {
        const char *address;
        const char *peerName;
    };

    constexpr Endpoint endpoints[] = { { "1.1.1.1", "one.one.one.one" }, { "8.8.8.8", "dns.google" } };
}

TunnelHealthMonitor::TunnelHealthMonitor(QObject *parent) : QObject(parent)
{
    m_timer.setSingleShot(true);
    connect(&m_timer, &QTimer::timeout, this, &TunnelHealthMonitor::checkRoute);
}

void TunnelHealthMonitor::start(const QHostAddress &tunnelAddress)
{
    stop();
    m_tunnelAddress = tunnelAddress;
    if (tunnelAddress.toIPv4Address() && QSslSocket::supportsSsl()) {
        m_timer.start(retryDelayMs);
    }
}

void TunnelHealthMonitor::clearSocket()
{
    if (m_socket) {
        m_socket->disconnect(this);
        m_socket->abort();
        m_socket->deleteLater();
        m_socket = nullptr;
    }
}

void TunnelHealthMonitor::stop()
{
    m_timer.stop();
    clearSocket();
    m_tunnelAddress.clear();
    m_failures = 0;
    m_endpoint = 0;
}

void TunnelHealthMonitor::checkRoute()
{
    const auto *network = QNetworkInformation::instance();
    if (network && network->reachability() == QNetworkInformation::Reachability::Disconnected) {
        m_failures = 0;
        m_endpoint = 0;
        m_timer.start(retryDelayMs);
        return;
    }

    const auto &endpoint = endpoints[m_endpoint];
    QUdpSocket route;
    route.setProxy(QNetworkProxy::NoProxy);
    route.connectToHost(QHostAddress(endpoint.address), 443);
    if (route.state() != QAbstractSocket::ConnectedState || route.localAddress() != m_tunnelAddress) {
        m_failures = 0;
        m_endpoint = 0;
        m_timer.start(healthyIntervalMs);
        return;
    }

    m_socket = new QSslSocket(this);
    m_socket->setProxy(QNetworkProxy::NoProxy);
    if (!m_socket->bind(m_tunnelAddress)) {
        clearSocket();
        m_failures = 0;
        m_endpoint = 0;
        m_timer.start(retryDelayMs);
        return;
    }
    connect(m_socket, &QSslSocket::encrypted, this, [this]() { finishProbe(true); });
    connect(m_socket, &QSslSocket::errorOccurred, this, [this]() { finishProbe(false); });
    QTimer::singleShot(probeTimeoutMs, m_socket, [this, socket = m_socket]() {
        if (socket == m_socket) {
            finishProbe(false);
        }
    });
    m_socket->connectToHostEncrypted(endpoint.address, 443, endpoint.peerName);
}

void TunnelHealthMonitor::finishProbe(bool success)
{
    clearSocket();
    if (success) {
        m_endpoint = 0;
        m_failures = 0;
        m_timer.start(healthyIntervalMs);
    } else if (++m_endpoint < int(std::size(endpoints))) {
        m_timer.start(0);
    } else {
        m_endpoint = 0;
        if (++m_failures >= failureThreshold) {
            stop();
            emit unavailable();
        } else {
            m_timer.start(retryDelayMs);
        }
    }
}
