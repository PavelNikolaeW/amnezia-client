#ifndef CONNECTIONCONTROLLER_H
#define CONNECTIONCONTROLLER_H

#include <QObject>
#include <QJsonObject>
#include <QPair>
#include <memory>

#include "core/protocols/vpnProtocol.h"
#include "core/repositories/secureAppSettingsRepository.h"
#include "core/repositories/secureServersRepository.h"
#include "core/utils/commonStructs.h"
#include "core/utils/containerEnum.h"
#include "core/utils/containers/containerUtils.h"
#include "core/utils/errorCodes.h"
#include "core/utils/protocolEnum.h"
#include "core/utils/routeModes.h"
#include "tunnelHealthMonitor.h"
#include "vpnConnection.h"

using namespace amnezia;

class ConnectionController : public QObject
{
    Q_OBJECT

public:
    explicit ConnectionController(SecureServersRepository* serversRepository,
                                 SecureAppSettingsRepository* appSettingsRepository,
                                 VpnConnection* vpnConnection,
                                 QObject* parent = nullptr);
    ~ConnectionController() = default;

    ErrorCode prepareConnection(const QString &serverId, QJsonObject &vpnConfiguration, DockerContainer &container,
                                DockerContainer requested = DockerContainer::None);

    ErrorCode isConnectionSupported(const QString &serverId) const;

    ErrorCode openConnection(const QString &serverId);

    void closeConnection();

#ifdef Q_OS_ANDROID
    void restoreConnection();
#endif

    void onKillSwitchModeChanged(bool enabled);

    ErrorCode lastConnectionError() const;

    bool isConnected() const;
    void setConnectionState(Vpn::ConnectionState state);

    QJsonObject createConnectionConfiguration(const QPair<QString, QString> &dns,
                                             bool isApiConfig,
                                             const QString &hostName,
                                             const QString &description,
                                             int configVersion,
                                             const ContainerConfig &containerConfig,
                                             DockerContainer container);

    DockerContainer activeFallback() const;
    bool isServiceReady() const;

    bool isContainerSupported(DockerContainer container) const;

signals:
    void preparingConnection();
    void connectionStateChanged(Vpn::ConnectionState state);
    void openConnectionRequested(const QString &serverId, DockerContainer container, const QJsonObject &vpnConfiguration);
    void closeConnectionRequested();
    void fallbackChanged(const QString &serverId, DockerContainer container);
    void killSwitchModeChangedRequested(bool enabled);

#ifdef Q_OS_ANDROID
    void restoreConnectionRequested();
#endif

private slots:
    void onConnectionState(Vpn::ConnectionState state);
    void onTimeout();

private:
    enum class Phase {
        Idle,
        Primary,
        Stopping,
        Backup
    };
    DockerContainer backupFor(const QString &serverId, DockerContainer primary) const;
    void beginFailover();
    void resetFailover();

    Phase m_phase = Phase::Idle;
    QString m_serverId;
    DockerContainer m_primary = DockerContainer::None;
    DockerContainer m_backup = DockerContainer::None;
    QHostAddress m_tunnelAddress;
    QTimer m_timeout;
    TunnelHealthMonitor m_health;
    ErrorCode defaultContainerForServer(const QString &serverId, DockerContainer &container) const;

    SecureServersRepository* m_serversRepository;
    SecureAppSettingsRepository* m_appSettingsRepository;
    VpnConnection* m_vpnConnection;
};

#endif
