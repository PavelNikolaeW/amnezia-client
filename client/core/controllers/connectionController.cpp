#include "connectionController.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QNetworkInformation>

#include "core/configurators/configuratorBase.h"
#include "core/utils/protocolEnum.h"
#include "core/protocols/protocolUtils.h"
#include "core/utils/constants/configKeys.h"
#include "core/utils/payloadSender.h"
#include "core/utils/utilities.h"
#include "core/utils/serverConfigUtils.h"
#include "version.h"
#include "core/utils/containerEnum.h"
#include "core/utils/containers/containerUtils.h"
#include "core/utils/protocolEnum.h"
#include "core/models/containerConfig.h"
#include "core/models/protocolConfig.h"

using namespace amnezia;
using namespace ProtocolUtils;

namespace
{
    constexpr int connectionTimeoutMs = 45000;
    constexpr int stopTimeoutMs = 15000;

    QHostAddress tunnelAddress(DockerContainer container, const QJsonObject &config)
    {
        if (ContainerUtils::isAwgContainer(container)) {
            const auto awg = config.value(key_proto_config_data(Proto::Awg)).toObject();
            return QHostAddress(awg.value(configKey::clientIp).toString().section('/', 0, 0));
        }
#if defined(Q_OS_IOS) || defined(MACOS_NE)
        return QHostAddress(QStringLiteral("198.18.0.1"));
#elif defined(Q_OS_ANDROID)
        return QHostAddress(QStringLiteral("10.0.42.2"));
#else
        return QHostAddress(protocols::xray::defaultLocalAddr);
#endif
    }

    bool hasProfile(const ContainerConfig &config)
    {
        if (const auto *awg = config.getAwgProtocolConfig(); awg && awg->clientConfig) {
            const auto &profile = *awg->clientConfig;
            return !profile.clientIp.isEmpty() && !profile.clientPrivateKey.isEmpty()
                    && !profile.serverPublicKey.isEmpty() && !profile.hostName.isEmpty() && profile.port > 0;
        }
        if (const auto *xray = config.getXrayProtocolConfig(); xray && xray->clientConfig) {
            const auto native = QJsonDocument::fromJson(xray->clientConfig->nativeConfig.toUtf8()).object();
            return !native.value("outbounds").toArray().isEmpty();
        }
        return false;
    }
}

ConnectionController::ConnectionController(SecureServersRepository* serversRepository,
                                         SecureAppSettingsRepository* appSettingsRepository,
                                         VpnConnection* vpnConnection,
                                         QObject* parent)
    : QObject(parent),
      m_serversRepository(serversRepository),
      m_appSettingsRepository(appSettingsRepository),
      m_vpnConnection(vpnConnection)
{
    m_timeout.setSingleShot(true);
    connect(&m_timeout, &QTimer::timeout, this, &ConnectionController::onTimeout);
    connect(&m_health, &TunnelHealthMonitor::unavailable, this, &ConnectionController::beginFailover);
    connect(m_vpnConnection, &VpnConnection::connectionStateChanged, this, &ConnectionController::onConnectionState);
    connect(m_serversRepository, &SecureServersRepository::defaultServerChanged, this, [this](const QString &id) {
        if (id != m_serverId) {
            resetFailover();
        }
    });
    connect(m_serversRepository, &SecureServersRepository::serverRemoved, this, [this](const QString &id) {
        if (id == m_serverId) {
            resetFailover();
        }
    });
    connect(this, &ConnectionController::openConnectionRequested, m_vpnConnection, &VpnConnection::connectToVpn, Qt::QueuedConnection);
    connect(this, &ConnectionController::closeConnectionRequested, m_vpnConnection, &VpnConnection::disconnectFromVpn, Qt::QueuedConnection);
    connect(this, &ConnectionController::killSwitchModeChangedRequested, m_vpnConnection, &VpnConnection::onKillSwitchModeChanged, Qt::QueuedConnection);
#ifdef Q_OS_ANDROID
    connect(this, &ConnectionController::restoreConnectionRequested, m_vpnConnection, &VpnConnection::restoreConnection, Qt::QueuedConnection);
#endif
}

bool ConnectionController::isConnected() const
{
    return m_vpnConnection && m_vpnConnection->connectionState() == Vpn::ConnectionState::Connected;
}

void ConnectionController::setConnectionState(Vpn::ConnectionState state)
{
    emit connectionStateChanged(state);
}

ErrorCode ConnectionController::defaultContainerForServer(const QString &serverId, DockerContainer &container) const
{
    const auto kind = m_serversRepository->serverKind(serverId);
    switch (kind) {
    case serverConfigUtils::ConfigType::SelfHostedAdmin: {
        const auto cfg = m_serversRepository->selfHostedAdminConfig(serverId);
        if (!cfg.has_value()) {
            return ErrorCode::InternalError;
        }
        container = cfg->defaultContainer;
        return ErrorCode::NoError;
    }
    case serverConfigUtils::ConfigType::SelfHostedUser: {
        const auto cfg = m_serversRepository->selfHostedUserConfig(serverId);
        if (!cfg.has_value()) {
            return ErrorCode::InternalError;
        }
        container = cfg->defaultContainer;
        return ErrorCode::NoError;
    }
    case serverConfigUtils::ConfigType::Native: {
        const auto cfg = m_serversRepository->nativeConfig(serverId);
        if (!cfg.has_value()) {
            return ErrorCode::InternalError;
        }
        container = cfg->defaultContainer;
        return ErrorCode::NoError;
    }
    case serverConfigUtils::ConfigType::AmneziaPremiumV2:
    case serverConfigUtils::ConfigType::AmneziaFreeV3:
    case serverConfigUtils::ConfigType::ExternalPremium: {
        const auto cfg = m_serversRepository->apiV2Config(serverId);
        if (!cfg.has_value()) {
            return ErrorCode::InternalError;
        }
        container = cfg->defaultContainer;
        return ErrorCode::NoError;
    }
    case serverConfigUtils::ConfigType::AmneziaPremiumV1:
    case serverConfigUtils::ConfigType::AmneziaFreeV2:
        return ErrorCode::LegacyApiV1NotSupportedError;
    case serverConfigUtils::ConfigType::Invalid:
    default:
        return ErrorCode::InternalError;
    }
}

ErrorCode ConnectionController::isConnectionSupported(const QString &serverId) const
{
    if (serverId.isEmpty()) {
        return ErrorCode::InternalError;
    }

    if (!isServiceReady()) {
        return ErrorCode::AmneziaServiceNotRunning;
    }

    const serverConfigUtils::ConfigType kind = m_serversRepository->serverKind(serverId);
    if (serverConfigUtils::isLegacyApiSubscription(kind)) {
        return ErrorCode::LegacyApiV1NotSupportedError;
    }

    DockerContainer container = DockerContainer::None;
    const ErrorCode errorCode = defaultContainerForServer(serverId, container);
    if (errorCode != ErrorCode::NoError) {
        return errorCode;
    }

    if (container == DockerContainer::None) {
        if (serverConfigUtils::isApiV2Subscription(kind)) {
            return ErrorCode::NoError;
        }
        return ErrorCode::NoInstalledContainersError;
    }

    if (ContainerUtils::isUnsupportedContainer(container)) {
        return ErrorCode::LegacyContainerNotSupportedError;
    }

    if (!isContainerSupported(container)) {
        return ErrorCode::NotSupportedOnThisPlatform;
    }

    return ErrorCode::NoError;
}

ErrorCode ConnectionController::prepareConnection(const QString &serverId, QJsonObject &vpnConfiguration,
                                                  DockerContainer &container, DockerContainer requested)
{
    ContainerConfig containerConfigModel;
    QPair<QString, QString> dns;
    QString hostName;
    QString description;
    int configVersion = 0;
    bool isApiConfig = false;

    const auto kind = m_serversRepository->serverKind(serverId);
    const QString primaryDns = m_appSettingsRepository->primaryDns();
    const QString secondaryDns = m_appSettingsRepository->secondaryDns();
    switch (kind) {
    case serverConfigUtils::ConfigType::SelfHostedAdmin: {
        const auto cfg = m_serversRepository->selfHostedAdminConfig(serverId);
        if (!cfg.has_value()) return ErrorCode::InternalError;
        container = requested == DockerContainer::None ? cfg->defaultContainer : requested;
        containerConfigModel = cfg->containerConfig(container);
        dns = cfg->getDnsPair(m_appSettingsRepository->useAmneziaDns(), primaryDns, secondaryDns);
        hostName = cfg->hostName;
        description = cfg->description;
        break;
    }
    case serverConfigUtils::ConfigType::SelfHostedUser: {
        const auto cfg = m_serversRepository->selfHostedUserConfig(serverId);
        if (!cfg.has_value()) return ErrorCode::InternalError;
        container = requested == DockerContainer::None ? cfg->defaultContainer : requested;
        containerConfigModel = cfg->containerConfig(container);
        dns = cfg->getDnsPair(primaryDns, secondaryDns);
        hostName = cfg->hostName;
        description = cfg->description;
        break;
    }
    case serverConfigUtils::ConfigType::Native: {
        const auto cfg = m_serversRepository->nativeConfig(serverId);
        if (!cfg.has_value()) return ErrorCode::InternalError;
        container = cfg->defaultContainer;
        containerConfigModel = cfg->containerConfig(container);
        dns = cfg->getDnsPair(primaryDns, secondaryDns);
        hostName = cfg->hostName;
        description = cfg->description;
        break;
    }
    case serverConfigUtils::ConfigType::AmneziaPremiumV2:
    case serverConfigUtils::ConfigType::AmneziaFreeV3:
    case serverConfigUtils::ConfigType::ExternalPremium: {
        const auto cfg = m_serversRepository->apiV2Config(serverId);
        if (!cfg.has_value()) return ErrorCode::InternalError;
        container = cfg->defaultContainer;
        containerConfigModel = cfg->containerConfig(container);
        dns = cfg->getDnsPair(primaryDns, secondaryDns);
        hostName = cfg->hostName;
        description = cfg->description;
        configVersion = serverConfigUtils::ConfigSource::AmneziaGateway;
        isApiConfig = true;
        break;
    }
    case serverConfigUtils::ConfigType::AmneziaPremiumV1:
    case serverConfigUtils::ConfigType::AmneziaFreeV2:
        return ErrorCode::InternalError;
    case serverConfigUtils::ConfigType::Invalid:
    default:
        return ErrorCode::InternalError;
    }

    vpnConfiguration = createConnectionConfiguration(dns, isApiConfig, hostName, description, configVersion,
                                                     containerConfigModel, container);

    return ErrorCode::NoError;
}

ErrorCode ConnectionController::openConnection(const QString &serverId)
{
    emit preparingConnection();
    QJsonObject vpnConfiguration;
    DockerContainer container;

    ErrorCode errorCode = prepareConnection(serverId, vpnConfiguration, container);
    if (errorCode != ErrorCode::NoError) {
        return errorCode;
    }

    const auto apiV2 = m_serversRepository->apiV2Config(serverId);
    if (apiV2.has_value() && !apiV2->sendPayload.isEmpty()) {
        PayloadSender::sendAll(apiV2->sendPayload);
    }

    resetFailover();
    m_backup = backupFor(serverId, container);
    if (m_backup != DockerContainer::None) {
        m_serverId = serverId;
        m_primary = container;
        m_phase = Phase::Primary;
        m_tunnelAddress = tunnelAddress(container, vpnConfiguration);
        m_timeout.start(connectionTimeoutMs);
    }
    emit openConnectionRequested(serverId, container, vpnConfiguration);
    return ErrorCode::NoError;
}

DockerContainer ConnectionController::backupFor(const QString &serverId, DockerContainer primary) const
{
    if (!m_appSettingsRepository->homeFailover() || serverId != m_serversRepository->defaultServerId()
        || (!ContainerUtils::isAwgContainer(primary) && primary != DockerContainer::Xray)) {
        return DockerContainer::None;
    }
    const auto select = [primary](const auto &server) {
        if (!server || server->defaultContainer != primary || !hasProfile(server->containerConfig(primary))) {
            return DockerContainer::None;
        }
        for (auto option : { DockerContainer::Awg2, DockerContainer::Awg, DockerContainer::Xray }) {
            if (ContainerUtils::isAwgContainer(option) != ContainerUtils::isAwgContainer(primary)
                && ContainerUtils::isSupportedByCurrentPlatform(option) && hasProfile(server->containerConfig(option))) {
                return option;
            }
        }
        return DockerContainer::None;
    };
    switch (m_serversRepository->serverKind(serverId)) {
    case serverConfigUtils::ConfigType::SelfHostedAdmin:
        return select(m_serversRepository->selfHostedAdminConfig(serverId));
    case serverConfigUtils::ConfigType::SelfHostedUser:
        return select(m_serversRepository->selfHostedUserConfig(serverId));
    default: return DockerContainer::None;
    }
}

DockerContainer ConnectionController::activeFallback() const
{
    return m_phase == Phase::Backup ? m_backup : DockerContainer::None;
}

void ConnectionController::resetFailover()
{
    m_timeout.stop();
    m_health.stop();
    const bool wasBackup = m_phase == Phase::Backup;
    m_phase = Phase::Idle;
    m_serverId.clear();
    m_primary = m_backup = DockerContainer::None;
    if (wasBackup) {
        emit fallbackChanged({ }, DockerContainer::None);
    }
}

void ConnectionController::beginFailover()
{
    if (m_phase != Phase::Primary) {
        return;
    }
    if (backupFor(m_serverId, m_primary) != m_backup) {
        resetFailover();
        return;
    }
    m_health.stop();
    m_phase = Phase::Stopping;
    m_timeout.start(stopTimeoutMs);
    emit closeConnectionRequested();
    emit connectionStateChanged(Vpn::Reconnecting);
}

void ConnectionController::onTimeout()
{
    if (m_phase == Phase::Primary) {
        const auto *network = QNetworkInformation::instance();
        if (network && network->reachability() == QNetworkInformation::Reachability::Disconnected) {
            m_timeout.start(connectionTimeoutMs);
            return;
        }
        beginFailover();
    } else if (m_phase == Phase::Stopping || m_phase == Phase::Backup) {
        const bool stopBackup = m_phase == Phase::Backup;
        resetFailover();
        if (stopBackup) {
            emit closeConnectionRequested();
        }
        emit connectionStateChanged(Vpn::Disconnected);
    }
}

void ConnectionController::onConnectionState(Vpn::ConnectionState state)
{
    if (m_phase == Phase::Stopping) {
        if (state != Vpn::Disconnected) {
            return;
        }
        QJsonObject config;
        DockerContainer container = DockerContainer::None;
        if (backupFor(m_serverId, m_primary) == m_backup
            && prepareConnection(m_serverId, config, container, m_backup) == ErrorCode::NoError && container == m_backup) {
            m_phase = Phase::Backup;
            m_timeout.start(connectionTimeoutMs);
            emit fallbackChanged(m_serverId, container);
            emit openConnectionRequested(m_serverId, container, config);
            return;
        }
        resetFailover();
    }

    if (m_phase == Phase::Primary || m_phase == Phase::Backup) {
        if (state == Vpn::Connected) {
            m_timeout.stop();
            if (m_phase == Phase::Primary) {
                m_health.start(m_tunnelAddress);
            }
        } else if (state == Vpn::Connecting || state == Vpn::Reconnecting) {
            m_health.stop();
            if (!m_timeout.isActive()) {
                m_timeout.start(connectionTimeoutMs);
            }
        } else if (state == Vpn::Error || state == Vpn::Disconnected || state == Vpn::Unknown) {
            if (m_phase == Phase::Primary && state != Vpn::Unknown) {
                beginFailover();
                if (m_phase == Phase::Stopping) {
                    return;
                }
            }
            resetFailover();
        } else if (state == Vpn::Disconnecting) {
            resetFailover();
        }
    }
    emit connectionStateChanged(state);
}

void ConnectionController::closeConnection()
{
    const bool alreadyStopping = m_phase == Phase::Stopping;
    resetFailover();
    if (alreadyStopping) {
        return;
    }
    if (m_vpnConnection) {
        emit closeConnectionRequested();
    }
}

#ifdef Q_OS_ANDROID
void ConnectionController::restoreConnection()
{
    if (m_vpnConnection) {
        emit restoreConnectionRequested();
    }
}
#endif

void ConnectionController::onKillSwitchModeChanged(bool enabled)
{
    if (m_vpnConnection) {
        emit killSwitchModeChangedRequested(enabled);
    }
}

ErrorCode ConnectionController::lastConnectionError() const
{
    return m_vpnConnection->lastError();
}

QJsonObject ConnectionController::createConnectionConfiguration(const QPair<QString, QString> &dns,
                                                              bool isApiConfig,
                                                              const QString &hostName,
                                                              const QString &description,
                                                              int configVersion,
                                                              const ContainerConfig &containerConfig,
                                                              DockerContainer container)
{
    QJsonObject vpnConfiguration {};

    if (ContainerUtils::containerService(container) == ServiceType::Other) {
        return vpnConfiguration;
    }

    Proto proto = ContainerUtils::defaultProtocol(container);

    ConnectionSettings connectionSettings = {
        { dns.first, dns.second },
        isApiConfig,
        {
            m_appSettingsRepository->isSitesSplitTunnelingEnabled(),
            m_appSettingsRepository->routeMode()
        }
    };

    auto configurator = ConfiguratorBase::create(proto, nullptr);
    ProtocolConfig processedConfig = configurator->processConfigWithLocalSettings(connectionSettings,
                                                                                  containerConfig.protocolConfig);

    QJsonObject vpnConfigData = processedConfig.getClientConfigJson();
    if (ContainerUtils::isAwgContainer(container) || container == DockerContainer::WireGuard) {
        if (vpnConfigData[configKey::mtu].toString().isEmpty()) {
            vpnConfigData[configKey::mtu] =
                    ContainerUtils::isAwgContainer(container) ? protocols::awg::defaultMtu :
                    protocols::wireguard::defaultMtu;
        }

        const QString cascadeEndpoint = vpnConfigData.value(configKey::cascadeEndpoint).toString();
        if (!cascadeEndpoint.isEmpty()) {
            vpnConfigData[configKey::hostName] = cascadeEndpoint;
        }
        const QString cascadePort = vpnConfigData.value(configKey::cascadePort).toString();
        if (!cascadePort.isEmpty()) {
            vpnConfigData[configKey::port] = cascadePort.toInt();
        }
    }

    vpnConfiguration.insert(ProtocolUtils::key_proto_config_data(proto), vpnConfigData);
    vpnConfiguration[configKey::vpnProto] = ProtocolUtils::protoToString(proto);

    vpnConfiguration[configKey::dns1] = dns.first;
    vpnConfiguration[configKey::dns2] = dns.second;

    vpnConfiguration[configKey::hostName] = hostName;
    vpnConfiguration[configKey::description] = description;
    vpnConfiguration[configKey::configVersion] = configVersion;

    return vpnConfiguration;
}

bool ConnectionController::isServiceReady() const
{
#if !defined(Q_OS_ANDROID) && !defined(Q_OS_IOS) && !defined(MACOS_NE)
    return Utils::processIsRunning(Utils::executable(SERVICE_NAME, false), true);
#else
    return true;
#endif
}

bool ConnectionController::isContainerSupported(DockerContainer container) const
{
    return ContainerUtils::isSupportedByCurrentPlatform(container);
}
