#include <QSignalSpy>
#include <QTest>
#include <QUuid>

#include "core/controllers/connectionController.h"
#include "core/controllers/serversController.h"
#include "core/utils/constants/apiKeys.h"

using namespace amnezia;
using Kind = serverConfigUtils::ConfigType;

class TestProtocolFailover : public QObject
{
    Q_OBJECT

    SecureQSettings m_settings { QUuid::createUuid().toString(), "failover", nullptr, false };
    SecureServersRepository m_servers { &m_settings };
    SecureAppSettingsRepository m_app { &m_settings };
    VpnConnection m_vpn { &m_servers, &m_app };
    ConnectionController m_controller { &m_servers, &m_app, &m_vpn };
    QSignalSpy m_open { &m_controller, &ConnectionController::openConnectionRequested };
    QSignalSpy m_close { &m_controller, &ConnectionController::closeConnectionRequested };

    static QJsonObject profile(DockerContainer primary, Kind kind = Kind::SelfHostedUser, bool withXray = true)
    {
        SelfHostedAdminServerConfig server;
        server.defaultContainer = primary;
        server.hostName = QStringLiteral("example.invalid");
        if (kind == Kind::SelfHostedAdmin) {
            server.userName = QStringLiteral("test");
            server.password = QUuid::createUuid().toString();
            server.port = 22;
        }
        AwgProtocolConfig awg;
        awg.serverConfig.isThirdPartyConfig = kind == Kind::Native;
        auto &client = awg.clientConfig.emplace();
        client.hostName = server.hostName;
        client.port = 1234;
        client.clientIp = QStringLiteral("192.0.2.3");
        client.clientPrivateKey = QUuid::createUuid().toString();
        client.serverPublicKey = QUuid::createUuid().toString();
        client.allowedIps = { "0.0.0.0/0", "::/0" };
        auto version = primary == DockerContainer::Awg ? DockerContainer::Awg : DockerContainer::Awg2;
        server.containers.insert(version, { version, awg });
        XrayProtocolConfig xray;
        if (withXray) {
            xray.clientConfig.emplace().nativeConfig =
                    R"({"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"example.invalid","port":443,"users":[{"id":"test"}]}]}}]})";
        }
        server.containers.insert(DockerContainer::Xray, { DockerContainer::Xray, xray });
        auto json = server.toJson();
        if (serverConfigUtils::isApiV2Subscription(kind)) {
            json[configKey::configVersion] = serverConfigUtils::ConfigSource::AmneziaGateway;
            json[apiDefs::key::apiConfig] =
                    QJsonObject { { apiDefs::key::serviceType,
                                    kind == Kind::AmneziaPremiumV2 ? "amnezia-premium" : "amnezia-free" } };
        }
        return json;
    }

    void timeout()
    {
        QVERIFY(QMetaObject::invokeMethod(&m_controller, "onTimeout"));
    }

private slots:
    void initTestCase()
    {
        disconnect(&m_controller, nullptr, &m_vpn, nullptr);
    }

    void cleanup()
    {
        m_controller.closeConnection();
        m_servers.clearServers();
        m_settings.clearSettings();
        m_open.clear();
        m_close.clear();
    }

    void switching_data()
    {
        QTest::addColumn<int>("primary");
        QTest::addColumn<int>("backup");
        QTest::addColumn<bool>("admin");
        QTest::newRow("admin-awg") << int(DockerContainer::Awg2) << int(DockerContainer::Xray) << true;
        QTest::newRow("guest-legacy") << int(DockerContainer::Awg) << int(DockerContainer::Xray) << false;
        QTest::newRow("admin-xray") << int(DockerContainer::Xray) << int(DockerContainer::Awg2) << true;
        QTest::newRow("guest-xray") << int(DockerContainer::Xray) << int(DockerContainer::Awg2) << false;
    }

    void switching()
    {
        QFETCH(int, primary);
        QFETCH(int, backup);
        QFETCH(bool, admin);
        const auto kind = admin ? Kind::SelfHostedAdmin : Kind::SelfHostedUser;
        const auto preferred = static_cast<DockerContainer>(primary);
        const auto id = m_servers.addServer({ }, profile(preferred, kind), kind);
        const auto original = m_servers.serverJsonById(id);
        QCOMPARE(m_controller.openConnection(id), ErrorCode::NoError);
        QCOMPARE(m_open.size(), 1);
        QCOMPARE(m_open.first().at(1).toInt(), primary);
        emit m_vpn.connectionStateChanged(Vpn::Connecting);
        timeout();
        QCOMPARE(m_close.size(), 1);
        emit m_vpn.connectionStateChanged(Vpn::Error);
        emit m_vpn.connectionStateChanged(Vpn::Disconnecting);
        QCOMPARE(m_open.size(), 1);
        emit m_vpn.connectionStateChanged(Vpn::Disconnected);
        QCOMPARE(m_open.size(), 2);
        QCOMPARE(m_open.last().at(0).toString(), id);
        QCOMPARE(m_open.last().at(1).toInt(), backup);
        const auto fallback = static_cast<DockerContainer>(backup);
        const auto config = m_open.last().at(2).toJsonObject();
        QVERIFY(!config.value(ProtocolUtils::key_proto_config_data(ContainerUtils::defaultProtocol(fallback)))
                         .toObject()
                         .isEmpty());
        emit m_vpn.connectionStateChanged(Vpn::Connected);
        QCOMPARE(m_controller.activeFallback(), fallback);
        ServersController servers(&m_servers, &m_app);
        QCOMPARE(servers.buildServerDescriptions(false, id, fallback).first().defaultContainer, fallback);
        QCOMPARE(servers.getDefaultContainer(id), preferred);
        QVERIFY(original == m_servers.serverJsonById(id));
        emit m_vpn.connectionStateChanged(Vpn::Error);
        emit m_vpn.connectionStateChanged(Vpn::Disconnected);
        QCOMPARE(m_controller.activeFallback(), DockerContainer::None);
        QCOMPARE(m_open.size(), 2);
        QCOMPARE(m_controller.openConnection(id), ErrorCode::NoError);
        QCOMPARE(m_open.last().at(1).toInt(), primary);
    }

    void exclusions_data()
    {
        QTest::addColumn<int>("type");
        QTest::newRow("native") << int(Kind::Native);
        QTest::newRow("premium") << int(Kind::AmneziaPremiumV2);
        QTest::newRow("free") << int(Kind::AmneziaFreeV3);
        QTest::newRow("no cached backup") << int(Kind::SelfHostedUser);
    }

    void exclusions()
    {
        QFETCH(int, type);
        auto kind = static_cast<Kind>(type);
        auto id = m_servers.addServer({ }, profile(DockerContainer::Awg2, kind, kind != Kind::SelfHostedUser), kind);
        QCOMPARE(m_servers.serverKind(id), kind);
        QCOMPARE(m_controller.openConnection(id), ErrorCode::NoError);
        emit m_vpn.connectionStateChanged(Vpn::Error);
        emit m_vpn.connectionStateChanged(Vpn::Disconnected);
        timeout();
        QCOMPARE(m_open.size(), 1);
        QCOMPARE(m_close.size(), 0);
    }

    void cancellation_data()
    {
        QTest::addColumn<QString>("action");
        for (const auto *action : { "manual", "during stop", "change server", "remove backup", "stop timeout" }) {
            QTest::newRow(action) << QString(action);
        }
    }

    void cancellation()
    {
        QFETCH(QString, action);
        auto id = m_servers.addServer({ }, profile(DockerContainer::Awg2), Kind::SelfHostedUser);
        QCOMPARE(m_controller.openConnection(id), ErrorCode::NoError);
        emit m_vpn.connectionStateChanged(Vpn::Connected);
        if (action == "manual") {
            m_controller.closeConnection();
        } else {
            emit m_vpn.connectionStateChanged(Vpn::Error);
            if (action == "during stop") {
                m_controller.closeConnection();
            } else if (action == "change server") {
                m_servers.setDefaultServer(m_servers.addServer({ }, profile(DockerContainer::Xray), Kind::SelfHostedUser));
            } else if (action == "remove backup") {
                m_servers.editServer(id, profile(DockerContainer::Awg2, Kind::SelfHostedUser, false),
                                     Kind::SelfHostedUser);
            } else {
                timeout();
            }
        }
        emit m_vpn.connectionStateChanged(Vpn::Disconnected);
        timeout();
        QCOMPARE(m_open.size(), 1);
        QCOMPARE(m_close.size(), 1);
    }

    void sustainedFailure()
    {
        TunnelHealthMonitor monitor;
        QSignalSpy failure(&monitor, &TunnelHealthMonitor::unavailable);
        const auto probe = [&monitor](bool ok) {
            QVERIFY(QMetaObject::invokeMethod(&monitor, "finishProbe", Q_ARG(bool, ok)));
        };
        for (int i = 0; i < 5; ++i) {
            probe(false);
        }
        probe(true);
        for (int i = 0; i < 5; ++i) {
            probe(false);
        }
        QCOMPARE(failure.size(), 0);
        probe(false);
        QCOMPARE(failure.size(), 1);
    }
};

QTEST_GUILESS_MAIN(TestProtocolFailover)
#include "testProtocolFailover.moc"
