#include <QJsonArray>
#include <QJsonDocument>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QTest>
#include <QUuid>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include "core/controllers/connectionController.h"
#include "core/controllers/homeDevicesController.h"
#include "core/controllers/homePolicy.h"

class TestHomeDevices : public QObject
{
    Q_OBJECT

    SecureQSettings m_settings { QUuid::createUuid().toString(), "home", nullptr, false };
    SecureAppSettingsRepository m_app { &m_settings };

private slots:
    void cleanup()
    {
        m_settings.clearSettings();
    }

    void signature()
    {
        QByteArray seed(32, Qt::Uninitialized);
        QVERIFY(RAND_bytes(reinterpret_cast<unsigned char *>(seed.data()), 32) == 1);
        auto *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
                                                 reinterpret_cast<const unsigned char *>(seed.constData()), 32);
        QVERIFY(key);
        QByteArray pub(32, Qt::Uninitialized);
        size_t size = 32;
        QVERIFY(EVP_PKEY_get_raw_public_key(key, reinterpret_cast<unsigned char *>(pub.data()), &size) == 1);
        EVP_PKEY_free(key);
        const QJsonObject body { { "revision", 1 } };
        auto envelope = homePolicy::sign(body, seed);
        QVERIFY(homePolicy::verify(envelope, pub) == body);
        QVERIFY(homePolicy::verify(envelope, QByteArray(32, 0)).isEmpty());
        envelope["body"] = QString::fromLatin1(QByteArray("{}").toBase64());
        QVERIFY(homePolicy::verify(envelope, pub).isEmpty());
    }

    void policy()
    {
        const auto mode = RouteMode::VpnAllExceptSites;
        m_app.addVpnSite(mode, "local.invalid", { "192.0.2.3" });
        m_app.setSiteSubscription(mode, { { "prefixes", QStringList { "192.0.2.4" } } });
        const auto before = m_app.manualVpnSites(mode);
        QJsonObject routes { { "mode", 2 }, { "prefixes", QJsonArray { "198.51.100.0/24" } } };
        QJsonObject settings { { "failover", false }, { "routes", routes } };
        QVERIFY(homePolicy::apply({ { "revision", 1 }, { "settings", settings } }, m_app));
        QVERIFY(!m_app.homeFailover());
        QCOMPARE(m_app.vpnSites(mode).size(), 3);
        QVERIFY(m_app.manualVpnSites(mode) == before);
        settings["failover"] = true;
        QVERIFY(!homePolicy::apply({ { "revision", 1 }, { "settings", settings } }, m_app));
        settings["password"] = "invalid";
        QVERIFY(!homePolicy::apply({ { "revision", 2 }, { "settings", settings } }, m_app));
        QVERIFY(!m_app.homeFailover());
        QVERIFY(!m_settings.backupAppConfig().contains("Home/"));
        m_app.resetHome();
        QCOMPARE(m_app.vpnSites(mode).size(), 2);
    }

    void rejected()
    {
        QVERIFY(!homePolicy::validSettings(
                { { "routes", QJsonObject { { "mode", 2 }, { "prefixes", QJsonArray { "0.0.0.0/0" } } } } }));
        QVERIFY(!homePolicy::validSettings({ { "dns", QJsonObject { { "primary", "invalid" } } } }));
        QVERIFY(!homePolicy::validSettings({ { "failover", "true" } }));
        QVERIFY(!homePolicy::validSettings({ { "Servers/serversList", QJsonArray { } } }));
        QVERIFY(!homePolicy::validSettings({ { "url", "example.invalid" } }));
        QVERIFY(!homePolicy::validRelease(
                { { "platform", "macos" }, { "version", "7.2.2.1" }, { "size", 12 }, { "sha256", QString(64, 'a') } },
                "windows"));
        QVERIFY(homePolicy::parseInvite("home1.invalid").isEmpty());
    }

    void localRelay()
    {
        const auto dir = qEnvironmentVariable("AMNEZIA_HOME_TEST");
        if (dir.isEmpty())
            QSKIP("Local test relay is not running");
        QFile source(dir + "/home.json");
        QVERIFY(source.open(QIODevice::ReadOnly));
        const auto profile = QJsonDocument::fromJson(source.readAll()).object();
        QVERIFY(profile.value("address").toString() == "127.0.0.1");
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = temp.path();
        QVERIFY(QFile::copy(dir + "/home.json", root + "/home.json"));
        HomeDevicesController admin(&m_app, nullptr, nullptr, root);
        QTRY_VERIFY_WITH_TIMEOUT(admin.state().value("synced").toBool(), 13000);
        admin.invite();
        QTRY_VERIFY(!admin.state().value("code").toString().isEmpty());
        const auto code = admin.state().value("code").toString();
        SecureQSettings separate(QUuid::createUuid().toString(), "home", nullptr, false);
        SecureAppSettingsRepository other(&separate);
        SecureServersRepository servers(&separate);
        VpnConnection vpn(&servers, &other);
        ConnectionController connection(&servers, &other, &vpn);
        HomeDevicesController member(&other, &connection, nullptr, root + "/client");
        auto fake = homePolicy::parseInvite(code);
        fake["pin"] = QString(64, '0');
        const auto modified =
                "home1."
                + QString::fromLatin1(
                        QJsonDocument(fake).toJson(QJsonDocument::Compact).toBase64(QByteArray::Base64UrlEncoding));
        member.join(modified, "Test");
        QTRY_VERIFY(!member.state().value("busy").toBool());
        QVERIFY(!member.state().value("paired").toBool());
        member.join(code, "Test");
        QTRY_VERIFY_WITH_TIMEOUT(member.state().value("synced").toBool(), 12000);
        QVERIFY(!member.state().value("admin").toBool());
        admin.publish({ { "failover", false } }, { });
        QTRY_VERIFY(!admin.state().value("busy").toBool());
        QVERIFY(admin.state().value("devices").toList().size() >= 2);
        const auto revision = admin.state().value("revision").toLongLong();
        QVERIFY(revision > 0);
        member.sync();
        QTRY_VERIFY(!member.state().value("busy").toBool());
        QVERIFY(other.homeFailover());
        emit connection.preparingConnection();
        QCOMPARE(other.homeRevision(), revision);
        QVERIFY(!other.homeFailover());
        member.sync();
        QTRY_VERIFY(!member.state().value("busy").toBool());
        admin.sync();
        QTRY_VERIFY(!admin.state().value("busy").toBool());
        QString id;
        for (const auto &item : admin.state().value("devices").toList()) {
            const auto device = item.toMap();
            if (device.value("name") == "Test" && device.value("applied").toLongLong() == revision)
                id = device.value("id").toString();
        }
        QVERIFY(!id.isEmpty());
        if (homePolicy::platform() == "macos" || homePolicy::platform() == "windows") {
            const bool mac = homePolicy::platform() == "macos";
            const QString version = QStringLiteral("8.1.1.%1").arg(revision);
            const auto package =
                    mac ? "AmneziaVPN-Home-" + version + "-macOS.zip" : "AmneziaVPN_" + version + "_windows_x64.exe";
            const QByteArray payload = mac ? "PKtest data" : "MZtest data";
            QFile artifact(root + "/" + package);
            QVERIFY(artifact.open(QIODevice::WriteOnly));
            QCOMPARE(artifact.write(payload), payload.size());
            artifact.close();
            admin.upload(QUrl::fromLocalFile(artifact.fileName()));
            QTRY_VERIFY(!admin.state().value("busy").toBool());
            member.sync();
            QTRY_VERIFY(!member.state().value("busy").toBool());
            QCOMPARE(member.state().value("update").toString(), version);
            QFile downloaded(root + "/client/" + package);
            QVERIFY(!downloaded.exists());
            QSignalSpy ready(&member, &HomeDevicesController::packageReady);
            member.download();
            QTRY_COMPARE(ready.size(), 1);
            QVERIFY(downloaded.open(QIODevice::ReadOnly));
            QCOMPARE(downloaded.readAll(), payload);
        }
        admin.revoke(id);
        QTRY_VERIFY(!admin.state().value("busy").toBool());
        member.sync();
        QTRY_VERIFY(!member.state().value("paired").toBool());
        QVERIFY(other.homeFailover());
        separate.clearSettings();
    }
};
QTEST_GUILESS_MAIN(TestHomeDevices)
#include "testHomeDevices.moc"
