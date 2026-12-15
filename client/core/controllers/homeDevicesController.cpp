#include "homeDevicesController.h"

#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSslConfiguration>
#include <QStandardPaths>
#include <QVersionNumber>

#include "connectionController.h"
#include "core/utils/qrCodeUtils.h"
#include "homePolicy.h"
#include "siteListSubscriptionController.h"
#include "version.h"

namespace
{
    QString dataDirectory()
    {
#ifdef Q_OS_MACOS
        return QDir::homePath() + "/Library/Application Support/AmneziaVPN Home/Devices/";
#else
        return QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation) + "/HomeDevices/";
#endif
    }

    QByteArray json(const QJsonObject &data)
    {
        return QJsonDocument(data).toJson(QJsonDocument::Compact);
    }

    QByteArray decode(const QJsonObject &data, const char *field)
    {
        return QByteArray::fromBase64(data.value(field).toString().toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
    }

    QString packageName(const QJsonObject &release)
    {
        const auto version = release.value("version").toString();
        if (release.value("platform") == "macos")
            return QStringLiteral("AmneziaVPN-Home-%1-macOS.zip").arg(version);
        return QStringLiteral("AmneziaVPN_%1_windows_x64.exe").arg(version);
    }
}

HomeDevicesController::HomeDevicesController(SecureAppSettingsRepository *settings, ConnectionController *connection,
                                             QObject *parent, const QString &directory)
    : QObject(parent),
      m_settings(settings),
      m_directory(directory.isEmpty() ? dataDirectory() : directory + "/"),
      m_protocol(connection ? "offline" : "unknown"),
      m_downloadDirectory(directory.isEmpty() ? QStandardPaths::writableLocation(QStandardPaths::DownloadLocation)
                                              : directory)
{
    m_network.setProxy(QNetworkProxy::NoProxy);
    m_identity = read("home.json");
    if (!homePolicy::validCredentials(m_identity))
        m_identity = { };
    if (connection) {
        connect(connection, &ConnectionController::preparingConnection, this, &HomeDevicesController::applyPending);
        connect(connection, &ConnectionController::openConnectionRequested, this,
                [this](const QString &, DockerContainer container) {
                    m_active = ContainerUtils::isAwgContainer(container) ? "AmneziaWG"
                            : container == DockerContainer::Xray         ? "XRay"
                                                                         : "other";
                });
        connect(connection, &ConnectionController::connectionStateChanged, this, [this](Vpn::ConnectionState state) {
            m_protocol = state == Vpn::Connected ? m_active : "offline";
            if (state == Vpn::Connected)
                QTimer::singleShot(1500, this, &HomeDevicesController::sync);
        });
    }
    connect(m_settings, &SecureAppSettingsRepository::settingsCleared, this, &HomeDevicesController::unlink);
    m_expiry.setSingleShot(true);
    connect(&m_expiry, &QTimer::timeout, this, &HomeDevicesController::hideInvite);
    connect(&m_periodic, &QTimer::timeout, this, &HomeDevicesController::sync);
    if (!m_identity.isEmpty()) {
        m_policy = verify(read("policy.json"));
        m_periodic.start(60000);
        QTimer::singleShot(0, this, &HomeDevicesController::sync);
    }
}

QJsonObject HomeDevicesController::read(const QString &file) const
{
    QFile input(m_directory + file);
    if (QFileInfo(input).isSymLink() || !input.open(QIODevice::ReadOnly) || input.size() > homePolicy::maxMessage)
        return { };
    return QJsonDocument::fromJson(input.readAll()).object();
}

bool HomeDevicesController::write(const QString &file, const QJsonObject &data) const
{
    if (!QDir().mkpath(m_directory))
        return false;
    QSaveFile output(m_directory + file);
    const auto bytes = json(data);
    return output.open(QIODevice::WriteOnly) && output.setPermissions(QFile::ReadOwner | QFile::WriteOwner)
            && output.write(bytes) == bytes.size() && output.commit();
}

QJsonObject HomeDevicesController::verify(const QJsonObject &envelope) const
{
    return homePolicy::verify(envelope, decode(m_identity, "public"));
}

QJsonObject HomeDevicesController::sign(const QJsonObject &body) const
{
    return homePolicy::sign(body, decode(m_identity, "seed"));
}

QVariantMap HomeDevicesController::state() const
{
    auto settings = m_policy.value("settings").toObject();
    const int count = settings.take("routes").toObject().value("prefixes").toArray().size();
    return { { "prefixCount", count },
             { "paired", !m_identity.isEmpty() },
             { "admin", m_identity.contains("seed") },
             { "name", m_identity.value("name").toString() },
             { "busy", m_busy },
             { "synced", m_synced },
             { "message", m_message },
             { "devices", m_devices },
             { "versions", m_versions },
             { "code", m_code },
             { "qr", m_code.isEmpty() ? QString() : qrCodeUtils::generatePlainQrCodeImage(m_code.toUtf8()) },
             { "applied", m_settings->homeRevision() },
             { "revision", m_policy.value("revision").toInteger() },
             { "version", QStringLiteral(APP_VERSION) },
             { "update", m_release.value("version").toString() },
             { "downloaded", m_downloaded },
             { "settings", settings.toVariantMap() } };
}

void HomeDevicesController::setMessage(const QString &message)
{
    m_message = message;
    emit changed();
}

QJsonObject HomeDevicesController::status(const QString &name) const
{
    return { { "name", name },
             { "platform", homePolicy::platform() },
             { "version", QStringLiteral(APP_VERSION) },
             { "protocol", m_protocol },
             { "applied", m_settings->homeRevision() },
             { "downloaded", m_downloaded } };
}

void HomeDevicesController::request(const QString &action, const QJsonObject &data, Handler done, QFile *package)
{
    const bool joining = action == "join";
    const auto identity = joining ? m_joining : m_identity;
    if (m_busy || !homePolicy::validCredentials(identity)) {
        if (package)
            package->deleteLater();
        return;
    }
    const bool download = action == "package" && !package;
    const auto pin = identity.value("pin").toString().toLatin1();
    QUrl url;
    url.setScheme("https");
    url.setHost(identity.value("address").toString());
    url.setPort(18443);
    url.setPath("/v1/" + action);
    QNetworkRequest req(url);
    req.setRawHeader("Authorization", "Bearer " + identity.value("token").toString().toLatin1());
    req.setRawHeader("Accept-Encoding", "identity");
    req.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    req.setAttribute(QNetworkRequest::Http2AllowedAttribute, false);
    req.setAttribute(QNetworkRequest::CookieLoadControlAttribute, QNetworkRequest::Manual);
    req.setAttribute(QNetworkRequest::CookieSaveControlAttribute, QNetworkRequest::Manual);
    req.setTransferTimeout(action == "package" ? 120000 : 10000);
    req.setHeader(QNetworkRequest::ContentTypeHeader, package ? "application/octet-stream" : "application/json");
    if (package) {
        req.setHeader(QNetworkRequest::ContentLengthHeader, package->size());
        req.setRawHeader("X-Home-Manifest", json(data));
    }
    m_network.clearConnectionCache();
    auto *reply = package ? m_network.put(req, package)
            : download    ? m_network.get(req)
                          : m_network.post(req, json(data));
    if (package)
        package->setParent(reply);
    m_busy = true;
    emit changed();
    const auto pinned = [reply, pin]() {
        return reply->sslConfiguration().peerCertificate().digest(QCryptographicHash::Sha256).toHex() == pin;
    };
    connect(reply, &QNetworkReply::sslErrors, this, [reply, pinned](const QList<QSslError> &errors) {
        if (!pinned())
            return;
        for (const auto &e : errors) {
            if (e.error() != QSslError::SelfSignedCertificate && e.error() != QSslError::CertificateUntrusted
                && e.error() != QSslError::UnableToGetLocalIssuerCertificate
                && e.error() != QSslError::UnableToVerifyFirstCertificate)
                return;
        }
        reply->ignoreSslErrors(errors);
    });
    connect(reply, &QNetworkReply::encrypted, this, [reply, pinned]() {
        if (!pinned())
            reply->abort();
        else
            reply->setProperty("homeVerified", true);
    });
    const auto limit = download ? m_release.value("size").toInteger() : homePolicy::maxMessage;
    reply->setReadBufferSize(limit + 1);
    connect(reply, &QNetworkReply::readyRead, this, [reply, limit]() {
        if (reply->bytesAvailable() > limit)
            reply->abort();
    });
    connect(reply, &QNetworkReply::finished, this, [this, reply, action, joining, download, limit, done, identity]() {
        reply->deleteLater();
        m_busy = false;
        if ((joining ? m_joining : m_identity) != identity) {
            emit changed();
            return;
        }
        const auto code = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        if (reply->error() != QNetworkReply::NoError || code != 200 || !reply->property("homeVerified").toBool()
            || reply->bytesAvailable() > limit) {
            if (action == "sync")
                m_synced = false;
            if (code == 403 && reply->property("homeVerified").toBool() && action == "sync"
                && !m_identity.contains("seed")) {
                unlink();
                setMessage(tr("Доступ к управлению отозван"));
            } else if (joining) {
                m_joining = { };
                setMessage(tr("Проверьте приглашение и подключение к домашнему AmneziaWG"));
            } else if (code == 409)
                setMessage(tr("Версия уже опубликована. Обновите список устройств."));
            else
                setMessage(tr("Нет подтверждения от VPS. Проверьте подключение к домашнему AmneziaWG."));
            return;
        }
        const auto body = reply->readAll();
        if (download) {
            if (body.size() != limit
                || QCryptographicHash::hash(body, QCryptographicHash::Sha256).toHex()
                        != m_release.value("sha256").toString().toLatin1()) {
                setMessage(tr("Контрольная сумма не совпала. Файл отклонён."));
                return;
            }
            const auto folder = m_downloadDirectory;
            const auto path = folder + "/" + packageName(m_release);
            if (folder.isEmpty() || QFileInfo::exists(path)) {
                setMessage(tr("Файл уже существует или папка недоступна"));
                return;
            }
            QSaveFile out(path);
            if (!out.open(QIODevice::WriteOnly) || out.write(body) != body.size() || !out.commit()) {
                setMessage(tr("Не удалось сохранить обновление"));
                return;
            }
            m_downloaded = m_release.value("version").toString();
            setMessage(tr("Пакет проверен. Для установки откройте его в папке загрузок."));
            emit packageReady(QUrl::fromLocalFile(folder));
            return;
        }
        const auto response = QJsonDocument::fromJson(body).object();
        if (response.isEmpty()) {
            setMessage(tr("Неверный ответ VPS"));
            return;
        }
        done(response);
    });
}

void HomeDevicesController::sync()
{
    if (m_busy || m_identity.isEmpty())
        return;
    auto report = status(m_identity.value("name").toString());
    if (m_policy.value("revision").toInteger() < m_settings->homeRevision())
        report["applied"] = 0;
    request("sync", report, [this](const QJsonObject &result) { readSync(result); });
}

void HomeDevicesController::readSync(const QJsonObject &response)
{
    const auto rev = response.value("revision").toInteger(-1);
    m_synced = false;
    const auto applied = m_settings->homeRevision();
    if (rev < applied || rev < m_policy.value("revision").toInteger()) {
        setMessage(tr("VPS вернул устаревшие настройки"));
        return;
    }
    if (rev > applied || rev > m_policy.value("revision").toInteger()) {
        const auto envelope = response.value("policy").toObject();
        const auto policy = verify(envelope);
        if (policy.value("revision").toInteger() != rev
            || !homePolicy::validSettings(policy.value("settings").toObject())) {
            setMessage(tr("Подпись или формат настроек неверны"));
            return;
        }
        if (rev > m_policy.value("revision").toInteger() && !write("policy.json", envelope)) {
            setMessage(tr("Не удалось сохранить настройки"));
            return;
        }
        m_policy = policy;
    }
    if (m_identity.contains("seed")) {
        m_devices = response.value("devices").toArray().toVariantList();
        const auto releases = response.value("releases").toObject();
        m_versions.clear();
        for (auto it = releases.begin(); it != releases.end(); ++it) {
            const auto item = verify(it->toObject());
            if (homePolicy::validRelease(item, it.key()))
                m_versions.insert(it.key(), item.value("version").toString());
        }
    }
    const auto update = response.value("release").toObject();
    m_release = { };
    if (!update.value("body").toString().isEmpty()) {
        const auto release = verify(update);
        if (!homePolicy::validRelease(release, homePolicy::platform())) {
            setMessage(tr("Подпись обновления неверна"));
            return;
        }
        if (QVersionNumber::fromString(release.value("version").toString())
            > QVersionNumber::fromString(QStringLiteral(APP_VERSION)))
            m_release = release;
    }
    m_synced = true;
    setMessage(tr("Синхронизация завершена в %1").arg(QTime::currentTime().toString("HH:mm")));
}

void HomeDevicesController::applyPending()
{
    if (m_identity.isEmpty() || read("home.json") != m_identity)
        return;
    const auto policy = verify(read("policy.json"));
    if (policy.value("revision").toInteger() >= m_policy.value("revision").toInteger()
        && homePolicy::apply(policy, *m_settings)) {
        m_policy = policy;
        emit changed();
    }
}

void HomeDevicesController::invite()
{
    if (!m_identity.contains("seed"))
        return;
    request("invite", { }, [this](const QJsonObject &response) {
        QJsonObject invitation { { "address", m_identity.value("address") },
                                 { "pin", m_identity.value("pin") },
                                 { "public", m_identity.value("public") },
                                 { "token", response.value("code") } };
        if (!homePolicy::validCredentials(invitation)) {
            setMessage(tr("Неверное приглашение"));
            return;
        }
        m_code = "home1."
                + QString::fromLatin1(
                         json(invitation).toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
        m_expiry.start(600000);
        setMessage(tr("Приглашение действует 10 минут и только для одного устройства"));
    });
}

void HomeDevicesController::hideInvite()
{
    m_expiry.stop();
    m_code.clear();
    emit changed();
}

void HomeDevicesController::join(const QString &code, const QString &name)
{
    if (m_busy || !m_identity.isEmpty())
        return;
    m_joining = homePolicy::parseInvite(code.trimmed());
    const auto label = name.trimmed();
    if (m_joining.isEmpty() || label.isEmpty() || label.toUtf8().size() > 96
        || QFileInfo::exists(m_directory + "home.json")) {
        setMessage(tr("Проверьте имя и код привязки"));
        return;
    }
    request("join", status(label), [this, label](const QJsonObject &result) {
        auto linked = m_joining;
        m_joining = { };
        linked["name"] = label;
        linked["token"] = result.value("token");
        if (!homePolicy::validCredentials(linked) || !write("home.json", linked)) {
            setMessage(tr("Не удалось сохранить привязку"));
            return;
        }
        m_identity = linked;
        m_settings->resetHome();
        m_periodic.start(60000);
        sync();
    });
}

void HomeDevicesController::revoke(const QString &id)
{
    if (m_identity.contains("seed") && id != "admin")
        request("revoke", { { "id", id } }, [this](const QJsonObject &) { sync(); });
}

void HomeDevicesController::leave()
{
    if (!m_identity.contains("seed"))
        request("leave", { }, [this](const QJsonObject &) { unlink(); });
}

void HomeDevicesController::unlink()
{
    m_periodic.stop();
    m_joining = { };
    if (m_identity.contains("seed")) {
        m_policy = { };
        QFile::remove(m_directory + "policy.json");
        m_periodic.start(60000);
    } else {
        m_identity = { };
        m_policy = { };
        m_release = { };
        QFile::remove(m_directory + "home.json");
        QFile::remove(m_directory + "policy.json");
        m_settings->resetHome();
    }
    setMessage({ });
}

void HomeDevicesController::publish(const QVariantMap &values, const QUrl &list)
{
    if (!m_identity.contains("seed") || !m_synced || m_busy)
        return;
    auto settings = QJsonObject::fromVariantMap(values);
    if (!list.isEmpty()) {
        QFile file(list.toLocalFile());
        if (!list.isLocalFile() || !file.open(QIODevice::ReadOnly) || file.size() > homePolicy::maxMessage) {
            setMessage(tr("Не удалось открыть список IPv4"));
            return;
        }
        const auto prefixes = SiteListSubscriptionController::prefixesFromFile(file.readAll());
        settings["routes"] = QJsonObject { { "mode", 2 }, { "prefixes", QJsonArray::fromStringList(prefixes) } };
    } else if (!settings.contains("routes") && m_policy.value("settings").toObject().contains("routes")) {
        settings["routes"] = m_policy.value("settings").toObject().value("routes");
    }
    const auto rev = m_policy.value("revision").toInteger() + 1;
    const auto envelope = sign({ { "revision", rev }, { "settings", settings } });
    if (!homePolicy::validSettings(settings) || envelope.isEmpty() || json(envelope).size() > homePolicy::maxMessage) {
        setMessage(tr("Проверьте DNS и формат списка IPv4"));
        return;
    }
    request("policy", envelope, [this](const QJsonObject &) { sync(); });
}

void HomeDevicesController::upload(const QUrl &file)
{
    if (!m_identity.contains("seed") || m_busy || !file.isLocalFile())
        return;
    const QFileInfo info(file.toLocalFile());
    const auto name = info.fileName();
    static const QRegularExpression version(QStringLiteral("[0-9]{1,5}([.][0-9]{1,5}){3}"));
    QJsonObject manifest { { "platform", name.endsWith(".zip") ? "macos" : "windows" },
                           { "version", version.match(name).captured() },
                           { "size", info.size() } };
    if (packageName(manifest) != name || !info.isFile() || info.size() < 1 || info.size() > homePolicy::maxPackage) {
        setMessage(tr("Выберите пакет AmneziaVPN Home для macOS или Windows x64"));
        return;
    }
    auto *input = new QFile(info.filePath(), this);
    QCryptographicHash hash(QCryptographicHash::Sha256);
    if (!input->open(QIODevice::ReadOnly) || !input->peek(2).startsWith(name.endsWith(".zip") ? "PK" : "MZ")
        || !hash.addData(input) || !input->seek(0)) {
        input->deleteLater();
        setMessage(tr("Пакет повреждён или недоступен"));
        return;
    }
    manifest["sha256"] = QString::fromLatin1(hash.result().toHex());
    const auto envelope = sign(manifest);
    if (envelope.isEmpty()) {
        input->deleteLater();
        setMessage(tr("Не удалось подписать пакет"));
        return;
    }
    request("package", envelope, [this](const QJsonObject &) { sync(); }, input);
}

void HomeDevicesController::download()
{
    if (homePolicy::validRelease(m_release, homePolicy::platform())) {
        request("package", { }, { });
    }
}
