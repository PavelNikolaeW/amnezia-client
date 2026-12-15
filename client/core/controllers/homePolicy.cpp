#include "homePolicy.h"

#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <memory>
#include <openssl/evp.h>

#include "core/repositories/secureAppSettingsRepository.h"
#include "siteListSubscriptionController.h"

namespace
{
    using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using Context = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

    bool isDigest(const QJsonValue &value)
    {
        static const QRegularExpression pattern(QStringLiteral("^[a-f0-9]{64}\\z"));
        return pattern.match(value.toString()).hasMatch();
    }

    bool validDns(const QJsonValue &value)
    {
        const QHostAddress address(value.toString());
        return address.protocol() == QAbstractSocket::IPv4Protocol && !address.isMulticast() && address.toIPv4Address()
                && address.toString() == value.toString();
    }
}

QString homePolicy::platform()
{
#if defined(Q_OS_IOS)
    return "ios";
#elif defined(Q_OS_MACOS)
    return "macos";
#elif defined(Q_OS_WINDOWS)
    return "windows";
#elif defined(Q_OS_ANDROID)
    return "android";
#else
    return "linux";
#endif
}

QJsonObject homePolicy::sign(const QJsonObject &data, const QByteArray &seed)
{
    const auto bytes = QJsonDocument(data).toJson(QJsonDocument::Compact);
    Key key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
                                         reinterpret_cast<const unsigned char *>(seed.constData()), seed.size()),
            EVP_PKEY_free);
    Context ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    QByteArray signature(64, Qt::Uninitialized);
    size_t size = signature.size();
    if (!key || !ctx || EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1
        || EVP_DigestSign(ctx.get(), reinterpret_cast<unsigned char *>(signature.data()), &size,
                          reinterpret_cast<const unsigned char *>(bytes.constData()), bytes.size())
                != 1
        || size != 64) {
        return { };
    }
    return { { "body", QString::fromLatin1(bytes.toBase64()) },
             { "signature", QString::fromLatin1(signature.toBase64()) } };
}

QJsonObject homePolicy::verify(const QJsonObject &envelope, const QByteArray &publicKey)
{
    const auto decode = [&envelope](const char *name) {
        return QByteArray::fromBase64(envelope.value(name).toString().toLatin1(),
                                      QByteArray::AbortOnBase64DecodingErrors);
    };
    const auto bytes = decode("body");
    const auto signature = decode("signature");
    if (publicKey.size() != 32 || signature.size() != 64 || bytes.isEmpty())
        return { };
    Key key(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr,
                                        reinterpret_cast<const unsigned char *>(publicKey.constData()), publicKey.size()),
            EVP_PKEY_free);
    Context ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!key || !ctx || EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1
        || EVP_DigestVerify(ctx.get(), reinterpret_cast<const unsigned char *>(signature.constData()), signature.size(),
                            reinterpret_cast<const unsigned char *>(bytes.constData()), bytes.size())
                != 1) {
        return { };
    }
    return QJsonDocument::fromJson(bytes).object();
}

bool homePolicy::validCredentials(const QJsonObject &credentials)
{
    const QHostAddress ip(credentials.value("address").toString());
    const auto seed = credentials.value("seed");
    return (ip.isPrivateUse() || ip.isLoopback()) && ip.protocol() == QAbstractSocket::IPv4Protocol
            && ip.toString() == credentials.value("address").toString() && isDigest(credentials.value("token"))
            && isDigest(credentials.value("pin"))
            && QByteArray::fromBase64(credentials.value("public").toString().toLatin1()).size() == 32
            && (seed.isUndefined() || QByteArray::fromBase64(seed.toString().toLatin1()).size() == 32);
}

QJsonObject homePolicy::parseInvite(const QString &code)
{
    if (!code.startsWith("home1.") || code.size() > 650)
        return { };
    const auto data = QByteArray::fromBase64(code.mid(6).toLatin1(),
                                             QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
    const auto invite = QJsonDocument::fromJson(data).object();
    if (invite.size() != 4 || invite.contains("seed") || !validCredentials(invite))
        return { };
    return invite;
}

bool homePolicy::validSettings(const QJsonObject &settings)
{
    if (settings.isEmpty())
        return false;
    for (auto it = settings.begin(); it != settings.end(); ++it) {
        if (it.key() == "failover" || it.key() == "killSwitch" || it.key() == "autoConnect") {
            if (!it->isBool())
                return false;
        } else if (it.key() == "dns") {
            auto dns = it->toObject();
            if (dns.size() != 3 || !dns.value("amnezia").isBool() || !validDns(dns.value("primary"))
                || !validDns(dns.value("secondary")))
                return false;
        } else if (it.key() == "routes") {
            const auto routes = it->toObject();
            const int mode = routes.value("mode").toInt(-1);
            if (routes.size() != 2 || mode < 0 || mode > 2 || !routes.value("prefixes").isArray())
                return false;
            const auto entries = routes.value("prefixes").toArray();
            if (!mode && !entries.isEmpty())
                return false;
            if (mode && !SiteListSubscriptionController::validPrefixes(entries))
                return false;
        } else
            return false;
    }
    return true;
}

bool homePolicy::validRelease(const QJsonObject &manifest, const QString &target)
{
    static const QRegularExpression version(QStringLiteral("^[0-9]{1,5}([.][0-9]{1,5}){3}\\z"));
    const auto size = manifest.value("size").toInteger();
    return manifest.size() == 4 && (target == "macos" || target == "windows")
            && manifest.value("platform").toString() == target && isDigest(manifest.value("sha256"))
            && version.match(manifest.value("version").toString()).hasMatch() && size > 0 && size <= maxPackage;
}

bool homePolicy::apply(const QJsonObject &policy, SecureAppSettingsRepository &repository)
{
    const auto settings = policy.value("settings").toObject();
    const auto revision = policy.value("revision").toInteger();
    if (revision <= repository.homeRevision() || !validSettings(settings))
        return false;
    if (settings.contains("dns")) {
        auto dns = settings.value("dns").toObject();
        repository.setPrimaryDns(dns.value("primary").toString());
        repository.setSecondaryDns(dns.value("secondary").toString());
        repository.setUseAmneziaDns(dns.value("amnezia").toBool());
    }
    if (settings.contains("failover"))
        repository.setHomeFailover(settings.value("failover").toBool());
#if defined(AMNEZIA_DESKTOP)
    if (settings.contains("killSwitch"))
        repository.setKillSwitchEnabled(settings.value("killSwitch").toBool());
    if (settings.contains("autoConnect"))
        repository.setAutoConnect(settings.value("autoConnect").toBool());
#endif
    if (settings.contains("routes")) {
        const auto routes = settings.value("routes").toObject();
        const auto mode = static_cast<RouteMode>(routes.value("mode").toInt());
        QStringList prefixes;
        for (const auto &item : routes.value("prefixes").toArray())
            prefixes.append(item.toString());
        repository.setHomeRoutes(mode, prefixes);
        repository.setRouteMode(mode);
        repository.setSitesSplitTunnelingEnabled(mode != RouteMode::VpnAllSites);
    }
    repository.setHomeRevision(revision);
    return true;
}
