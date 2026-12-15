#pragma once

#include <QByteArray>
#include <QJsonObject>
#include <QString>

class SecureAppSettingsRepository;

namespace homePolicy
{
    constexpr qint64 maxPackage = 350 * 1024 * 1024;
    constexpr qint64 maxMessage = 4 * 1024 * 1024;
    QString platform();
    QJsonObject sign(const QJsonObject &data, const QByteArray &seed);
    QJsonObject verify(const QJsonObject &envelope, const QByteArray &key);
    bool validCredentials(const QJsonObject &credentials);
    QJsonObject parseInvite(const QString &code);
    bool validSettings(const QJsonObject &settings);
    bool validRelease(const QJsonObject &manifest, const QString &target);
    bool apply(const QJsonObject &policy, SecureAppSettingsRepository &repository);
}
