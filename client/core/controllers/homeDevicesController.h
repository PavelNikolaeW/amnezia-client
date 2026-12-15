#pragma once

#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QObject>
#include <QTimer>
#include <QVariantMap>
#include <functional>

class ConnectionController;
class SecureAppSettingsRepository;
class QFile;

class HomeDevicesController : public QObject
{
    Q_OBJECT
    Q_PROPERTY(QVariantMap state READ state NOTIFY changed)

public:
    explicit HomeDevicesController(SecureAppSettingsRepository *settings, ConnectionController *connection,
                                   QObject *parent = nullptr, const QString &directory = { });
    QVariantMap state() const;
    Q_INVOKABLE void sync();
    Q_INVOKABLE void invite();
    Q_INVOKABLE void join(const QString &code, const QString &name);
    Q_INVOKABLE void revoke(const QString &id);
    Q_INVOKABLE void leave();
    Q_INVOKABLE void publish(const QVariantMap &values, const QUrl &list);
    Q_INVOKABLE void upload(const QUrl &file);
    Q_INVOKABLE void download();
    Q_INVOKABLE void hideInvite();

signals:
    void changed();
    void packageReady(const QUrl &folder);

private:
    using Handler = std::function<void(const QJsonObject &)>;
    void request(const QString &action, const QJsonObject &data, Handler done, QFile *package = nullptr);
    void setMessage(const QString &message);
    void readSync(const QJsonObject &response);
    void applyPending();
    void unlink();
    QJsonObject status(const QString &name) const;
    QJsonObject sign(const QJsonObject &body) const;
    QJsonObject verify(const QJsonObject &envelope) const;
    QJsonObject read(const QString &file) const;
    bool write(const QString &file, const QJsonObject &data) const;

    SecureAppSettingsRepository *m_settings;
    QString m_directory;
    QNetworkAccessManager m_network;
    QTimer m_periodic;
    QTimer m_expiry;
    QJsonObject m_identity;
    QJsonObject m_joining;
    QJsonObject m_policy;
    QJsonObject m_release;
    QVariantList m_devices;
    QVariantMap m_versions;
    QString m_message;
    QString m_code;
    QString m_protocol;
    QString m_active;
    QString m_downloaded;
    QString m_downloadDirectory;
    bool m_busy = false;
    bool m_synced = false;
};
