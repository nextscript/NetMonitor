#pragma once
#include "packet.h"
#include <QHash>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QObject>
#include <QSet>
#include <QStringList>
#include <QTimer>
#include <QUdpSocket>

/** Was ist das für ein Gerät? Hinweise geben die Geräte selbst (Bonjour, UPnP, NetBIOS), ihr Name und der Hersteller. */
namespace ident {
struct Clues {
    QSet<QString> services;                        // etwa "_ipp._tcp" oder "upnp:MediaRenderer"
    QString model, maker, friendly, host; int homekit = 0;
    bool empty() const { return services.empty() && model.isEmpty() && maker.isEmpty() && friendly.isEmpty() && host.isEmpty(); }
    bool add(const Clues &o); QJsonObject json() const; static Clues from(const QJsonObject &o); bool operator==(const Clues &) const = default;
};
struct Guess { QString category, kind, symbol, model; bool box = false, user = false; }; // leer: nicht sicher bekannt; category wie auf der Geräteseite; box: laut FRITZ!Box, user: dort vom Nutzer eingestellt
Guess guess(const Clues &c, const QString &name, const QString &vendor); Guess fromBox(const QString &cls, bool byUser);

QByteArray mdnsQuery(const QStringList &names); bool readMdns(const QByteArray &d, Clues *c, QStringList *types);
void readDescription(const QByteArray &xml, Clues *c); QByteArray netbiosQuery(quint16 id); QString readNetbios(const QByteArray &d);

/** Fragt einmal in die Runde. Antworten kommen je Adresse, bis etwa sechs Sekunden danach. */
class Scanner : public QObject {
    Q_OBJECT
public:
    explicit Scanner(QObject *parent = nullptr);
    void scan(const QString &ownIp, const QStringList &devices);
signals:
    void found(const QString &ip, const ident::Clues &c);
private:
    void ask(const QStringList &names); void describe(const QString &ip, const QUrl &u);
    QUdpSocket m_mdns, m_ssdp, m_nb; QNetworkAccessManager m_net; QSet<QString> m_asked, m_urls; QStringList m_devices; QHash<QString, int> m_perIp; bool m_open = false; QTimer m_end;
};
}
