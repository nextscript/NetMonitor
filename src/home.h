#pragma once
#include "flows.h"
#include "identify.h"
#include <QHash>
#include <QJsonObject>
#include <QMap>
#include <QNetworkAccessManager>
#include <QTimer>
#include <QUdpSocket>
#include <functional>
#include <vector>

/** Heimnetz: Geräte aus der Nachbartabelle, Router-Auskünfte (nur lesend) und öffentliche IP-Adresse. */
namespace home {
struct Device {
    QString mac, ip, name, vendor;               // name: vom Router oder aus dem DNS des Heimnetzes
    QString alias, symbol, category;             // vom Nutzer
    QString link;                                // Anschluss laut FRITZ!Box, etwa "WLAN" oder "Ethernet"
    ident::Clues clues; ident::Guess guess;      // Hinweise des Geräts und was daraus folgt
    qint64 first = 0, last = 0; QString parent; double speed = 0; bool relay = false; // laut Mesh-Übersicht der FRITZ!Box: hängt an, Tempo in Bit/s, ist selbst ein Zugangspunkt
    bool online = false, router = false, self = false, fresh = false; // fresh: neu und noch nicht angesehen
    QString label() const { return !alias.isEmpty() ? alias : !name.isEmpty() ? name : !vendor.isEmpty() ? vendor : ip; }
};
struct Seen { QString mac, ip, name, link; bool online = true; };
struct WanEntry { qint64 at = 0; QString ip, ip6, source; };
struct RouterInfo { QString model, firmware, status, link, ip, ip6, error; double down = 0, up = 0; /* Bit/s */ qint64 uptime = -1, online = -1; bool fritz = false, upnp = false, login = false; };

QString normalMac(const QString &t);              // "AA:BB:CC:DD:EE:FF" oder leer
bool randomMac(const QString &mac);               // vom Gerät ausgedacht, sagt nichts über den Hersteller
bool carrierNat(const QString &ip);               // vom Anbieter geteilte oder private Adresse
class Vendors { public: bool open(const QString &file); QString find(const QString &mac) const; private: QHash<QString, QString> m_v; };

/** Geräteliste je Netz (erkannt an der MAC des Routers). Ohne Netzzugriff, daher prüfbar. */
class Book {
public:
    static constexpr qint64 Settle = 15 * 60000;  // so lange gelten in einem unbekannten Netz alle Geräte als bekannt
    /** Liefert die Geräte, über die der Nutzer etwas erfahren sollte. full: vollständige Suche oder Liste des Routers. */
    std::vector<Device> merge(const QString &network, const std::vector<Seen> &now, qint64 at, const QString &source, bool full);
    std::vector<Device> list(const QString &network) const; Device *find(const QString &network, const QString &mac);
    void forget(const QString &network, const QString &mac); void looked(const QString &network);
    bool wan(const QString &ip, const QString &ip6, const QString &source, qint64 at); // true: Adresse hat sich geändert
    std::vector<WanEntry> addresses; std::function<QString(const QString &)> vendor;
    QJsonObject json() const; void load(const QJsonObject &o);
private:
    struct Net { qint64 first = 0; QSet<QString> sources; QMap<QString, Device> devices; }; QMap<QString, Net> m_nets;
};

// Antworten der Router
QHash<QString, QString> soapValues(const QByteArray &xml);
struct Service { QString type, control; }; std::vector<Service> services(const QByteArray &xml, QString *model = nullptr);
std::vector<Seen> hostList(const QByteArray &xml);
struct Hop { QString parent, link; double speed = 0; bool relay = false; QString cls, model, maker; bool byUser = false; }; QHash<QString, Hop> meshList(const QByteArray &json); // je MAC, wo das Gerät hängt
QByteArray soapBody(const QString &service, const QString &action, const QList<std::pair<QString, QString>> &args = {});
QByteArray whoamiQuery(quint16 id); QString whoamiAnswer(const QByteArray &d, quint16 id);

class Home : public QObject {
    Q_OBJECT
public:
    explicit Home(QObject *parent = nullptr);
    void start(const QString &dataDir, const QString &file); void stop(); void demo();
    void setLogin(const QString &user, const QString &pass, const QString &address = {}); // address leer: das Gateway
    void setLookup(bool on) { m_lookup = on; if (on) askWan(); }
    // adapter 0: der Adapter mit dem Weg ins Internet
    void watch(int adapter);                       // auch dieses Netz ablesen, solange es angezeigt wird
    bool isMain(int adapter) const { return !adapter || adapter == m_main || m_demo; }
    void search(int adapter = 0);                  // alle Adressen des eigenen Netzes kurz antippen
    bool searching() const { return m_searchLeft > 0; }
    void refresh();                                // Router jetzt fragen
    std::vector<Device> devices(int adapter = 0) const;
    void edit(const QString &mac, const QString &alias, const QString &symbol, const QString &category, int adapter = 0); void forget(const QString &mac, int adapter = 0); void looked(int adapter = 0);
    const RouterInfo &router() const { return m_info; } const std::vector<WanEntry> &addresses() const { return m_book.addresses; } void clearAddresses();
    QString gateway() const { return m_gateway; }
    int port = 49000;                              // TR-064 der FRITZ!Box; im Test ein anderer
signals:
    void changed();
    void appeared(const std::vector<home::Device> &d);
    void addressChanged(const QString &before, const QString &now);
private:
    void poll(); QString scan(int adapter, const QString &gateway, bool main); QString networkOf(int adapter) const { return isMain(adapter) ? m_network : adapter == m_watch ? m_watchNet : QString(); } void nextProbe(); void take(const std::vector<Seen> &s, const QString &source, bool full); void nameNext(); void save();
    void ask(const QUrl &u, const QByteArray &body, const QString &action, std::function<void(int, const QByteArray &)> done, bool login = false);
    void call(const QString &type, const QString &action, bool login, std::function<void(const QHash<QString, QString> &)> done); void describe(const QUrl &u, bool fritz); void discover(); void askRouter(); void askLogin(); void askWan(); void wan(const QString &ip, const QString &ip6, const QString &source);
    Book m_book; Vendors m_vendors; QString m_file, m_network, m_gateway, m_user, m_pass, m_address; RouterInfo m_info; QUrl m_base; std::vector<Service> m_services, m_igd; QUrl m_igdBase;
    QNetworkAccessManager m_net; QTimer m_poll, m_probe, m_ask, m_save; QUdpSocket m_udp, m_ssdp; ident::Scanner m_scan; QTimer m_scanTold; QHash<int, QString> m_own; int m_main = 0, m_watch = 0, m_searchIndex = 0; QString m_watchNet; QHash<QString, Hop> m_mesh; quint32 m_next = 0, m_lastIp = 0; int m_searchLeft = 0, m_index = 0; bool m_badLogin = false, m_asking = false; int m_login = 0; bool m_lookup = false, m_on = false, m_demo = false; int m_round = 0; QSet<QString> m_named;
};
}
