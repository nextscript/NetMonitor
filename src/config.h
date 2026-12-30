#pragma once
#include "twin.h"
#include "geofence.h"
#include "threatguard.h"
#include "shaper.h"
#include "quota.h"
#include "store.h"
#include <QJsonObject>
#include <QDir>
#include <QMap>
#include <QSet>
#include <QString>
#include <vector>

/** Firewall-Regel. Leere Felder bedeuten "beliebig". */
struct FwRule {
    QString path;  // vollständiger Pfad der EXE
    QString ip;    // eine Adresse
    QString host;  // nur zur Anzeige und für umgeleitete Verbindungen
    int port = 0;  // Port der Gegenstelle
    int dir = 0;   // 0 beide, 1 ausgehend, 2 eingehend
    bool pause = false, enabled = true;
    qint64 until = 0; // Regel endet von selbst (ms seit 1970), 0 = dauerhaft
    bool allow = false;        // Freigabe statt Sperre
    int lport = 0, lportTo = 0; // eigener Port oder Bereich
    int proto = 0;             // 0 TCP und UDP, 6 TCP, 17 UDP
    bool lanOnly = false;      // Gegenstelle muss im Heimnetz sein
    bool usable() const { return allow ? lport > 0 : !path.isEmpty() || !ip.isEmpty() || lport > 0; }
    QString program() const;
    bool same(const FwRule &o) const { return QDir::toNativeSeparators(path).compare(QDir::toNativeSeparators(o.path), Qt::CaseInsensitive) == 0 && ip == o.ip && port == o.port && dir == o.dir && allow == o.allow && lport == o.lport && lportTo == o.lportTo && proto == o.proto && lanOnly == o.lanOnly; }
    /** Sperrt diese Regel die Verbindung? Freigaben sperren nie. */
    bool matches(const QString &exePath, const QString &addr, const QString &name, int rport, bool outgoing, int ownPort = 0, int protocol = 6) const;
    static bool parsePorts(const QString &text, int &from, int &to);
};
struct ProxyDef { QString name, type = "socks5", host, user, pass; int port = 1080; };
/** Umleitungsregel; Ziel: "direct", "block" oder Name eines Proxys. */
struct RouteRule { QString exe, domain, target = "direct"; bool enabled = true; bool matches(const QString &e, const QString &h) const; };

/** Programme, deren Datei fehlt. Erst nach zwei Minuten gelten sie als gelöscht, denn beim Aktualisieren fehlt eine EXE kurz. */
class GoneList {
public:
    static constexpr qint64 Wait = 120000; QSet<QString> due(const QSet<QString> &absent, qint64 now);
private:
    QHash<QString, qint64> m_since;
};

struct Config {
    // Einstellungen
    QString language; // leer = wie Windows
    bool closeToTray = true, startMinimized = true, notifyNew = true, updates = true, contacts = true; double burstLeast = 0; fence::Settings fence; threat::Settings threat;
    QString adapter; QByteArray geometry;
    bool widget = true, widgetPlaced = false; int widgetX = 0, widgetY = 0; bool dnsWidget = false, dnsWidgetPlaced = false; int dnsWidgetX = 0, dnsWidgetY = 0; QJsonObject view; // was in den Ansichten eingestellt ist, siehe keep.h
    bool monitor = true, notifyOutage = true, notifyDevice = true, wanLookup = false; QString fritzUser, fritzPass, fritzHost, fritzTrust; QJsonObject tcpOriginal, stability, dnsTest, shortEvents; // Leitung überwachen; TCP-Werte vor der ersten Änderung
    shape::Settings shape; QMap<QString, shape::Band> bands; // Schlüssel: Programmpfad, klein geschrieben
    bool gaming = false, streaming = false; double reserve = 1e6; QMap<QString, bool> games; // Upload in Byte/s fürs Streamen; games: von Hand festgelegt, ob Spiel oder nicht
    // Firewall
    bool blockInbound = false; std::vector<FwRule> rules;
    bool ask = true, learned = false;      // neue Programme brauchen eine Erlaubnis
    QSet<QString> allowedOut, allowedIn;   // Programmpfade, klein geschrieben
    QHash<QString, twin::Id> twins;        // woran erlaubte Programme an einem anderen Ort zu erkennen sind; Schlüssel wie oben
    QSet<QString> apart;                   // hier hat der Nutzer anders entschieden: keine Erlaubnis von einem Zwilling
    bool inherits(const QString &path, bool inbound, const twin::Id &id) const; bool mayInherit(const QString &path, bool inbound, const twin::Id &glance) const; bool learnTwins(const QHash<QString, twin::Id> &read); // true: etwas ist neu
    QSet<QString> known;
    QMap<QString, DataLimit> limits; QJsonObject quotaState; // Schlüssel: Programmname, klein geschrieben
    QJsonObject firewallJson() const; void setFirewallJson(const QJsonObject &o, bool add = false); // für Sicherungen; add: Vorhandenes behalten
    // Umleitung
    bool routing = false, catchAll = false; /* auch ohne Windows-Proxy umleiten */ QString defaultTarget = "direct"; std::vector<ProxyDef> proxies; std::vector<RouteRule> routes;
    QJsonObject m_other;    // Felder, die diese Fassung nicht kennt
    QJsonObject savedProxy; // Windows-Proxy vor dem Einschalten

    enum Permission { Ask, Allowed, Blocked };
    static QString key(const QString &path);
    static QString pattern(const QString &path); // Programm in einem Temp-Ordner mit wechselnder Nummer: Pfad mit * statt der Nummer, sonst leer. Steht wie ein Pfad in den Listen
    Permission permission(const QString &path, bool inbound) const;
    void setPermission(const QString &path, bool inbound, Permission p);
    bool moveProgramPath(const QString &oldPath, const QString &newPath);

    QStringList programs() const; int forget(const QSet<QString> &keys); // alle Pfade mit Regel oder Erlaubnis; forget: gibt die Zahl gelöschter Regeln zurück

    static QString file();
    store::State load(const QString &path = file(), QString *error = nullptr); void load(const QJsonObject &o);
    bool save(const QString &path = file(), QString *error = nullptr) const; QJsonObject json() const;
    static QCborMap pack(const QJsonObject &o); static QJsonObject unpack(const QCborMap &m); // Form in der Datei, Schlüssel und Fensterlage als Bytes
    const ProxyDef *proxy(const QString &name) const;
    QString routeFor(const QString &exe, const QString &host) const;
    bool namesMatter(const QString &exe) const; // hängt das Ziel dieses Programms vom Namen der Gegenstelle ab?
    bool mayRoute(const QString &exe) const; // kann irgendein Ziel dieses Programms etwas anderes als "direkt" ergeben?
};
