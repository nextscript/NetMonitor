#pragma once
#include "shaper.h"
#include <QJsonObject>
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
    bool same(const FwRule &o) const { return path.compare(o.path, Qt::CaseInsensitive) == 0 && ip == o.ip && port == o.port && dir == o.dir && allow == o.allow && lport == o.lport && lportTo == o.lportTo && proto == o.proto && lanOnly == o.lanOnly; }
    /** Sperrt diese Regel die Verbindung? Freigaben sperren nie. */
    bool matches(const QString &exePath, const QString &addr, const QString &name, int rport, bool outgoing, int ownPort = 0, int protocol = 6) const;
    static bool parsePorts(const QString &text, int &from, int &to);
};
struct ProxyDef { QString name, type = "socks5", host, user, pass; int port = 1080; };
/** Umleitungsregel; Ziel: "direct", "block" oder Name eines Proxys. */
struct RouteRule { QString exe, domain, target = "direct"; bool enabled = true; bool matches(const QString &e, const QString &h) const; };

struct Config {
    // Einstellungen
    QString language; // leer = wie Windows
    bool closeToTray = true, startMinimized = true, notifyNew = true;
    QString adapter; QByteArray geometry;
    bool widget = true, widgetPlaced = false; int widgetX = 0, widgetY = 0;
    bool monitor = true, notifyOutage = true; QJsonObject tcpOriginal, stability, dnsTest; // Leitung überwachen; TCP-Werte vor der ersten Änderung
    shape::Settings shape; QMap<QString, shape::Band> bands; // Schlüssel: Programmpfad, klein geschrieben
    // Firewall
    bool blockInbound = false; std::vector<FwRule> rules;
    bool ask = true, learned = false;      // neue Programme brauchen eine Erlaubnis
    QSet<QString> allowedOut, allowedIn;   // Programmpfade, klein geschrieben
    QSet<QString> known;
    // Umleitung
    bool routing = false; QString defaultTarget = "direct"; std::vector<ProxyDef> proxies; std::vector<RouteRule> routes;
    QJsonObject savedProxy; // Windows-Proxy vor dem Einschalten

    enum Permission { Ask, Allowed, Blocked };
    static QString key(const QString &path);
    Permission permission(const QString &path, bool inbound) const;
    void setPermission(const QString &path, bool inbound, Permission p);

    static QString file();
    void load(const QString &path = file());
    bool save(const QString &path = file()) const;
    const ProxyDef *proxy(const QString &name) const;
    QString routeFor(const QString &exe, const QString &host) const;
};
