#include "identify.h"
#include "xmltext.h"
#include <QJsonArray>
#include <QNetworkInterface>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QRegularExpression>
#include <QXmlStreamReader>

namespace ident {
static QString clean(QString s) { s = s.simplified().left(80); s.remove(QRegularExpression("[\\x00-\\x1f\\x7f]")); return s; }
bool Clues::add(const Clues &o) { const Clues old = *this; for (const auto &s : o.services) if (services.size() < 60) services.insert(s); for (auto [a, b] : {std::pair{&model, &o.model}, {&maker, &o.maker}, {&friendly, &o.friendly}, {&host, &o.host}}) if (!b->isEmpty()) *a = *b; if (o.homekit) homekit = o.homekit; return !(*this == old); }
QJsonObject Clues::json() const { QStringList l(services.begin(), services.end()); l.sort(); return {{"services", QJsonArray::fromStringList(l)}, {"model", model}, {"maker", maker}, {"friendly", friendly}, {"host", host}, {"homekit", homekit}}; }
Clues Clues::from(const QJsonObject &o) { Clues c; for (const auto &v : o["services"].toArray()) c.services.insert(v.toString()); c.model = o["model"].toString(); c.maker = o["maker"].toString(); c.friendly = o["friendly"].toString(); c.host = o["host"].toString(); c.homekit = o["homekit"].toInt(); return c; }

struct Kind { const char *category, *symbol, *name; };
enum K { IPhone, IPad, Watch, Mac, Windows, Pi, Tv, Stream, Speaker, Console, Nas, Printer, Camera, Bell, Lamp, Plug, Hub, Thermo, Vacuum, Chip, Router, Repeater, NetGear, Phone, Tablet, Computer, Switch, Robot, Telephone, Lock, Shutter, Climate, Button, Screen, Count };
static const Kind kinds[Count] = {{"phone", "📱", "iPhone"}, {"phone", "📱", "iPad"}, {"other", "⌚", QT_TRANSLATE_NOOP("QObject", "Smartwatch")}, {"computer", "💻", "Mac"}, {"computer", "🖥️", QT_TRANSLATE_NOOP("QObject", "Windows-PC")}, {"computer", "🖥️", "Raspberry Pi"}, {"tv", "📺", QT_TRANSLATE_NOOP("QObject", "Fernseher")}, {"tv", "📺", QT_TRANSLATE_NOOP("QObject", "Streaming-Gerät")}, {"tv", "🔊", QT_TRANSLATE_NOOP("QObject", "Lautsprecher")}, {"game", "🎮", QT_TRANSLATE_NOOP("QObject", "Spielkonsole")}, {"storage", "💾", QT_TRANSLATE_NOOP("QObject", "Netzwerkspeicher")}, {"printer", "🖨️", QT_TRANSLATE_NOOP("QObject", "Drucker")}, {"camera", "📷", QT_TRANSLATE_NOOP("QObject", "Kamera")}, {"camera", "🚪", QT_TRANSLATE_NOOP("QObject", "Türklingel")}, {"smart", "💡", QT_TRANSLATE_NOOP("QObject", "Lampe")}, {"smart", "🔌", QT_TRANSLATE_NOOP("QObject", "Steckdose oder Schalter")}, {"smart", "🏠", QT_TRANSLATE_NOOP("QObject", "Smart-Home-Zentrale")}, {"smart", "🌡️", QT_TRANSLATE_NOOP("QObject", "Heizung oder Sensor")}, {"smart", "🤖", QT_TRANSLATE_NOOP("QObject", "Saugroboter")}, {"smart", "🔌", QT_TRANSLATE_NOOP("QObject", "Bastel- oder Smart-Home-Gerät")}, {"router", "🌐", QT_TRANSLATE_NOOP("QObject", "Router")}, {"router", "📡", QT_TRANSLATE_NOOP("QObject", "WLAN-Repeater")}, {"router", "📡", QT_TRANSLATE_NOOP("QObject", "Netzwerkgerät")}, {"phone", "📱", QT_TRANSLATE_NOOP("QObject", "Smartphone")}, {"phone", "📱", QT_TRANSLATE_NOOP("QObject", "Tablet")}, {"computer", "🖥️", QT_TRANSLATE_NOOP("QObject", "Computer")}, {"router", "📡", QT_TRANSLATE_NOOP("QObject", "Netzwerk-Switch")}, {"smart", "🤖", QT_TRANSLATE_NOOP("QObject", "Roboter")}, {"phone", "☎️", QT_TRANSLATE_NOOP("QObject", "Telefon")}, {"smart", "🔒", QT_TRANSLATE_NOOP("QObject", "Türschloss")}, {"smart", "🏠", QT_TRANSLATE_NOOP("QObject", "Rollladen")}, {"smart", "🌡️", QT_TRANSLATE_NOOP("QObject", "Klimagerät")}, {"smart", "🔌", QT_TRANSLATE_NOOP("QObject", "Taster")}, {"tv", "📺", QT_TRANSLATE_NOOP("QObject", "Bildschirm oder Fernseher")}};
/** Ein Typ gilt nur, wenn das Gerät ihn selbst meldet oder der Hersteller nichts anderes baut. Namen, die jeder vergeben kann, "passt meistens" und bloße Dienste wie AirPlay zählen nicht. */
struct Word { K kind; const char *re; };
// Modellbezeichnung laut Gerät
static const Word models[] = {{Repeater, "fritz!? ?(wlan )?repeater"}, {Router, "fritz!? ?box|^speedport|^easybox"}, {Stream, "^apple ?tv|^chromecast( |$)|^google tv streamer"}, {Speaker, "^audioaccessory\\d|homepod|^google (home|home mini|home max|nest mini)$|^nest (mini|audio)$|^sonos "}, {Tv, "\\bbravia\\b|^web ?os ?tv|^(ue|qe|gq|gu)\\d{2}[a-z]"}, {Console, "^xbox (one|360|series)|^playstation ?[3-5]|^ps[345]\\b|^nintendo switch|^steam ?deck"}, {Nas, "diskstation|rackstation|^(ds|rs)\\d{3,4}[a-z+]*$|^ts-\\d{3}|^readynas"}, {Hub, "hue bridge|^bsb00\\d|dirigera|tradfri gateway"}, {IPhone, "^iphone"}, {IPad, "^ipad"}, {Watch, "^watch\\d+,\\d"}, {Mac, "^(macbook|imac|macmini|macpro|mac\\d+,\\d)"}, {Printer, "laserjet|officejet|deskjet|\\bpixma\\b|ecotank|\\b(dcp|mfc|hl)-[a-z]?\\d{3}|ecosys [mp]\\d"}, {Vacuum, "^(roborock|dreame)\\.vacuum|^roomba"}, {Plug, "^shelly ?plug|fritz!? ?dect 2\\d\\d"}};
// Ab Werk vergebene Namen
static const Word names[] = {{IPhone, "^iphone(-\\d+)?$"}, {IPad, "^ipad(-\\d+)?$"}, {Windows, "^(desktop|laptop)-[A-Z0-9]{7,8}$"}, {Printer, "^br[wn][0-9A-F]{12}$|^npi[0-9A-F]{6}$|^epson[0-9A-F]{6}$"}};
static const Word vendors[] = {{Console, "^nintendo|^sony (interactive|computer) ent"}, {Speaker, "^sonos\\b"}, {Pi, "^raspberry pi"}};
struct Serv { K kind; const char *name; };
static const Serv servs[] = {{Hub, "_hue._tcp"}, {Hub, "_home-assistant._tcp"}, {Speaker, "_sonos._tcp"}, {Chip, "_esphomelib._tcp"}, {Lamp, "_wled._tcp"}, {Camera, "_axis-video._tcp"}, {Nas, "_readynas._tcp"}, {Nas, "_qdiscover._tcp"}, {Router, "upnp:InternetGatewayDevice"}, {NetGear, "upnp:WLANAccessPointDevice"}, {Printer, "upnp:Printer"}, {Camera, "upnp:DigitalSecurityCamera"}};
// Danach wird nur gefragt, weil die Antwort oft das Modell nennt
static const char *const asks[] = {"_ipp._tcp", "_ipps._tcp", "_pdl-datastream._tcp", "_printer._tcp", "_googlecast._tcp", "_androidtvremote2._tcp", "_amzn-wplay._tcp", "_mediaremotetv._tcp", "_raop._tcp", "_airplay._tcp", "_spotify-connect._tcp", "_hap._tcp", "_matter._tcp", "_miio._udp", "_shelly._tcp", "_arduino._tcp", "_rtsp._tcp", "_adisk._tcp", "_apple-mobdev2._tcp", "_workstation._tcp", "_smb._tcp"};

Guess guess(const Clues &c, const QString &name, const QString &vendor)
{
    const auto first = [](const QString &t, const auto &list) { if (!t.isEmpty()) for (const auto &w : list) if (t.contains(QRegularExpression(QString::fromUtf8(w.re), QRegularExpression::CaseInsensitiveOption))) return w.kind; return Count; }; K k = first(c.model, models); bool clash = false;
    if (k == Count) { static const QHash<int, K> hk{{2, Hub}, {5, Lamp}, {7, Plug}, {8, Plug}, {9, Thermo}, {10, Thermo}, {15, Plug}, {16, Repeater}, {17, Camera}, {18, Bell}, {20, Thermo}, {21, Thermo}, {24, Stream}, {26, Speaker}, {31, Tv}, {33, Router}}; const auto say = [&](K x) { if (x == Count) return; if (k == Count) k = x; else if (k != x) clash = true; }; say(hk.value(c.homekit, Count)); for (const auto &s : servs) if (c.services.contains(s.name)) say(s.kind); } // HomeKit-Geräte nennen ihre Art als Nummer
    if (k == Count) { const K a = first(c.host, names), b = first(name, names); k = a == Count ? b : a; clash = a != Count && b != Count && a != b; } if (k == Count) k = first(vendor, vendors);
    Guess g; g.model = c.model; if (k == Count || clash) return g; const auto &x = kinds[k]; g.category = x.category; g.symbol = QString::fromUtf8(x.symbol); g.kind = QObject::tr(x.name); return g; // widersprüchlich heißt unbekannt
}

/** Geräteklasse der FRITZ!Box, Namen laut Mesh-Topology-Schema 8.7 von AVM. */
Guess fromBox(const QString &cls, bool byUser)
{
    static const QHash<QString, K> m{{"COMPUTER", Computer}, {"STORAGE", Nas}, {"SMARTPHONE", Phone}, {"TABLET", Tablet}, {"GAMING_DEVICE", Console}, {"SET_TOP_BOX", Stream}, {"PRINTER", Printer}, {"NETWORK_SWITCH", Switch}, {"SPEAKER", Speaker}, {"ROBOT", Robot}, {"PHONE", Telephone}, {"IP_PHONE", Telephone}, {"CIRCUIT_BOARD", Chip}, {"CAMERA", Camera}, {"DOOR_LOCK", Lock}, {"DOOR_BELL", Bell}, {"SHUTTER", Shutter}, {"AIR_CONDITIONER", Climate}, {"LAMP", Lamp}, {"THERMOSTAT", Thermo}, {"BUTTON", Button}, {"SOCKET", Plug}, {"SENSOR", Thermo}, {"MONITOR", Screen}, {"SMART_WATCH", Watch}, {"ROUTER", Router}}; Guess g; const K k = m.value(cls, Count); if (k == Count) return g; g.category = kinds[k].category; g.symbol = QString::fromUtf8(kinds[k].symbol); g.kind = QObject::tr(kinds[k].name); g.box = true; g.user = byUser; return g;
}

// ---- Bonjour
QByteArray mdnsQuery(const QStringList &names)
{
    QByteArray q("\0\0\0\0\0\0\0\0\0\0\0\0", 12); q[4] = char(names.size() >> 8); q[5] = char(names.size()); for (const QString &n : names) { for (const QString &l : n.split('.')) { const QByteArray b = l.toUtf8().left(63); q += char(b.size()); q += b; } q += QByteArray("\0\0\x0c\x80\x01", 5); } return q; // Antwort bitte direkt an uns
}
static QStringList readName(const QByteArray &d, qsizetype &p)
{
    QStringList r; qsizetype o = p; bool jumped = false; int guard = 0; while (o < d.size() && ++guard < 64) { const int n = quint8(d[o]); if (!n) { if (!jumped) p = o + 1; return r; } if (n >= 0xc0) { if (o + 1 >= d.size()) break; const qsizetype to = (n & 0x3f) << 8 | quint8(d[o + 1]); if (!jumped) p = o + 2; jumped = true; if (to >= o) break; o = to; continue; } if (n > 63 || o + 1 + n > d.size()) break; r << QString::fromUtf8(d.mid(o + 1, n)); o += n + 1; } if (!jumped) p = d.size(); return r;
}
bool readMdns(const QByteArray &d, Clues *c, QStringList *types)
{
    if (d.size() < 12 || !(quint8(d[2]) & 0x80)) return false; const auto u16 = [&](qsizetype o) { return o + 1 < d.size() ? quint8(d[o]) << 8 | quint8(d[o + 1]) : 0; }; qsizetype p = 12; for (int i = u16(4); i > 0 && p < d.size(); --i) { readName(d, p); p += 4; } int n = u16(6) + u16(8) + u16(10); bool any = false; const auto type = [](const QStringList &l) { for (qsizetype i = 0; i + 1 < l.size(); ++i) if (l[i].startsWith('_') && (l[i + 1] == "_tcp" || l[i + 1] == "_udp")) return (l[i] + '.' + l[i + 1]).toLower(); return QString(); };
    while (n-- > 0 && p < d.size()) {
        const QStringList name = readName(d, p); const int t = u16(p); const qsizetype len = u16(p + 8), at = p + 10; if (at + len > d.size()) break; p = at; const QString s = type(name); any = true;
        if (t == 12) { qsizetype q = at; const QStringList to = readName(d, q); if (name.size() > 1 && name[0] == "_services") { if (const QString x = type(to); !x.isEmpty() && types) *types << x; } else if (!s.isEmpty()) c->services.insert(s); }
        else if (t == 33 && len > 6) { if (!s.isEmpty()) c->services.insert(s); qsizetype q = at + 6; const auto h = readName(d, q); if (!h.isEmpty()) c->host = clean(h[0]); }
        else if (t == 16) { if (!s.isEmpty() && s != "_device-info._tcp") c->services.insert(s); QHash<QString, QString> v; for (qsizetype o = at; o < at + len;) { const int k = quint8(d[o]); if (o + 1 + k > at + len) break; const QByteArray e = d.mid(o + 1, k); o += k + 1; if (const auto eq = e.indexOf('='); eq > 0) v[QString::fromLatin1(e.left(eq)).toLower()] = clean(QString::fromUtf8(e.mid(eq + 1))); }
            for (const char *k : {"model", "am", "md", "ty", "usb_mdl"}) if (!v.value(k).isEmpty() && !(QString(k) == "md" && s == "_raop._tcp")) { c->model = v[k]; break; } for (const char *k : {"manufacturer", "usb_mfg", "vendor"}) if (!v.value(k).isEmpty()) c->maker = v[k]; if (s == "_googlecast._tcp" && !v.value("fn").isEmpty()) c->friendly = v["fn"]; if (s == "_hap._tcp") c->homekit = v.value("ci").toInt(); }
        p = at + len; }
    return any;
}
// ---- UPnP und NetBIOS
void readDescription(const QByteArray &xml, Clues *c)
{
    QXmlStreamReader x(xml); bool first = true; while (!x.atEnd()) { if (x.readNext() != QXmlStreamReader::StartElement) continue; const auto n = x.name(); if (n == u"deviceType") { const QString t = xmltext::shallow(x).section(':', -2, -2); if (!t.isEmpty()) c->services.insert("upnp:" + t); } else if (first && n == u"friendlyName") c->friendly = clean(xmltext::shallow(x)); else if (first && n == u"manufacturer") c->maker = clean(xmltext::shallow(x)); else if (first && n == u"modelName") c->model = clean(xmltext::shallow(x)); else if (n == u"deviceList") first = false; } if (x.hasError()) *c = {};
}
QByteArray netbiosQuery(quint16 id) { QByteArray q; q += char(id >> 8); q += char(id); q += QByteArray("\0\0\0\x01\0\0\0\0\0\0\x20" "CK", 13); q += QByteArray(30, 'A'); q += QByteArray("\0\0\x21\0\x01", 5); return q; }
QString readNetbios(const QByteArray &d)
{
    if (d.size() < 57 || !(quint8(d[2]) & 0x80)) return {}; const int n = quint8(d[56]); for (int i = 0; i < n && 57 + i * 18 + 18 <= d.size(); ++i) { const QByteArray e = d.mid(57 + i * 18, 18); if (!e[15] && !(quint8(e[16]) & 0x80)) return clean(QString::fromLatin1(e.left(15))); } return {}; // erster eigener Name, keine Gruppe
}

Scanner::Scanner(QObject *p) : QObject(p)
{
    m_net.setProxy(QNetworkProxy::NoProxy); m_net.setRedirectPolicy(QNetworkRequest::ManualRedirectPolicy); for (auto *s : {&m_mdns, &m_ssdp, &m_nb}) s->setProxy(QNetworkProxy::NoProxy); m_end.setSingleShot(true); connect(&m_end, &QTimer::timeout, this, [this] { for (auto *s : {&m_mdns, &m_ssdp, &m_nb}) s->close(); });
    const auto each = [this](QUdpSocket &s, auto fn) { connect(&s, &QUdpSocket::readyRead, this, [this, &s, fn] { while (s.hasPendingDatagrams()) { QByteArray d(int(s.pendingDatagramSize()), 0); QHostAddress from; s.readDatagram(d.data(), d.size(), &from); const QString ip = Ip::parse(from.toString()).str(); if (scopeOf(Ip::parse(ip)) == Scope::Lan) fn(ip, d); } }); };
    each(m_mdns, [this](const QString &ip, const QByteArray &d) { Clues c; QStringList t; if (!readMdns(d, &c, &t)) return; if (!c.empty()) emit found(ip, c); QStringList more; for (const auto &x : t) if (!m_asked.contains(x) && m_asked.size() < 120) more << x; more.removeDuplicates(); if (!more.isEmpty()) ask(more); });
    each(m_ssdp, [this](const QString &ip, const QByteArray &d) { static const QRegularExpression loc("^location:\\s*(\\S+)", QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption); const QString t = QString::fromLatin1(d); if (t.contains("dial-multiscreen-org:service:dial")) { Clues c; c.services.insert("upnp:dial"); emit found(ip, c); } const QUrl u(loc.match(t).captured(1)); if (u.scheme() == "http" && Ip::parse(u.host()).str() == ip) describe(ip, u); });
    each(m_nb, [this](const QString &ip, const QByteArray &d) { if (const QString n = readNetbios(d); !n.isEmpty()) { Clues c; c.host = n; c.services.insert("netbios"); emit found(ip, c); } });
}
void Scanner::ask(const QStringList &names) { for (qsizetype i = 0; i < names.size(); i += 12) { QStringList q; for (const auto &n : names.mid(i, 12)) { m_asked.insert(n); q << n + ".local"; } m_mdns.writeDatagram(mdnsQuery(q), QHostAddress("224.0.0.251"), 5353); } }
void Scanner::describe(const QString &ip, const QUrl &u) // nur beim Gerät selbst nachfragen
{
    if (m_urls.contains(u.toString()) || ++m_perIp[ip] > 4) return; m_urls.insert(u.toString()); QNetworkRequest q(u); q.setAttribute(QNetworkRequest::Http2AllowedAttribute, false); q.setTransferTimeout(4000); q.setHeader(QNetworkRequest::UserAgentHeader, "NetMonitor"); auto *r = m_net.get(q); connect(r, &QNetworkReply::readyRead, r, [r] { if (r->bytesAvailable() > 1 << 19) r->abort(); }); connect(r, &QNetworkReply::finished, this, [this, r, ip] { r->deleteLater(); if (r->error()) return; Clues c; readDescription(r->readAll(), &c); if (!c.empty()) emit found(ip, c); });
}
void Scanner::scan(const QString &own, const QStringList &devices)
{
    const QHostAddress me(own); if (me.isNull()) return; for (auto *s : {&m_mdns, &m_ssdp, &m_nb}) { s->close(); s->bind(me, 0); s->setSocketOption(QAbstractSocket::MulticastTtlOption, 2); } for (const auto &i : QNetworkInterface::allInterfaces()) for (const auto &a : i.addressEntries()) if (a.ip() == me) { m_mdns.setMulticastInterface(i); m_ssdp.setMulticastInterface(i); }
    m_asked.clear(); m_urls.clear(); m_perIp.clear(); QStringList names{"_services._dns-sd._udp", "_device-info._tcp"}; for (const auto &s : servs) if (*s.name == '_') names << s.name; for (const char *n : asks) names << n; ask(names);
    for (const char *st : {"ssdp:all", "upnp:rootdevice", "urn:dial-multiscreen-org:service:dial:1"}) m_ssdp.writeDatagram("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: " + QByteArray(st) + "\r\n\r\n", QHostAddress("239.255.255.250"), 1900);
    quint16 id = 1; for (const auto &d : devices) if (d != own) m_nb.writeDatagram(netbiosQuery(id++), QHostAddress(d), 137); m_end.start(8000);
}
}
