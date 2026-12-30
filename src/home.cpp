#include <winsock2.h>
#include <ws2ipdef.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include "home.h"
#include "store.h"
#include "line.h"
#include "xmltext.h"
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHostInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QNetworkProxy>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QXmlStreamReader>

namespace home {
static qint64 now() { return QDateTime::currentMSecsSinceEpoch(); }

QString normalMac(const QString &t)
{
    QString h; for (const QChar c : t.toUpper()) { if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')) h += c; else if (c != ':' && c != '-') return {}; }
    if (h.size() != 12) return {}; for (int i = 10; i > 0; i -= 2) h.insert(i, ':'); return h;
}
bool randomMac(const QString &mac) { return mac.left(2).toInt(nullptr, 16) & 2; }
bool carrierNat(const QString &t) { const Ip ip = Ip::parse(t); return !ip.isNull() && !ip.v6 && ((ip.b[0] == 100 && (ip.b[1] & 0xc0) == 64) || ip.b[0] == 10 || (ip.b[0] == 172 && (ip.b[1] & 0xf0) == 16) || (ip.b[0] == 192 && ip.b[1] == 168)); }

bool Vendors::open(const QString &file)
{
    QFile f(file); if (!f.open(QIODevice::ReadOnly)) return false; m_v.reserve(45000);
    while (!f.atEnd()) { const QByteArray l = f.readLine().trimmed(); if (const auto t = l.indexOf('\t'); t > 0) m_v[QString::fromLatin1(l.left(t))] = QString::fromUtf8(l.mid(t + 1)); } return true;
}
QString Vendors::find(const QString &mac) const { if (randomMac(mac)) return {}; const QString h = QString(mac).remove(':'); if (const auto i = m_v.find(h.left(9)); i != m_v.end()) return *i; const QString r = m_v.value(h.left(6)); return r.startsWith("IEEE Registration") ? QString() : r; } // dann ist der Block weiter aufgeteilt, der Hersteller bleibt unbekannt

// ---- Geräteliste
std::vector<Device> Book::merge(const QString &network, const std::vector<Seen> &seen, qint64 at, const QString &source, bool full)
{
    std::vector<Device> news; if (network.isEmpty()) return news; const bool known = m_nets.contains(network); Net &n = m_nets[network]; if (!known) n.first = at;
    // Die erste vollständige Liste jeder Quelle zeigt vor allem Geräte, die schon lange da sind.
    const bool quiet = at - n.first < Settle || (full && !n.sources.contains(source)); if (full) n.sources.insert(source);
    for (const auto &s : seen) {
        const QString mac = normalMac(s.mac); if (mac.isEmpty() || mac == "00:00:00:00:00:00" || (mac.left(2).toInt(nullptr, 16) & 1)) continue; // Sammeladressen
        const bool isNew = !n.devices.contains(mac); if (isNew && !s.online && s.ip.isEmpty() && s.name.isEmpty()) continue; Device &d = n.devices[mac];
        if (isNew) { d.mac = mac; d.first = at; d.fresh = !quiet && s.online; }
        if (!s.ip.isEmpty() && (s.online || d.ip.isEmpty())) d.ip = s.ip; if (!s.name.isEmpty()) d.name = s.name; if (!s.link.isEmpty()) d.link = s.link; if (d.vendor.isEmpty() && vendor) d.vendor = vendor(mac); if (s.online) d.last = at;
        if (isNew && d.fresh) news.push_back(d);
    }
    return news;
}
std::vector<Device> Book::list(const QString &network) const { std::vector<Device> r; if (const auto i = m_nets.find(network); i != m_nets.end()) for (const auto &d : i->devices) r.push_back(d); return r; }
Device *Book::find(const QString &network, const QString &mac) { const auto i = m_nets.find(network); if (i == m_nets.end()) return nullptr; const auto d = i->devices.find(mac); return d == i->devices.end() ? nullptr : &*d; }
void Book::forget(const QString &network, const QString &mac) { if (const auto i = m_nets.find(network); i != m_nets.end()) i->devices.remove(mac); }
void Book::looked(const QString &network) { if (const auto i = m_nets.find(network); i != m_nets.end()) for (auto &d : i->devices) d.fresh = false; }
bool Book::wan(const QString &ip, const QString &ip6, const QString &source, qint64 at)
{
    if (ip.isEmpty() && ip6.isEmpty()) return false; const QString before = addresses.empty() ? QString() : addresses.back().ip, before6 = addresses.empty() ? QString() : addresses.back().ip6;
    if (!addresses.empty() && (ip.isEmpty() || ip == before) && (ip6.isEmpty() || ip6 == before6)) return false;
    addresses.push_back({at, ip.isEmpty() ? before : ip, ip6.isEmpty() ? before6 : ip6, source}); if (addresses.size() > 500) addresses.erase(addresses.begin()); return !before.isEmpty() && !ip.isEmpty() && ip != before;
}
QJsonObject Book::json() const
{
    QJsonObject nets; for (auto i = m_nets.begin(); i != m_nets.end(); ++i) {
        QJsonArray a; for (const auto &d : i->devices) a << QJsonObject{{"mac", d.mac}, {"ip", d.ip}, {"name", d.name}, {"alias", d.alias}, {"symbol", d.symbol}, {"category", d.category}, {"link", d.link}, {"first", double(d.first)}, {"last", double(d.last)}, {"fresh", d.fresh}, {"clues", d.clues.empty() ? QJsonValue() : QJsonValue(d.clues.json())}};
        nets[i.key()] = QJsonObject{{"first", double(i->first)}, {"sources", QJsonArray::fromStringList(QStringList(i->sources.begin(), i->sources.end()))}, {"devices", a}}; }
    QJsonArray w; for (const auto &x : addresses) w << QJsonObject{{"at", double(x.at)}, {"ip", x.ip}, {"ip6", x.ip6}, {"source", x.source}}; return {{"networks", nets}, {"addresses", w}};
}
void Book::load(const QJsonObject &o)
{
    m_nets.clear(); addresses.clear(); const auto nets = o["networks"].toObject();
    for (auto i = nets.begin(); i != nets.end(); ++i) { const auto x = i->toObject(); Net n; n.first = qint64(x["first"].toDouble()); for (const auto &s : x["sources"].toArray()) n.sources.insert(s.toString());
        for (const auto &v : x["devices"].toArray()) { const auto d = v.toObject(); Device e; e.mac = normalMac(d["mac"].toString()); if (e.mac.isEmpty()) continue; e.ip = d["ip"].toString(); e.name = d["name"].toString(); e.alias = d["alias"].toString(); e.symbol = d["symbol"].toString(); e.category = d["category"].toString(); e.link = d["link"].toString(); e.first = qint64(d["first"].toDouble()); e.last = qint64(d["last"].toDouble()); e.fresh = d["fresh"].toBool(); e.clues = ident::Clues::from(d["clues"].toObject()); if (vendor) e.vendor = vendor(e.mac); n.devices[e.mac] = e; }
        m_nets[i.key()] = n; }
    for (const auto &v : o["addresses"].toArray()) { const auto x = v.toObject(); addresses.push_back({qint64(x["at"].toDouble()), x["ip"].toString(), x["ip6"].toString(), x["source"].toString()}); }
}

// ---- Antworten der Router
QHash<QString, QString> soapValues(const QByteArray &xml)
{
    QHash<QString, QString> r; QXmlStreamReader x(xml); QString name, text; int depth = 0;
    while (!x.atEnd()) {
        switch (x.readNext()) {
        case QXmlStreamReader::StartElement:
            if (++depth > 64) { x.raiseError("XML nesting limit"); break; }
            name = x.name().toString(); text.clear(); break;
        case QXmlStreamReader::Characters:
            if (text.size() + x.text().size() > 1 << 16) x.raiseError("XML text limit");
            else text += x.text();
            break;
        case QXmlStreamReader::EndElement:
            if (x.name() == name) { r[name] = text.trimmed(); name.clear(); }
            --depth; break;
        default: break;
        }
    }
    return x.hasError() ? QHash<QString, QString>{} : r;
}
std::vector<Seen> hostList(const QByteArray &xml)
{
    std::vector<Seen> r; QXmlStreamReader x(xml); QHash<QString, QString> v; while (!x.atEnd()) { const auto t = x.readNext(); if (t == QXmlStreamReader::StartElement) { const QString n = x.name().toString(); if (n == "Item") v.clear(); else if (n != "List") v[n] = xmltext::shallow(x); }
        else if (t == QXmlStreamReader::EndElement && x.name() == u"Item") { const QString nice = v.value("X_AVM-DE_FriendlyName"), i = v.value("InterfaceType"); if (!normalMac(v.value("MACAddress")).isEmpty()) r.push_back({v["MACAddress"], v.value("IPAddress"), nice.isEmpty() ? v.value("HostName") : nice, i == "802.11" ? QString("WLAN") : i == "Ethernet" ? QString("LAN") : i, v.value("Active") == "1"}); } } return x.hasError() ? std::vector<Seen>{} : r;
}
/** Die FRITZ!Box nennt Knoten und ihre Verbindungen; vom Master aus ergibt sich, wer an wem hängt. */
QHash<QString, Hop> meshList(const QByteArray &json)
{
    struct Node { QStringList macs; bool relay = false; QString cls, model, maker; bool byUser = false; }; struct Edge { QString a, b, type; double speed; }; QHash<QString, Node> nodes; std::vector<Edge> edges; QSet<QString> links; QString master; QHash<QString, Hop> r;
    for (const auto &v : QJsonDocument::fromJson(json).object()["nodes"].toArray()) { const auto o = v.toObject(); const QString id = o["uid"].toString(), role = o["mesh_role"].toString(); if (id.isEmpty()) continue; Node n; n.macs << normalMac(o["device_mac_address"].toString()); n.relay = role == "slave"; n.model = o["device_model"].toString().left(80); n.maker = o["device_manufacturer"].toString().left(80); n.cls = o["device_class_user"].toString(); n.byUser = !n.cls.isEmpty() && n.cls != "GENERIC"; if (!n.byUser) n.cls = o["device_class"].toString(); if (role == "master") master = id;
        for (const auto &w : o["node_interfaces"].toArray()) { const auto i = w.toObject(); n.macs << normalMac(i["mac_address"].toString()); for (const auto &y : i["node_links"].toArray()) { const auto l = y.toObject(); if (l["state"].toString() != "CONNECTED" || links.contains(l["uid"].toString())) continue; links.insert(l["uid"].toString()); edges.push_back({l["node_1_uid"].toString(), l["node_2_uid"].toString(), l["type"].toString(), 1000 * std::max(l["cur_data_rate_rx"].toDouble(), l["cur_data_rate_tx"].toDouble())}); } }
        n.macs.removeAll(QString()); n.macs.removeDuplicates(); nodes[id] = n; }
    if (master.isEmpty() || nodes[master].macs.isEmpty()) return r; QSet<QString> done{master}; QStringList todo{master};
    while (!todo.isEmpty()) { const QString at = todo.takeFirst(); for (const auto &e : edges) { const QString to = e.a == at ? e.b : e.b == at ? e.a : QString(); if (to.isEmpty() || done.contains(to) || !nodes.contains(to) || nodes[at].macs.isEmpty()) continue; done.insert(to); todo << to; for (const auto &m : nodes[to].macs) r[m] = {nodes[at].macs.first(), e.type == "WLAN" ? "WLAN" : "LAN", e.speed, nodes[to].relay}; } }
    for (auto i = nodes.begin(); i != nodes.end(); ++i) if (i.key() != master && !(i->cls + i->model + i->maker).isEmpty()) for (const auto &m : i->macs) { auto &h = r[m]; h.cls = i->cls; h.model = i->model; h.maker = i->maker; h.byUser = i->byUser; } // auch gerade abwesende Geräte
    return r;
}
QByteArray soapBody(const QString &service, const QString &action, const QList<std::pair<QString, QString>> &args)
{
    QString a; for (const auto &[k, v] : args) a += "<" + k + ">" + v.toHtmlEscaped() + "</" + k + ">";
    return QStringLiteral("<?xml version=\"1.0\" encoding=\"utf-8\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:%1 xmlns:u=\"%2\">%3</u:%1></s:Body></s:Envelope>").arg(action, service, a).toUtf8();
}
/** Cloudflare nennt auf diese DNS-Frage die Adresse, von der sie kommt. */
QByteArray whoamiQuery(quint16 id) { QByteArray q; q += char(id >> 8); q += char(id); q += QByteArray("\x01\x00\x00\x01\0\0\0\0\0\0", 10); q += "\x06whoami\x0a" "cloudflare"; q += QByteArray("\0\x00\x10\x00\x03", 5); return q; }
QString whoamiAnswer(const QByteArray &d, quint16 id)
{
    const auto at = [&](qsizetype i) { return i < d.size() ? quint8(d[i]) : 0; }; if (d.size() < 12 || (at(0) << 8 | at(1)) != id || !(at(2) & 0x80) || (at(3) & 15) || !(at(6) << 8 | at(7))) return {};
    qsizetype p = 12; const auto name = [&] { while (p < d.size()) { const int n = at(p); if (n >= 0xc0) { p += 2; return; } p += n + 1; if (!n) return; } }; name(); p += 4; name(); if ((at(p) << 8 | at(p + 1)) != 16) return {}; p += 10; const Ip ip = Ip::parse(QString::fromLatin1(d.mid(p + 1, at(p)))); return ip.isNull() ? QString() : ip.str();
}

// ---- Netz
Home::Home(QObject *parent) : QObject(parent)
{
    m_udp.setProxy(QNetworkProxy::NoProxy); m_book.vendor = [this](const QString &m) { return m_vendors.find(m); };
    connect(&m_link, &RouterLink::changed, this, &Home::changed); connect(&m_link, &RouterLink::trusted, this, &Home::trusted); connect(&m_link, &RouterLink::noAddress, this, &Home::askWan);
    connect(&m_link, &RouterLink::address, this, [this](const QString &ip, const QString &ip6) { wan(ip, ip6, "router"); if (carrierNat(ip)) askWan(); }); connect(&m_link, &RouterLink::mesh, this, [this](const QHash<QString, Hop> &m) { if (!m_fits) return; m_mesh = m; emit changed(); });
    connect(&m_link, &RouterLink::hosts, this, [this](const std::vector<Seen> &h) { m_fits = fits(h); if (m_fits) { take(h, "fritz", true); poll(); } });
    connect(&m_poll, &QTimer::timeout, this, &Home::poll); connect(&m_probe, &QTimer::timeout, this, &Home::nextProbe); connect(&m_ask, &QTimer::timeout, this, [this] { m_link.refresh(); }); m_scanTold.setSingleShot(true); connect(&m_scanTold, &QTimer::timeout, this, &Home::changed);
    connect(&m_scan, &ident::Scanner::found, this, [this](const QString &ip, const ident::Clues &c) { const QString net = networkOf(m_searchIndex); for (const auto &d : m_book.list(net)) if (d.ip == ip && (d.online || d.self)) if (auto *p = m_book.find(net, d.mac); p && p->clues.add(c)) { if (!m_save.isActive()) m_save.start(30000); if (!m_scanTold.isActive()) m_scanTold.start(500); } });
    m_save.setSingleShot(true); connect(&m_save, &QTimer::timeout, this, &Home::save);
}
void Home::start(const QString &dataDir, const QString &file)
{
    m_on = true; m_file = file; m_vendors.open(dataDir + "/oui.txt"); { QCborMap m; QString e; const auto s = store::read(file, store::Home, &m, &e); if (s <= store::Previous) m_book.load(m.toJsonObject()); if (!e.isEmpty()) store::complain(s == store::Previous ? QObject::tr("Der gespeicherte Stand „%1“ war beschädigt. Es gilt der vorige. %2").arg(store::stem(file), e) : QObject::tr("Der gespeicherte Stand „%1“ ist beschädigt und liegt jetzt daneben. %2").arg(store::stem(file), e)); }
    poll(); m_link.start(); m_poll.start(10000); m_ask.start(5 * 60000);
}
void Home::stop() { if (!m_on) return; m_on = false; m_poll.stop(); m_probe.stop(); m_ask.stop(); m_save.stop(); m_link.stop(); save(); }
void Home::save() { if (!m_file.isEmpty()) store::write(m_file, store::Home, QCborMap::fromJsonObject(m_book.json()), nullptr, true); }

static QString hex(const UCHAR *b) { return normalMac(QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(b), 6).toHex())); }
static QString gatewayOf(int adapter) // Router dieses Adapters, auch wenn der Weg ins Internet gerade woanders verläuft
{
    PMIB_IPFORWARD_TABLE2 t = nullptr; QString r; if (GetIpForwardTable2(AF_INET, &t) != NO_ERROR) return r; for (ULONG i = 0; i < t->NumEntries; ++i) if (const auto &e = t->Table[i]; int(e.InterfaceIndex) == adapter && !e.DestinationPrefix.PrefixLength && e.NextHop.Ipv4.sin_addr.s_addr) r = Ip::v4(reinterpret_cast<const quint8 *>(&e.NextHop.Ipv4.sin_addr)).str(); FreeMibTable(t); return r;
}
void Home::poll()
{
    if (m_demo) return; const auto route = routeOf(); if (route.gateway.isEmpty() || route.gateway == "0.0.0.0") { m_main = 0; m_network.clear(); m_gateway.clear(); m_mesh.clear(); m_fits = false; }
    else { m_main = route.index; if (route.gateway != m_gateway) { m_gateway = route.gateway; m_network.clear(); m_mesh.clear(); m_named.clear(); m_fits = false; if (m_address.isEmpty()) m_lastNet.clear(); } scan(m_main, route.gateway, true); }
    aim();
    if (m_watch && m_watch != m_main) m_watchNet = scan(m_watch, gatewayOf(m_watch), false); if (m_searchLeft == 1) m_searchLeft = 0; nameNext(); emit changed();
}
/** Welcher Router gefragt wird: die eingetragene Adresse, sonst das Gateway. Hängt nicht davon ab, ob seine MAC schon bekannt ist. */
void Home::aim() { const bool own = !m_address.isEmpty() || !m_addressError.isEmpty(); m_link.setTarget(own ? m_address : m_gateway, own ? m_addressError : QString()); }
std::vector<Neighbor> neighbors(int adapter)
{
    std::vector<Neighbor> r; PMIB_IPNET_TABLE2 t = nullptr; if (GetIpNetTable2(AF_INET, &t) != NO_ERROR) return r;
    for (ULONG i = 0; i < t->NumEntries; ++i) if (const auto &e = t->Table[i]; int(e.InterfaceIndex) == adapter && e.PhysicalAddressLength == 6 && e.State != NlnsUnreachable && e.State != NlnsIncomplete) r.push_back({Ip::v4(reinterpret_cast<const quint8 *>(&e.Address.Ipv4.sin_addr)).str(), hex(e.PhysicalAddress), e.State == NlnsReachable || e.State == NlnsDelay || e.State == NlnsProbe, e.State == NlnsPermanent});
    FreeMibTable(t); return r;
}
/** Liest die Nachbartabelle eines Adapters. Liefert das Netz: die MAC seines Routers, ohne Router die des Adapters. */
QString Home::scan(int adapter, const QString &gateway, bool main)
{
    std::vector<Seen> seen; QString gw; QHash<QString, bool> live;
    for (const auto &e : neighborsOf(adapter)) { if (e.fixed && e.ip != gateway) continue; if (e.ip == gateway) gw = e.mac; seen.push_back({e.mac, e.ip, {}, {}, e.up}); live[e.mac] = live.value(e.mac) || e.up; }
    std::erase_if(seen, [&](const Seen &x) { return x.mac == gw && x.ip != gateway; }); /* der Router hat oft mehrere Adressen */ QString own, ownIp; QSet<QString> mine; PMIB_IF_TABLE2 f = nullptr; if (GetIfTable2(&f) == NO_ERROR) { for (ULONG i = 0; i < f->NumEntries; ++i) if (const auto &r = f->Table[i]; r.PhysicalAddressLength == 6) { mine.insert(hex(r.PhysicalAddress)); if (int(r.InterfaceIndex) == adapter) own = hex(r.PhysicalAddress); } FreeMibTable(f); }
    PMIB_UNICASTIPADDRESS_TABLE a = nullptr; if (GetUnicastIpAddressTable(AF_INET, &a) == NO_ERROR) { for (ULONG i = 0; i < a->NumEntries; ++i) if (int(a->Table[i].InterfaceIndex) == adapter) ownIp = Ip::v4(reinterpret_cast<const quint8 *>(&a->Table[i].Address.Ipv4.sin_addr)).str(); FreeMibTable(a); }
    m_own[adapter] = ownIp; if (main) { if (gw.isEmpty()) return {}; /* ohne Router keine Zuordnung zu einem Netz */ if (gw != m_network) { m_network = gw; m_mesh.clear(); m_named.clear(); m_sureAt = 0; m_link.setNetwork(gw); if (!m_lastNet.isEmpty() && m_lastNet != gw) m_link.reset(); else QTimer::singleShot(0, this, [this] { m_link.refresh(); }); m_lastNet = gw; } }
    const QString net = !gw.isEmpty() ? gw : own.isEmpty() ? QString() : "if:" + own; if (net.isEmpty()) return {}; if (!own.isEmpty()) seen.push_back({own, ownIp, QHostInfo::localHostName(), {}, true}); const bool full = m_searchLeft == 1 && adapter == m_searchIndex;
    if (net == m_network) take(seen, "scan", full); else { (void)m_book.merge(net, seen, now(), "scan", full); if (!m_save.isActive()) m_save.start(30000); } // gemeldet werden nur neue Geräte im Heimnetz
    for (const auto &d : m_book.list(net)) if (auto *p = m_book.find(net, d.mac)) { p->self = mine.contains(d.mac); p->router = d.mac == net; p->online = d.mac == own || live.value(d.mac) || now() - p->last < (m_link.info().login && m_fits && net == m_network ? 6 * 60000 : 3 * 60000); } return net;
}
void Home::watch(int adapter) { if (m_demo || adapter == m_watch) return; m_watch = adapter; m_watchNet.clear(); if (adapter && m_on) poll(); }
std::vector<Device> Home::devices(int adapter) const
{
    const auto &info = m_link.info(); const bool mine = m_demo || (!m_gateway.isEmpty() && m_link.ip() == m_gateway); const QString net = networkOf(adapter); auto r = m_book.list(net);
    for (auto &d : r) {
        Hop box; if (const auto i = m_mesh.find(d.mac); net == m_network && i != m_mesh.end() && !d.router) { box = *i; if (d.clues.model.isEmpty()) d.clues.model = i->model; if (d.clues.maker.isEmpty()) d.clues.maker = i->maker; d.parent = i->parent; d.speed = i->speed; d.relay = i->relay; if (d.link.isEmpty()) d.link = i->link; }
        const QString known = d.name; if (d.router && net == m_network && mine && !info.model.isEmpty()) { d.clues.model = info.model; if (d.name.isEmpty()) d.name = info.model; } if (d.name.isEmpty()) d.name = !d.clues.friendly.isEmpty() ? d.clues.friendly : d.clues.host;
        d.guess = ident::guess(d.clues, known, d.vendor); if (auto g = ident::fromBox(box.cls, box.byUser); !g.kind.isEmpty() && (g.user || d.guess.kind.isEmpty())) { g.model = d.clues.model; d.guess = g; } /* eigene Angabe in der FRITZ!Box vor Selbstauskunft des Geräts vor Einschätzung der FRITZ!Box */ if (d.router) { d.guess.category = "router"; d.guess.kind = tr("Router"); d.guess.symbol = "🌐"; } else if (d.relay) { d.guess.category = "router"; d.guess.kind = QObject::tr("WLAN-Repeater"); d.guess.symbol = "📡"; } else if (d.self) { d.guess.category = "computer"; d.guess.kind = tr("Dieser PC"); d.guess.symbol = "🖥️"; } }
    return r;
}
void Home::take(const std::vector<Seen> &s, const QString &source, bool full)
{
    const auto news = m_book.merge(m_network, s, now(), source, full); if (!m_save.isActive()) m_save.start(30000); if (!news.empty()) emit appeared(news);
}
void Home::nameNext() // nacheinander, das DNS des Heimnetzes kennt oft die Namen
{
    int k = 0; for (const auto &d : m_book.list(m_network)) if (d.name.isEmpty() && !d.ip.isEmpty() && !m_named.contains(d.mac) && ++k <= 4) { m_named.insert(d.mac); QHostInfo::lookupHost(d.ip, this, [this, mac = d.mac, ip = d.ip](const QHostInfo &h) { if (h.error() || h.hostName() == ip) return; if (auto *p = m_book.find(m_network, mac); p && p->name.isEmpty()) { p->name = h.hostName().section('.', 0, 0); emit changed(); } }); }
}
void Home::search(int adapter)
{
    const int index = adapter ? adapter : m_main; if (m_searchLeft || !index || m_demo) return; PMIB_UNICASTIPADDRESS_TABLE a = nullptr; quint32 ip = 0; int bits = 0; if (GetUnicastIpAddressTable(AF_INET, &a) == NO_ERROR) { for (ULONG i = 0; i < a->NumEntries; ++i) if (int(a->Table[i].InterfaceIndex) == index) { ip = ntohl(a->Table[i].Address.Ipv4.sin_addr.s_addr); bits = a->Table[i].OnLinkPrefixLength; } FreeMibTable(a); }
    if (!ip || bits > 30) return; bits = std::max(bits, 22); const quint32 mask = ~quint32(0) << (32 - bits); m_next = (ip & mask) + 1; m_lastIp = (ip | ~mask) - 1; m_searchLeft = 2; m_searchIndex = index; m_probe.start(40); emit changed(); // höchstens 1022 Adressen
}
void Home::nextProbe()
{
    // Ein leeres Paket genügt: Windows muss dafür die MAC-Adresse erfragen, und genau die steht danach in der Nachbartabelle.
    for (int i = 0; i < 12 && m_next <= m_lastIp; ++i, ++m_next) m_udp.writeDatagram(QByteArray(1, 0), QHostAddress(m_next), 9);
    if (m_next > m_lastIp) { m_probe.stop(); QTimer::singleShot(2500, this, &Home::poll); QTimer::singleShot(7500, this, [this] { m_searchLeft = 1; m_named.clear(); poll(); QStringList ips; for (const auto &d : m_book.list(networkOf(m_searchIndex))) if (d.online && !d.ip.isEmpty()) ips << d.ip; m_scan.scan(m_own.value(m_searchIndex), ips); }); }
}
void Home::edit(const QString &mac, const QString &alias, const QString &symbol, const QString &category, int adapter) { if (auto *d = m_book.find(networkOf(adapter), mac)) { d->alias = alias.trimmed(); d->symbol = symbol; d->category = category; d->fresh = false; save(); emit changed(); } }
void Home::forget(const QString &mac, int adapter) { m_book.forget(networkOf(adapter), mac); save(); emit changed(); }
void Home::looked(int adapter) { m_book.looked(networkOf(adapter)); if (!m_save.isActive()) m_save.start(30000); }
void Home::clearAddresses() { m_book.addresses.clear(); save(); emit changed(); }

// ---- Router
void Home::setLogin(const QString &user, const QString &pass, const QString &address, const QString &trust, bool rejected)
{
    m_address = targetHost(address, m_link.port, &m_addressError); m_fits = false; m_mesh.clear(); m_sureAt = 0; m_link.hold(true); m_link.setLogin(user, pass, trust, rejected); if (m_on || !m_address.isEmpty() || !m_addressError.isEmpty()) aim(); m_link.hold(false);
}
void Home::refresh() { m_link.refresh(); }
/** Gehört die Geräteliste zum Netz dieses PCs? Eine eingetragene Adresse kann auch ein Router in einem anderen Netz sein. */
bool Home::fits(const std::vector<Seen> &h) const
{
    if (m_network.isEmpty()) return false; if (m_link.ip() == m_gateway) return true; QSet<QString> own{m_network}; for (const auto &d : m_book.list(m_network)) if (d.self) own.insert(d.mac); return std::any_of(h.begin(), h.end(), [&](const Seen &s) { return s.online && own.contains(normalMac(s.mac)); });
}
void Home::askWan() // nur wenn der Router nichts Brauchbares nennt und der Nutzer es erlaubt hat
{
    if (!m_lookup || m_demo || (m_gateway.isEmpty() && m_address.isEmpty()) || (!m_link.info().ip.isEmpty() && !carrierNat(m_link.info().ip))) return; auto *s = new QUdpSocket(this); s->setProxy(QNetworkProxy::NoProxy); const quint16 id = quint16(QRandomGenerator::global()->bounded(65536));
    connect(s, &QUdpSocket::readyRead, this, [this, s, id] { QByteArray d(int(s->pendingDatagramSize()), 0); QHostAddress from; s->readDatagram(d.data(), d.size(), &from); if (from != QHostAddress("1.1.1.1")) return; if (const QString ip = whoamiAnswer(d, id); !ip.isEmpty()) wan(ip, {}, "dns"); s->deleteLater(); }); QTimer::singleShot(5000, s, &QObject::deleteLater); s->bind(QHostAddress::AnyIPv4, 0); s->writeDatagram(whoamiQuery(id), QHostAddress("1.1.1.1"), 53);
}
void Home::wan(const QString &ip, const QString &ip6, const QString &source)
{
    if (source == "router") m_sureAt = now(); const QString before = m_book.addresses.empty() ? QString() : m_book.addresses.back().ip; const size_t n = m_book.addresses.size(); if (carrierNat(ip) && m_lookup) return; if (m_book.wan(ip, ip6, source, now())) emit addressChanged(before, ip); if (m_book.addresses.size() != n) save(); emit changed();
}
void Home::demo()
{
    m_demo = true; m_network = "3C:A6:2F:00:00:01"; m_gateway = "192.168.1.1"; const qint64 t = now(), day = 86400000; m_book.vendor = nullptr; m_link.demo({"FRITZ!Box 7590", "154.08.02", "Connected", "DSL", "203.0.113.24", "2001:db8:1f::1", 250e6, 40e6, 1036800, 259200, 1.84e12, 2.1e11, {"192.0.2.53", "192.0.2.54"}, 7, true, true, true}); m_sureAt = t;
    struct D { const char *mac, *ip, *name, *vendor, *alias, *symbol, *cat, *link; bool on; }; const auto keep = [&](const D &x, bool fresh) { (void)m_book.merge(m_network, {{x.mac, x.ip, x.name, x.link, true}}, t - 40 * day, "scan", true); auto *d = m_book.find(m_network, x.mac); d->vendor = x.vendor; d->alias = QString::fromUtf8(x.alias); d->symbol = QString::fromUtf8(x.symbol); d->category = x.cat; d->online = x.on; d->last = x.on ? t : t - 9 * 3600000; d->fresh = fresh; d->router = d->mac == m_network; d->self = d->ip == "192.168.1.20"; };
    keep({"3C:A6:2F:00:00:01", "192.168.1.1", "fritz.box", "AVM", "", "🌐", "router", "LAN", true}, false); keep({"D8:5E:D3:00:00:20", "192.168.1.20", "PC", "Giga-Byte Technology", "", "🖥️", "computer", "LAN", true}, false); keep({"5A:21:7C:00:00:31", "192.168.1.31", "Pixel-8", "", "Handy", "📱", "phone", "WLAN", true}, false); keep({"00:11:32:00:00:40", "192.168.1.40", "DiskStation", "Synology", "NAS", "💾", "storage", "LAN", true}, false); keep({"30:05:5C:00:00:52", "192.168.1.52", "BRW30055C", "Brother industries", "", "🖨️", "printer", "WLAN", false}, false); keep({"24:0A:C4:00:00:77", "192.168.1.77", "ESP_7A", "Espressif", "", "", "", "WLAN", true}, true);
    keep({"44:4E:6D:00:00:02", "192.168.1.2", "Repeater", "AVM", "", "📡", "router", "WLAN", true}, false); keep({"B8:27:EB:00:00:61", "192.168.1.61", "TV", "Samsung", "", "📺", "tv", "WLAN", true}, false); for (const char *m : {"24:0A:C4:00:00:77", "B8:27:EB:00:00:61"}) m_mesh[m] = {"44:4E:6D:00:00:02", "WLAN", 390e6, false}; m_mesh["24:0A:C4:00:00:77"].cls = "SENSOR"; m_mesh["44:4E:6D:00:00:02"] = {m_network, "WLAN", 866e6, true};
    m_book.addresses = {{t - 21 * day, "203.0.113.87", "2001:db8:1a::1", "router"}, {t - 12 * day, "203.0.113.140", "2001:db8:1c::1", "router"}, {t - 3 * day, "203.0.113.24", "2001:db8:1f::1", "router"}}; emit changed();
}
}
