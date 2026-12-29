#include "connectionpath.h"
#include "line.h"
#include <QElapsedTimer>
#include <QRegularExpression>
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <ipexport.h>
#include <ras.h>
#include <raserror.h>

namespace cpath {
static QString tr(const char *s) { return QObject::tr(s); }
Endpoint Endpoint::of(const Flow &f) { return {f.id, f.key, f.scope, f.origin, f.hasPid, f.decided, f.closed, f.proc, f.label(), f.service(), f.host, f.via, f.geo, f.down, f.up, f.first, f.last}; }
QString withPort(const Ip &ip, quint16 port) { const QString s = ip.v6 ? '[' + ip.str() + ']' : ip.str(); return port ? s + ':' + QString::number(port) : ip.str(); }

// ---- Route
static SOCKADDR_INET address(const Ip &ip, quint32 scope = 0)
{
    SOCKADDR_INET a{}; if (ip.v6) { a.Ipv6.sin6_family = AF_INET6; memcpy(&a.Ipv6.sin6_addr, ip.b.data(), 16); if (ip.b[0] == 0xfe && (ip.b[1] & 0xc0) == 0x80) a.Ipv6.sin6_scope_id = scope; } else { a.Ipv4.sin_family = AF_INET; memcpy(&a.Ipv4.sin_addr, ip.b.data(), 4); } return a;
}
static Ip from(const SOCKADDR_INET &a) { Ip i; i.v6 = a.si_family == AF_INET6; if (i.v6) memcpy(i.b.data(), &a.Ipv6.sin6_addr, 16); else memcpy(i.b.data(), &a.Ipv4.sin_addr, 4); return i; }
static bool dialled(const QString &name, bool *vpn) // Einwahlverbindung von Windows, und ist sie ein VPN?
{
    RASCONNW one{}; one.dwSize = sizeof one; DWORD size = sizeof one, n = 0; std::vector<RASCONNW> l(1, one); DWORD e = RasEnumConnectionsW(l.data(), &size, &n); if (e == ERROR_BUFFER_TOO_SMALL) { l.assign(size / sizeof one + 1, one); size = DWORD(l.size() * sizeof one); e = RasEnumConnectionsW(l.data(), &size, &n); }
    if (e) return false; for (DWORD i = 0; i < n && i < l.size(); ++i) if (QString::fromWCharArray(l[i].szEntryName) == name) { *vpn = QString::fromWCharArray(l[i].szDeviceType).compare("vpn", Qt::CaseInsensitive) == 0; return true; } return false;
}
Route windowsRoute(const Ip &target, const Ip &source)
{
    Route r; MIB_UNICASTIPADDRESS_TABLE *t = nullptr; int hits = 0; if (!source.isNull() && !GetUnicastIpAddressTable(target.v6 ? AF_INET6 : AF_INET, &t)) { for (ULONG i = 0; i < t->NumEntries; ++i) if (from(t->Table[i].Address) == source) { ++hits; r.luid = t->Table[i].InterfaceLuid.Value; r.index = t->Table[i].InterfaceIndex; } FreeMibTable(t); }
    r.bound = hits == 1; r.ambiguous = hits > 1; NET_LUID luid{}; luid.Value = r.bound ? r.luid : 0; const SOCKADDR_INET to = address(target, r.bound ? r.index : 0), src = address(source, r.bound ? r.index : 0); MIB_IPFORWARD_ROW2 row{}; SOCKADDR_INET best{};
    r.error = GetBestRoute2(r.bound ? &luid : nullptr, 0, r.bound ? &src : nullptr, &to, 0, &row, &best); if (r.error) return r;
    r.ok = true; if (row.InterfaceLuid.Value || !r.bound) { r.luid = row.InterfaceLuid.Value; r.index = row.InterfaceIndex; } else row.InterfaceLuid = luid; /* bei Rundrufen nennt Windows keinen Adapter */ r.source = from(best); r.next = from(row.NextHop); r.next.v6 = target.v6; r.onLink = r.next.isNull();
    MIB_IPINTERFACE_ROW ip; InitializeIpInterfaceEntry(&ip); ip.Family = target.v6 ? AF_INET6 : AF_INET; ip.InterfaceLuid = row.InterfaceLuid; r.strict = r.bound && r.source == source && !GetIpInterfaceEntry(&ip) && !ip.WeakHostSend;
    MIB_IF_ROW2 n{}; n.InterfaceLuid = row.InterfaceLuid; if (GetIfEntry2(&n)) return r; r.adapter = QString::fromWCharArray(n.Alias); r.desc = QString::fromWCharArray(n.Description);
    // Ein Tunnel zählt erst, wenn der Socket seine Adresse trägt und Windows das Ziel über ihn leitet. Name und bloßes Vorhandensein beweisen nichts.
    bool vpn = false; if (n.Type == IF_TYPE_SOFTWARE_LOOPBACK) r.link = Route::Loopback; else if (n.Type == IF_TYPE_PPP) r.link = !dialled(r.adapter, &vpn) ? Route::Virtual : vpn ? Route::Tunnel : Route::Physical; else if (n.InterfaceAndOperStatusFlags.HardwareInterface) r.link = Route::Physical;
    else r.link = r.bound && n.OperStatus == IfOperStatusUp && n.TunnelType == TUNNEL_TYPE_NONE && (n.Type == IF_TYPE_PROP_VIRTUAL || n.Type == IF_TYPE_TUNNEL) && n.MediaType == NdisMediumIP ? Route::Tunnel : Route::Virtual;
    return r;
}
QString Route::print() const { return ok ? QStringLiteral("%1|%2|%3|%4|%5").arg(luid).arg(source.str(), onLink ? QStringLiteral("link") : next.str()).arg(int(link)).arg(strict) : QStringLiteral("-"); }

// ---- Einordnung
bool isProxy(const QString &server, const Ip &ip, quint16 port, const QString &name)
{
    for (QString s : server.split(QRegularExpression("[;\\s]+"), Qt::SkipEmptyParts)) { s = s.section('=', -1); if (const int i = int(s.indexOf("://")); i >= 0) s = s.mid(i + 3); const int c = int(s.lastIndexOf(':')); if (c < 0 || s.mid(c + 1).toUInt() != port) continue; QString h = s.left(c); if (h.startsWith('[')) h = h.mid(1, h.size() - 2); if (h.isEmpty()) continue; if (Ip::parse(h) == ip || (!name.isEmpty() && h.compare(name, Qt::CaseInsensitive) == 0)) return true; } return false;
}
static bool loop(const Ip &i) { if (!i.v6) return i.b[0] == 127; return i == Ip::parse("::1"); }
bool nearby(const Ip &ip, const Route &r) { return ip.isNull() || loop(ip) || scopeOf(ip) == Scope::Multicast || (!ip.v6 && !ip.b[0]) || r.link == Route::Loopback || (r.ok && r.onLink && r.link != Route::Tunnel && scopeOf(ip) == Scope::Lan); } // Tunnel haben oft keinen nächsten Hop, obwohl das Ziel weit weg ist
Verdict judge(const Endpoint &e, const Route &r, const Facts &f)
{
    Verdict v; const auto is = [&](Transport t, const QString &why) { v.transport = t; v.why = why; };
    if (e.decided && !e.via.isEmpty()) is(Transport::Proxy, tr("NetMonitor leitet diese Verbindung über %1.").arg(e.via)); else if (!f.proxy.isEmpty()) is(Transport::Proxy, tr("Die Gegenstelle ist der eingetragene Proxy %1.").arg(f.proxy)); else if (!e.via.isEmpty()) is(Transport::Unclear, tr("Die Umleitung dieser Verbindung ist nicht vollständig belegt."));
    else if (!r.ok) is(Transport::Unclear, tr("Windows nennt derzeit keine Route zu dieser Adresse.")); else if (r.ambiguous) is(Transport::Unclear, tr("Die lokale Adresse gehört zu mehreren Adaptern.")); else if (!r.bound) is(Transport::Unclear, tr("Die lokale Adresse gehört zu keinem Adapter mehr. Gezeigt wird die allgemeine Systemroute."));
    else if (!e.decided && f.own && f.routing) is(Transport::Unclear, tr("NetMonitor hat diese Verbindung aufgebaut. Ihr eigentliches Ziel ist nicht zugeordnet.")); else if (!e.decided && f.redirect) is(Transport::Unclear, tr("Für dieses Programm gelten Umleitungsregeln. Ob sie hier greifen, ist nicht belegt.")); else if (!e.decided && f.script) is(Transport::Unclear, tr("Windows wählt Proxys über ein Skript. Ob die Gegenstelle einer ist, ist nicht belegt."));
    else if (r.link == Route::Loopback) is(Transport::Direct, tr("Die Verbindung bleibt auf diesem PC.")); else if (r.link == Route::Tunnel) is(Transport::Vpn, tr("Der Socket nutzt die Adresse des aktiven Tunnels %1, und Windows leitet das Ziel über ihn.").arg(r.adapter)); else if (r.link != Route::Physical) is(Transport::Unclear, tr("%1 ist ein virtueller Adapter. Wohin er weiterleitet, ist nicht belegt.").arg(r.adapter));
    else is(Transport::Direct, e.decided ? tr("Die Umleitung von NetMonitor hat sich für den direkten Weg entschieden.") : tr("Socket-Adresse und Windows-Route gehören beide zu %1, und keine Umleitung ist zuständig.").arg(r.adapter));
    const Ip &ip = e.key.rip; const auto no = [&](const QString &t) { v.hint = t; return v; };
    if (nearby(ip, r)) return no(v.transport == Transport::Proxy ? tr("Der Proxy ist ohne Zwischenstation erreichbar. Der Weg dahinter ist unbekannt.") : tr("Lokales Ziel: Eine Messung durchs Internet ist nicht nötig."));
    if (f.fire == Fire::Paused || f.fire == Fire::Blocked) return no(tr("Gesperrte und pausierte Ziele werden nicht angefragt."));
    if (v.transport == Transport::Unclear) return no(tr("Ohne belegten Weg wird nichts gemessen."));
    if (!r.ok || !r.bound || !r.strict || (r.link != Route::Physical && r.link != Route::Tunnel)) return no(tr("Die Messung lässt sich nicht sicher an diesen Adapter binden und entfällt."));
    v.names = v.transport == Transport::Direct; if (v.transport == Transport::Proxy) { v.measure = Verdict::Ask; v.hint = tr("Messbar ist nur der Weg bis zum Proxy. Der Weg dahinter ist unbekannt."); } else if (e.closed) { v.measure = Verdict::Ask; v.hint = tr("Die Verbindung ist beendet. Eine Messung startet nur auf Knopfdruck."); } else v.measure = Verdict::Auto; return v;
}
QString geoText(const GeoInfo &g, const Ip &ip)
{
    if (scopeOf(ip) != Scope::Internet) return tr("Lokales Netz"); QStringList l; if (!g.org.isEmpty()) l << g.org; if (g.asn) l << "AS" + QString::number(g.asn); if (!g.country.isEmpty()) l << g.country; return l.isEmpty() ? tr("Nicht verfügbar") : l.join(" · ");
}

// ---- Stationen
int Station::got() const { return int(std::count_if(tries.begin(), tries.end(), [](const Try &t) { return t.r.ms >= 0; })); }
QStringList Station::ips() const { QStringList l; for (const auto &t : tries) if (!t.r.ip.isEmpty() && !l.contains(t.r.ip)) l << t.r.ip; return l; }
double Station::median() const { std::vector<double> v; for (const auto &t : tries) if (t.r.ms >= 0) v.push_back(t.r.ms); return v.empty() ? -1 : LineStats::median(v); }
quint32 Station::error() const { for (const auto &t : tries) if (t.r.state == diag::Reply::Failed) return t.r.code; return 0; }
std::vector<Station> stations(const diag::Trace &t)
{
    std::vector<Station> v; for (int n = 0; n < int(t.single.size()); ++n) {
        const auto &r = t.single[size_t(n)]; size_t end = r.size(); for (size_t i = 0; i < r.size(); ++i) if (r[i].reached) { end = i + 1; break; } // was nach dem Ziel käme, ist keine Station
        if (v.size() < end) v.resize(end); for (size_t i = 0; i < end; ++i) { v[i].ttl = int(i) + 1; v[i].target |= r[i].reached; v[i].tries.push_back({n + 1, r[i]}); }
    }
    while (!v.empty() && v.back().ips().isEmpty()) v.pop_back(); return v; // der stumme Rest steht zusammengefasst davor zum Ziel
}
std::vector<Node> chain(const Endpoint &e, const Route &r, const Verdict &v, const diag::Trace &t)
{
    std::vector<Node> l; const auto add = [&](Node::Kind k, const Ip &ip) -> Node & { l.push_back({k, 0, ip}); return l.back(); }; add(Node::App, {}); add(Node::Local, e.key.lip);
    const auto st = stations(t); size_t i = 0; const bool hop = r.ok && !r.onLink; if (hop) { auto &g = add(Node::Gateway, r.next); g.route = true; if (!st.empty() && !st[0].target && st[0].ips().contains(r.next.str())) { g.measured = true; g.ttl = 1; i = 1; } } // Gateway und Station 1 sind dasselbe Gerät
    bool met = false; for (; i < st.size(); ++i) { if (st[i].target && i + 1 == st.size()) { met = true; break; } auto &n = add(st[i].ips().isEmpty() ? Node::Silent : Node::Stop, st[i].ips().isEmpty() ? Ip{} : Ip::parse(st[i].ips()[0])); n.ttl = st[i].ttl; n.measured = true; n.grey = st[i].got() == 0; }
    if (t.rounds && !met && (st.empty() || st.size() < t.single[0].size())) { auto &n = add(Node::Silent, {}); n.ttl = int(st.size()) + 1; n.measured = n.grey = n.dashed = true; }
    auto &z = add(Node::Target, e.key.rip); z.measured = t.rounds > 0; z.confirmed = met; if (met) z.ttl = st.back().ttl; z.dashed = !met && !nearby(e.key.rip, r); if (v.transport == Transport::Proxy) add(Node::Origin, {}).dashed = true; return l;
}

// ---- Aufträge
QString Order::key() const { return QStringList{target.str(), target.v6 ? "6" : "4", route.print(), context}.join('\n'); }
Meter::Meter(QObject *p) : QObject(p)
{
    m_poll.setInterval(200); connect(&m_poll, &QTimer::timeout, this, [this] {
        const bool h = busy && busy(); if (h != m_hold) { m_hold = h; for (const auto &j : m_jobs) { j->hold = h; j->s.hold = h; } for (const auto &j : m_jobs.values()) tell(j); } if (!h) pump(); if (m_jobs.isEmpty()) m_poll.stop(); });
    m_settle.setSingleShot(true); m_settle.setInterval(300); connect(&m_settle, &QTimer::timeout, this, &Meter::invalidate); // Windows meldet einen Wechsel in vielen kleinen Schritten
}
quint64 Meter::open(const Order &o, bool fresh)
{
    const quint64 id = ++m_next; const QString key = o.key(); const qint64 now = clock(); m_cache.removeIf([&](auto it) { return now - it->at >= Keep || now < it->at; }); JobPtr j = m_jobs.value(key);
    if (!j) {
        j = std::make_shared<Job>(); j->key = key; j->order = o; j->generation = m_generation; if (const auto c = m_cache.constFind(key); c != m_cache.constEnd() && !fresh) { j->s.phase = State::Done; j->s.cached = true; j->s.trace = c->trace; j->s.at = c->at; j->s.job = c->job; m_viewers[id] = j; j->viewers.insert(id); return id; }
        j->s.job = ++m_job; if (m_down) { j->s.phase = State::Stopped; m_viewers[id] = j; return id; } m_hold = busy && busy(); j->hold = j->s.hold = m_hold; m_jobs[key] = j; m_queue.push_back(j); m_poll.start();
    }
    m_viewers[id] = j; j->viewers.insert(id); pump(); return id;
}
void Meter::close(quint64 id)
{
    const JobPtr j = m_viewers.take(id); if (!j) return; j->viewers.erase(id); if (!j->viewers.empty() || j->s.phase > State::Running) return;
    j->stop = true; j->s.phase = State::Stopped; if (m_jobs.value(j->key) == j) m_jobs.remove(j->key); std::erase(m_queue, j); pump(); // ein laufender Thread zählt, bis Windows seine letzte Anfrage beendet hat
}
const State *Meter::state(quint64 id) const { const auto j = m_viewers.value(id); return j ? &j->s : nullptr; }
void Meter::invalidate() { ++m_generation; m_cache.clear(); }
void Meter::tell(const JobPtr &j) { const auto l = j->viewers; for (quint64 id : l) if (j->viewers.count(id)) emit changed(id); }
void Meter::start(std::function<void()> f, std::function<void()> done)
{
    std::erase_if(m_threads, [](const auto &t) { return t->isFinished(); }); m_threads.emplace_back(QThread::create(std::move(f))); connect(m_threads.back().get(), &QThread::finished, this, std::move(done)); m_threads.back()->start(QThread::LowPriority);
}
void Meter::pump() { while (!m_down && !m_hold && m_active < Most && !m_queue.empty()) { const JobPtr j = m_queue.front(); m_queue.pop_front(); launch(j); } }
void Meter::launch(const JobPtr &j) { ++m_active; j->s.phase = State::Running; tell(j); start([this, j, p = probe, w = route, n = rounds, m = maxTtl, ms = timeout, g = gap] {
    State::Phase end = State::Done; quint32 err = 0; diag::Trace t; t.keep = n; const Order &o = j->order; const QString want = o.route.print(); const auto rest = [&] { QThread::msleep(10); return !j->stop; };
    for (int i = 0; i < n && !j->stop; ++i) {
        while (j->hold && rest()) {} if (j->stop) break; if (w(o.target, o.route.source).print() != want) { end = State::Stale; break; } // nie über einen anderen Weg als den gezeigten messen
        QElapsedTimer c; c.start(); const auto r = p({o.target.str(), o.route.source.str(), o.route.index}, t.reached ? int(t.hops.size()) : m, ms, &j->stop); if (j->stop) break;
        if (std::all_of(r.begin(), r.end(), [](const auto &x) { return x.state == diag::Reply::Failed; })) { end = State::Failed; err = r.empty() ? 0 : r[0].code; break; }
        t.add(r); QMetaObject::invokeMethod(this, [this, j, t] { if (j->s.phase != State::Running) return; j->s.trace = t; j->s.at = clock(); tell(j); }, Qt::QueuedConnection); while (i + 1 < n && c.elapsed() < g && rest()) {}
    }
    if (j->stop) end = State::Stopped; QMetaObject::invokeMethod(this, [this, j, end, err] { finish(j, end, err); }, Qt::QueuedConnection); }, [this] { --m_active; pump(); }); }
void Meter::finish(const JobPtr &j, State::Phase p, quint32 err)
{
    if (j->s.phase != State::Running) return; j->s.phase = p; j->s.error = err; j->s.at = clock(); if (m_jobs.value(j->key) == j) m_jobs.remove(j->key); if (p == State::Done && j->generation == m_generation) m_cache[j->key] = {j->s.trace, j->s.at, j->s.job}; tell(j);
}
void Meter::name(const QString &ip) { if (m_down || m_names.contains(ip) || m_ask.contains(ip)) return; m_ask << ip; lookup(); }
void Meter::lookup()
{
    if (m_asking || m_ask.isEmpty() || m_down) return; m_asking = true; auto out = std::make_shared<QString>(); const QString ip = m_ask.first();
    start([ip, out, f = reverse] { *out = f(ip); }, [this, ip, out] { m_asking = false; m_ask.removeAll(ip); if (m_names.size() > 2000) m_names.clear(); m_names[ip] = *out; emit named(ip); lookup(); });
}
static void WINAPI routeChanged(void *me, MIB_IPFORWARD_ROW2 *, MIB_NOTIFICATION_TYPE t) { if (t == MibAddInstance || t == MibDeleteInstance) QMetaObject::invokeMethod(static_cast<Meter *>(me), "noticed", Qt::QueuedConnection); }
static void WINAPI addressChanged(void *me, MIB_UNICASTIPADDRESS_ROW *, MIB_NOTIFICATION_TYPE t) { if (t == MibAddInstance || t == MibDeleteInstance) QMetaObject::invokeMethod(static_cast<Meter *>(me), "noticed", Qt::QueuedConnection); }
void Meter::watch() { if (m_notify[0]) return; HANDLE h = nullptr; if (!NotifyRouteChange2(AF_UNSPEC, routeChanged, this, FALSE, &h)) m_notify[0] = h; h = nullptr; if (!NotifyUnicastIpAddressChange(AF_UNSPEC, addressChanged, this, FALSE, &h)) m_notify[1] = h; }
void Meter::shutdown()
{
    m_down = true; m_poll.stop(); m_settle.stop(); for (auto &h : m_notify) if (h) { CancelMibChangeNotify2(h); h = nullptr; } for (const auto &j : m_jobs) { j->stop = true; j->s.phase = State::Stopped; } m_jobs.clear(); m_queue.clear(); for (auto &t : m_threads) t->wait(); // erst danach gibt es keine offenen Anfragen mehr
}
}
