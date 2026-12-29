#include "engine.h"
#include "winsys.h"
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QSettings>
#include <cmath>

Engine::Engine(QObject *parent) : QObject(parent)
{
    connect(&m_drain, &QTimer::timeout, this, &Engine::drain); connect(&m_poll, &QTimer::timeout, this, &Engine::poll); connect(&m_tick, &QTimer::timeout, this, &Engine::tick);
    connect(&m_capture, &Capture::failed, this, [this](const QString &m) { emit message(m, true); QTimer::singleShot(5000, this, [this] { if (m_running && !m_capture.isRunning()) selectAdapter(cfg.adapter); }); });
    connect(&m_router, &Router::opened, this, [this](quint16 p, const ProcInfo &i, const QString &h, const QString &v) { m_table.setOwner(p, i, h, v); });
    connect(&m_router, &Router::closed, this, [this](quint16 p) { QTimer::singleShot(3000, this, [this, p] { m_table.dropOwner(p); }); });
    m_router.whoIs = [](quint16 cp, quint16 rp) { for (const auto &r : winsys::connections()) if (r.proto == 6 && r.lport == cp && r.rport == rp) return winsys::process(r.pid); return ProcInfo{}; };
    m_router.decide = [this](const ProcInfo &p, const QString &h, int port, const QString &ip) { return decide(p, h, port, ip); };
    m_table.geo = [this](const Ip &ip) { return m_geo.find(ip); }; m_table.procInfo = winsys::process;
    stability.environment = [this] { const auto &s = cfg.shape; return QJsonObject{{"bandwidth_control", m_shaper.active()}, {"mode", s.mode == shape::FqCodel ? "fq_codel" : "cake"}, {"download_mbit", s.down * 8 / 1e6}, {"upload_mbit", s.up * 8 / 1e6}, {"dynamic", s.dynamic}, {"low_latency", s.lowLatency}, {"proxy_routing", m_router.active()}}; };
}

void Engine::start(const QString &geoDir)
{
    m_running = true; m_started = QDateTime::currentMSecsSinceEpoch(); m_learning = !cfg.learned;
    m_fw.onDrop = [this](const Firewall::Drop &d) { QMetaObject::invokeMethod(this, [this, d] { wantPermission(d); }, Qt::QueuedConnection); };
    if (m_learning && cfg.ask) emit message(tr("Erster Start: Programme, die in der nächsten Minute online sind, gelten als erlaubt. Danach fragt NetMonitor bei jedem neuen."), false);
    if (!m_geo.open(geoDir)) emit message(tr("Standortdaten fehlen (Ordner data). Orte und Betreiber werden nicht angezeigt."), true);
    refreshNames();
    // Nach einem Absturz könnte Windows noch auf unseren Router zeigen.
    if (!cfg.savedProxy.isEmpty()) { winsys::setSystemProxy(cfg.savedProxy); cfg.savedProxy = {}; save(); }
    if (m_fw.open()) applyRules(); else emit message(tr("Firewall ist nicht verfügbar. %1").arg(m_fw.error()), true);
    selectAdapter(cfg.adapter);
    if (cfg.routing) setRouting(true);
    QDir().mkpath(QFileInfo(Config::file()).absolutePath());
    if (!history.open(QFileInfo(Config::file()).absolutePath() + "/history.db")) emit message(tr("Verlauf lässt sich nicht speichern: %1").arg(history.error()), true); else history.prune(m_started / 1000);
    if (cfg.shape.on && !startShaper()) emit message(tr("Bandbreitensteuerung ist nicht aktiv. %1").arg(m_shapeError), true);
    startPings();
    m_drain.start(100); m_poll.start(500); m_tick.start(1000);
}
void Engine::demo(const QString &geoDir)
{
    struct App { const char *exe; std::vector<int> hosts; }; struct Host { const char *ip, *name, *org, *city, *code; int port; double down, up; };
    static const std::vector<Host> hosts{{"142.250.185.78", "www.youtube.com", "Google LLC", "Frankfurt am Main", "DE", 443, 160, 6}, {"142.250.185.68", "www.google.com", "Google LLC", "Frankfurt am Main", "DE", 443, 9, 3}, {"140.82.121.3", "github.com", "GitHub, Inc.", "Frankfurt am Main", "DE", 443, 6, 2}, {"185.15.59.224", "www.wikipedia.org", "Wikimedia Foundation", "Amsterdam", "NL", 443, 14, 2}, {"34.107.221.82", "www.mozilla.org", "Google LLC", "", "US", 443, 3, 1}, {"162.159.128.233", "gateway.discord.gg", "Cloudflare, Inc.", "", "US", 443, 8, 7}, {"162.159.135.232", "discord.com", "Cloudflare, Inc.", "", "US", 443, 5, 2},
        {"23.52.40.10", "store.steampowered.com", "Akamai", "", "NL", 443, 12, 2}, {"155.133.226.75", "cm.steampowered.com", "Valve Corporation", "", "DE", 443, 30, 4}, {"104.18.32.10", "launcher.epicgames.com", "Cloudflare, Inc.", "", "US", 443, 4, 1}, {"142.250.110.108", "imap.gmail.com", "Google LLC", "", "BE", 993, 2, 1}, {"160.79.104.10", "api.anthropic.com", "Anthropic, PBC", "", "US", 443, 22, 34}, {"192.168.1.1", "", "", "", "", 443, 1, 1}, {"192.168.1.40", "", "", "", "", 445, 14, 4}};
    static const std::vector<App> apps{{"chrome.exe", {0, 1, 2}}, {"firefox.exe", {3, 4}}, {"Discord.exe", {5, 6}}, {"steam.exe", {7, 8}}, {"EpicGamesLauncher.exe", {9}}, {"thunderbird.exe", {10}}, {"claude.exe", {11}}, {"System", {12, 13}}};
    static QHash<QString, QString> paths; for (const auto &r : winsys::connections()) { const auto p = winsys::process(r.pid); if (!p.path.isEmpty()) paths[p.exe.toLower()] = p.path; } for (const char *root : {"HKEY_LOCAL_MACHINE", "HKEY_CURRENT_USER"}) for (const auto &a : apps) { const QString x = QSettings(QString(root) + "\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\" + a.exe, QSettings::NativeFormat).value(".").toString().remove('"'); if (!x.isEmpty()) paths[QString(a.exe).toLower()] = x; } // echte Symbole, nur zum Zeichnen
    const Ip me = Ip::parse("192.168.1.20");
    (void)m_geo.open(geoDir); m_table.local = {me}; m_table.geo = [this](const Ip &ip) { for (const auto &h : hosts) if (ip.str() == h.ip) return GeoInfo{h.city, h.code, countryName(h.code), h.org}; return m_geo.find(ip); }; m_table.procInfo = [](quint32 pid) { const QString e = apps[size_t(pid / 100 - 1)].exe; return ProcInfo{pid, e, paths.value(e.toLower()), {}}; };
    std::vector<ConnRow> rows; std::vector<int> of; quint16 port = 51200; for (size_t a = 0; a < apps.size(); ++a) for (int h : apps[a].hosts) { const auto &x = hosts[size_t(h)]; if (*x.name) m_table.setName(Ip::parse(x.ip), x.name); rows.push_back({6, me, ++port, Ip::parse(x.ip), quint16(x.port), quint32(a + 1) * 100, false}); of.push_back(h); }
    const qint64 t = QDateTime::currentMSecsSinceEpoch(); const auto ping = [this](qint64 at, int k) { m_line[0].add(at, .9 + .5 * std::fabs(std::sin(k * 1.7))); m_line[1].add(at, 13 + 2.5 * std::sin(k * .9) + 1.5 * std::sin(k * 2.3)); }; for (int k = 0; k < 60; ++k) ping(t - (60 - k) * 1000, k); m_table.applyConnections(rows, t);
    connect(&m_drain, &QTimer::timeout, this, [this, rows, of, me, n = 0]() mutable { const qint64 at = QDateTime::currentMSecsSinceEpoch(); ++n; for (size_t i = 0; i < rows.size(); ++i) for (int out : {0, 1}) { const double kb = out ? hosts[size_t(of[i])].up : hosts[size_t(of[i])].down; const int every = kb > 30 ? 2 : kb > 5 ? 5 : 11; if (kb <= 0 || (n + int(i) * 3 + out) % every) continue; Packet p; p.proto = 6; p.ts = at; p.len = quint32(kb * 100 * every); const auto &r = rows[i]; p.src = out ? me : r.rip; p.dst = out ? r.rip : me; p.sport = out ? r.lport : r.rport; p.dport = out ? r.rport : r.lport; m_table.add(p); } if (auto r = m_table.takePackets(); !r.empty()) emit packets(r); }); disconnect(&m_drain, &QTimer::timeout, this, &Engine::drain); m_drain.start(100);
    disconnect(&m_tick, &QTimer::timeout, this, &Engine::tick); connect(&m_tick, &QTimer::timeout, this, [this, ping, k = 60]() mutable { const qint64 at = QDateTime::currentMSecsSinceEpoch(); ping(at, k++); m_table.tick(at); emit pinged(true, m_line[0].v.back().ms); emit pinged(false, m_line[1].v.back().ms); emit updated(); }); m_tick.start(1000);
}
void Engine::shutdown()
{
    if (!m_running) return;
    stability.shutdown(); m_shaper.stop(); for (auto &p : m_ping) p.reset();
    record(0); history.close(); m_running = false; m_drain.stop(); m_poll.stop(); m_tick.stop(); m_capture.stop(); if (m_namer) m_namer->wait();
    if (!cfg.savedProxy.isEmpty() && winsys::setSystemProxy(cfg.savedProxy)) cfg.savedProxy = {};
    m_router.close(); m_fw.close(); save();
}

void Engine::selectAdapter(const QString &id)
{
    m_adapters = adapters(); const Adapter *a = nullptr;
    for (const auto &x : m_adapters) if (x.id == id) a = &x;
    if (!a) for (const auto &x : m_adapters) if (x.isDefault) a = &x;
    if (!a && !m_adapters.empty()) a = &m_adapters.front();
    m_capture.stop(); m_table.clear(); emit adaptersChanged();
    if (!a) { emit message(tr("Kein aktiver Netzwerkadapter gefunden."), true); QTimer::singleShot(5000, this, [this] { if (m_running && !m_capture.isRunning()) selectAdapter(cfg.adapter); }); return; }
    m_adapter = a->id; m_table.local.clear(); for (const QString &ip : a->ips) m_table.local.insert(Ip::parse(ip));
    m_capture.begin(a->id); emit adaptersChanged(); emit updated();
}

// ---- Nachfrage bei neuen Programmen
static QString keyOf(const QString &path) { return Config::key(path); }
static QStringList builtIn()
{
    // Ohne diese Dienste gäbe es weder DNS noch Zeitabgleich oder Anmeldung.
    const QString s = qEnvironmentVariable("SystemRoot") + "\\System32\\"; return {keyOf(QCoreApplication::applicationFilePath()), keyOf(s + "svchost.exe"), keyOf(s + "lsass.exe"), "system"};
}
bool Engine::mayConnect(const QString &path) const { const QString k = keyOf(path); return cfg.allowedOut.contains(k) || m_onceOut.contains(k) || builtIn().contains(k); }
void Engine::wantPermission(Firewall::Drop d) const
{
    const QString k = keyOf(d.path) + (d.inbound ? "|in" : "|out"); if (m_asked.contains(k) || !cfg.ask || m_learning || d.path.isEmpty()) return;
    m_asked.insert(k); emit const_cast<Engine *>(this)->permissionWanted(d);
}
void Engine::answer(const Firewall::Drop &d, Answer a)
{
    const QString k = keyOf(d.path);
    if (a == Later) return; // bleibt aufgehalten, nächste Frage nach dem Neustart
    m_asked.remove(k + (d.inbound ? "|in" : "|out"));
    if (a == Once) { (d.inbound ? m_onceIn : m_onceOut).insert(k); applyRules(); return; }
    cfg.known.insert(d.path); setPermission(d.path, d.inbound, a == Always ? Config::Allowed : Config::Blocked);
}
void Engine::setAsk(bool on) { cfg.ask = on; m_asked.clear(); applyRules(); }
void Engine::setPermission(const QString &path, bool in, Config::Permission p)
{
    const QString k = keyOf(path); (in ? m_onceIn : m_onceOut).remove(k); m_asked.remove(k + (in ? "|in" : "|out")); cfg.setPermission(path, in, p); applyRules();
}
void Engine::forget(const QString &path)
{
    const QString k = keyOf(path); for (bool in : {false, true}) { (in ? m_onceIn : m_onceOut).remove(k); m_asked.remove(k + (in ? "|in" : "|out")); cfg.setPermission(path, in, Config::Ask); }
    cfg.known.removeIf([&](const QString &s) { return keyOf(s) == k; }); applyRules();
}

/** Namen aus dem Windows-DNS-Cache; hilft bei verschlüsseltem DNS. Läuft im Hintergrund. */
void Engine::refreshNames()
{
    if (m_namer && m_namer->isRunning()) return;
    m_namer.reset(QThread::create([this] { auto l = winsys::dnsCache(); QMetaObject::invokeMethod(this, [this, l = std::move(l)] { for (const auto &[ip, name] : l) if (m_table.name(ip).isEmpty()) m_table.setName(ip, name); }, Qt::QueuedConnection); }));
    m_namer->start(QThread::LowPriority);
}

void Engine::drain()
{
    for (const Packet &p : m_capture.take()) m_table.add(p);
    if (m_table.takeUnassigned()) poll(); // sofort nachsehen, kurze Verbindungen sind sonst schon wieder weg
    if (auto r = m_table.takePackets(); !r.empty()) emit packets(r);
}
void Engine::poll()
{
    const auto rows = winsys::connections(); feedShaper(rows); m_table.applyConnections(rows, QDateTime::currentMSecsSinceEpoch());
    for (const auto &f : m_table.flows()) {
        if (m_learning && !f->proc.exe.isEmpty()) {
            const QString k = f->proc.pid == 4 ? QStringLiteral("system") : keyOf(f->proc.path);
            if (!k.isEmpty() && f->external() && f->key.proto == 6) cfg.allowedIn.insert(k); else if (!k.isEmpty() && f->scope == Scope::Internet && f->origin == Origin::Out) cfg.allowedOut.insert(k);
        }
        if (f->proc.path.isEmpty() || cfg.known.contains(f->proc.path)) continue;
        cfg.known.insert(f->proc.path);
        if (!m_learning && cfg.notifyNew && !(cfg.ask && m_fw.active())) emit newProgram(f->proc);
    }
}
void Engine::tick()
{
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (m_learning && now - m_started > 60000) { m_learning = false; cfg.learned = true; applyRules(); }
    if (++m_ticks % 60 == 0) winsys::forgetProcesses();
    if (m_ticks % 5 == 0 && m_table.namesMissing()) refreshNames();
    if (m_ticks % 15 == 0) { // neue Adressen, z. B. nach Wiederverbinden
        m_adapters = adapters();
        for (const auto &a : m_adapters) if (a.id == m_adapter) { m_table.local.clear(); for (const QString &ip : a.ips) m_table.local.insert(Ip::parse(ip)); }
    }
    const auto old = cfg.rules.size();
    std::erase_if(cfg.rules, [&](const FwRule &r) { return r.until && r.until <= now; });
    if (cfg.rules.size() != old) applyRules();
    if (m_shaper.active()) m_shapeState = m_shaper.state(); record(now); m_table.tick(now); { double d = 0, u = 0; for (const auto &f : m_table.flows()) if (f->scope == Scope::Internet) { d += f->rd; u += f->ru; } const bool on = m_capture.isRunning(); stability.rate[0] = on ? d : -1; stability.rate[1] = on ? u : -1; } emit updated();
}
// ---- Leitung und Verlauf
void Engine::startPing(int i, const QString &ip)
{
    m_ping[i].reset(); m_line[i] = {}; if (ip.isEmpty() || ip == "0.0.0.0") return;
    m_ping[i] = std::make_unique<Pinger>(ip); connect(m_ping[i].get(), &Pinger::sample, this, [this, i](double ms) { const qint64 t = QDateTime::currentMSecsSinceEpoch(); m_line[i].add(t, ms); if (i == 1) m_shaper.ping(ms);
        if (!m_panic) if (const auto e = m_outage.add(i == 0, t, ms >= 0); e != diag::OutageDetector::None) { const auto &o = m_outage.current; const bool began = e == diag::OutageDetector::Began; if (!began) history.addOutage({o.start, o.end, o.router}); emit outage(began, o.router, began ? 0 : int((o.end - o.start) / 1000)); }
        emit pinged(i == 0, ms); }); m_ping[i]->start();
}
void Engine::setMonitor(bool on)
{
    if (cfg.monitor != on) { cfg.monitor = on; save(); }
    startPings();
}
void Engine::startPings()
{
    const bool on = cfg.monitor, tune = m_shaper.active() && cfg.shape.dynamic; m_outage.reset(); m_gateway = line::route().gateway; startPing(0, on ? m_gateway : QString()); startPing(1, on || tune ? QString(PingTarget) : QString()); if (tune) m_ping[1]->interval = 200; // die Regelung braucht dichtere Messwerte
}
// ---- Bandbreite
QString Engine::shapeName(int id) const { const QString k = shapeKey(id); return k.isEmpty() ? tr("Nicht zugeordnet") : QFileInfo(k).fileName(); }
int Engine::shapeId(const QString &path) { const QString k = Config::key(path); if (k.isEmpty()) return 0; auto &i = m_shapeIds[k]; if (!i) { m_shapeKeys << k; i = int(m_shapeKeys.size()); } return i; }
bool Engine::startShaper()
{
    QString dir = QCoreApplication::applicationDirPath() + "/windivert"; if (!QFileInfo::exists(dir + "/WinDivert.dll")) dir = QCoreApplication::applicationDirPath() + "/../third_party/windivert"; // im Entwicklungsordner
    m_shapeError.clear(); m_shapeState = {}; if (!m_shaper.start(dir, cfg.shape, &m_shapeError)) return false; applyBands(); feedShaper(winsys::connections()); return true;
}
void Engine::setShaping(bool on)
{
    cfg.shape.on = on; save(); if (on) { if (!m_shaper.active() && !startShaper()) emit message(tr("Bandbreitensteuerung startet nicht. %1").arg(m_shapeError), true); } else { m_shaper.stop(); m_shapeState = {}; } startPings(); emit shapingChanged();
}
void Engine::pauseShaping(bool p) { if (!cfg.shape.on) return; if (p) m_shaper.stop(); else if (!m_shaper.active()) startShaper(); m_shapeState = {}; startPings(); emit shapingChanged(); }
void Engine::setShape(const shape::Settings &s) { const bool ping = s.dynamic != cfg.shape.dynamic; cfg.shape = s; save(); m_shaper.configure(s); if (ping) startPings(); }
void Engine::setBand(const QString &k, const shape::Band &b) { if (b.empty()) cfg.bands.remove(k); else cfg.bands[k] = b; save(); applyBands(); }
void Engine::applyBands() { QHash<int, shape::Band> h; for (auto i = cfg.bands.begin(); i != cfg.bands.end(); ++i) h[shapeId(i.key())] = i.value(); m_shaper.setBands(h); }
/** Welcher eigene Port gehört welchem Programm? Kurz geschlossene bleiben für nachlaufende Pakete noch bekannt. */
void Engine::feedShaper(const std::vector<ConnRow> &rows)
{
    if (!m_shaper.active()) return; const qint64 now = QDateTime::currentMSecsSinceEpoch(); for (const auto &r : rows) m_shapePorts[quint32(r.proto) << 16 | r.lport] = {shapeId(winsys::process(r.pid).path), now}; m_shapePorts.removeIf([&](const auto &x) { return now - x.value().second > 10000; });
    QHash<quint32, int> p; for (auto i = m_shapePorts.begin(); i != m_shapePorts.end(); ++i) p[i.key()] = i->first; QHash<quint32, bool> rt; for (const auto &f : m_table.flows()) if (f->realtime() && !f->closed) rt[quint32(f->key.proto) << 16 | f->key.lport] = true; m_shaper.setPorts(std::move(p), std::move(rt));
}
/** Verkehr seit dem letzten Aufruf sammeln, einmal pro Minute schreiben; now = 0 schreibt den Rest. */
void Engine::record(qint64 now)
{
    QHash<quint64, Seen> seen;
    for (const auto &f : m_table.flows()) {
        if (f->scope != Scope::Internet) continue; const Seen old = m_seen.value(f->id, {0, 0}); seen.insert(f->id, {f->down, f->up}); const double d = double(f->down - old.down), u = double(f->up - old.up); if (d + u <= 0) continue;
        m_minDown += d; m_minUp += u; const QString n = f->proc.exe.isEmpty() ? tr("Unbekannt") : f->proc.exe; auto &p = m_use[n]; p.name = n; p.down += d; p.up += u;
    }
    m_seen = std::move(seen); const qint64 sec = now ? now / 1000 : QDateTime::currentSecsSinceEpoch(); if (!m_minute) m_minute = sec; if (now && sec - m_minute < 60) return;
    const auto &l = m_line[1]; const bool have = !l.v.empty(); history.addMinute({sec, m_minDown, m_minUp, have ? l.average() : -1, have && l.average() >= 0 ? l.jitter() : -1, have ? l.loss() : -1});
    std::vector<History::Program> v; for (const auto &p : m_use) v.push_back(p); if (!v.empty()) history.addUsage(sec, v); m_use.clear(); m_minDown = m_minUp = 0; m_minute = sec; emit historyChanged();
    if (cfg.monitor && now) if (const QString g = line::route().gateway; g != m_gateway) { m_gateway = g; startPing(0, g); } // anderes Netz
}

// ---- Firewall
void Engine::applyRules()
{
    save();
    if (!m_fw.active()) { emit message(tr("Regel gespeichert, aber die Firewall ist nicht aktiv. %1").arg(m_fw.error()), true); emit rulesChanged(); return; }
    const bool ok = [&] { Firewall::State s; s.rules = cfg.rules; s.blockInbound = cfg.blockInbound; s.panic = m_panic; s.ask = cfg.ask && !m_learning; auto o = cfg.allowedOut | m_onceOut, i = cfg.allowedIn | m_onceIn; s.out = QStringList(o.begin(), o.end()) + builtIn(); s.in = QStringList(i.begin(), i.end()); return m_fw.apply(s); }();
    if (!ok || !m_fw.error().isEmpty()) emit message(m_fw.error(), true);
    m_router.recheck(); emit rulesChanged();
}
void Engine::setPanic(bool on) { m_panic = on; m_outage.reset(); applyRules(); }
void Engine::setBlockInbound(bool on) { cfg.blockInbound = on; applyRules(); }
int Engine::ruleFor(const FwRule &r) const { for (size_t i = 0; i < cfg.rules.size(); ++i) if (cfg.rules[i].same(r)) return int(i); return -1; }
void Engine::addRule(FwRule r)
{
    r.path = QDir::toNativeSeparators(r.path);
    if (r.path.compare(QDir::toNativeSeparators(QCoreApplication::applicationFilePath()), Qt::CaseInsensitive) == 0) { emit message(tr("NetMonitor selbst lässt sich nicht sperren."), true); return; }
    if (const int i = ruleFor(r); i >= 0) cfg.rules[size_t(i)] = r; else cfg.rules.push_back(r);
    applyRules();
}
void Engine::removeRule(int i) { if (i >= 0 && i < int(cfg.rules.size())) { cfg.rules.erase(cfg.rules.begin() + i); applyRules(); } }
void Engine::enableRule(int i, bool on) { if (i >= 0 && i < int(cfg.rules.size())) { cfg.rules[size_t(i)].enabled = on; applyRules(); } }
const FwRule *Engine::ruleOn(const Flow &f) const
{
    for (const auto &r : cfg.rules) if (r.matches(f.proc.path, f.key.rip.str(), f.host, f.key.rport, true, f.key.lport, f.key.proto) || r.matches(f.proc.path, f.key.rip.str(), f.host, f.key.rport, false, f.key.lport, f.key.proto)) return &r;
    return nullptr;
}

// ---- Umleitung
QNetworkProxy Engine::toProxy(const ProxyDef &p)
{
    QNetworkProxy q(p.type == "http" ? QNetworkProxy::HttpProxy : QNetworkProxy::Socks5Proxy, p.host, quint16(p.port), p.user, p.pass);
    q.setCapabilities(q.capabilities() | QNetworkProxy::HostNameLookupCapability); // Namen löst der Proxy auf, nicht der PC
    return q;
}
Router::Decision Engine::decide(const ProcInfo &p, const QString &host, int port, const QString &ip) const
{
    if (m_fw.active()) { if (m_panic) return {Router::Decision::Block, {}, {}}; for (const auto &r : cfg.rules) if (r.matches(p.path, ip, host, port, true)) return {Router::Decision::Block, {}, {}};
        if (cfg.ask && !m_learning && !mayConnect(p.path)) { wantPermission({p.path, false, host, port}); return {Router::Decision::Block, {}, {}}; } }
    const QString t = cfg.routeFor(p.exe, host);
    if (t == "direct") return {};
    if (const ProxyDef *d = cfg.proxy(t)) return {Router::Decision::Proxy, toProxy(*d), d->name};
    return {Router::Decision::Block, {}, {}}; // auch bei gelöschtem Proxy: lieber gar nicht als ungeschützt
}
void Engine::setRouting(bool on)
{
    if (on) {
        if (!m_router.listen()) emit message(tr("Umleitung konnte nicht starten."), true);
        else {
            if (cfg.savedProxy.isEmpty()) { cfg.savedProxy = winsys::systemProxy(); save(); }
            if (!winsys::usePac(m_router.pacUrl())) emit message(tr("Windows-Proxy konnte nicht gesetzt werden."), true);
        }
    } else {
        if (!cfg.savedProxy.isEmpty()) winsys::setSystemProxy(cfg.savedProxy);
        cfg.savedProxy = {}; m_router.close();
    }
    cfg.routing = m_router.active(); save(); emit routingChanged();
}
void Engine::routesChanged() { save(); m_router.recheck(); emit routingChanged(); }
void Engine::testProxy(const ProxyDef &p)
{
    auto *s = new QTcpSocket(this); auto t = std::make_shared<QElapsedTimer>(); t->start(); const QString name = p.name;
    const auto done = [this, s, name](bool ok, const QString &m) { s->disconnect(this); s->abort(); s->deleteLater(); emit proxyTested(name, ok, m); };
    connect(s, &QTcpSocket::connected, this, [=] { done(true, tr("Erreichbar, Verbindungsaufbau in %1 ms").arg(t->elapsed())); });
    connect(s, &QTcpSocket::errorOccurred, this, [=] { done(false, s->errorString()); });
    QTimer::singleShot(12000, s, [=] { done(false, tr("Keine Antwort nach 12 Sekunden")); });
    s->setProxy(toProxy(p)); s->connectToHost("example.com", 443);
}
