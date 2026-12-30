#include "engine.h"
#include "rulestore.h"
#include "store.h"
#include "winsys.h"
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QSettings>
#include <QThread>
#include <cmath>

Engine::Engine(QObject *parent) : QObject(parent)
{
    m_soon.setSingleShot(true); connect(&m_soon, &QTimer::timeout, this, &Engine::save);
    connect(&m_drain, &QTimer::timeout, this, &Engine::drain); connect(&m_poll, &QTimer::timeout, this, &Engine::poll); connect(&m_tick, &QTimer::timeout, this, &Engine::tick);
    connect(&m_capture, &Capture::failed, this, [this](const QString &m) { emit message(m, true); QTimer::singleShot(5000, this, [this] { if (m_running && !m_capture.isRunning()) selectAdapter(cfg.adapter); }); });
    connect(&m_router, &Router::opened, this, [this](quint16 p, const ProcInfo &i, const QString &h, const QString &v) { m_table.setOwner(p, i, h, v); });
    connect(&m_router, &Router::closed, this, [this](quint16 p) { QTimer::singleShot(3000, this, [this, p] { m_table.dropOwner(p); }); });
    m_router.whoIs = [](quint16 cp, quint16 rp) { for (const auto &r : winsys::connections()) if (r.proto == 6 && r.lport == cp && r.rport == rp) return winsys::process(r.pid); return ProcInfo{}; };
    threats.announce = [this](const QHash<quint64, int> &f) { m_fw.setThreat(f); }; connect(&threats, &threat::Guard::changed, this, [this] { if (!threats.busy()) { m_checked.clear(); m_checkedAt = QDateTime::currentMSecsSinceEpoch(); m_router.recheck(); } emit threatChanged(); }); connect(&threats, &threat::Guard::failed, this, [this](const QString &t) { emit message(t, true); });
    m_router.adBlocked = [this](const QString &h, std::function<void(bool)> f) { if (!dns.filtering()) return f(false); dns.call("test", {{"Name", h}}, [f](bool ok, const QString &, const QJsonValue &v) { f(ok && v["verdict"]["blocked"].toBool()); }, 3000); };
    m_router.decide = [this](const ProcInfo &p, const QString &h, int port, const QString &ip) { return decide(p, h, port, ip); };
    m_router.origin = [this](const QString &p, quint16 port) -> std::optional<Router::Origin> { const auto o = m_catch.accept(Ip::parse(p), port); if (!o) return {}; return Router::Origin{o->ip.str(), o->port, winsys::process(o->pid)}; };
    m_router.released = [this](const QString &p, quint16 port) { m_catch.release(Ip::parse(p), port); }; m_router.byName = [this](const ProcInfo &p) { return cfg.namesMatter(p.exe); }; m_router.nameOf = [this](const QString &ip) { return m_table.name(Ip::parse(ip)); };
    m_table.geo = [this](const Ip &ip) { return m_geo.find(ip); }; m_table.procInfo = winsys::process;
    windowsProxy = winsys::systemProxy; paths.busy = [this] { return diag::Running::count > 0 || !otherTest().isEmpty(); }; connect(this, &Engine::routingChanged, &paths, &cpath::Meter::invalidate); connect(this, &Engine::adaptersChanged, &paths, &cpath::Meter::invalidate);
    bursts.second = [this](qint64 at, const auto &d, const auto &u, bool partial) { traffic.add(at, d, u, partial); };
    stability.environment = [this] { const auto s = effectiveShape(); return QJsonObject{{"bandwidth_control", m_shaper.active()}, {"mode", s.mode == shape::FqCodel ? "fq_codel" : "cake"}, {"download_mbit", s.down * 8 / 1e6}, {"upload_mbit", s.up * 8 / 1e6}, {"dynamic", s.dynamic}, {"low_latency", s.lowLatency}, {"proxy_routing", m_router.active()}}; };
}

void Engine::start(const QString &geoDir)
{
    m_running = true; m_started = QDateTime::currentMSecsSinceEpoch(); m_learning = !cfg.learned; paths.watch();
    m_fw.onDrop = [this](const Firewall::Drop &d) { QMetaObject::invokeMethod(this, [this, d] { if (d.threat) threatDrop(d); else if (d.fence) { noteBlocked(d.path, d.ip, m_table.name(Ip::parse(d.ip)), d.inbound); emit fenceChanged(); } else wantPermission(d); }, Qt::QueuedConnection); }; m_dataDir = geoDir;
    connect(&dns, &DnsLink::switched, this, [this] { if (m_running) applyRules(); }); dns.begin(true);
    connect(&m_fence, &fence::Guard::changed, this, [this] { m_fw.setFence(m_fence.filters()); m_router.recheck(); if (!m_fence.error().isEmpty()) emit message(m_fence.error(), true); emit fenceChanged(); });
    threats.start(QFileInfo(Config::file()).absolutePath() + "/threat");
    if (m_learning && cfg.ask) emit message(tr("Erster Start: Programme, die in der nächsten Minute online sind, gelten als erlaubt. Danach fragt NetMonitor bei jedem neuen."), false);
    if (!m_geo.open(geoDir)) emit message(tr("Standortdaten fehlen (Ordner data). Orte und Betreiber werden nicht angezeigt."), true);
    refreshNames();
    // Nach einem Absturz könnte Windows noch auf unseren Router zeigen.
    if (!cfg.savedProxy.isEmpty()) { winsys::setSystemProxy(cfg.savedProxy); cfg.savedProxy = {}; save(); }
    if (m_fw.open()) { applyRules(); if (cfg.fence.useful()) m_fence.apply(cfg.fence, m_dataDir, true); } else emit message(tr("Firewall ist nicht verfügbar. %1").arg(m_fw.error()), true);
    if (!m_fw.active()) threats.unavailable = m_fw.error().isEmpty() ? tr("Firewall ist nicht verfügbar.") : m_fw.error(); if (cfg.threat.expire(m_started)) save(); threats.apply(cfg.threat);
    selectAdapter(cfg.adapter);
    if (cfg.routing) setRouting(true);
    QDir().mkpath(QFileInfo(Config::file()).absolutePath());
    if (!history.open(QFileInfo(Config::file()).absolutePath() + "/history.db")) emit message(tr("Verlauf lässt sich nicht speichern: %1").arg(history.error()), true); else history.prune(m_started / 1000);
    m_backup.setSingleShot(true); connect(&m_backup, &QTimer::timeout, this, [this] { rulestore::snapshot(backupDir(), cfg.firewallJson(), QDateTime::currentMSecsSinceEpoch()); }); m_backup.start(2000);
    m_quota.load(cfg.quotaState); for (auto i = cfg.limits.begin(); i != cfg.limits.end(); ++i) for (int p = 0; p < 3; ++p) m_quota.seed(i.key(), p, history.used(i.key(), Quota::begin(p, m_started / 1000)), m_started / 1000); if (limitRules(m_started / 1000)) applyRules();
    if (cfg.shape.on && !startShaper()) emit message(tr("Bandbreitensteuerung ist nicht aktiv. %1").arg(m_shapeError), true);
    startPings(); connect(&home, &home::Home::trusted, this, [this](const QString &id) { cfg.fritzTrust = id; save(); }); home.setLogin(cfg.fritzUser, cfg.fritzPass, cfg.fritzHost, cfg.fritzTrust); home.setLookup(cfg.wanLookup); home.start(geoDir, QFileInfo(Config::file()).absolutePath() + "/home" + store::Ext);
    applyBurstLimit(); connect(this, &Engine::historyChanged, this, &Engine::applyBurstLimit); m_drain.start(100); m_poll.start(500); m_tick.start(1000); for (const auto &t : store::complaints()) emit message(t, true);
}
void Engine::demo(const QString &geoDir)
{
    struct App { const char *exe; std::vector<int> hosts; }; struct Host { const char *ip, *name, *org, *city, *code; int port; double down, up; };
    static const std::vector<Host> hosts{{"142.250.185.78", "www.youtube.com", "Google LLC", "Frankfurt am Main", "DE", 443, 160, 6}, {"142.250.185.68", "www.google.com", "Google LLC", "Frankfurt am Main", "DE", 443, 9, 3}, {"140.82.121.3", "github.com", "GitHub, Inc.", "Frankfurt am Main", "DE", 443, 6, 2}, {"185.15.59.224", "www.wikipedia.org", "Wikimedia Foundation", "Amsterdam", "NL", 443, 14, 2}, {"34.107.221.82", "www.mozilla.org", "Google LLC", "", "US", 443, 3, 1}, {"162.159.128.233", "gateway.discord.gg", "Cloudflare, Inc.", "", "US", 443, 8, 7}, {"162.159.135.232", "discord.com", "Cloudflare, Inc.", "", "US", 443, 5, 2},
        {"23.52.40.10", "store.steampowered.com", "Akamai", "", "NL", 443, 12, 2}, {"155.133.226.75", "cm.steampowered.com", "Valve Corporation", "", "DE", 443, 30, 4}, {"104.18.32.10", "launcher.epicgames.com", "Cloudflare, Inc.", "", "US", 443, 4, 1}, {"142.250.110.108", "imap.gmail.com", "Google LLC", "", "BE", 993, 2, 1}, {"160.79.104.10", "api.anthropic.com", "Anthropic, PBC", "", "US", 443, 22, 34}, {"192.168.1.1", "", "", "", "", 443, 1, 1}, {"192.168.1.40", "", "", "", "", 445, 14, 4}};
    static const std::vector<App> apps{{"chrome.exe", {0, 1, 2}}, {"firefox.exe", {3, 4}}, {"Discord.exe", {5, 6}}, {"steam.exe", {7, 8}}, {"EpicGamesLauncher.exe", {9}}, {"thunderbird.exe", {10}}, {"claude.exe", {11}}, {"System", {12, 13}}};
    static QHash<QString, QString> paths; for (const auto &r : winsys::connections()) { const auto p = winsys::process(r.pid); if (!p.path.isEmpty()) paths[p.exe.toLower()] = p.path; } for (const char *root : {"HKEY_LOCAL_MACHINE", "HKEY_CURRENT_USER"}) for (const auto &a : apps) { const QString x = QSettings(QString(root) + "\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\" + a.exe, QSettings::NativeFormat).value(".").toString().remove('"'); if (!x.isEmpty()) paths[QString(a.exe).toLower()] = x; } // echte Symbole, nur zum Zeichnen
    const Ip me = Ip::parse("192.168.1.20"); home.demo(); dnsDemo(dns); threats.demo(QDateTime::currentMSecsSinceEpoch()); cfg.threat = threats.settings();
    windowsProxy = [] { return QJsonObject(); }; cpath::Meter &meter = this->paths; meter.gap = 300; meter.route = [](const Ip &t, const Ip &from) { cpath::Route r; r.ok = r.bound = r.strict = true; r.link = cpath::Route::Physical; r.luid = 1; r.index = 1; r.adapter = "Ethernet"; r.source = from; r.onLink = scopeOf(t) == Scope::Lan; if (!r.onLink) r.next = Ip::parse("192.168.1.1"); return r; };
    meter.probe = [n = std::make_shared<std::atomic<int>>(0)](const diag::Ask &a, int max, int, const std::atomic<bool> *) { using R = diag::Reply; const int k = (*n)++; const auto hop = [&](const char *ip, double ms) { return R{ip, ms + .3 * (k % 3), a.ip == ip, R::Answer}; }; const bool mute = a.ip.startsWith("34."); QThread::msleep(250); std::vector<R> r{hop("192.168.1.1", .8), hop("62.155.242.1", 6.1), {}, hop(k % 3 == 1 ? "80.157.204.146" : "80.150.170.70", 11.8), hop("72.14.217.40", 12.6)}; if (!mute) r.push_back(R{a.ip, 13.4 + .4 * (k % 3), true, R::Answer}); r.resize(size_t(max)); return r; };
    (void)m_geo.open(geoDir); m_table.local = {me}; m_table.geo = [this](const Ip &ip) { for (const auto &h : hosts) if (ip.str() == h.ip) return GeoInfo{h.city, h.code, countryName(h.code), h.org}; return m_geo.find(ip); }; m_table.procInfo = [](quint32 pid) { const QString e = apps[size_t(pid / 100 - 1)].exe; return ProcInfo{pid, e, paths.value(e.toLower()), {}}; };
    std::vector<ConnRow> rows; std::vector<int> of; quint16 port = 51200; for (size_t a = 0; a < apps.size(); ++a) for (int h : apps[a].hosts) { const auto &x = hosts[size_t(h)]; if (*x.name) m_table.setName(Ip::parse(x.ip), x.name); rows.push_back({6, me, ++port, Ip::parse(x.ip), quint16(x.port), quint32(a + 1) * 100, false}); of.push_back(h); }
    const qint64 t = QDateTime::currentMSecsSinceEpoch(); const auto ping = [this](qint64 at, int k) { m_line[0].add(at, .9 + .5 * std::fabs(std::sin(k * 1.7))); m_line[1].add(at, 13 + 2.5 * std::sin(k * .9) + 1.5 * std::sin(k * 2.3)); }; for (int k = 0; k < 60; ++k) ping(t - (60 - k) * 1000, k); m_table.applyConnections(rows, t);
    connect(&m_drain, &QTimer::timeout, this, [this, rows, of, me, n = 0]() mutable { const qint64 at = QDateTime::currentMSecsSinceEpoch(); ++n; for (size_t i = 0; i < rows.size(); ++i) for (int out : {0, 1}) { const double kb = out ? hosts[size_t(of[i])].up : hosts[size_t(of[i])].down; const int every = kb > 30 ? 2 : kb > 5 ? 5 : 11; if (kb <= 0 || (n + int(i) * 3 + out) % every) continue; Packet p; p.proto = 6; p.ts = at; p.len = quint32(kb * 100 * every); const auto &r = rows[i]; p.src = out ? me : r.rip; p.dst = out ? r.rip : me; p.sport = out ? r.lport : r.rport; p.dport = out ? r.rport : r.lport; m_table.add(p); } if (auto r = m_table.takePackets(); !r.empty()) emit packets(r); }); disconnect(&m_drain, &QTimer::timeout, this, &Engine::drain); m_drain.start(100);
    disconnect(&m_tick, &QTimer::timeout, this, &Engine::tick); connect(&m_tick, &QTimer::timeout, this, [this, ping, k = 60]() mutable { const qint64 at = QDateTime::currentMSecsSinceEpoch(); ping(at, k++); m_table.tick(at); emit pinged(true, m_line[0].v.back().ms); emit pinged(false, m_line[1].v.back().ms); emit updated(); }); m_tick.start(1000);
}
void Engine::save() { m_soon.stop(); QString e; const bool ok = cfg.save(Config::file(), &e); if (!ok && e != m_saveError) emit message(tr("Einstellungen lassen sich nicht speichern: %1").arg(e), true); m_saveError = ok ? QString() : e; }
void Engine::shutdown()
{
    if (!m_running) return;
    dns.end(); paths.shutdown(); home.stop(); fine.shutdown(); stability.shutdown(); m_shaper.stop(); for (auto &p : m_ping) p.reset(); for (auto &p : m_more) p.reset();
    record(0); history.close(); m_running = false; m_drain.stop(); m_poll.stop(); m_tick.stop(); m_capture.stop(); if (m_namer) m_namer->wait(); if (m_cleaner) m_cleaner->wait();
    if (!cfg.savedProxy.isEmpty() && winsys::setSystemProxy(cfg.savedProxy)) cfg.savedProxy = {};
    m_router.close(); m_catch.stop(); m_fence.close(); threats.close(); m_fw.close(); save(); // erst die Verbindungen beenden, dann den Treiber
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
    const QString s = qEnvironmentVariable("SystemRoot") + "\\System32\\"; return {keyOf(QCoreApplication::applicationFilePath()), keyOf(s + "svchost.exe"), keyOf(s + "lsass.exe"), keyOf(DnsLink::exe()), "system"};
}
bool Engine::mayConnect(const QString &path) const { const QString k = keyOf(path); return cfg.allowedOut.contains(k) || m_onceOut.contains(k) || builtIn().contains(k); }
void Engine::wantPermission(Firewall::Drop d) const
{
    const QString k = keyOf(d.path) + (d.inbound ? "|in" : "|out"); if (m_asked.contains(k) || !cfg.ask || m_learning || d.path.isEmpty()) return;
    m_asked.insert(k); const_cast<Engine *>(this)->askTwin(d);
}
/** Dasselbe Programm war an einem anderen Ort schon erlaubt: Erlaubnis übernehmen statt noch einmal zu fragen. */
void Engine::askTwin(const Firewall::Drop &d)
{
    if (const QString p = Config::pattern(d.path); !p.isEmpty() && !cfg.apart.contains(keyOf(d.path))) if (const auto was = cfg.permission(p, d.inbound); was != Config::Ask) { setPermission(d.path, d.inbound, was); return; } // für alle Ordner dieser Art schon entschieden
    if (!cfg.mayInherit(d.path, d.inbound, twin::glance(d.path))) { emit permissionWanted(d); return; }
    m_twinReader.setMaxThreadCount(1); m_twinReader.start([this, d] { const auto id = twin::read(d.path); QMetaObject::invokeMethod(this, [this, d, id] {
        if (!m_running || cfg.permission(d.path, d.inbound) != Config::Ask || (d.inbound ? m_onceIn : m_onceOut).contains(keyOf(d.path))) return; if (!cfg.inherits(d.path, d.inbound, id)) { emit permissionWanted(d); return; }
        cfg.known.insert(d.path); setPermission(d.path, d.inbound, Config::Allowed); emit message(tr("%1 war schon an einem anderen Ort erlaubt und darf weiter ins Netz.").arg(QFileInfo(d.path).fileName()), false); }, Qt::QueuedConnection); });
}
void Engine::answer(const Firewall::Drop &d, Answer a)
{
    const QString k = keyOf(d.path);
    if (a == Later) return; // bleibt aufgehalten, nächste Frage nach dem Neustart
    m_asked.remove(k + (d.inbound ? "|in" : "|out"));
    if (a == Once) { (d.inbound ? m_onceIn : m_onceOut).insert(k); applyRules(); return; }
    if (a == Pattern) if (const QString p = Config::pattern(d.path); !p.isEmpty()) cfg.setPermission(p, d.inbound, Config::Allowed);
    cfg.known.insert(d.path); setPermission(d.path, d.inbound, a == Always || a == Pattern ? Config::Allowed : Config::Blocked);
}
void Engine::setAsk(bool on) { cfg.ask = on; m_asked.clear(); applyRules(); }
void Engine::setPermission(const QString &path, bool in, Config::Permission p)
{
    const QString k = keyOf(path); (in ? m_onceIn : m_onceOut).remove(k); m_asked.remove(k + (in ? "|in" : "|out")); cfg.setPermission(path, in, p); applyRules();
}
void Engine::forget(const QString &path)
{
    forgetPrograms({path});
}
void Engine::forgetPrograms(const QStringList &paths)
{
    QSet<QString> keys; for (const QString &p : paths) { const QString k = keyOf(p); if (k.isEmpty()) continue; keys.insert(k); m_onceIn.remove(k); m_onceOut.remove(k); m_asked.remove(k + "|in"); m_asked.remove(k + "|out"); }
    if (keys.isEmpty()) return; cfg.forget(keys); applyRules();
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
    for (const Packet &p : m_capture.take()) { m_table.add(p); const bool out = m_table.local.contains(p.src); bursts.add(out ? FlowKey{p.proto, p.src, p.sport, p.dst, p.dport} : FlowKey{p.proto, p.dst, p.dport, p.src, p.sport}, p.ts, out, p.len); }
    if (m_table.takeUnassigned()) poll(); // sofort nachsehen, kurze Verbindungen sind sonst schon wieder weg
    if (auto r = m_table.takePackets(); !r.empty()) emit packets(r);
}
void Engine::poll()
{
    auto rows = winsys::connections(); updateModes(rows); feedShaper(rows); if (m_catch.active()) std::erase_if(rows, [this](const ConnRow &r) { return m_catch.knows(r); }); // abgefangene erscheinen als Verbindung der Umleitung
    m_table.applyConnections(rows, QDateTime::currentMSecsSinceEpoch());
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
    if (++m_ticks % 60 == 0) { winsys::forgetProcesses(); m_kinds.clear(); m_known.clear(); }
    if (m_ticks % 30 == 10) cleanRules();
    if (m_ticks % 5 == 0 && m_table.namesMissing()) refreshNames();
    if (m_ticks % 15 == 0) { // neue Adressen, z. B. nach Wiederverbinden
        m_adapters = adapters();
        for (const auto &a : m_adapters) if (a.id == m_adapter) { m_table.local.clear(); for (const QString &ip : a.ips) m_table.local.insert(Ip::parse(ip)); }
    }
    if (cfg.threat.expire(now)) setThreat(cfg.threat); threats.tick(); scanThreats(now);
    collectBursts(now); if (fine.running() && !otherTest().isEmpty()) fine.stop();
    const auto old = cfg.rules.size();
    std::erase_if(cfg.rules, [&](const FwRule &r) { return r.until && r.until <= now; });
    if (cfg.rules.size() != old) applyRules();
    if (m_shaper.active()) m_shapeState = m_shaper.state(); record(now); checkLimits(now); m_table.tick(now); { double d = 0, u = 0; for (const auto &f : m_table.flows()) if (f->scope == Scope::Internet) { d += f->rd; u += f->ru; } const bool on = m_capture.isRunning(); stability.rate[0] = on ? d : -1; stability.rate[1] = on ? u : -1; } emit updated();
}
// ---- Leitung und Verlauf
void Engine::startPing(int i, const QString &ip)
{
    m_ping[i].reset(); m_line[i] = {}; if (ip.isEmpty() || ip == "0.0.0.0") return;
    m_ping[i] = std::make_unique<Pinger>(ip); connect(m_ping[i].get(), &Pinger::sample, this, [this, i](double ms) { const qint64 t = QDateTime::currentMSecsSinceEpoch(); m_line[i].add(t, ms); if (i == 1) m_shaper.ping(ms); answered(i, t, ms >= 0);
        emit pinged(i == 0, ms); }); m_ping[i]->start();
}
void Engine::answered(int target, qint64 t, bool ok)
{
        if (!m_panic) if (const auto e = m_outage.add(target, t, ok); e != diag::OutageDetector::None) { const auto &o = m_outage.current; const bool began = e == diag::OutageDetector::Began; if (!began) history.addOutage({o.start, o.end, o.router}); emit outage(began, o.router, began ? 0 : int((o.end - o.start) / 1000)); }
}
void Engine::setMonitor(bool on)
{
    if (cfg.monitor != on) { cfg.monitor = on; save(); }
    startPings();
}
void Engine::startPings()
{
    const bool on = cfg.monitor, tune = m_shaper.active() && cfg.shape.dynamic; m_outage.reset(); m_gateway = line::route().gateway; startPing(0, on ? m_gateway : QString()); startPing(1, on || tune ? QString(PingTarget) : QString()); if (tune) m_ping[1]->interval = 200; // die Regelung braucht dichtere Messwerte
    for (int i : {0, 1}) { m_more[i].reset(); if (!on) continue; m_more[i] = std::make_unique<Pinger>(QString(i ? "9.9.9.9" : "8.8.8.8")); connect(m_more[i].get(), &Pinger::sample, this, [this, i](double ms) { answered(2 + i, QDateTime::currentMSecsSinceEpoch(), ms >= 0); }); m_more[i]->start(); } // unabhängige Betreiber, damit ein einzelner Aussetzer nicht als Ausfall gilt
}
// ---- Bandbreite
QString Engine::shapeName(int id) const { const QString k = shapeKey(id); return k.isEmpty() ? tr("Nicht zugeordnet") : QFileInfo(k).fileName(); }
int Engine::shapeId(const QString &path) { const QString k = Config::key(path); if (k.isEmpty()) return 0; auto &i = m_shapeIds[k]; if (!i) { m_shapeKeys << k; i = int(m_shapeKeys.size()); } return i; }
QString Engine::driverDir() { const QString d = QCoreApplication::applicationDirPath() + "/windivert"; return QFileInfo::exists(d + "/WinDivert.dll") ? d : QCoreApplication::applicationDirPath() + "/../third_party/windivert"; } // im Entwicklungsordner
bool Engine::startShaper()
{
    m_shapeError.clear(); m_shapeState = {}; if (!m_shaper.start(driverDir(), effectiveShape(), &m_shapeError)) return false; applyBands(); feedShaper(winsys::connections()); return true;
}
void Engine::setShaping(bool on)
{
    cfg.shape.on = on; save(); if (on) { if (!m_shaper.active() && !startShaper()) emit message(tr("Bandbreitensteuerung startet nicht. %1").arg(m_shapeError), true); } else { m_shaper.stop(); m_shapeState = {}; } startPings(); emit shapingChanged();
}
void Engine::pauseShaping(bool p) { if (!cfg.shape.on) return; if (p) m_shaper.stop(); else if (!m_shaper.active()) startShaper(); m_shapeState = {}; startPings(); emit shapingChanged(); }
void Engine::setShape(const shape::Settings &s) { const bool ping = s.dynamic != cfg.shape.dynamic; cfg.shape = s; save(); applyModes(); if (ping) startPings(); }
void Engine::setBand(const QString &k, const shape::Band &b) { if (b.empty()) cfg.bands.remove(k); else cfg.bands[k] = b; save(); applyBands(); }
void Engine::applyBands() { QHash<int, shape::Band> h; const auto all = effectiveBands(); for (auto i = all.begin(); i != all.end(); ++i) h[shapeId(i.key())] = i.value(); m_shaper.setBands(h); }
// ---- Gaming und Streaming Mode
QMap<QString, shape::Band> Engine::effectiveBands() const { return modes::bands(cfg.bands, m_modes, cfg.reserve, cfg.shape.up); }
double Engine::reserved() const { double r = 0; const auto b = effectiveBands(); for (const auto &k : m_modes.streams) r += b.value(k).least[1]; return r; }
void Engine::applyModes() { m_shaper.configure(effectiveShape()); applyBands(); }
void Engine::setModes(bool g, bool s, double reserve) { cfg.gaming = g; cfg.streaming = s; cfg.reserve = std::max(6e4, reserve); save(); updateModes(winsys::connections()); applyModes(); }
void Engine::setGame(const QString &path, std::optional<bool> game) { const QString k = Config::key(path); if (game) cfg.games[k] = *game; else cfg.games.remove(k); m_modeSeen.remove(k); save(); updateModes(winsys::connections()); }
void Engine::updateModes(const std::vector<ConnRow> &rows)
{
    modes::Active a; if (cfg.gaming || cfg.streaming) {
        const qint64 now = QDateTime::currentMSecsSinceEpoch(); if (m_known.isEmpty() && m_kinds.isEmpty() && cfg.gaming) m_known = modes::knownGames();
        for (const auto &r : rows) if (const QString p = winsys::process(r.pid).path; !p.isEmpty()) m_modeSeen[Config::key(p)] = now;
        m_modeSeen.removeIf([&](const auto &x) { return now - x.value() > 30000; }); // Spiele öffnen und schließen Verbindungen, das Profil soll dabei nicht flattern
        for (auto i = m_modeSeen.begin(); i != m_modeSeen.end(); ++i) {
            auto k = m_kinds.find(i.key()); if (k == m_kinds.end()) k = m_kinds.insert(i.key(), modes::kindOf(i.key(), m_known)); modes::Kind v = *k; if (const auto g = cfg.games.constFind(i.key()); g != cfg.games.constEnd()) v = *g ? modes::Game : v == modes::Game ? modes::None : v;
            if (v == modes::Game && cfg.gaming) a.games << i.key(); if (v == modes::Stream && cfg.streaming) a.streams << i.key(); if (v == modes::Bulk && cfg.gaming) a.bulk << i.key(); }
        for (auto *l : {&a.games, &a.streams, &a.bulk}) l->sort(); }
    if (a == m_modes) return; m_modes = a; if (m_shaper.active()) applyModes();
}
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
        m_minDown += d; m_minUp += u; const QString n = f->proc.exe.isEmpty() ? tr("Unbekannt") : f->proc.exe; auto &p = m_use[n]; p.name = n; p.down += d; p.up += u; if (cfg.contacts) { const QString s = !f->host.isEmpty() ? History::site(f->host) : !f->geo.org.isEmpty() ? f->geo.org : f->key.rip.str(); auto &c = m_contacts[n + '\n' + s]; c.name = n; c.service = s; c.org = f->geo.org; c.country = f->geo.code; c.asn = f->geo.asn; c.down += d; c.up += u; } if (cfg.limits.contains(n.toLower())) m_quota.add(n.toLower(), d + u, now ? now / 1000 : QDateTime::currentSecsSinceEpoch());
    }
    m_seen = std::move(seen); const qint64 sec = now ? now / 1000 : QDateTime::currentSecsSinceEpoch(); if (!m_minute) m_minute = sec; if (now && sec - m_minute < 60) return;
    const auto &l = m_line[1]; const bool have = !l.v.empty(); history.addMinute({sec, m_minDown, m_minUp, have ? l.average() : -1, have && l.average() >= 0 ? l.jitter() : -1, have ? l.loss() : -1});
    std::vector<History::Program> v; for (const auto &p : m_use) v.push_back(p); if (!v.empty()) history.addUsage(sec, v); m_use.clear(); if (!m_contacts.isEmpty()) history.addContacts(sec, {m_contacts.cbegin(), m_contacts.cend()}); m_contacts.clear(); m_minDown = m_minUp = 0; m_minute = sec; emit historyChanged();
    if (cfg.monitor && now) if (const QString g = line::route().gateway; g != m_gateway) { m_gateway = g; startPing(0, g); } // anderes Netz
}

// ---- Firewall
void Engine::applyRules()
{
    save(); if (m_running) m_backup.start(2000);
    if (!m_fw.active()) { emit message(tr("Regel gespeichert, aber die Firewall ist nicht aktiv. %1").arg(m_fw.error()), true); emit rulesChanged(); return; }
    const bool ok = [&] { Firewall::State s; s.rules = activeRules(); s.blockInbound = cfg.blockInbound; s.panic = m_panic; s.ask = cfg.ask && !m_learning; auto o = cfg.allowedOut | m_onceOut, i = cfg.allowedIn | m_onceIn; s.out = QStringList(o.begin(), o.end()) + builtIn(); s.in = QStringList(i.begin(), i.end()); s.catchPort = m_router.catchPort(); s.dnsOnly = dns.strict(); s.dnsBlock = dns.strictAddrs; s.dns = {QDir::toNativeSeparators(QCoreApplication::applicationFilePath()), DnsLink::exe()}; return m_fw.apply(s); }();
    if (!ok || (!m_fw.error().isEmpty() && m_fw.error() != m_told)) emit message(m_fw.error(), true); m_told = m_fw.error(); // denselben Hinweis nicht bei jeder Änderung wiederholen
    m_router.recheck(); emit rulesChanged();
}
/** Regeln und Erlaubnisse löschen, deren Programm es nicht mehr gibt. Die Platte wird im Hintergrund gefragt. */
void Engine::cleanRules()
{
    if (m_cleaner && m_cleaner->isRunning()) return; m_cleaner.reset(QThread::create([this, all = cfg.programs(), allowed = cfg.allowedOut | cfg.allowedIn, twins = cfg.twins] { QSet<QString> absent; for (const auto &p : all) if (winsys::fileGone(p)) absent.insert(p);
        QHash<QString, twin::Id> read; for (const auto &p : allowed) { if (read.size() >= 5) break; /* der Rest beim nächsten Mal, das schont die Platte */ const auto g = twin::glance(p); const auto old = twins.value(p); if (g.size > 0 && (g.size != old.size || g.time != old.time)) read[p] = twin::read(p); }
        QMetaObject::invokeMethod(this, [this, absent, read] {
        if (!m_running) return; if (cfg.learnTwins(read)) save(); const auto gone = m_goneList.due(absent, QDateTime::currentMSecsSinceEpoch()); if (gone.isEmpty()) return; QStringList names; for (const auto &r : cfg.rules) if (!r.path.isEmpty() && gone.contains(Config::key(r.path)) && !names.contains(r.program())) names << r.program();
        cfg.forget(gone); if (m_fw.active()) applyRules(); else { save(); m_backup.start(2000); emit rulesChanged(); } if (!names.isEmpty()) emit message(tr("Regeln gelöscht, weil es das Programm nicht mehr gibt: %1").arg(names.join(", ")), false); }, Qt::QueuedConnection); })); m_cleaner->start(QThread::LowPriority);
}
void Engine::setFence(const fence::Settings &s) { cfg.fence = s; save(); if (m_running) m_backup.start(2000); m_fence.apply(s, m_dataDir, m_fw.active()); emit fenceChanged(); }
void Engine::setThreat(threat::Settings s) { if (!s.in && !s.out) return; s.expire(QDateTime::currentMSecsSinceEpoch()); cfg.threat = s; save(); if (m_running) m_backup.start(2000); threats.apply(s); emit threatChanged(); }
/** Ein eigener Filter hat zugegriffen. Ohne Programm in der Meldung wird keines geraten. */
void Engine::threatDrop(const Firewall::Drop &d)
{
    threat::Hit h; h.first = h.last = d.at > 0 ? d.at : QDateTime::currentMSecsSinceEpoch(); h.dir = d.inbound ? threat::In : threat::Out; h.path = d.path; h.program = QFileInfo(d.path).fileName(); h.ip = Ip::parse(d.ip); h.port = d.port; h.proto = d.proto; h.blocked = true; h.filter = d.threat; h.host = m_table.name(h.ip); threats.describe(&h);
    if (!d.inbound && Config::key(d.path) == Config::key(QCoreApplication::applicationFilePath())) h.note = tr("Verbindung der eigenen Umleitung. Welches Programm sie wollte, nennt Windows hier nicht."); threats.log.add(h); emit threatChanged();
}
/** Beobachtete Verbindungen gegen die Listen halten. Was der eigene Filter sperrt, meldet Windows selbst und zählt hier nicht. */
void Engine::scanThreats(qint64 now)
{
    if (!cfg.threat.on || threats.isDemo()) return; bool news = false; QSet<quint64> seen, told; for (const auto &f : m_table.flows()) {
        if (m_reported.contains(f->id)) { told.insert(f->id); continue; } if (m_checked.contains(f->id)) { seen.insert(f->id); continue; } if (f->scope != Scope::Internet) continue; const int dir = f->origin == Origin::Out ? threat::Out : f->origin == Origin::In ? threat::In : threat::Unknown;
        if (!threats.match(f->key.rip, dir) || threats.blocks(f->key.rip, dir)) { if (dir) seen.insert(f->id); continue; } if ((!f->hasPid || !dir) && !f->closed && now - f->first < 3000) continue; // Programm und Richtung stehen oft erst kurz danach fest
        told.insert(f->id); threat::Hit h; h.first = h.last = std::max(f->first, m_checkedAt); h.dir = dir; h.path = QDir::toNativeSeparators(f->proc.path); h.program = f->proc.exe; h.ip = f->key.rip; h.port = dir == threat::In ? f->key.lport : f->key.rport; h.proto = f->key.proto; h.host = f->via.isEmpty() ? f->host : m_table.name(f->key.rip); if (!f->via.isEmpty()) h.note = tr("Die Gegenstelle ist der Proxy „%1“. Über das Ziel dahinter sagt dieser Treffer nichts.").arg(f->via); threats.describe(&h); threats.log.add(h); news = true; }
    m_checked = std::move(seen); m_reported = std::move(told); if (news) emit threatChanged();
}
void Engine::noteBlocked(const QString &path, const QString &ip, const QString &host, bool in) const
{
    const qint64 now = QDateTime::currentMSecsSinceEpoch(); for (auto i = m_blocked.begin(); i != m_blocked.end(); ++i) if (i->ip == ip && i->path == path && i->inbound == in) { auto b = *i; ++b.count; b.at = now; if (!host.isEmpty()) b.host = host; m_blocked.erase(i); m_blocked.push_front(b); return; }
    const auto g = m_geo.find(Ip::parse(ip)); m_blocked.push_front({now, path, ip, host, g.country, g.org, in, 1}); if (m_blocked.size() > 200) m_blocked.pop_back();
}
void Engine::applyBurstLimit() { for (bool up : {false, true}) { const double s = lineSpeed(up); bursts.limit[up] = cfg.burstLeast > 0 ? cfg.burstLeast : s > 0 ? std::max(1.25e5, s / 2) : 12.5e6; } }
double Engine::lineSpeed(bool up) const { const auto t = history.tests(1); return t.empty() ? 0 : up ? t[0].up : t[0].down; }
void Engine::setPanic(bool on) { m_panic = on; m_outage.reset(); if (on) fine.hold(true); applyRules(); if (!on) fine.hold(false); }
QString Engine::otherTest() const { return stability.busy() ? tr("Stabilitätstest") : BloatTest::anyRunning() ? tr("Lasttest") : QString(); }
void Engine::collectBursts(qint64 now)
{
    bursts.tick(now); const quint64 lost = m_capture.dropped(); traffic.watch(now, m_capture.isRunning() && lost <= m_lost); m_lost = lost; // verworfene Pakete sind auch eine Lücke
    for (auto &b : bursts.take()) { const auto f = m_table.flows().value(b.key); b.who = f ? f->label() + ", " + f->hostLabel() : b.key.rip.str(); brief::Event e; e.start = b.at; e.last = b.at + b.ms; e.end = e.last; e.peak = b.peak; e.count = b.count; e.load = std::make_shared<burst::Event>(std::move(b)); shorts.add(std::move(e)); }
}
void Engine::setBlockInbound(bool on) { cfg.blockInbound = on; applyRules(); }
int Engine::ruleFor(const FwRule &r) const { for (size_t i = 0; i < cfg.rules.size(); ++i) if (cfg.rules[i].same(r)) return int(i); return -1; }
void Engine::addRule(FwRule r)
{
    r.path = r.path.isEmpty() ? QString() : QDir::toNativeSeparators(QDir::cleanPath(r.path.trimmed()));
    if (r.path.compare(QDir::toNativeSeparators(QCoreApplication::applicationFilePath()), Qt::CaseInsensitive) == 0) { emit message(tr("NetMonitor selbst lässt sich nicht sperren."), true); return; }
    if (const int i = ruleFor(r); i >= 0) cfg.rules[size_t(i)] = r; else cfg.rules.push_back(r);
    applyRules();
}
void Engine::changeRulePath(int i, const QString &path)
{
    if (i < 0 || i >= int(cfg.rules.size())) return;
    FwRule r = cfg.rules[size_t(i)]; r.path = path.isEmpty() ? QString() : QDir::toNativeSeparators(QDir::cleanPath(path.trimmed()));
    if (!r.usable() || Config::key(r.path) == Config::key(QCoreApplication::applicationFilePath())) return;
    cfg.rules.erase(cfg.rules.begin() + i);
    if (ruleFor(r) < 0) cfg.rules.insert(cfg.rules.begin() + std::min(i, int(cfg.rules.size())), r);
    applyRules();
}
bool Engine::changeProgramPath(const QString &oldPath, const QString &newPath)
{
    if (Config::key(newPath) == Config::key(QCoreApplication::applicationFilePath()) || !cfg.moveProgramPath(oldPath, newPath)) return false;
    const QString old = Config::key(oldPath); m_onceIn.remove(old); m_onceOut.remove(old); m_asked.remove(old + "|in"); m_asked.remove(old + "|out");
    applyRules(); return true;
}
void Engine::removeRule(int i) { if (i >= 0 && i < int(cfg.rules.size())) { cfg.rules.erase(cfg.rules.begin() + i); applyRules(); } }
void Engine::removeRules(const QSet<int> &rows) { if (rows.isEmpty()) return; bool changed = false; for (int i = int(cfg.rules.size()) - 1; i >= 0; --i) if (rows.contains(i)) { cfg.rules.erase(cfg.rules.begin() + i); changed = true; } if (changed) applyRules(); }
void Engine::enableRule(int i, bool on) { if (i >= 0 && i < int(cfg.rules.size())) { cfg.rules[size_t(i)].enabled = on; applyRules(); } }
cpath::Facts Engine::pathFacts(const cpath::Endpoint &e) const
{
    cpath::Facts f; const QString ip = e.key.rip.str(), path = QDir::toNativeSeparators(e.proc.path); const bool in = e.back(); f.own = e.proc.pid == quint32(QCoreApplication::applicationPid()); f.routing = m_router.active() || m_catch.active();
    const bool any = cfg.defaultTarget != "direct" || std::any_of(cfg.routes.begin(), cfg.routes.end(), [](const RouteRule &r) { return r.enabled && r.target != "direct"; });
    f.redirect = f.routing && !f.own && !in && (e.proc.exe.isEmpty() ? any : e.host.isEmpty() ? cfg.mayRoute(e.proc.exe) : cfg.routeFor(e.proc.exe, e.host) != "direct");
    if (e.key.proto == 6 && !in) {
        for (const auto &p : cfg.proxies) if (cpath::isProxy((p.host.contains(':') ? '[' + p.host + ']' : p.host) + ':' + QString::number(p.port), e.key.rip, e.key.rport, m_table.name(e.key.rip))) f.proxy = p.name;
        const auto w = windowsProxy(); const int flags = w["flags"].toInt(); const QString pac = w["pac"].toString(); if (f.proxy.isEmpty() && (flags & 2) && cpath::isProxy(w["server"].toString(), e.key.rip, e.key.rport, m_table.name(e.key.rip))) f.proxy = cpath::withPort(e.key.rip, e.key.rport);
        f.script = (flags & 4) && !pac.isEmpty() && !(m_router.active() && pac.startsWith(m_router.pacUrl()));
    }
    Flow q; q.key = e.key; q.proc = e.proc; q.host = e.host; const FwRule *r = ruleOn(q); const auto is = [&](cpath::Fire k, const QString &t) { f.fire = k; f.reason = t; };
    for (const auto &b : blocked()) if (b.ip == ip && b.inbound == in && b.at >= e.first && b.at + 3000 >= e.last && QDir::toNativeSeparators(b.path).compare(path, Qt::CaseInsensitive) == 0) { f.seen = b.at; break; }
    if (m_panic) is(cpath::Fire::Blocked, tr("Alles sperren ist eingeschaltet.")); else if (r) is(r->pause ? cpath::Fire::Paused : cpath::Fire::Blocked, m_fw.active() ? tr("Eine Regel in NetMonitor trifft zu.") : tr("Eine Regel trifft zu, die Firewall ist aber nicht aktiv.")); else if (m_fence.blocks(path, e.key.rip)) is(cpath::Fire::Blocked, tr("Die Sperre für Länder und Netzbetreiber trifft zu.")); else if (threats.blocks(e.key.rip, in ? threat::In : threat::Out)) is(cpath::Fire::Blocked, tr("Der Bedrohungsschutz sperrt diese Gegenstelle."));
    else if (f.seen) is(cpath::Fire::Blocked, tr("Eine Sperre wurde beobachtet.")); else if (m_fw.active() && cfg.ask && !path.isEmpty() && cfg.permission(path, in) == Config::Allowed) is(cpath::Fire::Allowed, tr("Das Programm ist in NetMonitor freigegeben."));
    return f;
}
const FwRule *Engine::ruleOn(const Flow &f) const
{
    for (const auto *l : {&cfg.rules, &m_quotaRules}) for (const auto &r : *l) if (r.matches(f.proc.path, f.key.rip.str(), f.host, f.key.rport, true, f.key.lport, f.key.proto) || r.matches(f.proc.path, f.key.rip.str(), f.host, f.key.rport, false, f.key.lport, f.key.proto)) return &r;
    return nullptr;
}

bool Engine::quiet() const
{
    if (stability.busy()) return false; double rate = 0; for (const auto &f : m_table.flows()) { if (f->closed) continue; if (f->realtime()) return false; if (f->scope == Scope::Internet) rate += f->rd + f->ru; const auto k = modes::kindOf(f->proc.path); if (k == modes::Game || k == modes::Stream) return false; } return !m_router.active() || m_router.tunnels() == 0 || rate < 200000; // umgeleitete Downloads brächen ab
}
// ---- Datenlimits und Sicherungen
QString Engine::backupDir() { return QFileInfo(Config::file()).absolutePath() + "/rules"; }
void Engine::restoreRules(const QJsonObject &f, bool add)
{
    rulestore::snapshot(backupDir(), cfg.firewallJson(), QDateTime::currentMSecsSinceEpoch()); cfg.setFirewallJson(f, add); m_fence.apply(cfg.fence, m_dataDir, m_fw.active()); threats.apply(cfg.threat); if (!add) { m_onceOut.clear(); m_onceIn.clear(); m_learning = false; } m_asked.clear(); applyRules(); // der jetzige Stand bleibt als Version erhalten
}
void Engine::setLimit(const QString &name, const DataLimit &l)
{
    const QString n = name.toLower(); const qint64 now = QDateTime::currentSecsSinceEpoch(); m_quota.forget(n); if (l.any()) { cfg.limits[n] = l; double open = 0; for (auto i = m_use.begin(); i != m_use.end(); ++i) if (i.key().compare(n, Qt::CaseInsensitive) == 0) open += i->down + i->up; for (int p = 0; p < 3; ++p) m_quota.seed(n, p, history.used(n, Quota::begin(p, now)) + open, now); } else cfg.limits.remove(n);
    cfg.quotaState = m_quota.json(); save(); checkLimits(now * 1000); emit limitsChanged();
}
void Engine::liftLimit(const QString &name) { const QString n = name.toLower(); const qint64 now = QDateTime::currentSecsSinceEpoch(); m_quota.lift(n, cfg.limits.value(n), now); cfg.quotaState = m_quota.json(); save(); if (limitRules(now)) applyRules(); emit limitsChanged(); }
/** Sperren für Programme über ihrem Limit; true, wenn sich etwas geändert hat. */
bool Engine::limitRules(qint64 now)
{
    std::vector<FwRule> r; for (auto i = cfg.limits.begin(); i != cfg.limits.end(); ++i) if (const auto until = m_quota.blockedUntil(i.key(), *i, now)) {
        QSet<QString> paths; const auto add = [&](const QString &p) { if (!p.isEmpty() && QFileInfo(p).fileName().compare(i.key(), Qt::CaseInsensitive) == 0) paths.insert(QDir::toNativeSeparators(p).toLower()); }; for (const auto &f : m_table.flows()) add(f->proc.path); for (const auto &p : cfg.known) add(p); for (const auto &p : cfg.allowedOut) add(p);
        for (const auto &p : paths) if (!builtIn().contains(keyOf(p)) && p.compare(QDir::toNativeSeparators(QCoreApplication::applicationFilePath()), Qt::CaseInsensitive)) { FwRule x; x.path = p; x.until = *until * 1000; r.push_back(x); } }
    std::sort(r.begin(), r.end(), [](const FwRule &a, const FwRule &b) { return a.path < b.path; }); const bool same = r.size() == m_quotaRules.size() && std::equal(r.begin(), r.end(), m_quotaRules.begin(), [](const FwRule &a, const FwRule &b) { return a.path == b.path && a.until == b.until; }); m_quotaRules = std::move(r); return !same;
}
void Engine::checkLimits(qint64 now)
{
    if (cfg.limits.isEmpty() && m_quotaRules.empty()) return; const qint64 sec = now / 1000; const auto ev = m_quota.check(cfg.limits, sec); if (limitRules(sec)) applyRules(); if (ev.empty()) return; cfg.quotaState = m_quota.json(); save();
    for (const auto &x : ev) emit limitReached(x.name, x.period, x.percent, std::any_of(m_quotaRules.begin(), m_quotaRules.end(), [&](const FwRule &r) { return QFileInfo(r.path).fileName() == x.name; })); emit limitsChanged();
}

// ---- Umleitung
QNetworkProxy Engine::toProxy(const ProxyDef &p)
{
    QNetworkProxy q(p.type == "http" ? QNetworkProxy::HttpProxy : QNetworkProxy::Socks5Proxy, p.host, quint16(p.port), p.user, p.pass);
    q.setCapabilities(q.capabilities() | QNetworkProxy::HostNameLookupCapability); // Namen löst der Proxy auf, nicht der PC
    return q;
}
Router::Decision Engine::decide(const ProcInfo &p, const QString &host, int port, const QString &ip)
{
    if (m_fw.active()) { if (m_panic) return {Router::Decision::Block, {}, {}}; for (const auto &r : activeRules()) if (r.matches(p.path, ip, host, port, true)) return {Router::Decision::Block, {}, {}};
        if (!ip.isEmpty() && m_fence.blocks(p.path, Ip::parse(ip))) { noteBlocked(p.path, ip, host == ip ? QString() : host, false); return {Router::Decision::Block, {}, {}}; }
        if (const Ip to = Ip::parse(ip); !ip.isEmpty() && threats.blocks(to, threat::Out)) { threat::Hit h; h.first = h.last = QDateTime::currentMSecsSinceEpoch(); h.dir = threat::Out; h.path = QDir::toNativeSeparators(p.path); h.program = p.exe; h.ip = to; h.port = port; h.proto = 6; h.blocked = true; h.host = host == ip ? QString() : host; h.note = tr("Von der eigenen Umleitung abgelehnt, bevor Daten flossen."); if (m_router.rechecking()) h.note = tr("Eine bestehende Verbindung der eigenen Umleitung wurde beendet."); threats.describe(&h); threats.log.add(h); emit threatChanged(); return {Router::Decision::Block, {}, {}}; }
        if (cfg.ask && !m_learning && !mayConnect(p.path)) { wantPermission({p.path, false, host, port}); return {Router::Decision::Block, {}, {}}; } }
    const QString t = cfg.routeFor(p.exe, host);
    if (t == "direct") return {};
    if (const ProxyDef *d = cfg.proxy(t)) {
        if (const Ip to = Ip::parse(ip); !ip.isEmpty() && !m_router.rechecking() && !threats.blocks(to, threat::Out) && threats.match(to, threat::Out)) { threat::Hit h; h.first = h.last = QDateTime::currentMSecsSinceEpoch(); h.dir = threat::Out; h.path = QDir::toNativeSeparators(p.path); h.program = p.exe; h.ip = to; h.port = port; h.proto = 6; h.host = host == ip ? QString() : host; h.note = tr("Läuft über den Proxy „%1“.").arg(d->name); threats.describe(&h); threats.log.add(h); emit threatChanged(); } // in den Verbindungen steht sonst nur der Proxy
        return {Router::Decision::Proxy, toProxy(*d), d->name};
    }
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
        cfg.savedProxy = {}; m_router.close(); stopCatch();
    }
    if (QString e; on && m_router.active() && cfg.catchAll && !startCatch(&e)) emit message(tr("Programme ohne Windows-Proxy lassen sich nicht umleiten. %1").arg(e), true);
    if (on) { catchRules(); cutDirect(); } cfg.routing = m_router.active(); save(); emit routingChanged();
}
// Programme, die den Windows-Proxy ignorieren, holt der Treiber herein.
void Engine::setCatchAll(bool on)
{
    cfg.catchAll = on; save(); if (!on) stopCatch(); else if (QString e; m_router.active() && !startCatch(&e)) emit message(tr("Programme ohne Windows-Proxy lassen sich nicht umleiten. %1").arg(e), true); if (on) cutDirect(); emit routingChanged();
}
bool Engine::startCatch(QString *e)
{
    if (m_catch.active()) return true; if (!m_fw.active()) { *e = m_fw.error(); return false; } // ohne Freigabe käme nichts bei uns an
    if (!m_router.listenCatch()) { *e = tr("Umleitung konnte nicht starten."); return false; } applyRules(); catchRules(); if (m_catch.start(driverDir(), m_router.catchPort(), e)) return true; m_router.closeCatch(); applyRules(); return false;
}
void Engine::stopCatch() { const bool on = m_catch.active(); m_router.closeCatch(); m_catch.stop(); if (on && m_fw.active()) applyRules(); }
void Engine::catchRules()
{
    QSet<quint16> own; for (const auto &p : cfg.proxies) { const Ip ip = Ip::parse(p.host); if (p.host.compare("localhost", Qt::CaseInsensitive) == 0 || (!ip.isNull() && ((!ip.v6 && ip.b[0] == 127) || ip == Ip::parse("::1")))) own.insert(quint16(p.port)); }
    Config c; c.routes = cfg.routes; c.defaultTarget = cfg.defaultTarget; m_catch.setRules([c](const QString &exe) { return exe.compare("netmonitor-dns.exe", Qt::CaseInsensitive) != 0 && c.mayRoute(exe); } /* sonst bräuchte der Proxy den DNS-Dienst und der den Proxy */, own);
}
/** Offene Verbindungen, die jetzt woandershin gehören, beenden: Das Programm baut sie sofort neu auf, dann über die Umleitung. Sonst gälte eine Regel erst nach Minuten. */
void Engine::cutDirect()
{
    if (!m_router.active()) return; const auto rows = winsys::connections(); const quint32 self = quint32(QCoreApplication::applicationPid());
    for (const auto &r : rows) {
        if (r.proto != 6 || r.listening || !r.pid || r.pid == self || scopeOf(r.rip) != Scope::Internet || m_catch.knows(r)) continue;
        const QString exe = winsys::process(r.pid).exe, name = m_table.name(r.rip); if (exe.isEmpty() || !(name.isEmpty() ? cfg.mayRoute(exe) : cfg.routeFor(exe, name) != "direct") || m_catch.serves(r.pid, rows)) continue;
        const FlowKey k{6, r.lip, r.lport, r.rip, r.rport}; if (!m_fw.disconnect(k) && m_catch.active()) m_catch.cut(k); // Windows trennt so nur IPv4
    }
}
void Engine::routesChanged() { save(); catchRules(); m_router.recheck(); cutDirect(); emit routingChanged(); }
void Engine::testProxy(const ProxyDef &p)
{
    auto *s = new QTcpSocket(this); auto t = std::make_shared<QElapsedTimer>(); t->start(); const QString name = p.name;
    const auto done = [this, s, name](bool ok, const QString &m) { s->disconnect(this); s->abort(); s->deleteLater(); emit proxyTested(name, ok, m); };
    connect(s, &QTcpSocket::connected, this, [=] { done(true, tr("Erreichbar, Verbindungsaufbau in %1 ms").arg(t->elapsed())); });
    connect(s, &QTcpSocket::errorOccurred, this, [=] { done(false, s->errorString()); });
    QTimer::singleShot(12000, s, [=] { done(false, tr("Keine Antwort nach 12 Sekunden")); });
    s->setProxy(toProxy(p)); s->connectToHost("example.com", 443);
}
