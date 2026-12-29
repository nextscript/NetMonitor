#include "shaper.h"
#include <QDir>
#include <QFile>
#define NOMINMAX
#define WINDIVERTEXPORT extern
#include "../third_party/windivert/windivert.h"
#include <timeapi.h>

namespace shape {
static constexpr int Realtime = -1, Shared = -2; static constexpr double Quantum = 1514;
double headroom(bool low) { return low ? .85 : .92; }

int Queue::slot(const Pkt &p) const
{
    const auto it = m_bands.find(p.app); const bool own = it != m_bands.end() && (it->limit[direction] > 0 || it->least[direction] > 0); if (own) return p.app; // Grenzen gelten auch für Anrufe
    if (mode == FqCodel) return Shared; return p.realtime ? Realtime : p.app;
}
double Queue::weight(int id, const App &a) const { if (id == Realtime) return 16; return mode == FqCodel ? 1 : a.band.prio == 2 ? 4 : a.band.prio == 0 ? .25 : 1; }
void Queue::setBand(int app, const Band &b) { if (b.empty()) m_bands.remove(app); else m_bands[app] = b; if (auto i = m_apps.find(app); i != m_apps.end()) i->second.band = b; }
void Queue::push(Pkt p, double now)
{
    const int id = slot(p); auto [it, isNew] = m_apps.try_emplace(id); App &a = it->second; if (isNew) { a.band = m_bands.value(id); a.refill = now; }
    if (!a.bytes) a.vtime = std::max(a.vtime, m_vtime); // wer pausiert hat, holt nichts nach
    Flow &f = a.flows[p.flow]; p.at = now; f.bytes += p.size; a.bytes += p.size; m_bytes += p.size; const uint64_t key = p.flow; f.q.push_back(std::move(p));
    if (!f.listed) { f.listed = true; f.deficit = Quantum; a.fresh.push_back(key); } while (m_bytes > maxBytes) dropFattest();
}
void Queue::head(App &a, Flow &f, Pkt &out) { out = std::move(f.q.front()); f.q.pop_front(); f.bytes -= out.size; a.bytes -= out.size; m_bytes -= out.size; }
void Queue::dropFattest()
{
    App *a = nullptr; Flow *f = nullptr; for (auto &[i, x] : m_apps) if (!a || x.bytes > a->bytes) a = &x; if (!a) return; for (auto &[k, x] : a->flows) if (!f || x.bytes > f->bytes) f = &x; if (!f || f->q.empty()) return; Pkt p; head(*a, *f, p); ++m_drops; ++a->info.drops;
}
/** CoDel (RFC 8289): erst wenn Pakete länger als interval über target warten, wird verworfen. */
bool Queue::codel(App &a, Flow &f, double now, Pkt &out)
{
    const auto fetch = [&](bool &ok) { ok = false; if (f.q.empty()) { f.above = 0; return false; } head(a, f, out); if (now - out.at < target || f.bytes <= Quantum) f.above = 0; else if (!f.above) f.above = now + interval; else ok = now >= f.above; return true; };
    const auto drop = [&] { ++m_drops; ++a.info.drops; }; const auto law = [&](double t) { return t + interval / std::sqrt(double(f.count)); }; bool ok; if (!fetch(ok)) { f.dropping = false; return false; }
    if (f.dropping) { if (!ok) f.dropping = false; else while (f.dropping && now >= f.next) { drop(); ++f.count; if (!fetch(ok)) { f.dropping = false; return false; } if (!ok) f.dropping = false; else f.next = law(f.next); } }
    else if (ok) { drop(); const bool more = fetch(ok); f.dropping = true; const uint32_t d = f.count - f.last; f.count = d > 1 && now - f.next < 16 * interval ? d : 1; f.next = law(now); f.last = f.count; if (!more) { f.dropping = false; return false; } }
    return true;
}
/** Faire Reihenfolge der Verbindungen eines Programms; neue und dünne zuerst (FQ-CoDel, RFC 8290). */
bool Queue::take(App &a, double now, Pkt &out)
{
    while (!a.fresh.empty() || !a.old.empty()) {
        auto &l = a.fresh.empty() ? a.old : a.fresh; const uint64_t k = l.front(); const bool fresh = &l == &a.fresh; auto it = a.flows.find(k); if (it == a.flows.end()) { l.pop_front(); continue; } Flow &f = it->second;
        if (f.deficit <= 0) { f.deficit += Quantum; l.pop_front(); a.old.push_back(k); continue; }
        if (!codel(a, f, now, out)) { l.pop_front(); if (fresh && !a.old.empty()) a.old.push_back(k); else a.flows.erase(it); continue; }
        f.deficit -= out.size; return true;
    }
    return false;
}
bool Queue::pop(double now, Pkt &out, double &wait)
{
    const int d = direction; wait = 1; if (!m_bytes) { m_delay *= .9; return false; } if (rate > 0 && now < m_next) { wait = m_next - now; return false; }
    for (;;) {
        App *best = nullptr; int id = 0; double soon = 1e18; bool assured = false; double most = 0;
        for (auto &[i, a] : m_apps) {
            if (!a.bytes) continue; const double lim = a.band.limit[d], least = a.band.least[d]; if (lim > 0 && now < a.next) { soon = std::min(soon, a.next); continue; }
            if (least > 0) { a.tokens = std::min(std::max(least * .05, 3 * Quantum), a.tokens + (now - a.refill) * least); a.refill = now; if (a.tokens > 0 && (!assured || a.tokens / least > most)) { assured = true; most = a.tokens / least; best = &a; id = i; continue; } }
            if (!assured && (!best || a.vtime < best->vtime)) { best = &a; id = i; }
        }
        if (!best) { wait = soon < 1e17 ? std::max(0., soon - now) : 1; return false; }
        if (!take(*best, now, out)) { if (!m_bytes) return false; if (best->bytes) continue; continue; }
        App &a = *best; const double n = out.size; m_vtime = std::max(m_vtime, a.vtime); a.vtime += n / weight(id, a); if (a.band.least[d] > 0) a.tokens -= n; if (a.band.limit[d] > 0) a.next = std::max(a.next, now - .002) + n / a.band.limit[d]; if (rate > 0) m_next = std::max(m_next, now - .002) + n / rate;
        a.info.sent += n; m_delay += ((now - out.at) - m_delay) * .02; return true;
    }
}
bool Queue::popAny(Pkt &out) { for (auto &[i, a] : m_apps) for (auto &[k, f] : a.flows) if (!f.q.empty()) { head(a, f, out); return true; } return false; }
std::map<int, Queue::AppInfo> Queue::takeInfo() { std::map<int, AppInfo> r; for (auto i = m_apps.begin(); i != m_apps.end();) { auto &a = i->second; a.info.queued = a.bytes; if (a.info.sent > 0 || a.bytes || a.info.drops) r[i->first] = a.info; const bool idle = !a.bytes && a.info.sent <= 0; a.info = {}; if (idle) i = m_apps.erase(i); else ++i; } return r; }

void RateControl::ping(double ms, double now, double load)
{
    if (ms < 0 || base <= 0) return; if (m_base < 0) m_base = ms; m_base += (ms - m_base) * (ms < m_base ? .3 : load < .3 ? .02 : .0005); // Grundwert: folgt Tiefstwerten schnell
    if (m_last >= 0) m_jitter += (std::abs(ms - m_last) - m_jitter) * .2; m_last = ms; if (!dynamic) return;
    m_over += (ms - m_base - m_over) * .3; if (m_at >= 0) m_tol *= std::exp((m_at - now) / 300); m_at = now;
    const double limit = (lowLatency ? 8 : 15) + m_tol; const bool over = ms - m_base > limit, bad = over || (jitter && m_jitter > limit * .8 && ms - m_base > limit * .3); m_bad = bad ? m_bad + 1 : 0;
    if (bad) m_good = -1; else if (m_good < 0) m_good = now;
    // Bleibt der Ping auch bei einem Viertel des Tempos hoch, liegt es nicht an der eigenen Last: neuen Grundwert lernen statt weiter zu drosseln
    if (!over || m_factor > .251) m_floor = -1; else if (m_floor < 0) m_floor = now; else if (now - m_floor > 4) m_foreign = true;
    if (m_foreign) { m_base += (ms - m_base) * .05; if (ms - m_base < limit * .3) m_foreign = false; }
    if (m_bad >= 2 && load > .5 && now - m_cut > .4) {
        // Hilft Drosseln? Nur beurteilen, solange die erlaubte Menge auch wirklich ankommt, sonst ist die Leitung tatsächlich voll
        if (load < .85) m_ref = -1; else if (m_ref < 0) { m_ref = m_factor; m_refOver = std::max(m_over, ms - m_base); }
        m_factor = std::min(m_factor, std::max(over ? .25 : .7, m_factor * .88)); m_cut = now; m_bad = 0; // Schwankung allein drosselt nur wenig
        if (m_ref > 0 && m_factor <= m_ref * .7) { if (over && m_over < 40 && m_over > m_refOver * .7) { m_tol = std::min(40., std::max(m_tol, m_over * 1.3)); m_factor = m_ref; } m_ref = -1; } // der Ping blieb gleich: zurück und diese Unruhe eine Weile hinnehmen. Über 40 ms nie, das kann ein voller Puffer sein
    }
    else if (!bad && now - m_good > 1.5 && now - m_cut > 2) { m_ref = -1; if (load > .7) m_factor = std::min(1.08, m_factor * 1.015); else if (m_factor < 1) m_factor = std::min(1., m_factor * (load < .1 ? 1.03 : 1.015)); } // auch ohne Volllast zurück, sonst drücken kurze Downloads das Tempo Stufe für Stufe
}

// ---- Treiber
namespace {
struct Api { decltype(&WinDivertOpen) open; decltype(&WinDivertRecvEx) recv; decltype(&WinDivertSendEx) send; decltype(&WinDivertShutdown) shutdown; decltype(&WinDivertClose) close; decltype(&WinDivertSetParam) param; decltype(&WinDivertHelperCompileFilter) compile; decltype(&WinDivertHelperEvalFilter) eval; HMODULE m = nullptr; DWORD error = 0; };
Api &api(const QString &dir)
{
    static Api a; if (a.m) return a; const QString f = QDir::toNativeSeparators(QDir(dir).absoluteFilePath("WinDivert.dll")); a.m = LoadLibraryExW(reinterpret_cast<LPCWSTR>(f.utf16()), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32); if (!a.m) { a.error = GetLastError(); return a; }
    const auto g = [&](auto &p, const char *n) { p = reinterpret_cast<std::remove_reference_t<decltype(p)>>(GetProcAddress(a.m, n)); }; g(a.open, "WinDivertOpen"); g(a.recv, "WinDivertRecvEx"); g(a.send, "WinDivertSendEx"); g(a.shutdown, "WinDivertShutdown"); g(a.close, "WinDivertClose"); g(a.param, "WinDivertSetParam"); g(a.compile, "WinDivertHelperCompileFilter"); g(a.eval, "WinDivertHelperEvalFilter"); return a;
}
double clockNow() { static const double f = [] { LARGE_INTEGER q; QueryPerformanceFrequency(&q); return double(q.QuadPart); }(); LARGE_INTEGER t; QueryPerformanceCounter(&t); return double(t.QuadPart) / f; }
}
// Nur Internetverkehr: Heimnetz, Rundrufe und der PC selbst bleiben unberührt und schnell.
#define NOT4(a) "(" a " < 10.0.0.0 or " a " > 10.255.255.255) and (" a " < 172.16.0.0 or " a " > 172.31.255.255) and (" a " < 192.168.0.0 or " a " > 192.168.255.255) and (" a " < 169.254.0.0 or " a " > 169.254.255.255) and (" a " < 127.0.0.0 or " a " > 127.255.255.255) and " a " < 224.0.0.0"
#define ONLY6(a) a " >= 2000:: and " a " <= 3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
const char *Driver::filter() { return "!loopback and ((outbound and ip and " NOT4("ip.DstAddr") ") or (inbound and ip and " NOT4("ip.SrcAddr") ") or (outbound and ipv6 and " ONLY6("ipv6.DstAddr") ") or (inbound and ipv6 and " ONLY6("ipv6.SrcAddr") "))"; }
bool Driver::filterValid(const QString &dir, QString *e) { auto &a = api(dir); if (!a.compile) { if (e) *e = QObject::tr("WinDivert.dll fehlt"); return false; } const char *m = nullptr; UINT p = 0; if (a.compile(filter(), WINDIVERT_LAYER_NETWORK, nullptr, 0, &m, &p)) return true; if (e) *e = QStringLiteral("%1 (%2)").arg(QString::fromLatin1(m)).arg(p); return false; }
bool Driver::filterMatches(const QString &dir, const std::vector<uint8_t> &d, bool out) { auto &a = api(dir); WINDIVERT_ADDRESS x{}; x.Layer = WINDIVERT_LAYER_NETWORK; x.Event = WINDIVERT_EVENT_NETWORK_PACKET; x.Outbound = out; x.IPv6 = d[0] >> 4 == 6; return a.eval && a.eval(filter(), d.data(), UINT(d.size()), &x); }

bool Driver::parse(const uint8_t *d, size_t n, bool out, Pkt &p, quint32 &port)
{
    if (n < 20) return false; const bool six = d[0] >> 4 == 6; if (six && n < 40) return false; size_t o = six ? 40 : size_t(d[0] & 15) * 4; int proto = six ? d[6] : d[9]; const uint8_t *a = six ? d + 8 : d + 12; const size_t len = six ? 32 : 8;
    p.size = uint32_t(n); uint64_t h = 1469598103934665603ULL ^ uint64_t(proto); const auto mix = [&](uint8_t b) { h = (h ^ b) * 1099511628211ULL; }; for (size_t i = 0; i < len; ++i) mix(a[i]); port = quint32(proto) << 16; const bool frag = !six && ((d[6] & 0x1f) || d[7]);
    if (!frag && (proto == 6 || proto == 17) && n >= o + 8) { for (size_t i = 0; i < 4; ++i) mix(d[o + i]); const int s = d[o] << 8 | d[o + 1], t = d[o + 2] << 8 | d[o + 3]; port |= quint32(out ? s : t); p.realtime = proto == 17 && (s == 53 || t == 53 || s == 123 || t == 123); if (proto == 6 && n - o < 100 && (d[o + 13] & 7)) p.realtime = true; } // DNS, Zeit, Verbindungsauf- und -abbau
    else p.realtime = proto == 1 || proto == 58; // Ping
    p.flow = h; return true;
}

bool Driver::start(const QString &dir, const Settings &s, QString *e)
{
    stop(); auto &a = api(dir); const auto fail = [&](const QString &t) { if (e) *e = t; return false; }; if (!a.m) return fail(QObject::tr("WinDivert.dll lässt sich nicht laden (Fehler %1).").arg(a.error)); if (!a.open || !a.recv || !a.send || !a.close || !a.shutdown || !a.param) return fail(QObject::tr("WinDivert passt nicht zu dieser Version."));
    const HANDLE h = a.open(filter(), WINDIVERT_LAYER_NETWORK, 0, 0);
    if (h == INVALID_HANDLE_VALUE) { const DWORD c = GetLastError(); return fail(c == 5 ? QObject::tr("Der Netzwerkfilter braucht Adminrechte, oder ein Schutzprogramm blockiert ihn.") : c == 2 ? QObject::tr("Der Treiber WinDivert64.sys fehlt. Vielleicht hat ihn ein Schutzprogramm entfernt.") : c == 577 || c == 1275 ? QObject::tr("Windows lässt den Treiber nicht zu (Fehler %1).").arg(c) : c == 225 || c == 1235 ? QObject::tr("Der Virenschutz blockiert den Treiber.") : QObject::tr("Der Netzwerkfilter startet nicht (Fehler %1).").arg(c)); }
    a.param(h, WINDIVERT_PARAM_QUEUE_LENGTH, WINDIVERT_PARAM_QUEUE_LENGTH_MAX); a.param(h, WINDIVERT_PARAM_QUEUE_SIZE, WINDIVERT_PARAM_QUEUE_SIZE_MAX); a.param(h, WINDIVERT_PARAM_QUEUE_TIME, 1000);
    m_handle = h; m_wake = CreateEventW(nullptr, FALSE, FALSE, nullptr); for (int d : {0, 1}) { m_q[d] = {}; m_q[d].direction = d; m_rc[d] = {}; for (auto i = m_bands.begin(); i != m_bands.end(); ++i) m_q[d].setBand(i.key(), i.value()); m_sent[d] = m_load[d] = m_flow[d] = m_loadSent[d] = 0; } m_packets = 0; m_since = m_loadAt = clockNow(); m_s = s; apply(); m_stop = false; m_on = true; timeBeginPeriod(1); m_in = std::thread([this] { receive(); }); m_out = std::thread([this] { send(); }); return true;
}
void Driver::stop()
{
    if (!m_on) return; auto &a = api({}); a.shutdown(m_handle, WINDIVERT_SHUTDOWN_RECV); m_in.join(); m_stop = true; SetEvent(m_wake); m_out.join(); a.close(m_handle); CloseHandle(m_wake); m_handle = m_wake = nullptr; timeEndPeriod(1); m_on = false;
}
void Driver::apply()
{
    const double k = headroom(m_s.lowLatency), cap[2] = {m_s.down, m_s.up}; for (int d : {0, 1}) { auto &r = m_rc[d]; r.base = cap[d] * k; r.dynamic = m_s.dynamic; r.jitter = m_s.jitter; r.lowLatency = m_s.lowLatency; m_q[d].mode = m_s.mode; m_q[d].target = m_s.lowLatency ? .002 : .005; m_q[d].interval = m_s.lowLatency ? .05 : .1; m_q[d].rate = r.rate(); }
}
void Driver::configure(const Settings &s) { std::lock_guard g(m_lock); m_s = s; apply(); }
void Driver::setBands(const QHash<int, Band> &b) { std::lock_guard g(m_lock); for (auto i = m_bands.begin(); i != m_bands.end(); ++i) if (!b.contains(i.key())) for (auto &q : m_q) q.setBand(i.key(), {}); m_bands = b; for (auto i = b.begin(); i != b.end(); ++i) for (auto &q : m_q) q.setBand(i.key(), i.value()); }
void Driver::setPorts(QHash<quint32, int> a, QHash<quint32, bool> r) { std::lock_guard g(m_lock); m_ports.swap(a); m_rt.swap(r); }
void Driver::ping(double ms)
{
    std::lock_guard g(m_lock); if (!m_on) return; const double t = clockNow(), dt = t - m_loadAt; if (dt > .15) { for (int d : {0, 1}) { m_load[d] = m_q[d].rate > 0 ? m_loadSent[d] / dt / m_q[d].rate : 0; m_loadSent[d] = 0; } m_loadAt = t; } for (int d : {0, 1}) { m_rc[d].ping(ms, t, m_load[d]); m_q[d].rate = m_rc[d].rate(); }
}
Driver::State Driver::state()
{
    std::lock_guard g(m_lock); State s; const double t = clockNow(), dt = std::max(.01, t - m_since); m_since = t; s.packets = m_packets; for (int d : {0, 1}) { s.rate[d] = m_q[d].rate; s.flowing[d] = m_sent[d] / dt; m_sent[d] = 0; s.delay[d] = m_q[d].delay(); s.factor[d] = m_rc[d].factor(); s.queued[d] = m_q[d].bytes(); s.drops[d] = m_q[d].drops(); s.apps[d] = m_q[d].takeInfo(); for (auto &[i, x] : s.apps[d]) x.sent /= dt; } return s;
}
void Driver::receive()
{
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST); auto &a = api({}); std::vector<uint8_t> buf(1 << 20); std::vector<WINDIVERT_ADDRESS> ad(WINDIVERT_BATCH_MAX);
    for (;;) {
        UINT n = 0, al = UINT(ad.size() * sizeof ad[0]); if (!a.recv(m_handle, buf.data(), UINT(buf.size()), &n, 0, ad.data(), &al, nullptr)) { const DWORD e = GetLastError(); if (e == ERROR_NO_DATA || e == ERROR_INVALID_HANDLE || e == ERROR_OPERATION_ABORTED) return; Sleep(1); continue; }
        const double now = clockNow(); { std::lock_guard g(m_lock); size_t o = 0; const size_t cnt = al / sizeof ad[0];
            for (size_t i = 0; i < cnt && o + 20 <= n; ++i) { const uint8_t *d = buf.data() + o; const size_t len = d[0] >> 4 == 6 ? 40 + size_t(d[4] << 8 | d[5]) : size_t(d[2] << 8 | d[3]); const size_t l = i + 1 == cnt ? n - o : std::min(len ? len : n - o, size_t(n - o)); const bool out = ad[i].Outbound; Pkt p; quint32 port = 0; parse(d, l, out, p, port); p.size = uint32_t(l); p.app = m_ports.value(port, 0); if (m_rt.contains(port)) p.realtime = true; p.data.assign(d, d + l); const auto *b = reinterpret_cast<const uint8_t *>(&ad[i]); p.addr.assign(b, b + sizeof ad[i]); m_q[out].push(std::move(p), now); ++m_packets; o += l; } }
        SetEvent(m_wake);
    }
}
void Driver::send()
{
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL); auto &a = api({}); std::vector<uint8_t> buf; std::vector<WINDIVERT_ADDRESS> ad; buf.reserve(1 << 20); double wait = 1;
    const auto flush = [&] { if (ad.empty()) return; a.send(m_handle, buf.data(), UINT(buf.size()), nullptr, 0, ad.data(), UINT(ad.size() * sizeof ad[0]), nullptr); buf.clear(); ad.clear(); }; const auto add = [&](const Pkt &p) { buf.insert(buf.end(), p.data.begin(), p.data.end()); WINDIVERT_ADDRESS x; memcpy(&x, p.addr.data(), sizeof x); ad.push_back(x); };
    for (;;) {
        const bool end = m_stop; wait = 1; { std::lock_guard g(m_lock); const double now = clockNow(); Pkt p; for (int d : {1, 0}) { double w = 1; int n = 0; while (n < 100 && buf.size() < 700000 && (end ? m_q[d].popAny(p) : m_q[d].pop(now, p, w))) { add(p); m_sent[d] += p.size; m_loadSent[d] += p.size; ++n; } if (n == 100) w = 0; wait = std::min(wait, w); } }
        const bool any = !ad.empty(); flush(); if (end && !any) return; if (end) continue; if (wait <= 0) continue; WaitForSingleObject(m_wake, DWORD(std::clamp(std::ceil(wait * 1000), 1., 200.)));
    }
}
}
