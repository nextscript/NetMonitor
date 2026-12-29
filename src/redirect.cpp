#include "divert.h"
#include "redirect.h"
#include "winsys.h"
#include <QFileInfo>
#include <tlhelp32.h>

namespace redirect {
static qint64 clockMs() { return qint64(GetTickCount64()); }

Nat::Action Nat::translate(quint8 *d, size_t n, qint64 now)
{
    if (n < 40) return Pass; const bool six = d[0] >> 4 == 6; const size_t o = six ? 40 : size_t(d[0] & 15) * 4;
    if ((six ? d[6] : d[9]) != 6 || o < 20 || n < o + 20 || (!six && ((d[6] & 0x1f) || d[7]))) return Pass;
    quint8 *src = d + (six ? 8 : 12), *dst = d + (six ? 24 : 16); const int len = six ? 16 : 4; quint8 *t = d + o;
    const auto ip = [&](const quint8 *p) { return six ? Ip::v6From(p) : Ip::v4(p); }; const quint16 sport = quint16(t[0] << 8 | t[1]), dport = quint16(t[2] << 8 | t[3]); const Ip from = ip(src), to = ip(dst);
    const auto put = [](quint8 *p, quint16 v) { p[0] = quint8(v >> 8); p[1] = quint8(v); };
    if (sport == port) { // Antwort von NetMonitor: sieht danach aus, als käme sie vom echten Ziel
        const auto it = m_map.find({to.str(), dport}); if (it == m_map.end()) return Drop; // Fremde haben an diesem Port nichts zu suchen
        put(t, it->second.to.port); std::swap_ranges(src, src + len, dst); return Inject;
    }
    if (!m_cut.empty()) if (const auto c = m_cut.find({to.str(), dport, sport}); c != m_cut.end()) {
        if ((t[13] & (SYN | ACK)) == SYN) m_cut.erase(c); // schon eine neue Verbindung
        else if (!(t[13] & ACK)) return Drop;
        else { // dem Programm antworten, als hätte die Gegenstelle aufgelegt
            const size_t off = size_t(t[12] >> 4) * 4, body = n > o + off ? n - o - off : 0; quint32 seq = quint32(t[4]) << 24 | quint32(t[5]) << 16 | quint32(t[6]) << 8 | t[7]; seq += quint32(body) + ((t[13] & FIN) ? 1 : 0);
            memcpy(t + 4, t + 8, 4); for (int i = 0; i < 4; ++i) t[8 + i] = quint8(seq >> (24 - 8 * i)); put(t, dport); put(t + 2, sport); t[12] = 0x50; t[13] = RST | ACK; memset(t + 14, 0, 6);
            std::swap_ranges(src, src + len, dst); if (six) put(d + 4, 20); else put(d + 2, quint16(o + 20)); return Reset;
        }
    }
    const std::pair key{to.str(), sport}; auto it = m_map.find(key);
    if ((t[13] & (SYN | ACK)) == SYN) {
        const bool known = it != m_map.end() && !it->second.closed; if (!known || it->second.to.port != dport || !(it->second.local == from)) {
            quint32 pid = 0; const Verdict v = owner ? owner({6, from, sport, to, dport}, pid) : Leave; if (v == Unknown) return Drop;
            if (v == Leave) { if (!known && it != m_map.end()) m_map.erase(it); return Pass; }
            if (known) return Drop; // gleiche Adresse, gleicher eigener Port, anderer Zielport: das Programm versucht es mit einem neuen Port
            it = m_map.insert_or_assign(key, Entry{from, {to, dport, pid}, false, now, 0}).first;
        }
    } else if (it == m_map.end() || it->second.to.port != dport || !(it->second.local == from)) return Pass;
    put(t + 2, port); std::swap_ranges(src, src + len, dst); return Inject;
}
std::optional<Origin> Nat::accept(const Ip &peer, quint16 pp) { const auto it = m_map.find({peer.str(), pp}); if (it == m_map.end() || it->second.accepted || it->second.closed) return {}; it->second.accepted = true; return it->second.to; }
void Nat::release(const Ip &peer, quint16 pp, qint64 now) { if (const auto it = m_map.find({peer.str(), pp}); it != m_map.end()) it->second.closed = std::max<qint64>(1, now); }
bool Nat::knows(const Ip &rip, quint16 rport, quint16 lport) const { const auto it = m_map.find({rip.str(), lport}); return it != m_map.end() && it->second.to.port == rport; }
void Nat::cut(const FlowKey &k, qint64 now) { m_cut[{k.rip.str(), k.rport, k.lport}] = now; }
void Nat::prune(qint64 now) { std::erase_if(m_cut, [&](const auto &x) { return now - x.second > 600000; }); std::erase_if(m_map, [&](const auto &x) { const Entry &e = x.second; return e.closed ? now - e.closed > 60000 : !e.accepted && now - e.made > 60000; }); } // letzte Pakete einer Verbindung kommen noch nach

// ---- Treiber
const char *Catcher::filter() { return "outbound and !loopback and tcp and ((ip and " DIVERT_NOT4("ip.DstAddr") ") or (ipv6 and " DIVERT_ONLY6("ipv6.DstAddr") "))"; }
bool Catcher::filterMatches(const QString &dir, const std::vector<quint8> &d, bool out) { auto &a = divert::api(dir); WINDIVERT_ADDRESS x{}; x.Layer = WINDIVERT_LAYER_NETWORK; x.Event = WINDIVERT_EVENT_NETWORK_PACKET; x.Outbound = out; x.IPv6 = d[0] >> 4 == 6; return a.eval && a.eval(filter(), d.data(), UINT(d.size()), &x); }
bool Catcher::start(const QString &dir, quint16 port, QString *e)
{
    stop(); auto &a = divert::api(dir); const auto fail = [&](const QString &t) { if (e) *e = t; return false; }; if (!a.m) return fail(QObject::tr("WinDivert.dll lässt sich nicht laden (Fehler %1).").arg(a.error)); if (!a.complete()) return fail(QObject::tr("WinDivert passt nicht zu dieser Version."));
    // Vor der Bandbreitensteuerung abgreifen, Umgeschriebenes aber hinter ihr einspeisen: sonst zählte sie es doppelt.
    const HANDLE in = a.open(filter(), WINDIVERT_LAYER_NETWORK, 100, 0); if (in == INVALID_HANDLE_VALUE) return fail(divert::openError(GetLastError()));
    const HANDLE out = a.open("false", WINDIVERT_LAYER_NETWORK, -100, WINDIVERT_FLAG_SEND_ONLY); if (out == INVALID_HANDLE_VALUE) { const DWORD c = GetLastError(); a.close(in); return fail(divert::openError(c)); }
    a.param(in, WINDIVERT_PARAM_QUEUE_LENGTH, WINDIVERT_PARAM_QUEUE_LENGTH_MAX); a.param(in, WINDIVERT_PARAM_QUEUE_SIZE, WINDIVERT_PARAM_QUEUE_SIZE_MAX);
    m_in = in; m_out = out; { std::lock_guard g(m_lock); m_nat = {}; m_nat.port = port; m_nat.owner = [this](const FlowKey &k, quint32 &pid) { return judge(k, pid); }; m_serves.clear(); } m_on = true; m_thread = std::thread([this] { run(); }); return true;
}
void Catcher::stop() { if (!m_on) return; auto &a = divert::api({}); a.shutdown(m_in, WINDIVERT_SHUTDOWN_RECV); m_thread.join(); a.close(m_in); a.close(m_out); m_in = m_out = nullptr; m_on = false; }
void Catcher::setRules(std::function<bool(const QString &)> w, QSet<quint16> p) { std::lock_guard g(m_lock); m_wants = std::move(w); m_proxies = std::move(p); m_serves.clear(); }
std::optional<Origin> Catcher::accept(const Ip &p, quint16 port) { std::lock_guard g(m_lock); return m_nat.accept(p, port); }
void Catcher::cut(const FlowKey &k) { std::lock_guard g(m_lock); m_nat.cut(k, clockMs()); }
bool Catcher::serves(quint32 pid, const std::vector<ConnRow> &rows) { std::lock_guard g(m_lock); return servesProxy(pid, rows); }
void Catcher::release(const Ip &p, quint16 port) { std::lock_guard g(m_lock); m_nat.release(p, port, clockMs()); }
bool Catcher::knows(const ConnRow &r) const { if (!m_on || r.proto != 6) return false; std::lock_guard g(m_lock); return r.lport == m_nat.port || m_nat.knows(r.rip, r.rport, r.lport); }

/** Gehört das Programm zu einem Proxy auf diesem PC (oder wurde von ihm gestartet, etwa die Brücken von Tor)? Sonst liefe es im Kreis. */
bool Catcher::servesProxy(quint32 pid, const std::vector<ConnRow> &rows)
{
    if (m_proxies.isEmpty()) return false; const qint64 now = clockMs(); if (const auto it = m_serves.find(pid); it != m_serves.end() && now - it->second.second < 5000) return it->second.first;
    QSet<quint32> servers; for (const auto &r : rows) if (r.proto == 6 && r.listening && m_proxies.contains(r.lport)) servers.insert(r.pid); bool yes = servers.contains(pid);
    if (!yes && !servers.isEmpty()) if (const HANDLE h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); h != INVALID_HANDLE_VALUE) { PROCESSENTRY32W e{}; e.dwSize = sizeof e; for (BOOL ok = Process32FirstW(h, &e); ok; ok = Process32NextW(h, &e)) if (e.th32ProcessID == pid) { yes = servers.contains(e.th32ParentProcessID); break; } CloseHandle(h); }
    m_serves[pid] = {yes, now}; return yes;
}
Nat::Verdict Catcher::judge(const FlowKey &k, quint32 &pid)
{
    // winsys::process merkt sich Programme nur für den Hauptthread, deshalb hier selbst nachsehen
    if (!m_wants) return Nat::Leave; std::vector<ConnRow> rows; bool found = false; for (int i = 0; i < 2 && !found; ++i) { if (i) Sleep(1); rows = winsys::connections(); for (const auto &r : rows) if (r.proto == 6 && !r.listening && r.lport == k.lport && r.rport == k.rport && r.rip == k.rip && r.pid) { pid = r.pid; found = true; break; } }
    if (!found) return m_wants({}) ? Nat::Unknown : Nat::Leave; if (pid == GetCurrentProcessId()) return Nat::Leave;
    QString exe; if (pid == 4) exe = QStringLiteral("System"); else if (const HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)) { wchar_t b[2048]; DWORD n = 2048; if (QueryFullProcessImageNameW(h, 0, b, &n)) exe = QString::fromWCharArray(b, int(n)).section('\\', -1); CloseHandle(h); }
    return m_wants(exe) && !servesProxy(pid, rows) ? Nat::Take : Nat::Leave;
}
void Catcher::run()
{
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST); auto &a = divert::api({}); std::vector<quint8> buf(1 << 20), out[2]; std::vector<WINDIVERT_ADDRESS> ad(WINDIVERT_BATCH_MAX), oa[2]; qint64 swept = clockMs();
    for (;;) {
        UINT n = 0, al = UINT(ad.size() * sizeof ad[0]); if (!a.recv(m_in, buf.data(), UINT(buf.size()), &n, 0, ad.data(), &al, nullptr)) { const DWORD e = GetLastError(); if (e == ERROR_NO_DATA || e == ERROR_INVALID_HANDLE || e == ERROR_OPERATION_ABORTED) return; Sleep(1); continue; }
        for (int i : {0, 1}) { out[i].clear(); oa[i].clear(); } const qint64 now = clockMs(); size_t o = 0; const size_t cnt = al / sizeof ad[0];
        { std::lock_guard g(m_lock); for (size_t i = 0; i < cnt && o + 20 <= n; ++i) {
            quint8 *d = buf.data() + o; const size_t len = d[0] >> 4 == 6 ? 40 + size_t(d[4] << 8 | d[5]) : size_t(d[2] << 8 | d[3]), l = i + 1 == cnt ? n - o : std::min(len ? len : n - o, size_t(n - o)); const auto act = m_nat.translate(d, l, now); o += l; ++m_stats.seen; if (l > m_stats.largest) m_stats.largest = l; if (act == Nat::Drop) { ++m_stats.dropped; continue; }
            const bool in = act != Nat::Pass; const size_t keep = act == Nat::Reset ? (d[0] >> 4 == 6 ? 60 : size_t(d[0] & 15) * 4 + 20) : l; if (in) { ++m_stats.injected; ad[i].Outbound = 0; a.sums(d, UINT(keep), &ad[i], 0); } out[in].insert(out[in].end(), d, d + keep); oa[in].push_back(ad[i]); }
          if (now - swept > 10000) { m_nat.prune(now); swept = now; } }
        for (int i : {0, 1}) if (!oa[i].empty() && !a.send(i ? m_out : m_in, out[i].data(), UINT(out[i].size()), nullptr, 0, oa[i].data(), UINT(oa[i].size() * sizeof ad[0]), nullptr)) ++m_stats.failed;
    }
}
}
