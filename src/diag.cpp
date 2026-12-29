#include "diag.h"
#include "line.h"
#include <QHash>
#include <QJsonArray>
#include <QRandomGenerator>
#include <algorithm>
#include <cmath>
#include <memory>
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <icmpapi.h>
#include <windows.h>
#include <wlanapi.h>

namespace diag {
static QString text(IN_ADDR a) { wchar_t b[32]{}; InetNtopW(AF_INET, &a, b, 32); return QString::fromWCharArray(b); }
static double now() { LARGE_INTEGER f, t; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&t); return double(t.QuadPart) * 1000 / double(f.QuadPart); }

static QString text(const IN6_ADDR &a) { wchar_t b[64]{}; InetNtopW(AF_INET6, &a, b, 64); return QString::fromWCharArray(b); }
std::vector<Reply> probeFrom(const Ask &q, int maxTtl, int timeout, const std::atomic<bool> *stop)
{
    maxTtl = std::clamp(maxTtl, 1, 40); std::vector<Reply> r(static_cast<size_t>(maxTtl)); const bool v6 = q.ip.contains(':'); const auto fail = [&](quint32 code) { for (auto &x : r) { x.state = Reply::Failed; x.code = code; } return r; };
    const auto read = [](int family, const QString &s, void *to) { return InetPtonW(family, reinterpret_cast<PCWSTR>(s.utf16()), to) == 1; }; IN_ADDR a4{}, s4{}; sockaddr_in6 a6{}, s6{}; a6.sin6_family = s6.sin6_family = AF_INET6; a6.sin6_scope_id = s6.sin6_scope_id = q.scope;
    if (v6 ? !read(AF_INET6, q.ip, &a6.sin6_addr) || (!q.source.isEmpty() && !read(AF_INET6, q.source, &s6.sin6_addr)) : !read(AF_INET, q.ip, &a4) || (!q.source.isEmpty() && !read(AF_INET, q.source, &s4))) return fail(ERROR_INVALID_PARAMETER);
    const HANDLE h = v6 ? Icmp6CreateFile() : IcmpCreateFile(); if (h == INVALID_HANDLE_VALUE) return fail(GetLastError()); static char data[32]; memset(data, 'n', sizeof data); constexpr DWORD size = DWORD(std::max(sizeof(ICMP_ECHO_REPLY), sizeof(ICMPV6_ECHO_REPLY)) + 32 + 64);
    struct One { HANDLE ev = nullptr; double t = 0; IP_OPTION_INFORMATION o{}; QByteArray buf; bool open = false; }; auto v = std::make_unique<std::vector<One>>(r.size());
    const auto take = [&](size_t i) {
        const double ms = now() - (*v)[i].t; void *buf = (*v)[i].buf.data(); DWORD status = 0; QString from; const DWORD n = v6 ? Icmp6ParseReplies(buf, size) : IcmpParseReplies(buf, size); auto &x = r[i];
        if (!n) { const DWORD e = GetLastError(); if (e && e != IP_REQ_TIMED_OUT) { x.state = Reply::Failed; x.code = e; } return; }
        if (v6) { const auto *e = static_cast<const ICMPV6_ECHO_REPLY *>(buf); status = e->Status; IN6_ADDR a; memcpy(&a, e->Address.sin6_addr, sizeof a); from = text(a); } else { const auto *e = static_cast<const ICMP_ECHO_REPLY *>(buf); status = e->Status; IN_ADDR a{}; a.S_un.S_addr = e->Address; from = text(a); }
        if (status == IP_SUCCESS || status == IP_TTL_EXPIRED_TRANSIT) x = {from, ms, status == IP_SUCCESS, Reply::Answer, status};
        else if (status == IP_REQ_TIMED_OUT) return; else if (status >= IP_DEST_NET_UNREACHABLE && status <= IP_DEST_PORT_UNREACHABLE && !from.isEmpty() && from != "0.0.0.0" && from != "::" && from != q.source) x = {from, -1, false, Reply::Unreachable, status}; else { x.state = Reply::Failed; x.code = status; }
    };
    for (size_t i = 0; i < v->size(); ++i) {
        auto &x = (*v)[i]; x.ev = CreateEventW(nullptr, TRUE, FALSE, nullptr); x.o.Ttl = UCHAR(i + 1); x.buf.resize(size); x.t = now();
        const DWORD n = v6 ? Icmp6SendEcho2(h, x.ev, nullptr, nullptr, &s6, &a6, data, sizeof data, &x.o, x.buf.data(), size, DWORD(timeout)) : q.source.isEmpty() ? IcmpSendEcho2(h, x.ev, nullptr, nullptr, a4.S_un.S_addr, data, sizeof data, &x.o, x.buf.data(), size, DWORD(timeout)) : IcmpSendEcho2Ex(h, x.ev, nullptr, nullptr, s4.S_un.S_addr, a4.S_un.S_addr, data, sizeof data, &x.o, x.buf.data(), size, DWORD(timeout));
        if (n) take(i); else if (const DWORD e = GetLastError(); e == ERROR_IO_PENDING) x.open = true; else if (e != IP_REQ_TIMED_OUT) { r[i].state = Reply::Failed; r[i].code = e; } // sofort fertig, unterwegs oder gar nicht gesendet
    }
    bool pending = false; const double limit = now() + timeout + 1500;
    for (bool told = false;;) {
        std::vector<HANDLE> w; std::vector<size_t> id; for (size_t i = 0; i < v->size(); ++i) if ((*v)[i].open) { w.push_back((*v)[i].ev); id.push_back(i); } if (w.empty()) break;
        if (stop && *stop && !told) { told = true; CancelIoEx(h, nullptr); } // danach auf das Ende jeder Anfrage warten: Windows schreibt sonst noch in die Puffer
        const size_t k = WaitForMultipleObjects(DWORD(w.size()), w.data(), FALSE, stop ? 50 : DWORD(timeout) + 1500); if (k == WAIT_TIMEOUT && now() < limit) continue; if (k >= WAIT_OBJECT_0 + w.size()) { pending = true; break; }
        const size_t i = id[k - WAIT_OBJECT_0]; (*v)[i].open = false; take(i);
    }
    IcmpCloseHandle(h); if (pending) { v.release(); return r; } // kommt nicht vor; dann lieber ein paar Bytes verlieren als freigegebenen Speicher beschreiben lassen
    for (auto &x : *v) CloseHandle(x.ev); return r;
}
std::vector<Reply> probe(const QString &ip, int maxTtl, int timeout) { auto r = probeFrom({ip}, maxTtl, timeout); for (auto &x : r) if (x.state != Reply::Answer) x = {}; return r; }
QString resolve(const QString &n)
{
    IN_ADDR a{}; if (InetPtonW(AF_INET, reinterpret_cast<PCWSTR>(n.utf16()), &a) == 1) return n; ADDRINFOW h{}, *r = nullptr; h.ai_family = AF_INET; if (GetAddrInfoW(reinterpret_cast<PCWSTR>(n.utf16()), nullptr, &h, &r) || !r) return {};
    const QString s = text(reinterpret_cast<sockaddr_in *>(r->ai_addr)->sin_addr); FreeAddrInfoW(r); return s;
}
QString reverse(const QString &ip)
{
    sockaddr_in s{}; sockaddr_in6 s6{}; s.sin_family = AF_INET; s6.sin6_family = AF_INET6; const bool v6 = ip.contains(':'); if (InetPtonW(v6 ? AF_INET6 : AF_INET, reinterpret_cast<PCWSTR>(ip.utf16()), v6 ? static_cast<void *>(&s6.sin6_addr) : &s.sin_addr) != 1) return {};
    wchar_t b[NI_MAXHOST]{}; return GetNameInfoW(v6 ? reinterpret_cast<sockaddr *>(&s6) : reinterpret_cast<sockaddr *>(&s), v6 ? int(sizeof s6) : int(sizeof s), b, NI_MAXHOST, nullptr, 0, NI_NAMEREQD) ? QString() : QString::fromWCharArray(b);
}

void Trace::add(const std::vector<Reply> &r)
{
    if (int(single.size()) < keep) single.push_back(r);
    size_t n = r.size(); for (size_t i = 0; i < r.size(); ++i) if (r[i].reached) { n = i + 1; reached = true; break; }
    if (n == r.size() && !(n && r[n - 1].reached)) { while (n && r[n - 1].ip.isEmpty()) --n; n = std::max(n, std::min(hops.size(), r.size())); } // Ziel stumm: bis zur letzten bekannten Station zählen
    if (hops.size() < n) hops.resize(n); else if (n && r[n - 1].reached) hops.resize(n); ++rounds;
    for (size_t i = 0; i < n; ++i) { auto &h = hops[i]; ++h.sent; if (r[i].ms < 0) { h.last = -1; continue; } if (h.ip != r[i].ip) { h.ip = r[i].ip; h.name.clear(); } if (h.last >= 0) h.jitter += (std::abs(r[i].ms - h.last) - h.jitter) / 8; h.last = r[i].ms; ++h.got; h.sum += h.last; h.best = h.best < 0 ? h.last : std::min(h.best, h.last); h.worst = std::max(h.worst, h.last); }
}
int Trace::lossFrom(double pc) const { if (!reached || hops.empty() || hops.back().loss() < pc) return -1; int i = int(hops.size()) - 1; while (i > 0 && hops[size_t(i - 1)].loss() >= pc) --i; return i; }

double DnsResult::median() const { return LineStats::median(ms); }
QByteArray dnsQuery(quint16 id, const QString &host)
{
    QByteArray d; const auto w = [&](quint16 v) { d += char(v >> 8); d += char(v & 255); }; w(id); w(0x0100); w(1); w(0); w(0); w(0); for (const auto &p : host.toLatin1().split('.')) { d += char(p.size()); d += p; } d += char(0); w(1); w(1); return d;
}
bool dnsAnswer(const QByteArray &d, quint16 id) { return d.size() >= 12 && quint8(d[0]) == id >> 8 && quint8(d[1]) == (id & 255) && (quint8(d[2]) & 0x80) && (quint8(d[3]) & 15) == 0 && (quint8(d[6]) || quint8(d[7])); }
double askDns(const QString &server, const QString &host, int timeout)
{
    static const int wsa = [] { WSADATA w; return WSAStartup(MAKEWORD(2, 2), &w); }(); (void)wsa;
    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(53); if (InetPtonW(AF_INET, reinterpret_cast<PCWSTR>(server.utf16()), &a.sin_addr) != 1) return -1; const SOCKET s = socket(AF_INET, SOCK_DGRAM, 0); if (s == INVALID_SOCKET) return -1;
    const quint16 id = quint16(QRandomGenerator::global()->bounded(65536)); const QByteArray q = dnsQuery(id, host); double r = -1; const double t = now(); if (::connect(s, reinterpret_cast<sockaddr *>(&a), sizeof a) == 0 && send(s, q.constData(), q.size(), 0) == q.size())
        for (;;) { const int left = timeout - int(now() - t); if (left <= 0) break; fd_set f; FD_ZERO(&f); FD_SET(s, &f); timeval tv{left / 1000, left % 1000 * 1000}; if (select(0, &f, nullptr, nullptr, &tv) <= 0) break; char b[1500]; const int n = recv(s, b, sizeof b, 0); if (n < 0) break; if (n >= 2 && quint8(b[0]) == id >> 8 && quint8(b[1]) == (id & 255)) { if (dnsAnswer(QByteArray(b, n), id)) r = now() - t; break; } }
    closesocket(s); return r;
}
bool dnsIntercepted() { for (int i = 0; i < 2; ++i) if (askDns("192.0.2.53", "example.com", 700) >= 0) return true; return false; } // reservierte Testadresse, im Internet nie vergeben
std::vector<DnsServer> dnsServers()
{
    std::vector<DnsServer> r; const auto add = [&](const QString &n, const QString &ip) { for (auto &x : r) if (x.ip == ip) return; r.push_back({n, ip}); };
    ULONG n = 32768; QByteArray b(int(n), 0); auto *a = reinterpret_cast<IP_ADAPTER_ADDRESSES *>(b.data()); if (GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, nullptr, a, &n) == ERROR_BUFFER_OVERFLOW) { b.resize(int(n)); a = reinterpret_cast<IP_ADAPTER_ADDRESSES *>(b.data()); if (GetAdaptersAddresses(AF_INET, 0, nullptr, a, &n)) a = nullptr; }
    const int best = line::route().index; for (; a; a = a->Next) if (int(a->IfIndex) == best) for (auto *d = a->FirstDnsServerAddress; d; d = d->Next) add(QObject::tr("Dein DNS-Server"), text(reinterpret_cast<sockaddr_in *>(d->Address.lpSockaddr)->sin_addr));
    if (const QString g = line::route().gateway; !g.isEmpty() && g != "0.0.0.0") add(QObject::tr("Router"), g);
    for (const auto &x : {DnsServer{"Cloudflare", "1.1.1.1"}, {"Google", "8.8.8.8"}, {"Quad9", "9.9.9.9"}, {"OpenDNS", "208.67.222.222"}, {"AdGuard", "94.140.14.14"}, {"DNS4EU", "86.54.11.100"}}) add(x.name, x.ip); return r;
}

int channelOf(quint32 k, int *band)
{
    const int m = int(k / 1000); int b = 0, c = 0; if (m == 2484) { b = 2; c = 14; } else if (m >= 2412 && m <= 2472) { b = 2; c = (m - 2407) / 5; } else if (m >= 5955 && m <= 7115) { b = 6; c = (m - 5950) / 5; } else if (m >= 5000 && m <= 5900) { b = 5; c = (m - 5000) / 5; } if (band) *band = b; return c;
}
double congestion(const std::vector<Bss> &l, int ch, int band)
{
    double s = 0; for (const auto &b : l) { if (b.own || b.band != band) continue; const int d = std::abs(b.channel - ch); const double weight = band == 2 ? std::max(0., 1 - d / 5.) : d == 0 ? 1 : 0; s += weight * std::clamp((b.rssi + 95) / 55., 0., 1.); } return s; // -40 dBm zählt voll, -95 gar nicht
}
namespace { struct Handle { HANDLE h = nullptr; Handle() { DWORD v; if (WlanOpenHandle(2, nullptr, &v, &h)) h = nullptr; } ~Handle() { if (h) WlanCloseHandle(h, nullptr); } }; }
void wlanScan() { Handle h; WLAN_INTERFACE_INFO_LIST *l = nullptr; if (!h.h || WlanEnumInterfaces(h.h, nullptr, &l)) return; for (DWORD i = 0; i < l->dwNumberOfItems; ++i) WlanScan(h.h, &l->InterfaceInfo[i].InterfaceGuid, nullptr, nullptr, nullptr); WlanFreeMemory(l); }
Wlan wlan()
{
    Wlan r; Handle h; WLAN_INTERFACE_INFO_LIST *l = nullptr; if (!h.h || WlanEnumInterfaces(h.h, nullptr, &l)) return r; if (!l->dwNumberOfItems) { WlanFreeMemory(l); return r; }
    const WLAN_INTERFACE_INFO *in = &l->InterfaceInfo[0]; for (DWORD i = 0; i < l->dwNumberOfItems; ++i) if (l->InterfaceInfo[i].isState == wlan_interface_state_connected) in = &l->InterfaceInfo[i]; r.present = true; r.adapter = QString::fromWCharArray(in->strInterfaceDescription);
    const auto ssid = [](const DOT11_SSID &s) { return QString::fromUtf8(reinterpret_cast<const char *>(s.ucSSID), int(std::min<ULONG>(s.uSSIDLength, 32))); }; const auto mac = [](const UCHAR *m) { return QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(m), 6).toHex(':')); }; QString own; DWORD n; void *d = nullptr;
    if (!WlanQueryInterface(h.h, &in->InterfaceGuid, wlan_intf_opcode_current_connection, nullptr, &n, &d, nullptr)) { const auto &a = static_cast<WLAN_CONNECTION_ATTRIBUTES *>(d)->wlanAssociationAttributes; r.ssid = ssid(a.dot11Ssid); r.quality = int(a.wlanSignalQuality); r.rx = a.ulRxRate * 1000.; r.tx = a.ulTxRate * 1000.; own = mac(a.dot11Bssid); WlanFreeMemory(d); }
    WLAN_BSS_LIST *b = nullptr; const DWORD e = WlanGetNetworkBssList(h.h, &in->InterfaceGuid, nullptr, dot11_BSS_type_any, FALSE, nullptr, &b); if (e == ERROR_ACCESS_DENIED) r.error = QObject::tr("Windows gibt die Netzliste nur frei, wenn der Standortzugriff erlaubt ist.");
    if (!e) { for (DWORD i = 0; i < b->dwNumberOfItems; ++i) { const auto &x = b->wlanBssEntries[i]; Bss s; s.ssid = ssid(x.dot11Ssid); s.bssid = mac(x.dot11Bssid); s.rssi = int(x.lRssi); s.quality = int(x.uLinkQuality); s.channel = channelOf(x.ulChCenterFrequency, &s.band); s.own = s.bssid == own; if (s.own) { r.rssi = s.rssi; r.channel = s.channel; r.band = s.band; } r.all.push_back(s); } WlanFreeMemory(b); }
    WlanFreeMemory(l); std::sort(r.all.begin(), r.all.end(), [](const Bss &a, const Bss &c) { return a.rssi > c.rssi; }); return r;
}

Counters counters(int i) { MIB_IF_ROW2 r{}; r.InterfaceIndex = NET_IFINDEX(i); if (GetIfEntry2(&r)) return {}; return {r.InErrors, r.OutErrors, r.InDiscards, r.OutDiscards, r.InUcastPkts + r.InNUcastPkts, r.OutUcastPkts + r.OutNUcastPkts}; }
std::vector<Finding> check(const QJsonObject &a, const Probe &p)
{
    std::vector<Finding> r; const auto add = [&](int l, const QString &t, const QString &x) { r.push_back({l, t, x}); }; const auto tr = [](const char *s) { return QObject::tr(s); }; const auto v4 = a["v4"].toObject();
    if (!a["admin"].toBool()) { add(2, tr("Adapter ist ausgeschaltet"), tr("Auf der Seite Adapter lässt er sich einschalten.")); return r; } if (a["status"].toString() != "Up") { add(2, tr("Keine Verbindung"), tr("Kabel, Gegenstelle oder WLAN-Verbindung prüfen.")); return r; } add(0, tr("Verbunden"), a["desc"].toString());
    if (p.router < 0) add(2, tr("Router antwortet nicht"), tr("Ohne Router gibt es kein Internet. Kabel und Router prüfen. Manche Router beantworten Ping absichtlich nicht.")); else if (p.router > 15) add(1, tr("Router antwortet langsam: %L1 ms").arg(p.router, 0, 'f', 1), tr("Per Kabel sind unter 2 ms üblich. Bei WLAN den Empfang prüfen.")); else add(0, tr("Router antwortet in %L1 ms").arg(p.router, 0, 'f', 1), {});
    if (p.internet < 0) add(2, tr("Internet antwortet nicht"), p.router >= 0 ? tr("Der Router ist erreichbar, die Störung liegt dahinter.") : QString()); else add(0, tr("Internet antwortet in %L1 ms").arg(p.internet, 0, 'f', 1), {});
    if (p.dns < 0) add(2, tr("DNS-Server antwortet nicht"), tr("Internetseiten lassen sich dann nicht finden.")); else add(p.dns > 80, tr("DNS antwortet in %L1 ms").arg(p.dns, 0, 'f', 0), p.dns > 80 ? tr("Der DNS-Benchmark zeigt schnellere Server.") : QString());
    if (v4["dns"].toArray().size() == 1) add(1, tr("Nur ein DNS-Server eingetragen"), tr("Fällt %1 aus, geht keine Internetseite mehr auf. Ein zweiter Server hilft.").arg(v4["dns"].toArray()[0].toString()));
    if (const QString ip = v4["addresses"].toArray()[0].toString(); ip.startsWith("169.254.")) add(2, tr("Keine Adresse vom Router erhalten"), tr("DHCP hat nicht geantwortet, Windows hat sich selbst eine Adresse gegeben."));
    const int mtu = v4["mtu"].toInt(); if (p.mtu && mtu > p.mtu) add(1, tr("Paketgröße zu hoch: %1, durch die Leitung passen %2").arg(mtu).arg(p.mtu), tr("Unter Leitung, Optimierung stellt Auto-MTU den passenden Wert ein."));
    const double speed = a["speed"].toDouble(); if (speed > 0 && speed <= 1e8 && !a["virtual"].toBool()) add(1, tr("Verbindung läuft nur mit %L1 Mbit/s").arg(speed / 1e6), tr("Oft liegt das an einem beschädigten Kabel oder einer alten Buchse."));
    for (const auto &x : a["adv"].toArray()) { const auto o = x.toObject(); if (o["key"].toString() != "*SpeedDuplex" || o["value"].toString() == "0") continue; QString t = o["value"].toString(); for (const auto &c : o["choices"].toArray()) if (c.toObject()["v"].toString() == t) t = c.toObject()["t"].toString(); add(1, tr("Geschwindigkeit fest eingestellt: %1").arg(t), tr("Tatsächlich verbunden mit %L1 Mbit/s. Automatische Aushandlung ist meist zuverlässiger.").arg(speed / 1e6)); }
    const double in = double(std::max<quint64>(1, p.c.inPackets + p.c.outPackets)), bad = double(p.c.inErrors + p.c.outErrors), disc = double(p.c.inDiscards + p.c.outDiscards); if (bad / in > 1e-5 && bad > 10) add(2, tr("%1 fehlerhafte Pakete seit dem Start").arg(bad, 0, 'f', 0), tr("Meist liegt das an Kabel, Stecker oder Buchse.")); else add(0, tr("Keine auffälligen Übertragungsfehler"), {}); if (disc / in > 1e-3 && disc > 100) add(1, tr("%1 verworfene Pakete").arg(disc, 0, 'f', 0), tr("Der PC kam zeitweise nicht hinterher. Größere Empfangspuffer helfen."));
    for (const auto &x : a["bind"].toArray()) if (const auto o = x.toObject(); o["on"].toBool() && o["id"].toString().contains("cfos", Qt::CaseInsensitive)) add(1, tr("cFosSpeed steuert diesen Adapter"), tr("Es verteilt die Bandbreite bereits. Alle Messwerte entstehen mit cFosSpeed.")); return r;
}

OutageDetector::Event OutageDetector::add(int i, qint64 t, bool ok)
{
    if (ok) { m_seen[i] = true; m_miss[i] = 0; if (i && m_down) { m_down = false; current.end = t; return Ended; } return None; }
    if (!m_seen[i]) return None; // hat noch nie geantwortet: sagt nichts über einen Abbruch
    if (!m_miss[i]++) m_first[i] = t; if (m_down && !i && m_miss[0] >= 3) current.router = true; if (!i || m_down) return None;
    qint64 from = 0; for (int k = 1; k < Targets; ++k) if (m_seen[k]) { if (m_miss[k] < 3) return None; from = std::max(from, m_first[k]); } // Beginn: als auch das letzte Ziel verstummte
    m_down = true; current = {from, 0, m_seen[0] && m_miss[0] >= 2}; return Began;
}
}
