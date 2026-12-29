#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include "capture.h"

namespace {
// Der kleine Teil der Npcap-Schnittstelle, den wir brauchen; geladen erst zur Laufzeit.
struct PktHdr { timeval ts; unsigned caplen, len; };
struct Pcap {
    void *(*open)(const char *, int, int, int, char *) = nullptr;
    int (*next)(void *, PktHdr **, const quint8 **) = nullptr;
    void (*close)(void *) = nullptr;
    int (*datalink)(void *) = nullptr;
    char *(*err)(void *) = nullptr;
    int (*mintocopy)(void *, int) = nullptr;
    bool ok = false;
    Pcap()
    {
        wchar_t dir[MAX_PATH]; GetSystemDirectoryW(dir, MAX_PATH);
        const HMODULE m = LoadLibraryExW((std::wstring(dir) + L"\\Npcap\\wpcap.dll").c_str(), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!m) return;
        const auto get = [&](auto &f, const char *n) { f = reinterpret_cast<std::remove_reference_t<decltype(f)>>(GetProcAddress(m, n)); return f != nullptr; };
        ok = get(open, "pcap_open_live") && get(next, "pcap_next_ex") && get(close, "pcap_close") && get(datalink, "pcap_datalink") && get(err, "pcap_geterr") && get(mintocopy, "pcap_setmintocopy");
    }
};
const Pcap &pcap() { static const Pcap p; return p; }
}

std::vector<Adapter> adapters()
{
    std::vector<Adapter> r; std::vector<BYTE> b(32768); ULONG n = ULONG(b.size());
    const auto call = [&] { return GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES *>(b.data()), &n); };
    ULONG e = call(); if (e == ERROR_BUFFER_OVERFLOW) { b.resize(n); e = call(); }
    if (e != NO_ERROR) return r;
    DWORD best = 0; sockaddr_in dst{}; dst.sin_family = AF_INET; dst.sin_addr.s_addr = htonl(0xC0000201); // nur Routentabelle, sendet nichts
    GetBestInterfaceEx(reinterpret_cast<sockaddr *>(&dst), &best);
    for (auto *a = reinterpret_cast<IP_ADAPTER_ADDRESSES *>(b.data()); a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        Adapter x{"\\Device\\NPF_" + QString::fromLatin1(a->AdapterName), QString::fromWCharArray(a->FriendlyName), {}, a->IfIndex == best};
        for (auto *u = a->FirstUnicastAddress; u; u = u->Next) {
            const sockaddr *s = u->Address.lpSockaddr;
            if (s->sa_family == AF_INET) x.ips.prepend(Ip::v4(reinterpret_cast<const quint8 *>(&reinterpret_cast<const sockaddr_in *>(s)->sin_addr)).str());
            if (s->sa_family == AF_INET6) x.ips.append(Ip::v6From(reinterpret_cast<const quint8 *>(&reinterpret_cast<const sockaddr_in6 *>(s)->sin6_addr)).str());
        }
        if (!x.ips.isEmpty()) r.push_back(x);
    }
    return r;
}

void Capture::begin(const QString &id) { stop(); m_id = id; m_stop = false; m_dropped = 0; m_queue.clear(); start(QThread::HighPriority); }
void Capture::stop() { m_stop = true; wait(); }
std::vector<Packet> Capture::take() { QMutexLocker l(&m_mutex); return std::exchange(m_queue, {}); }

void Capture::run()
{
    const Pcap &p = pcap();
    if (!p.ok) { emit failed(tr("Npcap wurde nicht gefunden. Bitte Npcap installieren (npcap.com).")); return; }
    char err[256] = {};
    void *h = p.open(m_id.toLatin1().constData(), 2048, 0, 100, err);
    if (!h) { emit failed(tr("Adapter lässt sich nicht öffnen: %1").arg(QString::fromLocal8Bit(err))); return; }
    p.mintocopy(h, 16384); // selteneres Aufwecken, spart CPU
    const int link = p.datalink(h); std::vector<Packet> local;
    const auto flush = [&] { if (local.empty()) return; QMutexLocker l(&m_mutex); if (m_queue.size() > 200000) m_dropped += local.size(); else m_queue.insert(m_queue.end(), std::make_move_iterator(local.begin()), std::make_move_iterator(local.end())); local.clear(); };
    while (!m_stop) {
        PktHdr *hd = nullptr; const quint8 *d = nullptr; const int r = p.next(h, &hd, &d);
        if (r == 1) { if (auto k = parsePacket({d, hd->caplen}, link, hd->len, qint64(hd->ts.tv_sec) * 1000 + hd->ts.tv_usec / 1000)) local.push_back(std::move(*k)); if (local.size() >= 256) flush(); }
        else if (r == 0) flush();
        else { const QString m = QString::fromLocal8Bit(p.err(h)); p.close(h); if (!m_stop) emit failed(tr("Aufzeichnung unterbrochen: %1").arg(m)); return; }
    }
    p.close(h);
}
