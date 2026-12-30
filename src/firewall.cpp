#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <initguid.h>
#include "wfp.h"
#include "firewall.h"
#include "winsys.h"
#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <memory>

// {6E3B0F5C-52B5-4C0B-9B5B-6D1B7D8A5A12}: eigene Ebene, damit eine Freigabe hier keine Sperre dort aufhebt
static const GUID kDnsLayer = {0x6e3b0f5c, 0x52b5, 0x4c0b, {0x9b, 0x5b, 0x6d, 0x1b, 0x7d, 0x8a, 0x5a, 0x12}};
// {6E3B0F5C-52B5-4C0B-9B5B-6D1B7D8A5A11}
static const GUID kSublayer = {0x6e3b0f5c, 0x52b5, 0x4c0b, {0x9b, 0x5b, 0x6d, 0x1b, 0x7d, 0x8a, 0x5a, 0x11}};

static void CALLBACK onNetEvent(void *ctx, const FWPM_NET_EVENT1 *e) { static_cast<Firewall *>(ctx)->event(e); }

/** \device\harddiskvolume3\x.exe -> C:\x.exe */
static QString dosPath(const QString &nt)
{
    wchar_t dev[512];
    for (wchar_t d = L'A'; d <= L'Z'; ++d) {
        const wchar_t name[] = {d, L':', 0}; if (!QueryDosDeviceW(name, dev, 512)) continue;
        const QString p = QString::fromWCharArray(dev) + '\\';
        if (nt.startsWith(p, Qt::CaseInsensitive)) { const QString s = QString(QChar(d)) + ":\\" + nt.mid(p.size()), c = QFileInfo(s).canonicalFilePath(); return QDir::toNativeSeparators(c.isEmpty() ? s : c); }
    }
    return nt;
}
void Firewall::event(const void *p)
{
    const auto *e = static_cast<const FWPM_NET_EVENT1 *>(p);
    if (e->type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP || !e->classifyDrop) return; const bool app = (e->header.flags & FWPM_NET_EVENT_FLAG_APP_ID_SET) && e->header.appId.data;
    Drop d; { QMutexLocker l(&m_mutex); const quint64 id = e->classifyDrop->filterId; if (const auto t = m_threat.constFind(id); t != m_threat.constEnd()) { d.threat = id; d.inbound = *t == 2; } else if (!app) return; else { d.fence = m_fence.contains(id); d.inbound = d.fence ? e->classifyDrop->msFwpDirection == FWP_DIRECTION_INBOUND || e->classifyDrop->msFwpDirection == 0x3900 : m_askIn.contains(id); if (!d.fence && !d.inbound && !m_askOut.contains(id)) return; } }
    if (d.threat) { d.at = (qint64(e->header.timeStamp.dwHighDateTime) << 32 | e->header.timeStamp.dwLowDateTime) / 10000 - 11644473600000; if (e->header.flags & FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET) d.proto = e->header.ipProtocol; }
    if (app) d.path = dosPath(QString::fromWCharArray(reinterpret_cast<const wchar_t *>(e->header.appId.data), e->header.appId.size / 2).remove(QChar(0)));
    if (e->header.flags & FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET) {
        if (e->header.ipVersion == FWP_IP_VERSION_V4) { const quint32 a = htonl(e->header.remoteAddrV4); d.ip = Ip::v4(reinterpret_cast<const quint8 *>(&a)).str(); }
        else d.ip = Ip::v6From(e->header.remoteAddrV6.byteArray16).str();
    }
    if (e->header.flags & FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET) d.port = e->header.remotePort;
    if (d.inbound && (e->header.flags & FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET)) d.port = e->header.localPort;
    if (onDrop) onDrop(d);
}

bool Firewall::fail(const char *what, unsigned long code)
{
    wchar_t *m = nullptr; FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, code, 0, reinterpret_cast<wchar_t *>(&m), 0, nullptr);
    m_error = QStringLiteral("%1: %2 (0x%3)").arg(QObject::tr(what), m ? QString::fromWCharArray(m).trimmed() : QString()).arg(code, 0, 16); LocalFree(m);
    return false;
}

bool Firewall::open()
{
    if (m_engine) return true;
    FWPM_SESSION0 s{}; s.flags = FWPM_SESSION_FLAG_DYNAMIC; s.displayData.name = const_cast<wchar_t *>(L"NetMonitor"); s.txnWaitTimeoutInMSec = 5000;
    if (DWORD e = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &s, &m_engine)) { m_engine = nullptr; return fail(QT_TR_NOOP("Firewall lässt sich nicht öffnen"), e); }
    FWPM_SUBLAYER0 l{}; l.subLayerKey = own(kSublayer); l.displayData.name = const_cast<wchar_t *>(L"NetMonitor"); l.weight = 0xFFFD; // darüber liegen nur die Ländersperren und der Bedrohungsschutz
    if (DWORD e = FwpmSubLayerAdd0(m_engine, &l, nullptr)) { close(); return fail(QT_TR_NOOP("Firewall lässt sich nicht einrichten"), e); }
    l.subLayerKey = own(kDnsLayer); l.displayData.name = const_cast<wchar_t *>(L"NetMonitor DNS"); l.weight = 0xFFFC; if (DWORD e = FwpmSubLayerAdd0(m_engine, &l, nullptr)) { close(); return fail(QT_TR_NOOP("Firewall lässt sich nicht einrichten"), e); }
    FWP_VALUE0 *v = nullptr; // Meldungen über Sperren sind normalerweise schon an
    if (!FwpmEngineGetOption0(m_engine, FWPM_ENGINE_COLLECT_NET_EVENTS, &v) && v) { if (!v->uint32) { FWP_VALUE0 on{}; on.type = FWP_UINT32; on.uint32 = 1; FwpmEngineSetOption0(m_engine, FWPM_ENGINE_COLLECT_NET_EVENTS, &on); } FwpmFreeMemory0(reinterpret_cast<void **>(&v)); }
    FWPM_NET_EVENT_SUBSCRIPTION0 sub{}; if (DWORD e = FwpmNetEventSubscribe0(m_engine, &sub, onNetEvent, this, &m_events)) { close(); return fail(QT_TR_NOOP("Nachfrage lässt sich nicht einrichten"), e); }
    m_error.clear(); return true;
}
void Firewall::close() { if (m_engine && m_events) FwpmNetEventUnsubscribe0(m_engine, m_events); m_events = nullptr; if (m_engine) FwpmEngineClose0(m_engine); m_engine = nullptr; m_ids.clear(); }

bool Firewall::apply(const State &s)
{
    const auto &rules = s.rules; QSet<quint64> askOut, askIn;
    if (!m_engine) return false;
    if (DWORD e = FwpmTransactionBegin0(m_engine, 0)) return fail(QT_TR_NOOP("Regeln lassen sich nicht ändern"), e);
    std::vector<quint64> ids; DWORD err = 0;
    for (quint64 id : m_ids) if (DWORD e = FwpmFilterDeleteById0(m_engine, id); e && e != DWORD(FWP_E_FILTER_NOT_FOUND)) err = e;

    GUID sub = own(kSublayer);
    const auto add = [&](const GUID &layer, quint8 weight, bool permit, std::vector<FWPM_FILTER_CONDITION0> c, bool hard = false) {
        if (err) return;
        FWPM_FILTER0 f{}; f.displayData.name = const_cast<wchar_t *>(L"NetMonitor-Regel"); f.layerKey = layer; f.subLayerKey = sub;
        f.weight.type = FWP_UINT8; f.weight.uint8 = weight; f.action.type = permit ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK;
        f.numFilterConditions = UINT32(c.size()); f.filterCondition = c.data();
        if (hard) f.flags = FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT; // Freigabe gilt auch gegen die Standardsperre der Windows-Firewall
        UINT64 id = 0; if (DWORD e = FwpmFilterAdd0(m_engine, &f, nullptr, &id)) err = e; else ids.push_back(id);
    };
    const GUID out4 = FWPM_LAYER_ALE_AUTH_CONNECT_V4, out6 = FWPM_LAYER_ALE_AUTH_CONNECT_V6, in4 = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, in6 = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;

    // Verbindungen innerhalb des PCs bleiben immer erlaubt.
    FWPM_FILTER_CONDITION0 loop{}; loop.fieldKey = FWPM_CONDITION_FLAGS; loop.matchType = FWP_MATCH_FLAGS_ALL_SET; loop.conditionValue.type = FWP_UINT32; loop.conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
    for (const GUID &l : {out4, out6, in4, in6}) add(l, 15, true, {loop});
    if (s.panic) for (const GUID &l : {out4, out6, in4, in6}) add(l, 14, false, {});
    if (s.catchPort) if (const AppId me(QDir::toNativeSeparators(QCoreApplication::applicationFilePath())); me.blob) {
        FWPM_FILTER_CONDITION0 x{}; x.fieldKey = FWPM_CONDITION_IP_LOCAL_PORT; x.matchType = FWP_MATCH_EQUAL; x.conditionValue.type = FWP_UINT16; x.conditionValue.uint16 = s.catchPort;
        FWPM_FILTER_CONDITION0 t{}; t.fieldKey = FWPM_CONDITION_IP_PROTOCOL; t.matchType = FWP_MATCH_EQUAL; t.conditionValue.type = FWP_UINT8; t.conditionValue.uint8 = IPPROTO_TCP;
        for (const GUID &l : {in4, in6}) add(l, 13, true, {me.condition(), x, t}, true);
    }
    if (s.blockInbound) {
        FWPM_FILTER_CONDITION0 tcp{}; tcp.fieldKey = FWPM_CONDITION_IP_PROTOCOL; tcp.matchType = FWP_MATCH_EQUAL; tcp.conditionValue.type = FWP_UINT8; tcp.conditionValue.uint8 = IPPROTO_TCP;
        for (const GUID &l : {in4, in6}) add(l, 8, false, {tcp});
    }
    QStringList skipped;
    for (const FwRule &r : rules) {
        if (!r.enabled || !r.usable()) continue;
        std::vector<FWPM_FILTER_CONDITION0> c; std::unique_ptr<AppId> app; FWP_V4_ADDR_AND_MASK a4{}; FWP_BYTE_ARRAY16 a6{}; FWP_RANGE0 range{};
        if (!r.path.isEmpty()) {
            // Gelöschtes oder verschobenes Programm: Regel überspringen, die anderen sollen trotzdem gelten.
            app = std::make_unique<AppId>(r.path); if (!app->blob) { if (!r.path.contains('*') && !winsys::fileAbsent(r.path)) skipped << r.program(); continue; } // ein fehlendes Programm braucht keine Meldung, Engine::cleanRules räumt auf
            c.push_back(app->condition());
        }
        const Ip ip = Ip::parse(r.ip); bool bad = false;
        if (!r.ip.isEmpty()) {
            bad = ip.isNull();
            FWPM_FILTER_CONDITION0 x{}; x.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS; x.matchType = FWP_MATCH_EQUAL;
            if (ip.v6) { memcpy(a6.byteArray16, ip.b.data(), 16); x.conditionValue.type = FWP_BYTE_ARRAY16_TYPE; x.conditionValue.byteArray16 = &a6; }
            else { a4.addr = quint32(ip.b[0]) << 24 | ip.b[1] << 16 | ip.b[2] << 8 | ip.b[3]; a4.mask = 0xFFFFFFFF; x.conditionValue.type = FWP_V4_ADDR_MASK; x.conditionValue.v4AddrMask = &a4; }
            c.push_back(x);
        }
        if (r.port) { FWPM_FILTER_CONDITION0 x{}; x.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT; x.matchType = FWP_MATCH_EQUAL; x.conditionValue.type = FWP_UINT16; x.conditionValue.uint16 = UINT16(r.port); c.push_back(x); }
        if (r.proto) { FWPM_FILTER_CONDITION0 x{}; x.fieldKey = FWPM_CONDITION_IP_PROTOCOL; x.matchType = FWP_MATCH_EQUAL; x.conditionValue.type = FWP_UINT8; x.conditionValue.uint8 = UINT8(r.proto); c.push_back(x); }
        else if (r.lport) for (UINT8 p : {IPPROTO_TCP, IPPROTO_UDP}) { FWPM_FILTER_CONDITION0 x{}; x.fieldKey = FWPM_CONDITION_IP_PROTOCOL; x.matchType = FWP_MATCH_EQUAL; x.conditionValue.type = FWP_UINT8; x.conditionValue.uint8 = p; c.push_back(x); }
        if (r.lport) {
            range.valueLow.type = range.valueHigh.type = FWP_UINT16; range.valueLow.uint16 = UINT16(r.lport); range.valueHigh.uint16 = UINT16(std::max(r.lport, r.lportTo));
            FWPM_FILTER_CONDITION0 x{}; x.fieldKey = FWPM_CONDITION_IP_LOCAL_PORT; x.matchType = FWP_MATCH_RANGE; x.conditionValue.type = FWP_RANGE_TYPE; x.conditionValue.rangeValue = &range; c.push_back(x);
        }
        // Mehrere Bedingungen auf dasselbe Feld gelten als "oder".
        static FWP_V4_ADDR_AND_MASK lan4[] = {{0x0A000000, 0xFF000000}, {0xAC100000, 0xFFF00000}, {0xC0A80000, 0xFFFF0000}, {0xA9FE0000, 0xFFFF0000}};
        static FWP_V6_ADDR_AND_MASK lan6[] = {{{0xfe, 0x80}, 10}, {{0xfc}, 7}};
        auto c4 = c, c6 = c;
        if (r.lanOnly && r.ip.isEmpty()) {
            for (auto &a : lan4) { FWPM_FILTER_CONDITION0 x{}; x.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS; x.matchType = FWP_MATCH_EQUAL; x.conditionValue.type = FWP_V4_ADDR_MASK; x.conditionValue.v4AddrMask = &a; c4.push_back(x); }
            for (auto &a : lan6) { FWPM_FILTER_CONDITION0 x{}; x.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS; x.matchType = FWP_MATCH_EQUAL; x.conditionValue.type = FWP_V6_ADDR_MASK; x.conditionValue.v6AddrMask = &a; c6.push_back(x); }
        }
        const quint8 weight = r.allow ? 9 : 10; // Reihenfolge: Alles sperren, einzelne Sperren, Freigaben, "Eingehende sperren"
        const bool any = r.ip.isEmpty();
        if (!bad) {
            if (r.dir != 2) { if (any || !ip.v6) add(out4, weight, r.allow, c4, r.allow); if (any || ip.v6) add(out6, weight, r.allow, c6, r.allow); }
            if (r.dir != 1) { if (any || !ip.v6) add(in4, weight, r.allow, c4, r.allow); if (any || ip.v6) add(in6, weight, r.allow, c6, r.allow); }
        } else skipped << r.ip;
    }
    if (s.dnsOnly) { // Port 53 und 853 ins Internet nur für den eigenen Dienst; das Heimnetz und private VPN-Server bleiben frei. Dazu die Adressen bekannter DNS-Server auf Port 443 (DoH); unbekannte sehen aus wie Webseiten.
        sub = own(kDnsLayer); for (const QString &p : s.dns) if (const AppId a(p); a.blob) for (const GUID &l : {out4, out6}) add(l, 12, true, {a.condition()});
        // Bandbreitensteuerung und Umleitung schicken jedes Paket erneut ab, dann als "System" (wie in geofence.cpp). Das Programm selbst hat Windows da schon geprüft; ohne diese Freigabe verschwänden die Anfragen des eigenen Dienstes.
        const AppId sys("System"); if (sys.blob) for (const GUID &l : {out4, out6}) add(l, 12, true, {sys.condition()});
        static FWP_V4_ADDR_AND_MASK home4[] = {{0x0A000000, 0xFF000000}, {0xAC100000, 0xFFF00000}, {0xC0A80000, 0xFFFF0000}, {0xA9FE0000, 0xFFFF0000}, {0x7F000000, 0xFF000000}, {0x64400000, 0xFFC00000}}; static FWP_V6_ADDR_AND_MASK home6[] = {{{0xfe, 0x80}, 10}, {{0xfc}, 7}, {{0}, 127}}; std::vector<FWPM_FILTER_CONDITION0> h4, h6, ports;
        for (auto &a : home4) { FWPM_FILTER_CONDITION0 x{}; x.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS; x.matchType = FWP_MATCH_EQUAL; x.conditionValue.type = FWP_V4_ADDR_MASK; x.conditionValue.v4AddrMask = &a; h4.push_back(x); } for (auto &a : home6) { FWPM_FILTER_CONDITION0 x{}; x.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS; x.matchType = FWP_MATCH_EQUAL; x.conditionValue.type = FWP_V6_ADDR_MASK; x.conditionValue.v6AddrMask = &a; h6.push_back(x); }
        for (UINT16 p : {53, 853}) { FWPM_FILTER_CONDITION0 x{}; x.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT; x.matchType = FWP_MATCH_EQUAL; x.conditionValue.type = FWP_UINT16; x.conditionValue.uint16 = p; ports.push_back(x); }
        std::vector<FWP_BYTE_ARRAY16> six; six.reserve(size_t(s.dnsBlock.size())); std::vector<FWPM_FILTER_CONDITION0> b4, b6; for (const QString &t : s.dnsBlock) { FWPM_FILTER_CONDITION0 x{}; x.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS; x.matchType = FWP_MATCH_EQUAL; IN_ADDR a4{}; IN6_ADDR a6{}; if (InetPtonW(AF_INET, reinterpret_cast<PCWSTR>(t.utf16()), &a4) == 1) { x.conditionValue.type = FWP_UINT32; x.conditionValue.uint32 = ntohl(a4.S_un.S_addr); b4.push_back(x); } else if (InetPtonW(AF_INET6, reinterpret_cast<PCWSTR>(t.utf16()), &a6) == 1) { FWP_BYTE_ARRAY16 y; memcpy(y.byteArray16, &a6, 16); six.push_back(y); x.conditionValue.type = FWP_BYTE_ARRAY16_TYPE; x.conditionValue.byteArray16 = &six.back(); b6.push_back(x); } }
        { FWPM_FILTER_CONDITION0 x{}; x.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT; x.matchType = FWP_MATCH_EQUAL; x.conditionValue.type = FWP_UINT16; x.conditionValue.uint16 = 443; const AppId only(s.dnsFor); if (s.dnsFor.isEmpty() || only.blob) for (auto [l, c] : {std::pair{&out4, &b4}, {&out6, &b6}}) if (!c->empty()) { c->push_back(x); if (only.blob) { c->push_back(only.condition()); if (sys.blob) c->push_back(sys.condition()); } add(*l, 11, false, *c); } }
        if (s.dnsFor.isEmpty()) { add(out4, 12, true, h4); add(out6, 12, true, h6); for (const GUID &l : {out4, out6}) add(l, 11, false, ports); } else if (const AppId a(s.dnsFor); a.blob) { add(out4, 12, true, h4); auto c = ports; c.push_back(a.condition()); if (sys.blob) c.push_back(sys.condition()); for (const GUID &l : {out4, out6}) add(l, 11, false, c); }
        sub = own(kSublayer);
    }
    if (s.ask) { // Grundsperre mit niedrigstem Rang, darüber die erlaubten Programme und das Heimnetz
        std::vector<FWPM_FILTER_CONDITION0> base; std::unique_ptr<AppId> only; if (!s.onlyFor.isEmpty()) { only = std::make_unique<AppId>(s.onlyFor); if (!only->blob) err = ERROR_FILE_NOT_FOUND; else base.push_back(only->condition()); }
        for (const QString &p : s.out) if (const AppId a(p); a.blob) for (const GUID &l : {out4, out6}) add(l, 5, true, {a.condition()});
        for (const QString &p : s.in) if (const AppId a(p); a.blob) for (const GUID &l : {in4, in6}) add(l, 5, true, {a.condition()}, true);
        static FWP_V4_ADDR_AND_MASK near4[] = {{0x0A000000, 0xFF000000}, {0xAC100000, 0xFFF00000}, {0xC0A80000, 0xFFFF0000}, {0xA9FE0000, 0xFFFF0000}, {0x7F000000, 0xFF000000}, {0x64400000, 0xFFC00000}, {0xE0000000, 0xF0000000}, {0xFFFFFFFF, 0xFFFFFFFF}, {0, 0xFF000000}};
        static FWP_V6_ADDR_AND_MASK near6[] = {{{0xfe, 0x80}, 10}, {{0xfc}, 7}, {{0xff}, 8}, {{0}, 127}};
        std::vector<FWPM_FILTER_CONDITION0> n4, n6;
        for (auto &a : near4) { FWPM_FILTER_CONDITION0 x{}; x.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS; x.matchType = FWP_MATCH_EQUAL; x.conditionValue.type = FWP_V4_ADDR_MASK; x.conditionValue.v4AddrMask = &a; n4.push_back(x); }
        for (auto &a : near6) { FWPM_FILTER_CONDITION0 x{}; x.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS; x.matchType = FWP_MATCH_EQUAL; x.conditionValue.type = FWP_V6_ADDR_MASK; x.conditionValue.v6AddrMask = &a; n6.push_back(x); }
        add(out4, 4, true, n4); add(out6, 4, true, n6);
        FWPM_FILTER_CONDITION0 tcp{}; tcp.fieldKey = FWPM_CONDITION_IP_PROTOCOL; tcp.matchType = FWP_MATCH_EQUAL; tcp.conditionValue.type = FWP_UINT8; tcp.conditionValue.uint8 = IPPROTO_TCP;
        auto inbound = base; inbound.push_back(tcp); // eingehendes UDP regelt weiter Windows
        for (const GUID &l : {out4, out6}) { add(l, 2, false, base); if (!err) askOut.insert(ids.back()); }
        for (const GUID &l : {in4, in6}) { add(l, 2, false, inbound); if (!err) askIn.insert(ids.back()); }
    }
    { QMutexLocker l(&m_mutex); m_askOut |= askOut; m_askIn |= askIn; } // vor dem Übernehmen, damit keine Meldung verloren geht
    if (!err) err = FwpmTransactionCommit0(m_engine);
    if (err) { FwpmTransactionAbort0(m_engine); return fail(QT_TR_NOOP("Regeln wurden nicht übernommen"), err); }
    { QMutexLocker l(&m_mutex); m_askOut = askOut; m_askIn = askIn; }
    m_ids = std::move(ids);
    m_error = skipped.isEmpty() ? QString() : QObject::tr("Regel ohne Wirkung, Programm oder Adresse nicht gefunden: %1").arg(skipped.join(", "));
    return true;
}

bool Firewall::disconnect(const FlowKey &k)
{
    if (k.proto != 6 || k.rip.v6) return false;
    MIB_TCPROW r{}; r.dwState = MIB_TCP_STATE_DELETE_TCB; memcpy(&r.dwLocalAddr, k.lip.b.data(), 4); memcpy(&r.dwRemoteAddr, k.rip.b.data(), 4);
    r.dwLocalPort = htons(k.lport); r.dwRemotePort = htons(k.rport); return SetTcpEntry(&r) == NO_ERROR;
}
