#include "packet.h"
#include <QHashFunctions>
#include <QHostAddress>
#include <QStringList>
#include <algorithm>
#include <cstring>

namespace {
quint16 u16(Bytes d, size_t o) { return quint16(d[o] << 8 | d[o + 1]); }

// Namen kommen aus dem Netz, sind also fremde Eingaben: nur übliche Zeichen durchlassen.
QString cleanName(Bytes d)
{
    if (d.empty() || d.size() > 253) return {};
    for (quint8 c : d)
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_')) return {};
    return QString::fromLatin1(reinterpret_cast<const char *>(d.data()), qsizetype(d.size())).toLower();
}

bool dnsName(Bytes d, size_t o, std::vector<quint8> &name, size_t &end)
{
    name.clear();
    bool jumped = false;
    for (int i = 0; i < 64 && o < d.size(); ++i) {
        const quint8 n = d[o];
        if (n == 0) { if (!jumped) end = o + 1; return true; }
        if ((n & 0xc0) == 0xc0) {
            if (o + 1 >= d.size()) return false;
            if (!jumped) end = o + 2;
            jumped = true;
            o = size_t(n & 0x3f) << 8 | d[o + 1];
        } else {
            if (n > 63 || o + 1 + n > d.size()) return false;
            if (!name.empty()) name.push_back('.');
            name.insert(name.end(), d.begin() + o + 1, d.begin() + o + 1 + n);
            o += n + 1;
        }
    }
    return false;
}
}

Ip Ip::v4(const quint8 *p) { Ip r; std::memcpy(r.b.data(), p, 4); return r; }
Ip Ip::v6From(const quint8 *p)
{
    static constexpr quint8 mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    if (!std::memcmp(p, mapped, 12)) return v4(p + 12);
    Ip r; std::memcpy(r.b.data(), p, 16); r.v6 = true; return r;
}
Ip Ip::parse(const QString &s)
{
    const QHostAddress a(s);
    if (a.protocol() == QAbstractSocket::IPv4Protocol) {
        const quint32 v = a.toIPv4Address();
        const quint8 p[4] = {quint8(v >> 24), quint8(v >> 16), quint8(v >> 8), quint8(v)};
        return v4(p);
    }
    if (a.protocol() == QAbstractSocket::IPv6Protocol) { const Q_IPV6ADDR v = a.toIPv6Address(); return v6From(v.c); }
    return {};
}
QString Ip::str() const
{
    if (!v6) return QStringLiteral("%1.%2.%3.%4").arg(b[0]).arg(b[1]).arg(b[2]).arg(b[3]);
    return QHostAddress(b.data()).toString();
}
size_t qHash(const Ip &ip, size_t seed) noexcept { return qHashBits(ip.b.data(), 16, seed ^ size_t(ip.v6)); }

Scope scopeOf(const Ip &ip)
{
    const auto &b = ip.b;
    if (ip.v6) {
        if (b[0] == 0xff) return Scope::Multicast;
        const bool local = std::all_of(b.begin(), b.begin() + 15, [](quint8 x) { return x == 0; }) && b[15] <= 1;
        return local || (b[0] & 0xfe) == 0xfc || (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) ? Scope::Lan : Scope::Internet;
    }
    if ((b[0] >= 224 && b[0] <= 239) || (b[0] == 255 && b[1] == 255 && b[2] == 255 && b[3] == 255)) return Scope::Multicast;
    if (b[0] == 10 || b[0] == 127 || b[0] == 0 || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254)
        || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 100 && b[1] >= 64 && b[1] <= 127)) return Scope::Lan;
    return Scope::Internet;
}

std::optional<DnsInfo> parseDns(Bytes d)
{
    if (d.size() < 17 || u16(d, 4) != 1) return {};
    std::vector<quint8> n; size_t end = 0;
    if (!dnsName(d, 12, n, end)) return {};
    DnsInfo r{cleanName(n), (d[2] & 0x80) != 0, {}};
    if (r.name.isEmpty()) return {};
    size_t o = end + 4;
    for (int i = u16(d, 6); i > 0; --i) {
        if (!dnsName(d, o, n, end) || end + 10 > d.size()) break;
        const int type = u16(d, end); const size_t len = u16(d, end + 8), p = end + 10;
        if (p + len > d.size()) break;
        if (type == 1 && len == 4) r.ips.push_back(Ip::v4(&d[p]));
        if (type == 28 && len == 16) r.ips.push_back(Ip::v6From(&d[p]));
        o = p + len;
    }
    return r;
}

QString parseSni(Bytes d)
{
    if (d.size() < 44 || d[0] != 0x16 || d[5] != 1) return {};
    size_t o = 43; o += 1 + d[o];
    if (o + 2 > d.size()) return {};
    o += 2 + u16(d, o);
    if (o + 1 > d.size()) return {};
    o += 1 + d[o] + 2;
    while (o + 4 <= d.size()) {
        const int type = u16(d, o); const size_t len = u16(d, o + 2);
        if (type == 0) {
            if (o + 9 > d.size()) return {};
            const size_t n = u16(d, o + 7);
            return o + 9 + n <= d.size() ? cleanName(d.subspan(o + 9, n)) : QString();
        }
        o += 4 + len;
    }
    return {};
}

/** RTP-Kopf, Version 2, oder ein Statusbericht dazu (RTCP), wie ihn stille Anrufe jede Sekunde schicken. QUIC beginnt nie mit diesen Bits (RFC 9443), deshalb gilt das auch auf Port 443. */
static std::optional<Packet::Rtp> rtpHead(Bytes b)
{
    if (b.size() < 12 || b[0] >> 6 != 2) return {}; const int t = b[1] & 127; if (t >= 72 && t <= 76) { const size_t n = (size_t(u16(b, 2)) + 1) * 4; if (b[1] < 200 || n < 8 || n > b.size()) return {}; return Packet::Rtp{b[1], 0, quint32(u16(b, 4)) << 16 | u16(b, 6), true}; }
    return Packet::Rtp{quint8(t), quint16(u16(b, 2)), quint32(b[8]) << 24 | quint32(b[9]) << 16 | quint32(b[10]) << 8 | b[11]};
}
/** Sprache und Video, auch in den Umschlägen von Vermittlungsservern (TURN, etwa Teams) und von Zoom. */
std::optional<Packet::Rtp> parseRtp(Bytes b)
{
    if (b.size() < 12) return {};
    if (b[0] >> 6 == 2) return rtpHead(b);
    if (b[0] >> 4 == 4) if (const size_t n = u16(b, 2); n + 4 <= b.size() && b.size() - n - 4 < 4) return rtpHead(b.subspan(4)); // TURN-Kanal: Nummer, Länge, Inhalt
    if (b.size() >= 24 && (u16(b, 0) == 0x0016 || u16(b, 0) == 0x0017) && u16(b, 4) == 0x2112 && u16(b, 6) == 0xa442) { // TURN ohne Kanal: Inhalt steckt im Feld DATA
        for (size_t o = 20; o + 4 <= b.size(); o += 4 + ((size_t(u16(b, o + 2)) + 3) & ~size_t(3))) if (u16(b, o) == 0x0013) return rtpHead(b.subspan(o + 4)); return {};
    }
    const size_t z = b[0] == 5 ? 8 : 0; if (b.size() < z + 40) return {}; const size_t skip = b[z] == 15 ? 19 : b[z] == 16 ? 24 : b[z] == 13 ? 27 : 0; return skip ? rtpHead(b.subspan(z + skip)) : std::nullopt; // Zoom: Ton, Bild, Bildschirm; über den Server mit 8 Byte davor
}
std::optional<Packet> parsePacket(Bytes d, int linkType, quint32 len, qint64 ts)
{
    size_t o; int type;
    if (linkType == 1) {
        if (d.size() < 14) return {};
        type = u16(d, 12); o = 14;
        while ((type == 0x8100 || type == 0x88a8) && d.size() >= o + 4) { type = u16(d, o + 2); o += 4; }
    } else {
        o = linkType == 0 ? 4 : 0;
        if (d.size() <= o) return {};
        type = d[o] >> 4 == 6 ? 0x86dd : 0x0800;
    }
    Packet r; r.len = len; r.ts = ts;
    bool fragment = false;
    if (type == 0x0800) {
        if (d.size() < o + 20) return {};
        r.proto = d[o + 9]; r.src = Ip::v4(&d[o + 12]); r.dst = Ip::v4(&d[o + 16]);
        fragment = (u16(d, o + 6) & 0x1fff) != 0;
        o += size_t(d[o] & 15) * 4;
    } else if (type == 0x86dd) {
        if (d.size() < o + 40) return {};
        r.proto = d[o + 6]; r.src = Ip::v6From(&d[o + 8]); r.dst = Ip::v6From(&d[o + 24]); o += 40;
        while ((r.proto == 0 || r.proto == 43 || r.proto == 60 || r.proto == 44) && d.size() >= o + 8 && !fragment) {
            const quint8 next = d[o];
            if (r.proto == 44) { fragment = (u16(d, o + 2) & 0xfff8) != 0; o += 8; } else o += (size_t(d[o + 1]) + 1) * 8;
            r.proto = next;
        }
    } else return {};
    if (fragment) return r;

    size_t payload = d.size();
    if (r.proto == 6 && d.size() >= o + 14) { r.flags = d[o + 13]; payload = o + size_t(d[o + 12] >> 4) * 4; }
    else if (r.proto == 17 && d.size() >= o + 8) payload = o + 8;
    else return r;
    r.sport = u16(d, o); r.dport = u16(d, o + 2);
    if (payload < d.size()) {
        const Bytes body = d.subspan(payload);
        if (r.proto == 17 && (r.sport == 53 || r.dport == 53)) r.dns = parseDns(body);
        else if (r.proto == 17) r.rtp = parseRtp(body);
        if (r.proto == 17 && body.size() >= 11 && !r.dns && r.sport != 443 && r.dport != 443) r.speak = Packet::Speak{quint32(u16(body, 0)) << 16 | u16(body, 2), quint16(u16(body, 8)), quint16(u16(body, 10)), body[10], body.size() > 12 ? body[12] : quint8(255)};
        if (r.proto == 6 && r.dport == 443) r.sni = parseSni(body);
    }
    return r;
}

QString protoName(quint8 p)
{
    switch (p) { case 6: return "TCP"; case 17: return "UDP"; case 1: case 58: return "ICMP"; case 2: return "IGMP"; }
    return QStringLiteral("IP/%1").arg(p);
}
QString flagText(quint8 f)
{
    QStringList l;
    for (auto [m, n] : {std::pair{SYN, "SYN"}, {ACK, "ACK"}, {FIN, "FIN"}, {RST, "RST"}, {PSH, "PSH"}}) if (f & m) l << n;
    return l.join(' ');
}
