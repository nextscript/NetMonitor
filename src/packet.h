#pragma once
#include <QString>
#include <array>
#include <optional>
#include <span>
#include <vector>

struct Ip {
    std::array<quint8, 16> b{};
    bool v6 = false;
    bool operator==(const Ip &) const = default;
    bool isNull() const { return *this == Ip{} || *this == Ip{{}, true}; }
    QString str() const;
    static Ip v4(const quint8 *p);
    static Ip v6From(const quint8 *p); // ::ffff:a.b.c.d wird zu IPv4
    static Ip parse(const QString &s);
};
size_t qHash(const Ip &ip, size_t seed = 0) noexcept;

enum class Scope { Internet, Lan, Multicast };
Scope scopeOf(const Ip &ip);

enum TcpFlag : quint8 { FIN = 1, SYN = 2, RST = 4, PSH = 8, ACK = 16 };

struct DnsInfo { QString name; bool response = false; std::vector<Ip> ips; };

struct Packet {
    Ip src, dst;
    quint16 sport = 0, dport = 0;
    quint8 proto = 0, flags = 0;
    quint32 len = 0;
    qint64 ts = 0; // ms seit 1970
    std::optional<DnsInfo> dns;
    QString sni;
    struct Rtp { quint8 type; quint16 seq; quint32 ssrc; bool control = false; }; std::optional<Rtp> rtp; // sieht nach Sprache oder Video aus, muss sich über mehrere Pakete bestätigen
    struct Speak { quint32 mac; quint16 seq, client; quint8 in, out; }; std::optional<Speak> speak; // möglicher TeamSpeak-Kopf: 8 Byte Prüfsumme, Nummer, dann Typ (vom Server) oder Kennung und Typ (vom Client)
};

using Bytes = std::span<const quint8>;
std::optional<Packet> parsePacket(Bytes d, int linkType, quint32 len, qint64 ts);
std::optional<DnsInfo> parseDns(Bytes d);
std::optional<Packet::Rtp> parseRtp(Bytes d);
QString parseSni(Bytes d);
QString protoName(quint8 proto);
QString flagText(quint8 flags);
