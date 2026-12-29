#pragma once
#include "geo.h"
#include <QHash>
#include <QSet>
#include <deque>
#include <functional>
#include <memory>

struct FlowKey {
    quint8 proto = 0; Ip lip; quint16 lport = 0; Ip rip; quint16 rport = 0;
    bool operator==(const FlowKey &) const = default;
};
size_t qHash(const FlowKey &k, size_t seed = 0) noexcept;

enum class Origin { Unknown, Out, In };

struct ProcInfo { quint32 pid = 0; QString exe, path, service; QString label() const; };

/** Erkennt RTP an gleicher Quelle und fortlaufender Nummer über viele Pakete. */
struct RtpTrack {
    struct Source { quint32 ssrc = 0; quint16 seq = 0; int hits = 0; quint32 got = 0, lost = 0; qint64 last = 0; }; std::array<Source, 8> s{}; quint8 type = 0;
    void add(const Packet::Rtp &r, qint64 ts);
    bool sure() const { for (const auto &x : s) if (x.hits >= 12) return true; return false; }
    std::array<std::pair<quint32, int>, 4> ctl{}; int next = 0; bool reports() const { for (const auto &x : ctl) if (x.second >= 3) return true; return false; } // Statusberichte je Quelle
    double loss() const; // Prozent, -1 unbekannt
};

bool callProgram(const QString &exe); // telefoniert dieses Programm?

/** Erkennt Sprache von TeamSpeak: eigenes Protokoll mit wechselnder Prüfsumme, fortlaufender Nummer und Pakettyp. */
struct SpeakTrack { RtpTrack t, ping; quint32 mac = 0; bool alive() const { for (const auto &x : ping.s) if (x.hits >= 4) return true; return false; } // Pings halten auch einen stillen Kanal offen
    void add(const Packet::Speak &p, bool out, qint64 ts); };

struct Flow {
    RtpTrack rtp[2]; SpeakTrack speak[2]; // eingehend, ausgehend
    bool teamspeak() const { return speak[0].t.sure() || speak[1].t.sure() || speak[0].alive() || speak[1].alive(); } bool realtime() const { return rtp[0].sure() || rtp[1].sure() || rtp[0].reports() || rtp[1].reports() || teamspeak() || steady >= 5; }
    int steady = 0; quint64 n0 = 0; // Sekunden mit gleichmäßigem Pakettakt eines Telefonieprogramms, für voll verschlüsselte Anrufe
    double lossIn() const { return teamspeak() ? speak[0].t.loss() : rtp[0].loss(); }
    QString rtpKind() const;
    quint64 id = 0; FlowKey key; Scope scope = Scope::Internet; GeoInfo geo;
    bool decided = false; /* die eigene Umleitung hat diese Verbindung aufgebaut: via leer heißt dann wirklich direkt */ bool hasPid = false; ProcInfo proc; QString host, via; Origin origin = Origin::Unknown;
    quint64 down = 0, up = 0, pd = 0, pu = 0, d0 = 0, u0 = 0; double rd = 0, ru = 0;
    qint64 first = 0, last = 0; bool closed = false, inTable = false;

    QString label() const;
    QString hostLabel() const { return host.isEmpty() ? key.rip.str() : host; }
    QString service() const;
    QString place() const;
    bool external() const { return origin == Origin::In && scope != Scope::Multicast; }
    quint64 sum() const { return down + up; }
};
using FlowPtr = std::shared_ptr<Flow>;

struct ConnRow { quint8 proto; Ip lip; quint16 lport; Ip rip; quint16 rport; quint32 pid; bool listening; int state = 0; }; // state: MIB_TCP_STATE_*, bei UDP 0

struct PacketRow { qint64 ts; bool out; quint32 len; quint8 flags; QString info; FlowPtr flow; };

/** Fasst Pakete zu Verbindungen zusammen und ordnet ihnen Prozesse zu. */
class FlowTable {
public:
    std::function<GeoInfo(const Ip &)> geo;
    std::function<ProcInfo(quint32)> procInfo;
    QSet<Ip> local;

    void clear();
    void setName(const Ip &ip, const QString &name);
    QString name(const Ip &ip) const { return m_names.value(ip); }
    void add(const Packet &p);
    void applyConnections(const std::vector<ConnRow> &rows, qint64 now);
    void tick(qint64 now); // Raten berechnen, Altes entfernen
    /** Der eigene Umleitungs-Router baut Verbindungen für andere Programme auf. */
    void setOwner(quint16 lport, const ProcInfo &p, const QString &host, const QString &via) { m_owner[lport] = {p, host, via}; }
    void dropOwner(quint16 lport) { m_owner.remove(lport); }

    const QHash<FlowKey, FlowPtr> &flows() const { return m_flows; }
    /** Seit dem letzten Aufruf eine neue TCP/UDP-Verbindung ohne Prozess gesehen? */
    bool takeUnassigned() { return std::exchange(m_unassigned, false); }
    bool namesMissing() const { for (const auto &f : m_flows) if (f->host.isEmpty() && f->scope == Scope::Internet) return true; return false; }
    std::vector<PacketRow> takePackets() { return std::exchange(m_packets, {}); }
private:
    struct Owner { ProcInfo proc; QString host, via; };
    FlowPtr flow(const FlowKey &k, qint64 now);
    void assign(Flow &f, quint32 pid);
    QHash<FlowKey, FlowPtr> m_flows; QHash<Ip, QString> m_names; std::deque<Ip> m_nameOrder;
    QSet<quint16> m_listen; QHash<quint16, Owner> m_owner; std::vector<PacketRow> m_packets;
    quint64 m_next = 1; qint64 m_lastTick = 0; bool m_unassigned = false;
};
