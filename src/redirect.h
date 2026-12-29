#pragma once
#include "flows.h"
#include <atomic>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <thread>

/**
 * Umleitung für Programme, die den Windows-Proxy ignorieren. Der Treiber dreht ihre ausgehenden
 * TCP-Pakete um, sodass sie bei NetMonitor ankommen; dieser verbindet dann je nach Regel weiter.
 */
namespace redirect {
struct Origin { Ip ip; quint16 port = 0; quint32 pid = 0; }; // wohin das Programm eigentlich wollte

/** Merkt sich die umgeleiteten Verbindungen und schreibt Pakete um. Kennt den Treiber nicht. */
class Nat {
public:
    enum Action { Pass, Inject, Drop, Reset };    // Inject: umgeschrieben, als eingehend zustellen. Reset: ebenso, aber zum Abbruch gekürzt
    enum Verdict { Leave, Take, Unknown };        // Unknown: Programm nicht feststellbar, lieber aufhalten als ungeschützt hinauslassen
    quint16 port = 0;                             // hier hört NetMonitor zu
    std::function<Verdict(const FlowKey &k, quint32 &pid)> owner; // nur beim Verbindungsaufbau gefragt
    Action translate(quint8 *d, size_t n, qint64 now);
    std::optional<Origin> accept(const Ip &peer, quint16 peerPort);
    void release(const Ip &peer, quint16 peerPort, qint64 now);
    bool knows(const Ip &rip, quint16 rport, quint16 lport) const;
    void cut(const FlowKey &k, qint64 now); // diese offene Verbindung beim nächsten Paket abbrechen
    void prune(qint64 now); size_t size() const { return m_map.size(); }
private:
    struct Entry { Ip local; Origin to; bool accepted = false; qint64 made = 0, closed = 0; };
    std::map<std::pair<QString, quint16>, Entry> m_map; // Zieladresse und Port des Programms
    std::map<std::tuple<QString, quint16, quint16>, qint64> m_cut; // Zieladresse, Zielport, eigener Port
};

class Catcher {
public:
    ~Catcher() { stop(); }
    bool start(const QString &dir, quint16 port, QString *error); void stop(); bool active() const { return m_on; }
    /** wants: soll dieses Programm umgeleitet werden? localProxies: Ports von Proxys auf diesem PC; deren Programme müssen selbst hinausdürfen. */
    void setRules(std::function<bool(const QString &exe)> wants, QSet<quint16> localProxies);
    std::optional<Origin> accept(const Ip &peer, quint16 peerPort); void release(const Ip &peer, quint16 peerPort); bool knows(const ConnRow &r) const;
    struct Stats { std::atomic<quint64> seen{0}, injected{0}, dropped{0}, failed{0}, largest{0}; }; const Stats &stats() const { return m_stats; } // failed: nicht zustellbare Stapel
    void cut(const FlowKey &k); bool serves(quint32 pid, const std::vector<ConnRow> &rows); // serves: gehört zu einem Proxy auf diesem PC
    static const char *filter(); static bool filterMatches(const QString &dir, const std::vector<quint8> &packet, bool outbound);
private:
    void run(); Nat::Verdict judge(const FlowKey &k, quint32 &pid); bool servesProxy(quint32 pid, const std::vector<ConnRow> &rows);
    mutable std::mutex m_lock; Nat m_nat; std::function<bool(const QString &)> m_wants; QSet<quint16> m_proxies; std::map<quint32, std::pair<bool, qint64>> m_serves;
    Stats m_stats; void *m_in = nullptr, *m_out = nullptr; std::thread m_thread; std::atomic<bool> m_on{false};
};
}
