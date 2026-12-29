#pragma once
#include <QHash>
#include <QString>
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <deque>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <thread>
#include <atomic>
#include <vector>

/** Bandbreitensteuerung nach den Verfahren von CAKE und FQ-CoDel. Zeiten in Sekunden, Raten in Byte/s. */
namespace shape {
enum Mode { Cake, FqCodel };
struct Band { double limit[2] = {0, 0}, least[2] = {0, 0}; int prio = 1; bool operator==(const Band &) const = default; bool empty() const { return *this == Band{}; } }; // [0] Download, [1] Upload; prio 0 niedrig, 1 normal, 2 hoch

struct Pkt { std::vector<uint8_t> data, addr; uint32_t size = 0; uint64_t flow = 0; int app = 0; bool realtime = false; double at = 0; };

/** Eine Richtung: begrenzt die Rate, verteilt sie gerecht und hält Warteschlangen kurz (CoDel). */
class Queue {
public:
    double rate = 0;                 // 0 = keine Gesamtgrenze
    Mode mode = Cake; double target = .005, interval = .1; int direction = 0; size_t maxBytes = 24 << 20;
    void setBand(int app, const Band &b);
    void push(Pkt p, double now);
    /** Nächstes Paket, das jetzt gesendet werden darf. Sonst false und wait = Sekunden bis zum nächsten Versuch. */
    bool pop(double now, Pkt &out, double &wait);
    size_t bytes() const { return m_bytes; } uint64_t drops() const { return m_drops; } double delay() const { return m_delay; } // geglättete Wartezeit
    struct AppInfo { double sent = 0; size_t queued = 0; uint64_t drops = 0; }; std::map<int, AppInfo> takeInfo();
    bool popAny(Pkt &out);        // beim Ausschalten: alles sofort hinaus
private:
    struct Flow { std::deque<Pkt> q; size_t bytes = 0; double deficit = 0; bool listed = false; double above = 0, next = 0; uint32_t count = 0, last = 0; bool dropping = false; };
    struct App { std::map<uint64_t, Flow> flows; std::deque<uint64_t> fresh, old; size_t bytes = 0; double vtime = 0, next = 0, tokens = 0, refill = 0; Band band; AppInfo info; };
    int slot(const Pkt &p) const; double weight(int id, const App &a) const; bool take(App &a, double now, Pkt &out); bool codel(App &a, Flow &f, double now, Pkt &out); void head(App &a, Flow &f, Pkt &out); void dropFattest();
    std::map<int, App> m_apps; QHash<int, Band> m_bands; double m_next = 0, m_vtime = 0, m_delay = 0, m_seen = 0; size_t m_bytes = 0; uint64_t m_drops = 0;
};

/** Passt die Rate an die Leitung an: steigende oder schwankende Antwortzeiten unter Last senken sie. */
class RateControl {
public:
    double base = 0; bool dynamic = true, jitter = true, lowLatency = false;
    double rate() const { return base * (dynamic ? m_factor : 1); }
    void ping(double ms, double now, double load); // load: Anteil der erlaubten Rate, der gerade fließt
    double factor() const { return m_factor; }
private:
    double m_factor = 1, m_base = -1, m_last = -1, m_jitter = 0, m_cut = -1, m_good = -1, m_floor = -1, m_at = -1, m_over = 0, m_ref = -1, m_refOver = 0, m_tol = 0; int m_bad = 0; bool m_foreign = false;
};

struct Settings { bool on = false; Mode mode = Cake; double down = 0, up = 0; bool dynamic = true, jitter = true, lowLatency = false; }; // gemessene Kapazität
double headroom(bool lowLatency);    // wie viel der Kapazität genutzt wird

/** Bindeglied zum Treiber: nimmt Pakete aller Adapter an und gibt sie geordnet weiter. */
class Driver {
public:
    ~Driver() { stop(); }
    bool start(const QString &dir, const Settings &s, QString *error); void stop(); bool active() const { return m_on; }
    void configure(const Settings &s); void setBands(const QHash<int, Band> &b);
    void setPorts(QHash<quint32, int> apps, QHash<quint32, bool> realtime);  // Schlüssel: Protokoll << 16 | eigener Port
    void ping(double ms);
    struct State { double rate[2]{}, flowing[2]{}, delay[2]{}, factor[2]{1, 1}; size_t queued[2]{}; uint64_t drops[2]{}, packets = 0; std::map<int, Queue::AppInfo> apps[2]; }; State state();
    static const char *filter(); static bool filterValid(const QString &dir, QString *error); static bool filterMatches(const QString &dir, const std::vector<uint8_t> &packet, bool outbound);
    static bool parse(const uint8_t *d, size_t n, bool out, Pkt &p, quint32 &port);
private:
    void receive(); void send(); void apply();
    std::mutex m_lock; void *m_handle = nullptr, *m_wake = nullptr; std::thread m_in, m_out; std::atomic<bool> m_on{false}, m_stop{false}; Settings m_s; Queue m_q[2]; RateControl m_rc[2]; QHash<quint32, int> m_ports; QHash<quint32, bool> m_rt; QHash<int, Band> m_bands; double m_sent[2]{}, m_since = 0, m_load[2]{}, m_flow[2]{}, m_loadSent[2]{}, m_loadAt = 0; uint64_t m_packets = 0;
};
}
