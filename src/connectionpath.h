#pragma once
#include "diag.h"
#include "flows.h"
#include <QDateTime>
#include <QObject>
#include <QThread>
#include <QTimer>
#include <set>

/**
 * Weg einer Verbindung: beobachtete Endpunkte, aktuelle Windows-Route und auf Wunsch gemessene Stationen.
 * Verändert weder Verkehr noch Regeln. Gemessen wird nur die Adresse des Sockets, nie ein neu aufgelöster Name.
 */
namespace cpath {
/** Unveränderliche Kopie der beobachteten Verbindung. Bei einem Proxy ist key.rip dessen Adresse und host das ursprüngliche Ziel. */
struct Endpoint {
    quint64 flow = 0; FlowKey key; Scope scope = Scope::Internet; Origin origin = Origin::Unknown; bool hasPid = false, decided = false, closed = false; ProcInfo proc; QString label, service, host, via; GeoInfo geo; quint64 down = 0, up = 0; qint64 first = 0, last = 0;
    static Endpoint of(const Flow &f);
    bool back() const { return origin == Origin::In; }                      // von außen aufgebaut: messbar ist nur der Rückweg
    QString family() const { return key.rip.v6 ? QStringLiteral("IPv6") : QStringLiteral("IPv4"); }
    qint64 age(qint64 now) const { return std::max<qint64>(0, (closed ? last : now) - first); } // ms seit 1970, wie alle Paketzeiten
};
QString withPort(const Ip &ip, quint16 port);     // [2001:db8::1]:443

/** Aktuelle Route von Windows. bound: die Socket-Adresse gehört zu genau einem Adapter, sonst ist es nur die allgemeine Systemroute. */
struct Route {
    enum Link { Unknown, Physical, Virtual, Tunnel, Loopback } link = Unknown; bool ok = false, bound = false, ambiguous = false, onLink = false, strict = false; // strict: Windows sendet mit dieser Quelladresse nur über diesen Adapter
    quint64 luid = 0; quint32 index = 0, error = 0; QString adapter, desc; Ip source, next;
    QString print() const;                        // ändert sich mit Adapter, Quelle oder nächstem Hop
};
Route windowsRoute(const Ip &target, const Ip &source); // threadsicher

enum class Transport { Unclear, Direct, Vpn, Proxy };
enum class Fire { Open, Allowed, Paused, Blocked }; // Open: keine Freigabe und keine Sperre nachgewiesen
struct Facts {                                    // was NetMonitor über die Verbindung weiß
    bool own = false, routing = false, redirect = false, script = false; // eigene Verbindung von NetMonitor; Umleitung läuft; Regeln könnten sie umleiten; fremdes Proxy-Skript in Windows
    QString proxy;                                // die Gegenstelle ist dieser eingetragene Proxy
    Fire fire = Fire::Open; QString reason; qint64 seen = 0; // seen: Zeitpunkt einer beobachteten Sperre
};
bool isProxy(const QString &server, const Ip &ip, quint16 port, const QString &name); // server: "host:port" oder "http=a:1;https=b:2" aus den Windows-Einstellungen
struct Verdict { Transport transport = Transport::Unclear; QString why; enum Measure { No, Ask, Auto } measure = No; QString hint; bool names = false; }; // Ask: nur auf Knopfdruck. names: Stationen dürfen per DNS benannt werden
Verdict judge(const Endpoint &e, const Route &r, const Facts &f);
bool nearby(const Ip &ip, const Route &r);        // braucht keine Messung durchs Internet

/** Antworten je Runde und Station. Mehrere Adressen an einer Station sind Alternativen, keine zusätzlichen Stationen. */
struct Try { int round = 0; diag::Reply r; };
struct Station { int ttl = 0; bool target = false; std::vector<Try> tries; int got() const; QStringList ips() const; double median() const; quint32 error() const; };
std::vector<Station> stations(const diag::Trace &t);
/** Zeile der Darstellung. dashed: der Weg bis hierher ist nicht belegt. */
struct Node { enum Kind { App, Local, Gateway, Stop, Silent, Target, Origin } kind = App; int ttl = 0; Ip ip; bool measured = false, route = false, grey = false, dashed = false, confirmed = false; };
std::vector<Node> chain(const Endpoint &e, const Route &r, const Verdict &v, const diag::Trace &t);
QString geoText(const GeoInfo &g, const Ip &ip);  // Betreiber, ASN und Land; "Lokales Netz" oder "Nicht verfügbar"

struct Order { Ip target; Route route; QString context; QString key() const; }; // context: Transportweg und Proxy
struct State { enum Phase { Waiting, Running, Done, Stopped, Failed, Stale } phase = Waiting; diag::Trace trace; qint64 at = 0; bool cached = false, hold = false; quint32 error = 0; quint64 job = 0; }; // hold: eine Diagnose hat Vorrang

/** Messaufträge: höchstens zwei zugleich, gleiche werden geteilt, Ergebnisse bleiben fünf Minuten im Speicher. Alles außer den Abfragen selbst läuft im Hauptthread. */
class Meter : public QObject {
    Q_OBJECT
public:
    explicit Meter(QObject *p = nullptr); ~Meter() override { shutdown(); }
    static constexpr int Most = 2; static constexpr qint64 Keep = 5 * 60000; int maxTtl = 30, rounds = 3, timeout = 1000, gap = 1000;
    // Im Test ersetzbar; probe, route und reverse laufen in eigenen Threads
    std::function<std::vector<diag::Reply>(const diag::Ask &, int maxTtl, int timeout, const std::atomic<bool> *stop)> probe = diag::probeFrom; std::function<Route(const Ip &target, const Ip &source)> route = windowsRoute; std::function<QString(const QString &)> reverse = diag::reverse;
    std::function<qint64()> clock = [] { return QDateTime::currentMSecsSinceEpoch(); }; std::function<bool()> busy;
    quint64 open(const Order &o, bool fresh = false); // Nummer des Betrachters; fresh übergeht den Zwischenspeicher
    void close(quint64 viewer);                   // ohne weiteren Betrachter endet die Messung
    const State *state(quint64 viewer) const;
    void invalidate();                            // Routen, VPN, Adapter oder Proxy haben sich geändert
    void name(const QString &ip); QString nameOf(const QString &ip) const { return m_names.value(ip); }
    int active() const { return m_active; } int waiting() const { return int(m_queue.size()); }
    void watch(); void shutdown();                // watch: Routenwechsel von Windows melden lassen
signals:
    void changed(quint64 viewer); void named(const QString &ip);
private:
    Q_INVOKABLE void noticed() { m_settle.start(); }
    struct Job { QString key; Order order; State s; std::atomic<bool> stop{false}, hold{false}; std::set<quint64> viewers; quint64 generation = 0; }; using JobPtr = std::shared_ptr<Job>;
    void pump(); void launch(const JobPtr &j); void finish(const JobPtr &j, State::Phase p, quint32 error); void tell(const JobPtr &j); void start(std::function<void()> f, std::function<void()> done); void lookup();
    QHash<QString, JobPtr> m_jobs; QHash<quint64, JobPtr> m_viewers; std::deque<JobPtr> m_queue; struct Kept { diag::Trace trace; qint64 at; quint64 job; }; QHash<QString, Kept> m_cache;
    std::vector<std::unique_ptr<QThread>> m_threads; QHash<QString, QString> m_names; QStringList m_ask; bool m_asking = false, m_down = false, m_hold = false; int m_active = 0; quint64 m_next = 0, m_job = 0, m_generation = 0; QTimer m_poll, m_settle; void *m_notify[2]{};
};
}
