#pragma once
#include "stabilitymetrics.h"
#include <QElapsedTimer>
#include <QHash>
#include <QJsonObject>
#include <QObject>
#include <QStringList>
#include <QThread>
#include <QTimer>
#include <atomic>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <vector>

class BloatTest; class History; class QNetworkAccessManager; class QNetworkReply;

/** Stabilitätstest: misst mehrere Ziele über längere Zeit und findet Schwankungen und kurze Aussetzer. */
namespace stab {
enum Method { Icmp, Https };
enum Status { Open, Ok, Timeout, Unreachable, Dns, Tls, Http, Redirect, Network, Local, Aborted, Missed };
enum Phase { None, Idle, Down, Rest, Up, After }; // Abschnitte des aktiven Lasttests
enum Reason { Pause, Standby, NetChange, Clock }; // Clock: Uhr verstellt, nur bei der Feinmessung

struct Target { QString host; bool gateway = false, own = false; }; // own: eigenes oder freigegebenes Ziel, darf häufig gefragt werden
struct Settings {
    int minutes = 5, interval = 1000, timeout = 2000; Method method = Icmp; bool load = true; double limit[3]{30, 60, 100}; // minutes 0: bis zum Stopp
    std::vector<Target> icmp{{{}, true, true}, {"1.1.1.1"}}, https; bool plainHttp = false, fine = false, after = false; /* after: Erholung nach Upload messen; */ /* fine: Feinmessung, wird nie gespeichert */ // plainHttp nur für Tests ohne Zertifikat
    const std::vector<Target> &targets() const { return method == Icmp ? icmp : https; } std::vector<Target> &targets() { return method == Icmp ? icmp : https; }
    QString problem() const;                 // leer, wenn der Test so starten darf
    QJsonObject json() const; static Settings from(const QJsonObject &o);
};
struct Probe { qint64 t = 0; quint32 seq = 0; int segment = 1; Status status = Open; double ms = -1; Phase phase = None; double down = -1, up = -1; int code = 0; bool first = false, gap = false; qint64 at = 0; /* wirklich gesendet, t ist der Termin */ }; // gap: davor lag eine Pause oder ein Wechsel
struct Row { int target; Probe p; };
struct Metrics { quint64 sent = 0, ok = 0, timeouts = 0, other = 0, local = 0, missed = 0, aborted = 0; double min = -1, mean = -1, max = -1, median = -1, p95 = -1, p99 = -1, p999 = -1, jitter = -1, quota = -1; quint64 open() const { return sent - ok - timeouts - other - aborted; } };
struct Event { enum Type { Single, Outage, Several, Change } type; int target; qint64 t, end; int count; bool open; Reason reason = Pause; }; // open: Ende nicht beobachtet
struct Gap { qint64 from, to; Reason reason; };  // to 0: dauert noch an
struct Bucket { float min = -1, max = -1; quint32 ok = 0, bad = 0; };
struct Address { QString ip, family, adapter; };
bool fails(Status s);                            // keine Antwort vom Ziel
bool isPrivate(const QString &ip);
QString statusText(Status s, int code = 0); QString statusId(Status s);

/** Eine Messreihe. Reine Logik; Zeiten kommen von außen. */
class Session {
public:
    static constexpr size_t Keep = 16384, KeepEvents = 5000; // je Ziel eine Stunde bei 250 ms
    Session(QString id, Settings s, qint64 start);
    void sent(int target, Probe p);
    bool result(int target, quint32 seq, Status s, double ms, int code = 0, bool first = false); // false: unbekannt, verspätet oder doppelt
    void abortOpen(); void gapBegin(qint64 t, Reason r); void gapEnd(qint64 t); void segment(int number, const std::vector<Address> &a); void finish(qint64 t);
    struct Data { std::deque<Probe> v; std::vector<Bucket> old; qint64 width = 1000; std::vector<Address> addresses; std::vector<double> phases[6]; Metrics m; quint32 next = 1; Hist hist; Meter all; struct Part { int segment; Meter m; Hist hist; }; std::vector<Part> parts; double sum = 0, last = -1, jitSum = 0; quint64 jitN = 0; int streak = 0; qint64 since = 0, lastFail = -1, lastOk = -1; int event = -1; };
    const Data &data(int i) const { return m_d[size_t(i)]; } int count() const { return int(m_d.size()); }
    Metrics metrics(int i) const; const Probe *latest(int i) const; // letzte abgeschlossene Messung
    /** Alle erweiterten Kennzahlen eines Ziels; segment 0: ganzer Test. */
    struct Advanced { int target = 0, segment = 0; Quantiles q; Meter m; Recovery recovery[2]; double limit = 0; quint64 open = 0; bool preliminary = false; Why why99 = Known, why999 = Known, whyStable = Known, whyWorst = Known, whyTry = Known; };
    Advanced advanced(int target, int segment = 0) const; std::vector<int> segmentsOf(int target) const; Recovery recovery(int target, bool upload, int segment = 0) const; QByteArray metricsCsv(bool anonymous) const; QJsonObject info() const; // info: was die Einzelmessungen nicht enthalten
    static constexpr qint64 Watch = 10000; qint64 loadEnd[2]{}; // Ende von Download und Upload im Zeitbezug von Probe::t, 0: nie erreicht
    qint64 active(qint64 now) const; bool complete() const;          // Messzeit ohne Pausen; alles noch im Puffer?
    QString name(int i, bool anonymous = false) const; bool external(int i) const;
    double added(int i, Phase p) const;                              // Median der Lastphase minus Leerlauf, NaN ohne Grundlage
    struct Hint { int target; bool down; double idle, load; }; std::vector<Hint> bloat() const;
    QStringList summary(bool anonymous = false) const; QString eventText(const Event &e, bool anonymous = false) const;
    std::vector<Row> rows() const; QByteArray csv(const std::vector<Row> &r, bool anonymous) const; QJsonObject json(const std::vector<Row> &r, bool anonymous) const;
    QString id; Settings s; qint64 start, end = 0; int segments = 1; std::deque<Event> events; std::vector<Gap> gaps; std::vector<Row> unsaved; QJsonObject environment; quint64 version = 0;
    bool loadTest = false, loadOk[2]{}; double loadRate[2]{-1, -1}; QString loadError;
private:
    void settle(int i); void endStreak(Data &d, qint64 t, bool open); void endSeveral(qint64 t, bool open); void several(qint64 t); int add(Event e);
    std::vector<Data> m_d; int m_several = -1; std::vector<bool> m_ext;
};
double median(std::vector<double> v); double percentile95(std::vector<double> v);

/** Schickt die Anfragen nach festem Zeitplan; lebt in einem eigenen Thread. */
class Prober : public QObject {
    Q_OBJECT
public:
    Prober(QString id, Settings s, qint64 epoch, QElapsedTimer clock); ~Prober() override;
    std::atomic<bool> halt{false};
    std::function<QString()> network; std::function<qint64()> slept, wall; // in Tests austauschbar
    void begin(); void pause(); void resume(); void stop();
    struct Echo;
signals:
    void segment(const QString &id, int number, const std::vector<stab::Address> &a);
    void sent(const QString &id, int target, const stab::Probe &p);
    void result(const QString &id, int target, quint32 seq, int status, double ms, int code, bool first);
    void gap(const QString &id, bool begin, qint64 t, int reason);
    void drained(const QString &id);
private:
    struct Wait { int target; quint32 seq; qint64 deadline; QNetworkReply *reply = nullptr; };
    void tick(); void send(int target, qint64 due); void done(quint64 key, Status s, double ms, int code = 0, bool first = false); void restart(Reason r); void resolve(); void look(int target, bool wait = false); void echo(quint64 key, int target); void fetch(quint64 key, int target); void arrived(Echo *e); void abortAll();
    QString m_id; Settings m_s; qint64 m_epoch; QElapsedTimer m_clock; QTimer m_timer; QNetworkAccessManager *m_net = nullptr; void *m_h4 = nullptr, *m_h6 = nullptr; int m_echoes = 0;
    std::vector<Address> m_a; std::vector<quint32> m_seq; std::vector<qint64> m_slot; std::vector<bool> m_gap; QHash<quint64, Wait> m_wait; qint64 m_base = 0, m_active = 0, m_lookAt = 0, m_slept = 0, m_lookUntil = 0; int m_pending = 0; QString m_netNow; int m_segment = 1; bool m_running = false, m_paused = false, m_ended = false;
};
}
Q_DECLARE_METATYPE(stab::Probe)

/** Steuert die laufende Sitzung; überlebt jeden Seitenwechsel. */
class Stability : public QObject {
    Q_OBJECT
public:
    enum State { Off, Running, Paused, Finishing, Done };
    explicit Stability(History *h, QObject *p = nullptr); ~Stability() override;
    bool start(const stab::Settings &s, bool loadTest = false); void pause(); void resume(); void stop(); void reset(); void shutdown();
    State state() const { return m_state; } bool busy() const { return m_state == Running || m_state == Paused || m_state == Finishing; }
    const stab::Session *session() const { return m_session.get(); } qint64 now() const { return m_epoch + m_clock.elapsed(); } int phase() const { return m_phase; } qint64 phaseLeft() const;
    std::vector<stab::Row> rows(bool *complete) const; QString storageError() const { return m_storage; }
    double rate[2]{-1, -1}; std::function<QJsonObject()> environment; double capacity[2]{};
    std::function<void(stab::Prober *)> prepare; std::function<void(BloatTest *)> prepareLoad; // nur für Tests
    void adopt(std::unique_ptr<stab::Session> s, State st, qint64 now); // Beispieldaten für Bildschirmfotos
signals:
    void stateChanged(); void probed(int target, quint32 seq); void storageFailed(const QString &text);
private:
    void set(State s); void setPhase(int bloatPhase); void flush(); void close(); void dropWorker();
    History *m_history; std::unique_ptr<stab::Session> m_session; State m_state = Off; qint64 m_epoch = 0; QElapsedTimer m_clock, m_phaseClock; QThread *m_thread = nullptr; stab::Prober *m_prober = nullptr; std::unique_ptr<BloatTest> m_load; int m_phase = 0; QTimer m_flush, m_after; QString m_storage;
};
