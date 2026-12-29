#pragma once
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QObject>
#include <QPointer>
#include <QSet>
#include <QThread>
#include <QTimer>
#include <QElapsedTimer>
#include <algorithm>
#include <atomic>
#include <deque>
#include <functional>

/** Qualität der Leitung: Laufzeit, Jitter, Verlust, Kapazität, Paketgröße. */
struct LineStats {
    struct Sample { qint64 t; double ms; }; // ms < 0: keine Antwort
    std::deque<Sample> v;
    void add(qint64 t, double ms, qint64 keep = 60000) { v.push_back({t, ms}); while (!v.empty() && v.front().t < t - keep) v.pop_front(); }
    double loss() const;     // Prozent
    double average() const;  // -1 ohne Antwort
    double jitter() const;   // mittlere Abweichung aufeinanderfolgender Antworten
    static double median(std::vector<double> x);
    static double percentile95(std::vector<double> x); // -1 ohne Werte
};

/** Fragt ein Ziel regelmäßig an; eigener Thread, damit die Oberfläche die Messung nicht verfälscht. */
class Pinger : public QThread {
    Q_OBJECT
public:
    explicit Pinger(const QString &ip, QObject *p = nullptr) : QThread(p), m_ip(ip) {}
    ~Pinger() override { stop(); }
    void stop() { m_stop = true; wait(); }
    std::atomic<int> interval{1000};
    static double once(const QString &ip, int timeout = 1000, int payload = 32, bool dontFragment = false, quint32 *status = nullptr);
signals:
    void sample(double ms);
protected:
    void run() override;
private:
    QString m_ip; std::atomic<bool> m_stop{false};
};

namespace line {
struct Route { QString gateway; int index = 0; int mtu = 0; };
Route route();                                   // Weg ins Internet (IPv4)
/** Größte Paketgröße, für die fits(mtu) gilt; 0, wenn schon low scheitert. */
int searchMtu(int low, int high, const std::function<bool(int)> &fits);
int findMtu(const QString &ip, int high);        // blockiert einige Sekunden
struct Grade { QString letter, text; int level; }; // level 0 gut … 5 schlecht
Grade grade(double addedMs);
}

/** Lastet die Leitung in beiden Richtungen aus und misst dabei die Laufzeit. */
class BloatTest : public QObject {
    Q_OBJECT
public:
    enum Phase { Off, Idle, Down, Rest, Up, Done };
    struct Result { double idle = -1, down = -1, up = -1, downRate = 0, upRate = 0, loss = 0; quint64 bytes = 0; double idle95 = -1, down95 = -1, up95 = -1; // P95 nur ab 20 Antworten, sonst -1
        double added() const { return std::max(0., std::max(down, up) - idle); }
        /** Deutliche Spitzen, die es ohne Last nicht gab. Ändert die Note nicht. */
        bool spikes(bool upload) const { const double m = upload ? up : down, p = upload ? up95 : down95; return p > m * 1.5 + 10 && p > idle95 * 1.5 + 10; } };
    explicit BloatTest(QObject *p = nullptr);
    ~BloatTest() override { cancel(); s_all.remove(this); } static bool anyRunning() { return std::any_of(s_all.cbegin(), s_all.cend(), [](const BloatTest *b) { return b->m_phase != Off && b->m_phase != Done; }); }
    // Die Verbindungen verteilen sich auf alle Server; lehnt einer ab oder schweigt er, wechselt nur diese Verbindung zum nächsten.
    // Hetzner erlaubt zwei Verbindungen je Standort. Cloudflare sperrt große Downloads nach wenigen Tests für etwa eine Stunde, Uploads nicht.
    QStringList downServers{"https://fsn1-speed.hetzner.com/10GB.bin", "https://nbg1-speed.hetzner.com/10GB.bin", "https://hel1-speed.hetzner.com/10GB.bin", "https://speed.fs-it.systems/backend/garbage.php?ckSize=1000", "https://fra.speedtest.clouvider.net/backend/garbage.php?ckSize=1000"};
    QStringList upServers{"https://speed.cloudflare.com/__up", "https://speed.fs-it.systems/backend/empty.php", "https://speedtest.cesnet.cz/backend/empty.php"}; int stallMs = 4000;
    QString target = "1.1.1.1"; int secIdle = 4, secLoad = 9, streams = 6; double secRest = 1.5; bool ownPing = true; // ownPing aus: die Laufzeit misst jemand anderes
    void start(); void cancel();
    Phase phase() const { return m_phase; }
    const Result &result() const { return m_r; }
signals:
    void phaseChanged(int phase);
    void latency(double ms);
    void speed(double bytesPerSecond);
    void finished(const QString &error);
private:
    static inline QSet<BloatTest *> s_all;
    void enter(Phase p); void open(int server); void sample(); void stopLoad(); void end(const QString &err);
    QNetworkAccessManager *m_net = nullptr; std::unique_ptr<Pinger> m_ping; QTimer m_next, m_tick; QElapsedTimer m_clock; Phase m_phase = Off; Result m_r;
    std::vector<double> m_ms[6], m_rate; quint64 m_bytes = 0, m_last = 0; int m_lost = 0, m_sent = 0, m_errors = 0; QString m_error; QList<QPointer<QObject>> m_replies;
};
