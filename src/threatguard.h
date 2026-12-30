#pragma once
#include "threatfeed.h"
#include <QHash>
#include <QThread>
#include <deque>

namespace threat {
enum Dir { Unknown, Out, In };                       // Richtung einer Verbindung; bei Ausnahmen heißt Unknown: beide
struct Exception { QString net, note; int dir = 0; qint64 until = 0; bool operator==(const Exception &) const = default; };
struct Settings {
    bool on = false, block = false, in = true, out = true; std::vector<Exception> exceptions; // beim ersten Einschalten wird nur protokolliert
    bool operator==(const Settings &) const = default; QJsonObject json() const; static Settings from(const QJsonObject &o);
    bool expire(qint64 now);                         // abgelaufene Ausnahmen entfernen
};
/** Prüft und vereinheitlicht eine Ausnahme. Leer heißt gültig, sonst der Grund der Ablehnung. */
QString check(const Settings &s, Exception *x, qint64 now, fence::Range *range = nullptr, bool *six = nullptr);

/** Ein Treffer. Wiederholungen innerhalb von zehn Sekunden stehen in derselben Zeile. */
struct Hit {
    qint64 first = 0, last = 0; int dir = Unknown; QString path, program; Ip ip; int port = 0, proto = 0; QString cidr, id; int family = -1; qint64 generation = 0; bool blocked = false; quint64 filter = 0; int count = 1; QString host, note;
    bool same(const Hit &o) const { return path == o.path && program == o.program && ip == o.ip && dir == o.dir && port == o.port && proto == o.proto && family == o.family && blocked == o.blocked; }
};
class Log {
public:
    static constexpr size_t Most = 500; static constexpr qint64 Join = 10000;
    void add(Hit h); void clear() { m_v.clear(); } const std::deque<Hit> &list() const { return m_v; } // neueste zuerst
private:
    std::deque<Hit> m_v;
};

/** Bereiche je Richtung, Ausnahmen schon abgezogen. */
struct Plan { fence::Ranges out, in; bool empty() const { return out.empty() && in.empty(); } bool operator==(const Plan &) const = default; bool has(const Ip &ip, int dir) const { return dir == Out ? out.contains(ip) : dir == In ? in.contains(ip) : out.contains(ip) || in.contains(ip); } };
Plan plan(const Settings &s, const ListPtr lists[Families]);

/** Stand einer Liste, wird gespeichert. */
struct Feed { QString file, copyright, error; QByteArray sha, packed, etag, modified; /* sha: Quelle, packed: unsere Datei */ qint64 stamp = 0, tried = 0, confirmed = 0, activated = 0, next = 0; int generation = 0, fails = 0, count = 0; QJsonObject json() const; static Feed from(const QJsonObject &o); };
enum class Data { Loading, Current, Failed, Stale, None };
enum class State { Off, Working, Logging, Blocking, Partial, Previous, Inactive, Stuck }; // Stuck: Filter ließen sich nicht entfernen

class Guard : public QObject {
    Q_OBJECT
public:
    explicit Guard(QObject *parent = nullptr); ~Guard() override { close(); }
    static constexpr qint64 Warn = 48 * Hour, Expire = 7 * Day;
    void start(const QString &dir) { m_dir = dir; } // Ordner für die geprüften Listen
    void apply(const Settings &s); void tick(); void close();
    QString update();                               // auf Wunsch prüfen; Text, falls das gerade nicht sinnvoll ist
    State state() const; Data data(int family) const; bool usable(int family) const { return m_lists[family] && !expired(family); } // zählt gerade mit
    const Feed &feed(int family) const { return m_feed[family]; } QString error() const { return m_error; } bool loading() const { return m_loading[V4] || m_loading[V6]; } bool busy() const { return m_busy; } size_t rangeCount() const;
    const Settings &settings() const { return m_want; }
    bool match(const Ip &ip, int dir) const { return m_want.on && m_plan.has(ip, dir); } // in einer Liste und nicht ausgenommen
    bool blocks(const Ip &ip, int dir) const { return m_applied.has(ip, dir); }           // die Sperre dafür gilt wirklich
    void describe(Hit *h) const;                    // Netz, Quelle und Stand der Liste eintragen
    Log log; void demo(qint64 now); bool isDemo() const { return m_demo; }

    // austauschbar für Tests
    QString unavailable; Fetch fetch; std::function<qint64()> clock; std::function<QString(const Plan &)> install; std::function<void(const QHash<quint64, int> &)> announce; // Filter und ihre Richtung, vor dem Übernehmen und aus einem anderen Thread
signals:
    void changed(); void failed(const QString &text);
private:
    struct Job; void work(); void run(Job &j) const; void ask(int family); bool expired(int f) const { return clock() - m_feed[f].confirmed > Expire; } QString filters(const Plan &p);
    Settings m_want; Feed m_feed[Families]; ListPtr m_lists[Families], m_before[Families]; std::vector<Reply> m_inbox[Families]; Plan m_plan, m_applied; QString m_dir, m_error; bool m_loading[Families]{}, m_busy = false, m_again = false, m_read = false, m_demo = false, m_live[Families]{}; int m_round = 0, m_closes = 0; qint64 m_retry = 0;
    void *m_engine = nullptr; std::vector<quint64> m_ids; QHash<quint64, int> m_told; std::unique_ptr<QThread> m_thread;
};
}
