#pragma once
#include "burst.h"
#include "stability.h"
#include <QPointer>
#include <optional>

/** Kurze Ereignisse auf einer Zeitachse: Lastspitzen aus dem Mitschnitt, dazu Latenzspitzen, Verlustserien und mögliche Kurzunterbrechungen aus der Feinmessung. Reine Logik; Zeiten kommen von außen. */
namespace brief {
enum Type { Load, Cut, Latency, Loss, Types };
enum Place { Unclear, Beyond, Near };              // Beyond: Router antwortet, extern fehlt; Near: auch der Router fehlt

/** Startwerte für die Erprobung, in der Einstellungsdatei unter "shortEvents" änderbar. */
struct Rules {
    int need = 20, series = 2; qint64 window = 30000, longest = 1000; double least = 20, factor = 6; // Latenz: Median + max(least, factor × MAD) aus mindestens need Antworten
    static Rules from(const QJsonObject &o);
};
struct Event {
    enum State { Running, Closed, Lost };          // Lost: Ende nicht beobachtet
    quint64 id = 0; QString session; int segment = 0; Type type = Load; int target = -1; QString name;
    qint64 start = 0, last = 0; std::optional<qint64> end; int interval = 0, count = 0; double base = -1, peak = -1; // ms, bei Lastspitzen Byte/s; last: letzte betroffene Messung
    State state = Closed; Place place = Unclear; qint64 common = 0; /* so lange fehlten mehrere Ziele zusammen, wenn zu lang für eine Kurzunterbrechung */ std::vector<quint64> links; std::shared_ptr<const burst::Event> load;
    qint64 until() const { return end ? *end : last + interval; } bool overlaps(qint64 from, qint64 to) const { return start < to && std::max(until(), start + 1) > from; }
};

/** Alle Ereignisse, älteste zuerst; Kennungen steigen und werden nie wiederverwendet. */
class Log {
public:
    static constexpr size_t Keep = 500;
    quint64 add(Event e); Event *find(quint64 id); const Event *find(quint64 id) const { return const_cast<Log *>(this)->find(id); } void changed(Event &e); // sucht zeitgleiche Lastspitzen
    void join(Event &a, Event &b); void clear() { m_v.clear(); ++version; } const std::deque<Event> &all() const { return m_v; } quint64 version = 0;
private:
    std::deque<Event> m_v; quint64 m_id = 0;
};

/** Verkehr der letzten fünf Minuten; die Kurven gehören dem Burst-Detektor und werden nur geteilt. */
class Traffic {
public:
    static constexpr qint64 Span = 300000; static constexpr int Bins = 50;
    struct Sec { qint64 at = 0; std::shared_ptr<const burst::Second> v[2]; std::array<float, Bins> top[2]{}; bool partial = false; }; struct Hole { qint64 from, to; };
    void add(qint64 at, std::shared_ptr<const burst::Second> down, std::shared_ptr<const burst::Second> up, bool partial); void watch(qint64 now, bool capturing); // einmal je Sekunde
    const Sec *at(qint64 t) const; bool whole(qint64 from, qint64 to) const; bool kept(qint64 t) const { return m_now && t >= m_now - Span; } const std::deque<Sec> &secs() const { return m_v; } const std::deque<Hole> &holes() const { return m_holes; }
private:
    std::deque<Sec> m_v; std::deque<Hole> m_holes; qint64 m_now = 0;
};

/** Eine Feinmessung: ordnet Antworten zu, wertet in Sendereihenfolge aus und trägt Ereignisse ein. */
class Analyzer {
public:
    static constexpr qint64 Span = 300000; static constexpr size_t Keep = 20000; // Rohproben aller Ziele zusammen
    Analyzer(Log &log, QString id, stab::Settings s, Rules r = {});
    enum Reply { Fresh, Late, Twice, Stray };
    void sent(int target, const stab::Probe &p); Reply result(int target, quint32 seq, stab::Status s, double ms);
    void gapBegin(qint64 t, stab::Reason r); void gapEnd(qint64 t); void finish(qint64 t);
    struct Target {
        std::deque<stab::Probe> v; quint64 sent = 0, ok = 0, timeouts = 0, unreachable = 0, local = 0, missed = 0, aborted = 0, late = 0, twice = 0;
        quint32 next = 1; bool reach = false; std::deque<std::pair<qint64, double>> base; int misses = 0; qint64 first = 0, last = 0; quint64 loss = 0, spike = 0; // reach: hat in diesem Abschnitt schon geantwortet
        bool usable() const { return ok > 0; }
    };
    const Target &target(int i) const { return m_t[size_t(i)]; } int count() const { return int(m_t.size()); } bool external(int i) const { return !m_s.icmp[size_t(i)].gateway; } QString name(int i) const; size_t stored() const { return m_n; }
    const stab::Settings &settings() const { return m_s; } const std::vector<stab::Gap> &gaps() const { return m_gaps; } const QString &id() const { return m_id; } bool has(qint64 from, qint64 to) const; quint64 version = 0;
private:
    struct Series { int target; qint64 from, to; quint64 id; };
    void settle(int i); void take(int i, const stab::Probe &p); void miss(int i, const stab::Probe &p); void answer(int i, const stab::Probe &p, qint64 at); void breakOff(int i); void common(bool force); void found(qint64 from, qint64 to); Place place(qint64 from, qint64 to) const; Event fresh(int i, Type t, const stab::Probe &p) const; void trim(qint64 now);
    Log &m_log; QString m_id; stab::Settings m_s; Rules m_r; std::vector<Target> m_t; std::vector<Series> m_closed; std::vector<stab::Gap> m_gaps; size_t m_n = 0;
};
inline qint64 at(const stab::Probe &p) { return p.at ? p.at : p.t; } // wirklich gesendet, sonst geplant

QString typeName(Type t); QString placeText(Place p); QString msText(double v); QString rateText(double bytes);
QString brief(const Event &e, const Log &log);                              // Einordnung in einer Zeile
QString details(const Event &e, const Log &log, bool outageKnown);          // ganze Sätze
}

/** Führt die Feinmessung: eigene Sitzung, eigener Thread, begrenzte Dauer. */
class FineProbe : public QObject {
    Q_OBJECT
public:
    explicit FineProbe(brief::Log &log, QObject *p = nullptr) : QObject(p), m_log(log) {} ~FineProbe() override { shutdown(); }
    static stab::Settings defaults(); bool start(const stab::Settings &s, const brief::Rules &r = {}); void stop(); void hold(bool on); void shutdown(); // hold: Messlücke, solange alles gesperrt ist
    bool running() const { return m_prober; } bool held() const { return m_held; } qint64 left() const; const brief::Analyzer *data() const { return m_data.get(); } void forget() { if (!running()) m_data.reset(); }
    std::function<void(stab::Prober *)> prepare;                            // nur für Tests
    void adopt(std::unique_ptr<brief::Analyzer> a) { stop(); m_data = std::move(a); emit changed(); } // Beispieldaten
signals:
    void changed();
private:
    void end(); void retire(bool drained); brief::Log &m_log; std::unique_ptr<brief::Analyzer> m_data; QThread *m_thread = nullptr; stab::Prober *m_prober = nullptr; std::vector<QPointer<QThread>> m_old; QElapsedTimer m_clock, m_run; qint64 m_epoch = 0, m_done = 0, m_total = 0; bool m_held = false;
};
