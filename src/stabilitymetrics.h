#pragma once
#include <QString>
#include <QtTypes>
#include <deque>
#include <map>
#include <utility>
#include <vector>

/** Erweiterte Kennzahlen des Stabilitätstests. Reine Rechnung; bekommt jede abgeschlossene Messung einmal in Sendereihenfolge. */
namespace stab {
using Hist = std::map<int, quint32>;                 // Hundertstel Millisekunden, Häufigkeit
struct Quantiles {
    static constexpr int Classes = 9; static constexpr int Bounds[Classes] = {0, 5, 10, 20, 30, 50, 100, 200, 500}; // ms, Untergrenze inklusive
    quint64 n = 0, classes[Classes]{}; double median = -1, p95 = -1, p99 = -1, p999 = -1; // P99 ab 100, P99,9 ab 1000 Antworten
    bool edge(int permille) const { return n - (permille == 999 ? n - n / 1000 : n - n / 100) < 10; } // weniger als zehn Werte oberhalb des Rangs
};
Quantiles quantiles(const Hist &h);                  // ein Durchlauf

enum Why { Known, NoReply, Under100, Under1000, NoTry, NoStable, NoOutage, OneOutage, NoReturn, NoMinute, NoTrend, TrendLoad, NotLoadTest, AfterOff, Sparse, NoLoad, NoBase, Stopped, Changed, Slow, Waiting };
QString whyText(Why w); QString whyId(Why w);

/** Eine Messreihe: ganzer Test oder ein Abschnitt. */
class Meter {
public:
    enum Kind { Good, Fail, Wrong, Skip };           // Wrong: Server hat geantwortet, aber nicht wie erwartet; Skip: lokal, ausgelassen, abgebrochen
    Meter() = default; Meter(qint64 interval, double limit) : m_step(interval), m_limit(limit) {}
    void add(qint64 t, Kind k, double ms, bool gap, bool load); void finish(); // load: Lasttest, zählt nicht zum Trend
    quint64 ok = 0, tries = 0, skipped = 0; qint64 settled = 0; double success() const { return tries ? 100. * double(ok) / double(tries) : -1; }
    struct Run { qint64 from = 0, to = 0; quint64 n = 0; } stable;
    int outages = 0, open = 0, repaired = 0, spaces = 0, wrongBack = 0; double sumDown = 0, sumUp = 0; // ms; wrongBack: Rückkehr mit fehlerhafter Antwort
    double mtbf() const { return spaces ? sumUp / spaces / 1000 : -1; } double mttr() const { return repaired ? sumDown / repaired / 1000 : -1; } int lasting() const { return open + (m_down && !m_lost); }
    struct Worst { qint64 from = 0; quint64 tries = 0, bad = 0; double p95 = -1; } worst; static constexpr qint64 Minute = 60000;
    struct Trend { qint64 from = 0, to = 0; int n = 0; double x = 0, y = 0, xx = 0, xy = 0, yy = 0; double slope() const { return xx > 0 ? xy / xx : 0; } double r2() const { return yy > 1e-9 && xx > 0 ? xy * xy / (xx * yy) : -1; } } trend; static constexpr int TrendMinutes = 5; bool loaded = false;
    Why whyMtbf() const { return spaces ? Known : !outages ? NoOutage : OneOutage; } Why whyMttr() const { return repaired ? Known : !outages ? NoOutage : NoReturn; } Why whyTrend() const { return trend.n >= TrendMinutes ? Known : loaded ? TrendLoad : NoTrend; }
private:
    void cut(); void slide(qint64 t); void minute();
    qint64 m_step = 1000; double m_limit = 30; qint64 m_last = -1; Run m_run;
    int m_streak = 0; qint64 m_since = 0, m_back = -1; bool m_seen = false, m_known = false, m_down = false, m_lost = false; // m_lost: laufender Ausfall, dessen Beobachtung abriss
    qint64 m_begin = -1; std::deque<std::pair<qint64, int>> m_win; Hist m_winHist; quint64 m_winBad = 0;
    qint64 m_minute = -1; std::vector<double> m_values; int m_planned = 0; Trend m_row;
};

/** Erholung nach Last für ein Ziel und eine Richtung. */
struct Recovery { Why why = NotLoadTest; double base = -1, limit = -1, seconds = -1; int watched = 10; };
struct Reply { qint64 t; double ms; };               // ms < 0: Fehler oder Lücke
Recovery recover(double base, qint64 loadEnd, const std::vector<Reply> &replies); // seconds >= 0, sobald drei Antworten in Folge an der Schwelle liegen
}
