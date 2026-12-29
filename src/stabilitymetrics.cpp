#include "stabilitymetrics.h"
#include <QObject>
#include <algorithm>
#include <cmath>

namespace stab {
Quantiles quantiles(const Hist &h)
{
    Quantiles q; for (const auto &[v, c] : h) q.n += c; if (!q.n) return q; const quint64 n = q.n; double low = -1, high = -1; struct { quint64 rank; double *to; } want[] = {{(n + 1) / 2, &low}, {n / 2 + 1, &high}, {(n * 95 + 99) / 100, &q.p95}, {n - n / 100, n >= 100 ? &q.p99 : nullptr}, {n - n / 1000, n >= 1000 ? &q.p999 : nullptr}};
    quint64 k = 0; int c = 0; for (const auto &[v, count] : h) { k += count; while (c + 1 < Quantiles::Classes && v >= Quantiles::Bounds[c + 1] * 100) ++c; q.classes[c] += count; for (auto &w : want) if (w.to && *w.to < 0 && k >= w.rank) *w.to = v / 100.; } q.median = (low + high) / 2; return q;
}
QString whyId(Why w) { static const char *n[] = {"", "no_replies", "fewer_than_100_replies", "fewer_than_1000_replies", "no_evaluable_attempts", "no_stable_reply", "no_outages_observed", "no_complete_uptime_between_outages", "no_completely_observed_outage", "no_complete_minute", "fewer_than_5_valid_minutes", "load_test_excluded", "not_a_load_test", "not_measured", "interval_too_large", "load_not_reached", "no_idle_baseline", "aborted", "network_changed", "not_recovered_in_window", "pending"}; return n[w]; }
QString whyText(Why w)
{
    using O = QObject; switch (w) {
    case Known: break; case NoReply: return O::tr("Keine gültigen Antworten"); case Under100: return O::tr("Erst ab 100 Antworten"); case Under1000: return O::tr("Erst ab 1.000 Antworten"); case NoTry: return O::tr("Keine auswertbare Anfrage"); case NoStable: return O::tr("Keine Antwort unter der Grenze"); case NoOutage: return O::tr("Keine Ausfälle beobachtet"); case OneOutage: return O::tr("Dafür sind zwei Ausfälle ohne Messlücke dazwischen nötig"); case NoReturn: return O::tr("Kein Ausfall wurde vollständig beobachtet");
    case NoMinute: return O::tr("Noch keine volle Minute ohne Messlücke"); case NoTrend: return O::tr("Erst ab fünf vollen Minuten in Folge"); case TrendLoad: return O::tr("Der Lasttest zählt nicht zum Trend"); case NotLoadTest: return O::tr("Nur beim Lasttest"); case AfterOff: return O::tr("Nicht gemessen"); case Sparse: return O::tr("Intervall zu groß"); case NoLoad: return O::tr("Nicht auswertbar: Die Leitung war nicht ausgelastet"); case NoBase: return O::tr("Nicht auswertbar: zu wenige Antworten im Leerlauf"); case Stopped: return O::tr("Nicht auswertbar: vorzeitig beendet"); case Changed: return O::tr("Nicht auswertbar: Messlücke oder Netzwechsel"); case Slow: return O::tr("Innerhalb von 10 s nicht erholt"); case Waiting: return O::tr("Wird gemessen …");
    } return {};
}

void Meter::cut()
{
    m_run = {}; if (m_down && !m_lost) { ++open; m_lost = true; } m_streak = 0; m_seen = false; m_back = -1; // was dahinter kommt, hat keinen bekannten Anfang
    m_begin = -1; m_win.clear(); m_winHist.clear(); m_winBad = 0; m_minute = -1; m_row = {};
}
void Meter::add(qint64 t, Kind k, double ms, bool gap, bool load)
{
    settled = t; loaded |= load; if (gap || (m_last >= 0 && t - m_last > m_step * 3 / 2)) { cut(); m_down = m_lost = false; } m_last = t; if (k == Skip) { ++skipped; cut(); return; } ++tries; if (k == Good) ++ok;
    // stabile Phase
    if (k == Good && ms <= m_limit) { if (!m_run.n++) m_run.from = t; m_run.to = t; if (!stable.n || m_run.to - m_run.from > stable.to - stable.from || m_run.from == stable.from) stable = m_run; } else m_run = {};
    // Ausfälle ab drei fehlenden Antworten
    if (k == Fail) { if (!m_streak++) { m_since = t; m_known = m_seen; } if (m_streak == 3 && !m_down) { m_down = true; m_lost = false; ++outages; if (m_back >= 0) { sumUp += double(m_since - m_back); ++spaces; } } }
    else { if (m_down) { if (!m_lost) { m_back = t; if (k == Wrong) ++wrongBack; if (m_known) { sumDown += double(t - m_since); ++repaired; } else ++open; } m_down = m_lost = false; } m_streak = 0; m_seen = true; }
    // gleitende Minute
    if (m_begin < 0) m_begin = t; const int v = k == Good ? int(std::lround(ms * 100)) : -1; m_win.push_back({t, v}); if (v < 0) ++m_winBad; else ++m_winHist[v]; slide(t);
    // Minutenmediane
    if (load) { m_minute = -1; m_row = {}; return; } if (m_minute < 0) { m_minute = t; m_values.clear(); m_planned = 0; } ++m_planned; if (k == Good) m_values.push_back(ms); if (t + m_step >= m_minute + Minute) minute();
}
void Meter::slide(qint64 t)
{
    for (; m_begin + Minute <= t + m_step; m_begin += 1000) {
        while (!m_win.empty() && m_win.front().first < m_begin) { const int v = m_win.front().second; if (v < 0) --m_winBad; else if (const auto i = m_winHist.find(v); !--i->second) m_winHist.erase(i); m_win.pop_front(); }
        const quint64 n = m_win.size(), left = m_winBad * worst.tries, right = worst.bad * n; if (!n || (worst.tries && left < right)) continue; const quint64 good = n - m_winBad, rank = (good * 95 + 99) / 100; double p95 = -1; if (good) { quint64 s = 0; for (const auto &[v, c] : m_winHist) if ((s += c) >= rank) { p95 = v / 100.; break; } }
        if (!worst.tries || left > right || p95 > worst.p95) worst = {m_begin, n, m_winBad, p95}; }
}
void Meter::minute()
{
    if (double(m_values.size()) < .8 * m_planned) m_row = {}; else {
        auto &v = m_values; std::sort(v.begin(), v.end()); const size_t h = v.size() / 2; const double y = v.size() % 2 ? v[h] : (v[h - 1] + v[h]) / 2; auto &r = m_row; if (!r.n) r.from = m_minute; r.to = m_minute + Minute; const double x = double(m_minute - r.from) / Minute; ++r.n; const double dx = x - r.x, dy = y - r.y; r.x += dx / r.n; r.y += dy / r.n; r.xx += dx * (x - r.x); r.xy += dx * (y - r.y); r.yy += dy * (y - r.y);
        if (r.n >= trend.n) trend = r; } // die längste Reihe, bei Gleichstand die neuere
    m_minute += Minute; m_values.clear(); m_planned = 0;
}
void Meter::finish() { cut(); m_down = m_lost = false; }

Recovery recover(double base, qint64 end, const std::vector<Reply> &replies)
{
    Recovery r; r.base = base; r.limit = base + std::max(5., base * .2); int n = 0; qint64 first = 0; for (const auto &x : replies) { if (x.ms < 0 || x.ms > r.limit) { n = 0; continue; } if (!n++) first = x.t; if (n == 3) { r.seconds = double(first - end) / 1000; r.why = Known; return r; } } r.why = Slow; return r;
}
}
