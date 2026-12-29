#include "burst.h"

namespace burst {
void Detector::add(const FlowKey &k, qint64 ts, bool out, quint32 len) { const qint64 s = ts / 1000; if (!m_sec) m_sec = s; if (s > m_sec) { close(); m_sec = s; } if (s < m_sec) return; if (m_hits.size() >= 400000) { m_over = true; return; } m_hits.push_back({int(ts % 1000), out, len, k}); }
void Detector::tick(qint64 now) { if (m_sec && now / 1000 > m_sec + 1) { close(); m_sec = 0; } else if (!m_sec) { m_last[0] = m_last[1] = Nothing; m_lastAt = now / 1000 * 1000; } }
static double window(const Second &b, int i) { double s = 0; for (int k = i; k < i + Detector::Window && k < 1000; ++k) s += b[size_t(k)]; return s * 1000 / Detector::Window; }
double Detector::peak(bool out) const { double m = 0; for (int i = 0; i + Window <= 1000; ++i) m = std::max(m, window(*m_last[out], i)); return m; }
void Detector::close()
{
    std::shared_ptr<Second> now[2]; m_last[0] = m_last[1] = Nothing; m_lastAt = m_sec * 1000; for (const auto &h : m_hits) { auto &n = now[h.out]; if (!n) m_last[h.out] = n = std::make_shared<Second>(); (*n)[size_t(h.ms)] += float(h.len); }
    for (bool out : {false, true}) {
        const auto &b = *m_last[out]; double all = 0; for (float x : b) all += x; if (all < 15000) continue; const double least = std::max(limit[out], all * 4); const size_t first = m_found.size(); // deutlich über dem Schnitt der Sekunde
        for (int i = 0; i + Window <= 1000; ++i) {
            if (window(b, i) < least) continue; int end = i + Window; double top = 0; for (int k = i; k + Window <= 1000 && k <= end + 2; ++k) if (const double w = window(b, k); w >= least) { end = k + Window; top = std::max(top, w); } int from = i; while (from < end && !b[size_t(from)]) ++from; int to = end; while (to > from && !b[size_t(to - 1)]) --to;
            if (to - from <= Longest) { Event e; e.at = m_sec * 1000 + from; e.ms = to - from; e.out = out; e.peak = top; e.average = all; QHash<FlowKey, double> who; for (const auto &h : m_hits) if (h.out == out && h.ms >= from && h.ms < to) { e.bytes += h.len; who[h.key] += h.len; } double most = 0; for (auto k = who.begin(); k != who.end(); ++k) if (*k > most) { most = *k; e.key = k.key(); } e.share = e.bytes > 0 ? most / e.bytes : 0; e.shape = m_last[out]; if (e.bytes >= 15000) { if (first == m_found.size()) m_found.push_back(e); else { auto &o = m_found.back(); e.count = o.count + 1; if (e.peak > o.peak) o = e; else o.count = e.count; } } }
            i = end; } }
    if (second) second(m_sec * 1000, m_last[0], m_last[1], m_over); m_over = false; m_hits.clear();
}
}
