#include "quota.h"
#include <QDateTime>

qint64 Quota::begin(int p, qint64 now) { QDate d = QDateTime::fromSecsSinceEpoch(now).date(); if (p == Week) d = d.addDays(1 - d.dayOfWeek()); if (p == Month) d = QDate(d.year(), d.month(), 1); return d.startOfDay().toSecsSinceEpoch(); }
qint64 Quota::end(int p, qint64 now) { const QDate d = QDateTime::fromSecsSinceEpoch(begin(p, now)).date(); return (p == Day ? d.addDays(1) : p == Week ? d.addDays(7) : d.addMonths(1)).startOfDay().toSecsSinceEpoch(); }
void Quota::seed(const QString &n, int p, double b, qint64 now) { auto &u = m_use[n]; u.v[p] = b; u.at[p] = begin(p, now); }
void Quota::add(const QString &n, double b, qint64 now) { const auto i = m_use.find(n); if (i == m_use.end()) return; for (int p = 0; p < 3; ++p) { const qint64 s = begin(p, now); if (i->at[p] != s) { i->at[p] = s; i->v[p] = 0; } i->v[p] += b; } }
double Quota::used(const QString &n, int p, qint64 now) const { const auto i = m_use.find(n); return i == m_use.end() || i->at[p] != begin(p, now) ? 0 : i->v[p]; }
std::vector<Quota::Event> Quota::check(const QMap<QString, DataLimit> &limits, qint64 now)
{
    std::vector<Event> r; for (auto i = limits.begin(); i != limits.end(); ++i) for (int p = 0; p < 3; ++p) {
        if (i->most[p] <= 0) continue; const double part = used(i.key(), p, now) / i->most[p]; const int step = part >= 1 ? 100 : part >= .8 ? 80 : 0; auto &t = m_told[key(i.key(), p)]; const qint64 s = begin(p, now); if (t.at != s) t = {s, 0, false};
        if (step > t.percent) { t.percent = step; r.push_back({i.key(), p, step, step == 100 && i->block}); } }
    return r;
}
std::optional<qint64> Quota::blockedUntil(const QString &n, const DataLimit &l, qint64 now) const
{
    std::optional<qint64> r; if (!l.block) return r; for (int p = 0; p < 3; ++p) if (l.most[p] > 0 && used(n, p, now) >= l.most[p]) { const auto t = m_told.value(key(n, p)); if (!(t.lifted && t.at == begin(p, now))) r = std::max(r.value_or(0), end(p, now)); } return r;
}
void Quota::lift(const QString &n, const DataLimit &l, qint64 now) { for (int p = 0; p < 3; ++p) if (l.most[p] > 0 && used(n, p, now) >= l.most[p]) m_told[key(n, p)] = {begin(p, now), 100, true}; }
void Quota::forget(const QString &n) { m_use.remove(n); for (int p = 0; p < 3; ++p) m_told.remove(key(n, p)); }
QJsonObject Quota::json() const { QJsonObject o; for (auto i = m_told.begin(); i != m_told.end(); ++i) if (i->percent) o[i.key()] = QJsonObject{{"at", double(i->at)}, {"percent", i->percent}, {"lifted", i->lifted}}; return o; }
void Quota::load(const QJsonObject &o) { m_told.clear(); for (auto i = o.begin(); i != o.end(); ++i) { const auto x = i->toObject(); m_told[i.key()] = {qint64(x["at"].toDouble()), x["percent"].toInt(), x["lifted"].toBool()}; } }
