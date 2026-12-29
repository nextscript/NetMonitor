#include "shortevents.h"
#include <QDateTime>
#include <QLocale>
#include <QUuid>
#include <algorithm>
#include <cmath>

using stab::Probe;
namespace brief {
Rules Rules::from(const QJsonObject &o)
{
    Rules r; r.need = std::clamp(o["need"].toInt(r.need), 5, 500); r.series = std::clamp(o["series"].toInt(r.series), 2, 50); r.window = std::clamp(o["windowMs"].toInt(int(r.window)), 2000, 300000); r.longest = std::clamp(o["longestMs"].toInt(int(r.longest)), 200, 10000);
    r.least = std::clamp(o["leastMs"].toDouble(r.least), 1., 1000.); r.factor = std::clamp(o["factor"].toDouble(r.factor), 1., 100.); return r;
}

// ---- Liste der Ereignisse
Event *Log::find(quint64 id) { const auto i = std::lower_bound(m_v.begin(), m_v.end(), id, [](const Event &e, quint64 x) { return e.id < x; }); return i != m_v.end() && i->id == id ? &*i : nullptr; }
void Log::join(Event &a, Event &b) { if (std::find(a.links.begin(), a.links.end(), b.id) != a.links.end()) return; a.links.push_back(b.id); b.links.push_back(a.id); ++version; }
void Log::changed(Event &e)
{
    ++version; for (auto &o : m_v) {
        if ((o.type == Load) == (e.type == Load)) continue; const Event &load = o.type == Load ? o : e, &ping = o.type == Load ? e : o;
        if (load.overlaps(ping.start - ping.interval, ping.until())) join(o, e); // zwischen zwei Anfragen ist nichts gemessen, deshalb zählt der Abstand davor mit
    }
}
quint64 Log::add(Event e) { e.id = ++m_id; m_v.push_back(std::move(e)); if (m_v.size() > Keep) m_v.pop_front(); changed(m_v.back()); return m_id; }

// ---- Verkehr
void Traffic::add(qint64 at, std::shared_ptr<const burst::Second> d, std::shared_ptr<const burst::Second> u, bool partial)
{
    if (!m_v.empty() && at <= m_v.back().at) return; Sec s; s.at = at; s.v[0] = std::move(d); s.v[1] = std::move(u); s.partial = partial;
    for (int o : {0, 1}) for (int i = 0; i < 1000; i += burst::Detector::Window) { double sum = 0; for (int k = 0; k < burst::Detector::Window; ++k) sum += (*s.v[o])[size_t(i + k)]; float &t = s.top[o][size_t(i * Bins / 1000)]; t = std::max(t, float(sum * 1000 / burst::Detector::Window)); }
    m_v.push_back(std::move(s)); while (m_v.front().at < at - Span) m_v.pop_front();
}
void Traffic::watch(qint64 now, bool on)
{
    if (m_now && now < m_now - 1000) { while (!m_v.empty() && m_v.back().at >= now / 1000 * 1000) m_v.pop_back(); m_holes.push_back({now - 1000, now}); } // Uhr zurückgestellt
    else if (const qint64 from = m_now ? m_now : now - Span; !on || !m_now || now - m_now > 3000) { if (!m_holes.empty() && m_holes.back().to >= from) m_holes.back().to = now; else m_holes.push_back({from, now}); } // keine Aufzeichnung oder PC im Standby
    m_now = now; while (!m_v.empty() && m_v.front().at < now - Span - 1000) m_v.pop_front(); while (!m_holes.empty() && m_holes.front().to < now - Span) m_holes.pop_front();
}
const Traffic::Sec *Traffic::at(qint64 t) const { t = t / 1000 * 1000; const auto i = std::lower_bound(m_v.begin(), m_v.end(), t, [](const Sec &s, qint64 x) { return s.at < x; }); return i != m_v.end() && i->at == t ? &*i : nullptr; }
bool Traffic::whole(qint64 from, qint64 to) const
{
    for (const auto &h : m_holes) if (h.from < to && h.to > from) return false; for (qint64 t = from / 1000 * 1000; t < to; t += 1000) if (const auto *s = at(t); s && s->partial) return false; return true;
}

// ---- Auswertung
Analyzer::Analyzer(Log &log, QString id, stab::Settings s, Rules r) : m_log(log), m_id(std::move(id)), m_s(std::move(s)), m_r(r), m_t(m_s.icmp.size()) {}
QString Analyzer::name(int i) const { const auto &t = m_s.icmp[size_t(i)]; return t.gateway ? QObject::tr("Router") : t.host.trimmed(); }
bool Analyzer::has(qint64 from, qint64 to) const { for (const auto &t : m_t) for (const auto &p : t.v) if (at(p) >= from && at(p) < to) return true; return false; }
void Analyzer::sent(int i, const Probe &p)
{
    if (i < 0 || i >= count()) return; auto &t = m_t[size_t(i)]; if (!t.v.empty() && p.seq != t.v.back().seq + 1) return; if (t.v.empty()) t.next = p.seq; ++t.sent; if (p.status == stab::Missed) ++t.missed; t.v.push_back(p); ++m_n; ++version; trim(at(p)); settle(i); common(false);
}
Analyzer::Reply Analyzer::result(int i, quint32 seq, stab::Status s, double ms)
{
    if (i < 0 || i >= count()) return Stray; auto &t = m_t[size_t(i)]; if (t.v.empty() || seq < t.v.front().seq || seq > t.v.back().seq) return Stray; Probe &p = t.v[seq - t.v.front().seq]; ++version;
    if (p.status == stab::Timeout && s == stab::Ok && !p.first) { p.first = true; ++t.late; return Late; } // first merkt sich hier die verspätete Antwort
    if (p.status != stab::Open) { if (s == stab::Ok && (p.status == stab::Ok || p.first)) { ++t.twice; return Twice; } return Stray; }
    p.status = s; p.ms = ms; ++(s == stab::Ok ? t.ok : s == stab::Timeout ? t.timeouts : s == stab::Unreachable ? t.unreachable : s == stab::Aborted ? t.aborted : t.local); settle(i); common(false); return Fresh;
}
void Analyzer::settle(int i) { auto &t = m_t[size_t(i)]; while (!t.v.empty() && t.next <= t.v.back().seq) { const Probe p = t.v[t.next - t.v.front().seq]; if (p.status == stab::Open) return; ++t.next; take(i, p); } }
void Analyzer::take(int i, const Probe &p)
{
    if (p.status == stab::Ok) answer(i, p, at(p)); else if (p.status == stab::Timeout) miss(i, p); else breakOff(i); // Lokales, Ausgelassenes, Abgebrochenes und "nicht erreichbar" sind keine fehlenden Antworten
}
Event Analyzer::fresh(int i, Type t, const Probe &p) const { Event e; e.session = m_id; e.segment = p.segment; e.type = t; e.target = i; e.name = name(i); e.start = e.last = at(p); e.interval = m_s.interval; e.count = 1; e.state = Event::Running; return e; }
void Analyzer::miss(int i, const Probe &p)
{
    auto &t = m_t[size_t(i)]; if (!t.reach) return; // nie geantwortet: nicht auswertbar
    if (t.spike) { if (auto *e = m_log.find(t.spike)) { e->end = at(p); e->state = Event::Closed; m_log.changed(*e); } t.spike = 0; }
    if (!t.misses++) t.first = at(p); t.last = at(p); if (t.misses < m_r.series) return;
    if (!t.loss) { Event e = fresh(i, Loss, p); e.start = t.first; e.count = t.misses; t.loss = m_log.add(std::move(e)); } else if (auto *e = m_log.find(t.loss)) { e->last = at(p); e->count = t.misses; m_log.changed(*e); }
}
void Analyzer::answer(int i, const Probe &p, qint64 now)
{
    auto &t = m_t[size_t(i)]; t.reach = true;
    if (t.loss) { if (auto *e = m_log.find(t.loss)) { e->end = now; e->state = Event::Closed; m_log.changed(*e); } if (external(i)) m_closed.push_back({i, t.first, now, t.loss}); } t.loss = 0; t.misses = 0;
    while (!t.base.empty() && t.base.front().first < now - m_r.window) t.base.pop_front(); bool high = false; double mid = 0;
    if (int(t.base.size()) >= m_r.need) { std::vector<double> v, d; for (const auto &b : t.base) v.push_back(b.second); mid = stab::median(v); for (double x : v) d.push_back(std::abs(x - mid)); high = p.ms > mid + std::max(m_r.least, m_r.factor * stab::median(d)); }
    if (high) { if (!t.spike) { Event e = fresh(i, Latency, p); e.base = mid; e.peak = p.ms; t.spike = m_log.add(std::move(e)); } else if (auto *e = m_log.find(t.spike)) { e->last = now; ++e->count; e->peak = std::max(e->peak, p.ms); m_log.changed(*e); } }
    else if (t.spike) { if (auto *e = m_log.find(t.spike)) { e->end = now; e->state = Event::Closed; m_log.changed(*e); } t.spike = 0; }
    t.base.push_back({now, p.ms});
}
void Analyzer::breakOff(int i) { auto &t = m_t[size_t(i)]; for (quint64 *id : {&t.loss, &t.spike}) { if (auto *e = *id ? m_log.find(*id) : nullptr) { e->state = Event::Lost; m_log.changed(*e); } *id = 0; } t.misses = 0; }
/** Gemeinsame Fenster erst bilden, wenn für die Zeit davor alles entschieden ist, sonst fehlte ein Ziel oder der Router. */
void Analyzer::common(bool force)
{
    if (m_closed.empty()) return; qint64 end = 0; for (const auto &s : m_closed) end = std::max(end, s.to);
    if (!force) for (const auto &t : m_t) { if (!t.v.empty() && t.next <= t.v.back().seq && at(t.v[t.next - t.v.front().seq]) < end) return; if (&t - m_t.data() >= 0 && external(int(&t - m_t.data())) && t.misses && t.first < end && t.last < end + m_r.longest) return; } // dauerhaft stumme Ziele halten nichts auf
    std::vector<std::pair<qint64, int>> edge; for (const auto &s : m_closed) { edge.push_back({s.from, 1}); edge.push_back({s.to, -1}); } std::sort(edge.begin(), edge.end());
    std::vector<std::pair<qint64, qint64>> w; int n = 0; qint64 from = 0; for (const auto &[t, d] : edge) { const int was = n; n += d; if (was < 2 && n >= 2) from = t; else if (was >= 2 && n < 2 && t > from) { if (!w.empty() && w.back().second == from) w.back().second = t; else w.push_back({from, t}); } }
    for (const auto &[a, b] : w) found(a, b); m_closed.clear();
}
void Analyzer::found(qint64 from, qint64 to)
{
    std::vector<Series> in; qint64 a = from, b = to; for (const auto &s : m_closed) if (s.from < to && s.to > from) { in.push_back(s); a = std::max(a, s.from); b = std::min(b, s.to); } if (a >= b) { a = from; b = to; } // Schnittmenge aller beteiligten Ziele
    if (to - from >= m_r.longest) { for (const auto &s : in) if (auto *e = m_log.find(s.id)) { e->common = to - from; e->place = place(from, to); } ++m_log.version; return; }
    Event e; e.session = m_id; e.type = Cut; e.start = a; e.end = b; e.last = b; e.interval = m_s.interval; e.count = int(in.size()); e.place = place(a, b); if (const auto *x = m_log.find(in[0].id)) e.segment = x->segment;
    const quint64 id = m_log.add(std::move(e)); for (const auto &s : in) if (auto *x = m_log.find(s.id), *c = m_log.find(id); x && c) m_log.join(*x, *c);
}
Place Analyzer::place(qint64 from, qint64 to) const
{
    int ok = 0, bad = 0; for (int i = 0; i < count(); ++i) if (!external(i) && m_t[size_t(i)].usable()) for (const auto &p : m_t[size_t(i)].v) if (at(p) >= from && at(p) < to) { ok += p.status == stab::Ok; bad += p.status != stab::Ok; if (p.status != stab::Ok && p.status != stab::Timeout) return Unclear; } return ok && !bad ? Beyond : bad && !ok ? Near : Unclear;
}
void Analyzer::trim(qint64 now)
{
    for (auto &t : m_t) while (!t.v.empty() && t.v.front().seq < t.next && at(t.v.front()) < now - Span) { t.v.pop_front(); --m_n; }
    while (m_n > Keep) { auto *o = &m_t[0]; for (auto &t : m_t) if (!t.v.empty() && (o->v.empty() || at(t.v.front()) < at(o->v.front()))) o = &t; if (o->v.front().seq >= o->next) break; o->v.pop_front(); --m_n; }
    std::erase_if(m_gaps, [&](const auto &g) { return g.to && g.to < now - Span; });
}
void Analyzer::gapBegin(qint64 t, stab::Reason r)
{
    for (int i = 0; i < count(); ++i) { auto &x = m_t[size_t(i)]; for (auto &p : x.v) if (p.status == stab::Open) { p.status = stab::Aborted; ++x.aborted; } settle(i); breakOff(i); x.reach = false; x.base.clear(); } common(true); if (m_gaps.empty() || m_gaps.back().to) m_gaps.push_back({t, 0, r}); ++version;
}
void Analyzer::gapEnd(qint64 t) { if (!m_gaps.empty() && !m_gaps.back().to) m_gaps.back().to = std::max(t, m_gaps.back().from + 1); ++version; }
void Analyzer::finish(qint64 t) { const bool open = !m_gaps.empty() && !m_gaps.back().to; gapBegin(t, stab::Pause); if (open) m_gaps.back().to = t; else m_gaps.pop_back(); }

// ---- Texte
QString typeName(Type t) { switch (t) { case Load: return QObject::tr("Lastspitze"); case Cut: return QObject::tr("Mögliche Kurzunterbrechung"); case Latency: return QObject::tr("Latenzspitze"); case Loss: return QObject::tr("Verlustserie"); default: return {}; } }
QString placeText(Place p) { return p == Beyond ? QObject::tr("Router erreichbar, mehrere externe Ziele betroffen") : p == Near ? QObject::tr("Lokaler Verbindungsweg möglicherweise betroffen") : QObject::tr("Ohne eindeutige Routerdaten keine Ortszuordnung"); }
QString msText(double v) { return QLocale().toString(v, 'f', v < 10 ? 1 : 0) + " ms"; }
QString rateText(double bytes) { const double m = bytes * 8 / 1e6; return QLocale().toString(m, 'f', m < 10 ? 1 : 0) + " Mbit/s"; }
static QString direction(const Event &e) { return e.load && e.load->out ? QObject::tr("Upload") : QObject::tr("Download"); }
QString brief(const Event &e, const Log &log)
{
    QStringList s, same; bool part = false; for (quint64 id : e.links) if (const auto *o = log.find(id)) { if (e.type == Loss && o->type == Cut) part = true; else if (e.type != Cut || o->type != Loss) if (const QString n = typeName(o->type); !same.contains(n)) same << n; }
    if (e.type == Cut) s << placeText(e.place); if (e.type == Latency) s << QObject::tr("sonst %1, also +%2").arg(msText(e.base), msText(e.peak - e.base)); if (e.type == Loss) s << (part ? QObject::tr("Teil einer möglichen Kurzunterbrechung") : QObject::tr("Serie fehlender Ping-Antworten"));
    if (!same.isEmpty()) s << QObject::tr("zeitgleich: %1").arg(same.join(", ")); return s.join("; ");
}
QString details(const Event &e, const Log &log, bool outage)
{
    QStringList s; const Event *load = nullptr; QStringList who; for (quint64 id : e.links) if (const auto *o = log.find(id)) { if (o->type == Load && (!load || o->peak > load->peak)) load = o; if (e.type == Cut && o->type == Loss) who << QString("%1: %2").arg(o->name).arg(o->count); }
    if (e.type == Load && e.load) { s << QObject::tr("%1 mit %2 über %3 ms. Schnitt der Sekunde: %4.").arg(direction(e), rateText(e.peak)).arg(e.load->ms).arg(rateText(e.load->average)); if (!e.load->who.isEmpty()) s << QObject::tr("Stärkster Datenstrom: %1 (%2 %).").arg(e.load->who).arg(int(std::lround(e.load->share * 100))); }
    if (e.type == Cut) s << QObject::tr("Mehrere Anfragen hintereinander blieben an %1 externen Zielen gleichzeitig ohne Antwort (%2).").arg(e.count).arg(who.join(", ")) << placeText(e.place) + '.';
    if (e.type == Latency) s << QObject::tr("%1 brauchte bis zu %2, sonst %3 (+%4). Messungen über der Schwelle: %5.").arg(e.name, msText(e.peak), msText(e.base), msText(e.peak - e.base)).arg(e.count);
    if (e.type == Loss) { s << QObject::tr("%1 Anfragen hintereinander an %2 blieben ohne Antwort.").arg(e.count).arg(e.name); if (e.common) s << QObject::tr("Mehrere externe Ziele fehlten zusammen etwa %1, das ist zu lang für eine Kurzunterbrechung.").arg(msText(double(e.common))) << placeText(e.place) + '.' << (outage ? QObject::tr("Der Ausfall steht unter Diagnose → Abbrüche.") : QString()); }
    if (e.state == Event::Lost) s << QObject::tr("Das Ende wurde nicht beobachtet."); if (e.type != Load && load) s << QObject::tr("Im selben Zeitraum lag eine Lastspitze vor (%1, %2). Ein ursächlicher Zusammenhang ist offen.").arg(direction(*load), rateText(load->peak)); s.removeAll(QString()); return s.join(' ');
}
}

// ---- Ablauf
stab::Settings FineProbe::defaults() { stab::Settings s; s.fine = true; s.minutes = 1; s.interval = 100; s.timeout = 1000; s.load = false; s.icmp = {{{}, true, true}, {"1.1.1.1"}, {"8.8.8.8"}}; return s; }
qint64 FineProbe::left() const { return running() ? std::max<qint64>(0, m_total - m_done - (m_held ? 0 : m_run.elapsed())) : 0; }
bool FineProbe::start(const stab::Settings &s, const brief::Rules &r)
{
    if (running() || !s.fine || !s.problem().isEmpty()) return false; std::erase_if(m_old, [](const auto &t) { return !t; }); m_clock.start(); m_run.start(); m_epoch = QDateTime::currentMSecsSinceEpoch(); m_done = 0; m_total = s.minutes * 60000LL; m_held = false;
    const QString own = QUuid::createUuid().toString(QUuid::WithoutBraces); m_data = std::make_unique<brief::Analyzer>(m_log, own, s, r); m_prober = new stab::Prober(own, s, m_epoch, m_clock); if (prepare) prepare(m_prober); m_thread = new QThread; m_prober->moveToThread(m_thread); connect(m_thread, &QThread::finished, m_prober, &QObject::deleteLater);
    const auto mine = [this](const QString &id) { return running() && m_data && m_data->id() == id; }; // späte Signale alter Sitzungen verfallen
    connect(m_prober, &stab::Prober::sent, this, [=, this](const QString &id, int t, const Probe &p) { if (mine(id)) m_data->sent(t, p); });
    connect(m_prober, &stab::Prober::result, this, [=, this](const QString &id, int t, quint32 seq, int st, double ms) { if (mine(id)) m_data->result(t, seq, stab::Status(st), ms); });
    connect(m_prober, &stab::Prober::gap, this, [=, this](const QString &id, bool b, qint64 t, int why) { if (!mine(id)) return; if (b) m_data->gapBegin(t, stab::Reason(why)); else m_data->gapEnd(t); });
    connect(m_prober, &stab::Prober::drained, this, [=, this](const QString &id) { if (mine(id)) { retire(true); end(); } });
    m_thread->start(QThread::TimeCriticalPriority); QMetaObject::invokeMethod(m_prober, &stab::Prober::begin); emit changed(); return true;
}
void FineProbe::end() { m_held = false; m_data->finish(QDateTime::currentMSecsSinceEpoch()); emit changed(); }
/** Der Thread endet von selbst, sobald Windows die letzten Anfragen zurückgegeben hat; die Oberfläche wartet nicht. */
void FineProbe::retire(bool drained)
{
    m_prober->halt = true; m_prober->disconnect(this); connect(m_thread, &QThread::finished, m_thread, &QObject::deleteLater); if (drained) m_thread->quit(); else { connect(m_prober, &stab::Prober::drained, m_thread, &QThread::quit); QMetaObject::invokeMethod(m_prober, &stab::Prober::stop); } m_old.push_back(m_thread); m_thread = nullptr; m_prober = nullptr;
}
void FineProbe::stop() { if (!running()) return; retire(false); end(); }
void FineProbe::hold(bool on)
{
    if (!running() || m_held == on) return; m_held = on; if (on) { m_done += m_run.elapsed(); m_prober->halt = true; QMetaObject::invokeMethod(m_prober, &stab::Prober::pause); } else { m_run.start(); QMetaObject::invokeMethod(m_prober, &stab::Prober::resume); } emit changed();
}
void FineProbe::shutdown() { blockSignals(true); stop(); for (auto &t : m_old) if (t) { t->quit(); t->wait(); delete t.data(); } m_old.clear(); blockSignals(false); }
