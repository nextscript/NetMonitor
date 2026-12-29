#include "stability.h"
#include "history.h"
#include "line.h"
#include <QDateTime>
#include <QHostAddress>
#include <QHostInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLocale>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QUrl>
#include <QUuid>
#include <algorithm>
#include <cmath>
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <windows.h>
#include <winternl.h>

using namespace stab;
static QString num(double v) { return QLocale().toString(v, 'f', v < 10 ? 1 : 0); }
static QString span(qint64 ms) { const double s = double(ms) / 1000; return s < 60 ? QObject::tr("%1 s").arg(QLocale().toString(s, 'f', s < 10 && std::abs(s - std::round(s)) > .04 ? 1 : 0)) : QObject::tr("%1 min %2 s").arg(qint64(s) / 60).arg(qint64(s) % 60); }
static double cent(double v) { return std::round(v * 100) / 100; } // Anzeige, Speicher und Export rechnen mit demselben Wert
static QJsonValue value(double v) { return v < 0 || std::isnan(v) ? QJsonValue() : QJsonValue(cent(v)); }
static QString stamp(qint64 t) { const auto d = QDateTime::fromMSecsSinceEpoch(t); return d.toOffsetFromUtc(d.offsetFromUtc()).toString(Qt::ISODateWithMs); }

double stab::median(std::vector<double> v) { return LineStats::median(std::move(v)); }
double stab::percentile95(std::vector<double> v) { return LineStats::percentile95(std::move(v)); }
bool stab::fails(Status s) { return s == Timeout || s == Unreachable || s == Dns || s == Network; }
bool stab::isPrivate(const QString &ip) { const QHostAddress a(ip); return a.isLoopback() || a.isLinkLocal() || a.isUniqueLocalUnicast() || a.isPrivateUse(); }
QString stab::statusId(Status s) { static const char *n[] = {"open", "ok", "timeout", "unreachable", "dns_error", "tls_error", "http_error", "redirect", "network_error", "local_error", "aborted", "missed"}; return n[s]; }
QString stab::statusText(Status s, int code)
{
    switch (s) {
    case Open: return QObject::tr("Offen"); case Ok: return QObject::tr("Antwort"); case Timeout: return QObject::tr("Timeout"); case Unreachable: return QObject::tr("Ziel nicht erreichbar"); case Dns: return QObject::tr("DNS-Fehler"); case Tls: return QObject::tr("TLS-Fehler");
    case Http: return QObject::tr("HTTP-Fehler %1").arg(code); case Redirect: return QObject::tr("Weiterleitung (%1)").arg(code); case Network: return QObject::tr("Verbindungsfehler"); case Local: return QObject::tr("Lokaler Sendefehler"); case Aborted: return QObject::tr("Abgebrochen"); case Missed: return QObject::tr("Messung ausgelassen");
    } return {};
}

// ---- Einstellungen
QString Settings::problem() const
{
    if (fine && (method != Icmp || (interval != 50 && interval != 100 && interval != 250) || minutes < 1 || minutes > 15)) return QObject::tr("Diese Einstellungen passen nicht zur Feinmessung."); const auto &t = targets(); if (t.empty()) return method == Https ? QObject::tr("Für HTTPS fehlt die Adresse deines eigenen Prüfendpunkts.") : QObject::tr("Es ist kein Ziel eingetragen."); QStringList seen;
    for (const auto &x : t) {
        if (x.gateway) continue; const QString h = x.host.trimmed().toLower(); if (h.isEmpty()) return QObject::tr("Ein Ziel ist leer."); if (seen.contains(h)) return QObject::tr("Das Ziel %1 ist doppelt eingetragen.").arg(x.host); seen << h;
        if (method == Https) { const QUrl u(x.host.trimmed(), QUrl::StrictMode); if (!u.isValid() || u.host().isEmpty() || (u.scheme() != "https" && !(plainHttp && u.scheme() == "http"))) return QObject::tr("%1 ist keine gültige https-Adresse.").arg(x.host); if (!x.own) return QObject::tr("HTTPS-Tests sind nur für eigene oder freigegebene Ziele möglich."); }
        else if (h.contains('/') || h.contains(' ')) return QObject::tr("%1 ist kein gültiger Hostname.").arg(x.host);
        if (interval < 1000 && !x.own && !fine) return QObject::tr("Intervalle unter einer Sekunde sind nur für eigene oder freigegebene Ziele möglich.");
    } return {};
}
static QJsonArray list(const std::vector<Target> &v) { QJsonArray a; for (const auto &t : v) a << QJsonObject{{"host", t.host}, {"gateway", t.gateway}, {"own", t.own}}; return a; }
QJsonObject Settings::json() const { return {{"minutes", minutes}, {"interval", interval}, {"timeout", timeout}, {"method", method == Icmp ? "icmp" : "https"}, {"load", load}, {"after_upload", after}, {"limits", QJsonArray{limit[0], limit[1], limit[2]}}, {"icmp", list(icmp)}, {"https", list(https)}}; }
Settings Settings::from(const QJsonObject &o)
{
    Settings s; if (o.isEmpty()) return s; const auto pick = [&](const char *k, int d, std::initializer_list<int> ok) { const int v = o[QLatin1String(k)].toInt(d); return std::find(ok.begin(), ok.end(), v) != ok.end() ? v : d; };
    s.minutes = pick("minutes", 5, {0, 1, 5, 15, 30, 60}); s.interval = pick("interval", 1000, {250, 500, 1000, 2000, 5000}); s.timeout = std::clamp(o["timeout"].toInt(2000), 1000, 10000); s.method = o["method"].toString() == "https" ? Https : Icmp; s.load = o["load"].toBool(true); s.after = o["after_upload"].toBool();
    const auto l = o["limits"].toArray(); if (l.size() == 3 && l[0].toDouble() > 0 && l[0].toDouble() < l[1].toDouble() && l[1].toDouble() < l[2].toDouble()) for (int i = 0; i < 3; ++i) s.limit[i] = l[i].toDouble();
    const auto read = [](const QJsonArray &a) { std::vector<Target> v; for (const auto &x : a) { if (v.size() == 3) break; const auto t = x.toObject(); v.push_back({t["host"].toString(), t["gateway"].toBool(), t["own"].toBool()}); } return v; };
    if (o.contains("icmp")) s.icmp = read(o["icmp"].toArray()); s.https = read(o["https"].toArray()); return s;
}

// ---- Sitzung
Session::Session(QString i, Settings st, qint64 t) : id(std::move(i)), s(std::move(st)), start(t), m_d(s.targets().size()), m_ext(m_d.size())
{
    for (auto &d : m_d) d.all = Meter(s.interval, s.limit[0]); for (size_t k = 0; k < m_d.size(); ++k) { const auto &x = s.targets()[k]; m_ext[k] = !x.gateway && !isPrivate(s.method == Https ? QUrl(x.host).host() : x.host); }
}
bool Session::external(int i) const { const auto &a = m_d[size_t(i)].addresses; return m_ext[size_t(i)] && (a.empty() || a.back().ip.isEmpty() || !isPrivate(a.back().ip)); }
QString Session::name(int i, bool anon) const { const auto &t = s.targets()[size_t(i)]; return t.gateway ? QObject::tr("Router") : anon ? QObject::tr("Ziel %1").arg(i + 1) : s.method == Https ? QUrl(t.host).host() : t.host; }
int Session::add(Event e)
{
    events.push_back(e); if (events.size() > KeepEvents) { events.pop_front(); if (m_several >= 0) --m_several; for (auto &d : m_d) if (d.event >= 0) --d.event; } return int(events.size()) - 1;
}
void Session::sent(int i, Probe p)
{
    if (i < 0 || i >= count() || end) return; auto &d = m_d[size_t(i)]; if (!d.v.empty() && p.seq != d.v.back().seq + 1) return; if (d.v.empty()) d.next = p.seq;
    if (p.status == Missed) ++d.m.missed; else if (p.status == Local) ++d.m.local; else ++d.m.sent; d.v.push_back(p); ++version; settle(i);
    while (d.v.size() > Keep && d.v.front().seq < d.next) d.v.pop_front();
}
bool Session::result(int i, quint32 seq, Status st, double ms, int code, bool first)
{
    if (i < 0 || i >= count() || st == Open) return false; auto &d = m_d[size_t(i)]; if (d.v.empty() || seq < d.v.front().seq || seq > d.v.back().seq) return false; auto &p = d.v[seq - d.v.front().seq]; if (p.status != Open) return false;
    p.status = st; p.code = code; p.first = first; ++version;
    if (st == Ok) { p.ms = cent(ms); ++d.m.ok; d.sum += p.ms; ++d.hist[int(std::lround(p.ms * 100))]; d.m.min = d.m.min < 0 ? p.ms : std::min(d.m.min, p.ms); d.m.max = std::max(d.m.max, p.ms); if (p.phase != None) d.phases[p.phase].push_back(p.ms); }
    else if (st == Timeout) ++d.m.timeouts; else if (st == Aborted) ++d.m.aborted; else if (st == Local) { ++d.m.local; --d.m.sent; } else ++d.m.other;
    settle(i); return true;
}
/** Schwankung und Aussetzer hängen von der Sendereihenfolge ab, deshalb erst auswerten, wenn alles Frühere feststeht. */
void Session::settle(int i)
{
    auto &d = m_d[size_t(i)];
    while (!d.v.empty() && d.next <= d.v.back().seq) {
        const Probe &p = d.v[d.next - d.v.front().seq]; if (p.status == Open) return; ++d.next; unsaved.push_back({i, p});
        { if (d.parts.empty() || d.parts.back().segment != p.segment) { if (!d.parts.empty()) d.parts.back().m.finish(); d.parts.push_back({p.segment, Meter(s.interval, s.limit[0]), {}}); if (d.parts.size() > 200) d.parts.erase(d.parts.begin()); } auto &part = d.parts.back(); const auto k = p.status == Ok ? Meter::Good : fails(p.status) ? Meter::Fail : p.status == Tls || p.status == Http || p.status == Redirect ? Meter::Wrong : Meter::Skip; for (Meter *m : {&d.all, &part.m}) m->add(p.t, k, p.ms, p.gap, p.phase != None); if (k == Meter::Good) ++part.hist[int(std::lround(p.ms * 100))]; }
        if (p.gap) { d.last = -1; if (d.streak) endStreak(d, d.lastFail + s.interval, true); endSeveral(p.t, true); }
        if (p.status == Ok || fails(p.status) || p.status == Tls || p.status == Http || p.status == Redirect) {
            size_t b = size_t(std::max<qint64>(0, p.t - start) / d.width); while (b >= 4000) { std::vector<Bucket> n((d.old.size() + 1) / 2); for (size_t k = 0; k < d.old.size(); ++k) { auto &x = n[k / 2]; const auto &y = d.old[k]; if (y.ok) { x.min = x.ok ? std::min(x.min, y.min) : y.min; x.max = std::max(x.max, y.max); } x.ok += y.ok; x.bad += y.bad; } d.old = std::move(n); d.width *= 2; b /= 2; }
            if (d.old.size() <= b) d.old.resize(b + 1); auto &x = d.old[b]; if (p.status == Ok) { x.min = x.ok ? std::min(x.min, float(p.ms)) : float(p.ms); x.max = std::max(x.max, float(p.ms)); ++x.ok; } else ++x.bad;
        }
        if (p.status == Ok) { if (d.last >= 0) { d.jitSum += std::abs(p.ms - d.last); ++d.jitN; } d.last = p.ms; d.lastOk = p.t; if (d.streak) endStreak(d, p.t, false);}
        else {
            d.last = -1; if (fails(p.status)) { d.lastFail = p.t; if (!d.streak++) { d.since = p.t; d.event = add({Event::Single, i, p.t, p.t + s.interval, 1, false}); } else if (d.event >= 0) { auto &e = events[size_t(d.event)]; e.count = d.streak; e.end = p.t + s.interval; if (d.streak == 3) { e.type = Event::Outage; e.open = true; } } }
            else if (p.status == Http || p.status == Tls || p.status == Redirect) { if (d.streak) endStreak(d, p.t, false); } // der Server hat geantwortet, nur nicht wie erwartet
            else if (d.streak < 3) d.streak = 0, d.event = -1;
        }
        several(p.t);
    }
}
void Session::endStreak(Data &d, qint64 t, bool open) { if (d.event >= 0) { auto &e = events[size_t(d.event)]; if (e.type == Event::Outage) { e.end = t; e.open = open; } } d.streak = 0; d.event = -1; }
void Session::endSeveral(qint64 t, bool open) { if (m_several < 0) return; auto &e = events[size_t(m_several)]; e.end = std::max(t, e.t); e.open = open; m_several = -1; }
/** Sind alle externen Ziele weg, während der Router antwortet? */
void Session::several(qint64 t)
{
    int ext = 0, down = 0; bool router = false; qint64 since = 0; for (int i = 0; i < count(); ++i) { const auto &d = m_d[size_t(i)]; if (s.targets()[size_t(i)].gateway) { const qint64 near2 = t - 2 * s.interval; router = d.lastOk >= near2 && d.lastFail < near2; } else if (external(i)) { ++ext; if (d.streak >= 3) { ++down; since = std::max(since, d.since); } } }
    const bool all = ext > 1 && down == ext; if (!all) endSeveral(t, false); else if (m_several < 0 && router) m_several = add({Event::Several, -1, since, t, ext, true}); else if (m_several >= 0) events[size_t(m_several)].end = t;
}
void Session::abortOpen() { for (int i = 0; i < count(); ++i) { const auto &v = m_d[size_t(i)].v; for (size_t k = 0; k < v.size(); ++k) if (v[k].status == Open) result(i, v[k].seq, Aborted, -1); } }
void Session::gapBegin(qint64 t, Reason r) { if (!gaps.empty() && !gaps.back().to) return; gaps.push_back({t, 0, r}); ++version; }
void Session::gapEnd(qint64 t) { if (gaps.empty() || gaps.back().to) return; auto &g = gaps.back(); g.to = std::max(t, g.from); if (g.reason != Pause) add({Event::Change, -1, g.from, g.to, 1, false, g.reason}); ++version; }
void Session::segment(int n, const std::vector<Address> &a) { segments = n; for (size_t i = 0; i < m_d.size() && i < a.size(); ++i) { m_d[i].addresses.resize(size_t(n)); m_d[i].addresses.back() = a[i]; } }
void Session::finish(qint64 t)
{
    if (end) return; abortOpen(); if (!gaps.empty() && !gaps.back().to) gaps.back().to = t; for (auto &d : m_d) { if (d.streak) endStreak(d, d.lastFail + s.interval, true); d.all.finish(); if (!d.parts.empty()) d.parts.back().m.finish(); } endSeveral(t, true); end = t; ++version;
}
Metrics Session::metrics(int i) const
{
    const auto &d = m_d[size_t(i)]; Metrics m = d.m; const quint64 n = m.ok;
    if (n) { m.mean = d.sum / double(n); const auto q = quantiles(d.hist); m.median = q.median; m.p95 = q.p95; m.p99 = q.p99; m.p999 = q.p999; }
    if (d.jitN) m.jitter = d.jitSum / double(d.jitN); const quint64 bad = s.method == Icmp ? m.timeouts : m.timeouts + m.other; if (n + bad) m.quota = 100. * double(bad) / double(n + bad); return m;
}
std::vector<int> Session::segmentsOf(int i) const { std::vector<int> r; for (const auto &p : m_d[size_t(i)].parts) r.push_back(p.segment); return r; }
Session::Advanced Session::advanced(int i, int segment) const
{
    Advanced a; const auto &d = m_d[size_t(i)]; a.target = i; a.segment = segment; a.limit = s.limit[0]; a.preliminary = !end; const Hist *h = &d.hist; Hist none; if (!segment) a.m = d.all; else { a.m = Meter(s.interval, s.limit[0]); h = &none; for (const auto &p : d.parts) if (p.segment == segment) { a.m = p.m; h = &p.hist; } }
    a.q = quantiles(*h); for (auto p = d.v.rbegin(); p != d.v.rend() && p->seq >= d.next; ++p) a.open += p->status == Open && (!segment || p->segment == segment); a.why99 = !a.q.n ? NoReply : a.q.p99 < 0 ? Under100 : Known; a.why999 = !a.q.n ? NoReply : a.q.p999 < 0 ? Under1000 : Known; a.whyTry = a.m.tries ? Known : NoTry; a.whyStable = a.m.stable.n ? Known : !a.q.n ? NoReply : NoStable; a.whyWorst = a.m.worst.tries ? Known : NoMinute; for (int k : {0, 1}) a.recovery[k] = recovery(i, k, segment); return a;
}
/** Ein Lasttest dauert höchstens 80 Sekunden, seine Messungen liegen deshalb immer vollständig im Puffer. */
Recovery Session::recovery(int i, bool up, int segment) const
{
    Recovery r; if (!loadTest) return r; const auto &v = m_d[size_t(i)].v; const qint64 from = loadEnd[up]; const auto no = [&](Why w) { r.why = w; return r; }; if (up && !s.after) return no(AfterOff); if (!from) return no(end ? Stopped : Waiting); if (!loadOk[up] && (end || loadOk[0] || loadOk[1] || !loadError.isEmpty())) return no(NoLoad);
    if (s.interval * 3 > Watch) return no(Sparse); int part = 0; std::vector<Reply> x; bool open = false, torn = false; for (const auto &p : v) { if (p.t < from || p.t >= from + Watch || p.phase == Up) continue; if (!part) part = p.segment; torn |= p.gap || p.segment != part; if (p.status == Open) open = true; if (!open && !torn) x.push_back({p.t, p.status == Ok ? p.ms : -1}); } if (!part || (segment && segment != part)) return no(end ? Stopped : Waiting);
    std::vector<double> idle; for (const auto &p : v) if (p.phase == Idle && p.status == Ok && p.segment == part) idle.push_back(p.ms); if (idle.size() < 5) return no(segments > 1 ? Changed : NoBase); r = recover(median(idle), from, x); if (r.seconds >= 0) { if (!loadOk[up]) r.seconds = -1, r.why = Waiting; return r; } // die Auslastung steht erst am Ende des Tests fest
    if (torn) return no(Changed); if (open || (!end && qint64(x.size()) * s.interval + s.interval < Watch)) return no(Waiting); if (qint64(x.size()) * s.interval + s.interval < Watch) return no(Stopped); return r;
}
const Probe *Session::latest(int i) const { const auto &v = m_d[size_t(i)].v; for (auto p = v.rbegin(); p != v.rend(); ++p) if (p->status != Open) return &*p; return nullptr; }
qint64 Session::active(qint64 now) const { qint64 t = (end ? end : now) - start; for (const auto &g : gaps) t -= (g.to ? g.to : end ? end : now) - g.from; return std::max<qint64>(0, t); }
bool Session::complete() const { for (const auto &d : m_d) if (!d.v.empty() && d.v.front().seq > 1) return false; return true; }
double Session::added(int i, Phase p) const { const auto &d = m_d[size_t(i)]; if (d.phases[Idle].size() < 5 || d.phases[p].size() < 5 || !loadOk[p == Up]) return std::nan(""); return median(d.phases[p]) - median(d.phases[Idle]); }
/** Vergleicht ruhige und ausgelastete Sekunden. Ohne deutlichen Unterschied der Auslastung gibt es keinen Hinweis. */
std::vector<Session::Hint> Session::bloat() const
{
    std::vector<Hint> r; if (!s.load || loadTest) return r; double top[2]{}; for (const auto &d : m_d) for (const auto &p : d.v) { top[0] = std::max(top[0], p.down); top[1] = std::max(top[1], p.up); }
    for (int i = 0; i < count(); ++i) { if (!external(i)) continue; for (int k = 0; k < 2; ++k) { if (top[k] < 625000 / (k ? 5 : 1)) continue; std::vector<double> calm, busy; // ab 5 Mbit/s Download oder 1 Mbit/s Upload
        for (const auto &p : m_d[size_t(i)].v) { if (p.status != Ok || p.down < 0 || p.up < 0) continue; const double x = k ? p.up : p.down, y = k ? p.down : p.up; if (x > top[k] * .5 && x > y * (k ? .2 : .5)) busy.push_back(p.ms); else if (x < top[k] * .1 && y < std::max(top[1 - k] * .1, 250000.)) calm.push_back(p.ms); } // die Quittungen eines Downloads sind keine Upload-Last
        if (calm.size() < 10 || busy.size() < 10) continue; const double a = median(calm), b = median(busy); if (b - a >= 30) r.push_back({i, k == 0, a, b}); } } return r;
}
QString Session::eventText(const Event &e, bool anon) const
{
    using O = QObject; const QString n = e.target >= 0 ? name(e.target, anon) : QString();
    switch (e.type) {
    case Event::Single: return e.count == 1 ? O::tr("%1: eine Anfrage ohne Antwort").arg(n) : O::tr("%1: zwei Anfragen in Folge ohne Antwort").arg(n);
    case Event::Outage: return (e.open ? O::tr("%1: möglicher Aussetzer, %2 Anfragen ohne Antwort, Ende nicht beobachtet, bisher etwa %3") : O::tr("%1: möglicher Aussetzer, %2 Anfragen ohne Antwort, geschätzt %3")).arg(n).arg(e.count).arg(span(e.end - e.t));
    case Event::Several: return O::tr("Mehrere externe Ziele nicht erreichbar");
    case Event::Change: return e.reason == Standby ? O::tr("Standby, danach neuer Abschnitt") : O::tr("Netzwerk gewechselt, danach neuer Abschnitt");
    } return {};
}
QStringList Session::summary(bool anon) const
{
    using O = QObject; QStringList r; int ext = 0; bool gone = false, late = false, several = false; for (int i = 0; i < count(); ++i) ext += external(i); for (const auto &e : events) several |= e.type == Event::Several;
    for (int i = 0; i < count(); ++i) {
        const auto m = metrics(i); const QString n = name(i, anon); int out = 0, lone = 0; qint64 longest = 0; bool open = false; for (const auto &e : events) if (e.target == i) { if (e.type == Event::Outage) { ++out; longest = std::max(longest, e.end - e.t); open |= e.open; } else if (e.type == Event::Single) lone += e.count; }
        if (!m.ok && !m.timeouts && !m.other) { if (m.local || m.aborted || m.missed) r << O::tr("%1: keine auswertbare Messung.").arg(n); continue; }
        if (!m.ok) { r << (s.method == Icmp ? O::tr("%1 antwortete nicht. Vielleicht ist Ping dort gesperrt; ein HTTPS-Test kann das klären.") : O::tr("%1 lieferte keine gültige Antwort.")).arg(n); continue; }
        QString t = !m.timeouts && !m.other ? O::tr("%1 antwortete durchgehend.").arg(n) : out == 1 ? O::tr("%1: ein möglicher Aussetzer, geschätzte Dauer %2.").arg(n, span(longest)) : out ? O::tr("%1: %2 mögliche Aussetzer, der längste dauerte geschätzt %3.").arg(n).arg(out).arg(span(longest)) : O::tr("%1 antwortete ohne längere Aussetzer.").arg(n);
        if (open) t += ' ' + O::tr("Das Ende wurde nicht beobachtet."); if (lone) { t += ' ' + O::tr("Vereinzelt ohne Antwort: %1.").arg(lone); late = true; } if (s.method == Https && m.other) t += ' ' + O::tr("Fehlerhafte Antworten: %1.").arg(m.other);
        if (m.ok >= 20) t += ' ' + (m.p95 > m.median * 1.5 + 10 ? O::tr("Die Antwortzeiten schwanken deutlich: Median %1 ms, P95 %2 ms.") : O::tr("Die Antwortzeiten blieben gleichmäßig: Median %1 ms, P95 %2 ms.")).arg(num(m.median), num(m.p95)); gone |= out > 0 && external(i); if (const auto &w = m_d[size_t(i)].all.worst; w.bad) t += ' ' + O::tr("Schlechteste Minute ab %1: %2 von %3 Anfragen fehlgeschlagen.").arg(QDateTime::fromMSecsSinceEpoch(w.from).toString("HH:mm:ss")).arg(w.bad).arg(w.tries); r << t;
    }
    if (several) r << O::tr("Mehrere externe Ziele waren gleichzeitig nicht erreichbar, während der Router antwortete."); else if (gone && ext < 2) r << O::tr("Für eine Aussage über den gesamten Anschluss fehlt ein zweites externes Messziel."); else if (gone) r << O::tr("Die Aussetzer betrafen nicht alle externen Ziele gleichzeitig.");
    if (late && s.method == Icmp) r << O::tr("Ein einzelner Timeout belegt noch keinen Paketverlust des Anschlusses.");
    for (const auto &h : bloat()) r << (h.down ? O::tr("Möglicher Bufferbloat: Bei ausgelastetem Download stieg der Median zu %1 von %2 auf %3 ms.") : O::tr("Möglicher Bufferbloat: Bei ausgelastetem Upload stieg der Median zu %1 von %2 auf %3 ms.")).arg(name(h.target, anon), num(h.idle), num(h.load));
    if (loadTest) { for (int i = 0; i < count(); ++i) { const auto f = [&](Phase p) { const double a = added(i, p); return std::isnan(a) ? O::tr("Nicht auswertbar") : (a < 0 ? "−" : "+") + num(std::abs(a)) + " ms"; }; r << O::tr("Lasttest %1: Download %2, Upload %3 gegenüber Leerlauf.").arg(name(i, anon), f(Down), f(Up)); const auto g = [&](bool up) { const auto x = recovery(i, up); return x.seconds >= 0 ? O::tr("%1 s").arg(QLocale().toString(x.seconds, 'f', 1)) : whyText(x.why); }; if (end) r << O::tr("Erholung %1: nach Download %2, nach Upload %3.").arg(name(i, anon), g(false), g(true)); } if (!loadError.isEmpty()) r << loadError; }
    return r;
}
std::vector<Row> Session::rows() const { std::vector<Row> r; for (int i = 0; i < count(); ++i) for (const auto &p : m_d[size_t(i)].v) r.push_back({i, p}); std::stable_sort(r.begin(), r.end(), [](const Row &a, const Row &b) { return a.p.t < b.p.t; }); return r; }
static const char *phaseId(Phase p) { static const char *n[] = {"", "idle", "download", "recovery", "upload", "recovery_upload"}; return n[p]; }
static QJsonObject advancedJson(const Session::Advanced &a, bool https)
{
    const auto &m = a.m; QJsonObject o{{"segment", a.segment ? QJsonValue(a.segment) : QJsonValue()}, {"preliminary", a.preliminary}, {"evaluated_until", m.settled ? QJsonValue(stamp(m.settled)) : QJsonValue()}}; const auto put = [&](const char *k, double v, Why w) { o[QLatin1String(k)] = w == Known ? QJsonValue(cent(v)) : QJsonValue(); if (w != Known) o[QLatin1String(k) + QLatin1String("_reason")] = whyId(w); };
    o["replies"] = qint64(a.q.n); put("p99_ms", a.q.p99, a.why99); put("p99_9_ms", a.q.p999, a.why999); if (a.why99 == Known) o["p99_at_sample_edge"] = a.q.edge(990); if (a.why999 == Known) o["p99_9_at_sample_edge"] = a.q.edge(999);
    put("success_percent", m.success(), a.whyTry); o["evaluable_attempts"] = qint64(m.tries); o["excluded_measurements"] = qint64(m.skipped); o["open_measurements"] = qint64(a.open);
    put("longest_stable_s", double(m.stable.to - m.stable.from) / 1000, a.whyStable); o["stable_limit_ms"] = a.limit; if (m.stable.n) { o["longest_stable_start"] = stamp(m.stable.from); o["longest_stable_end"] = stamp(m.stable.to); o["longest_stable_replies"] = qint64(m.stable.n); }
    put("mtbf_s", m.mtbf(), m.whyMtbf()); put("mttr_s", m.mttr(), m.whyMttr()); o["outages"] = m.outages; o["outages_not_fully_observed"] = m.lasting(); o["mtbf_intervals"] = m.spaces; o["mttr_outages"] = m.repaired; if (https) o["recovered_with_error_response"] = m.wrongBack;
    if (a.whyWorst == Known) o["worst_minute"] = QJsonObject{{"start", stamp(m.worst.from)}, {"end", stamp(m.worst.from + Meter::Minute)}, {"attempts", qint64(m.worst.tries)}, {"failed", qint64(m.worst.bad)}, {"p95_ms", value(m.worst.p95)}}; else { o["worst_minute"] = QJsonValue(); o["worst_minute_reason"] = whyId(a.whyWorst); }
    put("trend_ms_per_minute", m.trend.slope(), m.whyTrend()); if (m.whyTrend() == Known) { o["trend_start"] = stamp(m.trend.from); o["trend_end"] = stamp(m.trend.to); o["trend_minutes"] = m.trend.n; o["trend_r2"] = value(m.trend.r2()); }
    for (int k : {0, 1}) { const auto &r = a.recovery[k]; const QString n = k ? "recovery_after_upload" : "recovery_after_download"; QJsonObject x{{"seconds", r.seconds >= 0 ? QJsonValue(cent(r.seconds)) : QJsonValue()}, {"base_ms", value(r.base)}, {"limit_ms", value(r.limit)}, {"window_s", r.watched}}; if (r.why != Known) x["reason"] = whyId(r.why); o[n] = x; }
    QJsonArray h; for (int i = 0; i < Quantiles::Classes; ++i) h << QJsonObject{{"from_ms", Quantiles::Bounds[i]}, {"below_ms", i + 1 < Quantiles::Classes ? QJsonValue(Quantiles::Bounds[i + 1]) : QJsonValue()}, {"count", qint64(a.q.classes[i])}}; o["histogram"] = h; return o;
}
QByteArray Session::metricsCsv(bool anon) const
{
    const QLocale l; const auto n = [&](double v, Why w = Known) { return w != Known ? QString() : l.toString(v, 'f', 2).remove(l.groupSeparator()); }; const auto cell = [](QString t) { if (!t.isEmpty() && QString("=+-@").contains(t[0])) t.prepend('\''); if (t.contains(';') || t.contains('"')) t = '"' + t.replace('"', "\"\"") + '"'; return t; };
    QByteArray o = "\xEF\xBB\xBFSitzung;Ziel;Verfahren;Abschnitt;Antworten;Auswertbar;Ausgeschlossen;Erfolgsquote %;P99 ms;P99,9 ms;Stabile Phase s;Stabil bis ms;Ausfälle;Nicht vollständig beobachtet;MTBF s;MTTR s;Schlechteste Minute;Fehler darin;Anfragen darin;P95 darin ms;Trend ms/min;Trend Minuten;Erholung Download s;Erholung Upload s;Hinweise\r\n";
    for (int i = 0; i < count(); ++i) { std::vector<int> parts{0}; if (const auto p = segmentsOf(i); p.size() > 1) parts.insert(parts.end(), p.begin(), p.end()); for (int g : parts) {
        const auto a = advanced(i, g); const auto &m = a.m; QStringList why; for (const auto &[k, w] : {std::pair{"p99", a.why99}, {"p99_9", a.why999}, {"mtbf", m.whyMtbf()}, {"mttr", m.whyMttr()}, {"worst_minute", a.whyWorst}, {"trend", m.whyTrend()}, {"recovery_download", a.recovery[0].why}, {"recovery_upload", a.recovery[1].why}}) if (w != Known) why << QString(k) + '=' + whyId(w); const bool worst = a.whyWorst == Known;
        o += (QStringList{id, cell(anon || s.targets()[size_t(i)].gateway ? name(i, anon) : s.targets()[size_t(i)].host), s.method == Icmp ? "ICMP" : "HTTPS", g ? QString::number(g) : QString("alle"), QString::number(a.q.n), QString::number(m.tries), QString::number(m.skipped), n(m.success(), a.whyTry), n(a.q.p99, a.why99), n(a.q.p999, a.why999), n(double(m.stable.to - m.stable.from) / 1000, a.whyStable), n(a.limit), QString::number(m.outages), QString::number(m.lasting()), n(m.mtbf(), m.whyMtbf()), n(m.mttr(), m.whyMttr()), worst ? stamp(m.worst.from) : QString(), worst ? QString::number(m.worst.bad) : QString(), worst ? QString::number(m.worst.tries) : QString(), worst && m.worst.p95 >= 0 ? n(m.worst.p95) : QString(), n(m.trend.slope(), m.whyTrend()), QString::number(m.whyTrend() == Known ? m.trend.n : 0), a.recovery[0].seconds >= 0 ? n(a.recovery[0].seconds) : QString(), a.recovery[1].seconds >= 0 ? n(a.recovery[1].seconds) : QString(), why.join(' ')}.join(';') + "\r\n").toUtf8(); } } return o;
}
QJsonObject Session::info() const
{
    static const char *why[] = {"pause", "standby", "network_change", "clock"}; QJsonArray g; for (const auto &x : gaps) g << QJsonObject{{"from", x.from}, {"to", x.to}, {"reason", why[x.reason]}}; return {{"schema_version", 1}, {"end", end}, {"gaps", g}, {"load_test", loadTest}, {"download_end", loadEnd[0] ? QJsonValue(loadEnd[0]) : QJsonValue()}, {"upload_end", loadEnd[1] ? QJsonValue(loadEnd[1]) : QJsonValue()}, {"load_ok", QJsonArray{loadOk[0], loadOk[1]}}};
}
QByteArray Session::csv(const std::vector<Row> &rows, bool anon) const
{
    const QLocale l; const auto n = [&](double v) { return v < 0 ? QString() : l.toString(v, 'f', 2).remove(l.groupSeparator()); }; QByteArray o = "\xEF\xBB\xBFZeitstempel;Sitzung;Abschnitt;Ziel;Verfahren;Sequenz;Status;Antwortzeit ms;Lastphase;Download Mbit/s;Upload Mbit/s;Neue Verbindung\r\n";
    const auto cell = [](QString t) { if (!t.isEmpty() && QString("=+-@").contains(t[0])) t.prepend('\''); if (t.contains(';') || t.contains('"')) t = '"' + t.replace('"', "\"\"") + '"'; return t; };
    for (const auto &[i, p] : rows) o += (QStringList{stamp(p.t), id, QString::number(p.segment), cell(anon || s.targets()[size_t(i)].gateway ? name(i, anon) : s.targets()[size_t(i)].host), s.method == Icmp ? "ICMP" : "HTTPS", QString::number(p.seq), statusId(p.status) + (p.code && p.status != Ok ? ' ' + QString::number(p.code) : QString()), n(p.ms), phaseId(p.phase), p.down < 0 ? QString() : n(p.down * 8 / 1e6), p.up < 0 ? QString() : n(p.up * 8 / 1e6), p.first ? "1" : ""}.join(';') + "\r\n").toUtf8();
    return o;
}
QJsonObject Session::json(const std::vector<Row> &rows, bool anon) const
{
    QJsonObject st = s.json(); st.remove("icmp"); st.remove("https"); QJsonArray targets, ev, gp, pr;
    for (int i = 0; i < count(); ++i) {
        const auto m = metrics(i); const auto &t = s.targets()[size_t(i)]; QJsonArray a; int k = 0; for (const auto &x : data(i).addresses) { ++k; a << (anon ? QJsonObject{{"segment", k}, {"family", x.family}} : QJsonObject{{"segment", k}, {"address", x.ip}, {"family", x.family}, {"adapter", x.adapter}}); }
        QJsonObject q{{"sent", qint64(m.sent)}, {"ok", qint64(m.ok)}, {"open", qint64(m.open())}, {"timeouts", qint64(m.timeouts)}, {"other_errors", qint64(m.other)}, {"local_errors", qint64(m.local)}, {"missed", qint64(m.missed)}, {"aborted", qint64(m.aborted)}, {"min_ms", value(m.min)}, {"mean_ms", value(m.mean)}, {"max_ms", value(m.max)}, {"median_ms", value(m.median)}, {"p95_ms", value(m.p95)}, {"variation_ms", value(m.jitter)}, {s.method == Icmp ? "timeout_percent" : "error_percent", value(m.quota)}};
        QJsonObject x{{"id", i}, {"name", name(i, anon)}, {"gateway", t.gateway}, {"addresses", a}, {"metrics", q}}; { const bool web = s.method == Https; QJsonObject adv = advancedJson(advanced(i), web); adv["schema_version"] = 1; adv["target_id"] = i; const auto parts = segmentsOf(i); QJsonArray l; if (parts.size() > 1) for (int g : parts) l << advancedJson(advanced(i, g), web); adv["segments"] = l; x["advanced_metrics"] = adv; } if (!anon && !t.gateway) x["host"] = t.host; if (loadTest) for (Phase p : {Down, Up}) { const double v = added(i, p); x[p == Down ? "added_download_ms" : "added_upload_ms"] = std::isnan(v) ? QJsonValue() : QJsonValue(cent(v)); } targets << x;
    }
    static const char *types[] = {"timeout", "outage", "several_external", "network_change"}; for (const auto &e : events) ev << QJsonObject{{"type", e.type == Event::Change && e.reason == Standby ? "standby" : types[e.type]}, {"target", e.target < 0 ? QJsonValue() : QJsonValue(e.target)}, {"start", stamp(e.t)}, {"estimated_duration_ms", e.end - e.t}, {"count", e.count}, {"open", e.open}, {"text", eventText(e, anon)}};
    static const char *reasons[] = {"pause", "standby", "network_change"}; for (const auto &g : gaps) gp << QJsonObject{{"start", stamp(g.from)}, {"end", g.to ? QJsonValue(stamp(g.to)) : QJsonValue()}, {"reason", reasons[g.reason]}};
    for (const auto &[i, p] : rows) { QJsonObject x{{"time", stamp(p.t)}, {"segment", p.segment}, {"target", i}, {"seq", qint64(p.seq)}, {"status", statusId(p.status)}, {"ms", value(p.ms)}}; if (p.phase) x["phase"] = phaseId(p.phase); if (p.down >= 0) x["download_mbit"] = value(p.down * 8 / 1e6); if (p.up >= 0) x["upload_mbit"] = value(p.up * 8 / 1e6); if (p.first) x["new_connection"] = true; if (p.code && p.status != Ok) x["code"] = p.code; pr << x; }
    QJsonObject o{{"session", id}, {"start", stamp(start)}, {"end", end ? QJsonValue(stamp(end)) : QJsonValue()}, {"settings", st}, {"targets", targets}, {"events", ev}, {"gaps", gp}, {"summary", QJsonArray::fromStringList(summary(anon))}, {"probes", pr}, {"optimization", environment}, {"anonymous", anon}}; if (loadTest) o["load_test"] = QJsonObject{{"download_mbit", value(loadRate[0] < 0 ? -1 : loadRate[0] * 8 / 1e6)}, {"upload_mbit", value(loadRate[1] < 0 ? -1 : loadRate[1] * 8 / 1e6)}, {"error", loadError}}; return o;
}

// ---- Messung
static double since(const LARGE_INTEGER &a) { LARGE_INTEGER f, b; QueryPerformanceCounter(&b); QueryPerformanceFrequency(&f); return double(b.QuadPart - a.QuadPart) * 1000 / double(f.QuadPart); }
struct Prober::Echo { Prober *owner; quint64 key; LARGE_INTEGER sent; bool v6; QByteArray data, reply; double ms = -1; static void WINAPI hit(void *ctx, PIO_STATUS_BLOCK, ULONG) { auto *e = static_cast<Echo *>(ctx); e->ms = since(e->sent); e->owner->arrived(e); } };
static bool destination(const QString &ip, SOCKADDR_INET &d) { d = {}; if (InetPtonW(AF_INET, reinterpret_cast<PCWSTR>(ip.utf16()), &d.Ipv4.sin_addr) == 1) { d.si_family = AF_INET; return true; } const QHostAddress a(ip); if (a.protocol() != QAbstractSocket::IPv6Protocol) return false; const auto b = a.toIPv6Address(); memcpy(&d.Ipv6.sin6_addr, &b, 16); d.Ipv6.sin6_scope_id = a.scopeId().toULong(); d.si_family = AF_INET6; return true; }
static QString adapterFor(const QString &ip) { SOCKADDR_INET d, src{}; MIB_IPFORWARD_ROW2 r{}; wchar_t n[NDIS_IF_MAX_STRING_SIZE + 1]{}; if (!destination(ip, d) || GetBestRoute2(nullptr, 0, nullptr, &d, 0, &r, &src) != NO_ERROR || ConvertInterfaceLuidToAlias(&r.InterfaceLuid, n, NDIS_IF_MAX_STRING_SIZE) != NO_ERROR) return {}; return QString::fromWCharArray(n); }
static QString networkNow() // Adapter, Router und eigene Adresse des Wegs ins Internet
{
    QString o; for (const char *ip : {"1.1.1.1", "2606:4700:4700::1111"}) { SOCKADDR_INET d, src{}; MIB_IPFORWARD_ROW2 r{}; if (!destination(ip, d) || GetBestRoute2(nullptr, 0, nullptr, &d, 0, &r, &src) != NO_ERROR) { o += "-|"; continue; } if (d.si_family == AF_INET6) { o += QString::number(r.InterfaceIndex) + '|'; continue; } // IPv6-Adressen wechseln planmäßig
        o += QString("%1/%2/%3|").arg(r.InterfaceIndex).arg(r.NextHop.Ipv4.sin_addr.S_un.S_addr).arg(src.Ipv4.sin_addr.S_un.S_addr); } return o;
}
static qint64 sleptNow() { ULONGLONG b = 0; QueryUnbiasedInterruptTime(&b); return qint64(GetTickCount64()) - qint64(b / 10000); }

Prober::Prober(QString id, Settings s, qint64 epoch, QElapsedTimer c) : network(networkNow), slept(sleptNow), wall(QDateTime::currentMSecsSinceEpoch), m_id(std::move(id)), m_s(std::move(s)), m_epoch(epoch), m_clock(c), m_timer(this) { m_timer.setSingleShot(true); m_timer.setTimerType(Qt::PreciseTimer); connect(&m_timer, &QTimer::timeout, this, &Prober::tick); }
Prober::~Prober()
{
    if (m_h4) IcmpCloseHandle(m_h4); if (m_h6) IcmpCloseHandle(m_h6); m_wait.clear(); for (int i = 0; i < 20 && m_echoes; ++i) SleepEx(10, TRUE); // was dann noch offen ist, behält seinen Speicher bis zum Programmende
}
void Prober::begin()
{
    const size_t n = m_s.targets().size(); m_a.resize(n); m_seq.assign(n, 0); m_slot.assign(n, 0); m_gap.assign(n, false); if (m_s.method == Https) { m_net = new QNetworkAccessManager(this); m_net->setProxy(QNetworkProxy::NoProxy); }
    m_netNow = network(); m_slept = slept(); resolve(); m_running = true; m_base = m_lookAt = m_clock.elapsed(); tick();
}
void Prober::resolve() { m_pending = 0; m_lookUntil = m_clock.elapsed() + 5000; for (int i = 0; i < int(m_a.size()); ++i) { m_a[size_t(i)] = {}; look(i, true); } emit segment(m_id, m_segment, m_a); }
void Prober::look(int i, bool wait)
{
    if (m_s.method == Https) { m_a[size_t(i)].adapter = adapterFor("1.1.1.1"); return; } const auto &t = m_s.targets()[size_t(i)];
    const auto set = [this, i](const QString &ip) { SOCKADDR_INET d; if (destination(ip, d)) m_a[size_t(i)] = {ip, d.si_family == AF_INET ? "IPv4" : "IPv6", adapterFor(ip)}; };
    if (t.gateway) { const QString g = line::route().gateway; if (g != "0.0.0.0") set(g); return; } if (SOCKADDR_INET d; destination(t.host.trimmed(), d)) { set(t.host.trimmed()); return; }
    if (wait) ++m_pending; const int seg = m_segment; QHostInfo::lookupHost(t.host.trimmed(), this, [this, i, seg, set, wait](const QHostInfo &h) { if (seg != m_segment || !m_running) return; if (wait) --m_pending; const auto l = h.addresses(); QString ip; for (const auto &a : l) if (a.protocol() == QAbstractSocket::IPv4Protocol) { ip = a.toString(); break; } if (ip.isEmpty() && !l.isEmpty()) ip = l.first().toString(); if (!ip.isEmpty()) { set(ip); emit segment(m_id, m_segment, m_a); } });
}
void Prober::pause() { if (!m_running || m_paused || m_ended) return; m_paused = true; if (m_s.fine) abortAll(); const qint64 now = m_clock.elapsed(); m_active += now - m_base; emit gap(m_id, true, m_epoch + now, Pause); }
void Prober::resume()
{
    if (!m_paused || m_ended) return; m_paused = false; halt = false; const qint64 now = m_clock.elapsed(); m_base = now; std::fill(m_slot.begin(), m_slot.end(), 0); m_gap.assign(m_gap.size(), true); if (m_s.fine) { ++m_segment; m_epoch = wall() - now; } emit gap(m_id, false, m_epoch + now, Pause); tick();
}
void Prober::stop() { m_ended = true; if (m_s.fine) abortAll(); tick(); }
void Prober::abortAll() { const auto keys = m_wait.keys(); for (quint64 k : keys) done(k, Aborted, -1); }
/** Nach Standby oder Netzwechsel: Offenes gilt als abgebrochen, der Zeitplan beginnt neu. */
void Prober::restart(Reason r)
{
    abortAll(); const qint64 now = m_clock.elapsed();
    if (m_net) m_net->clearConnectionCache(); ++m_segment;
    if (!m_paused) { qint64 last = m_base; for (size_t i = 0; i < m_slot.size(); ++i) if (m_slot[i]) last = std::max(last, m_base + (m_slot[i] - 1) * m_s.interval); last = r == Standby ? std::min(now, last) : now; m_active += last - m_base; m_base = now; std::fill(m_slot.begin(), m_slot.end(), 0); m_gap.assign(m_gap.size(), true); emit gap(m_id, true, m_epoch + last, r); if (m_s.fine) m_epoch = wall() - now; /* neuer Bezug zur Unix-Zeit */ emit gap(m_id, false, m_epoch + now, r); }
    resolve();
}
void Prober::tick()
{
    if (!m_running) return; qint64 now = m_clock.elapsed();
    if (!m_ended) {
        if (const qint64 z = slept(); z - m_slept > 1000) { m_slept = z; m_netNow = network(); restart(Standby); m_lookAt = now + 1000; }
        else if (m_s.fine && !m_paused && std::abs(wall() - m_epoch - now) > 500) restart(Clock);
        else if (now >= m_lookAt) { m_lookAt = now + (m_s.fine ? 250 : 1000); m_slept = z; if (const QString n = network(); n != m_netNow) { m_netNow = n; restart(NetChange); } else if (now / 1000 % 10 == 0) for (int i = 0; i < int(m_a.size()); ++i) if (m_s.method == Icmp && m_a[size_t(i)].ip.isEmpty()) look(i); }
    }
    for (const auto &k : m_wait.keys()) if (const auto w = m_wait.value(k); w.deadline <= now) { if (w.reply) { w.reply->disconnect(this); w.reply->abort(); w.reply->deleteLater(); } done(k, Timeout, -1); }
    if (m_pending > 0 && !m_ended && now < m_lookUntil) { m_base = now; m_timer.start(20); return; } // Namen erst auflösen, sonst zählt der Anfang als DNS-Fehler
    qint64 next = now + 250; const qint64 limit = m_s.minutes * 60000LL;
    if (!m_ended && !m_paused) for (int i = 0; i < int(m_a.size()); ++i) {
        auto &slot = m_slot[size_t(i)]; const auto due = [&] { return m_base + slot * m_s.interval; };
        while (!halt && due() + m_s.interval <= now) { Probe p; p.t = m_epoch + due(); p.seq = ++m_seq[size_t(i)]; p.segment = m_segment; p.status = Missed; p.gap = m_gap[size_t(i)]; m_gap[size_t(i)] = false; ++slot; emit sent(m_id, i, p); } // verpasst: markieren, nicht nachholen
        if (limit && m_active + slot * m_s.interval >= limit) { m_ended = true; break; }
        if (due() <= now && !halt) { if (m_s.fine && std::count_if(m_wait.cbegin(), m_wait.cend(), [i](const Wait &w) { return w.target == i; }) >= (m_s.timeout + m_s.interval - 1) / m_s.interval + 2) { Probe p; p.t = m_epoch + due(); p.seq = ++m_seq[size_t(i)]; p.segment = m_segment; p.status = Missed; emit sent(m_id, i, p); } else send(i, due()); ++slot; } /* zu viele offene Anfragen: Termin auslassen */ next = std::min(next, due());
    }
    if (m_ended && m_wait.isEmpty() && !m_echoes) { m_running = false; emit drained(m_id); return; }
    for (const auto &w : m_wait) next = std::min(next, w.deadline); m_timer.start(int(std::max<qint64>(m_ended ? 20 : 0, next - m_clock.elapsed())));
}
void Prober::send(int i, qint64 due)
{
    const auto &a = m_a[size_t(i)]; Probe p; p.t = m_epoch + due; p.at = m_epoch + m_clock.elapsed(); p.seq = ++m_seq[size_t(i)]; p.segment = m_segment; p.gap = m_gap[size_t(i)]; m_gap[size_t(i)] = false; const quint64 key = quint64(i) << 32 | p.seq; emit sent(m_id, i, p); m_wait[key] = {i, p.seq, m_clock.elapsed() + m_s.timeout};
    if (m_s.method == Https) fetch(key, i); else if (a.ip.isEmpty()) done(key, m_s.targets()[size_t(i)].gateway ? Local : Dns, -1); else echo(key, i);
}
void Prober::done(quint64 key, Status s, double ms, int code, bool first)
{
    const auto it = m_wait.find(key); if (it == m_wait.end()) return; const Wait w = *it; m_wait.erase(it); if (s == Aborted && w.reply) { w.reply->disconnect(this); w.reply->abort(); w.reply->deleteLater(); } emit result(m_id, w.target, w.seq, s, ms, code, first);
}
void Prober::echo(quint64 key, int i)
{
    auto *e = new Echo{this, key, {}, false, QByteArray(32, 'n'), {}}; SOCKADDR_INET d; destination(m_a[size_t(i)].ip, d); e->v6 = d.si_family == AF_INET6; void *&h = e->v6 ? m_h6 : m_h4; if (!h) h = e->v6 ? Icmp6CreateFile() : IcmpCreateFile(); if (h == INVALID_HANDLE_VALUE) { h = nullptr; delete e; done(key, Local, -1, int(GetLastError())); return; }
    IP_OPTION_INFORMATION o{}; o.Ttl = 128; e->reply.resize(int(std::max(sizeof(ICMP_ECHO_REPLY), sizeof(ICMPV6_ECHO_REPLY))) + 32 + 64); const auto apc = reinterpret_cast<FARPROC>(&Echo::hit); const DWORD wait = DWORD(m_s.timeout + (m_s.fine ? 500 : 0)); /* so fallen verspätete Antworten noch auf */ QueryPerformanceCounter(&e->sent); DWORD n;
    if (e->v6) { SOCKADDR_IN6 src{}; src.sin6_family = AF_INET6; n = Icmp6SendEcho2(h, nullptr, apc, e, &src, &d.Ipv6, e->data.data(), 32, &o, e->reply.data(), DWORD(e->reply.size()), wait); }
    else n = IcmpSendEcho2(h, nullptr, apc, e, d.Ipv4.sin_addr.S_un.S_addr, e->data.data(), 32, &o, e->reply.data(), DWORD(e->reply.size()), wait);
    const DWORD err = GetLastError(); if (n || err == ERROR_IO_PENDING) { ++m_echoes; return; } delete e; done(key, Local, -1, int(err));
}
void Prober::arrived(Echo *e)
{
    --m_echoes; const DWORD n = e->v6 ? Icmp6ParseReplies(e->reply.data(), DWORD(e->reply.size())) : IcmpParseReplies(e->reply.data(), DWORD(e->reply.size())); const DWORD st = !n ? GetLastError() : e->v6 ? reinterpret_cast<ICMPV6_ECHO_REPLY *>(e->reply.data())->Status : reinterpret_cast<ICMP_ECHO_REPLY *>(e->reply.data())->Status;
    const bool lost = st == IP_REQ_TIMED_OUT || (st == IP_SUCCESS && (!n || e->ms > m_s.timeout)), away = (st >= IP_DEST_NET_UNREACHABLE && st <= IP_DEST_PORT_UNREACHABLE) || st == IP_TTL_EXPIRED_TRANSIT; const bool late = m_s.fine && !m_ended && n && st == IP_SUCCESS && (lost || !m_wait.contains(e->key)); done(e->key, lost ? Timeout : st == IP_SUCCESS ? Ok : away ? Unreachable : Local, lost || st != IP_SUCCESS ? -1 : e->ms, st == IP_SUCCESS ? 0 : int(st)); if (late) emit result(m_id, int(e->key >> 32), quint32(e->key), Ok, e->ms, 0, false); delete e;
}
void Prober::fetch(quint64 key, int i)
{
    QNetworkRequest q(QUrl(m_s.targets()[size_t(i)].host.trimmed())); q.setAttribute(QNetworkRequest::CacheLoadControlAttribute, QNetworkRequest::AlwaysNetwork); q.setAttribute(QNetworkRequest::CacheSaveControlAttribute, false); q.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy); q.setAttribute(QNetworkRequest::Http2AllowedAttribute, false); q.setRawHeader("Cache-Control", "no-cache"); q.setHeader(QNetworkRequest::UserAgentHeader, "NetMonitor/1.0");
    LARGE_INTEGER t0; QueryPerformanceCounter(&t0); auto *r = m_net->get(q); m_wait[key].reply = r; auto fresh = std::make_shared<bool>(false), big = std::make_shared<bool>(false); connect(r, &QNetworkReply::socketStartedConnecting, this, [fresh] { *fresh = true; });
    connect(r, &QNetworkReply::readyRead, this, [r, big] { if (r->bytesAvailable() > 65536) { *big = true; r->abort(); } }); // ein Prüfendpunkt antwortet mit wenigen Byte
    connect(r, &QNetworkReply::finished, this, [this, r, key, t0, fresh, big] {
        const double ms = since(t0); r->deleteLater(); const int code = r->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt(); const auto e = r->error(); Status s = Network;
        if (*big) s = Http; else if (code >= 300 && code < 400) s = Redirect; else if (code == 200 || code == 204) s = e == QNetworkReply::NoError ? Ok : Network; else if (code) s = Http; else if (e == QNetworkReply::HostNotFoundError) s = Dns; else if (e == QNetworkReply::SslHandshakeFailedError) s = Tls; else if (e == QNetworkReply::TimeoutError) s = Timeout;
        done(key, s, s == Ok ? ms : -1, code ? code : int(e), *fresh); });
}

// ---- Ablauf
Stability::Stability(History *h, QObject *p) : QObject(p), m_history(h) { qRegisterMetaType<stab::Probe>(); qRegisterMetaType<std::vector<stab::Address>>(); m_flush.setInterval(10000); m_after.setSingleShot(true); connect(&m_after, &QTimer::timeout, this, &Stability::stop); connect(&m_flush, &QTimer::timeout, this, &Stability::flush); }
Stability::~Stability() { shutdown(); }
void Stability::set(State s) { if (m_state == s) return; m_state = s; emit stateChanged(); }
/** Die Abschnitte des Lasttests haben eigene Nummern. */
void Stability::setPhase(int p) { switch (p) { case BloatTest::Idle: m_phase = Idle; break; case BloatTest::Down: m_phase = Down; break; case BloatTest::Rest: m_phase = Rest; m_session->loadEnd[0] = now(); break; case BloatTest::Up: m_phase = Up; break; default: m_phase = None; } m_phaseClock.start(); emit stateChanged(); }
void Stability::dropWorker() { if (!m_thread) return; m_prober->halt = true; m_prober->disconnect(this); m_thread->quit(); m_thread->wait(); delete m_thread; m_thread = nullptr; m_prober = nullptr; }
bool Stability::start(const Settings &s, bool loadTest)
{
    if (busy() || !s.problem().isEmpty()) return false; dropWorker(); m_clock.start(); m_epoch = QDateTime::currentMSecsSinceEpoch(); m_storage.clear(); m_phase = None; Settings use = s; if (loadTest) use.minutes = 0;
    m_session = std::make_unique<Session>(QUuid::createUuid().toString(QUuid::WithoutBraces), use, m_epoch); m_session->loadTest = loadTest; if (environment) m_session->environment = environment();
    m_prober = new Prober(m_session->id, use, m_epoch, m_clock); if (prepare) prepare(m_prober); m_thread = new QThread; m_prober->moveToThread(m_thread); connect(m_thread, &QThread::finished, m_prober, &QObject::deleteLater);
    const auto mine = [this](const QString &id) { return m_session && m_session->id == id && !m_session->end; };
    connect(m_prober, &Prober::segment, this, [=, this](const QString &id, int n, const std::vector<Address> &a) { if (mine(id)) m_session->segment(n, a); });
    connect(m_prober, &Prober::sent, this, [=, this](const QString &id, int t, Probe p) { if (!mine(id)) return; p.phase = Phase(m_phase); if (m_session->s.load || m_session->loadTest) { p.down = rate[0]; p.up = rate[1]; } m_session->sent(t, p); emit probed(t, p.seq); });
    connect(m_prober, &Prober::result, this, [=, this](const QString &id, int t, quint32 seq, int st, double ms, int code, bool first) { if (mine(id) && m_session->result(t, seq, Status(st), ms, code, first)) emit probed(t, seq); });
    connect(m_prober, &Prober::gap, this, [=, this](const QString &id, bool b, qint64 t, int r) { if (!mine(id)) return; if (b) m_session->gapBegin(t, Reason(r)); else m_session->gapEnd(t); });
    connect(m_prober, &Prober::drained, this, [=, this](const QString &id) { if (mine(id)) close(); });
    if (loadTest) {
        m_load = std::make_unique<BloatTest>(); m_load->secIdle = m_load->secLoad = 20; m_load->secRest = 10; m_load->ownPing = false; if (prepareLoad) prepareLoad(m_load.get());
        connect(m_load.get(), &BloatTest::phaseChanged, this, [this](int p) { if (m_session && !m_session->end && p != BloatTest::Done) setPhase(p); });
        connect(m_load.get(), &BloatTest::finished, this, [this](const QString &e) { if (!m_session) return; const auto &r = m_load->result(); m_session->loadRate[0] = r.downRate; m_session->loadRate[1] = r.upRate; m_session->loadError = e; for (int i = 0; i < 2; ++i) { const double v = m_session->loadRate[i]; m_session->loadOk[i] = v >= 125000 && v >= capacity[i] * .25; } if (m_phase == Up) { m_session->loadEnd[1] = now(); if (m_state == Running && m_session->s.after && e.isEmpty() && m_session->loadOk[1]) { m_phase = After; m_phaseClock.start(); m_after.start(int(Session::Watch)); emit stateChanged(); return; } } stop(); }); // unter einem Viertel des bekannten Tempos war die Leitung nicht ausgelastet
    }
    if (m_history && m_history->ok()) { if (!m_history->addSession(m_epoch, m_session->id, use.json())) { m_storage = m_history->error(); emit storageFailed(m_storage); } } else m_storage = tr("Der lokale Speicher ist nicht verfügbar.");
    m_flush.start(); m_state = Running; m_thread->start(QThread::TimeCriticalPriority); QMetaObject::invokeMethod(m_prober, &Prober::begin); if (m_load) m_load->start(); emit stateChanged(); return true;
}
void Stability::pause() { if (m_state != Running || m_load) return; m_prober->halt = true; QMetaObject::invokeMethod(m_prober, &Prober::pause); set(Paused); }
void Stability::resume() { if (m_state != Paused) return; QMetaObject::invokeMethod(m_prober, &Prober::resume); set(Running); }
void Stability::stop() { if (m_state != Running && m_state != Paused) return; m_after.stop(); m_prober->halt = true; if (m_load) m_load->cancel(); m_phase = None; QMetaObject::invokeMethod(m_prober, &Prober::stop); set(Finishing); }
void Stability::close() { m_after.stop(); m_session->finish(now()); m_flush.stop(); flush(); if (m_history) m_history->addSessionInfo(m_epoch, m_session->info()); if (m_load) m_load.release()->deleteLater(); dropWorker(); set(Done); }
void Stability::reset() { if (busy()) return; m_session.reset(); m_storage.clear(); set(Off); }
void Stability::shutdown() { m_flush.stop(); m_after.stop(); if (m_load) { m_load->cancel(); m_load->disconnect(this); m_load.reset(); } dropWorker(); if (m_session && busy()) { m_session->finish(now()); flush(); if (m_history) m_history->addSessionInfo(m_epoch, m_session->info()); m_state = Done; } }
void Stability::flush()
{
    if (!m_session || m_session->unsaved.empty()) return; auto &u = m_session->unsaved; if (m_history && m_history->addProbes(m_epoch, u)) { u.clear(); if (!m_storage.isEmpty()) { m_storage.clear(); emit stateChanged(); } return; }
    const bool fresh = m_storage.isEmpty(); m_storage = m_history && m_history->ok() ? m_history->error() : tr("Der lokale Speicher ist nicht verfügbar."); if (fresh) emit storageFailed(m_storage); if (u.size() > Session::Keep * 3) u.erase(u.begin(), u.begin() + long(u.size() - Session::Keep * 3)); // nicht unbegrenzt sammeln
}
qint64 Stability::phaseLeft() const { const int s = m_phase == Idle || m_phase == Down || m_phase == Up ? 20 : m_phase == Rest || m_phase == After ? 10 : 0; return m_load ? std::max<qint64>(0, s * 1000 - m_phaseClock.elapsed()) : 0; }
/** Für den Export: ältere Teile langer Sitzungen kommen aus dem Speicher. */
std::vector<Row> Stability::rows(bool *complete) const
{
    if (complete) *complete = true; if (!m_session) return {}; if (m_session->complete() || !m_history) return m_session->rows(); auto r = m_history->probes(m_session->start); r.insert(r.end(), m_session->unsaved.begin(), m_session->unsaved.end()); for (int i = 0; i < m_session->count(); ++i) { const auto &d = m_session->data(i); for (const auto &p : d.v) if (p.seq >= d.next) r.push_back({i, p}); }
    std::stable_sort(r.begin(), r.end(), [](const Row &a, const Row &b) { return a.p.t < b.p.t; }); quint64 all = 0; for (int i = 0; i < m_session->count(); ++i) if (!m_session->data(i).v.empty()) all += m_session->data(i).v.back().seq; if (r.size() < all) { if (complete) *complete = false; if (r.size() < m_session->rows().size()) return m_session->rows(); } return r;
}
void Stability::adopt(std::unique_ptr<Session> s, State st, qint64 now) { m_session = std::move(s); m_epoch = now; m_clock.start(); m_state = st; emit stateChanged(); }
