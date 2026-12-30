#define NOMINMAX
#include <winsock2.h>
#include <windows.h>
#include <initguid.h>
#include "wfp.h"
#include "threatguard.h"
#include <QDateTime>
#include <QDir>
#include <QJsonArray>
#include <QPointer>
#include <QRandomGenerator>
#include "store.h"
#include <algorithm>

namespace threat {
// {0C6B1D0E-6C0B-4C57-9A1D-4E0C3B7F5A62}
static const GUID kLayer = {0x0c6b1d0e, 0x6c0b, 0x4c57, {0x9a, 0x1d, 0x4e, 0x0c, 0x3b, 0x7f, 0x5a, 0x62}};

// ---- Einstellungen und Treffer
QJsonObject Settings::json() const { QJsonArray a; for (const auto &x : exceptions) a << QJsonObject{{"net", x.net}, {"note", x.note}, {"dir", x.dir}, {"until", double(x.until)}}; return {{"version", 1}, {"on", on}, {"block", block}, {"in", in}, {"out", out}, {"exceptions", a}}; }
Settings Settings::from(const QJsonObject &o)
{
    Settings s; s.on = o["on"].toBool(); s.block = o["block"].toBool(); s.in = o["in"].toBool(true); s.out = o["out"].toBool(true); if (!s.in && !s.out) s.in = s.out = true;
    for (const auto &v : o["exceptions"].toArray()) { const auto q = v.toObject(); Exception x{q["net"].toString(), q["note"].toString().left(200), q["dir"].toInt(), qint64(q["until"].toDouble())}; if (check(s, &x, 0).isEmpty()) s.exceptions.push_back(x); } return s;
}
bool Settings::expire(qint64 now) { return std::erase_if(exceptions, [now](const Exception &x) { return x.until && x.until <= now; }) > 0; }
QString check(const Settings &s, Exception *x, qint64 now, fence::Range *range, bool *six)
{
    fence::Range r; bool v6 = false; if (!fence::parseNet(x->net, &r, &v6)) return QObject::tr("„%1“ ist keine gültige Adresse.").arg(x->net.trimmed()); x->net = netText(r, v6); x->dir = std::clamp(x->dir, 0, 2); if (range) *range = r; if (six) *six = v6;
    if (x->until && x->until <= now) return QObject::tr("Das Ende liegt in der Vergangenheit."); for (const auto &o : s.exceptions) if (o.net == x->net && (!o.dir || o.dir == x->dir)) return QObject::tr("Diese Ausnahme gibt es schon."); return {};
}
void Log::add(Hit h)
{
    if (!h.last) h.last = h.first; for (auto i = m_v.begin(); i != m_v.end() && i->last > h.first - Join; ++i) if (h.first - i->first < Join && i->same(h)) { Hit o = *i; o.count += h.count; o.last = std::max(o.last, h.last); if (!h.host.isEmpty()) o.host = h.host; if (h.filter) o.filter = h.filter; m_v.erase(i); m_v.push_front(o); return; }
    m_v.push_front(std::move(h)); if (m_v.size() > Most) m_v.pop_back();
}
Plan plan(const Settings &s, const ListPtr lists[Families])
{
    Plan p; if (!s.on) return p; for (int d : {Out, In}) {
        if (!(d == Out ? s.out : s.in)) continue; auto &to = d == Out ? p.out : p.in; for (int f : {V4, V6}) { if (!lists[f]) continue; std::vector<fence::Range> holes; for (const auto &x : s.exceptions) { fence::Range r; bool six; if ((!x.dir || x.dir == d) && fence::parseNet(x.net, &r, &six) && six == (f == V6)) holes.push_back(r); } const int bytes = f == V6 ? 16 : 4; fence::tidy(holes, bytes); (f == V6 ? to.v6 : to.v4) = fence::without(lists[f]->ranges, holes, bytes); } } return p;
}
QJsonObject Feed::json() const { return {{"file", file}, {"sha256", QString::fromLatin1(sha)}, {"packed", QString::fromLatin1(packed)}, {"etag", QString::fromLatin1(etag)}, {"modified", QString::fromLatin1(modified)}, {"copyright", copyright}, {"error", error}, {"stamp", double(stamp)}, {"tried", double(tried)}, {"confirmed", double(confirmed)}, {"activated", double(activated)}, {"next", double(next)}, {"generation", generation}, {"fails", fails}, {"count", count}}; }
Feed Feed::from(const QJsonObject &o) { const auto n = [&](const char *k) { return qint64(o[k].toDouble()); }; Feed f; f.file = o["file"].toString(); f.sha = o["sha256"].toString().toLatin1(); f.packed = o["packed"].toString().toLatin1(); f.etag = o["etag"].toString().toLatin1(); f.modified = o["modified"].toString().toLatin1(); f.copyright = o["copyright"].toString(); f.error = o["error"].toString(); f.stamp = n("stamp"); f.tried = n("tried"); f.confirmed = n("confirmed"); f.activated = n("activated"); f.next = n("next"); f.generation = o["generation"].toInt(); f.fails = o["fails"].toInt(); f.count = o["count"].toInt(); if (f.file.contains('/') || f.file.contains('\\')) f.file.clear(); return f; }

// ---- Ablauf
struct Guard::Job { Settings want; Feed feed[Families]; ListPtr lists[Families]; std::vector<Reply> inbox[Families]; Plan plan, applied; QString error; qint64 now = 0; bool read = false, live[Families]{}; std::function<QString(const Plan &)> install; };

Guard::Guard(QObject *p) : QObject(p), fetch(download(this)), clock([] { return QDateTime::currentMSecsSinceEpoch(); }), install([this](const Plan &x) { return filters(x); }) {}
void Guard::apply(const Settings &s) { if (m_demo) { m_want = s; emit changed(); return; } if (!s.on) for (int f : {V4, V6}) { m_loading[f] = false; m_inbox[f].clear(); } if (!s.on) ++m_round; m_want = s; work(); } // späte Antworten nach dem Ausschalten verfallen
void Guard::close() { ++m_round; ++m_closes; m_again = false; if (m_thread) m_thread->wait(); m_thread.reset(); m_busy = false; if (m_engine) FwpmEngineClose0(m_engine); m_engine = nullptr; m_ids.clear(); m_applied = {}; m_plan = {}; for (int f : {V4, V6}) m_loading[f] = false; }
void Guard::work()
{
    if (m_busy) { m_again = true; return; } m_busy = true; m_again = false; auto j = std::make_shared<Job>(); j->want = m_want; j->plan = m_plan; j->applied = m_applied; j->now = clock(); j->read = !m_read; j->install = install; for (int f : {V4, V6}) { j->feed[f] = m_feed[f]; j->lists[f] = m_lists[f]; j->inbox[f] = std::exchange(m_inbox[f], {}); }
    if (m_thread) m_thread->wait(); m_thread.reset(QThread::create([this, j, closes = m_closes] { run(*j); QMetaObject::invokeMethod(this, [this, j, closes] {
        if (closes != m_closes) return; /* inzwischen geschlossen */ if (m_thread) m_thread->wait(); for (int f : {V4, V6}) { if (m_lists[f] != j->lists[f]) m_before[f] = m_lists[f]; m_lists[f] = j->lists[f]; m_feed[f] = j->feed[f]; m_live[f] = j->live[f]; } m_read = true; m_plan = std::move(j->plan); m_applied = std::move(j->applied); const bool news = !j->error.isEmpty() && j->error != m_error; m_error = j->error; m_retry = m_error.isEmpty() ? 0 : clock() + 60000; m_busy = false; if (m_again) return work(); if (news) emit failed(m_error); emit changed(); tick(); }, Qt::QueuedConnection); }));
    m_thread->start(QThread::LowPriority); emit changed();
}
/** Läuft im Hintergrund: Antworten prüfen, Filter wechseln, erst danach den Zeiger auf die neue Liste. */
void Guard::run(Job &j) const
{
    const QString state = m_dir + "/state" + store::Ext; const auto path = [&](const QString &n) { return m_dir + '/' + n; };
    static const char *key[] = {"ipv4", "ipv6"}; if (j.read) { QCborMap m; store::read(state, store::ThreatState, &m); const auto o = m.toJsonObject(); if (o["version"].toInt() == 1) for (int f : {V4, V6}) j.feed[f] = Feed::from(o[key[f]].toObject()); }
    if (j.want.on) for (int f : {V4, V6}) if (auto &x = j.feed[f]; !j.lists[f] && !x.file.isEmpty()) { QCborMap d; QByteArray sum; QString e; ListPtr l; if (store::read(path(x.file), store::ThreatList, &d, &e, &sum) == store::Ok && (x.packed.isEmpty() || x.packed == sum.toHex())) l = load(d, f == V6, &e); if (l && l->sha == x.sha) j.lists[f] = l; else { x.file.clear(); x.etag.clear(); x.modified.clear(); x.next = 0; x.count = 0; x.error = QObject::tr("Die gespeicherte Liste ist beschädigt."); } }
    const QJsonObject old{{"4", j.feed[V4].json()}, {"6", j.feed[V6].json()}}; ListPtr lists[Families] = {j.lists[V4], j.lists[V6]}; Feed feed[Families] = {j.feed[V4], j.feed[V6]}; bool fresh[Families]{};
    const auto fail = [&](Feed &x, const QString &t, bool net, qint64 wait) { static const qint64 off[] = {5 * 60000, 15 * 60000, Hour, 2 * Hour, 6 * Hour}, http[] = {Hour, 2 * Hour, 4 * Hour, 8 * Hour, Day}; x.error = t; x.next = j.now + std::max(wait, (net ? off : http)[std::min(x.fails, 4)]); ++x.fails; }; // ohne Netz früher noch einmal, beim Server höchstens stündlich
    for (int f : {V4, V6}) for (const Reply &r : j.inbox[f]) {
        auto &x = feed[f]; x.tried = j.now; const auto good = [&] { x.confirmed = j.now; x.error.clear(); x.fails = 0; x.next = j.now + Day + QRandomGenerator::global()->bounded(int(Hour)); if (!r.etag.isEmpty() || r.code == 200) x.etag = r.etag; if (!r.modified.isEmpty()) x.modified = r.modified; };
        if (!r.error.isEmpty()) { fail(x, r.error, !r.code, r.wait); continue; } if (r.code == 304) { if (lists[f]) good(); else fail(x, QObject::tr("Die Liste fehlt."), false, r.wait); continue; } if (r.code != 200) { fail(x, QObject::tr("Antwort HTTP %1").arg(r.code), !r.code, r.wait); continue; }
        QString e; QCborMap doc; const auto l = parse(r.data, f == V6, &e, &doc); if (!l) { fail(x, e, false, r.wait); continue; } if (lists[f] && l->sha == lists[f]->sha) { good(); continue; } if (lists[f] && l->stamp < lists[f]->stamp) { x.confirmed = j.now; x.error.clear(); x.fails = 0; x.next = j.now + Day; continue; } // ein Zwischenspeicher lieferte einen älteren Stand
        const int g = x.generation + 1; const QString name = QStringLiteral("%1-%2").arg(key[f]).arg(g) + store::Ext; QCborMap again; QByteArray sum; if (!store::write(path(name), store::ThreatList, doc) || store::read(path(name), store::ThreatList, &again, nullptr, &sum) != store::Ok || again != doc) { fail(x, QObject::tr("Die Liste lässt sich nicht speichern."), true, 0); continue; }
        if (fresh[f]) QFile::remove(path(x.file)); good(); x.file = name; x.generation = g; x.sha = l->sha; x.packed = sum.toHex(); x.stamp = l->stamp; x.copyright = l->copyright; x.count = int(l->entries.size()); lists[f] = l; fresh[f] = true; }
    const auto make = [&](const ListPtr l[Families], const Feed x[Families]) { ListPtr u[Families]; for (int f : {V4, V6}) if (l[f] && j.now - x[f].confirmed <= Expire) u[f] = l[f]; for (int f : {V4, V6}) j.live[f] = bool(u[f]); return plan(j.want, u); };
    const auto back = [&](const QString &why, bool all) { for (int f : {V4, V6}) if (fresh[f] && (all || j.lists[f])) { QFile::remove(path(feed[f].file)); feed[f] = j.feed[f]; lists[f] = j.lists[f]; feed[f].tried = j.now; fail(feed[f], why, false, 0); fresh[f] = false; } }; // all: auch eine erste Liste verwerfen; sonst bleibt sie, damit der Filter später ohne neuen Abruf nachgeholt wird
    Plan next = make(lists, feed); const Plan none, was = j.applied; j.error.clear(); const auto &goal = j.want.block ? next : none;
    if (!(goal == j.applied)) { if (const QString e = j.install(goal); e.isEmpty()) j.applied = goal; else { j.error = e; back(e, false); next = make(lists, feed); } }
    const bool any = fresh[V4] || fresh[V6]; for (int f : {V4, V6}) if (j.live[f] && j.error.isEmpty() && (fresh[f] || !feed[f].activated || (!goal.empty() && !(was == j.applied)))) feed[f].activated = j.now;
    const auto store = [&] { return store::write(state, store::ThreatState, QCborMap::fromJsonObject({{"version", 1}, {key[V4], feed[V4].json()}, {key[V6], feed[V6].json()}}), nullptr, true); }; const QJsonObject now{{"4", feed[V4].json()}, {"6", feed[V6].json()}};
    if (now != old && !store()) { const QString e = QObject::tr("Die Liste lässt sich nicht speichern."); j.error = e; if (any) { if (!(was == j.applied)) { if (const QString x = j.install(was); x.isEmpty()) { j.applied = was; back(e, true); } else j.error = x; } else back(e, true); next = make(lists, feed); } } // der Zeiger zeigt noch auf den alten Stand, also gilt der auch wieder
    else for (int f : {V4, V6}) if (fresh[f]) for (const auto &n : QDir(m_dir).entryList({QString(key[f]) + "-*" + store::Ext}, QDir::Files)) if (n != feed[f].file && n != j.feed[f].file) QFile::remove(path(n)); // die vorige Fassung bleibt, auf sie zeigt die Rückfallkopie
    j.plan = std::move(next); for (int f : {V4, V6}) { j.feed[f] = feed[f]; j.lists[f] = lists[f]; }
}
void Guard::ask(int f)
{
    m_loading[f] = true; const auto &x = m_feed[f]; const bool have = bool(m_lists[f]); fetch({address(f), have ? x.etag : QByteArray(), have ? x.modified : QByteArray()}, [this, f, round = m_round, self = QPointer<Guard>(this)](const Reply &r) { if (!self || round != m_round || !m_loading[f]) return; m_loading[f] = false; m_inbox[f].push_back(r); work(); });
}
void Guard::tick()
{
    if (m_demo || !m_want.on || m_busy || !m_read) return; const qint64 now = clock(); for (int f : {V4, V6}) if (const auto &x = m_feed[f]; !m_loading[f] && (now >= x.next || x.tried > now + Hour)) { ask(f); if (m_busy) return; } // tried in der Zukunft: die Uhr wurde gestellt
    bool stale = false; for (int f : {V4, V6}) stale |= m_live[f] && expired(f); if (stale || (m_retry && now >= m_retry)) work();
}
QString Guard::update()
{
    if (m_demo || !m_want.on) return QObject::tr("Der Schutz ist ausgeschaltet."); if (m_busy || !m_read) return {}; const qint64 now = clock(); QString t; int asked = 0; for (int f : {V4, V6}) { const auto &x = m_feed[f]; if (m_loading[f]) { ++asked; continue; } if (m_lists[f] && x.error.isEmpty() && now - x.confirmed < Hour && x.confirmed <= now) t = QObject::tr("Die Listen wurden vor weniger als einer Stunde geprüft. Der Anbieter bittet um höchstens eine Abfrage pro Stunde."); else if (now - x.tried < 60000 && x.tried <= now) t = QObject::tr("Der letzte Versuch ist keine Minute her. Bitte kurz warten."); else { ++asked; ask(f); } } emit changed(); return asked ? QString() : t;
}
size_t Guard::rangeCount() const { size_t n = 0; for (int f : {V4, V6}) if (usable(f)) n += m_lists[f]->ranges.size(); return n; }
Data Guard::data(int f) const
{
    if (m_demo) return Data::Current; if (m_loading[f] || (m_busy && !m_read)) return Data::Loading; const auto &x = m_feed[f]; if (m_want.on ? !m_lists[f] : x.file.isEmpty()) return Data::None; if (clock() - x.confirmed > Warn) return Data::Stale; return x.error.isEmpty() ? Data::Current : Data::Failed;
}
State Guard::state() const
{
    if (m_demo) return !m_want.on ? State::Off : m_want.block ? State::Blocking : State::Logging; if (!m_want.on) return m_busy ? State::Working : m_applied.empty() ? State::Off : State::Stuck; const bool four = usable(V4), six = usable(V6);
    if (m_busy || (loading() && !four && !six)) return State::Working; if (!m_error.isEmpty() && (m_want.block || !m_applied.empty())) return m_applied.empty() ? State::Inactive : State::Previous; if (!four && !six) return State::Inactive;
    if (!four || !six) return State::Partial; return m_want.block ? State::Blocking : State::Logging;
}
void Guard::describe(Hit *h) const { for (const auto *l : {m_lists, m_before}) if (const auto &x = l[h->ip.v6 ? V6 : V4]) if (const auto *e = x->find(h->ip)) { h->cidr = e->cidr; h->id = e->id; h->family = h->ip.v6 ? V6 : V4; h->generation = m_feed[h->family].generation - (l == m_before); return; } }
void Guard::demo(qint64 now)
{
    m_demo = true; m_read = true; m_want = {}; m_want.on = m_want.block = true; const QTime t(18, 42, 15); qint64 at = QDateTime(QDateTime::fromMSecsSinceEpoch(now).date(), t).toMSecsSinceEpoch(); for (int f : {V4, V6}) { auto &x = m_feed[f]; x.confirmed = x.tried = x.activated = at - 735000; x.stamp = at - Day; x.count = f == V4 ? 1768 : 91; x.generation = 12; x.copyright = "(c) The Spamhaus Project"; }
    const auto hit = [&](int ago, const char *p, const char *ip, int dir, int port, const char *net) { Hit h; h.first = h.last = at - ago * 1000; h.program = p; h.path = QString(p) == "System" ? QString("System") : QString("C:\\Program Files\\Beispiel\\") + p; h.ip = Ip::parse(ip); h.dir = dir; h.port = port; h.proto = 6; h.cidr = net; h.id = "SBL000000"; h.family = V4; h.generation = 12; h.blocked = true; log.add(h); }; // Adressen aus den Beispielnetzen, RFC 5737
    hit(673, "System", "203.0.113.18", In, 445, "203.0.113.0/24"); hit(468, "client.exe", "192.0.2.86", Out, 443, "192.0.2.0/24"); hit(187, "System", "198.51.100.17", In, 3389, "198.51.100.0/24"); hit(0, "updater.exe", "203.0.113.42", Out, 443, "203.0.113.0/24"); emit changed();
}

// ---- Windows
/** Eigene Sitzung und eigene Ebene, die nur Sperren enthält. Ausnahmen fehlen einfach in den Bereichen und geben deshalb nichts frei, was andere Regeln sperren. */
QString Guard::filters(const Plan &p)
{
    const auto text = [](DWORD e) { wchar_t *m = nullptr; FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, e, 0, reinterpret_cast<wchar_t *>(&m), 0, nullptr); const QString t = QObject::tr("Die Filter des Bedrohungsschutzes wurden nicht übernommen: %1 (0x%2)").arg(m ? QString::fromWCharArray(m).trimmed() : QString()).arg(e, 0, 16); LocalFree(m); return t; };
    if (p.empty() && !m_engine) return {}; if (!p.empty() && !unavailable.isEmpty()) return unavailable;
    if (!m_engine) { FWPM_SESSION0 q{}; q.flags = FWPM_SESSION_FLAG_DYNAMIC; q.displayData.name = const_cast<wchar_t *>(L"NetMonitor"); q.txnWaitTimeoutInMSec = 15000; if (DWORD e = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &q, &m_engine)) { m_engine = nullptr; return text(e); }
        FWPM_SUBLAYER0 l{}; l.subLayerKey = own(kLayer); l.displayData.name = const_cast<wchar_t *>(L"NetMonitor Bedrohungsschutz"); l.weight = 0xFFFE; if (DWORD e = FwpmSubLayerAdd0(m_engine, &l, nullptr)) { FwpmEngineClose0(m_engine); m_engine = nullptr; return text(e); } }
    DWORD err = FwpmTransactionBegin0(m_engine, 0); const bool open = !err; std::vector<quint64> ids; QHash<quint64, int> dirs; if (open) for (quint64 id : m_ids) if (DWORD e = FwpmFilterDeleteById0(m_engine, id); e && e != DWORD(FWP_E_FILTER_NOT_FOUND)) err = e;
    const GUID layers[2][2] = {{FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6}, {FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6}};
    for (int d : {Out, In}) for (bool six : {false, true}) { const auto &r = d == Out ? p.out : p.in; const auto &v = six ? r.v6 : r.v4; for (size_t from = 0; from < v.size() && !err; from += RangeSet::Most) { RangeSet c(v, from, six); FWPM_FILTER0 f{}; f.displayData.name = const_cast<wchar_t *>(L"NetMonitor-Bedrohungsschutz"); f.layerKey = layers[d == In][six]; f.subLayerKey = own(kLayer); f.weight.type = FWP_UINT8; f.weight.uint8 = 5; f.action.type = FWP_ACTION_BLOCK; f.numFilterConditions = UINT32(c.c.size()); f.filterCondition = c.c.data(); UINT64 id = 0; if (DWORD e = FwpmFilterAdd0(m_engine, &f, nullptr, &id)) err = e; else { ids.push_back(id); dirs[id] = d; } } }
    if (!err) { auto all = m_told; all.insert(dirs); if (announce) announce(all); err = FwpmTransactionCommit0(m_engine); } // vor dem Übernehmen bekannt machen; die vorigen bleiben gültig, weil Meldungen nachkommen können
    if (!err) { m_ids = std::move(ids); m_told = std::move(dirs); return {}; } if (open) FwpmTransactionAbort0(m_engine);
    if (p.empty() && !FwpmEngineClose0(m_engine)) { m_engine = nullptr; m_ids.clear(); return {}; } return text(err); // mit der Sitzung entfernt Windows auch ihre Filter
}
}
