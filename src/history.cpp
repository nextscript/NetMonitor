#include "history.h"
#include "packet.h"
#include <bit>
#include <QCborMap>
#include <QDateTime>
#include <QJsonDocument>
#include <QSqlError>
#include <QSqlQuery>
#include <QVariant>
#include <QUuid>

static QByteArray blob(const QJsonObject &o) { return QCborValue(QCborMap::fromJsonObject(o)).toCbor(); }
/** Frühere Fassungen legten Einstellungen der Tests als Text ab: einmal umwandeln, geprüft und in einem Zug. */
static void upgrade(QSqlDatabase &db)
{
    for (const auto &[table, col] : {std::pair{"stability", "settings"}, std::pair{"stabilityinfo", "info"}}) {
        QSqlQuery q(db); std::vector<std::pair<qint64, QByteArray>> l; if (!q.exec(QString("SELECT start,%2 FROM %1 WHERE typeof(%2)='text'").arg(table, col))) continue; while (q.next()) { const auto d = QJsonDocument::fromJson(q.value(1).toString().toUtf8()); const QByteArray b = blob(d.object()); if (d.isObject() && QCborValue::fromCbor(b).toMap().toJsonObject() == d.object()) l.emplace_back(q.value(0).toLongLong(), b); } q.finish(); if (l.empty() || !db.transaction()) continue;
        bool ok = true; for (const auto &[start, b] : l) { QSqlQuery w(db); w.prepare(QString("UPDATE %1 SET %2=? WHERE start=?").arg(table, col)); w.addBindValue(b); w.addBindValue(start); ok = ok && w.exec(); } if (!ok || !db.commit()) db.rollback(); }
}
static qint64 dayOf(qint64 t) { const QDate d = QDateTime::fromSecsSinceEpoch(t).date(); return d.year() * 10000 + d.month() * 100 + d.day(); }
bool History::open(const QString &file) { close(); m_file = file; return connect(); }
bool History::connect()
{
    disconnect(); m_name = QUuid::createUuid().toString(); m_db = QSqlDatabase::addDatabase("QSQLITE", m_name); m_db.setDatabaseName(m_file); m_db.setConnectOptions("QSQLITE_BUSY_TIMEOUT=1000"); if (!m_db.open()) { m_error = m_db.lastError().text(); return false; }
    QSqlQuery q(m_db); for (const char *s : {"PRAGMA journal_mode=WAL", "PRAGMA synchronous=NORMAL", "CREATE TABLE IF NOT EXISTS minute(t INTEGER PRIMARY KEY, down REAL, up REAL, ping REAL, jitter REAL, loss REAL)", "CREATE TABLE IF NOT EXISTS usage(day INTEGER, name TEXT, down REAL, up REAL, PRIMARY KEY(day, name)) WITHOUT ROWID", "CREATE TABLE IF NOT EXISTS contact(day INTEGER, name TEXT, service TEXT, org TEXT, country TEXT, asn INTEGER, hours INTEGER, down REAL, up REAL, PRIMARY KEY(day, name, service)) WITHOUT ROWID", "CREATE TABLE IF NOT EXISTS outage(start INTEGER PRIMARY KEY, end INTEGER, router INTEGER)", "CREATE TABLE IF NOT EXISTS test(t INTEGER PRIMARY KEY, down REAL, up REAL, ping REAL, added REAL)", "CREATE TABLE IF NOT EXISTS stability(start INTEGER PRIMARY KEY, id TEXT, settings TEXT)", "CREATE TABLE IF NOT EXISTS stabilityinfo(start INTEGER PRIMARY KEY, info TEXT)", "CREATE TABLE IF NOT EXISTS probe(start INTEGER, target INTEGER, seq INTEGER, t INTEGER, segment INTEGER, status INTEGER, ms REAL, phase INTEGER, down REAL, up REAL, code INTEGER, first INTEGER, PRIMARY KEY(start, target, seq)) WITHOUT ROWID"}) if (!q.exec(s)) { m_error = q.lastError().text(); q.finish(); m_db.close(); return false; }
    upgrade(m_db); return true;
}
void History::close() { flush(); m_pending.clear(); m_file.clear(); disconnect(); }
bool History::failed(const QSqlQuery &q) { m_error = q.lastError().text(); return false; }
bool History::flush()
{
    if (m_pending.empty()) return true; m_tried.start(); if (m_file.isEmpty() || (!ok() && !connect())) return false;
    while (!m_pending.empty()) { if (!m_pending.front()()) return false; m_pending.pop_front(); } return true;
}
bool History::put(Write w)
{
    if (m_file.isEmpty()) return false; if (m_pending.empty() && ok() && w()) return true;
    const bool first = m_pending.empty(); m_pending.push_back(std::move(w)); if (m_pending.size() > MaxPending) m_pending.pop_front();
    if (first && ok()) { m_tried.start(); return false; } // gerade erst misslungen
    return m_tried.isValid() && m_tried.elapsed() < 10000 ? false : flush(); // nicht bei jedem Eintrag erneut auf eine gesperrte Datei warten
}
void History::disconnect() { if (m_name.isEmpty()) return; m_db.close(); m_db = {}; QSqlDatabase::removeDatabase(m_name); m_name.clear(); }
bool History::addMinute(const Point &p) { return put([this, p] { return writeMinute(p); }); }
bool History::writeMinute(const Point &p)
{
    const auto n = [](double v) { return v < 0 ? QVariant() : QVariant(v); };
    QSqlQuery q(m_db); q.prepare("INSERT INTO minute VALUES(?,?,?,?,?,?) ON CONFLICT(t) DO UPDATE SET down=down+excluded.down, up=up+excluded.up, ping=coalesce(excluded.ping,ping), jitter=coalesce(excluded.jitter,jitter), loss=coalesce(excluded.loss,loss)");
    q.addBindValue(p.t / 60 * 60); q.addBindValue(p.down); q.addBindValue(p.up); q.addBindValue(n(p.ping)); q.addBindValue(n(p.jitter)); q.addBindValue(n(p.loss)); return q.exec() || failed(q);
}
bool History::addUsage(qint64 t, const std::vector<Program> &l) { return put([this, t, l] { return writeUsage(t, l); }); }
bool History::writeUsage(qint64 t, const std::vector<Program> &l)
{
    if (!m_db.transaction()) { m_error = m_db.lastError().text(); return false; } QSqlQuery q(m_db); q.prepare("INSERT INTO usage VALUES(?,?,?,?) ON CONFLICT(day,name) DO UPDATE SET down=down+excluded.down, up=up+excluded.up");
    for (const auto &p : l) { q.bindValue(0, dayOf(t)); q.bindValue(1, p.name); q.bindValue(2, p.down); q.bindValue(3, p.up); if (!q.exec()) { failed(q); m_db.rollback(); return false; } }
    if (m_db.commit()) return true; m_error = m_db.lastError().text(); m_db.rollback(); return false; // sonst zählte die Wiederholung doppelt
}
QString History::site(const QString &host)
{
    for (const char *s : {"events.data.microsoft.com", "telemetry.mozilla.org", "unityads.unity3d.com"}) if (host.endsWith(s, Qt::CaseInsensitive)) return s; // reine Mess- und Werbedienste unter einer sonst harmlosen Domain
    if (!Ip::parse(host).isNull()) return host; const auto p = host.toLower().split('.', Qt::SkipEmptyParts); if (p.size() < 3) return p.join('.'); static const QSet<QString> second{"co", "com", "net", "org", "gov", "gob", "ac", "edu", "or", "ne", "go", "gv", "mil"}; return p.mid(p.size() - (p.last().size() == 2 && second.contains(p[p.size() - 2]) ? 3 : 2)).join('.');
}
History::Contact::Habit History::Contact::habit() const { if (observed < 3) return perDay >= 6 ? Regular : New; if (days >= observed * .8) return Daily; return days >= 3 && days >= observed * .4 ? Regular : Rare; }
bool History::addContacts(qint64 t, const std::vector<Contact> &l) { return put([this, t, l] { return writeContacts(t, l); }); }
bool History::writeContacts(qint64 t, const std::vector<Contact> &l)
{
    if (!m_db.transaction()) { m_error = m_db.lastError().text(); return false; } QSqlQuery q(m_db); q.prepare("INSERT INTO contact VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(day,name,service) DO UPDATE SET org=excluded.org, country=excluded.country, asn=excluded.asn, hours=hours|excluded.hours, down=down+excluded.down, up=up+excluded.up"); const int hour = QDateTime::fromSecsSinceEpoch(t).time().hour();
    for (const auto &c : l) { int i = 0; for (const QVariant &v : {QVariant(dayOf(t)), QVariant(c.name), QVariant(c.service), QVariant(c.org), QVariant(c.country), QVariant(c.asn), QVariant(1 << hour), QVariant(c.down), QVariant(c.up)}) q.bindValue(i++, v); if (!q.exec()) { failed(q); m_db.rollback(); return false; } } if (m_db.commit()) return true; m_error = m_db.lastError().text(); m_db.rollback(); return false;
}
std::vector<History::Contact> History::contacts(qint64 from) const
{
    std::vector<Contact> r; if (!ok()) return r; QHash<QString, size_t> at; QHash<QString, QSet<qint64>> days; QHash<QString, int> hours; QSqlQuery q(m_db); q.setForwardOnly(true); q.prepare("SELECT day,name,service,org,country,asn,hours,down,up FROM contact WHERE day>=? ORDER BY day"); q.addBindValue(dayOf(from)); q.exec();
    while (q.next()) { const qint64 day = q.value(0).toLongLong(); const QString n = q.value(1).toString(), s = q.value(2).toString(), key = n + '\n' + s; days[n].insert(day); if (!at.contains(key)) { at[key] = r.size(); Contact c; c.name = n; c.service = s; c.first = day; r.push_back(c); } auto &c = r[at[key]]; c.org = q.value(3).toString(); c.country = q.value(4).toString(); c.asn = q.value(5).toUInt(); const quint32 h = q.value(6).toUInt(); c.hours |= h; hours[key] += int(std::popcount(h)); c.down += q.value(7).toDouble(); c.up += q.value(8).toDouble(); ++c.days; c.last = day; }
    for (auto &c : r) { c.observed = int(days[c.name].size()); c.perDay = (hours[c.name + '\n' + c.service] + c.days / 2) / c.days; } return r;
}
bool History::clearContacts() { QSqlQuery q(m_db); return q.exec("DELETE FROM contact") || failed(q); }
std::vector<History::Point> History::points(qint64 from, qint64 to, int bins) const
{
    std::vector<Point> r(static_cast<size_t>(bins)); const double w = double(to - from) / bins; for (int i = 0; i < bins; ++i) r[size_t(i)].t = from + qint64(i * w); if (!ok()) return r;
    QSqlQuery q(m_db); q.setForwardOnly(true); q.prepare("SELECT cast((t-?)/? AS INTEGER) b, sum(down), sum(up), avg(ping), avg(jitter), avg(loss) FROM minute WHERE t>=? AND t<? GROUP BY b"); q.addBindValue(from); q.addBindValue(w); q.addBindValue(from); q.addBindValue(to); q.exec();
    const auto v = [&](int i) { return q.value(i).isNull() ? -1. : q.value(i).toDouble(); };
    while (q.next()) { const int b = q.value(0).toInt(); if (b < 0 || b >= bins) continue; auto &p = r[size_t(b)]; p.down = q.value(1).toDouble(); p.up = q.value(2).toDouble(); p.ping = v(3); p.jitter = v(4); p.loss = v(5); } return r;
}
std::vector<History::Program> History::programs(qint64 from, qint64 to, int limit) const
{
    std::vector<Program> r; if (!ok()) return r; QSqlQuery q(m_db); q.prepare("SELECT name, sum(down), sum(up) FROM usage WHERE day>=? AND day<=? GROUP BY name ORDER BY sum(down)+sum(up) DESC LIMIT ?"); q.addBindValue(dayOf(from)); q.addBindValue(dayOf(to)); q.addBindValue(limit); q.exec();
    while (q.next()) r.push_back({q.value(0).toString(), q.value(1).toDouble(), q.value(2).toDouble()}); return r;
}
double History::used(const QString &name, qint64 from) const { if (!ok()) return 0; QSqlQuery q(m_db); q.prepare("SELECT sum(down+up) FROM usage WHERE day>=? AND name=? COLLATE NOCASE"); q.addBindValue(dayOf(from)); q.addBindValue(name); return q.exec() && q.next() ? q.value(0).toDouble() : 0; }
std::vector<History::Hour> History::hours(qint64 from, qint64 to) const
{
    std::vector<Hour> r(168); if (!ok()) return r; QSqlQuery q(m_db); q.setForwardOnly(true); double usual = 0; q.prepare("SELECT ping FROM minute WHERE t>=? AND t<? AND ping IS NOT NULL ORDER BY ping LIMIT 1 OFFSET (SELECT count(ping)/2 FROM minute WHERE t>=? AND t<?)"); for (int i = 0; i < 2; ++i) { q.addBindValue(from); q.addBindValue(to); } if (q.exec() && q.next()) usual = q.value(0).toDouble(); q.finish();
    q.prepare("SELECT (cast(strftime('%w',t,'unixepoch','localtime') AS INTEGER)+6)%7*24+cast(strftime('%H',t,'unixepoch','localtime') AS INTEGER) h, count(*), sum(loss>=2 OR coalesce(ping,0)>?), avg(ping), avg(jitter), avg(loss) FROM minute WHERE t>=? AND t<? AND loss IS NOT NULL GROUP BY h"); q.addBindValue(usual * 2 + 20); q.addBindValue(from); q.addBindValue(to); q.exec();
    while (q.next()) if (const int h = q.value(0).toInt(); h >= 0 && h < 168) r[size_t(h)] = {q.value(1).toInt(), q.value(2).toInt(), q.value(3).toDouble(), q.value(4).toDouble(), q.value(5).toDouble()}; return r;
}
bool History::addOutage(const Outage &o) { return put([this, o] { QSqlQuery q(m_db); q.prepare("INSERT OR REPLACE INTO outage VALUES(?,?,?)"); q.addBindValue(o.start); q.addBindValue(o.end); q.addBindValue(o.router); return q.exec() || failed(q); }); }
std::vector<History::Outage> History::outages(int n) const { std::vector<Outage> r; if (!ok()) return r; QSqlQuery q(m_db); q.prepare("SELECT start,end,router FROM outage ORDER BY start DESC LIMIT ?"); q.addBindValue(n); q.exec(); while (q.next()) r.push_back({q.value(0).toLongLong(), q.value(1).toLongLong(), q.value(2).toBool()}); return r; }
bool History::addTest(const Test &t) { return put([this, t] { QSqlQuery q(m_db); q.prepare("INSERT OR REPLACE INTO test VALUES(?,?,?,?,?)"); q.addBindValue(t.t); q.addBindValue(t.down); q.addBindValue(t.up); q.addBindValue(t.ping); q.addBindValue(t.added); return q.exec() || failed(q); }); }
std::vector<History::Test> History::tests(int n) const { std::vector<Test> r; if (!ok()) return r; QSqlQuery q(m_db); q.prepare("SELECT t,down,up,ping,added FROM test ORDER BY t DESC LIMIT ?"); q.addBindValue(n); q.exec(); while (q.next()) r.push_back({q.value(0).toLongLong(), q.value(1).toDouble(), q.value(2).toDouble(), q.value(3).toDouble(), q.value(4).toDouble()}); return r; }
bool History::addSession(qint64 start, const QString &id, const QJsonObject &s) { if (!ok()) return false; QSqlQuery q(m_db); q.prepare("INSERT OR REPLACE INTO stability VALUES(?,?,?)"); q.addBindValue(start); q.addBindValue(id); q.addBindValue(blob(s)); if (q.exec()) return true; m_error = q.lastError().text(); return false; }
bool History::addSessionInfo(qint64 start, const QJsonObject &o) { if (!ok()) return false; return put([this, start, o] { QSqlQuery q(m_db); q.prepare("INSERT OR REPLACE INTO stabilityinfo VALUES(?,?)"); q.addBindValue(start); q.addBindValue(blob(o)); return q.exec() || failed(q); }); }
QJsonObject History::sessionInfo(qint64 start) const { if (!ok()) return {}; QSqlQuery q(m_db); q.prepare("SELECT info FROM stabilityinfo WHERE start=?"); q.addBindValue(start); return q.exec() && q.next() ? QCborValue::fromCbor(q.value(0).toByteArray()).toMap().toJsonObject() : QJsonObject(); }
bool History::addProbes(qint64 start, const std::vector<stab::Row> &rows)
{
    if (!ok()) return false; if (!m_db.transaction()) { m_error = m_db.lastError().text(); return false; } QSqlQuery q(m_db); q.prepare("INSERT OR REPLACE INTO probe VALUES(?,?,?,?,?,?,?,?,?,?,?,?)"); const auto n = [](double v) { return v < 0 ? QVariant() : QVariant(v); };
    for (const auto &[i, p] : rows) { int c = 0; for (const QVariant &v : {QVariant(start), QVariant(i), QVariant(p.seq), QVariant(p.t), QVariant(p.segment), QVariant(int(p.status)), n(p.ms), QVariant(int(p.phase)), n(p.down), n(p.up), QVariant(p.code), QVariant(p.first)}) q.bindValue(c++, v); if (!q.exec()) { m_error = q.lastError().text(); m_db.rollback(); return false; } }
    if (m_db.commit()) return true; m_error = m_db.lastError().text(); m_db.rollback(); return false;
}
std::vector<stab::Row> History::probes(qint64 start) const
{
    std::vector<stab::Row> r; if (!ok()) return r; QSqlQuery q(m_db); q.setForwardOnly(true); q.prepare("SELECT target,seq,t,segment,status,ms,phase,down,up,code,first FROM probe WHERE start=? ORDER BY t,target"); q.addBindValue(start); q.exec(); const auto v = [&](int i) { return q.value(i).isNull() ? -1. : q.value(i).toDouble(); };
    while (q.next()) { stab::Probe p; p.seq = q.value(1).toUInt(); p.t = q.value(2).toLongLong(); p.segment = q.value(3).toInt(); p.status = stab::Status(q.value(4).toInt()); p.ms = v(5); p.phase = stab::Phase(q.value(6).toInt()); p.down = v(7); p.up = v(8); p.code = q.value(9).toInt(); p.first = q.value(10).toBool(); r.push_back({q.value(0).toInt(), p}); } return r;
}
void History::prune(qint64 now) { if (!ok()) return; QSqlQuery q(m_db); q.prepare("DELETE FROM minute WHERE t<?"); q.addBindValue(now - 400LL * 86400); q.exec(); q.prepare("DELETE FROM usage WHERE day<?"); q.addBindValue(dayOf(now - 400LL * 86400)); q.exec(); q.prepare("DELETE FROM contact WHERE day<?"); q.addBindValue(dayOf(now - 90LL * 86400)); q.exec(); for (const char *t : {"probe", "stability", "stabilityinfo"}) { q.prepare(QString("DELETE FROM %1 WHERE start<?").arg(t)); q.addBindValue((now - 30LL * 86400) * 1000); q.exec(); } } // Einzelmessungen 30 Tage
bool History::clear() { m_pending.clear(); QSqlQuery q(m_db); return q.exec("DELETE FROM minute") && q.exec("DELETE FROM usage") && q.exec("DELETE FROM contact") && q.exec("DELETE FROM outage") && q.exec("DELETE FROM test") && q.exec("DELETE FROM probe") && q.exec("DELETE FROM stability") && q.exec("DELETE FROM stabilityinfo"); }
