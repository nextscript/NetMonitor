#include "history.h"
#include <QDateTime>
#include <QJsonDocument>
#include <QSqlError>
#include <QSqlQuery>
#include <QVariant>
#include <QUuid>

static qint64 dayOf(qint64 t) { const QDate d = QDateTime::fromSecsSinceEpoch(t).date(); return d.year() * 10000 + d.month() * 100 + d.day(); }
bool History::open(const QString &file)
{
    close(); m_name = QUuid::createUuid().toString(); m_db = QSqlDatabase::addDatabase("QSQLITE", m_name); m_db.setDatabaseName(file); if (!m_db.open()) { m_error = m_db.lastError().text(); return false; }
    QSqlQuery q(m_db); for (const char *s : {"PRAGMA journal_mode=WAL", "PRAGMA synchronous=NORMAL", "CREATE TABLE IF NOT EXISTS minute(t INTEGER PRIMARY KEY, down REAL, up REAL, ping REAL, jitter REAL, loss REAL)", "CREATE TABLE IF NOT EXISTS usage(day INTEGER, name TEXT, down REAL, up REAL, PRIMARY KEY(day, name)) WITHOUT ROWID", "CREATE TABLE IF NOT EXISTS outage(start INTEGER PRIMARY KEY, end INTEGER, router INTEGER)", "CREATE TABLE IF NOT EXISTS test(t INTEGER PRIMARY KEY, down REAL, up REAL, ping REAL, added REAL)", "CREATE TABLE IF NOT EXISTS stability(start INTEGER PRIMARY KEY, id TEXT, settings TEXT)", "CREATE TABLE IF NOT EXISTS probe(start INTEGER, target INTEGER, seq INTEGER, t INTEGER, segment INTEGER, status INTEGER, ms REAL, phase INTEGER, down REAL, up REAL, code INTEGER, first INTEGER, PRIMARY KEY(start, target, seq)) WITHOUT ROWID"}) if (!q.exec(s)) { m_error = q.lastError().text(); q.finish(); m_db.close(); return false; }
    return true;
}
void History::close() { if (m_name.isEmpty()) return; m_db.close(); m_db = {}; QSqlDatabase::removeDatabase(m_name); m_name.clear(); }
bool History::addMinute(const Point &p)
{
    if (!ok()) return false; const auto n = [](double v) { return v < 0 ? QVariant() : QVariant(v); };
    QSqlQuery q(m_db); q.prepare("INSERT INTO minute VALUES(?,?,?,?,?,?) ON CONFLICT(t) DO UPDATE SET down=down+excluded.down, up=up+excluded.up, ping=coalesce(excluded.ping,ping), jitter=coalesce(excluded.jitter,jitter), loss=coalesce(excluded.loss,loss)");
    q.addBindValue(p.t / 60 * 60); q.addBindValue(p.down); q.addBindValue(p.up); q.addBindValue(n(p.ping)); q.addBindValue(n(p.jitter)); q.addBindValue(n(p.loss)); return q.exec();
}
bool History::addUsage(qint64 t, const std::vector<Program> &l)
{
    if (!ok() || !m_db.transaction()) return false; QSqlQuery q(m_db); q.prepare("INSERT INTO usage VALUES(?,?,?,?) ON CONFLICT(day,name) DO UPDATE SET down=down+excluded.down, up=up+excluded.up");
    for (const auto &p : l) { q.bindValue(0, dayOf(t)); q.bindValue(1, p.name); q.bindValue(2, p.down); q.bindValue(3, p.up); if (!q.exec()) { m_db.rollback(); return false; } } return m_db.commit();
}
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
bool History::addOutage(const Outage &o) { if (!ok()) return false; QSqlQuery q(m_db); q.prepare("INSERT OR REPLACE INTO outage VALUES(?,?,?)"); q.addBindValue(o.start); q.addBindValue(o.end); q.addBindValue(o.router); return q.exec(); }
std::vector<History::Outage> History::outages(int n) const { std::vector<Outage> r; if (!ok()) return r; QSqlQuery q(m_db); q.prepare("SELECT start,end,router FROM outage ORDER BY start DESC LIMIT ?"); q.addBindValue(n); q.exec(); while (q.next()) r.push_back({q.value(0).toLongLong(), q.value(1).toLongLong(), q.value(2).toBool()}); return r; }
bool History::addTest(const Test &t) { if (!ok()) return false; QSqlQuery q(m_db); q.prepare("INSERT OR REPLACE INTO test VALUES(?,?,?,?,?)"); q.addBindValue(t.t); q.addBindValue(t.down); q.addBindValue(t.up); q.addBindValue(t.ping); q.addBindValue(t.added); return q.exec(); }
std::vector<History::Test> History::tests(int n) const { std::vector<Test> r; if (!ok()) return r; QSqlQuery q(m_db); q.prepare("SELECT t,down,up,ping,added FROM test ORDER BY t DESC LIMIT ?"); q.addBindValue(n); q.exec(); while (q.next()) r.push_back({q.value(0).toLongLong(), q.value(1).toDouble(), q.value(2).toDouble(), q.value(3).toDouble(), q.value(4).toDouble()}); return r; }
bool History::addSession(qint64 start, const QString &id, const QJsonObject &s) { if (!ok()) return false; QSqlQuery q(m_db); q.prepare("INSERT OR REPLACE INTO stability VALUES(?,?,?)"); q.addBindValue(start); q.addBindValue(id); q.addBindValue(QString::fromUtf8(QJsonDocument(s).toJson(QJsonDocument::Compact))); if (q.exec()) return true; m_error = q.lastError().text(); return false; }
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
void History::prune(qint64 now) { if (!ok()) return; QSqlQuery q(m_db); q.prepare("DELETE FROM minute WHERE t<?"); q.addBindValue(now - 400LL * 86400); q.exec(); q.prepare("DELETE FROM usage WHERE day<?"); q.addBindValue(dayOf(now - 400LL * 86400)); q.exec(); for (const char *t : {"probe", "stability"}) { q.prepare(QString("DELETE FROM %1 WHERE start<?").arg(t)); q.addBindValue((now - 30LL * 86400) * 1000); q.exec(); } } // Einzelmessungen 30 Tage
bool History::clear() { QSqlQuery q(m_db); return q.exec("DELETE FROM minute") && q.exec("DELETE FROM usage") && q.exec("DELETE FROM outage") && q.exec("DELETE FROM test") && q.exec("DELETE FROM probe") && q.exec("DELETE FROM stability"); }
