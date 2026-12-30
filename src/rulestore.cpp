#include "rulestore.h"
#include "store.h"
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <algorithm>

namespace rulestore {
static QString tr(const char *s) { return QCoreApplication::translate("QObject", s); }
static constexpr const char *kFormat = "netmonitor-firewall";
QJsonObject wrap(const QJsonObject &f) { return {{"format", kFormat}, {"version", 1}, {"saved", QDateTime::currentDateTimeUtc().toString(Qt::ISODate)}, {"firewall", f}}; }
bool write(const QString &file, const QJsonObject &f, QString *e) { return store::write(file, store::Rules, QCborMap::fromJsonObject(wrap(f)), e); }
bool read(const QString &file, QJsonObject *out, QString *e)
{
    const auto fail = [&](const QString &t) { if (e) *e = t; return false; }; QFile f(file); if (!f.open(QIODevice::ReadOnly)) return fail(f.errorString()); if (f.size() > 8 << 20) return fail(tr("Die Datei ist zu groß.")); QCborMap m; QString why; if (!store::unpack(f.readAll(), store::Rules, &m, &why)) return fail(why); // fremde Dateien bleiben unangetastet
    const auto o = m.toJsonObject(); if (o["format"].toString() != kFormat || !o["firewall"].isObject()) return fail(tr("Das ist keine Regelsicherung von NetMonitor.")); if (o["version"].toInt() > 1) return fail(tr("Diese Sicherung stammt aus einer neueren Version von NetMonitor.")); *out = o["firewall"].toObject(); return true;
}
static qint64 stamp(const QString &file) { const auto t = QDateTime::fromString(store::stem(file), "yyyyMMdd-HHmmss-zzz"); return t.isValid() ? t.toMSecsSinceEpoch() : -1; }
static QStringList files(const QString &dir) { QStringList r; for (const auto &n : QDir(dir).entryList({"*" + store::Ext}, QDir::Files)) if (stamp(n) >= 0) r << QDir(dir).filePath(n); std::sort(r.begin(), r.end(), [](const QString &a, const QString &b) { const qint64 x = stamp(a), y = stamp(b); return x != y ? x > y : a > b; }); return r; }
bool snapshot(const QString &dir, const QJsonObject &f, qint64 now)
{
    auto l = files(dir); QJsonObject last; if (!l.isEmpty() && read(l[0], &last, nullptr) && last == f) return false; if (!QDir().mkpath(dir) || !write(QDir(dir).filePath(QDateTime::fromMSecsSinceEpoch(now).toString("yyyyMMdd-HHmmss-zzz") + store::Ext), f, nullptr)) return false;
    l = files(dir); while (l.size() > Keep) QFile::remove(l.takeLast()); return true; // nur eigene, am Namen erkennbare Dateien
}
std::vector<Version> versions(const QString &dir) { std::vector<Version> r; for (const auto &p : files(dir)) { QJsonObject o; if (!read(p, &o, nullptr)) continue; r.push_back({p, stamp(p), int(o["rules"].toArray().size()), int(o["allowedOut"].toArray().size())}); } return r; }
}
