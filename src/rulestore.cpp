#include "rulestore.h"
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSaveFile>

namespace rulestore {
static QString tr(const char *s) { return QCoreApplication::translate("QObject", s); }
static constexpr const char *kFormat = "netmonitor-firewall";
QJsonObject wrap(const QJsonObject &f) { return {{"format", kFormat}, {"version", 1}, {"saved", QDateTime::currentDateTimeUtc().toString(Qt::ISODate)}, {"firewall", f}}; }
bool write(const QString &file, const QJsonObject &f, QString *e) { QSaveFile s(file); if (s.open(QIODevice::WriteOnly) && s.write(QJsonDocument(wrap(f)).toJson()) > 0 && s.commit()) return true; if (e) *e = s.errorString(); return false; }
bool read(const QString &file, QJsonObject *out, QString *e)
{
    const auto fail = [&](const QString &t) { if (e) *e = t; return false; }; QFile f(file); if (!f.open(QIODevice::ReadOnly)) return fail(f.errorString()); if (f.size() > 8 << 20) return fail(tr("Die Datei ist zu groß."));
    const auto o = QJsonDocument::fromJson(f.readAll()).object(); if (o["format"].toString() != kFormat || !o["firewall"].isObject()) return fail(tr("Das ist keine Regelsicherung von NetMonitor.")); if (o["version"].toInt() > 1) return fail(tr("Diese Sicherung stammt aus einer neueren Version von NetMonitor.")); *out = o["firewall"].toObject(); return true;
}
static QStringList files(const QString &dir) { auto l = QDir(dir).entryList({"*.json"}, QDir::Files, QDir::Name); QStringList r; for (const auto &n : l) if (QDateTime::fromString(n.left(19), "yyyyMMdd-HHmmss-zzz").isValid()) r.prepend(QDir(dir).filePath(n)); return r; }
bool snapshot(const QString &dir, const QJsonObject &f, qint64 now)
{
    auto l = files(dir); QJsonObject last; if (!l.isEmpty() && read(l[0], &last, nullptr) && last == f) return false; if (!QDir().mkpath(dir) || !write(QDir(dir).filePath(QDateTime::fromMSecsSinceEpoch(now).toString("yyyyMMdd-HHmmss-zzz") + ".json"), f, nullptr)) return false;
    l = files(dir); while (l.size() > Keep) QFile::remove(l.takeLast()); return true; // nur eigene, am Namen erkennbare Dateien
}
std::vector<Version> versions(const QString &dir) { std::vector<Version> r; for (const auto &p : files(dir)) { QJsonObject o; if (!read(p, &o, nullptr)) continue; r.push_back({p, QDateTime::fromString(QFileInfo(p).fileName().left(19), "yyyyMMdd-HHmmss-zzz").toMSecsSinceEpoch(), int(o["rules"].toArray().size()), int(o["allowedOut"].toArray().size())}); } return r; }
}
