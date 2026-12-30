#include "migrate.h"
#include "config.h"
#include "rulestore.h"
#include "store.h"
#include "threatfeed.h"
#include <QCborArray>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLockFile>
#include <QRegularExpression>

namespace migrate {
static QString tr(const char *s) { return QCoreApplication::translate("QObject", s); }
static QString journal(const QString &dir) { return dir + "/migration" + store::Ext; }
QString archive(const QString &dir) { return dir + "-Altbestand"; }
/** Nur bekannte Dateien, nie ein ganzer Ordner. */
static QStringList known(const QString &dir)
{
    QStringList r; for (const char *n : {"config.json", "home.json", "adblock.json"}) if (QFile::exists(dir + '/' + n)) r << n; static const QRegularExpression rule(R"(^\d{8}-\d{6}-\d{3}\.json$)"), list(R"(^ipv[46]-\d+\.json$)");
    for (const auto &n : QDir(dir + "/rules").entryList(QDir::Files, QDir::Name)) if (rule.match(n).hasMatch()) r << "rules/" + n; for (const auto &n : QDir(dir + "/threat").entryList(QDir::Files, QDir::Name)) if (list.match(n).hasMatch()) r << "threat/" + n; if (QFile::exists(dir + "/threat/state.json")) r << "threat/state.json"; return r; // der Zeiger auf die Listen zuletzt
}
struct Item { QString from, to; store::Kind kind; QCborMap data; QByteArray sum; qint64 size = 0; QString result; };
static bool load(const QString &dir, Item *x, QString *why) // alte Datei in das neue Modell
{
    QFile f(dir + '/' + x->from); if (!f.open(QIODevice::ReadOnly)) { *why = f.errorString(); return false; } const QByteArray b = f.readAll(); x->size = b.size(); x->sum = QCryptographicHash::hash(b, QCryptographicHash::Sha256); x->result = "broken";
    if (x->from.startsWith("threat/ipv")) { QString e; if (threat::parse(b, x->from.contains("ipv6"), &e, &x->data)) x->result = "ok"; else *why = e; return true; }
    QJsonParseError e; const auto d = QJsonDocument::fromJson(b, &e); if (e.error || !d.isObject()) { *why = tr("kein gültiges JSON"); return true; } const auto o = d.object();
    if (x->from == "adblock.json") { x->result = "archived"; return true; } // nur eine Lesekopie; der maßgebliche Stand liegt beim DNS-Dienst
    if (x->from == "config.json") x->data = Config::pack(o); else if (x->from == "threat/state.json") { auto s = o; for (const char *k : {"ipv4", "ipv6"}) if (auto v = s[QLatin1String(k)].toObject(); !v.isEmpty()) { if (const QString n = v.value("file").toString(); n.endsWith(".json")) v["file"] = n.chopped(5) + store::Ext; s[QLatin1String(k)] = v; } x->data = QCborMap::fromJsonObject(s); } else x->data = QCborMap::fromJsonObject(o);
    if (x->from.startsWith("rules/") && (o["format"].toString() != "netmonitor-firewall" || !o["firewall"].isObject())) { *why = tr("Das ist keine Regelsicherung von NetMonitor."); return true; } if (x->from == "config.json" && Config::unpack(x->data) != o) { *why = tr("Ein Feld lässt sich nicht verlustfrei übernehmen."); return true; } if (x->from == "home.json" && x->data.toJsonObject() != o) { *why = tr("Ein Feld lässt sich nicht verlustfrei übernehmen."); return true; } x->result = "ok"; return true;
}
static bool verify(const QString &file, const Item &x) // über die Leser, die auch das Programm benutzt
{
    QCborMap b; if (store::read(file, x.kind, &b) != store::Ok || b != x.data) return false; QString e; QJsonObject o;
    if (x.from.startsWith("rules/")) return rulestore::read(file, &o, &e) && o == x.data[QStringLiteral("firewall")].toMap().toJsonObject(); if (x.from.startsWith("threat/ipv")) return bool(threat::load(b, x.from.contains("ipv6"), &e)); return true;
}
static QCborMap book(const QString &state, int starts, const std::vector<Item> &l, const QString &dir)
{
    QCborArray a; for (const auto &x : l) a << QCborMap{{QStringLiteral("from"), x.from}, {QStringLiteral("to"), x.to}, {QStringLiteral("size"), x.size}, {QStringLiteral("packed"), x.to.isEmpty() ? 0 : QFile(dir + '/' + x.to).size()}, {QStringLiteral("sha256"), x.sum}, {QStringLiteral("result"), x.result}};
    return {{QStringLiteral("state"), state}, {QStringLiteral("at"), QDateTime::currentMSecsSinceEpoch()}, {QStringLiteral("starts"), starts}, {QStringLiteral("files"), a}};
}
static bool tidy(const QString &dir, const QCborArray &files, QString *why) // die Originale aus dem Datenordner in den Altbestand
{
    for (const auto &v : files) { const QString n = v.toMap()[QStringLiteral("from")].toString(), from = dir + '/' + n; QString to = archive(dir) + '/' + n; if (!QFile::exists(from)) continue; QDir().mkpath(QFileInfo(to).path()); if (QFile::exists(to)) to += '.' + QString::number(QDateTime::currentMSecsSinceEpoch()); QFile f(from); if (!f.rename(to)) { *why = n + ": " + f.errorString(); return false; } } return true;
}
static bool readable(const QString &dir) // nach dem Neustart: Sind die neuen Stände brauchbar?
{
    QCborMap m; for (const auto &[n, k] : {std::pair{"config", store::Config}, std::pair{"home", store::Home}, std::pair{"threat/state", store::ThreatState}}) if (store::read(dir + '/' + QLatin1String(n) + store::Ext, k, &m) >= store::Broken) return false; return true;
}
Result run(const QString &dir)
{
    Result r; QDir().mkpath(dir); QLockFile lock(dir + "/migration.lock"); lock.setStaleLockTime(0); if (!lock.tryLock(10000)) { r.problems << tr("Der Datenordner ist gerade gesperrt."); }
    QCborMap j; QString why; const bool have = store::read(journal(dir), store::Journal, &j) <= store::Previous; QString state = have ? j[QStringLiteral("state")].toString() : "write"; auto files = j[QStringLiteral("files")].toArray();
    if (state == "done") { r.done = true; if (!j[QStringLiteral("starts")].toInteger() && readable(dir)) { j[QStringLiteral("starts")] = 1; store::write(journal(dir), store::Journal, j); } return r; }
    if (state == "write") {
        const auto names = known(dir); if (names.isEmpty()) { r.done = store::write(journal(dir), store::Journal, book("done", 1, {}, dir)); return r; } r.ran = true; r.files = int(names.size()); std::vector<Item> l; bool ok = lock.isLocked();
        for (const auto &n : names) { const QString base = n.chopped(5); Item x{n, n == "adblock.json" ? QString() : base + store::Ext, n == "config.json" ? store::Config : n == "home.json" ? store::Home : n == "threat/state.json" ? store::ThreatState : n.startsWith("threat/") ? store::ThreatList : store::Rules, {}, {}, 0, {}}; why.clear(); if (!load(dir, &x, &why)) ok = false; if (!why.isEmpty()) r.problems << n + ": " + why; if (n == "config.json" && x.result == "broken") r.configLost = true; l.push_back(std::move(x)); }
        if (ok) ok = store::write(journal(dir), store::Journal, book("write", 0, {}, dir), &why); if (!ok && !why.isEmpty()) r.problems << why;
        for (auto &x : l) { if (x.result != "ok") continue; const QString file = dir + '/' + x.to; QCborMap old; if (store::State s = QFile::exists(file) ? store::read(file, x.kind, &old, &why) : store::Missing; s <= store::Previous) { x.result = "kept"; continue; } else if (s == store::Broken) r.problems << x.to + ": " + why; // ein gültiger neuer Stand geht vor
            if (ok && !(store::write(file, x.kind, x.data, &why) && verify(file, x))) { ok = false; r.problems << x.to + ": " + (why.isEmpty() ? tr("Die Kontrolle nach dem Schreiben ist fehlgeschlagen.") : why); } if (!ok) store::pending(file, x.data); }
        if (!ok) return r; const auto b = book("move", 0, l, dir); if (!store::write(journal(dir), store::Journal, b, &why)) { r.problems << why; return r; } files = b[QStringLiteral("files")].toArray(); j = b; state = "move"; }
    if (state == "move") { r.ran = true; if (!tidy(dir, files, &why)) { r.problems << why; return r; } j[QStringLiteral("state")] = "done"; r.done = store::write(journal(dir), store::Journal, j, &why); if (!r.done) r.problems << why; } return r;
}
qint64 removable(const QString &dir)
{
    QCborMap j; if (!QDir(archive(dir)).exists() || store::read(journal(dir), store::Journal, &j) > store::Previous || j[QStringLiteral("state")].toString() != "done" || j[QStringLiteral("starts")].toInteger() < 1) return 0; qint64 n = 0; for (QDirIterator i(archive(dir), QDir::Files, QDirIterator::Subdirectories); i.hasNext();) { i.next(); n += i.fileInfo().size(); } return n;
}
bool clean(const QString &dir) { return !removable(dir) || QDir(archive(dir)).removeRecursively(); }
}
