#include "adblock.h"
#include "listcatalog.h"
#include "migrate.h"
#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QHash>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QSet>
#include <QStandardPaths>
#include <QUrl>
#include <QUuid>
#include <functional>

namespace adblock {
static QString tr(const char *s) { return QCoreApplication::translate("QObject", s); }
static const char *const kNow[] = {"version", "on", "pauseUntil", "rules"}; // Zustand von jetzt, keine Einstellung; befristete Freigaben enden von selbst
QJsonObject pack(QJsonObject c)
{
    QJsonArray black, white; for (const auto &x : c.take("lists").toArray()) (x.toObject()["allow"].toBool() ? white : black) << x; auto l = c.take("own").toString().split('\n'); while (!l.isEmpty() && l.last().trimmed().isEmpty()) l.removeLast(); const int schema = c.take("schema").toInt(1); for (const char *k : kNow) c.remove(QLatin1String(k));
    return {{"kind", "netmonitor-adblock"}, {"schema", schema}, {"settings", c}, {"blacklist", black}, {"whitelist", white}, {"rules", QJsonArray::fromStringList(l)}};
}
QByteArray text(const QJsonObject &f) { return QJsonDocument(f).toJson(QJsonDocument::Indented); }
bool rightName(const QString &path) { return QFileInfo(path).fileName().compare("adblock.json", Qt::CaseInsensitive) == 0; }
bool managed(const QString &path)
{
    const auto clean = [](const QString &p) { const QString c = QFileInfo(p).canonicalFilePath(); return QDir::cleanPath(c.isEmpty() ? p : c).toLower() + '/'; }; const QString p = clean(path), data = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    for (const QString &d : {data, migrate::archive(data), qEnvironmentVariable("ProgramData", "C:/ProgramData") + "/NetMonitor", QCoreApplication::applicationDirPath()}) if (p.startsWith(clean(d))) return true; return false;
}
QString Import::place(const QString &p) const
{
    static const QRegularExpression at(R"(^lists\[(\d+)\](.*)$)"); if (const auto m = at.match(p); m.hasMatch()) { const int i = m.captured(1).toInt(); return i < where.size() ? where[i] + m.captured(2) : QString(); } return p.isEmpty() ? QString() : "settings." + p;
}

static QString syntax(QJsonParseError::ParseError e)
{
    switch (e) {
    case QJsonParseError::UnterminatedObject: return tr("Ein Objekt ist nicht richtig geschlossen. Fehlt eine } oder ein Komma?"); case QJsonParseError::MissingNameSeparator: return tr("Nach einem Feldnamen fehlt der Doppelpunkt."); case QJsonParseError::UnterminatedArray: return tr("Eine Liste ist nicht richtig geschlossen. Fehlt eine ] oder ein Komma?"); case QJsonParseError::MissingValueSeparator: return tr("Zwischen zwei Einträgen fehlt ein Komma.");
    case QJsonParseError::IllegalValue: return tr("Hier steht kein gültiger Wert. Vielleicht ist ein Komma zu viel."); case QJsonParseError::TerminationByNumber: case QJsonParseError::IllegalNumber: return tr("Diese Zahl ist ungültig."); case QJsonParseError::IllegalEscapeSequence: return tr("Nach einem \\ steht ein ungültiges Zeichen."); case QJsonParseError::IllegalUTF8String: return tr("Die Datei ist nicht als UTF-8 gespeichert.");
    case QJsonParseError::UnterminatedString: return tr("Ein Text ist nicht mit einem Anführungszeichen geschlossen."); case QJsonParseError::MissingObject: return tr("Hier fehlt ein Feldname. Vielleicht ist ein Komma zu viel."); case QJsonParseError::GarbageAtEnd: return tr("Nach dem Ende steht noch etwas."); default: return tr("Der Aufbau der Datei ist ungültig."); }
}
static QString kindOf(QJsonValue::Type t) { return t == QJsonValue::Bool ? tr("true oder false") : t == QJsonValue::Double ? tr("eine ganze Zahl") : t == QJsonValue::String ? tr("ein Text") : t == QJsonValue::Array ? tr("eine Liste") : tr("ein Objekt"); }

namespace { struct Bad { QString text; }; }
[[noreturn]] static void bad(const QString &path, const QString &why) { throw Bad{path + ": " + why}; }
static void want(const QJsonValue &v, QJsonValue::Type t, const QString &path) { if (v.type() != t || (t == QJsonValue::Double && double(v.toInteger(-1)) != v.toDouble())) bad(path, tr("Hier muss %1 stehen.").arg(kindOf(t))); }
static void only(const QJsonObject &o, const QStringList &known, const QString &path) { for (const auto &k : o.keys()) if (!known.contains(k)) bad(path.isEmpty() ? k : path + '.' + k, tr("Dieses Feld kennt NetMonitor nicht.")); }
static void need(const QJsonObject &o, const char *k, const QString &path) { if (!o.contains(QLatin1String(k))) bad(path + '.' + QLatin1String(k), tr("Dieses Feld fehlt.")); }
static void strings(const QJsonValue &v, const QString &path) { want(v, QJsonValue::Array, path); const auto a = v.toArray(); for (int i = 0; i < a.size(); ++i) want(a[i], QJsonValue::String, path + QStringLiteral("[%1]").arg(i)); }
static QString fresh() { return 'u' + QUuid::createUuid().toString(QUuid::Id128).left(16); }

/** Prüft ein Objekt gegen Feldnamen und Typen; „?“ am Ende: darf fehlen. */
static void shape(const QJsonObject &o, const QList<QPair<QString, QJsonValue::Type>> &f, const QString &path) { QStringList k; for (auto [n, t] : f) { const bool may = n.endsWith('?'); if (may) n.chop(1); k << n; if (o.contains(n)) want(o[n], t, path + '.' + n); else if (!may) need(o, n.toLatin1().constData(), path); } only(o, k, path); }

static Import check(const QJsonObject &f, const QJsonObject &c)
{
    using V = QJsonValue; Import r; only(f, {"kind", "schema", "settings", "blacklist", "whitelist", "rules"}, {}); QHash<QString, QString> ids; static const QRegularExpression good("^[A-Za-z0-9._-]{1,64}$");
    const auto unique = [&](QJsonObject &o, const QString &path) { if (!o.contains("id")) { o["id"] = fresh(); return; } const QString id = o["id"].toString(), at = path + ".id"; if (!good.match(id).hasMatch()) bad(at, tr("Diese Kennung ist ungültig. Erlaubt sind Buchstaben, Ziffern, Punkt, Strich und Unterstrich.")); if (const QString was = ids.value(id); !was.isEmpty()) bad(at, tr("Die Kennung „%1“ steht schon bei %2.").arg(id, was)); ids[id] = at; };
    if (f.contains("settings")) {
        want(f["settings"], V::Object, "settings"); const auto s = f["settings"].toObject(); const auto know = pack(c)["settings"].toObject(); only(s, know.keys(), "settings");
        static const QHash<QString, QPair<int, int>> range{{"cacheMB", {4, 256}}, {"logHours", {1, 720}}, {"staleMax", {60, 86400}}, {"updateHours", {0, 720}}, {"blockTTL", {0, 86400}}, {"ttlMin", {0, 86400}}, {"ttlMax", {0, 86400}}, {"timeout", {0, 30}}, {"rate", {0, 10000}}}; static const QHash<QString, QStringList> words{{"strategy", {"priority", "auto", "parallel", "balance", "adaptive", "adaptive-plus"}}, {"blockMode", {"default", "nxdomain", "refused", "zero", "custom"}}, {"profile", {"light", "normal", "pro", "custom"}}, {"walls", {"off", "normal", "strong"}}};
        for (auto i = s.begin(); i != s.end(); ++i) {
            const QString k = i.key(), p = "settings." + k; want(i.value(), know[k].type(), p); QJsonValue v = i.value(); if (const auto x = range.constFind(k); x != range.constEnd() && (v.toDouble() < x->first || v.toDouble() > x->second)) bad(p, tr("Der Wert muss zwischen %1 und %2 liegen.").arg(x->first).arg(x->second)); if (const auto x = words.constFind(k); x != words.constEnd() && !x->contains(v.toString())) bad(p, tr("Möglich sind nur: %1").arg(x->join(", ")));
            if (k == "adaptive") { const auto o = v.toObject(), old = know[k].toObject(); only(o, old.keys(), p); for (auto n = o.begin(); n != o.end(); ++n) if (!n->isDouble() || n->toDouble() != n->toInt(-1) || n->toInt() < 0 || n->toInt() > 10000) bad(p + '.' + n.key(), tr("Der Wert muss zwischen %1 und %2 liegen.").arg(0).arg(10000)); } // engere Grenzen setzt der Dienst
            if (v.isArray()) { auto a = v.toArray(); if (k == "bootstrap" || k == "adapters" || k == "lanAdapters") strings(v, p); else for (int n = 0; n < a.size(); ++n) { const QString q = p + QStringLiteral("[%1]").arg(n); want(a[n], V::Object, q); auto o = a[n].toObject(); if (k == "upstreams") { shape(o, {{"id?", V::String}, {"name", V::String}, {"addr", V::String}, {"bootstrap?", V::Array}, {"policy", V::String}, {"on", V::Bool}}, q); if (o.contains("bootstrap")) strings(o["bootstrap"], q + ".bootstrap"); unique(o, q); } else if (k == "rewrites") { shape(o, {{"id?", V::String}, {"domain", V::String}, {"type", V::String}, {"value", V::String}, {"ttl?", V::Double}, {"on", V::Bool}}, q); unique(o, q); } else if (k == "zones") { shape(o, {{"domain", V::String}, {"servers", V::Array}}, q); strings(o["servers"], q + ".servers"); } a[n] = o; } v = a; }
            r.patch[k] = v; ++r.settings; }
        const auto num = [&](const char *k) { return (r.patch.contains(QLatin1String(k)) ? r.patch : c)[QLatin1String(k)].toInt(); }; if (num("ttlMax") > 0 && num("ttlMin") > num("ttlMax")) bad("settings.ttlMin", tr("Der TTL-Minimalwert darf nicht größer sein als der Höchstwert."));
    }
    for (const char *k : {"upstreams", "rewrites"}) if (!r.patch.contains(QLatin1String(k))) for (const auto &x : c[QLatin1String(k)].toArray()) ids[x.toObject()["id"].toString()] = tr("deinen jetzigen Einstellungen");
    const auto now = c["lists"].toArray(); const auto pasted = [&](const QString &id) { for (const auto &x : now) if (const auto o = x.toObject(); o["id"] == id && o.value("url").toString().isEmpty()) return true; return false; }; // eingefügte Listen: Ihr Inhalt liegt nur beim Dienst
    QJsonArray lists, kept; if (!f.contains("whitelist")) for (const auto &x : now) if (x.toObject()["allow"].toBool()) kept << x;
    for (const bool allow : {false, true}) {
        const QString name = allow ? "whitelist" : "blacklist"; int &n = allow ? r.white : r.black; if (!f.contains(name)) { int i = 0; for (const auto &x : now) if (const auto o = x.toObject(); o["allow"].toBool() == allow) { lists << o; ids[o["id"].toString()] = tr("deinen jetzigen Einstellungen"); r.where << name + QStringLiteral("[%1]").arg(i++); } continue; }
        want(f[name], V::Array, name); const auto a = f[name].toArray(); n = 0;
        for (int i = 0; i < a.size(); ++i) {
            const QString p = name + QStringLiteral("[%1]").arg(i); want(a[i], V::Object, p); auto o = a[i].toObject(); shape(o, {{"id?", V::String}, {"name", V::String}, {"url?", V::String}, {"category?", V::String}, {"on", V::Bool}, {"classify?", V::Bool}, {"allow?", V::Bool}}, p); if (o["name"].toString().trimmed().isEmpty()) bad(p + ".name", tr("Der Name darf nicht leer sein.")); if (o.contains("allow") && o["allow"].toBool() != allow) bad(p + ".allow", tr("Das widerspricht dem Abschnitt „%1“.").arg(name));
            static const QStringList cats{"ads", "tracking", "telemetry", "malware", "other"}; if (!o.contains("category")) o["category"] = "other"; else if (!cats.contains(o["category"].toString())) bad(p + ".category", tr("Möglich sind nur: %1").arg(cats.join(", "))); if (const QString u = o.value("url").toString(); !u.isEmpty()) { const QUrl x(u, QUrl::StrictMode); if (!x.isValid() || x.scheme() != "https" || x.host().isEmpty() || !x.userInfo().isEmpty()) bad(p + ".url", tr("Nur vollständige Adressen mit https:// sind erlaubt.")); }
            const bool had = o.contains("id"); unique(o, p); if (o.value("url").toString().isEmpty() && !(had && pasted(o["id"].toString()))) { if (!had) bad(p + ".url", tr("Dieses Feld fehlt.")); ++r.dropped; continue; } if (const QString u = o.value("url").toString(); !listcatalog::entered(lists, u).isEmpty() || !listcatalog::entered(kept, u).isEmpty()) continue; /* doppelte Liste: die erste gilt */ if (allow) o["allow"] = true; else o.remove("allow"); lists << o; r.where << p; ++n; } }
    if (r.black >= 0 || r.white >= 0) r.patch["lists"] = lists;
    if (f.contains("rules")) { strings(f["rules"], "rules"); const auto a = f["rules"].toArray(); QString t; for (int i = 0; i < a.size(); ++i) { const QString s = a[i].toString(); if (s.contains('\n') || s.contains('\r')) bad(QStringLiteral("rules[%1]").arg(i), tr("Eine Regel darf nur eine Zeile lang sein.")); t += s + '\n'; } r.patch["own"] = t; r.rules = int(a.size()); }
    if (r.patch.isEmpty()) throw Bad{tr("Die Datei enthält nichts, was sich übernehmen lässt.")}; return r;
}
Import read(const QByteArray &data, const QJsonObject &config)
{
    Import r; QByteArray d = data; if (d.startsWith("\xef\xbb\xbf")) d.remove(0, 3); if (d.trimmed().isEmpty()) { r.error = tr("Die Datei ist leer."); return r; } QJsonParseError e; const auto doc = QJsonDocument::fromJson(d, &e);
    if (e.error) { const QByteArray before = d.left(e.offset); const auto line = before.count('\n') + 1; const auto column = QString::fromUtf8(before.mid(before.lastIndexOf('\n') + 1)).size() + 1; r.error = tr("Zeile %1, Spalte %2: %3").arg(line).arg(column).arg(syntax(e.error)); return r; }
    const auto f = doc.object(); if (!doc.isObject() || f["kind"].toString() != "netmonitor-adblock") { r.error = tr("Diese Datei enthält keine Adblock-Einstellungen von NetMonitor."); return r; } if (f.contains("schema") && (!f["schema"].isDouble() || f["schema"].toDouble() != 1)) { r.error = tr("Diese Datei stammt aus einer anderen Version von NetMonitor. Es wurde nichts geändert."); return r; } // ohne schema: der ältere Aufbau
    try { return check(f, config); } catch (const Bad &b) { r.error = b.text; return r; }
}
}
