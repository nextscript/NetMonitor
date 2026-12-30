#include "config.h"
#include "store.h"
#include <QRegularExpression>
#include <QCborArray>
#include "winsys.h"
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QStandardPaths>

QString FwRule::program() const { return path.isEmpty() ? QObject::tr("Alle Programme") : QFileInfo(path).fileName(); }
bool FwRule::matches(const QString &exePath, const QString &addr, const QString &name, int rport, bool outgoing, int ownPort, int protocol) const
{
    if (!enabled || allow || !usable() || (proto && proto != protocol) || (lport && (ownPort < lport || ownPort > std::max(lport, lportTo))) || (dir == 1 && !outgoing) || (dir == 2 && outgoing)) return false;
    if (!path.isEmpty() && path.compare(QDir::toNativeSeparators(exePath), Qt::CaseInsensitive) != 0) return false;
    if (!ip.isEmpty() && ip != addr && (host.isEmpty() || host != name)) return false;
    return port == 0 || port == rport;
}
bool FwRule::parsePorts(const QString &t, int &from, int &to)
{
    const QStringList l = t.split('-'); bool a = false, b = true;
    from = l[0].trimmed().toInt(&a); to = l.size() == 2 ? l[1].trimmed().toInt(&b) : from;
    return a && b && l.size() <= 2 && from >= 1 && to >= from && to <= 65535;
}
bool RouteRule::matches(const QString &e, const QString &h) const
{
    if (!enabled || (exe.isEmpty() && domain.isEmpty())) return false;
    if (!exe.isEmpty() && exe.compare(e, Qt::CaseInsensitive) != 0) return false;
    return domain.isEmpty() || h.compare(domain, Qt::CaseInsensitive) == 0 || h.endsWith('.' + domain, Qt::CaseInsensitive);
}
QString Config::key(const QString &p) { return p.trimmed().isEmpty() ? QString() : QDir::toNativeSeparators(QDir::cleanPath(p.trimmed())).toLower(); }
QString Config::pattern(const QString &path)
{
    static const QRegularExpression change("\\{?[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\\}?|[0-9]{4,}"); const QString k = key(path); qsizetype from = -1;
    for (const char *t : {"\\appdata\\local\\temp\\", "\\windows\\temp\\"}) if (const auto i = k.indexOf(QLatin1String(t)); i > 0 && from < 0) from = i + qsizetype(strlen(t));
    const auto name = k.lastIndexOf('\\'); if (from < 0 || name < from || k.contains('*')) return {}; // nur Ordner unterhalb von Temp, der Dateiname bleibt
    QString dir = k.mid(from, name - from); const QString was = dir; dir.replace(change, "*"); return dir == was ? QString() : k.left(from) + dir + k.mid(name);
}
static bool wholeProgram(const FwRule &r, const QString &key) { return !r.allow && r.ip.isEmpty() && !r.port && !r.lport && !r.proto && Config::key(r.path) == key; }
Config::Permission Config::permission(const QString &path, bool in) const
{
    const QString k = key(path);
    for (const auto &r : rules) if (r.enabled && wholeProgram(r, k) && r.dir != (in ? 1 : 2)) return Blocked;
    return (in ? allowedIn : allowedOut).contains(k) ? Allowed : Ask;
}
void Config::setPermission(const QString &path, bool in, Permission p)
{
    const QString k = key(path); const int mine = in ? 2 : 1, other = in ? 1 : 2;
    std::vector<FwRule> keep;
    for (FwRule r : rules) {
        if (wholeProgram(r, k)) { if (r.dir == mine) continue; if (r.dir == 0) r.dir = other; } // Sperre für beide Richtungen: die andere bleibt
        keep.push_back(r);
    }
    rules = std::move(keep); auto &allowed = in ? allowedIn : allowedOut; allowed.remove(k);
    if (p == Allowed) { allowed.insert(k); apart.remove(k); }
    else { // auch entfernte Kopien verlieren die Erlaubnis, sonst käme sie über sie zurück
        apart.insert(k); if (const auto me = twins.constFind(k); me != twins.constEnd()) { const twin::Id id = *me; for (auto i = twins.begin(); i != twins.end(); ++i) if (!allowed.contains(i.key()) && twin::same(*i, id)) (in ? i->in : i->out) = false; }
    }
    if (p == Blocked) { FwRule r; r.path = QDir::toNativeSeparators(path); r.dir = mine; rules.push_back(r); }
}
bool Config::moveProgramPath(const QString &oldPath, const QString &newPath)
{
    const QString oldKey = key(oldPath), newKey = key(newPath);
    if (oldKey.isEmpty() || newKey.isEmpty() || oldKey == newKey) return false;
    const QStringList existing = programs(); if (!existing.contains(oldKey) || existing.contains(newKey)) return false;
    const QString native = QDir::toNativeSeparators(QDir::cleanPath(newPath.trimmed()));
    for (auto &r : rules) if (key(r.path) == oldKey) r.path = native;
    if (allowedOut.remove(oldKey)) allowedOut.insert(newKey);
    if (allowedIn.remove(oldKey)) allowedIn.insert(newKey);
    known.removeIf([&](const QString &p) { return key(p) == oldKey; }); known.insert(native);
    if (apart.remove(oldKey)) apart.insert(newKey);
    if (auto t = twins.take(oldKey); !t.sha.isEmpty()) twins.insert(newKey, t);
    return true;
}
bool Config::mayInherit(const QString &path, bool in, const twin::Id &g) const { const QString k = key(path); return !apart.contains(k) && std::any_of(twins.begin(), twins.end(), [&](const twin::Id &x) { return (in ? x.in : x.out) && twin::likely(x, g); }); }
bool Config::inherits(const QString &path, bool in, const twin::Id &id) const { const QString k = key(path); return !apart.contains(k) && std::any_of(twins.begin(), twins.end(), [&](const twin::Id &x) { return (in ? x.in : x.out) && twin::same(x, id); }); }
bool Config::learnTwins(const QHash<QString, twin::Id> &read)
{
    const auto was = twins; for (auto i = read.begin(); i != read.end(); ++i) if (!i->sha.isEmpty()) twins[i.key()] = *i;
    for (auto i = twins.begin(); i != twins.end(); ++i) { i->out = i->out || allowedOut.contains(i.key()); i->in = i->in || allowedIn.contains(i.key()); }
    for (auto i = read.begin(); i != read.end(); ++i) { const auto me = twins.value(i.key()); if (!me.sha.isEmpty()) twins.removeIf([&](const auto &x) { return x.key() != i.key() && !allowedOut.contains(x.key()) && !allowedIn.contains(x.key()) && twin::same(*x, me) && me.out >= x->out && me.in >= x->in; }); } // Vorgänger am alten Ort werden nicht mehr gebraucht
    return twins != was;
}
QStringList Config::programs() const { QSet<QString> r = allowedOut | allowedIn; for (const auto &x : rules) if (!x.path.isEmpty()) r.insert(key(x.path)); for (const auto &p : known) r.insert(key(p)); return {r.begin(), r.end()}; }
int Config::forget(const QSet<QString> &keys) { const auto n = std::erase_if(rules, [&](const FwRule &r) { return !r.path.isEmpty() && keys.contains(key(r.path)); }); allowedOut -= keys; allowedIn -= keys; /* twins bleiben: Kommt das Programm anderswo wieder, gilt die Erlaubnis */ apart -= keys; known.removeIf([&](const QString &p) { return keys.contains(key(p)); }); return int(n); }
QSet<QString> GoneList::due(const QSet<QString> &absent, qint64 now) { m_since.removeIf([&](const auto &i) { return !absent.contains(i.key()); }); QSet<QString> r; for (const auto &k : absent) if (const auto i = m_since.constFind(k); i == m_since.constEnd()) m_since[k] = now; else if (now - *i >= Wait) r.insert(k); for (const auto &k : r) m_since.remove(k); return r; }
QString Config::file() { return QStandardPaths::writableLocation(QStandardPaths::AppDataLocation) + "/config" + store::Ext; }
const ProxyDef *Config::proxy(const QString &name) const { for (const auto &p : proxies) if (p.name == name) return &p; return nullptr; }
QString Config::routeFor(const QString &exe, const QString &host) const { for (const auto &r : routes) if (r.matches(exe, host)) return r.target; return defaultTarget; }
bool Config::namesMatter(const QString &exe) const
{
    for (const auto &r : rules) if (r.enabled && !r.host.isEmpty()) return true;
    for (const auto &r : routes) { if (!r.enabled || (!r.exe.isEmpty() && r.exe.compare(exe, Qt::CaseInsensitive))) continue; if (!r.domain.isEmpty()) return true; if (!r.exe.isEmpty()) return false; }
    return false;
}
bool Config::mayRoute(const QString &exe) const
{
    for (const auto &r : routes) { if (!r.enabled || (r.exe.isEmpty() && r.domain.isEmpty()) || (!r.exe.isEmpty() && r.exe.compare(exe, Qt::CaseInsensitive))) continue; if (r.target != "direct") return true; if (r.domain.isEmpty()) return false; }
    return defaultTarget != "direct";
}

static FwRule ruleFrom(const QJsonObject &r) { return {r["path"].toString(), r["ip"].toString(), r["host"].toString(), r["port"].toInt(), r["dir"].toInt(), r["pause"].toBool(), r["enabled"].toBool(true), qint64(r["until"].toDouble()), r["allow"].toBool(), r["lport"].toInt(), r["lportTo"].toInt(), r["proto"].toInt(), r["lanOnly"].toBool()}; }
static QJsonObject ruleJson(const FwRule &r) { return QJsonObject{{"path", r.path}, {"ip", r.ip}, {"host", r.host}, {"port", r.port}, {"dir", r.dir}, {"pause", r.pause}, {"enabled", r.enabled}, {"until", double(r.until)}, {"allow", r.allow}, {"lport", r.lport}, {"lportTo", r.lportTo}, {"proto", r.proto}, {"lanOnly", r.lanOnly}}; }
static QJsonArray sorted(const QSet<QString> &s) { QStringList l(s.begin(), s.end()); l.sort(); return QJsonArray::fromStringList(l); }
QJsonObject Config::firewallJson() const { QJsonArray a; for (const auto &r : rules) a << ruleJson(r); return {{"rules", a}, {"blockInbound", blockInbound}, {"ask", ask}, {"allowedOut", sorted(allowedOut)}, {"allowedIn", sorted(allowedIn)}, {"fence", fence.json()}, {"threat", threat.json()}}; }
void Config::setFirewallJson(const QJsonObject &o, bool add)
{
    if (!add) { rules.clear(); allowedOut.clear(); allowedIn.clear(); twins.clear(); apart.clear(); blockInbound = o["blockInbound"].toBool(); ask = o["ask"].toBool(true); learned = true; fence = fence::Settings::from(o["fence"].toObject()); if (o["threat"].isObject()) threat = threat::Settings::from(o["threat"].toObject()); } const qint64 now = QDateTime::currentMSecsSinceEpoch(); if (add) for (auto x : threat::Settings::from(o["threat"].toObject()).exceptions) if (threat::check(threat, &x, now).isEmpty()) threat.exceptions.push_back(x); threat.expire(now); // ältere Sicherungen kennen den Bedrohungsschutz nicht, dann bleibt er wie er ist
    for (const auto &v : o["rules"].toArray()) { FwRule r = ruleFrom(v.toObject()); r.path = r.path.isEmpty() ? QString() : QDir::toNativeSeparators(QDir::cleanPath(r.path.trimmed())); if (!r.usable() || (r.until && r.until <= now)) continue; const auto i = std::find_if(rules.begin(), rules.end(), [&](const FwRule &x) { return x.same(r); }); if (i == rules.end()) rules.push_back(r); else if (!add && !i->enabled && r.enabled) *i = r; }
    for (const auto &v : o["allowedOut"].toArray()) if (!v.toString().isEmpty()) allowedOut.insert(key(v.toString())); for (const auto &v : o["allowedIn"].toArray()) if (!v.toString().isEmpty()) allowedIn.insert(key(v.toString()));
}
static const char *const kBytes[] = {"geometry", "fritzPass"}; // im Speicher als Base64-Text, in der Datei als Bytes
static QCborValue bytes(const QCborValue &v) { if (!v.isString()) return v; const QString s = v.toString(); const QByteArray b = QByteArray::fromBase64(s.toLatin1()); return QString::fromLatin1(b.toBase64()) == s ? QCborValue(b) : v; }
static QCborValue text(const QCborValue &v) { return v.isByteArray() ? QCborValue(QString::fromLatin1(v.toByteArray().toBase64())) : v; }
template <class F> static QCborMap recode(QCborMap m, F f) { for (const char *k : kBytes) if (const auto i = m.find(QLatin1String(k)); i != m.end()) i.value() = f(QCborValue(i.value())); if (const auto i = m.find(QLatin1String("proxies")); i != m.end() && i->isArray()) { auto a = QCborValue(i.value()).toArray(); for (qsizetype n = 0; n < a.size(); ++n) if (auto p = a.at(n).toMap(); a.at(n).isMap() && p.contains(QLatin1String("pass"))) { p[QLatin1String("pass")] = f(p.value(QLatin1String("pass"))); a[n] = p; } m[QLatin1String("proxies")] = a; } return m; }
QCborMap Config::pack(const QJsonObject &o) { return recode(QCborMap::fromJsonObject(o), bytes); }
QJsonObject Config::unpack(const QCborMap &m) { return recode(m, text).toJsonObject(); }
static QString seal(const QString &plain) { static QHash<QString, QString> h; if (plain.isEmpty()) return {}; auto &x = h[plain]; if (x.isEmpty()) x = winsys::protect(plain); return x; } // DPAPI verschlüsselt jedes Mal anders; so bleibt Unverändertes unverändert
store::State Config::load(const QString &path, QString *error) { QCborMap m; const auto s = store::read(path, store::Config, &m, error); if (s <= store::Previous) load(unpack(m)); return s; }
bool Config::save(const QString &path, QString *error) const { return store::write(path, store::Config, pack(json()), error, true); }
void Config::load(const QJsonObject &o)
{
    { static const QSet<QString> mine = [] { const auto k = Config().json().keys(); return QSet<QString>(k.begin(), k.end()) + QSet<QString>{"shortEvents", "view", "widgetX", "widgetY", "dnsWidgetX", "dnsWidgetY"}; }(); m_other = {}; for (auto i = o.begin(); i != o.end(); ++i) if (!mine.contains(i.key())) m_other[i.key()] = i.value(); } // Unbekanntes geht nicht verloren
    language = o["language"].toString(); closeToTray = o["closeToTray"].toBool(true); startMinimized = o["startMinimized"].toBool(true); notifyNew = o["notifyNew"].toBool(true); updates = o["updates"].toBool(true); contacts = o["contacts"].toBool(true); burstLeast = std::max(0., o["burstLeast"].toDouble()); fence = fence::Settings::from(o["fence"].toObject()); threat = threat::Settings::from(o["threat"].toObject());
    adapter = o["adapter"].toString(); geometry = QByteArray::fromBase64(o["geometry"].toString().toLatin1());
    monitor = o["monitor"].toBool(true); notifyOutage = o["notifyOutage"].toBool(true); notifyDevice = o["notifyDevice"].toBool(true); wanLookup = o["wanLookup"].toBool(); fritzUser = o["fritzUser"].toString(); fritzPass = winsys::unprotect(o["fritzPass"].toString()); fritzHost = o["fritzHost"].toString(); fritzTrust = o["fritzTrust"].toString(); tcpOriginal = o["tcpOriginal"].toObject(); stability = o["stability"].toObject(); dnsTest = o["dnsTest"].toObject(); shortEvents = o["shortEvents"].toObject();
    { const auto s = o["shape"].toObject(); shape = {s["on"].toBool(), s["mode"].toInt() == 1 ? shape::FqCodel : shape::Cake, std::max(0., s["down"].toDouble()), std::max(0., s["up"].toDouble()), s["dynamic"].toBool(true), s["jitter"].toBool(true), s["lowLatency"].toBool()}; bands.clear(); const auto b = o["bands"].toObject(); for (auto i = b.begin(); i != b.end(); ++i) { const auto v = i.value().toObject(); shape::Band x; x.limit[0] = std::max(0., v["maxDown"].toDouble()); x.limit[1] = std::max(0., v["maxUp"].toDouble()); x.least[0] = std::max(0., v["minDown"].toDouble()); x.least[1] = std::max(0., v["minUp"].toDouble()); x.prio = std::clamp(v["prio"].toInt(1), 0, 2); bands[i.key()] = x; } }
    widget = o["widget"].toBool(true); widgetPlaced = o.contains("widgetX"); widgetX = o["widgetX"].toInt(); widgetY = o["widgetY"].toInt(); dnsWidget = o["dnsWidget"].toBool(); dnsWidgetPlaced = o.contains("dnsWidgetX"); dnsWidgetX = o["dnsWidgetX"].toInt(); dnsWidgetY = o["dnsWidgetY"].toInt(); view = o["view"].toObject();
    blockInbound = o["blockInbound"].toBool(); routing = o["routing"].toBool(); catchAll = o["catchAll"].toBool(); gaming = o["gaming"].toBool(); streaming = o["streaming"].toBool(); reserve = std::clamp(o["reserve"].toDouble(1e6), 6e4, 1.25e9); games.clear(); { const auto g = o["games"].toObject(); for (auto i = g.begin(); i != g.end(); ++i) games[i.key()] = i.value().toBool(); } defaultTarget = o["defaultTarget"].toString("direct"); savedProxy = o["savedProxy"].toObject();
    known.clear(); for (const auto &v : o["known"].toArray()) if (!key(v.toString()).isEmpty()) known.insert(QDir::toNativeSeparators(QDir::cleanPath(v.toString().trimmed())));
    ask = o["ask"].toBool(true); learned = o["learned"].toBool();
    allowedOut.clear(); allowedIn.clear(); for (const auto &v : o["allowedOut"].toArray()) if (!key(v.toString()).isEmpty()) allowedOut.insert(key(v.toString()));
    for (const auto &v : o["allowedIn"].toArray()) if (!key(v.toString()).isEmpty()) allowedIn.insert(key(v.toString()));
    twins.clear(); { const auto t = o["twins"].toObject(); for (auto i = t.begin(); i != t.end(); ++i) if (const auto x = twin::Id::from(i->toObject()); !x.sha.isEmpty()) twins[i.key()] = x; } apart.clear(); for (const auto &v : o["apart"].toArray()) apart.insert(v.toString());
    limits.clear(); { const auto l = o["limits"].toObject(); for (auto i = l.begin(); i != l.end(); ++i) { const auto v = i->toObject(); DataLimit d; int k = 0; for (const char *n : {"day", "week", "month"}) d.most[k++] = std::max(0., v[n].toDouble()); d.block = v["block"].toBool(); if (d.any()) limits[i.key()] = d; } quotaState = o["quotaState"].toObject(); }
    rules.clear(); proxies.clear(); routes.clear();
    for (const auto &v : o["rules"].toArray()) { FwRule r = ruleFrom(v.toObject()); r.path = r.path.isEmpty() ? QString() : QDir::toNativeSeparators(QDir::cleanPath(r.path.trimmed())); const auto i = std::find_if(rules.begin(), rules.end(), [&](const FwRule &x) { return x.same(r); }); if (i == rules.end()) rules.push_back(r); else if (!i->enabled && r.enabled) *i = r; }
    for (const auto &v : o["proxies"].toArray()) { const auto r = v.toObject(); proxies.push_back({r["name"].toString(), r["type"].toString(), r["host"].toString(), r["user"].toString(), winsys::unprotect(r["pass"].toString()), r["port"].toInt()}); }
    for (const auto &v : o["routes"].toArray()) { const auto r = v.toObject(); routes.push_back({r["exe"].toString(), r["domain"].toString(), r["target"].toString(), r["enabled"].toBool(true)}); }
}
QJsonObject Config::json() const
{
    QJsonObject o{{"language", language}, {"closeToTray", closeToTray}, {"startMinimized", startMinimized}, {"notifyNew", notifyNew}, {"updates", updates}, {"contacts", contacts}, {"burstLeast", burstLeast}, {"fence", fence.json()}, {"threat", threat.json()}, {"adapter", adapter}, {"geometry", QString::fromLatin1(geometry.toBase64())}, {"blockInbound", blockInbound}, {"routing", routing}, {"catchAll", catchAll}, {"gaming", gaming}, {"streaming", streaming}, {"reserve", reserve}, {"defaultTarget", defaultTarget}, {"savedProxy", savedProxy}, {"known", sorted(known)}};
    { QJsonObject g; for (auto i = games.begin(); i != games.end(); ++i) g[i.key()] = i.value(); o["games"] = g; }
    o["monitor"] = monitor; o["notifyOutage"] = notifyOutage; o["notifyDevice"] = notifyDevice; o["wanLookup"] = wanLookup; o["fritzUser"] = fritzUser; o["fritzPass"] = seal(fritzPass); o["fritzHost"] = fritzHost; o["fritzTrust"] = fritzTrust; o["tcpOriginal"] = tcpOriginal; o["stability"] = stability; o["dnsTest"] = dnsTest; if (!shortEvents.isEmpty()) o["shortEvents"] = shortEvents; o["widget"] = widget; o["dnsWidget"] = dnsWidget; if (!view.isEmpty()) o["view"] = view; if (dnsWidgetPlaced) { o["dnsWidgetX"] = dnsWidgetX; o["dnsWidgetY"] = dnsWidgetY; } if (widgetPlaced) { o["widgetX"] = widgetX; o["widgetY"] = widgetY; }
    o["shape"] = QJsonObject{{"on", shape.on}, {"mode", int(shape.mode)}, {"down", shape.down}, {"up", shape.up}, {"dynamic", shape.dynamic}, {"jitter", shape.jitter}, {"lowLatency", shape.lowLatency}}; { QJsonObject b; for (auto i = bands.begin(); i != bands.end(); ++i) b[i.key()] = QJsonObject{{"maxDown", i->limit[0]}, {"maxUp", i->limit[1]}, {"minDown", i->least[0]}, {"minUp", i->least[1]}, {"prio", i->prio}}; o["bands"] = b; }
    o["ask"] = ask; o["learned"] = learned; o["allowedOut"] = sorted(allowedOut); o["allowedIn"] = sorted(allowedIn); { QJsonObject t; for (auto i = twins.begin(); i != twins.end(); ++i) t[i.key()] = i->json(); o["twins"] = t; o["apart"] = sorted(apart); }
    { QJsonObject l; for (auto i = limits.begin(); i != limits.end(); ++i) l[i.key()] = QJsonObject{{"day", i->most[0]}, {"week", i->most[1]}, {"month", i->most[2]}, {"block", i->block}}; o["limits"] = l; o["quotaState"] = quotaState; }
    QJsonArray a, b, c;
    for (const auto &r : rules) a << ruleJson(r);
    for (const auto &p : proxies) b << QJsonObject{{"name", p.name}, {"type", p.type}, {"host", p.host}, {"port", p.port}, {"user", p.user}, {"pass", seal(p.pass)}};
    for (const auto &r : routes) c << QJsonObject{{"exe", r.exe}, {"domain", r.domain}, {"target", r.target}, {"enabled", r.enabled}};
    o["rules"] = a; o["proxies"] = b; o["routes"] = c;
    for (auto i = m_other.begin(); i != m_other.end(); ++i) if (!o.contains(i.key())) o[i.key()] = i.value(); return o;
}
