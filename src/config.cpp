#include "config.h"
#include "winsys.h"
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSaveFile>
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
QString Config::key(const QString &p) { return QDir::toNativeSeparators(p).toLower(); }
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
    if (p == Allowed) allowed.insert(k);
    if (p == Blocked) { FwRule r; r.path = QDir::toNativeSeparators(path); r.dir = mine; rules.push_back(r); }
}
QString Config::file() { return QStandardPaths::writableLocation(QStandardPaths::AppDataLocation) + "/config.json"; }
const ProxyDef *Config::proxy(const QString &name) const { for (const auto &p : proxies) if (p.name == name) return &p; return nullptr; }
QString Config::routeFor(const QString &exe, const QString &host) const { for (const auto &r : routes) if (r.matches(exe, host)) return r.target; return defaultTarget; }

void Config::load(const QString &path)
{
    QFile f(path); if (!f.open(QIODevice::ReadOnly)) return;
    const QJsonObject o = QJsonDocument::fromJson(f.readAll()).object();
    language = o["language"].toString(); closeToTray = o["closeToTray"].toBool(true); startMinimized = o["startMinimized"].toBool(true); notifyNew = o["notifyNew"].toBool(true);
    adapter = o["adapter"].toString(); geometry = QByteArray::fromBase64(o["geometry"].toString().toLatin1());
    monitor = o["monitor"].toBool(true); notifyOutage = o["notifyOutage"].toBool(true); tcpOriginal = o["tcpOriginal"].toObject(); stability = o["stability"].toObject(); dnsTest = o["dnsTest"].toObject();
    { const auto s = o["shape"].toObject(); shape = {s["on"].toBool(), s["mode"].toInt() == 1 ? shape::FqCodel : shape::Cake, std::max(0., s["down"].toDouble()), std::max(0., s["up"].toDouble()), s["dynamic"].toBool(true), s["jitter"].toBool(true), s["lowLatency"].toBool()}; bands.clear(); const auto b = o["bands"].toObject(); for (auto i = b.begin(); i != b.end(); ++i) { const auto v = i.value().toObject(); shape::Band x; x.limit[0] = std::max(0., v["maxDown"].toDouble()); x.limit[1] = std::max(0., v["maxUp"].toDouble()); x.least[0] = std::max(0., v["minDown"].toDouble()); x.least[1] = std::max(0., v["minUp"].toDouble()); x.prio = std::clamp(v["prio"].toInt(1), 0, 2); bands[i.key()] = x; } }
    widget = o["widget"].toBool(true); widgetPlaced = o.contains("widgetX"); widgetX = o["widgetX"].toInt(); widgetY = o["widgetY"].toInt();
    blockInbound = o["blockInbound"].toBool(); routing = o["routing"].toBool(); defaultTarget = o["defaultTarget"].toString("direct"); savedProxy = o["savedProxy"].toObject();
    for (const auto &v : o["known"].toArray()) known.insert(v.toString());
    ask = o["ask"].toBool(true); learned = o["learned"].toBool();
    for (const auto &v : o["allowedOut"].toArray()) allowedOut.insert(v.toString());
    for (const auto &v : o["allowedIn"].toArray()) allowedIn.insert(v.toString());
    rules.clear(); proxies.clear(); routes.clear();
    for (const auto &v : o["rules"].toArray()) { const auto r = v.toObject(); rules.push_back({r["path"].toString(), r["ip"].toString(), r["host"].toString(), r["port"].toInt(), r["dir"].toInt(), r["pause"].toBool(), r["enabled"].toBool(true), qint64(r["until"].toDouble()), r["allow"].toBool(), r["lport"].toInt(), r["lportTo"].toInt(), r["proto"].toInt(), r["lanOnly"].toBool()}); }
    for (const auto &v : o["proxies"].toArray()) { const auto r = v.toObject(); proxies.push_back({r["name"].toString(), r["type"].toString(), r["host"].toString(), r["user"].toString(), winsys::unprotect(r["pass"].toString()), r["port"].toInt()}); }
    for (const auto &v : o["routes"].toArray()) { const auto r = v.toObject(); routes.push_back({r["exe"].toString(), r["domain"].toString(), r["target"].toString(), r["enabled"].toBool(true)}); }
}
bool Config::save(const QString &path) const
{
    QJsonObject o{{"language", language}, {"closeToTray", closeToTray}, {"startMinimized", startMinimized}, {"notifyNew", notifyNew}, {"adapter", adapter}, {"geometry", QString::fromLatin1(geometry.toBase64())}, {"blockInbound", blockInbound}, {"routing", routing}, {"defaultTarget", defaultTarget}, {"savedProxy", savedProxy}, {"known", QJsonArray::fromStringList(QStringList(known.begin(), known.end()))}};
    o["monitor"] = monitor; o["notifyOutage"] = notifyOutage; o["tcpOriginal"] = tcpOriginal; o["stability"] = stability; o["dnsTest"] = dnsTest; o["widget"] = widget; if (widgetPlaced) { o["widgetX"] = widgetX; o["widgetY"] = widgetY; }
    o["shape"] = QJsonObject{{"on", shape.on}, {"mode", int(shape.mode)}, {"down", shape.down}, {"up", shape.up}, {"dynamic", shape.dynamic}, {"jitter", shape.jitter}, {"lowLatency", shape.lowLatency}}; { QJsonObject b; for (auto i = bands.begin(); i != bands.end(); ++i) b[i.key()] = QJsonObject{{"maxDown", i->limit[0]}, {"maxUp", i->limit[1]}, {"minDown", i->least[0]}, {"minUp", i->least[1]}, {"prio", i->prio}}; o["bands"] = b; }
    o["ask"] = ask; o["learned"] = learned; o["allowedOut"] = QJsonArray::fromStringList(QStringList(allowedOut.begin(), allowedOut.end())); o["allowedIn"] = QJsonArray::fromStringList(QStringList(allowedIn.begin(), allowedIn.end()));
    QJsonArray a, b, c;
    for (const auto &r : rules) a << QJsonObject{{"path", r.path}, {"ip", r.ip}, {"host", r.host}, {"port", r.port}, {"dir", r.dir}, {"pause", r.pause}, {"enabled", r.enabled}, {"until", double(r.until)}, {"allow", r.allow}, {"lport", r.lport}, {"lportTo", r.lportTo}, {"proto", r.proto}, {"lanOnly", r.lanOnly}};
    for (const auto &p : proxies) b << QJsonObject{{"name", p.name}, {"type", p.type}, {"host", p.host}, {"port", p.port}, {"user", p.user}, {"pass", winsys::protect(p.pass)}};
    for (const auto &r : routes) c << QJsonObject{{"exe", r.exe}, {"domain", r.domain}, {"target", r.target}, {"enabled", r.enabled}};
    o["rules"] = a; o["proxies"] = b; o["routes"] = c;
    QDir().mkpath(QFileInfo(path).path());
    QSaveFile f(path); return f.open(QIODevice::WriteOnly) && f.write(QJsonDocument(o).toJson()) > 0 && f.commit();
}
