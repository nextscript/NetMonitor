#include "netcfg.h"
#include "packet.h"
#include <QFile>
#include <QJsonDocument>
#include <QProcess>
#include <QRegularExpression>
#include <QTimer>
#include <algorithm>
#include <bit>
#include <memory>

namespace netcfg {
static QStringList list(const QJsonValue &v) { QStringList l; for (const auto &x : v.toArray()) l << x.toString(); return l; }
int prefixOf(const QString &m)
{
    bool ok = false; const int n = m.trimmed().toInt(&ok); if (ok) return n >= 1 && n <= 32 ? n : -1;
    const Ip ip = Ip::parse(m.trimmed()); if (ip.v6 || ip.isNull()) return -1;
    const quint32 v = quint32(ip.b[0]) << 24 | ip.b[1] << 16 | ip.b[2] << 8 | ip.b[3]; const quint32 inv = ~v; if (inv & (inv + 1)) return -1; return std::popcount(v);
}
QString maskOf(int p) { const quint32 v = p <= 0 ? 0 : ~quint32(0) << (32 - p); return QStringLiteral("%1.%2.%3.%4").arg(v >> 24).arg(v >> 16 & 255).arg(v >> 8 & 255).arg(v & 255); }

static bool address(const QString &s, bool v6)
{
    const QStringList p = s.split('/'); const Ip ip = Ip::parse(p[0]); bool ok = false; const int n = p.value(1).toInt(&ok); return p.size() == 2 && ok && !ip.isNull() && ip.v6 == v6 && n >= 1 && n <= (v6 ? 128 : 32);
}
QString validate(const QJsonObject &a, const QJsonObject &old)
{
    if (a["name"].toString().trimmed().isEmpty() || a["name"].toString().contains(QRegularExpression(R"([\\/:*?"<>|])"))) return QObject::tr("Der Name darf nicht leer sein und keines dieser Zeichen enthalten: \\ / : * ? \" < > |");
    for (bool v6 : {false, true}) {
        const auto f = a[v6 ? "v6" : "v4"].toObject(); const QString n = v6 ? "IPv6" : "IPv4"; const QStringList ad = list(f["addresses"]);
        if (v6 || !f["dhcp"].toBool()) {
            if (!v6 && ad.isEmpty()) return QObject::tr("Bitte eine IPv4-Adresse angeben oder „Automatisch“ wählen.");
            for (const QString &s : ad) if (!address(s, v6)) return QObject::tr("%1: „%2“ ist keine gültige Adresse mit Subnetz.").arg(n, s);
            if (const QString g = f["gateway"].toString(); !g.isEmpty() && (Ip::parse(g).isNull() || Ip::parse(g).v6 != v6)) return QObject::tr("%1: „%2“ ist kein gültiges Gateway.").arg(n, g);
        }
        if (!f["dnsAuto"].toBool()) { if (list(f["dns"]).isEmpty()) return QObject::tr("%1: Bitte einen DNS-Server angeben oder „Automatisch“ wählen.").arg(n); for (const QString &s : list(f["dns"])) if (Ip::parse(s).isNull() || Ip::parse(s).v6 != v6) return QObject::tr("%1: „%2“ ist kein gültiger DNS-Server.").arg(n, s); }
        if (const int m = f["mtu"].toInt(); m && (m < (v6 ? 1280 : 576) || m > 9216)) return QObject::tr("%1: Die MTU muss zwischen %2 und 9216 liegen.").arg(n).arg(v6 ? 1280 : 576);
        if (const int m = f["metric"].toInt(); !f["autoMetric"].toBool() && (m < 1 || m > 9999)) return QObject::tr("%1: Die Metrik muss zwischen 1 und 9999 liegen.").arg(n);
    }
    const auto was = old["adv"].toArray(); int i = -1;
    for (const auto &v : a["adv"].toArray()) {
        const auto p = v.toObject(); if (++i < was.size() && was[i].toObject()["value"] == p["value"]) continue; const QString x = p["value"].toString(); if (!p["numeric"].toBool() || x.isEmpty()) continue;
        bool ok = false; const qint64 n = x.toLongLong(&ok, p["base"].toInt() == 16 ? 16 : 10); const qint64 lo = qint64(p["min"].toDouble()), hi = qint64(p["max"].toDouble()), st = std::max<qint64>(1, qint64(p["step"].toDouble()));
        if (!ok || n < lo || n > hi || (n - lo) % st) return QObject::tr("%1: erlaubt sind %2 bis %3%4.").arg(p["name"].toString()).arg(lo).arg(hi).arg(st > 1 ? QObject::tr(" in Schritten von %1").arg(st) : QString());
    }
    return {};
}

QJsonArray diff(const QJsonObject &a, const QJsonObject &b)
{
    QJsonArray r; const auto add = [&](const char *op, const QString &label, QJsonObject o = {}) { o["op"] = op; o["label"] = label; r << o; };
    if (!a["admin"].toBool() && b["admin"].toBool()) add("state", QObject::tr("Adapter einschalten"), {{"on", true}});
    // Protokolle zuerst: ohne IPv6 ließen sich keine IPv6-Werte setzen
    const auto ba = a["bind"].toArray(), bb = b["bind"].toArray(); for (int i = 0; i < ba.size() && i < bb.size(); ++i) { const auto x = ba[i].toObject(), y = bb[i].toObject(); if (x["on"] != y["on"]) add("bind", (y["on"].toBool() ? QObject::tr("Einschalten: %1") : QObject::tr("Ausschalten: %1")).arg(y["name"].toString()), {{"id", y["id"]}, {"on", y["on"]}}); }
    const auto pa = a["adv"].toArray(), pb = b["adv"].toArray(); bool adv = false;
    for (int i = 0; i < pa.size() && i < pb.size(); ++i) {
        const auto x = pa[i].toObject(), y = pb[i].toObject(); if (x["value"] == y["value"]) continue; adv = true;
        const auto text = [](const QJsonObject &p) { const QString v = p["value"].toString(); for (const auto &c : p["choices"].toArray()) if (c.toObject()["v"].toString() == v) return c.toObject()["t"].toString(); return v.isEmpty() ? QObject::tr("nicht gesetzt") : v; };
        add("adv", QObject::tr("%1: %2 → %3").arg(y["name"].toString(), text(x), text(y)), {{"key", y["key"]}, {"value", y["value"]}});
    }
    if (adv) add("restart", QObject::tr("Adapter neu starten"));
    for (bool six : {false, true}) {
        const char *k = six ? "v6" : "v4"; const auto x = a[k].toObject(), y = b[k].toObject(); const QString n = six ? "IPv6" : "IPv4", fam = six ? "ipv6" : "ipv4"; const auto all = [](const QJsonObject &o) { return list(o["addresses"]).join(", "); };
        if (six) {
            QStringList del = list(x["addresses"]), ins = list(y["addresses"]); for (const QString &s : list(x["addresses"])) if (ins.removeAll(s)) del.removeAll(s);
            if (!del.isEmpty() || !ins.isEmpty()) add("ip6", QObject::tr("IPv6-Adressen: %1").arg(all(y).isEmpty() ? QObject::tr("nur automatisch") : all(y)), {{"remove", QJsonArray::fromStringList(del)}, {"add", QJsonArray::fromStringList(ins)}});
            if (x["gateway"] != y["gateway"]) add("gw6", QObject::tr("IPv6-Gateway: %1").arg(y["gateway"].toString().isEmpty() ? QObject::tr("automatisch") : y["gateway"].toString()), {{"old", x["gateway"]}, {"gateway", y["gateway"]}});
        } else if (x["dhcp"] != y["dhcp"] || (!y["dhcp"].toBool() && (x["addresses"] != y["addresses"] || x["gateway"] != y["gateway"])))
            add("ip4", y["dhcp"].toBool() ? QObject::tr("IPv4-Adresse automatisch beziehen (DHCP)") : QObject::tr("IPv4-Adresse: %1, Gateway %2").arg(all(y), y["gateway"].toString().isEmpty() ? QObject::tr("keins") : y["gateway"].toString()), {{"dhcp", y["dhcp"]}, {"addresses", y["addresses"]}, {"gateway", y["gateway"]}});
        if (x["dnsAuto"] != y["dnsAuto"] || (!y["dnsAuto"].toBool() && x["dns"] != y["dns"])) add(six ? "dns6" : "dns4", QObject::tr("%1-DNS: %2").arg(n, y["dnsAuto"].toBool() ? QObject::tr("automatisch") : list(y["dns"]).join(", ")), {{"dnsAuto", y["dnsAuto"]}, {"dns", y["dns"]}});
        if (x["mtu"] != y["mtu"] && y["mtu"].toInt()) add("mtu", QObject::tr("%1-MTU: %2 → %3").arg(n).arg(x["mtu"].toInt()).arg(y["mtu"].toInt()), {{"family", fam}, {"value", y["mtu"]}});
        if (x["autoMetric"] != y["autoMetric"] || (!y["autoMetric"].toBool() && x["metric"] != y["metric"])) add("metric", QObject::tr("%1-Metrik: %2").arg(n, y["autoMetric"].toBool() ? QObject::tr("automatisch") : QString::number(y["metric"].toInt())), {{"family", fam}, {"auto", y["autoMetric"]}, {"value", y["metric"]}});
    }
    if (a["name"] != b["name"]) add("rename", QObject::tr("Name: %1 → %2").arg(a["name"].toString(), b["name"].toString()), {{"name", b["name"]}});
    if (a["admin"].toBool() && !b["admin"].toBool()) add("state", QObject::tr("Adapter ausschalten"), {{"on", false}});
    return r;
}

void run(QObject *owner, const QString &script, const QJsonObject &data, std::function<void(const QJsonDocument &, const QString &)> done)
{
    QFile f(":/" + script); if (!f.open(QIODevice::ReadOnly)) return done({}, QObject::tr("Skript fehlt"));
    // Skript und Werte gehen getrennt über die Standardeingabe; Werte werden nie als Befehl gelesen.
    const QString boot = QStringLiteral("$ProgressPreference='SilentlyContinue';[Console]::OutputEncoding=[Text.Encoding]::UTF8;$r=New-Object IO.StreamReader([Console]::OpenStandardInput(),[Text.Encoding]::UTF8);$i=$r.ReadToEnd()|ConvertFrom-Json;& ([scriptblock]::Create($i.script)) $i.data");
    auto *p = new QProcess(owner); auto once = std::make_shared<bool>(false); p->setProcessEnvironment(QProcessEnvironment::systemEnvironment());
    const auto end = [p, done, once](const QString &e) { if (std::exchange(*once, true)) return; const auto out = p->readAllStandardOutput(); QJsonParseError pe; const auto j = QJsonDocument::fromJson(out.trimmed(), &pe); QString err = e; if (err.isEmpty() && pe.error) { err = QString::fromUtf8(p->readAllStandardError()).trimmed().left(400); if (err.isEmpty()) err = QObject::tr("Keine verwertbare Antwort von Windows"); } p->deleteLater(); done(j, err); };
    QObject::connect(p, &QProcess::finished, owner, [end] { end({}); }); QObject::connect(p, &QProcess::errorOccurred, owner, [end, p](QProcess::ProcessError e) { if (e == QProcess::FailedToStart) end(p->errorString()); });
    QTimer::singleShot(60000, p, [p, end] { end(QObject::tr("Windows hat nach 60 Sekunden nicht geantwortet")); p->kill(); });
    p->start(qEnvironmentVariable("SystemRoot") + "\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", {"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(boot.utf16()), boot.size() * 2).toBase64())});
    p->write(QJsonDocument(QJsonObject{{"script", QString::fromUtf8(f.readAll()).remove(QChar(0xFEFF))}, {"data", data}}).toJson(QJsonDocument::Compact)); p->closeWriteChannel();
}
}
