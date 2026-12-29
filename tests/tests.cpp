#include "burst.h"
#include <QHostInfo>
#include "brand.h"
#include "capture.h"
#include "config.h"
#include "firewall.h"
#include "netcfg.h"
#include "home.h"
#include "quota.h"
#include "updater.h"
#include "geofence.h"
#include "rulestore.h"
#include "router.h"
#include "lang.h"
#include "line.h"
#include "history.h"
#include "stability.h"
#include "diag.h"
#include "dnstest.h"
#include "shaper.h"
#include "redirect.h"
#include "modes.h"
#define NOMINMAX
#include <winsock2.h>
#include <windows.h>
#include <bcrypt.h>
#include <QSqlQuery>
#include "winsys.h"
#include <QTemporaryDir>
#include <QtTest>
#define NOMINMAX
#include <windows.h>

static const Ip PC = Ip::parse("192.168.0.10"), WEB = Ip::parse("140.82.121.4");
static QByteArray be(int v) { return QByteArray().append(char(v >> 8)).append(char(v)); }
static QByteArray raw(const Ip &i) { return QByteArray(reinterpret_cast<const char *>(i.b.data()), i.v6 ? 16 : 4); }
static Bytes view(const QByteArray &b) { return {reinterpret_cast<const quint8 *>(b.constData()), size_t(b.size())}; }
static QByteArray frame(Ip s, Ip d, int sp, int dp, int proto = 6, int flags = ACK, const QByteArray &body = {})
{
    QByteArray e(12, 0); e += be(0x0800);
    QByteArray h(20, 0); h[0] = 0x45; h[9] = char(proto); h.replace(12, 4, raw(s)); h.replace(16, 4, raw(d));
    QByteArray l = be(sp) + be(dp) + QByteArray(proto == 6 ? 16 : 4, 0); if (proto == 6) { l[12] = 0x50; l[13] = char(flags); }
    return e + h + l + body;
}
static QByteArray qname(const QByteArray &n) { QByteArray r; for (const auto &p : n.split('.')) r += char(p.size()) + p; return r + '\0'; }
static QByteArray dns(const QByteArray &n, Ip a) { return QByteArray::fromHex("000181800001000100000000") + qname(n) + QByteArray::fromHex("00010001c00c000100010000003c0004") + raw(a); }
static QByteArray hello(const QByteArray &n)
{
    const QByteArray ext = QByteArray::fromHex("00170000") + be(0) + be(int(n.size()) + 5) + be(int(n.size()) + 3) + '\0' + be(int(n.size())) + n;
    const QByteArray body = QByteArray(34, 0) + QByteArray::fromHex("00000213010100") + be(int(ext.size())) + ext;
    return QByteArray::fromHex("1603010000010000") + char(body.size()) + body;
}
static Packet pk(const QByteArray &f, int len, qint64 ts) { return *parsePacket(view(f), 1, quint32(len), ts); }

/** Kleiner Gegenpart: antwortet mit fester Kennung und spiegelt danach alles. */
struct Echo : QTcpServer {
    QByteArray got;
    Echo() { listen(QHostAddress::LocalHost); connect(this, &QTcpServer::newConnection, this, [this] { auto *s = nextPendingConnection(); connect(s, &QTcpSocket::readyRead, s, [this, s] { const auto d = s->readAll(); got += d; s->write(d); }); }); }
};

class Tests : public QObject {
    Q_OBJECT
    static QByteArray talk(QTcpSocket &s, const QByteArray &send, qsizetype atLeast)
    {
        s.write(send); QByteArray r; QElapsedTimer t; t.start();
        while (r.size() < atLeast && t.elapsed() < 12000) { QCoreApplication::processEvents(QEventLoop::AllEvents, 20); r += s.readAll(); if (s.state() == QAbstractSocket::UnconnectedState && !s.bytesAvailable()) break; }
        return r;
    }
private slots:
    void ipText()
    {
        QCOMPARE(Ip::parse("2a00:1450:4001:80b::2003").str(), "2a00:1450:4001:80b::2003");
        QCOMPARE(Ip::parse("::ffff:1.2.3.4").str(), "1.2.3.4");
        for (auto [a, s] : {std::pair{"8.8.8.8", Scope::Internet}, {"172.32.0.1", Scope::Internet}, {"172.20.0.1", Scope::Lan}, {"239.1.1.1", Scope::Multicast}, {"fe80::1", Scope::Lan}, {"::1", Scope::Lan}, {"ff02::fb", Scope::Multicast}, {"2a00::1", Scope::Internet}})
            QVERIFY2(scopeOf(Ip::parse(a)) == s, a);
    }
    void languages()
    {
        // Mitgelieferte Pakete: alle gleich vollständig, kein Text wegen falscher Platzhalter verworfen
        const QString own = lang::folder(); lang::Texts en; QVERIFY(lang::read(own + "/en.json", nullptr, nullptr, &en)); QVERIFY(en.size() > 600);
        for (const char *id : {"es", "pl", "el", "fr", "it", "pt", "nl", "tr", "cs", "ro", "ru"}) { lang::Texts t; QString n, l; QVERIFY2(lang::read(own + "/" + id + ".json", &n, &l, &t), id); QCOMPARE(t.size(), en.size()); QVERIFY2(n != id && QLocale(l).language() != QLocale::C, id); for (auto i = en.begin(); i != en.end(); ++i) QVERIFY2(t.contains(i.key()), qPrintable(i.key())); }
        QCOMPARE(lang::packs(own).front().id, QString("de")); QVERIFY(lang::packs(own).size() >= 13);
        QVERIFY(lang::fits("%1 von %L2", "%2 / %1")); QVERIFY(!lang::fits("%1 von %2", "%1")); QVERIFY(!lang::fits("Netz", " "));
        // Eigene Pakete: BOM, unvollständig, kaputt
        QTemporaryDir d; const auto put = [&](const char *n, const QByteArray &b) { QFile f(d.filePath(n)); QVERIFY(f.open(QIODevice::WriteOnly)); f.write(b); };
        QCOMPARE(lang::choose("", d.path(), {"fr-FR"}), QString("de")); // ohne Pakete bleibt es deutsch
        put("en.json", R"({"name":"English","texts":{"Netz":"Network","Leitung":"Line"}})"); put("sv.json", "\xEF\xBB\xBF" R"({"name":"Svenska","locale":"sv","texts":{"Netz":"Nät","%1 von %2":"%1"}})"); put("kaputt.json", "{\"texts\": {"); put("leer.json", "{}"); put("de.json", R"({"texts":{"Netz":"x"}})");
        const auto l = lang::packs(d.path()); QCOMPARE(int(l.size()), 3); QCOMPARE(l[2].name, QString("Svenska"));
        QCOMPARE(lang::choose("SV", d.path(), {"de-DE"}), QString("sv")); QCOMPARE(lang::choose("", d.path(), {"sv-FI", "de"}), QString("sv")); QCOMPARE(lang::choose("weg", d.path(), {"de-AT"}), QString("de")); QCOMPARE(lang::choose("", d.path(), {"ja-JP"}), QString("en"));
        lang::install("sv", d.path()); const auto tr = [](const char *s) { return QCoreApplication::translate("Tests", s); }; const QString a = tr("Netz"), b = tr("Leitung"), c = tr("%1 von %2"); const QLocale loc;
        for (auto *t : qApp->findChildren<QTranslator *>()) { qApp->removeTranslator(t); delete t; } QLocale::setDefault(QLocale::system());
        QCOMPARE(a, QString::fromUtf8("Nät")); QCOMPARE(b, QString("Line")); QCOMPARE(c, QString("%1 von %2")); QCOMPARE(loc.language(), QLocale::Swedish);
    }
    void names()
    {
        const auto d = parseDns(view(dns("GitHub.com", WEB))); QVERIFY(d); QCOMPARE(d->name, "github.com"); QVERIFY(d->response); QVERIFY(d->ips.at(0) == WEB);
        QCOMPARE(parseSni(view(hello("github.com"))), "github.com"); QCOMPARE(parseSni(view(hello("<b>x</b>"))), "");
    }
    void truncatedAndRandom()
    {
        QList<QByteArray> all{frame(PC, WEB, 1, 443, 6, ACK, hello("github.com")), frame(WEB, PC, 53, 9, 17, 0, dns("a.de", WEB))};
        for (const auto &f : all) for (int i = 0; i < f.size(); ++i) { std::vector<quint8> v(f.begin(), f.begin() + i); parsePacket(v, 1, 0, 0); }
        QRandomGenerator g(42);
        for (int n = 0; n < 60000; ++n) { QByteArray f = all[n % 2]; for (int k = 0; k < 4; ++k) f[g.bounded(f.size())] = char(g.bounded(256)); std::vector<quint8> v(f.begin(), f.end()); parsePacket(v, 1, 0, 0); }
    }
    void flowsAndProcesses()
    {
        FlowTable t; t.local = {PC}; t.procInfo = [](quint32 p) { return ProcInfo{p, p == 77 ? "chrome.exe" : "svchost.exe", "C:\\x.exe", p == 900 ? "TermService" : ""}; };
        const Ip evil = Ip::parse("9.9.9.9");
        t.add(pk(frame(Ip::parse("192.168.0.1"), PC, 53, 6000, 17, 0, dns("github.com", WEB)), 90, 1));
        t.add(pk(frame(PC, WEB, 5000, 443, 6, SYN), 60, 1000)); t.add(pk(frame(WEB, PC, 443, 5000, 6, SYN | ACK), 1500, 1010)); t.add(pk(frame(evil, PC, 777, 3389, 6, SYN), 60, 1020));
        t.applyConnections({{6, {}, 3389, {}, 0, 900, true}, {6, PC, 5000, WEB, 443, 77, false}, {6, PC, 3389, evil, 777, 900, false}}, 1030); t.tick(1100);
        const auto a = t.flows()[{6, PC, 5000, WEB, 443}], b = t.flows()[{6, PC, 3389, evil, 777}];
        QCOMPARE(a->label(), "chrome"); QCOMPARE(a->host, "github.com"); QCOMPARE(a->up, 60u); QCOMPARE(a->down, 1500u); QVERIFY(a->origin == Origin::Out);
        QCOMPARE(b->label(), "svchost · TermService"); QVERIFY(b->external());
        t.setOwner(5001, {5, "firefox.exe", "C:\\f.exe", ""}, "example.org", "Tor");
        t.applyConnections({{6, PC, 5001, WEB, 9050, 1, false}, {6, PC, 5000, WEB, 443, 77, false}}, 1200);
        QCOMPARE(t.flows()[(FlowKey{6, PC, 5001, WEB, 9050})]->label(), "firefox"); QCOMPARE(t.flows()[(FlowKey{6, PC, 5001, WEB, 9050})]->via, "Tor");
        t.applyConnections({{6, PC, 5000, WEB, 443, 77, false}}, 500000); t.tick(500000);
        QCOMPARE(t.flows().size(), 1); // Ruhende bleibt, beendete verschwinden
    }
    void geo()
    {
        Geo g; QVERIFY(g.open(QFINDTESTDATA("../data")));
        const auto a = g.find(WEB), b = g.find(Ip::parse("2a00:1450:4001:80b::200e"));
        QCOMPARE(a.city, "Frankfurt am Main"); QCOMPARE(a.code, "DE"); QCOMPARE(a.org, "GitHub, Inc."); QCOMPARE(b.org, "Google LLC"); QCOMPARE(b.city, "Frankfurt am Main"); QVERIFY(g.find(PC).code.isEmpty());
    }
    void config()
    {
        QTemporaryDir d; const QString f = d.path() + "/a/config.json"; Config c;
        c.rules.push_back({"C:\\A.exe", "1.2.3.4", "a.de", 443, 1, true, true, 5}); c.proxies.push_back({"P", "http", "h", "u", "geheim", 8080}); c.routes.push_back({"chrome.exe", "example.org", "P"}); c.catchAll = c.gaming = true; c.reserve = 5e5; c.games["c:\\g.exe"] = false; c.closeToTray = false; c.allowedOut = {"c:\\a.exe"}; c.allowedIn = {"system"}; c.learned = true; c.widget = false; c.shape.on = true; c.shape.mode = shape::FqCodel; c.shape.down = 5e6; c.shape.jitter = false; c.bands["c:\\a.exe"].limit[1] = 1000; c.bands["c:\\a.exe"].prio = 2; c.widgetPlaced = true; c.widgetX = -1500; c.widgetY = 40;
        QVERIFY(c.save(f)); QFile r(f); QVERIFY(r.open(QIODevice::ReadOnly)); QVERIFY(!r.readAll().contains("geheim"));
        Config n; n.load(f); QVERIFY(n.catchAll && n.gaming && !n.streaming && n.reserve == 5e5 && n.games == c.games); QCOMPARE(n.proxies.at(0).pass, "geheim"); QVERIFY(n.rules.at(0).same(c.rules.at(0))); QCOMPARE(n.rules.at(0).until, 5); QVERIFY(!n.closeToTray); QVERIFY(n.shape.on && n.shape.mode == shape::FqCodel && n.shape.down == 5e6 && !n.shape.jitter && n.shape.dynamic); QVERIFY(n.bands == c.bands); QVERIFY(!n.widget && n.widgetPlaced && n.widgetX == -1500 && n.widgetY == 40); QVERIFY(n.ask && n.learned && n.allowedOut == c.allowedOut && n.allowedIn == c.allowedIn);
        QCOMPARE(n.routeFor("Chrome.exe", "www.example.org"), "P"); QCOMPARE(n.routeFor("chrome.exe", "badexample.org"), "direct"); QCOMPARE(n.routeFor("x.exe", "example.org"), "direct");
        QVERIFY(n.rules.at(0).matches("c:/a.exe", "1.2.3.4", "", 443, true)); QVERIFY(!n.rules.at(0).matches("c:/a.exe", "1.2.3.4", "", 443, false)); QVERIFY(!n.rules.at(0).matches("c:/b.exe", "1.2.3.4", "", 443, true));
    }
    void portRules()
    {
        int a = 0, b = 0; QVERIFY(FwRule::parsePorts("27015", a, b)); QCOMPARE(a, 27015); QCOMPARE(b, 27015); QVERIFY(FwRule::parsePorts(" 27000 - 27050 ", a, b)); QCOMPARE(b, 27050);
        for (const char *bad : {"", "0", "70000", "5-3", "1-2-3", "abc", "80-"}) QVERIFY2(!FwRule::parsePorts(bad, a, b), bad);
        FwRule r; r.lport = 100; r.lportTo = 110; r.proto = 6; r.dir = 2; QVERIFY(r.usable()); QVERIFY(r.matches("", "1.2.3.4", "", 5, false, 105, 6)); QVERIFY(!r.matches("", "1.2.3.4", "", 5, false, 111, 6)); QVERIFY(!r.matches("", "1.2.3.4", "", 5, false, 105, 17)); QVERIFY(!r.matches("", "1.2.3.4", "", 105, true));
        r.allow = true; r.lanOnly = true; r.until = 9; QVERIFY(!r.matches("", "1.2.3.4", "", 5, false, 105, 6)); // Freigabe sperrt nie
        QTemporaryDir d; Config c; c.rules = {r}; QVERIFY(c.save(d.path() + "/c.json")); Config n; n.load(d.path() + "/c.json"); QVERIFY(n.rules.at(0).same(r)); QCOMPARE(n.rules.at(0).until, 9); FwRule empty; empty.allow = true; QVERIFY(!empty.usable());
    }
    void permissions()
    {
        Config c; const QString p = "C:\\X\\App.exe"; QCOMPARE(c.permission(p, false), Config::Ask);
        c.setPermission(p, false, Config::Allowed); QCOMPARE(c.permission("c:/x/app.exe", false), Config::Allowed); QCOMPARE(c.permission(p, true), Config::Ask);
        c.setPermission(p, false, Config::Blocked); QCOMPARE(c.permission(p, false), Config::Blocked); QVERIFY(c.allowedOut.isEmpty()); QCOMPARE(c.permission(p, true), Config::Ask);
        c.setPermission(p, false, Config::Ask); QVERIFY(c.rules.empty());
        FwRule both; both.path = p; FwRule one; one.path = p; one.ip = "1.2.3.4"; c.rules = {both, one}; QCOMPARE(c.permission(p, true), Config::Blocked);
        c.setPermission(p, false, Config::Allowed); QCOMPARE(c.permission(p, false), Config::Allowed); QCOMPARE(c.permission(p, true), Config::Blocked); QCOMPARE(c.rules.size(), 2u); // Adressregel bleibt
        c.setPermission("system", true, Config::Allowed); QCOMPARE(c.permission("System", true), Config::Allowed);
    }
    void adapterDiff()
    {
        QCOMPARE(netcfg::prefixOf("255.255.255.0"), 24); QCOMPARE(netcfg::prefixOf("20"), 20); QCOMPARE(netcfg::prefixOf("255.0.255.0"), -1); QCOMPARE(netcfg::prefixOf("33"), -1); QCOMPARE(netcfg::maskOf(20), "255.255.240.0");
        const QJsonObject a = QJsonDocument::fromJson(R"({"index":7,"name":"LAN","admin":true,"v4":{"dhcp":true,"addresses":["192.168.0.5/24"],"gateway":"192.168.0.1","dnsAuto":true,"dns":[],"mtu":9000,"autoMetric":true,"metric":25},"v6":{"addresses":["fd00::1/64"],"gateway":"","dnsAuto":true,"dns":[],"mtu":1500,"autoMetric":true,"metric":25},
            "adv":[{"key":"*JumboPacket","name":"Jumbo Packet","value":"9014","numeric":true,"min":1514,"max":9014,"step":1,"base":10,"choices":[]},{"key":"*LSO","name":"LSO","value":"0","choices":[{"v":"0","t":"Aus"},{"v":"1","t":"An"}]}],"bind":[{"id":"ms_tcpip6","name":"IPv6","on":false}]})").object();
        QCOMPARE(netcfg::validate(a), ""); QVERIFY(netcfg::diff(a, a).isEmpty());
        QJsonObject b = a, v4 = a["v4"].toObject(), v6 = a["v6"].toObject(); v4["dhcp"] = false; v4["addresses"] = QJsonArray{"192.168.0.50/20", "10.0.0.5/8"}; v4["dnsAuto"] = false; v4["dns"] = QJsonArray{"1.1.1.1", "9.9.9.9"}; v4["mtu"] = 1500; v4["autoMetric"] = false; v4["metric"] = 5; b["v4"] = v4; v6["addresses"] = QJsonArray{"fd00::2/64"}; b["v6"] = v6;
        auto adv = a["adv"].toArray(); auto j = adv[0].toObject(); j["value"] = "1514"; adv[0] = j; b["adv"] = adv; auto bind = a["bind"].toArray(); auto p = bind[0].toObject(); p["on"] = true; bind[0] = p; b["bind"] = bind; b["name"] = "Büro & Co"; QCOMPARE(netcfg::validate(b), "");
        const auto dry = [&](const QJsonArray &c) { QFile f(QFINDTESTDATA("../res/net_apply.ps1")); if (!f.open(QIODevice::ReadOnly)) return QStringList{"?"}; QTemporaryDir d; QFile in(d.filePath("d.json")); if (!in.open(QIODevice::WriteOnly)) return QStringList{"?"}; in.write(QJsonDocument(QJsonObject{{"index", 7}, {"name", "LAN"}, {"dry", true}, {"changes", c}}).toJson()); in.close();
            QProcess ps; ps.start("powershell", {"-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8; & '" + f.fileName() + "' (Get-Content -Raw -Encoding UTF8 '" + in.fileName() + "' | ConvertFrom-Json)"}); ps.waitForFinished(20000); const auto o = QJsonDocument::fromJson(ps.readAllStandardOutput()).object(); QStringList l; for (const auto &x : o["errors"].toArray()) l << "FEHLER " + x.toString(); for (const auto &x : o["log"].toArray()) l << x.toString(); return l; };
        const QStringList f = dry(netcfg::diff(a, b)), r = dry(netcfg::diff(b, a));
        QCOMPARE(f, (QStringList{"Enable-NetAdapterBinding ms_tcpip6", "Set-NetAdapterAdvancedProperty *JumboPacket=1514", "Restart-NetAdapter 'LAN'", "netsh interface ipv4 set address name=7 source=static address=192.168.0.50 mask=255.255.240.0 gateway=192.168.0.1", "netsh interface ipv4 add address name=7 address=10.0.0.5 mask=255.0.0.0", "netsh interface ipv4 set dnsservers name=7 source=static address=1.1.1.1 validate=no", "netsh interface ipv4 add dnsservers name=7 address=9.9.9.9 index=2 validate=no", "netsh interface ipv4 set subinterface interface=7 mtu=1500 store=persistent", "netsh interface ipv4 set interface interface=7 metric=5", "netsh interface ipv6 delete address interface=7 address=fd00::1", "netsh interface ipv6 add address interface=7 address=fd00::2/64", "Rename-NetAdapter 'LAN' -> 'Büro & Co'"}));
        QVERIFY(r.contains("netsh interface ipv4 set address name=7 source=dhcp")); QVERIFY(r.contains("netsh interface ipv4 set dnsservers name=7 source=dhcp validate=no")); QVERIFY(r.contains("netsh interface ipv4 set subinterface interface=7 mtu=9000 store=persistent")); QVERIFY(r.contains("Disable-NetAdapterBinding ms_tcpip6")); QCOMPARE(r.filter("FEHLER"), QStringList());
        const auto bad = [&](const char *k, const QJsonValue &v) { QJsonObject x = b, y = b["v4"].toObject(); y[k] = v; x["v4"] = y; return !netcfg::validate(x).isEmpty(); };
        QVERIFY(bad("addresses", QJsonArray{"192.168.0.300/24"})); QVERIFY(bad("addresses", QJsonArray{"192.168.0.3/-1"})); QVERIFY(bad("addresses", QJsonArray{"fd00::1/64"})); QVERIFY(bad("gateway", "x & calc")); QVERIFY(bad("dns", QJsonArray())); QVERIFY(bad("mtu", 100)); QVERIFY(bad("metric", 0));
    }
    void adaptersReal() // liest nur
    {
        QObject o; QEventLoop l; QJsonArray all; QString err; netcfg::run(&o, "net_read.ps1", {}, [&](const QJsonDocument &d, const QString &e) { all = d.array(); err = e; l.quit(); }); l.exec();
        QCOMPARE(err, ""); QVERIFY(!all.isEmpty());
        for (const auto &x : all) { const auto a = x.toObject(); QVERIFY(netcfg::diff(a, a).isEmpty()); const QString v = netcfg::validate(a); qInfo().noquote() << "Adapter" << a["name"].toString() << a["adv"].toArray().size() << "Werte" << (v.isEmpty() ? "gueltig" : v); }
    }
    void rtpDetection()
    {
        const auto udp = [](QByteArray body, quint16 port) { QByteArray d = QByteArray::fromHex("4500000000000000401100000a0000010a000002"); d += char(port >> 8); d += char(port & 255); d += QByteArray::fromHex("c00000000000"); d += body; const auto p = parsePacket(Bytes(reinterpret_cast<const quint8 *>(d.constData()), size_t(d.size())), 12, quint32(d.size()), 1000); return p; };
        const auto rtp = [](quint16 seq, quint32 ssrc) { QByteArray b = QByteArray::fromHex("906f"); b += char(seq >> 8); b += char(seq & 255); b += QByteArray(4, 1); for (int s : {24, 16, 8, 0}) b += char(ssrc >> s & 255); return b + QByteArray(80, 'x'); };
        FlowTable t; t.local.insert(Ip::parse("10.0.0.2")); FlowPtr f; const auto feed = [&](const QByteArray &b, quint16 port) { const auto p = udp(b, port); QVERIFY(p); t.add(*p); };
        for (int i = 0; i < 40; ++i) if (i % 10 != 5) { feed(rtp(quint16(65520 + i), 7), 5000); feed(rtp(quint16(100 + i), 9), 5000); } // zwei Ströme, Überlauf, 10 % Verlust
        QRandomGenerator g(1); for (int i = 0; i < 400; ++i) { QByteArray b(60, 0); for (char &c : b) c = char(g.bounded(256)); b[0] = char(0x80 | (b[0] & 63)); feed(b, 6000); }
        for (int i = 0; i < 40; ++i) { feed(rtp(quint16(i), 7), 443); QByteArray q(60, 0); for (char &c : q) c = char(g.bounded(256)); q[0] = char(0x40 | (q[0] & 63)); feed(q, 4430); } // RTP darf auch über 443 laufen, QUIC beginnt anders
        int seen = 0; for (const auto &x : t.flows()) { if (x->key.rport == 443) { ++seen; QVERIFY(x->realtime()); } else if (x->key.rport == 5000) { ++seen; QVERIFY(x->realtime()); QVERIFY(std::abs(x->rtp[0].loss() - 10) < 1.5); QCOMPARE(x->service(), "Echtzeit (Sprache)"); } else { ++seen; QVERIFY(!x->realtime()); } } QCOMPARE(seen, 4);
    }
    void callEnvelopes() // Teams, Zoom und voll verschlüsselte Anrufe
    {
        const auto rtp = [](int seq) { QByteArray b = QByteArray::fromHex("906f"); b += char(seq >> 8 & 255); b += char(seq & 255); b += QByteArray(4, 1) + QByteArray::fromHex("00000007"); return b + QByteArray(80, 'x'); }; const auto be = [](int v) { return QByteArray() + char(v >> 8 & 255) + char(v & 255); };
        const auto head = [](const QByteArray &b) { return parseRtp(Bytes(reinterpret_cast<const quint8 *>(b.constData()), size_t(b.size()))); }; const QByteArray r = rtp(77);
        const QByteArray channel = be(0x4001) + be(int(r.size())) + r, data = be(0x0017) + be(int(r.size()) + 16) + QByteArray::fromHex("2112a442") + QByteArray(12, 3) + be(0x0012) + be(8) + QByteArray(8, 4) + be(0x0013) + be(int(r.size())) + r, sfu = QByteArray::fromHex("0500010000000000");
        for (const QByteArray &b : {r, channel, data, sfu + char(15) + QByteArray(18, 0) + r, sfu + char(16) + QByteArray(23, 0) + r, char(16) + QByteArray(23, 0) + r, char(13) + QByteArray(26, 0) + r}) { const auto h = head(b); QVERIFY2(h, b.toHex()); QCOMPARE(int(h->seq), 77); QCOMPARE(h->ssrc, 7u); }
        for (const QByteArray &b : {QByteArray(), QByteArray(11, char(0x80)), be(0x4001) + be(500) + r, data.left(22), data.left(30), be(0x0017) + be(4) + QByteArray::fromHex("2112a442") + QByteArray(12, 3) + be(0x0013) + be(4), sfu + char(15) + QByteArray(20, 0), QByteArray::fromHex("80c8") + QByteArray(40, 0)}) QVERIFY2(!head(b), b.toHex());
        const QByteArray report = QByteArray::fromHex("81c9000700000009") + QByteArray(44, 'y'), sender = QByteArray::fromHex("80c80006000000aa") + QByteArray(40, 'y'); for (const QByteArray &b : {report, sender, be(0x4001) + be(int(report.size())) + report}) { const auto h = head(b); QVERIFY(h && h->control); } // Discord im stillen Kanal
        { RtpTrack k; const auto h = head(report); k.add(*h, 1); k.add(*h, 2); QVERIFY(!k.reports()); k.add(*h, 3); QVERIFY(k.reports()); QVERIFY(!k.sure()); QCOMPARE(k.loss(), -1.); }
        FlowTable t; const Ip me = Ip::parse("10.0.0.2"); t.local.insert(me); t.procInfo = [](quint32 pid) { ProcInfo p; p.pid = pid; p.exe = pid == 1 ? "Telegram.exe" : "spiel.exe"; return p; }; t.applyConnections({}, 1000); std::vector<ConnRow> rows{{17, me, 5001, {}, 0, 1, false}, {17, me, 5002, {}, 0, 2, false}, {17, me, 5003, {}, 0, 1, false}};
        for (int s = 0; s < 7; ++s) { for (int i = 0; i < 40; ++i) for (int k = 1; k < 4; ++k) { if (k == 3 && i > 3) continue; Packet p; p.src = me; p.dst = Ip::parse("10.0.0.1"); p.proto = 17; p.sport = quint16(5000 + k); p.dport = 9000; p.len = 160; p.ts = 1000 + s * 1000 + i * 25; t.add(p); } t.applyConnections(rows, 2000 + s * 1000); t.tick(2000 + s * 1000); }
        for (const auto &f : t.flows()) { QCOMPARE(f->realtime(), f->key.lport == 5001); if (f->realtime()) { QCOMPARE(f->service(), "Echtzeit (Sprache)"); QCOMPARE(f->lossIn(), -1.); } } QCOMPARE(t.flows().size(), 3); QVERIFY(callProgram("Discord.exe") && callProgram("ms-teams.exe") && callProgram("Zoom.exe") && !callProgram("chrome.exe"));
    }
    void teamspeakDetection()
    {
        const Ip me = Ip::parse("10.0.0.2"), far_ = Ip::parse("10.0.0.1"); QRandomGenerator g(2); FlowTable t; t.local.insert(me);
        const auto feed = [&](bool out, quint16 port, QByteArray b) { QByteArray d = QByteArray::fromHex(out ? "4500000000000000401100000a0000020a000001" : "4500000000000000401100000a0000010a000002"); const auto w = [&](int v) { d += char(v >> 8); d += char(v & 255); }; w(out ? 49152 : port); w(out ? port : 49152); w(0); w(0); d += b; const auto p = parsePacket(Bytes(reinterpret_cast<const quint8 *>(d.constData()), size_t(d.size())), 12, quint32(d.size()), 1000); QVERIFY(p); t.add(*p); };
        const auto voice = [&](bool out, int seq, int type, bool random = true) { QByteArray b; for (int i = 0; i < 8; ++i) b += char(random ? g.bounded(256) : 7); b += char(seq >> 8 & 255); b += char(seq & 255); if (out) b += QByteArray::fromHex("0005"); b += char(type); return b + QByteArray(110, 'x'); };
        const auto at = [&](quint16 port) { for (const auto &f : t.flows()) if (f->key.rport == port) return f; return FlowPtr(); };
        for (int i = 0; i < 60; ++i) { feed(true, 9987, voice(true, 65510 + i, 0)); if (i % 10 != 5) feed(false, 9987, voice(false, 300 + i, 0x40)); } auto f = at(9987); QVERIFY(f->teamspeak() && f->realtime()); QCOMPARE(f->service(), "Echtzeit (Sprache)"); QVERIFY(std::abs(f->lossIn() - 10) < 2); // Überlauf der Nummer und 10 % Verlust
        for (int i = 0; i < 60; ++i) feed(false, 9988, voice(false, i, 0x20)); QVERIFY(at(9988)->teamspeak()); // nur zuhören
        for (int i = 0; i < 60; ++i) { feed(true, 9989, voice(true, i, 0x85)); feed(true, 9990, voice(true, i, 0, false)); feed(true, 443, voice(true, i, 0)); } for (int p : {9989, 9990, 443}) QVERIFY(!at(quint16(p))->realtime()); // Pings, fremdes Protokoll mit festem Anfang, QUIC-Port
        for (int i = 0; i < 8; ++i) { feed(true, 9991, voice(true, i, 0x84, false).left(13)); feed(false, 9992, voice(false, i, 0x85, false).left(11)); feed(true, 9993, voice(true, i * 7, 0x24, false)); } QVERIFY(at(9991)->teamspeak()); QVERIFY(at(9992)->teamspeak()); QVERIFY(!at(9993)->realtime()); QCOMPARE(at(9991)->lossIn(), -1.); // stiller Kanal: nur Pings
        for (int i = 0; i < 3000; ++i) { QByteArray b; for (int k = 0; k < 60; ++k) b += char(g.bounded(256)); feed(i & 1, 6000, b); } QVERIFY(!at(6000)->realtime());
        if (const QString file = qEnvironmentVariable("NM_PCAP"); !file.isEmpty()) { QFile o(file); QVERIFY(o.open(QIODevice::ReadOnly)); const QByteArray d = o.readAll(); FlowTable r; r.local.insert(Ip::parse(qEnvironmentVariable("NM_PCAP_IP"))); for (qsizetype i = 24; i + 16 <= d.size();) { quint32 h[4]; memcpy(h, d.constData() + i, 16); if (const auto p = parsePacket(Bytes(reinterpret_cast<const quint8 *>(d.constData() + i + 16), h[2]), 1, h[3], 1000)) r.add(*p); i += 16 + h[2]; } for (const auto &x : r.flows()) if (x->realtime() || x->pd + x->pu > 500) qInfo().noquote() << "Aufzeichnung: Port" << x->key.rport << x->service() << "TeamSpeak" << x->teamspeak() << "Pakete" << x->pd + x->pu << "Verlust raus" << x->speak[1].t.loss(); }
    }
    void diagLogic()
    {
        using namespace diag; OutageDetector o; QCOMPARE(o.add(1, 0, false), OutageDetector::None); QCOMPARE(o.add(1, 1, false), OutageDetector::None); QCOMPARE(o.add(1, 2, false), OutageDetector::None); QVERIFY(!o.down()); // nie geantwortet
        o.add(0, 3, true); o.add(1, 4, true); o.add(1, 5, false); QCOMPARE(o.add(1, 6, true), OutageDetector::None); o.add(1, 10, false); o.add(1, 11, false); QCOMPARE(o.add(1, 12, false), OutageDetector::Began); QCOMPARE(o.current.start, 10); QVERIFY(!o.current.router); QCOMPARE(o.add(1, 13, false), OutageDetector::None); QCOMPARE(o.add(1, 20, true), OutageDetector::Ended); QCOMPARE(o.current.end, 20);
        for (int i = 0; i < 2; ++i) { o.add(0, 30 + i, false); o.add(1, 30 + i, false); } QCOMPARE(o.add(1, 33, false), OutageDetector::Began); QVERIFY(o.current.router);
        { OutageDetector m; for (int i = 0; i < 3; ++i) m.add(i, 0, true); for (int k = 1; k < 9; ++k) { QCOMPARE(m.add(1, k * 10, false), OutageDetector::None); m.add(2, k * 10, true); } QVERIFY(!m.down()); QVERIFY(!m.answers(1) && m.answers(2)); // nur ein Ziel stumm: kein Ausfall
          for (int k = 1; k < 3; ++k) QCOMPARE(m.add(2, 100 + k, false), OutageDetector::None); QCOMPARE(m.add(2, 103, false), OutageDetector::Began); QCOMPARE(m.current.start, 101); QCOMPARE(m.add(3, 110, true), OutageDetector::Ended); QCOMPARE(m.current.end, 110); } // Ziel 3 hatte nie geantwortet und zählte nicht
        Trace t; t.add({{"10.0.0.1", 1, false}, {}, {"9.9.9.9", 10, true}, {"9.9.9.9", 10, true}}); QVERIFY(t.reached); QCOMPARE(t.hops.size(), size_t(3)); t.add({{"10.0.0.1", 3, false}, {}, {"9.9.9.9", 14, true}}); QCOMPARE(t.hops[1].loss(), 100.); QCOMPARE(t.hops[2].average(), 12.); QCOMPARE(t.hops[2].worst, 14.); QCOMPARE(t.lossFrom(), -1); t.add({{"10.0.0.1", 1, false}, {}, {}}); QCOMPARE(t.hops.size(), size_t(3)); QCOMPARE(t.lossFrom(), 1);
        const QByteArray q = dnsQuery(0x1234, "a.de"); QCOMPARE(q.toHex(), "12340100000100000000000001610264650000010001"); QByteArray a = q; a[2] = char(0x81); a[3] = char(0x80); a[7] = 1; QVERIFY(dnsAnswer(a, 0x1234)); QVERIFY(!dnsAnswer(a, 1)); a[3] = char(0x83); QVERIFY(!dnsAnswer(a, 0x1234)); QVERIFY(!dnsAnswer("x", 1));
        int b = 0; QCOMPARE(channelOf(2437000, &b), 6); QCOMPARE(b, 2); QCOMPARE(channelOf(5180000, &b), 36); QCOMPARE(b, 5); QCOMPARE(channelOf(5955000, &b), 1); QCOMPARE(b, 6); QCOMPARE(channelOf(2484000, &b), 14);
        const std::vector<Bss> l{{"x", "", -40, 90, 6, 2, false}, {"ich", "", -30, 99, 1, 2, true}}; QCOMPARE(congestion(l, 6, 2), 1.); QVERIFY(congestion(l, 1, 2) < 1e-9); QVERIFY(congestion(l, 8, 2) > .5); QCOMPARE(congestion(l, 6, 5), 0.);
        const auto j = QJsonDocument::fromJson(R"({"admin":true,"status":"Up","desc":"X","speed":100000000,"virtual":false,"v4":{"addresses":["192.168.0.2/24"],"dns":["192.168.0.1"],"mtu":9000},"adv":[],"bind":[{"id":"cfosspeed","on":true}]})").object(); Probe p; p.router = 1; p.internet = 12; p.dns = 5; p.mtu = 1500; const auto f = check(j, p); QCOMPARE(std::count_if(f.begin(), f.end(), [](auto &x) { return x.level == 1; }), 4); QCOMPARE(std::count_if(f.begin(), f.end(), [](auto &x) { return x.level == 2; }), 0); p.router = p.internet = -1; QVERIFY(check(j, p)[1].level == 2);
    }
    void speedReal() // nur auf Wunsch, überträgt echte Daten
    {
        if (!qEnvironmentVariableIsSet("NM_SPEED")) QSKIP("NM_SPEED nicht gesetzt"); BloatTest t; t.secIdle = 1; t.secLoad = 3; QSignalSpy done(&t, &BloatTest::finished); t.start(); QVERIFY(done.wait(20000)); const auto &r = t.result(); qInfo() << "Leitung: Speedtest Mbit/s" << r.downRate * 8e-6 << r.upRate * 8e-6 << "Ping" << r.idle << r.down << r.up << "MB" << double(r.bytes) / 1e6 << done[0][0].toString(); QCOMPARE(done[0][0].toString(), "");
    }
    void diagReal()
    {
        diag::Trace t; for (int i = 0; i < 2; ++i) t.add(diag::probe("1.1.1.1", 30)); QStringList l; for (const auto &h : t.hops) l << (h.ip.isEmpty() ? "*" : QString::number(h.average(), 'f', 1)); qInfo().noquote() << "Leitung: Stationen" << l.join(' ') << "erreicht" << t.reached;
        l.clear(); for (const auto &s : diag::dnsServers()) l << s.name + " " + QString::number(diag::askDns(s.ip, "example.com", 1000), 'f', 1); qInfo().noquote() << "Leitung: DNS" << l.join(", "); qInfo() << "Leitung: DNS abgefangen" << diag::dnsIntercepted(); const auto w = diag::wlan(); qInfo() << "Leitung: WLAN vorhanden" << w.present; const auto c = diag::counters(line::route().index); qInfo() << "Leitung: Fehlerzaehler" << c.inErrors << c.outErrors << c.inDiscards << c.outDiscards; QVERIFY(c.inPackets > 0);
    }
    void shaperQueues()
    {
        using namespace shape; const double R = 1.25e6; const auto mk = [](int app, uint64_t flow, uint32_t n = 1500, bool rt = false) { Pkt p; p.app = app; p.flow = flow; p.size = n; p.realtime = rt; return p; };
        struct Src { int app; uint64_t flow; double rate; bool rt = false; double due = 0; }; // dt 1 ms, Quellen senden mit fester Rate
        const auto run = [&](Queue &q, std::vector<Src> s, double secs, double from, QHash<int, double> *got, double *worst = nullptr, int watch = 99) { Pkt p; double w; for (double t = 0; t < secs; t += .001) { for (auto &x : s) { x.due += x.rate * .001; while (x.due >= 1500) { x.due -= 1500; q.push(mk(x.app, x.flow, 1500, x.rt), t); } } while (q.pop(t, p, w)) if (t >= from) { (*got)[p.app] += p.size / (secs - from); if (worst && p.app == watch) *worst = std::max(*worst, t - p.at); } } };
        const auto near_ = [](double a, double b, double tol) { if (std::abs(a - b) <= b * tol) return true; qInfo() << "ist" << a << "soll" << b; return false; };
        { Queue q; q.rate = R; QHash<int, double> g; run(q, {{1, 1, 3 * R}}, 6, 1, &g); QVERIFY(near_(g[1], R, .02)); QVERIFY(q.drops() > 0); }
        std::vector<Src> many{{2, 99, R}}; for (int i = 0; i < 10; ++i) many.push_back({1, uint64_t(i), R / 5});
        { Queue q; q.rate = R; QHash<int, double> g; run(q, many, 6, 1, &g); QVERIFY(near_(g[1], R / 2, .06)); QVERIFY(near_(g[2], R / 2, .06)); } // CAKE: je Programm gerecht
        { Queue q; q.rate = R; q.mode = FqCodel; QHash<int, double> g; run(q, many, 6, 1, &g); QVERIFY(near_(g[2], R / 11, .15)); } // FQ-CoDel: je Verbindung gerecht
        { Queue q; q.rate = R; Band b; b.limit[0] = R / 10; q.setBand(1, b); QHash<int, double> g; run(q, {{1, 1, R}, {2, 2, 2 * R}}, 6, 1, &g); QVERIFY(near_(g[1], R / 10, .03)); QVERIFY(near_(g[2], R * .9, .03)); }
        { Queue q; Band b; b.limit[0] = R / 10; q.setBand(1, b); QHash<int, double> g; run(q, {{1, 1, R}, {2, 2, 2 * R}}, 6, 1, &g); QVERIFY(near_(g[1], R / 10, .03)); QVERIFY(near_(g[2], 2 * R, .03)); } // nur Limit, keine Gesamtgrenze
        { Queue q; q.rate = R; Band b; b.least[0] = R * .7; q.setBand(1, b); QHash<int, double> g; run(q, {{1, 1, 2 * R}, {2, 2, 2 * R}, {3, 3, 2 * R}}, 6, 1, &g); QVERIFY(g[1] > R * .68); QVERIFY(g[2] > R * .05); }
        { Queue q; q.rate = R; Band hi, lo; hi.prio = 2; lo.prio = 0; q.setBand(1, hi); q.setBand(2, lo); QHash<int, double> g; run(q, {{1, 1, 2 * R}, {2, 2, 2 * R}}, 6, 1, &g); QVERIFY(near_(g[1] / g[2], 16, .15)); }
        for (Mode m : {Cake, FqCodel}) { Queue q; q.rate = R; q.mode = m; QHash<int, double> g; double worst = 0; run(q, {{1, 1, 3 * R}, {7, 7, 12500, true}}, 8, 1, &g, &worst, 7); QVERIFY(near_(g[7], 12500, .05)); QVERIFY2(worst < .006, qPrintable(QString::number(worst))); } // Anruf neben Vollast
        { Queue q; q.rate = R; QHash<int, double> g; double win = 30, inq = 0, sum = 0; int n = 0; uint64_t last = 0; Pkt p; double w; std::deque<double> back; for (double t = 0; t < 20; t += .001) { while (!back.empty() && back.front() <= t) { back.pop_front(); --inq; win += 1 / win; } if (q.drops() != last) { inq -= double(q.drops() - last); last = q.drops(); win = std::max(2., win * .7); } while (inq < win) { q.push(mk(1, 1), t); ++inq; } while (q.pop(t, p, w)) { back.push_back(t + .02); if (t > 8) { sum += t - p.at; ++n; } } } QVERIFY2(sum / n < .015, qPrintable(QString::number(sum / n))); QVERIFY(n * 1500 / 12. > R * .9); } // TCP-artiger Sender: kurze Schlange, volle Rate
        { Queue q; q.rate = 1; q.maxBytes = 15000; for (int i = 0; i < 100; ++i) q.push(mk(1, 1), 0); QVERIFY(q.bytes() <= 15000); Pkt p; int n = 0; while (q.popAny(p)) ++n; QCOMPARE(n, 10); QCOMPARE(q.bytes(), size_t(0)); }
        RateControl r; r.base = 100; double t = 0; for (int i = 0; i < 20; ++i) r.ping(12, t += .2, .9); QVERIFY(r.rate() >= 100); for (int i = 0; i < 20; ++i) r.ping(60, t += .2, .9); const double low = r.rate(); QVERIFY(low < 60 && low >= 25); for (int i = 0; i < 400; ++i) r.ping(12, t += .2, .9); QVERIFY(r.rate() > 100 && r.rate() <= 108.1);
        RateControl j; j.base = 100; t = 0; for (int i = 0; i < 100; ++i) j.ping(i % 2 ? 12 : 30, t += .2, .9); RateControl k; k.base = 100; k.dynamic = false; for (int i = 0; i < 50; ++i) k.ping(200, t += .2, 1); QCOMPARE(k.rate(), 100.); RateControl idle; idle.base = 100; for (int i = 0; i < 50; ++i) idle.ping(i < 5 ? 10 : 90, t += .2, .1); QCOMPARE(idle.rate(), 100.); // ohne eigene Last nicht drosseln
    }
    void shaperDynamic() // Regelung an einer nachgebildeten Leitung: Ping alle 200 ms, eigene Warteschlange, fremde Störungen
    {
        struct Line { shape::RateControl r; double t = 0, queue = 0, low = 9, sum = 0, late = 0; int n = 0; Line() { r.base = 1; }
            void run(double secs, double demand, double capacity, const std::function<double(double)> &extra = {}) { low = 9; sum = late = 0; n = 0; const double from = t; while (t - from < secs - 1e-9) { t += .2; const double sent = std::min(demand, r.rate()); queue = std::clamp(queue + (sent - capacity) * .2, 0., capacity * .3); const double own = queue / capacity * 1000; r.ping(12 + own + (extra ? extra(t - from) : 0), t, sent / r.rate()); low = std::min(low, r.factor()); sum += r.factor(); late += own; ++n; } } };
        const auto show = [](const char *n, const Line &l) { qInfo() << "Regelung:" << n << "jetzt" << l.r.factor() << "tiefster" << l.low << "Mittel" << l.sum / l.n << "eigene ms" << l.late / l.n; }; const auto spike = [](double t) { return t < .9 ? 40. : 0.; }; const auto high = [](double) { return 60.; };
        Line a; a.run(5, 0, 1.2); for (int i = 0; i < 15; ++i) { a.run(3, 2, 1.2, spike); a.run(3, 0, 1.2); } show("kurze Downloads", a);
        Line b; b.run(5, 0, 1.2); b.run(8, 2, 1.2, high); const double cut = b.r.factor(); b.run(30, .15, 1.2); show("mittlere Last danach", b);
        Line c; c.run(5, 0, 1.2); c.run(8, 2, 1.2, high); c.run(30, 0, 1.2); show("Leerlauf danach", c);
        Line d; d.run(5, 0, 1.2); d.run(60, 2, 1.2, [](double) { return 30.; }); show("Ping dauerhaft hoeher", d);
        Line e; e.run(5, 0, 1.2); e.run(60, 2, 1.2, [](double t) { const int i = int(t * 5 + .5) % 3; return i == 1 ? 20. : i == 2 ? 6. : 0.; }); show("nur Schwankung", e);
        Line f; f.run(5, 0, 1.2); f.run(20, 2, .5); f.run(60, 2, .5); show("Leitung wirklich halb so schnell", f);
        // An der echten Leitung gemessen: unter Last schwankt der Ping, aber bei 750 und 250 Mbit/s gleich stark
        const auto noise = [](double t) { static const double v[] = {14, 16, 14, 5, 14, 18, 14, 24, 2, 28, 17, 27, 28, 35, 42, 6, 20, 26, 0, 2, 5, 12, 15, 19}; return v[(int(t * 5 + .5) * 7 + int(t)) % 24]; }; const auto steady = [](double t) { static const double v[] = {14, 16, 14, 5, 14, 18, 14, 24, 2, 28, 17, 27, 28, 35, 42, 6, 20, 26, 0, 2, 5, 12, 15, 19}; return v[int(t * 2 + .5) % 24]; };
        Line g; g.run(5, 0, 1.2); g.run(60, 2, 1.2, noise); show("Unruhe unabhaengig vom Tempo", g); Line g2; g2.run(5, 0, 1.2); g2.run(60, 2, 1.2, steady); show("Messreihe", g2);
        Line h; h.run(5, 0, 1.2); h.run(20, 2, .85); h.run(60, 2, .85); show("Leitung etwas zu langsam", h); Line k; k.run(5, 0, 1.2); k.run(60, 2, 1.2, steady); k.run(20, 2, .5); k.run(60, 2, .5); show("nach Unruhe halbe Leitung", k);
        QVERIFY(g.sum / g.n > .8); QVERIFY(g2.sum / g2.n > .8); QVERIFY(h.sum / h.n > .7 && h.sum / h.n < .9 && h.late / h.n < 20); QVERIFY(k.sum / k.n > .4 && k.sum / k.n < .56 && k.late / k.n < 60);
        QVERIFY(cut < .5); QVERIFY(a.r.factor() > .85); QVERIFY(b.r.factor() > .95); QVERIFY(c.r.factor() > .95); QVERIFY(d.r.factor() > .9); QVERIFY(e.low >= .69 && e.low < .75); QVERIFY(f.sum / f.n > .4 && f.sum / f.n < .56 && f.late / f.n < 20);
    }
    void shaperFilter()
    {
        const QString dir = QFINDTESTDATA("../third_party/windivert"); QString e; QVERIFY2(shape::Driver::filterValid(dir, &e), qPrintable(e));
        const auto ip4 = [](const char *s, const char *d, int proto = 6) { std::vector<uint8_t> p(60, 0); p[0] = 0x45; p[3] = 60; p[8] = 64; p[9] = uint8_t(proto); const Ip a = Ip::parse(s), b = Ip::parse(d); for (int i = 0; i < 4; ++i) { p[size_t(12 + i)] = a.b[size_t(i)]; p[size_t(16 + i)] = b.b[size_t(i)]; } p[20] = 200; p[21] = 10; p[22] = 1; p[23] = 187; p[32] = 0x50; return p; };
        const auto hit = [&](const char *s, const char *d, bool out) { return shape::Driver::filterMatches(dir, ip4(s, d), out); };
        QVERIFY(hit("192.168.0.200", "1.1.1.1", true)); QVERIFY(hit("1.1.1.1", "192.168.0.200", false)); for (const char *x : {"192.168.0.1", "10.1.2.3", "172.20.0.1", "169.254.1.1", "239.255.255.250", "255.255.255.255"}) { QVERIFY2(!hit("192.168.0.200", x, true), x); } QVERIFY(hit("192.168.0.200", "172.32.0.1", true)); QVERIFY(!hit("192.168.0.7", "192.168.0.200", false));
        shape::Pkt p, q; quint32 port; const auto o = ip4("192.168.0.200", "1.1.1.1"); QVERIFY(shape::Driver::parse(o.data(), o.size(), true, p, port)); QCOMPARE(port, quint32(6 << 16 | (200 << 8 | 10))); QVERIFY(shape::Driver::parse(o.data(), o.size(), false, q, port)); QCOMPARE(port, quint32(6 << 16 | 443)); QCOMPARE(p.flow, q.flow); QVERIFY(!shape::Driver::parse(o.data(), 10, true, p, port));
    }
    void driverReal() // braucht Adminrechte und NM_DRIVER; drosselt kurz den ganzen Internetverkehr
    {
        if (!qEnvironmentVariableIsSet("NM_DRIVER")) QSKIP("NM_DRIVER nicht gesetzt"); using namespace shape; Driver d; QString e; Settings s; s.on = true; s.down = 12.5e6; s.up = 1.25e6; s.dynamic = false; QVERIFY2(d.start(QFINDTESTDATA("../third_party/windivert"), s, &e), qPrintable(e));
        const auto load = [&](const char *n, double secs) { BloatTest t; t.secIdle = 1; t.secLoad = int(secs); t.streams = 4; QSignalSpy done(&t, &BloatTest::finished); t.start(); done.wait(30000); const auto &r = t.result(); qInfo() << n << "Mbit/s" << r.downRate * 8e-6 << r.upRate * 8e-6 << "Ping" << r.idle << r.down << r.up << "Verlust" << r.loss << (done.isEmpty() ? "keine Antwort" : done[0][0].toString()); return r; };
        const auto a = load("gesamt 100/10", 4); const auto st = d.state(); qInfo() << "Pakete" << st.packets << "verworfen" << st.drops[0] << st.drops[1] << "Wartezeit ms" << st.delay[0] * 1000 << st.delay[1] * 1000;
        Band b; b.limit[0] = 2.5e6; b.limit[1] = 6.25e5; d.setBands({{5, b}}); QTimer m; connect(&m, &QTimer::timeout, this, [&] { QHash<quint32, int> p; for (const auto &c : winsys::connections()) if (c.pid == quint32(QCoreApplication::applicationPid())) p[quint32(c.proto) << 16 | c.lport] = 5; d.setPorts(p, {}); }); m.start(100); const auto c = load("Programm 20/5", 4); m.stop();
        QElapsedTimer t; t.start(); d.stop(); qInfo() << "Stopp ms" << t.elapsed() << "danach Ping" << Pinger::once("1.1.1.1");
        QVERIFY(a.downRate * 8e-6 > 70 && a.downRate * 8e-6 < 100); QVERIFY(a.upRate * 8e-6 > 6 && a.upRate * 8e-6 < 11); QVERIFY(c.downRate * 8e-6 > 12 && c.downRate * 8e-6 < 22); QVERIFY(Pinger::once("1.1.1.1") >= 0);
    }
    void driverFull() // Vergleich ohne und mit Steuerung bei fast voller Leitung, samt CPU-Zeit
    {
        if (!qEnvironmentVariableIsSet("NM_DRIVER")) QSKIP("NM_DRIVER nicht gesetzt"); const auto cpu = [] { FILETIME a, b, k, u; GetProcessTimes(GetCurrentProcess(), &a, &b, &k, &u); const auto v = [](FILETIME f) { return double(quint64(f.dwHighDateTime) << 32 | f.dwLowDateTime) / 1e7; }; return v(k) + v(u); };
        const auto load = [&](const char *n) { BloatTest t; t.secIdle = 1; t.secLoad = 3; QSignalSpy done(&t, &BloatTest::finished); QElapsedTimer c; c.start(); const double p = cpu(); t.start(); done.wait(30000); const auto &r = t.result(); qInfo() << n << "Mbit/s" << r.downRate * 8e-6 << r.upRate * 8e-6 << "Ping" << r.idle << r.down << r.up << "CPU-Kerne" << (cpu() - p) * 1000 / double(c.elapsed()) << (done.isEmpty() ? "keine Antwort" : done[0][0].toString()); return r; };
        const auto a = load("ohne"); shape::Driver d; QString e; shape::Settings s; s.on = true; s.down = a.downRate; s.up = a.upRate; QVERIFY2(d.start(QFINDTESTDATA("../third_party/windivert"), s, &e), qPrintable(e)); Pinger p("1.1.1.1"); p.interval = 200; connect(&p, &Pinger::sample, this, [&](double ms) { d.ping(ms); }); p.start(); const auto b = load("mit"); const auto st = d.state(); qInfo() << "Faktor" << st.factor[0] << st.factor[1] << "verworfen" << st.drops[0] << st.drops[1]; p.stop(); d.stop(); QVERIFY(b.downRate > a.downRate * .4 && b.upRate > a.upRate * .4);
    }
    void lineMath()
    {
        LineStats s; for (int i = 0; i < 10; ++i) s.add(i * 1000, i == 3 ? -1 : i % 2 ? 12 : 10); QCOMPARE(s.loss(), 10.); QVERIFY(std::abs(s.jitter() - 14. / 8) < 1e-9); QVERIFY(std::abs(s.average() - 98. / 9) < 1e-9); s.add(65000, 5); QCOMPARE(s.v.front().t, 5000);
        LineStats none; none.add(0, -1); QCOMPARE(none.average(), -1.); QCOMPARE(none.loss(), 100.); QCOMPARE(LineStats::median({3, 1, 2}), 2.); QCOMPARE(LineStats::median({}), -1.);
        for (int real : {576, 1280, 1420, 1492, 1500, 8999, 9000}) { int n = 0; QCOMPARE(line::searchMtu(576, 9000, [&](int m) { ++n; return m <= real; }), real); QVERIFY(n < 18); } QCOMPARE(line::searchMtu(576, 9000, [](int) { return false; }), 0);
        QCOMPARE(line::grade(0).letter, "A+"); QCOMPARE(line::grade(29).letter, "A"); QCOMPARE(line::grade(199).letter, "C"); QCOMPARE(line::grade(900).letter, "F");
        // P95: Spitzen melden, ohne die Note zu ändern
        QCOMPARE(LineStats::percentile95({}), -1.); QCOMPARE(LineStats::percentile95({9, 1, 5}), 9.); { std::vector<double> v; for (int i = 0; i < 75; ++i) v.push_back(i % 10 ? 22 : 312); QCOMPARE(LineStats::median(v), 22.); QCOMPARE(LineStats::percentile95(v), 312.); }
        BloatTest::Result r; r.idle = 12; r.down = 22; r.up = 20; QVERIFY(!r.spikes(false) && !r.spikes(true)); r.idle95 = 15; r.down95 = 312; r.up95 = 30; QVERIFY(r.spikes(false)); QVERIFY(!r.spikes(true)); QCOMPARE(line::grade(r.added()).letter, "A"); r.idle95 = 300; QVERIFY(!r.spikes(false)); // Spitzen schon in Ruhe: nicht die Last
    }
    void historyStore()
    {
        QTemporaryDir d; const QString f = d.filePath("h.db"); const qint64 t = 1800000000 / 3600 * 3600;
        { History h; QVERIFY2(h.open(f), qPrintable(h.error())); QVERIFY(h.addMinute({t, 100, 10, 12, 1, 0})); QVERIFY(h.addMinute({t + 20, 50, 5, -1, -1, 100})); QVERIFY(h.addMinute({t + 3600, 7, 3, -1, -1, -1})); QVERIFY(h.addUsage(t, {{"a.exe", 10, 1}, {"b's.exe", 100, 2}})); QVERIFY(h.addUsage(t, {{"a.exe", 500, 1}})); }
        History h; QVERIFY(h.open(f)); const auto p = h.points(t, t + 7200, 2); QCOMPARE(p.size(), size_t(2)); QCOMPARE(p[0].down, 150.); QCOMPARE(p[0].ping, 12.); QCOMPARE(p[0].loss, 100.); QCOMPARE(p[1].up, 3.); QCOMPARE(p[1].ping, -1.);
        const auto u = h.programs(t, t, 5); QCOMPARE(u.size(), size_t(2)); QCOMPARE(u[0].name, "a.exe"); QCOMPARE(u[0].down, 510.); h.prune(t + 401LL * 86400); QCOMPARE(h.points(t, t + 7200, 1)[0].down, 0.); QVERIFY(h.programs(t, t, 5).empty());
    }
    void historyRetry() // gesperrte Datei: nichts geht verloren, nichts zählt doppelt
    {
        QTemporaryDir d; const QString f = d.filePath("h.db"); const qint64 t = 1800000000 / 3600 * 3600; History h; QVERIFY(h.open(f)); QVERIFY(h.addUsage(t, {{"a.exe", 1, 0}}));
        { History other; QVERIFY(other.open(f)); } auto db = QSqlDatabase::addDatabase("QSQLITE", "sperre"); db.setDatabaseName(f); QVERIFY(db.open()); { QSqlQuery q(db); QVERIFY(q.exec("BEGIN IMMEDIATE")); }
        QVERIFY(!h.addMinute({t, 100, 10, 12, 1, 0})); QVERIFY(!h.addUsage(t, {{"a.exe", 10, 1}, {"b.exe", 5, 5}})); QVERIFY(!h.addOutage({1, 2, true})); QVERIFY(!h.addTest({t, 1, 2, 3, 4})); QCOMPARE(h.pending(), size_t(4)); QVERIFY(!h.flush()); QCOMPARE(h.pending(), size_t(4)); QVERIFY(!h.error().isEmpty());
        { QSqlQuery q(db); QVERIFY(q.exec("COMMIT")); } db.close(); db = {}; QSqlDatabase::removeDatabase("sperre"); QVERIFY(h.flush()); QCOMPARE(h.pending(), size_t(0)); QVERIFY(h.addMinute({t, 1, 0, -1, -1, -1}));
        QCOMPARE(h.points(t, t + 3600, 1)[0].down, 101.); const auto u = h.programs(t, t, 5); QCOMPARE(u.size(), size_t(2)); QCOMPARE(u[0].down, 11.); QCOMPARE(h.outages(5).size(), size_t(1)); QCOMPARE(h.tests(5).size(), size_t(1));
        // Datei lässt sich anfangs gar nicht öffnen
        const QString sub = d.filePath("fehlt/h.db"); History late; QVERIFY(!late.open(sub)); QVERIFY(!late.addMinute({t, 7, 0, -1, -1, -1})); QVERIFY(QDir().mkpath(d.filePath("fehlt"))); QVERIFY(late.flush()); QCOMPARE(late.points(t, t + 3600, 1)[0].down, 7.);
    }
    void gameModes()
    {
        using namespace modes; for (const char *p : {"D:\\SteamLibrary\\steamapps\\common\\Counter-Strike\\game\\cs2.exe", "C:/Program Files/Epic Games/Fortnite/x/FortniteClient.exe", "C:\\Riot Games\\VALORANT\\live\\VALORANT.exe", "C:\\XboxGames\\Halo\\Content\\halo.exe"}) QVERIFY2(kindOf(p) == Game, p);
        for (const char *p : {"C:\\Program Files\\Epic Games\\Launcher\\x\\Helfer.exe", "C:\\Program Files\\Google\\Chrome\\chrome.exe", "C:\\Windows\\System32\\svchost.exe", "", "D:\\steamapps\\common\\Steamworks Shared\\x.exe"}) QVERIFY2(kindOf(p) == None, p);
        QVERIFY(kindOf("D:\\steamapps\\common\\OBS Studio\\bin\\64bit\\obs64.exe") == Stream); QVERIFY(kindOf("C:\\Steam\\steam.exe") == Bulk); QVERIFY(kindOf("C:\\Spiele\\x.exe") == None); QVERIFY(kindOf("C:\\Spiele\\X.exe", {"c:\\spiele\\x.exe"}) == Game);
        Active a; a.games = {"g"}; a.streams = {"o"}; a.bulk = {"s", "t"}; QMap<QString, shape::Band> own; own["t"].prio = 2; own["x"].least[1] = 1e6; auto b = bands(own, a, 1e6, 1e7); QCOMPARE(b["g"].prio, 2); QCOMPARE(b["s"].prio, 0); QCOMPARE(b["t"].prio, 2); QCOMPARE(b["o"].least[1], 1e6); QCOMPARE(b["x"].least[1], 1e6);
        QCOMPARE(bands(own, a, 1e6, 1.5e6)["o"].least[1], 1.5e6 * .85 - 1e6); QCOMPARE(bands(own, a, 1e6, 0)["o"].least[1], 0.); own["o"].limit[1] = 5e5; QCOMPARE(bands(own, a, 1e6, 1e7)["o"].least[1], 5e5); QVERIFY(bands(own, {}, 1e6, 1e7) == own);
        shape::Settings s; s.mode = shape::FqCodel; QVERIFY(settings(s, a).lowLatency && settings(s, a).mode == shape::Cake); QVERIFY(!settings(s, {}).lowLatency && settings(s, {}).mode == shape::FqCodel);
    }
    void quotaLogic()
    {
        const auto at = [](int y, int m, int d, int h) { return QDateTime(QDate(y, m, d), QTime(h, 0)).toSecsSinceEpoch(); }; const qint64 t = at(2026, 12, 30, 12); // Mittwoch
        QCOMPARE(Quota::begin(Quota::Day, t), at(2026, 12, 30, 0)); QCOMPARE(Quota::begin(Quota::Week, t), at(2026, 12, 28, 0)); QCOMPARE(Quota::begin(Quota::Month, t), at(2026, 12, 1, 0)); QCOMPARE(Quota::end(Quota::Week, t), at(2027, 1, 4, 0)); QCOMPARE(Quota::end(Quota::Month, t), at(2027, 1, 1, 0)); QCOMPARE(Quota::begin(Quota::Week, at(2027, 1, 3, 23)), at(2026, 12, 28, 0));
        QMap<QString, DataLimit> l; l["a.exe"] = {{100, 0, 1000}, true}; Quota q; q.add("a.exe", 5, t); QCOMPARE(q.used("a.exe", 0, t), 0.); for (int p : {0, 1, 2}) q.seed("a.exe", p, 50, t); QVERIFY(q.check(l, t).empty()); q.add("a.exe", 35, t); auto e = q.check(l, t); QCOMPARE(e.size(), size_t(1)); QCOMPARE(e[0].percent, 80); QVERIFY(!e[0].block); QVERIFY(q.check(l, t).empty()); QVERIFY(!q.blockedUntil("a.exe", l["a.exe"], t));
        q.add("a.exe", 20, t); e = q.check(l, t); QCOMPARE(e.size(), size_t(1)); QVERIFY(e[0].percent == 100 && e[0].block); QCOMPARE(q.blockedUntil("a.exe", l["a.exe"], t).value(), at(2026, 12, 31, 0)); Quota r; r.load(q.json()); r.seed("a.exe", 0, 105, t); QVERIFY(r.check(l, t).empty()); // nach Neustart nicht noch einmal
        q.lift("a.exe", l["a.exe"], t); QVERIFY(!q.blockedUntil("a.exe", l["a.exe"], t)); QVERIFY(q.check(l, t).empty()); const qint64 n = t + 86400; QCOMPARE(q.used("a.exe", 0, n), 0.); QCOMPARE(q.used("a.exe", 2, n), 105.); q.add("a.exe", 101, n); QCOMPARE(q.used("a.exe", 0, n), 101.); QCOMPARE(q.check(l, n).size(), size_t(1)); QVERIFY(q.blockedUntil("a.exe", l["a.exe"], n)); l["a.exe"].block = false; QVERIFY(!q.blockedUntil("a.exe", l["a.exe"], n)); q.forget("a.exe"); QCOMPARE(q.used("a.exe", 0, n), 0.);
        QTemporaryDir d; History h; QVERIFY(h.open(d.filePath("h.db"))); QVERIFY(h.addUsage(t, {{"Chrome.exe", 10, 5}})); QVERIFY(h.addUsage(t - 3 * 86400, {{"Chrome.exe", 100, 0}})); QCOMPARE(h.used("chrome.EXE", Quota::begin(0, t)), 15.); QCOMPARE(h.used("chrome.exe", Quota::begin(2, t)), 115.); QCOMPARE(h.used("x.exe", 0), 0.);
        for (int i = 0; i < 60; ++i) { QVERIFY(h.addMinute({at(2026, 12, 30, 8) + i * 60, 0, 0, 10, 1, 0})); QVERIFY(h.addMinute({at(2026, 12, 30, 20) + i * 60, 0, 0, i < 15 ? 90. : 11., 2, i >= 55 ? 5. : 0.})); } QVERIFY(h.addMinute({at(2026, 12, 28, 0), 0, 0, -1, -1, 100})); QVERIFY(h.addMinute({at(2026, 12, 28, 1), 5, 5, -1, -1, -1})); const auto v = h.hours(t - 5 * 86400, t + 86400);
        QCOMPARE(v.size(), size_t(168)); QCOMPARE(v[48 + 8].minutes, 60); QCOMPARE(v[48 + 8].bad, 0); QCOMPARE(v[48 + 20].bad, 20); QCOMPARE(v[0].bad, 1); QCOMPARE(v[1].minutes, 0); // ohne Messung keine Aussage
    }
    void ruleBackup()
    {
        Config c; c.learned = true; FwRule a; a.path = "C:\\a.exe"; a.dir = 2; FwRule b; b.allow = b.lanOnly = true; b.lport = 80; b.lportTo = 90; b.proto = 6; c.rules = {a, b}; c.allowedOut = {"c:\\x.exe", "c:\\b.exe"}; c.ask = false; c.blockInbound = true; QTemporaryDir d; const QString f = d.filePath("s.json"), dir = d.filePath("rules"); QString e; QVERIFY(rulestore::write(f, c.firewallJson(), &e)); QJsonObject o; QVERIFY(rulestore::read(f, &o, &e)); QCOMPARE(o, c.firewallJson());
        Config n; n.setFirewallJson(o); QCOMPARE(n.firewallJson(), c.firewallJson()); QVERIFY(n.rules.size() == 2 && n.rules[1].same(b) && n.rules[1].lanOnly && !n.ask && n.blockInbound); Config m; m.rules = {a}; m.allowedOut = {"c:\\eigen.exe"}; m.setFirewallJson(o, true); QCOMPARE(m.rules.size(), size_t(2)); QCOMPARE(m.allowedOut.size(), 3); QVERIFY(m.ask && !m.blockInbound); // Zusammenführen ändert keine Schalter
        for (const char *bad : {"", "[]", "{\"rules\":[]}", "{\"format\":\"netmonitor-firewall\"}", "{\"format\":\"netmonitor-firewall\",\"version\":9,\"firewall\":{}}"}) { QFile x(d.filePath("x.json")); QVERIFY(x.open(QIODevice::WriteOnly)); x.write(bad); x.close(); e.clear(); QVERIFY(!rulestore::read(x.fileName(), &o, &e)); QVERIFY(!e.isEmpty()); }
        qint64 t = 1767000000000; QVERIFY(rulestore::snapshot(dir, c.firewallJson(), t)); QVERIFY(!rulestore::snapshot(dir, c.firewallJson(), t + 1000)); QVERIFY(QDir(dir).exists()); { QFile x(dir + "/eigene.json"); QVERIFY(x.open(QIODevice::WriteOnly)); } for (int i = 0; i < rulestore::Keep + 5; ++i) { c.allowedIn.insert(QString::number(i)); QVERIFY(rulestore::snapshot(dir, c.firewallJson(), t += 1000)); } const auto v = rulestore::versions(dir); QCOMPARE(int(v.size()), rulestore::Keep); QVERIFY(v[0].at == t && v[0].rules == 2 && v[0].programs == 2 && v[1].at < v[0].at); QVERIFY(QFile::exists(dir + "/eigene.json"));
        c.limits["a.exe"] = {{1, 2, 3}, true}; QVERIFY(c.save(d.filePath("c.json"))); Config k; k.load(d.filePath("c.json")); QVERIFY(k.limits["a.exe"].most[2] == 3 && k.limits["a.exe"].block); QCOMPARE(k.firewallJson(), c.firewallJson());
    }
    void updaterLogic() // Unterschrift, Versionen und ein Download mit Abbrüchen und Begrenzung
    {
        QVERIFY(Updater::newer("1.0.10", "1.0.9") && Updater::newer("1.1", "1.0.9") && Updater::newer("2.0.0", "1.9.9.9")); for (const char *v : {"1.0.3", "1.0", "", "x", "1.0.3-beta", "-1.0.4"}) QVERIFY2(!Updater::newer(v, "1.0.3"), v);
        BCRYPT_ALG_HANDLE a; BCRYPT_KEY_HANDLE k; QVERIFY(BCryptOpenAlgorithmProvider(&a, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) >= 0); QVERIFY(BCryptGenerateKeyPair(a, &k, 256, 0) >= 0 && BCryptFinalizeKeyPair(k, 0) >= 0); QByteArray blob(72, 0); ULONG n = 0; QVERIFY(BCryptExportKey(k, nullptr, BCRYPT_ECCPUBLIC_BLOB, PUCHAR(blob.data()), 72, &n, 0) >= 0); const QByteArray pub = blob.mid(8);
        const auto sign = [&](const QByteArray &d) { QByteArray h = QCryptographicHash::hash(d, QCryptographicHash::Sha256), s(64, 0); ULONG m = 0; BCryptSignHash(k, nullptr, PUCHAR(h.data()), 32, PUCHAR(s.data()), 64, &m, 0); QByteArray r; for (int i : {0, 32}) { QByteArray v = s.mid(i, 32); while (v.size() > 1 && !v[0]) v.remove(0, 1); if (v[0] & 0x80) v.prepend('\0'); r += '\x02'; r += char(v.size()); r += v; } return QByteArray("\x30") + char(r.size()) + r; };
        QByteArray setup(3000000, 0); for (int i = 0; i < setup.size(); ++i) setup[i] = char(i * 7 + (i >> 9)); const auto manifest = [&](const QString &v, const QByteArray &d) { return QJsonDocument(QJsonObject{{"product", "NetMonitor"}, {"version", v}, {"file", "NetMonitor-Setup.exe"}, {"size", double(d.size())}, {"sha256", QString::fromLatin1(QCryptographicHash::hash(d, QCryptographicHash::Sha256).toHex())}}).toJson(QJsonDocument::Compact); };
        const QByteArray good = manifest("9.0.0", setup), sig = sign(good); Updater::Offer o; QString e; QVERIFY(Updater::read(good, sig, "v9.0.0", "1.0.3", &o, &e, pub)); QCOMPARE(o.version, "9.0.0"); QVERIFY(!Updater::read(good, sig, "v9.0.1", "1.0.3", &o, &e, pub)); QVERIFY(!Updater::read(good, sig, "v9.0.0", "9.0.0", &o, &e, pub)); QVERIFY(e.isEmpty()); QVERIFY(!Updater::read(good + ' ', sig, "v9.0.0", "1.0.3", &o, &e, pub)); QVERIFY(!Updater::read(good, sig, "v9.0.0", "1.0.3", &o, &e)); for (const QByteArray &x : {QByteArray(), sig.left(20), sig + 'x', QByteArray(70, 'a')}) QVERIFY(!Updater::verify(good, x, pub)); QVERIFY(Updater::verify(good, sig, pub));
        QTcpServer srv; QVERIFY(srv.listen(QHostAddress::LocalHost)); QByteArray served = good, signature = sig, data = setup; int loads = 0, asks = 0; bool ranges = true; QStringList from;
        connect(&srv, &QTcpServer::newConnection, this, [&] { auto *c = srv.nextPendingConnection(); auto buf = std::make_shared<QByteArray>(); connect(c, &QTcpSocket::readyRead, c, [&, c, buf] { *buf += c->readAll(); if (!buf->contains("\r\n\r\n")) return; const QString q = QString::fromLatin1(*buf), path = q.section(' ', 1, 1); buf->clear(); const auto send = [c](const QByteArray &code, const QByteArray &head, const QByteArray &body, qsizetype cut = -1) { c->write("HTTP/1.1 " + code + "\r\nConnection: close\r\n" + head + "Content-Length: " + QByteArray::number(body.size()) + "\r\n\r\n" + (cut < 0 ? body : body.left(cut))); c->disconnectFromHost(); };
            if (path == "/latest/download/update.json") { if (++asks == 1) return send("429 x", "Retry-After: 1\r\n", {}); return served.isEmpty() ? send("404 x", {}, {}) : send("200 x", {}, served); } if (path == "/download/v9.0.0/update.json.sig") return send("200 x", {}, signature); if (path != "/download/v9.0.0/NetMonitor-Setup.exe") return send("404 x", {}, {});
            static const QRegularExpression re("Range: bytes=(\\d+)-", QRegularExpression::CaseInsensitiveOption); const auto m = re.match(q); const qint64 at = m.hasMatch() && ranges ? m.captured(1).toLongLong() : 0; from << (m.hasMatch() ? m.captured(1) : "-"); ++loads; if (loads == 2) return send("503 x", {}, {}); if (at) send("206 x", "Content-Range: bytes " + QByteArray::number(at) + "-" + QByteArray::number(data.size() - 1) + "/" + QByteArray::number(data.size()) + "\r\n", data.mid(at), loads < 4 ? 1000000 : -1); else send("200 x", {}, data, loads < 4 ? 1000000 : -1); }); });
        for (int mode = 0; mode < 4; ++mode) { // 0 fortsetzen, 1 Server kann das nicht, 2 vertauschte Datei, 3 falsche Unterschrift
            loads = asks = 0; from.clear(); ranges = mode != 1; data = setup; if (mode == 2) data[2999999] = char(data[2999999] ^ 1); signature = mode == 3 ? sign("anderes") : sig; Updater u; u.base = QString("http://127.0.0.1:%1").arg(srv.serverPort()); u.publicKey = pub; u.wait = 5; QByteArray ran; QString where; u.run = [&](const QString &f) { where = f; QFile x(f); if (x.open(QIODevice::ReadOnly)) ran = x.readAll(); QFile w(f); return !w.open(QIODevice::ReadWrite); /* gesperrt, solange geprüft wird */ }; QSignalSpy found(&u, &Updater::found), bad(&u, &Updater::failed), go(&u, &Updater::installing);
            u.check(true); if (mode == 3) { QVERIFY(bad.wait(5000)); QCOMPARE(found.size(), 0); u.install(); QCOMPARE(loads, 0); continue; } QVERIFY(found.wait(5000)); QCOMPARE(asks, 2); u.install(); if (mode == 2) { QVERIFY(bad.wait(8000)); QVERIFY(ran.isEmpty()); continue; } QVERIFY(go.wait(8000)); QCOMPARE(ran, setup); if (!mode) QVERIFY2(from.size() >= 4 && from[1] != "-" && from[1] != "0", qPrintable(from.join(','))); QVERIFY(where.contains("NetMonitor-Update-")); QDir(QFileInfo(where).path()).removeRecursively(); }
        { loads = 3; asks = 1; ranges = true; data = setup; signature = sig; Updater u; u.base = QString("http://127.0.0.1:%1").arg(srv.serverPort()); u.publicKey = pub; u.wait = 5; bool calm = false; QString where; u.run = [&](const QString &f) { where = f; return true; }; u.quiet = [&] { return calm; }; u.setAuto(true); QSignalSpy got(&u, &Updater::loaded), go(&u, &Updater::installing); u.check(false); QVERIFY(got.wait(5000)); // von selbst geladen, installiert wird erst in Ruhe
          QVERIFY(u.ready() && where.isEmpty()); u.beat(); QVERIFY(where.isEmpty()); calm = true; u.beat(); QCOMPARE(go.size(), 1); QVERIFY(QFile::exists(where)); const QString dir = QFileInfo(where).path(); QDir().mkpath(QDir::tempPath() + "/NetMonitor-Update-eigenes"); Updater::tidy(); QVERIFY(!QDir(dir).exists()); QVERIFY(QDir(QDir::tempPath() + "/NetMonitor-Update-eigenes").exists()); QDir(QDir::tempPath()).rmdir("NetMonitor-Update-eigenes"); }
        served.clear(); asks = 5; { Updater u; u.base = QString("http://127.0.0.1:%1").arg(srv.serverPort()); u.wait = 5; QSignalSpy bad(&u, &Updater::failed), ch(&u, &Updater::changed); u.check(true); QVERIFY(ch.wait(3000)); QTRY_VERIFY(!u.busy()); QCOMPARE(bad.size(), 0); QVERIFY(u.offer().version.isEmpty()); } BCryptDestroyKey(k); BCryptCloseAlgorithmProvider(a, 0);
        if (const QString d = qEnvironmentVariable("NM_SIGNED"); !d.isEmpty()) { QFile m(d + "/update.json"), s(d + "/update.json.sig"); QVERIFY(m.open(QIODevice::ReadOnly) && s.open(QIODevice::ReadOnly)); const auto x = m.readAll(); QVERIFY(Updater::verify(x, s.readAll())); qInfo() << "mit OpenSSL unterschrieben: gültig" << x; } // echter Schlüssel
    }
    void homeBook()
    {
        using namespace home; QCOMPARE(normalMac("aa-bb-cc-00-11-22"), "AA:BB:CC:00:11:22"); QCOMPARE(normalMac("aabbcc001122"), "AA:BB:CC:00:11:22"); QVERIFY(normalMac("aabbcc0011").isEmpty() && normalMac("xx:bb:cc:00:11:22").isEmpty()); QVERIFY(randomMac("DA:BB:CC:00:11:22") && !randomMac("3C:A6:2F:00:11:22"));
        for (const char *p : {"100.64.0.1", "100.127.1.1", "10.0.0.1", "192.168.1.1", "172.16.0.1"}) QVERIFY(carrierNat(p)); for (const char *p : {"100.128.0.1", "8.8.8.8", "172.32.0.1", "2001:db8::1", ""}) QVERIFY(!carrierNat(p));
        Vendors v; QVERIFY(v.open(QFINDTESTDATA("../data/oui.txt"))); QVERIFY(v.find("3C:A6:2F:12:34:56").contains("AVM")); QVERIFY(v.find("DA:A1:19:00:00:00").isEmpty()); QVERIFY(!v.find("00:50:C2:00:01:23").isEmpty());
        Book b; b.vendor = [&](const QString &m) { return v.find(m); }; const QString net = "3C:A6:2F:00:00:01"; const qint64 t = 1000000; const auto one = [](const char *m, const char *ip, bool on = true) { return std::vector<Seen>{{m, ip, {}, {}, on}}; };
        QVERIFY(b.merge(net, one("00:11:32:00:00:01", "192.168.1.2"), t, "scan", false).empty()); QCOMPARE(b.list(net).size(), size_t(1)); // Netz noch unbekannt: nichts melden
        const qint64 u = t + Book::Settle + 1; auto n = b.merge(net, one("00:11:32:00:00:02", "192.168.1.3"), u, "scan", false); QCOMPARE(n.size(), size_t(1)); QVERIFY(n[0].fresh && n[0].vendor.contains("Synology")); QVERIFY(b.merge(net, one("00-11-32-00-00-02", "192.168.1.9"), u + 1, "scan", false).empty()); QCOMPARE(b.find(net, "00:11:32:00:00:02")->ip, "192.168.1.9");
        QVERIFY(b.merge(net, one("00:11:32:00:00:03", "192.168.1.4"), u, "fritz", true).empty()); QCOMPARE(b.merge(net, one("00:11:32:00:00:04", "192.168.1.5"), u, "fritz", true).size(), size_t(1)); QVERIFY(b.merge(net, one("00:11:32:00:00:05", "192.168.1.6", false), u, "fritz", true).empty()); // erste Liste und abwesende Geräte
        QVERIFY(b.merge(net, one("FF:FF:FF:FF:FF:FF", "192.168.1.255"), u, "scan", false).empty()); QVERIFY(b.merge(net, one("01:00:5E:00:00:FB", "224.0.0.251"), u, "scan", false).empty()); QCOMPARE(b.list(net).size(), size_t(5)); QVERIFY(b.list("anderes").empty());
        b.find(net, "00:11:32:00:00:02")->alias = "Büro"; b.find(net, "00:11:32:00:00:02")->symbol = "💾"; QVERIFY(!b.wan("1.2.3.4", {}, "router", 1)); QVERIFY(!b.wan("1.2.3.4", {}, "router", 2)); QVERIFY(b.wan("1.2.3.5", {}, "router", 3)); QVERIFY(!b.wan({}, "2001:db8::1", "router", 4)); QCOMPARE(b.addresses.size(), size_t(3)); QCOMPARE(b.addresses[2].ip, "1.2.3.5");
        Book c; c.vendor = b.vendor; c.load(b.json()); QCOMPARE(c.list(net).size(), size_t(5)); QCOMPARE(c.find(net, "00:11:32:00:00:02")->label(), "Büro"); QCOMPARE(c.find(net, "00:11:32:00:00:02")->symbol, "💾"); QCOMPARE(c.addresses.size(), size_t(3)); QVERIFY(c.merge(net, one("00:11:32:00:00:06", "192.168.1.7"), u + 5, "scan", false).size() == 1); c.looked(net); QVERIFY(!c.find(net, "00:11:32:00:00:06")->fresh); c.forget(net, "00:11:32:00:00:06"); QVERIFY(!c.find(net, "00:11:32:00:00:06"));
    }
    void fenceRanges() // Netze aus den Standortdaten, gegen die Einzelabfrage geprüft
    {
        using namespace fence; Range r; bool six; QVERIFY(parseNet("10.1.2.3/8", &r, &six) && !six && r.a[0] == 10 && !r.a[1] && r.b[3] == 255 && r.b[0] == 10); QVERIFY(parseNet("2001:db8::1", &r, &six) && six && r.a == r.b); for (const char *bad : {"", "x", "1.2.3.4/33", "1.2.3.4/0", "1.2.3.4/x", "::1/129"}) QVERIFY2(!parseNet(bad, &r, &six), bad); QVERIFY(countryCodes().size() > 230 && countryCodes().contains("DE") && !countryCodes().contains("EU"));
        const QString dir = QFINDTESTDATA("../data"); Geo g; if (!g.open(dir)) QSKIP("Standortdaten fehlen"); QElapsedTimer t; t.start(); Settings s; s.on = true; s.countries = {"DE", "FR"}; Ranges in; QVERIFY(collect(dir, s, &in)); const auto ms = t.elapsed(); s.only = true; Ranges rest; QVERIFY(collect(dir, s, &rest)); s.countries.clear(); s.only = false; s.operators[15169] = "Google"; Ranges google; QVERIFY(collect(dir, s, &google)); qInfo() << "DE+FR" << in.v4.size() << in.v6.size() << ms << "ms; alle anderen" << rest.v4.size() << rest.v6.size() << "; Google" << google.v4.size() << google.v6.size();
        QRandomGenerator q(7); int hit = 0; for (int i = 0; i < 6000; ++i) { Ip ip; if (i % 3 == 2) { ip.v6 = true; for (auto &b : ip.b) b = quint8(q.bounded(256)); ip.b[0] = quint8(0x20 + (i / 3) % 2 * 10); if (i % 2 && !in.v6.empty()) ip.b = in.v6[size_t(q.bounded(int(in.v6.size())))].a; } else { for (size_t k = 0; k < 4; ++k) ip.b[k] = quint8(q.bounded(256)); if (i % 2) ip.b = i % 4 == 1 ? in.v4[size_t(q.bounded(int(in.v4.size())))].b : google.v4[size_t(q.bounded(int(google.v4.size())))].a; } if (scopeOf(ip) != Scope::Internet) continue; const auto x = g.find(ip); const bool de = x.code == "DE" || x.code == "FR"; hit += de; QVERIFY2(in.contains(ip) == de, qPrintable(ip.str() + x.code)); QVERIFY2(rest.contains(ip) == (!de && x.code.size() == 2 && x.code != "ZZ"), qPrintable(ip.str() + x.code)); QVERIFY2(google.contains(ip) == (x.asn == 15169), qPrintable(ip.str())); } QVERIFY(hit > 1000);
        t.restart(); const auto op = operators(dir); qInfo() << op.size() << "Betreiber" << t.elapsed() << "ms"; QVERIFY(op.size() > 30000);
        Settings a = s; a.countries = {"DE"}; a.operators = {{15169, "Google"}}; a.programs = {"C:\\x.exe"}; a.addresses = {"8.8.8.0/24"}; QVERIFY(Settings::from(a.json()) == a); Guard w; QSignalSpy done(&w, &Guard::changed); w.apply(a, dir, false); w.apply(a, dir, false); QTRY_VERIFY_WITH_TIMEOUT(!w.busy() && w.rangeCount(), 20000); QVERIFY(w.blocks("C:\\y.exe", Ip::parse("142.250.185.78")) && !w.blocks("c:\\X.exe", Ip::parse("142.250.185.78")) && !w.blocks("C:\\y.exe", Ip::parse("8.8.8.8")) && !w.blocks("C:\\y.exe", Ip::parse("192.168.1.1"))); a.on = false; w.apply(a, dir, false); QTRY_VERIFY(!w.busy()); QVERIFY(!w.blocks("C:\\y.exe", Ip::parse("142.250.185.78")));
    }
    void deviceKinds() // Antworten der Geräte lesen und einordnen
    {
        using namespace ident; const auto name = [](const char *n) { QByteArray r; for (const auto &l : QByteArray(n).split('.')) { r += char(l.size()); r += l; } return r + '\0'; }; const auto rec = [&](const QByteArray &n, int type, const QByteArray &data) { QByteArray r = n; r += '\0'; r += char(type); r += QByteArray("\0\x01\0\0\0\x78", 6); r += char(data.size() >> 8); r += char(data.size()); return r + data; }; const auto txt = [](std::initializer_list<const char *> l) { QByteArray r; for (const char *s : l) { r += char(strlen(s)); r += s; } return r; };
        QByteArray d("\0\0\x84\0\0\0\0\x04\0\0\0\0", 12); d += rec(name("_googlecast._tcp.local"), 12, name("Wohnzimmer._googlecast._tcp.local")); d += rec(name("Wohnzimmer._googlecast._tcp.local"), 16, txt({"md=BRAVIA 4K", "fn=Wohnzimmer"})); d += rec(name("Wohnzimmer._googlecast._tcp.local"), 33, QByteArray("\0\0\0\0\x1f\x49", 6) + name("tv-1.local")); d += rec(name("_services._dns-sd._udp.local"), 12, name("_http._tcp.local"));
        Clues c; QStringList types; QVERIFY(readMdns(d, &c, &types)); QCOMPARE(c.model, "BRAVIA 4K"); QCOMPARE(c.friendly, "Wohnzimmer"); QCOMPARE(c.host, "tv-1"); QVERIFY(c.services.contains("_googlecast._tcp")); QCOMPARE(types, QStringList{"_http._tcp"}); QCOMPARE(guess(c, {}, "Sony").category, "tv"); QVERIFY(Clues::from(c.json()) == c);
        for (int i = 0; i < d.size(); ++i) { Clues x; (void)readMdns(d.left(i), &x, nullptr); QByteArray y = d; y[i] = char(0xc0 | (i & 63)); (void)readMdns(y, &x, nullptr); } { QByteArray loop("\0\0\x84\0\0\0\0\x01\0\0\0\0\xc0\x0c", 14); Clues x; (void)readMdns(loop, &x, nullptr); } // Müll darf nichts anrichten
        Clues u; readDescription("<root><device><deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType><friendlyName>[TV] Samsung</friendlyName><manufacturer>Samsung Electronics</manufacturer><modelName>UE55AU7199</modelName><deviceList><device><modelName>falsch</modelName></device></deviceList></device></root>", &u); QCOMPARE(u.model, "UE55AU7199"); QVERIFY(u.services.contains("upnp:MediaRenderer")); QCOMPARE(guess(u, {}, {}).category, "tv");
        QCOMPARE(netbiosQuery(1).size(), 50); QByteArray nb(56, 0); nb[2] = char(0x84); nb += char(2); nb += QByteArray("WORKGROUP      \0\x80\0", 18); nb += QByteArray("BUERO-PC       \0\x04\0", 18); QCOMPARE(readNetbios(nb), "BUERO-PC"); QVERIFY(readNetbios(nb.left(40)).isEmpty());
struct Case { const char *name, *vendor, *service, *model, *want; int homekit = 0; }; for (const Case &x : {Case{"iPhone", "", "", "", "phone"}, {"", "Apple, Inc.", "_airplay._tcp", "iPhone15,2", "phone"}, {"DESKTOP-4F7K2QX", "Intel Corporate", "", "", "computer"}, {"BRW30055C112233", "Brother industries, LTD.", "", "", "printer"}, {"", "Philips Lighting BV", "_hue._tcp", "", "smart"}, {"", "Nintendo Co.,Ltd", "", "", "game"}, {"", "Synology Incorporated", "", "DS218+", "storage"}, {"", "", "_hap._tcp", "", "camera", 18}, {"", "AVM GmbH", "", "FRITZ!Repeater 2400", "router"}, {"", "Sonos, Inc.", "", "", "tv"}, {"raspberrypi", "Raspberry Pi Trading Ltd", "_ssh._tcp", "", "computer"},
            {"Annas-iPhone-Ladestation", "", "", "", ""}, {"", "Philips Lighting BV", "", "", ""}, {"", "Huawei Device Co., Ltd.", "", "", ""}, {"", "Espressif Inc.", "", "", ""}, {"handy", "Samsung Electronics Co.,Ltd", "_airplay._tcp", "", ""}, {"mein-server", "Dell Inc.", "_ipp._tcp", "", ""}, {"", "Synology Incorporated", "", "", ""}, {"", "", "_hue._tcp", "", "", 17}, {"", "", "", "", ""}}) { Clues q; if (*x.service) q.services.insert(x.service); q.model = x.model; q.homekit = x.homekit; const auto g = guess(q, x.name, x.vendor); QVERIFY2(g.category == x.want && g.kind.isEmpty() == !*x.want, qPrintable(QString("%1 %2: %3").arg(x.name, x.vendor, g.kind))); } // nur Sicheres, alles andere bleibt leer
        for (const char *v : {"Intel Corporate", "Espressif Inc.", "Samsung Electro-Mechanics(Thailand)", "LG Innotek", "Hefei Bitland", ""}) QVERIFY2(brand::maker(v).isEmpty(), v); QCOMPARE(brand::maker("Huawei Device Co., Ltd."), "huawei"); QCOMPARE(brand::maker("AVM Audiovisuelles Marketing und Computersysteme GmbH"), "fritz"); QCOMPARE(brand::provider("Vodafone GmbH"), "vodafone"); QCOMPARE(brand::provider("Vodafonelike"), "");
    }
    void burstMath() // kurze Spitze ja, dauernde Last nein
    {
        using namespace burst; Detector d; d.limit[0] = d.limit[1] = 12.5e6; const FlowKey a{6, Ip::parse("192.168.1.2"), 1, Ip::parse("1.2.3.4"), 443}, b{17, Ip::parse("192.168.1.2"), 2, Ip::parse("5.6.7.8"), 9}; const qint64 s = 1700000000000; for (int i = 0; i < 1000; i += 20) d.add(b, s + i, false, 200); for (int i = 300; i < 312; ++i) for (int k = 0; k < 20; ++k) d.add(a, s + i, false, 1500); d.tick(s + 1500); QVERIFY(d.take().empty()); d.tick(s + 2500); auto v = d.take(); QCOMPARE(v.size(), size_t(1)); QVERIFY(!v[0].out && std::abs(v[0].at - s - 300) <= 1 && v[0].ms >= 11 && v[0].ms <= 14 && v[0].key == a); QVERIFY(std::abs(v[0].peak - 30e6) < 1e6 && v[0].average < 5e5 && v[0].share > .98 && v[0].shape && (*v[0].shape)[305] == 30000);
        for (int i = 0; i < 1000; ++i) for (int k = 0; k < 20; ++k) d.add(a, s + 5000 + i, true, 1500); d.add(a, s + 6100, true, 100); QVERIFY(d.take().empty()); QVERIFY(d.peak(true) > 29e6); for (int i = 0; i < 300; ++i) d.add(a, s + 6200 + i, true, 60); d.tick(s + 9000); QVERIFY(d.take().empty()); for (int e : {0, 995}) for (int i = 0; i < 5; ++i) d.add(a, s + 20000 + e + i, true, 100000); d.tick(s + 23000); v = d.take(); QCOMPARE(v.size(), size_t(1)); QCOMPARE(v[0].count, 2); // auch am Rand der Sekunde
        QBENCHMARK_ONCE { for (int i = 0; i < 80000; ++i) d.add(a, s + 30000 + i / 80, false, 1500); d.tick(s + 40000); }
    }
    void contactHistory() // Privatsphäre: Dienste, Tage und Gewohnheit
    {
        QCOMPARE(History::site("a.b.example.co.uk"), "example.co.uk"); QCOMPARE(History::site("www.Google.com"), "google.com"); QCOMPARE(History::site("x.t.co"), "t.co"); QCOMPARE(History::site("1.2.3.4"), "1.2.3.4"); QCOMPARE(History::site("localhost"), "localhost"); QTemporaryDir d; History h; QVERIFY(h.open(d.filePath("h.db"))); const qint64 now = QDateTime(QDate(2026, 6, 20), QTime(12, 0)).toSecsSinceEpoch(); const auto c = [](const char *n, const char *s) { History::Contact x; x.name = n; x.service = s; x.org = "O"; x.country = "DE"; x.asn = 7; x.down = 10; x.up = 5; return x; };
        for (int i = 0; i < 10; ++i) { std::vector<History::Contact> v{c("a.exe", "taeglich.de")}; if (i % 2) v.push_back(c("a.exe", "oft.de")); if (i == 4) v.push_back(c("a.exe", "einmal.de")); for (int k = 0; k < 2; ++k) QVERIFY(h.addContacts(now - i * 86400 - k * 3600, v)); } QVERIFY(h.addContacts(now, {c("neu.exe", "x.de")})); QVERIFY(h.addContacts(now - 100 * 86400LL, {c("alt.exe", "x.de")})); auto v = h.contacts(now - 30 * 86400LL); QCOMPARE(v.size(), size_t(4)); for (const auto &x : v) { if (x.service == "taeglich.de") { QCOMPARE(x.days, 10); QCOMPARE(x.observed, 10); QCOMPARE(x.down, 200.); QCOMPARE(x.perDay, 2); QCOMPARE(x.habit(), History::Contact::Daily); QCOMPARE(x.asn, 7u); } if (x.service == "oft.de") QCOMPARE(x.habit(), History::Contact::Regular); if (x.service == "einmal.de") QCOMPARE(x.habit(), History::Contact::Rare); if (x.name == "neu.exe") QCOMPARE(x.habit(), History::Contact::New); }
        h.prune(now); QCOMPARE(h.contacts(now - 200 * 86400LL).size(), size_t(4)); QVERIFY(h.clearContacts()); QVERIFY(h.contacts(0).empty());
    }
    void socketStates() // Zustände und DNS-Cache des Systems
    {
        QTcpServer s; QVERIFY(s.listen(QHostAddress::LocalHost)); QTcpSocket c; c.connectToHost(QHostAddress::LocalHost, s.serverPort()); QVERIFY(c.waitForConnected(3000)); int listening = 0, open = 0; for (const auto &r : winsys::connections()) if (r.pid == quint32(QCoreApplication::applicationPid()) && r.proto == 6) { listening += r.lport == s.serverPort() && r.state == 2 && r.listening; open += r.lport == c.localPort() && r.state == 5; } QCOMPARE(listening, 1); QCOMPARE(open, 1); const auto v = winsys::dnsTable(); int ttl = 0, none = 0; for (const auto &e : v) { QVERIFY(!e.name.isEmpty()); ttl += e.ttl >= 0; none += e.ttl < 0; QVERIFY(e.ttl >= -2); } qInfo() << "DNS-Cache" << v.size() << "mit Gültigkeit" << ttl << "Fehlschläge" << none;
    }
    void fenceReal() // braucht Adminrechte: sperrt für einige Sekunden den Betreiber von Wikipedia
    {
        gOwnLayer = 1;
        if (!winsys::isAdmin()) QSKIP("Ohne Adminrechte"); const QString data = QFINDTESTDATA("../data"); Geo g; if (!g.open(data)) QSKIP("Standortdaten fehlen"); const auto addr = [](const QString &h) { for (const auto &a : QHostInfo::fromName(h).addresses()) if (a.protocol() == QAbstractSocket::IPv4Protocol) return a.toString(); return QString(); }; const QString wiki = addr("www.wikipedia.org"); QVERIFY(!wiki.isEmpty()); const auto geo = g.find(Ip::parse(wiki)); qInfo() << wiki << geo.org << geo.asn << geo.code; QVERIFY(geo.asn);
        const auto reach = [](const QString &ip, int port = 443) { QTcpSocket s; s.setProxy(QNetworkProxy::NoProxy); s.connectToHost(ip, quint16(port)); return s.waitForConnected(4000); }; QVERIFY(reach(wiki)); QVERIFY(reach("1.1.1.1")); const QString me = QDir::toNativeSeparators(QCoreApplication::applicationFilePath()); Firewall fw; QVERIFY2(fw.open(), qPrintable(fw.error())); QVERIFY(fw.apply({}, false, false)); QMutex mx; QList<Firewall::Drop> drops; fw.onDrop = [&](const Firewall::Drop &d) { QMutexLocker l(&mx); drops << d; };
        fence::Guard guard; fence::Settings s; s.on = true; s.operators[geo.asn] = geo.org; const auto set = [&] { QSignalSpy done(&guard, &fence::Guard::changed); guard.apply(s, data, true); QElapsedTimer t; t.start(); while (guard.busy() && t.elapsed() < 15000) QTest::qWait(50); fw.setFence(guard.filters()); return guard.error(); };
        QCOMPARE(set(), QString()); QVERIFY(!guard.busy()); QVERIFY(guard.blocks("C:\\x.exe", Ip::parse(wiki))); QVERIFY2(reach(wiki), "NetMonitor selbst muss ausgenommen sein"); guard.close(); guard.exemptSelf = false; QCOMPARE(set(), QString()); qInfo() << "Filter" << guard.filters().size() << "Bereiche" << guard.rangeCount(); QVERIFY(!reach(wiki)); QVERIFY(reach("1.1.1.1")); QTRY_VERIFY([&] { QMutexLocker l(&mx); return std::any_of(drops.begin(), drops.end(), [&](const auto &d) { return d.ip == wiki && d.fence; }); }());
        s.addresses << wiki; QCOMPARE(set(), QString()); QVERIFY(reach(wiki)); s.addresses.clear(); QCOMPARE(set(), QString()); QVERIFY(!reach(wiki)); s.programs << me; QCOMPARE(set(), QString()); QVERIFY(reach(wiki)); s.programs.clear(); s.operators.clear(); s.countries << geo.code; QCOMPARE(set(), QString()); QVERIFY(!reach(wiki)); s.on = false; (void)set(); QVERIFY(reach(wiki)); s.on = true; (void)set(); guard.close(); QVERIFY(reach(wiki)); fw.close();
    }
    void homeMesh() // wer hängt an welchem Zugangspunkt
    {
        const auto r = home::meshList(R"({"schema_version":"4.9","nodes":[
          {"uid":"n1","device_mac_address":"3C:A6:2F:00:00:01","mesh_role":"master","node_interfaces":[{"mac_address":"3C:A6:2F:00:00:0A","node_links":[{"uid":"l1","state":"CONNECTED","type":"WLAN","node_1_uid":"n1","node_2_uid":"n2","cur_data_rate_rx":800000,"cur_data_rate_tx":866000},{"uid":"l3","state":"DISCONNECTED","type":"LAN","node_1_uid":"n1","node_2_uid":"n4"}]}]},
          {"uid":"n2","device_mac_address":"44:4E:6D:00:00:02","mesh_role":"slave","node_interfaces":[{"mac_address":"44:4E:6D:00:00:0B","node_links":[{"uid":"l1","state":"CONNECTED","type":"WLAN","node_1_uid":"n1","node_2_uid":"n2"},{"uid":"l2","state":"CONNECTED","type":"LAN","node_1_uid":"n2","node_2_uid":"n3","cur_data_rate_rx":1000000}]}]},
          {"uid":"n3","device_mac_address":"00:11:32:00:00:40","mesh_role":"unknown","node_interfaces":[]},{"uid":"n4","device_mac_address":"00:11:32:00:00:41","mesh_role":"unknown"}]})");
        QCOMPARE(r.value("44:4E:6D:00:00:02").parent, "3C:A6:2F:00:00:01"); QVERIFY(r.value("44:4E:6D:00:00:0B").relay); QCOMPARE(r.value("44:4E:6D:00:00:02").speed, 866e6); QCOMPARE(r.value("00:11:32:00:00:40").parent, "44:4E:6D:00:00:02"); QCOMPARE(r.value("00:11:32:00:00:40").link, "LAN"); QVERIFY(!r.contains("00:11:32:00:00:41") && !r.contains("3C:A6:2F:00:00:01")); { const auto c = home::meshList(R"({"nodes":[{"uid":"a","device_mac_address":"3C:A6:2F:00:00:01","mesh_role":"master"},{"uid":"b","device_mac_address":"00:11:32:00:00:42","device_class":"SMARTPHONE","device_class_user":null,"device_model":""},{"uid":"c","device_mac_address":"00:11:32:00:00:43","device_class":"GENERIC","device_class_user":"PRINTER"},{"uid":"d","device_mac_address":"00:11:32:00:00:44","device_class":"GENERIC"}]})"); QCOMPARE(c.value("00:11:32:00:00:42").cls, "SMARTPHONE"); QVERIFY(!c.value("00:11:32:00:00:42").byUser); QCOMPARE(c.value("00:11:32:00:00:43").cls, "PRINTER"); QVERIFY(c.value("00:11:32:00:00:43").byUser); QCOMPARE(ident::fromBox("SMARTPHONE", false).category, "phone"); QCOMPARE(ident::fromBox("PRINTER", true).category, "printer"); QVERIFY(ident::fromBox("GENERIC", false).kind.isEmpty() && ident::fromBox("NEU_UNBEKANNT", false).kind.isEmpty()); }
        QVERIFY(home::meshList("kaputt").isEmpty() && home::meshList("{}").isEmpty());
    }
    void homeRouter() // Antworten von FRITZ!Box und UPnP, Anmeldung gegen einen eigenen Server
    {
        using namespace home; const auto h = hostList("<List><Item><Index>1</Index><IPAddress>192.168.1.5</IPAddress><MACAddress>00:11:32:AA:BB:CC</MACAddress><Active>1</Active><HostName>nas</HostName><InterfaceType>Ethernet</InterfaceType><X_AVM-DE_FriendlyName>B&amp;B</X_AVM-DE_FriendlyName></Item><Item><IPAddress></IPAddress><MACAddress></MACAddress><Active>0</Active><HostName>x</HostName></Item><Item><MACAddress>00:11:32:AA:BB:CD</MACAddress><Active>0</Active><HostName>y</HostName><InterfaceType>802.11</InterfaceType></Item></List>");
        QCOMPARE(h.size(), size_t(2)); QCOMPARE(h[0].name, "B&B"); QCOMPARE(h[0].link, "LAN"); QVERIFY(h[0].online && !h[1].online); QCOMPARE(h[1].link, "WLAN"); QVERIFY(hostList("<List><Item>kaputt").empty());
        QByteArray q = whoamiQuery(0x1234); QCOMPARE(q.size(), 35); QByteArray a = q; a[2] = char(0x81); a[3] = char(0x80); a[7] = 1; a += QByteArray("\xc0\x0c\0\x10\0\x03\0\0\0\0\0\x08\x07" "1.2.3.4", 20); QCOMPARE(whoamiAnswer(a, 0x1234), "1.2.3.4"); QVERIFY(whoamiAnswer(a, 1).isEmpty() && whoamiAnswer(q, 0x1234).isEmpty() && whoamiAnswer(a.left(30), 0x1234).isEmpty());
        QTcpServer srv; QVERIFY(srv.listen(QHostAddress::LocalHost)); int tries = 0; bool good = true; QStringList seen;
        connect(&srv, &QTcpServer::newConnection, this, [&] { auto *c = srv.nextPendingConnection(); auto buf = std::make_shared<QByteArray>(); connect(c, &QTcpSocket::readyRead, c, [&, c, buf] { *buf += c->readAll(); const auto e = buf->indexOf("\r\n\r\n"); if (e < 0) return; static const QRegularExpression len("content-length: (\\d+)", QRegularExpression::CaseInsensitiveOption); if (buf->size() < e + 4 + len.match(QString::fromLatin1(*buf)).captured(1).toInt()) return; const QString req = QString::fromUtf8(*buf); buf->clear(); const QString path = req.section(' ', 1, 1); QByteArray body; int code = 200; const bool auth = req.contains("Authorization: Digest", Qt::CaseInsensitive);
            const auto srvc = [](const char *t, const char *u) { return QByteArray("<service><serviceType>urn:x:service:") + t + ":1</serviceType><controlURL>" + u + "</controlURL></service>"; };
            if (path == "/tr64desc.xml") body = "<root><modelName>FRITZ!Box Test</modelName>" + srvc("DeviceInfo", "/info") + srvc("Hosts", "/hosts") + "</root>"; else if (path == "/igddesc.xml") body = "<root>" + srvc("WANIPConnection", "/wan") + "</root>"; else if (path == "/wan") { body = "<a><NewExternalIPAddress>1.2.3.4</NewExternalIPAddress></a>"; seen << req.section("SOAPAction: ", 1).section("\r\n", 0, 0); }
            else { if (auth) ++tries; if (!auth || !good) { code = 401; } else if (path == "/info") body = "<a><NewSoftwareVersion>8.0</NewSoftwareVersion><NewUpTime>77</NewUpTime></a>"; else body = "<a/>"; }
            c->write("HTTP/1.1 " + QByteArray::number(code) + " x\r\nContent-Type: text/xml\r\n" + (code == 401 ? QByteArray("WWW-Authenticate: Digest realm=\"HTTPS Access\", nonce=\"") + QByteArray::number(tries) + "abc\", algorithm=MD5, qop=\"auth\"\r\n" : QByteArray()) + "Content-Length: " + QByteArray::number(body.size()) + "\r\n\r\n" + body); }); });
        for (bool ok : {true, false}) { good = ok; tries = 0; Home x; x.port = srv.serverPort(); x.setLogin("u", "p", "127.0.0.1"); QTemporaryDir d; x.start(QFINDTESTDATA("../data"), d.filePath("h.json")); if (x.gateway().isEmpty()) QSKIP("Kein Netz"); QTRY_COMPARE(x.router().ip, "1.2.3.4"); if (ok) { QTRY_VERIFY(x.router().login); QCOMPARE(x.router().firmware, "8.0"); QCOMPARE(x.router().model, "FRITZ!Box Test"); } else { QTRY_VERIFY(!x.router().error.isEmpty()); x.refresh(); QTest::qWait(300); QCOMPARE(tries, 1); QVERIFY(!x.router().login); } QTRY_COMPARE(x.addresses().size(), size_t(1)); x.stop(); QVERIFY(QFile::exists(d.filePath("h.json"))); } // falsches Kennwort nur einmal senden
    }
    void homeReal() // eigene Nachbartabelle und eigener Router, nur Anzahlen ausgeben
    {
        QTemporaryDir d; home::Home x; x.start(QFINDTESTDATA("../data"), d.filePath("h.json")); if (x.gateway().isEmpty()) QSKIP("Kein Netz"); QVERIFY(!x.devices().empty()); const size_t before = x.devices().size(); x.search(); QVERIFY(x.searching()); QTRY_VERIFY_WITH_TIMEOUT(!x.searching(), 20000); int vendor = 0, name = 0, on = 0; for (const auto &v : x.devices()) { vendor += !v.vendor.isEmpty(); name += !v.name.isEmpty(); on += v.online; }
        qInfo() << "Geräte" << before << "nach Suche" << x.devices().size() << "erreichbar" << on << "mit Hersteller" << vendor << "mit Namen" << name << "| FRITZ!Box" << x.router().fritz << "UPnP" << x.router().upnp << x.router().status << "IPv4 bekannt" << !x.router().ip.isEmpty() << "IPv6 bekannt" << !x.router().ip6.isEmpty() << "geteilt" << home::carrierNat(x.router().ip) << x.router().down / 1e6 << x.router().up / 1e6; QVERIFY(x.devices().size() >= before); QTest::qWait(7000); int kinds = 0, sure = 0, said = 0; QStringList what; for (const auto &v : x.devices()) { kinds += !v.guess.kind.isEmpty(); sure += v.guess.kind.isEmpty() == false; said += !v.clues.empty(); what << v.vendor.section(' ', 0, 0) + "=" + v.guess.kind; } qInfo() << "eingeordnet" << kinds << "sicher" << sure << "selbst gemeldet" << said << what; int other = 0; for (const auto &n : winsys::interfaceCounters().keys()) { x.watch(n); const auto v = x.devices(n); if (!x.isMain(n) && !v.empty()) { ++other; x.edit(v[0].mac, "Test", {}, {}, n); QCOMPARE(x.devices(n)[0].alias, "Test"); } } x.watch(0); qInfo() << "weitere Adapter mit Geräten" << other;
    }
    void redirectNat()
    {
        using namespace redirect; const auto pkt = [](const char *s, const char *d, int sp, int dp, int flags) { std::vector<quint8> p(60, 0); p[0] = 0x45; p[3] = 60; p[8] = 64; p[9] = 6; const Ip a = Ip::parse(s), b = Ip::parse(d); for (size_t i = 0; i < 4; ++i) { p[12 + i] = a.b[i]; p[16 + i] = b.b[i]; } p[20] = quint8(sp >> 8); p[21] = quint8(sp); p[22] = quint8(dp >> 8); p[23] = quint8(dp); p[32] = 0x50; p[33] = quint8(flags); return p; };
        Nat n; n.port = 7000; int asked = 0; Nat::Verdict say = Nat::Take; n.owner = [&](const FlowKey &k, quint32 &pid) { ++asked; pid = 42; return k.rport == 22 ? Nat::Leave : say; };
        auto p = pkt("192.168.0.2", "1.1.1.1", 5000, 443, SYN); QCOMPARE(n.translate(p.data(), p.size(), 1), Nat::Inject); QVERIFY(p == pkt("1.1.1.1", "192.168.0.2", 5000, 7000, SYN)); p = pkt("192.168.0.2", "1.1.1.1", 5000, 443, SYN); QCOMPARE(n.translate(p.data(), p.size(), 1), Nat::Inject); QCOMPARE(asked, 1); // Wiederholung fragt nicht neu
        p = pkt("192.168.0.2", "1.1.1.1", 7000, 5000, SYN | ACK); QCOMPARE(n.translate(p.data(), p.size(), 1), Nat::Inject); QVERIFY(p == pkt("1.1.1.1", "192.168.0.2", 443, 5000, SYN | ACK));
        const auto o = n.accept(Ip::parse("1.1.1.1"), 5000); QVERIFY(o && o->port == 443 && o->pid == 42 && o->ip == Ip::parse("1.1.1.1")); QVERIFY(!n.accept(Ip::parse("1.1.1.1"), 5000)); QVERIFY(!n.accept(Ip::parse("8.8.8.8"), 5000)); QVERIFY(n.knows(Ip::parse("1.1.1.1"), 443, 5000));
        p = pkt("192.168.0.2", "9.9.9.9", 5001, 443, ACK); const auto q = p; QCOMPARE(n.translate(p.data(), p.size(), 1), Nat::Pass); QVERIFY(p == q); p = pkt("192.168.0.2", "1.1.1.1", 5002, 22, SYN); QCOMPARE(n.translate(p.data(), p.size(), 1), Nat::Pass); p = pkt("192.168.0.2", "6.6.6.6", 7000, 1234, SYN | ACK); QCOMPARE(n.translate(p.data(), p.size(), 1), Nat::Drop); // Fremder am eigenen Port
        say = Nat::Unknown; p = pkt("192.168.0.2", "1.1.1.1", 5003, 443, SYN); QCOMPARE(n.translate(p.data(), p.size(), 1), Nat::Drop); n.prune(1000000); QCOMPARE(n.size(), size_t(1)); n.release(Ip::parse("1.1.1.1"), 5000, 1000000); n.prune(1000001); QCOMPARE(n.size(), size_t(1)); n.prune(1100000); QCOMPARE(n.size(), size_t(0));
        { Nat m; m.port = 7000; m.owner = [](const FlowKey &, quint32 &) { return Nat::Leave; }; m.cut({6, Ip::parse("192.168.0.2"), 5000, Ip::parse("1.1.1.1"), 443}, 1); auto c = pkt("192.168.0.2", "1.1.1.1", 5000, 443, ACK); c[24 + 3] = 100; c[28 + 3] = 7; QCOMPARE(m.translate(c.data(), c.size(), 1), Nat::Reset); // offene Verbindung abbrechen, 20 Bytes Nutzdaten
            auto w = pkt("1.1.1.1", "192.168.0.2", 443, 5000, RST | ACK); w[3] = 40; w[24 + 3] = 7; w[28 + 3] = 120; QVERIFY(std::equal(w.begin(), w.begin() + 40, c.begin())); c = pkt("192.168.0.2", "1.1.1.1", 5001, 443, ACK); QCOMPARE(m.translate(c.data(), c.size(), 1), Nat::Pass);
            c = pkt("192.168.0.2", "1.1.1.1", 5000, 443, SYN); QCOMPARE(m.translate(c.data(), c.size(), 1), Nat::Pass); c = pkt("192.168.0.2", "1.1.1.1", 5000, 443, ACK); QCOMPARE(m.translate(c.data(), c.size(), 1), Nat::Pass); } // neue Verbindung bleibt
        const QString dir = QFINDTESTDATA("../third_party/windivert"); QVERIFY(Catcher::filterMatches(dir, pkt("192.168.0.2", "1.1.1.1", 1, 2, SYN), true)); QVERIFY(!Catcher::filterMatches(dir, pkt("192.168.0.2", "192.168.0.1", 1, 2, SYN), true)); QVERIFY(!Catcher::filterMatches(dir, pkt("1.1.1.1", "192.168.0.2", 1, 2, SYN), false));
        { Config k; k.routes = {{"a.exe", "", "P"}, {"b.exe", "x.de", "P"}}; QVERIFY(!k.namesMatter("A.exe") && k.namesMatter("b.exe") && !k.namesMatter("c.exe")); k.routes.push_back({"", "y.de", "P"}); QVERIFY(!k.namesMatter("a.exe") && k.namesMatter("c.exe")); }
        Config c; c.routes = {{"tor.exe", "", "direct"}, {"a.exe", "", "P"}, {"b.exe", "x.de", "P"}, {"b.exe", "", "direct"}}; QVERIFY(c.mayRoute("A.exe") && c.mayRoute("b.exe") && !c.mayRoute("tor.exe") && !c.mayRoute("c.exe") && !c.mayRoute("")); c.defaultTarget = "P"; QVERIFY(c.mayRoute("c.exe") && c.mayRoute("") && !c.mayRoute("tor.exe"));
        bool more = false; QByteArray h = hello("www.example.org"); h[3] = char((h.size() - 5) >> 8); h[4] = char(h.size() - 5); QCOMPARE(Router::hostIn(h, &more), "www.example.org"); QVERIFY(!more); QVERIFY(Router::hostIn(h.left(20), &more).isEmpty()); QVERIFY(more); QCOMPARE(Router::hostIn("GET / HTTP/1.1\r\nHost: a.de:8080\r\n\r\n", &more), "a.de"); QVERIFY(Router::hostIn("SSH-2.0-x\r\n", &more).isEmpty()); QVERIFY(!more);
    }
    void routerCaught() // abgefangene Verbindung ohne Proxy-Protokoll
    {
        Echo e; Router r; QVERIFY(r.listenCatch(QHostAddress::LocalHost)); QStringList hosts; int freed = 0; bool block = false, known = true; r.origin = [&](const QString &, quint16) -> std::optional<Router::Origin> { if (!known) return {}; return Router::Origin{"127.0.0.1", e.serverPort(), ProcInfo{1, "a.exe", "", ""}}; }; r.released = [&](const QString &, quint16) { ++freed; };
        r.decide = [&](const ProcInfo &p, const QString &h, int port, const QString &) -> Router::Decision { if (p.exe == "a.exe" && port == e.serverPort()) hosts << h; if (block) return {Router::Decision::Block, {}, {}}; return {}; };
        const auto dial = [&](QTcpSocket &s) { s.setProxy(QNetworkProxy::NoProxy); s.connectToHost("127.0.0.1", r.catchPort()); return s.waitForConnected(); };
        { QTcpSocket s; QVERIFY(dial(s)); const QByteArray q = "GET / HTTP/1.1\r\nHost: a.de\r\n\r\n"; QCOMPARE(talk(s, q, q.size()), q); QCOMPARE(hosts.value(0), "a.de"); QCOMPARE(talk(s, "mehr", 4), "mehr"); } QTRY_COMPARE(r.tunnels(), 0); QCOMPARE(freed, 1);
        { hosts.clear(); QTcpSocket s; QVERIFY(dial(s)); QTRY_COMPARE(hosts.value(0), "127.0.0.1"); QCOMPARE(talk(s, "spaet", 5), "spaet"); } // Dienst, der zuerst redet
        block = true; e.got.clear(); { QTcpSocket s; QVERIFY(dial(s)); s.write("hallo"); QTRY_COMPARE(s.state(), QAbstractSocket::UnconnectedState); } known = false; { QTcpSocket s; QVERIFY(dial(s)); QTRY_COMPARE(s.state(), QAbstractSocket::UnconnectedState); } QVERIFY(e.got.isEmpty());
    }
    void routerBackpressure_data() { QTest::addColumn<int>("kind"); QTest::addColumn<bool>("caught"); QTest::newRow("direkt") << 0 << false; QTest::newRow("proxy") << 1 << false; QTest::newRow("abgefangen direkt") << 0 << true; QTest::newRow("abgefangen proxy") << 1 << true; QTest::newRow("http") << 2 << false; }
    void routerBackpressure() // das Programm liest langsamer, als das Netz liefert: nichts darf stehen bleiben oder fehlen
    {
        QFETCH(int, kind); QFETCH(bool, caught); constexpr qint64 size = 20000000; QByteArray data(size, 0); for (qint64 i = 0; i < size; ++i) data[i] = char(i * 31 + (i >> 11)); QTcpServer srv; QVERIFY(srv.listen(QHostAddress::LocalHost)); connect(&srv, &QTcpServer::newConnection, this, [&] { auto *c = srv.nextPendingConnection(); connect(c, &QTcpSocket::readyRead, c, [&, c] { if (c->readAll().contains('x')) c->write(data); }); });
        Router r, proxy; QVERIFY(r.listen(0) && proxy.listen(0) && r.listenCatch(QHostAddress::LocalHost)); r.decide = [&](const ProcInfo &, const QString &, int, const QString &) -> Router::Decision { if (!kind) return {}; return {Router::Decision::Proxy, QNetworkProxy(kind == 2 ? QNetworkProxy::HttpProxy : QNetworkProxy::Socks5Proxy, "127.0.0.1", proxy.port()), "P"}; }; r.origin = [&](const QString &, quint16) -> std::optional<Router::Origin> { return Router::Origin{"127.0.0.1", srv.serverPort(), {}}; };
        QTcpSocket s; s.setReadBufferSize(65536); if (caught) { s.setProxy(QNetworkProxy::NoProxy); s.connectToHost("127.0.0.1", r.catchPort()); } else { s.setProxy(QNetworkProxy(QNetworkProxy::HttpProxy, "127.0.0.1", r.port())); s.connectToHost("127.0.0.1", srv.serverPort()); } QTRY_COMPARE(s.state(), QAbstractSocket::ConnectedState); s.write("x");
        QByteArray got; QTimer slow; connect(&slow, &QTimer::timeout, this, [&] { got += s.read(65536); }); slow.start(5); QElapsedTimer t; t.start(); qsizetype last = 0; qint64 moved = 0; while (got.size() < size && t.elapsed() - moved < 3000 && t.elapsed() < 25000) { QTest::qWait(20); if (got.size() != last) { last = got.size(); moved = t.elapsed(); } } qInfo() << got.size() << "Bytes in" << t.elapsed() << "ms"; QCOMPARE(got.size(), qsizetype(size)); QVERIFY(got == data);
    }
    void routerPrompt() // kleine Pakete und Dienste, die zuerst reden, dürfen nicht warten
    {
        QTcpServer srv; QVERIFY(srv.listen(QHostAddress::LocalHost)); connect(&srv, &QTcpServer::newConnection, this, [&] { auto *c = srv.nextPendingConnection(); c->setSocketOption(QAbstractSocket::LowDelayOption, 1); c->write("!"); auto n = std::make_shared<qsizetype>(0); connect(c, &QTcpSocket::readyRead, c, [c, n] { *n += c->readAll().size(); while (*n >= 2) { *n -= 2; c->write("k"); } }); });
        Router r, proxy; QVERIFY(proxy.listen(0) && r.listenCatch(QHostAddress::LocalHost)); r.byName = [](const ProcInfo &) { return false; }; r.origin = [&](const QString &, quint16) -> std::optional<Router::Origin> { return Router::Origin{"127.0.0.1", srv.serverPort(), {}}; }; r.decide = [&](const ProcInfo &, const QString &, int, const QString &) -> Router::Decision { return {Router::Decision::Proxy, QNetworkProxy(QNetworkProxy::Socks5Proxy, "127.0.0.1", proxy.port()), "P"}; };
        QTcpSocket s; s.setProxy(QNetworkProxy::NoProxy); s.setSocketOption(QAbstractSocket::LowDelayOption, 1); QByteArray got; QEventLoop l; connect(&s, &QTcpSocket::readyRead, &s, [&] { got += s.readAll(); l.quit(); }); QElapsedTimer t; t.start(); s.connectToHost("127.0.0.1", r.catchPort()); QTimer::singleShot(5000, &l, &QEventLoop::quit); l.exec(); const qint64 hello = t.elapsed(); QCOMPARE(got, "!"); s.setSocketOption(QAbstractSocket::LowDelayOption, 1);
        t.restart(); for (int i = 0; i < 20; ++i) { got.clear(); s.write("a"); s.flush(); QTimer::singleShot(3, &s, [&] { s.write("b"); s.flush(); }); QTimer::singleShot(3000, &l, &QEventLoop::quit); l.exec(); QCOMPARE(got, "k"); } const double each = double(t.elapsed()) / 20;
        qInfo() << "Begrüßung nach" << hello << "ms, zwei kleine Pakete und Antwort" << each << "ms"; QVERIFY(hello < 150); QVERIFY(each < 25);
    }
    void routerSocksLogin() // SOCKS5 mit Anmeldung, Antworten in Stücken, Nutzdaten direkt hinter der Antwort
    {
        QTcpServer srv; QVERIFY(srv.listen(QHostAddress::LocalHost)); QByteArray in; int code = 0; const auto drip = [this](QTcpSocket *c, const QByteArray &d) { for (qsizetype i = 0; i < d.size(); ++i) QTimer::singleShot(int(i) * 3, c, [c, b = d.mid(i, 1)] { c->write(b); }); };
        connect(&srv, &QTcpServer::newConnection, this, [&] { auto *c = srv.nextPendingConnection(); in.clear(); auto step = std::make_shared<int>(0); connect(c, &QTcpSocket::readyRead, c, [&, c, step] { in += c->readAll();
            if (*step == 0 && in == QByteArray("\x05\x02\x00\x02", 4)) { *step = 1; in.clear(); drip(c, QByteArray("\x05\x02", 2)); } else if (*step == 1 && in.size() >= 8) { *step = 2; const bool ok = in == "\x01\x02ü\x03pw!"; in.clear(); drip(c, QByteArray(ok ? "\x01\x00" : "\x01\x01", 2)); }
            else if (*step == 2 && in.endsWith(QByteArray("\x01\xbb", 2))) { *step = 3; drip(c, code ? QByteArray("\x05\x05\x00\x01\0\0\0\0\0\0", 10) : QByteArray("\x05\x00\x00\x03\x02xy\x00\x07", 9) + "zuerst"); } }); });
        Router r; QVERIFY(r.listen(0)); QString pass = "pw!"; r.decide = [&](const ProcInfo &, const QString &, int, const QString &) -> Router::Decision { return {Router::Decision::Proxy, QNetworkProxy(QNetworkProxy::Socks5Proxy, "127.0.0.1", srv.serverPort(), "ü", pass), "P"}; };
        const auto ask = [&](const QByteArray &to, const QByteArray &end) { QTcpSocket s; s.setProxy(QNetworkProxy::NoProxy); s.connectToHost("127.0.0.1", r.port()); QByteArray got; connect(&s, &QTcpSocket::readyRead, &s, [&] { got += s.readAll(); }); s.write("CONNECT " + to + ":443 HTTP/1.1\r\n\r\n"); QElapsedTimer t; t.start(); while (!got.contains(end) && t.elapsed() < 4000) QTest::qWait(10); return got; };
        QVERIFY(ask("a.de", "zuerst").endsWith("established\r\n\r\nzuerst")); QCOMPARE(in, QByteArray("\x05\x01\x00\x03\x04" "a.de\x01\xbb", 11)); QVERIFY(ask("1.2.3.4", "zuerst").endsWith("zuerst")); QCOMPARE(in, QByteArray("\x05\x01\x00\x01\x01\x02\x03\x04\x01\xbb", 10));
        code = 5; QVERIFY(ask("a.de", "SOCKS5, 5").startsWith("HTTP/1.1 502")); code = 0; pass = "xx!"; QVERIFY(ask("a.de", "SOCKS5, Auth").startsWith("HTTP/1.1 502"));
    }
    void socksReal() // echter Proxy, nur mit NM_SOCKS=host:port
    {
        const QString at = qEnvironmentVariable("NM_SOCKS"); if (at.isEmpty()) QSKIP("NM_SOCKS nicht gesetzt"); Router r; QVERIFY(r.listen(0)); r.decide = [&](const ProcInfo &, const QString &, int, const QString &) -> Router::Decision { return {Router::Decision::Proxy, QNetworkProxy(QNetworkProxy::Socks5Proxy, at.section(':', 0, 0), at.section(':', 1).toUShort()), "P"}; };
        QProcess p; QEventLoop l; connect(&p, &QProcess::finished, &l, &QEventLoop::quit); QTimer::singleShot(40000, &l, &QEventLoop::quit); p.start("C:/Windows/System32/curl.exe", {"-sS", "-x", QString("http://127.0.0.1:%1").arg(r.port()), "-m", "35", "--limit-rate", "3M", "-o", "NUL", "-w", "%{http_code} %{size_download} %{speed_download}", "https://speed.cloudflare.com/__down?bytes=20000000"}); l.exec(); const QString o = QString::fromUtf8(p.readAllStandardOutput()); qInfo().noquote() << o << p.readAllStandardError(); QVERIFY(o.startsWith("200 20000000 "));
    }
    void catchReal() // braucht Adminrechte und NM_DRIVER: curl kennt den Proxy nicht und landet trotzdem bei ihm
    {
        if (!qEnvironmentVariableIsSet("NM_DRIVER")) QSKIP("NM_DRIVER nicht gesetzt"); const QString at = qEnvironmentVariable("NM_SOCKS"); bool real = false; Router r, proxy; QVERIFY(proxy.listen(0)); QVERIFY(r.listenCatch()); redirect::Catcher c; QStringList seen; int viaProxy = 0; connect(&proxy, &Router::opened, this, [&] { ++viaProxy; });
        r.origin = [&](const QString &p, quint16 port) -> std::optional<Router::Origin> { const auto o = c.accept(Ip::parse(p), port); if (!o) return {}; return Router::Origin{o->ip.str(), o->port, winsys::process(o->pid)}; }; r.released = [&](const QString &p, quint16 port) { c.release(Ip::parse(p), port); };
        r.decide = [&](const ProcInfo &p, const QString &h, int, const QString &) -> Router::Decision { seen << p.exe + '>' + h; return {Router::Decision::Proxy, real ? QNetworkProxy(QNetworkProxy::Socks5Proxy, at.section(':', 0, 0), at.section(':', 1).toUShort()) : QNetworkProxy(QNetworkProxy::Socks5Proxy, "127.0.0.1", proxy.port()), "P"}; };
        Firewall f; if (!f.open()) qInfo().noquote() << "Firewall:" << f.error(); else { Firewall::State s; s.catchPort = r.catchPort(); QVERIFY2(f.apply(s), qPrintable(f.error())); }
        c.setRules([](const QString &e) { return e.compare("curl.exe", Qt::CaseInsensitive) == 0; }, {}); QString e; QVERIFY2(c.start(QFINDTESTDATA("../third_party/windivert"), r.catchPort(), &e), qPrintable(e));
        const auto curl = [&](const QStringList &a) { QProcess p; p.start("C:/Windows/System32/curl.exe", a); QElapsedTimer t; t.start(); QEventLoop l; connect(&p, &QProcess::finished, &l, &QEventLoop::quit); connect(&p, &QProcess::errorOccurred, &l, &QEventLoop::quit); QTimer::singleShot(40000, &l, &QEventLoop::quit); if (p.state() != QProcess::NotRunning) l.exec(); /* qWait schläft zwischendurch und bremst den Router */ const QString o = QString::fromUtf8(p.readAllStandardOutput()).trimmed(); qInfo().noquote() << a.last() << "->" << o << QString::fromLocal8Bit(p.readAllStandardError()).trimmed() << "über Proxy" << viaProxy << t.elapsed() << "ms" << seen; return o; };
        const QStringList page{"-sS", "-4", "-m", "10", "-o", "NUL", "-w", "%{http_code}", "https://example.com/"}; QString got; QElapsedTimer wait; wait.start(); while ((got = curl(page)) != "200" && wait.elapsed() < 90000) QTest::qWait(3000); QCOMPARE(got, "200"); QVERIFY(viaProxy > 0); QVERIFY(seen.contains("curl.exe>example.com")); // eine laufende Firewall fragt womöglich erst nach
        const QStringList load{"-sS", "-4", "-m", "20", "-o", "NUL", "-w", "%{size_download} %{speed_download}", "https://speed.cloudflare.com/__down?bytes=20000000"}; const auto speed = [](const QString &o) { return o.section(' ', 1).toDouble() * 8e-6; };
        const auto stat = [&](const char *n) { const auto &x = c.stats(); qInfo() << n << "Pakete" << x.seen.load() << "zugestellt" << x.injected.load() << "verworfen" << x.dropped.load() << "Fehler" << x.failed.load() << "größtes" << x.largest.load(); };
        stat("vorher"); const QString big = curl(load); stat("abgefangen"); if (!at.isEmpty()) { real = true; QCOMPARE(curl(page), "200"); const QString remote = curl(load); QVERIFY(remote.startsWith("20000000 ")); qInfo() << "echter Proxy Mbit/s" << speed(remote); real = false; } c.setRules([](const QString &) { return false; }, {}); const int before = viaProxy; const QString direct = curl(load); QCOMPARE(viaProxy, before);
        for (const char *v : {"-4", "-6"}) { // offene Verbindung abbrechen
            QProcess p; p.start("C:/Windows/System32/curl.exe", {"-sS", v, "-m", "20", "--limit-rate", "300K", "-o", "NUL", "https://speed.cloudflare.com/__down?bytes=20000000"}); QTest::qWait(1500); if (p.state() == QProcess::NotRunning) { qInfo() << v << "nicht verfügbar" << p.readAllStandardError(); QVERIFY(v[1] == '6'); continue; }
            int cuts = 0; QElapsedTimer t; t.start(); for (const auto &x : winsys::connections()) if (x.pid == quint32(p.processId()) && x.proto == 6 && !x.listening) { c.cut({6, x.lip, x.lport, x.rip, x.rport}); ++cuts; } while (p.state() != QProcess::NotRunning && t.elapsed() < 5000) QTest::qWait(10);
            qInfo() << v << "abgebrochen" << cuts << "nach" << t.elapsed() << "ms" << p.readAllStandardError(); QVERIFY(cuts > 0 && p.state() == QProcess::NotRunning && p.exitCode()); }
        Router plain; plain.decide = r.decide; QVERIFY(plain.listen(0)); QStringList px = load; px.prepend(QString("socks5h://127.0.0.1:%1").arg(plain.port())); px.prepend("-x"); const QString proxied = curl(px); qInfo() << "Mbit/s abgefangen" << speed(big) << "direkt" << speed(direct) << "Proxy ohne Treiber" << speed(proxied);
        QVERIFY(big.startsWith("20000000 ")); QVERIFY(speed(big) > speed(proxied) * .3); plain.close();
        r.close(); c.stop(); QVERIFY(Pinger::once("1.1.1.1") >= 0);
    }
    void bloatLocal() // Ablauf gegen einen eigenen Server auf diesem PC
    {
        QTcpServer srv; QVERIFY(srv.listen(QHostAddress::LocalHost)); connect(&srv, &QTcpServer::newConnection, this, [&] { while (auto *c = srv.nextPendingConnection()) { auto need = std::make_shared<qint64>(-1); auto buf = std::make_shared<QByteArray>(); auto full = std::make_shared<bool>(false); connect(c, &QTcpSocket::disconnected, c, &QObject::deleteLater);
            connect(c, &QTcpSocket::readyRead, c, [=] { if (*need < 0) { *buf += c->readAll(); const auto e = buf->indexOf("\r\n\r\n"); if (e < 0) return; const auto path = buf->split(' ').value(1); if (path == "/stumm") return; *full = path == "/voll"; if (*full && buf->startsWith("GET")) { buf->clear(); c->write("HTTP/1.1 429 Too Many Requests\r\nContent-Length: 1\r\n\r\nx"); return; } if (buf->startsWith("GET")) { buf->clear(); c->write("HTTP/1.1 200 OK\r\nContent-Length: 3000000\r\n\r\n" + QByteArray(3000000, 'x')); return; } *need = 25000000 - (buf->size() - e - 4); buf->clear(); } else *need -= c->readAll().size(); if (*need <= 0) { *need = -1; c->write(*full ? "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n" : "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"); } }); } });
        const QString base = QString("http://127.0.0.1:%1").arg(srv.serverPort()); BloatTest t; t.downServers = t.upServers = {base + "/"}; t.target = "127.0.0.1"; t.secIdle = 1; t.secLoad = 2; t.streams = 1; QSignalSpy done(&t, &BloatTest::finished), ph(&t, &BloatTest::phaseChanged); t.start(); QVERIFY(done.wait(12000)); QCOMPARE(done[0][0].toString(), ""); QVERIFY(t.result().downRate > 1e6 && t.result().upRate > 1e6); QVERIFY(t.result().idle >= 0 && t.result().down >= 0 && t.result().up >= 0); QCOMPARE(ph.size(), 5); for (double v : {t.result().idle95, t.result().down95, t.result().up95}) QCOMPARE(v, -1.); // zu wenige Antworten für P95
        BloatTest alt; alt.downServers = {base + "/voll", base + "/stumm", base + "/"}; alt.upServers = {base + "/voll", "http://127.0.0.1:1", base + "/"}; alt.target = "127.0.0.1"; alt.secIdle = 1; alt.secLoad = 3; alt.streams = 2; alt.stallMs = 500; QSignalSpy ok(&alt, &BloatTest::finished), steps(&alt, &BloatTest::phaseChanged); alt.start(); QVERIFY(ok.wait(25000)); QCOMPARE(ok[0][0].toString(), ""); QVERIFY(alt.result().downRate > 1e6 && alt.result().upRate > 1e6); QCOMPARE(steps.size(), 5); // gesperrt (429), stumm, nicht da: der nächste Server übernimmt
        BloatTest bad; bad.downServers = bad.upServers = {"http://127.0.0.1:1"}; bad.target = "127.0.0.1"; bad.secIdle = bad.secLoad = 1; QSignalSpy e(&bad, &BloatTest::finished); bad.start(); QVERIFY(e.wait(8000)); QVERIFY(!e[0][0].toString().isEmpty());
    }
    static stab::Session series(const std::vector<std::vector<double>> &v, stab::Settings s = {}) // -1 Timeout; ein Messwert je Sekunde
    {
        stab::Session x("sitzung", s, 1'000'000); size_t n = 0; for (const auto &t : v) n = std::max(n, t.size());
        for (size_t k = 0; k < n; ++k) for (size_t i = 0; i < v.size(); ++i) if (k < v[i].size()) { stab::Probe p; p.t = 1'000'000 + qint64(k) * s.interval; p.seq = quint32(k + 1); x.sent(int(i), p); x.result(int(i), p.seq, v[i][k] < 0 ? stab::Timeout : stab::Ok, v[i][k]); } return x;
    }
    void stabilityMath()
    {
        auto x = series({{}, {10, 12, -1, 18, 20}}); auto m = x.metrics(1); QCOMPARE(m.ok, 4u); QCOMPARE(m.timeouts, 1u); QCOMPARE(m.quota, 20.); QCOMPARE(m.mean, 15.); QCOMPARE(m.median, 15.); QCOMPARE(m.p95, 20.); QCOMPARE(m.jitter, 2.); QCOMPARE(m.min, 10.); QCOMPARE(m.max, 20.); QCOMPARE(m.open(), 0u);
        QCOMPARE(stab::median({3, 1, 2}), 2.); QCOMPARE(stab::percentile95({7}), 7.); std::vector<double> h; for (int i = 1; i <= 100; ++i) h.push_back(i); QCOMPARE(stab::percentile95(h), 95.);
        const auto none = series({{}, {-1, -1, -1, -1}}).metrics(1); for (double v : {none.min, none.mean, none.max, none.median, none.p95, none.jitter}) QCOMPARE(v, -1.); QCOMPARE(none.quota, 100.); QCOMPARE(series({{}, {}}).metrics(1).quota, -1.);
        // vertauschte, verspätete und doppelte Antworten
        stab::Session y("a", {}, 0); for (quint32 q = 1; q <= 3; ++q) { stab::Probe p; p.seq = q; p.t = q * 1000; y.sent(1, p); } QVERIFY(y.result(1, 3, stab::Ok, 30)); QVERIFY(y.result(1, 1, stab::Ok, 10)); QCOMPARE(y.metrics(1).jitter, -1.); QCOMPARE(y.metrics(1).open(), 1u); QVERIFY(y.result(1, 2, stab::Ok, 25)); QCOMPARE(y.metrics(1).jitter, 10.); QVERIFY(!y.result(1, 2, stab::Ok, 1)); QVERIFY(!y.result(1, 9, stab::Ok, 1)); QVERIFY(!y.result(5, 1, stab::Ok, 1)); QCOMPARE(y.metrics(1).ok, 3u);
        stab::Probe p; p.seq = 4; p.t = 4000; y.sent(1, p); y.finish(5000); QCOMPARE(y.metrics(1).aborted, 1u); QCOMPARE(y.metrics(1).quota, 0.); QVERIFY(!y.result(1, 4, stab::Timeout, -1)); // Abbruch zählt nicht als Ausfall
        // eine sehr lange Sitzung bleibt begrenzt, Spitzen und Kennzahlen bleiben erhalten
        stab::Session z("b", {}, 0); for (quint32 q = 1; q <= 60000; ++q) { stab::Probe a; a.seq = q; a.t = qint64(q) * 250; z.sent(1, a); z.result(1, q, q == 500 ? stab::Timeout : stab::Ok, q == 400 ? 900 : 10 + q % 2); } QCOMPARE(z.data(1).v.size(), stab::Session::Keep); QVERIFY(z.data(1).old.size() <= 4000); QCOMPARE(z.metrics(1).max, 900.); QCOMPARE(z.metrics(1).ok, 59999u); QVERIFY(!z.complete()); quint32 bad = 0; float top = 0; for (const auto &b : z.data(1).old) { bad += b.bad; top = std::max(top, b.max); } QCOMPARE(bad, 1u); QCOMPARE(top, 900.f);
        // Lasttest: Leerlauf 14, Upload 49
        stab::Session l("c", {}, 0); l.loadTest = true; l.loadOk[1] = true; quint32 q = 0; for (auto [ph, ms] : {std::pair{stab::Idle, 14.}, {stab::Down, 20.}, {stab::Up, 49.}}) for (int i = 0; i < 20; ++i) { stab::Probe a; a.seq = ++q; a.t = q * 1000; a.phase = ph; l.sent(1, a); l.result(1, q, stab::Ok, ms); } QCOMPARE(l.added(1, stab::Up), 35.); QVERIFY(std::isnan(l.added(1, stab::Down))); QVERIFY(std::isnan(l.added(0, stab::Up)));
        QVERIFY(l.summary().join(' ').contains("+35 ms")); QVERIFY(l.summary().join(' ').contains("Nicht auswertbar"));
        // Hinweis auf Bufferbloat nur mit Lastdaten
        for (bool rates : {true, false}) { stab::Session b("d", {}, 0); for (quint32 i = 1; i <= 60; ++i) { stab::Probe a; a.seq = i; a.t = i * 1000; if (rates) { a.down = i > 30 ? 1e7 : 1000; a.up = i > 30 ? 3e5 : 2e4; } b.sent(1, a); b.result(1, i, stab::Ok, i > 30 ? 80 : 12); } QCOMPARE(b.bloat().size(), rates ? size_t(1) : size_t(0)); if (rates) { QVERIFY(b.bloat()[0].down); QCOMPARE(b.bloat()[0].load - b.bloat()[0].idle, 68.); } }
    }
    void stabilityEvents()
    {
        const auto count = [](const stab::Session &s, stab::Event::Type t) { return std::count_if(s.events.begin(), s.events.end(), [&](const auto &e) { return e.type == t; }); }; using E = stab::Event;
        auto a = series({{}, {10, -1, -1, -1, 11}}); QCOMPARE(a.events.size(), size_t(1)); QCOMPARE(a.events[0].type, E::Outage); QCOMPARE(a.events[0].end - a.events[0].t, 3000); QCOMPARE(a.events[0].t, 1'001'000); QVERIFY(!a.events[0].open);
        auto b = series({{}, {10, -1, 11, -1, -1, 12}}); QCOMPARE(b.events.size(), size_t(2)); QCOMPARE(count(b, E::Single), 2); QCOMPARE(b.events[1].count, 2);
        auto c = series({{}, {10, -1, -1, -1}}); c.finish(1'004'000); QVERIFY(c.events[0].open); QCOMPARE(c.events[0].end - c.events[0].t, 3000);
        stab::Settings s; s.icmp.push_back({"9.9.9.9"}); auto d = series({{1, 1, 1, 1, 1, 1}, {10, -1, -1, -1, -1, 9}, {10, -1, -1, -1, -1, 9}}, s); QCOMPARE(count(d, E::Several), 1); QVERIFY(!d.events.back().open); QVERIFY(d.summary().join(' ').contains("während der Router antwortete"));
        auto e = series({{1, 1, 1, 1, 1, 1}, {10, -1, -1, -1, -1, 9}, {10, 9, 9, 9, 9, 9}}, s); QCOMPARE(count(e, E::Several), 0); QCOMPARE(count(e, E::Outage), 1); auto f = series({{1, -1, -1, -1, -1, 1}, {10, -1, -1, -1, -1, 9}, {10, -1, -1, -1, -1, 9}}, s); QCOMPARE(count(f, E::Several), 0);
        QCOMPARE(count(series({{1, 1, 1, 1}, {-1, -1, -1, -1}}), E::Several), 0); // nur ein externes Ziel: keine Aussage über alle
        // zwei Timeouts vor und zwei nach der Pause sind kein Aussetzer, die Schwankung überbrückt die Pause nicht
        stab::Session p("p", {}, 0); quint32 q = 0; const auto put = [&](qint64 t, double ms, bool gap = false) { stab::Probe x; x.seq = ++q; x.t = t; x.gap = gap; p.sent(1, x); p.result(1, q, ms < 0 ? stab::Timeout : stab::Ok, ms); };
        put(0, 10); put(1000, -1); put(2000, -1); p.gapBegin(2500, stab::Pause); p.gapEnd(62500); put(62500, -1, true); put(63500, -1); put(64500, 90); QCOMPARE(count(p, E::Outage), 0); QCOMPARE(p.metrics(1).jitter, -1.); QCOMPARE(p.active(65500), 5500); p.gapBegin(65000, stab::Standby); p.gapEnd(99000); QCOMPARE(count(p, E::Change), 1); p.finish(99000); QCOMPARE(p.active(200000), 5000);
        // HTTP-Fehler ist eine Antwort des Servers, kein Aussetzer
        stab::Settings w; w.method = stab::Https; w.https = {{"https://eigener.server/ping", false, true}}; stab::Session h("h", w, 0); for (quint32 i = 1; i <= 4; ++i) { stab::Probe x; x.seq = i; x.t = i * 1000; h.sent(0, x); h.result(0, i, i < 4 ? stab::Http : stab::Ok, 20, i < 4 ? 503 : 200); } QCOMPARE(h.events.size(), size_t(0)); QCOMPARE(h.metrics(0).quota, 75.); QCOMPARE(h.metrics(0).timeouts, 0u); QCOMPARE(stab::statusText(stab::Http, 503), "HTTP-Fehler 503");
        stab::Settings bad; bad.interval = 250; QVERIFY(!bad.problem().isEmpty()); bad.icmp[1].own = true; QVERIFY(bad.problem().isEmpty()); bad.method = stab::Https; QVERIFY(!bad.problem().isEmpty()); bad.https = {{"http://a.de/", false, true}}; QVERIFY(!bad.problem().isEmpty()); bad.https = {{"https://a.de/", false, false}}; QVERIFY(!bad.problem().isEmpty()); bad.https[0].own = true; QVERIFY(bad.problem().isEmpty()); QCOMPARE(stab::Settings::from(bad.json()).json(), bad.json()); QCOMPARE(stab::Settings::from({{"interval", 3}, {"timeout", 99999}}).timeout, 10000);
    }
    void stabilityExport()
    {
        auto x = series({{1, 2, 1, 1, 2}, {10, 12, -1, 18, 20}}); x.finish(1'005'000); const auto r = x.rows(); QCOMPARE(r.size(), size_t(10)); const auto lines = QString::fromUtf8(x.csv(r, false)).split("\r\n", Qt::SkipEmptyParts); QCOMPARE(lines.size(), 11); const auto head = lines[0].split(';'), cell = lines[6].split(';'); QCOMPARE(head.size(), cell.size()); QCOMPARE(cell[3], "1.1.1.1"); QCOMPARE(cell[6], "timeout"); QCOMPARE(cell[7], ""); QCOMPARE(cell[9], ""); QVERIFY(cell[0].contains(QRegularExpression("(Z|[+-]\\d\\d:\\d\\d)$")));
        const auto j = x.json(r, false); const auto m = j["targets"].toArray()[1].toObject()["metrics"].toObject(); QCOMPARE(m["median_ms"].toDouble(), x.metrics(1).median); QCOMPARE(m["timeout_percent"].toDouble(), 20.); QCOMPARE(m["variation_ms"].toDouble(), 2.); QCOMPARE(j["probes"].toArray().size(), 10); QCOMPARE(j["events"].toArray().size(), 1); QVERIFY(j["probes"].toArray()[5].toObject()["ms"].isNull());
        x.segment(1, {{"192.168.7.1", "IPv4", "Ethernet"}, {"1.1.1.1", "IPv4", "Ethernet"}}); const QByteArray hidden = QJsonDocument(x.json(r, true)).toJson() + x.csv(r, true), open = QJsonDocument(x.json(r, false)).toJson(); for (const char *s : {"1.1.1.1", "192.168.7.1", "Ethernet"}) { QVERIFY(!hidden.contains(s)); QVERIFY(open.contains(s)); }
        QTemporaryDir dir; History h; QVERIFY(h.open(dir.path() + "/h.db")); QVERIFY(h.addSession(x.start, x.id, x.s.json())); QVERIFY(h.addProbes(x.start, x.unsaved)); const auto back = h.probes(x.start); QCOMPARE(back.size(), r.size()); QCOMPARE(x.csv(back, false), x.csv(r, false)); h.prune(1000 + 31 * 86400); QVERIFY(h.probes(x.start).empty());
    }
    void stabilityLive() // echte Echo-Anfragen an diesen PC, dazu ein eigener kleiner Webserver
    {
        QTemporaryDir dir; History h; QVERIFY(h.open(dir.path() + "/h.db")); Stability st(&h); auto net = std::make_shared<std::atomic<int>>(0); auto sleep = std::make_shared<std::atomic<qint64>>(0); st.prepare = [=](stab::Prober *p) { p->network = [=] { return QString::number(net->load()); }; p->slept = [=] { return sleep->load(); }; };
        stab::Settings s; s.interval = 250; s.timeout = 1000; s.minutes = 0; s.icmp = {{"127.0.0.1", false, true}, {"::1", false, true}, {"localhost", false, true}}; QCOMPARE(st.state(), Stability::Off); QVERIFY(st.start(s)); QVERIFY(!st.start(s)); const QString id = st.session()->id; QTest::qWait(1600); // zweiter Klick: keine zweite Sitzung
        for (int i = 0; i < 3; ++i) { const auto m = st.session()->metrics(i); QVERIFY2(m.ok >= 4, qPrintable(QString("Ziel %1: %2 von %3").arg(i).arg(m.ok).arg(m.sent))); QVERIFY(m.max < 200); QCOMPARE(m.timeouts, 0u); } QCOMPARE(st.session()->data(1).addresses[0].family, "IPv6"); QCOMPARE(st.session()->data(0).addresses[0].ip, "127.0.0.1");
        st.pause(); QTest::qWait(300); const auto n = st.session()->metrics(0).sent; QTest::qWait(700); QCOMPARE(st.session()->metrics(0).sent, n); st.resume(); QTest::qWait(600); QVERIFY(st.session()->metrics(0).sent > n); QCOMPARE(st.session()->gaps.size(), size_t(1)); QVERIFY(st.session()->gaps[0].to - st.session()->gaps[0].from > 800);
        *net = 1; QTest::qWait(1300); QCOMPARE(st.session()->segments, 2); *sleep = 5000; QTest::qWait(600); QCOMPARE(st.session()->segments, 3); QCOMPARE(st.session()->events.size(), size_t(2)); QCOMPARE(st.session()->metrics(0).timeouts, 0u);
        st.stop(); QTRY_COMPARE_WITH_TIMEOUT(st.state(), Stability::Done, 4000); QVERIFY(st.findChildren<QThread *>().isEmpty()); const auto all = st.session()->metrics(0).sent; QTest::qWait(500); QCOMPARE(st.session()->metrics(0).sent, all); QCOMPARE(st.session()->metrics(0).open(), 0u); bool whole = false; QCOMPARE(h.probes(st.session()->start).size(), st.rows(&whole).size()); QVERIFY(whole); st.reset(); QVERIFY(!st.session());
        // Zeitlimit: Adresse ohne Gegenstelle auf der Loopback-Schnittstelle gibt es nicht, deshalb antwortet hier ein stummer Webserver
        QTcpServer srv; QVERIFY(srv.listen(QHostAddress::LocalHost)); connect(&srv, &QTcpServer::newConnection, this, [&] { while (auto *c = srv.nextPendingConnection()) connect(c, &QTcpSocket::readyRead, c, [c] { const auto q = c->readAll(); if (q.contains("/stumm")) return; c->write(q.contains("/fehler") ? "HTTP/1.1 503 Weg\r\nContent-Length: 0\r\n\r\n" : q.contains("/weiter") ? "HTTP/1.1 302 Weiter\r\nLocation: /ok\r\nContent-Length: 0\r\n\r\n" : "HTTP/1.1 204 Gut\r\n\r\n"); }); });
        const QString base = QString("http://127.0.0.1:%1/").arg(srv.serverPort()); const auto web = [&](QStringList paths, int wait) { stab::Settings w; w.method = stab::Https; w.plainHttp = true; w.interval = 500; w.timeout = 1000; w.minutes = 0; for (const auto &p : paths) w.https.push_back({p.startsWith("http") ? p : base + p, false, true}); if (!st.start(w)) return; QTest::qWait(wait); st.stop(); (void)QTest::qWaitFor([&] { return st.state() == Stability::Done; }, 4000); };
        web({"ok", "fehler", "weiter"}, 1300); QCOMPARE(st.state(), Stability::Done); QVERIFY(st.session()->id != id); QVERIFY(st.session()->metrics(0).ok >= 2); QCOMPARE(st.session()->metrics(0).quota, 0.); QVERIFY(st.session()->data(0).v.front().first); QVERIFY(!st.session()->data(0).v.back().first); QCOMPARE(st.session()->latest(1)->status, stab::Http); QCOMPARE(st.session()->latest(1)->code, 503); QCOMPARE(st.session()->latest(2)->status, stab::Redirect); QCOMPARE(st.session()->metrics(1).median, -1.);
        web({"stumm", "http://127.0.0.1:1/", "http://gibt-es-nicht.invalid/"}, 1700); QVERIFY(st.session()->metrics(0).timeouts >= 3); QCOMPARE(st.session()->events[0].target >= 0, true); QCOMPARE(st.session()->latest(2)->status, stab::Dns); QVERIFY(stab::fails(st.session()->latest(1)->status));
        QVERIFY(st.start(s)); QTest::qWait(300); st.shutdown(); QCOMPARE(st.state(), Stability::Done); QCOMPARE(st.session()->metrics(0).open(), 0u); // Programmende mitten im Test
    }
    void stabilityLoad() // Lasttest gegen einen eigenen Server auf diesem PC
    {
        QTcpServer srv; QVERIFY(srv.listen(QHostAddress::LocalHost)); int asked = 0; connect(&srv, &QTcpServer::newConnection, this, [&] { while (auto *c = srv.nextPendingConnection()) { ++asked; auto need = std::make_shared<qint64>(-1); connect(c, &QTcpSocket::readyRead, c, [=] { QByteArray d = c->readAll(); if (*need < 0) { if (d.startsWith("GET")) { c->write("HTTP/1.1 200 OK\r\nContent-Length: 3000000\r\n\r\n"); c->write(QByteArray(3000000, 'x')); return; } *need = 25000000; d = d.mid(d.indexOf("\r\n\r\n") + 4); } if ((*need -= d.size()) <= 0) { *need = -1; c->write("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"); } }); } });
        Stability st(nullptr); stab::Settings s; s.interval = 250; s.timeout = 1000; s.icmp = {{"127.0.0.1", false, true}}; QVERIFY(st.start(s)); QTest::qWait(700); st.stop(); QTRY_COMPARE_WITH_TIMEOUT(st.state(), Stability::Done, 3000); QCOMPARE(asked, 0); QVERIFY(!st.storageError().isEmpty()); // ohne Lasttest keine Übertragung
        st.prepareLoad = [&](BloatTest *b) { b->downServers = b->upServers = {QString("http://127.0.0.1:%1/").arg(srv.serverPort())}; b->secIdle = b->secLoad = 2; b->secRest = 1; b->streams = 1; }; QVERIFY(st.start(s, true)); QTRY_COMPARE_WITH_TIMEOUT(st.state(), Stability::Done, 14000); QVERIFY(asked > 0); const auto *x = st.session(); QCOMPARE(x->loadError, ""); QVERIFY(x->loadOk[0] && x->loadOk[1]); QVERIFY(!std::isnan(x->added(0, stab::Down)) && !std::isnan(x->added(0, stab::Up)));
        QSet<int> ph; for (const auto &p : x->data(0).v) ph.insert(p.phase); QVERIFY(ph.contains(stab::Idle) && ph.contains(stab::Down) && ph.contains(stab::Rest) && ph.contains(stab::Up));
    }
    void dnsTestLogic()
    {
        using namespace dnst; const QStringList real{"ID: 24060", "EDNS: version: 0; flags: do; udp: 1232", "FROM: 2001:db8:3:669::#55146 (UDP) - Firma - mit \"Strich\" - DE"}; auto o = parse(real); QVERIFY(o); QCOMPARE(o->ip, "2001:db8:3:669::"); QCOMPARE(o->org, "Firma - mit \"Strich\""); QCOMPARE(o->region, "DE");
        o = parse({"FROM: 192.0.2.7#53 (TCP)"}); QVERIFY(o); QVERIFY(o->org.isEmpty() && o->region.isEmpty()); o = parse({"FROM: 192.0.2.7#53 (UDP) - Berlin, DE"}); QCOMPARE(o->region, "Berlin, DE"); o = parse({"FROM: 192.0.2.7#53 (UDP) - Cloudflare, Inc."}); QCOMPARE(o->org, "Cloudflare, Inc."); for (const QStringList &bad : {QStringList{}, {"hallo"}, {"FROM: abc#1 (UDP)"}, {"FROM: 192.0.2.7"}, {"FROM: 192.0.2.7#1 (UDP)", "FROM: 192.0.2.8#1 (UDP)"}}) QVERIFY(!parse(bad));
        Result r; for (const char *ip : {"192.0.2.1", "192.0.2.2", "192.0.2.1"}) r.observe({ip, "Anbieter A", "DE"}); QCOMPARE(r.resolvers.size(), size_t(2)); QCOMPARE(r.resolvers[0].count, 2); QCOMPARE(r.resolvers[1].count, 1);
        QCOMPARE(leak({}, {"a"}), NoData); QCOMPARE(leak(r.resolvers, {}), NoProfile); QCOMPARE(leak(r.resolvers, {" "}), NoProfile); QCOMPARE(leak(r.resolvers, {"anbieter a"}), Expected); QCOMPARE(leak(r.resolvers, {"192.0.2.1", "192.0.2.2"}), Expected); QCOMPARE(leak(r.resolvers, {"Anbieter B"}), Unexpected); auto x = r.resolvers; x[0].org.clear(); QCOMPARE(leak(x, {"Anbieter A"}), Unassigned); r.observe({"192.0.2.1", "Anbieter C", {}}); QCOMPARE(leak(r.resolvers, {"Anbieter A"}), Unassigned);
        const auto cases = [](Check a, Check b, Check c, Check d) { return std::vector<Case>{{"", a}, {"badsig", b}, {"expiredsig", c}, {"nosig", d}}; }; QCOMPARE(dnssec(cases(Accepted, Rejected, Rejected, Rejected), true), Validated); QCOMPARE(dnssec(cases(Accepted, Generic, Rejected, Generic), true), Hint); QCOMPARE(dnssec(cases(Accepted, Accepted, Generic, NoAnswer), true), AcceptedBad); QVERIFY(dnssecText(AcceptedBad, cases(Accepted, Accepted, Generic, Generic)).contains("Ungültige Signatur")); QCOMPARE(dnssec(cases(Accepted, NoAnswer, Generic, Generic), true), Unclear); QCOMPARE(dnssec(cases(Accepted, Unknown, Generic, Generic), true), Unclear); QCOMPARE(dnssec(cases(Generic, Generic, Generic, Generic), true), Unclear); QCOMPARE(dnssec(cases(NoAnswer, Accepted, Generic, Generic), true), Unclear); QCOMPARE(dnssec(cases(Accepted, Generic, Generic, Generic), false), Unclear); QCOMPARE(dnssec({}, true), Unclear);
        QCOMPARE(judge({0, false, real, 5}), Accepted); QCOMPARE(judge({0, false, {"Werbung"}, 5}), Unknown); QCOMPARE(judge({9002, false, {}, 5}), Generic); QCOMPARE(judge({9016, false, {}, 5}), Rejected); QCOMPARE(judge({9003, false, {}, 5}), Unknown); QCOMPARE(judge({0, true, {}, -1}), NoAnswer);
        for (const char *ip : {"192.168.0.1", "10.8.0.1", "172.31.1.1", "127.0.0.1", "fd00::1", "fe80::1%12", "::1"}) { QVERIFY2(homeAddress(ip), ip); } for (const char *ip : {"8.8.8.8", "172.32.0.1", "193.168.0.1", "2001:db8::1", "", "abc"}) QVERIFY2(!homeAddress(ip), ip);
    }
    void dnsTestRun() // Ablauf mit gestellten Antworten, ohne Netz
    {
        using namespace dnst; DnsTest t; int asked = 0, fetched = 0; QStringList names; QString mode = "gut"; std::vector<AdapterDns> here{{"LAN", true, false, false, {"192.168.0.1"}, {"fd00::1"}}}; t.limit = 150; t.local = [&] { return here; }; std::vector<std::function<void()>> late;
        const auto from = [](const QString &ip, const QString &org) { return QStringList{"ID: 1", "FROM: " + ip + "#5 (UDP) - " + org + " - DE"}; };
        int homes = 0; t.probe = [&](const QString &, std::function<void(double)> done) { ++homes; if (mode != "stumm") done(mode == "offline" ? -1 : 2); }; t.ask = [&](const QString &n, int kind, std::function<void(const Answer &)> done) { const bool ptr = kind == Ptr; ++asked; if (!ptr) { names << n; } const int k = asked; Answer a; a.ms = 7; if (mode == "stumm") { late.push_back([=] { done({0, false, from("203.0.113.9", "Spät"), 900}); }); return; } if (ptr) a.text = {n.startsWith("1.2.0.192") ? "dns1.beispiel.test" : "dns2.beispiel.test"}; else if (mode == "offline") a.status = 10051; else if (mode == "fremd") a.text = {"v=spf1 -all"}; else if (n.contains("-") && mode != "offen" && (kind != Unchecked || mode == "ipweg")) a.status = 9002; else a.text = from(k % 2 ? "192.0.2.1" : "2001:db8::2", "Anbieter A"); QTimer::singleShot(1, this, [=] { done(a); }); };
        t.fetch = [&](int f, std::function<void(const QString &, const QString &)> done) { ++fetched; if (mode == "stumm") return; if (f == 0 && mode != "ipweg") done("198.51.100.4", {}); else done({}, "Host 198.51.100.4 und fe80::1%eth0 (dns1.beispiel.test) nicht erreichbar"); }; QSignalSpy fin(&t, &DnsTest::finished);
        QVERIFY(!t.has()); QCOMPARE(asked, 0); QVERIFY(t.start(false, true, {})); QCOMPARE(asked + fetched, 0); QVERIFY(!t.busy()); QCOMPARE(t.result().dnssecState(), NotChecked); QCOMPARE(t.result().leakState(), LeakNotChecked); QCOMPARE(t.result().local.size(), size_t(1)); QCOMPARE(homes, 2); QCOMPARE(t.result().servers.size(), size_t(2)); QCOMPARE(t.result().servers[1].state, Answers); QVERIFY(homeSummary(t.result().servers).startsWith("✔")); // lokal: fragt nur das Heimnetz
        mode = "offline"; QVERIFY(t.start(false, true, {})); QCOMPARE(t.result().servers[0].state, Silent); QVERIFY(homeSummary(t.result().servers).startsWith("✖")); mode = "gut"; { auto old = here; here = {{"LAN", true, false, false, {"8.8.8.8"}, {}}, {"VPN", false, true, false, {"10.8.0.1"}, {}}}; homes = 0; QVERIFY(t.start(false, true, {})); QVERIFY(!t.busy()); QCOMPARE(homes, 0); QCOMPARE(t.result().servers[0].state, Skipped); QCOMPARE(t.result().servers[1].state, Skipped); QVERIFY(homeSummary(t.result().servers).startsWith("○")); here = old; } QCOMPARE(asked + fetched, 0); // öffentliche Server und VPN werden nicht gefragt
        QVERIFY(t.start(true, true, {})); QVERIFY(!t.start(true, true, {})); QTRY_VERIFY(!t.busy()); const auto r = t.result(); QCOMPARE(names.size(), 10); QCOMPARE(QSet<QString>(names.begin(), names.end()).size(), 10); QVERIFY(QRegularExpression("^[0-9a-f]{8}\\.test\\.dnscheck\\.tools$").match(names[0]).hasMatch()); QCOMPARE(names.filter("-badsig.").size(), 2); QVERIFY(r.cases[1].proven); QCOMPARE(r.cases[1].status, 9002); QVERIFY(!r.cases[0].proven); QCOMPARE(r.resolvers.size(), size_t(2)); QCOMPARE(r.resolvers[0].count + r.resolvers[1].count, 3); QVERIFY(!r.resolvers[0].host.isEmpty()); QCOMPARE(r.dnssecState(), Validated); QCOMPARE(r.leakState(), NoProfile); QCOMPARE(r.ip[0], "198.51.100.4"); QCOMPARE(r.ip[1], ""); // der Router als DNS-Server ist kein Leak
        const QString all = QJsonDocument(r.json(true)).toJson() + QString::fromUtf8(r.csv(true)) + r.text(true); for (const char *s : {"192.0.2.1", "2001:db8::2", "198.51.100.4", "192.168.0.1", "fd00::1", "fe80::1", "beispiel.test"}) { QVERIFY2(!all.contains(s), s); } QVERIFY(QString::fromUtf8(r.csv(false)).contains("192.0.2.1")); const auto j = r.json(false); QCOMPARE(j["resolvers"].toArray().size(), 2); QCOMPARE(j["dnssec_cases"].toArray().size(), 4); QCOMPARE(j["dnssec_text"].toString(), dnssecText(r.dnssecState(), r.cases)); QVERIFY(QString::fromUtf8(r.csv(false)).contains(checkText(r.cases[1]))); for (const auto &q : r.queries) QCOMPARE(q.ms, 7.);
        const auto run = [&](const QString &m) { mode = m; asked = 0; (void)t.start(true, false, {"Anbieter A"}); (void)QTest::qWaitFor([&] { return !t.busy(); }, 3000); return t.result(); }; auto x = run("offen"); QCOMPARE(x.dnssecState(), AcceptedBad); QCOMPARE(x.leakState(), Expected); QCOMPARE(asked, 7); // ohne Zusatzabfragen kein PTR
        x = run("ipweg"); QCOMPARE(x.resolvers.size(), size_t(2)); QCOMPARE(x.dnssecState(), Hint); QVERIFY(!x.ipError[0].isEmpty()); x = run("fremd"); QCOMPARE(x.unsupported, 3); QVERIFY(x.resolvers.empty()); QCOMPARE(x.leakState(), NoData); QCOMPARE(x.dnssecState(), Unclear); QVERIFY(checkText(x.cases[0]).contains("Antwortformat")); x = run("offline"); QCOMPARE(x.dnssecState(), Unclear); QCOMPARE(x.leakState(), NoData);
        t.total = 700; x = run("stumm"); QCOMPARE(asked, 14); QCOMPARE(x.dnssecState(), Unclear); QVERIFY(x.resolvers.empty()); for (const auto &c : x.cases) QCOMPARE(c.result, NoAnswer); mode = "gut"; QVERIFY(t.start(true, false, {})); for (auto &f : late) f(); QTRY_VERIFY(!t.busy()); for (const auto &q : t.result().resolvers) QVERIFY(q.org != "Spät"); // verspätete Antworten ändern den neuen Test nicht
        t.total = 30000; mode = "stumm"; asked = 0; QVERIFY(t.start(true, false, {})); t.cancel(); QVERIFY(!t.busy()); QVERIFY(t.result().cancelled); QTest::qWait(250); QCOMPARE(asked, 7); QCOMPARE(t.result().dnssecState(), Unclear); t.limit = 5000; QVERIFY(t.start(true, false, {})); here.push_back({"Firmen-VPN", true, true, false, {"10.8.0.1"}, {}}); QTRY_VERIFY_WITH_TIMEOUT(!t.busy(), 2500); QVERIFY(t.result().changed); QCOMPARE(t.result().dnssecState(), Unclear); t.reset(); QVERIFY(!t.has());
        { DnsTest six; six.local = [] { return std::vector<AdapterDns>{{"LAN", true, false, false, {}, {"2001:db8::53"}}}; }; six.probe = [](const QString &, std::function<void(double)>) { qFatal("öffentliche Adresse gefragt"); }; six.ask = [&](const QString &n, int, std::function<void(const Answer &)> done) { done(n.contains("-") ? Answer{9016, false, {}, 3} : Answer{0, false, from("2001:db8::9", "Anbieter A"), 3}); }; six.fetch = [](int f, std::function<void(const QString &, const QString &)> done) { if (f) done("2001:db8::aa", {}); else done({}, "Host nicht gefunden"); }; QVERIFY(six.start(true, false, {})); QTRY_VERIFY(!six.busy()); const auto &s = six.result(); QCOMPARE(s.dnssecState(), Validated); QCOMPARE(s.resolvers.size(), size_t(1)); QVERIFY(s.resolvers[0].v6); QCOMPARE(s.resolvers[0].count, 3); QVERIFY(s.ip[0].isEmpty()); QCOMPARE(s.ip[1], "2001:db8::aa"); } // nur IPv6, Antworten kommen sofort
        QVERIFY(!dnst::adapters().empty());
    }
    void dnsTestReal() // nur auf ausdrücklichen Wunsch: NM_DNSTEST=1 fragt den echten Testdienst
    {
        if (!qEnvironmentVariableIsSet("NM_DNSTEST")) QSKIP("Fragt einen fremden Dienst, nur mit NM_DNSTEST"); using namespace dnst; DnsTest t; QVERIFY(t.start(true, true, {})); QTRY_VERIFY_WITH_TIMEOUT(!t.busy(), 32000); qInfo().noquote() << "DNS-Test\n" + t.result().text(true); QVERIFY(!t.result().resolvers.empty()); DnsTest h; h.ask = [](const QString &, int, std::function<void(const Answer &)>) { qFatal("lokal darf nichts nach außen fragen"); }; QVERIFY(h.start(false, false, {})); QTRY_VERIFY_WITH_TIMEOUT(!h.busy(), 5000); qInfo().noquote() << "Lokal\n" + h.result().text(true) + "\n" + homeSummary(h.result().servers);
    }
    void lineReal() // liest nur, schickt einige Pings
    {
        const auto r = line::route(); const double gw = Pinger::once(r.gateway), net = Pinger::once("1.1.1.1"); const int mtu = line::findMtu("1.1.1.1", 1500); qInfo() << "Leitung: Router" << gw << "ms, Internet" << net << "ms, MTU eingestellt" << r.mtu << "passend" << mtu; QVERIFY(r.index > 0);
        QObject o; QEventLoop l; QJsonObject j; QString err; netcfg::run(&o, "tcp.ps1", {{"dry", true}, {"set", QJsonArray{QJsonObject{{"key", "autotuning"}, {"value", "normal"}}, QJsonObject{{"key", "congestion"}, {"value", "cubic"}}}}}, [&](const QJsonDocument &d, const QString &e) { j = d.object(); err = e; l.quit(); }); l.exec();
        QCOMPARE(err, ""); QVERIFY(j["errors"].toArray().isEmpty()); QCOMPARE(j["log"].toArray()[1].toString(), "netsh int tcp set supplemental template=internet congestionprovider=cubic"); qInfo().noquote() << "TCP" << QJsonDocument(j["values"].toObject()).toJson(QJsonDocument::Compact);
    }
    void windowsApi()
    {
        QVERIFY(!winsys::connections().empty()); QCOMPARE(winsys::process(quint32(QCoreApplication::applicationPid())).exe.toLower(), "tests.exe");
        const auto a = adapters(); QVERIFY(std::any_of(a.begin(), a.end(), [](auto &x) { return x.isDefault; })); QVERIFY(winsys::systemProxy().contains("flags"));
        const QString x = winsys::taskXml("PC\\A&B", "C:/x/NetMonitor.exe"); QVERIFY(x.contains("A&amp;B")); QVERIFY(x.contains("C:\\x\\NetMonitor.exe"));
        if (!winsys::isAdmin()) { QString e; QVERIFY(!winsys::setAutostart(true, &e)); qInfo().noquote() << "Autostart ohne Admin:" << e; }
        qInfo() << "DNS-Cache:" << winsys::dnsCache().size() << "Einträge";
    }
    void routerDirectAndSocks()
    {
        Echo e; Router r; quint16 asked = 0; r.whoIs = [&](quint16 c, quint16) { asked = c; return ProcInfo{1, "a.exe", "", ""}; }; QVERIFY(r.listen(0));
        QTcpSocket s; s.setProxy(QNetworkProxy::NoProxy); s.connectToHost("127.0.0.1", r.port()); QVERIFY(s.waitForConnected());
        QVERIFY(talk(s, "CONNECT 127.0.0.1:" + QByteArray::number(e.serverPort()) + " HTTP/1.1\r\n\r\n", 30).startsWith("HTTP/1.1 200")); QCOMPARE(asked, s.localPort());
        const QByteArray big(3000000, 'x'); QCOMPARE(talk(s, big, big.size()).size(), big.size());
        QTcpSocket k; k.setProxy(QNetworkProxy(QNetworkProxy::Socks5Proxy, "127.0.0.1", r.port())); k.connectToHost("127.0.0.1", e.serverPort());
        QTRY_COMPARE(k.state(), QAbstractSocket::ConnectedState); QCOMPARE(talk(k, "hallo", 5), "hallo");
    }
    void routerPlainHttpAndPac()
    {
        Echo e; Router r; QVERIFY(r.listen(0)); QTcpSocket s; s.setProxy(QNetworkProxy::NoProxy); s.connectToHost("127.0.0.1", r.port()); QVERIFY(s.waitForConnected());
        talk(s, "GET http://127.0.0.1:" + QByteArray::number(e.serverPort()) + "/a?b=1 HTTP/1.1\r\nHost: x\r\nProxy-Authorization: geheim\r\nConnection: keep-alive\r\n\r\n", 40);
        QVERIFY(e.got.startsWith("GET /a?b=1 HTTP/1.1\r\n")); QVERIFY(!e.got.contains("geheim")); QVERIFY(e.got.contains("Connection: close"));
        QTcpSocket p; p.setProxy(QNetworkProxy::NoProxy); p.connectToHost("127.0.0.1", r.port()); QVERIFY(p.waitForConnected()); QVERIFY(talk(p, "GET /proxy.pac HTTP/1.1\r\n\r\n", 300).contains("FindProxyForURL"));
    }
    void routerBlocksAndNeverLeaks()
    {
        Echo e; Router r, upstream; QVERIFY(upstream.listen(0)); QVERIFY(r.listen(0)); int mode = 0;
        r.decide = [&](const ProcInfo &, const QString &, int, const QString &) -> Router::Decision {
            if (mode == 0) return {Router::Decision::Block, {}, {}};
            if (mode == 1) return {Router::Decision::Proxy, QNetworkProxy(QNetworkProxy::Socks5Proxy, "127.0.0.1", 1), "tot"};
            return {Router::Decision::Proxy, QNetworkProxy(QNetworkProxy::Socks5Proxy, "127.0.0.1", upstream.port()), "ok"}; };
        const QByteArray req = "CONNECT 127.0.0.1:" + QByteArray::number(e.serverPort()) + " HTTP/1.1\r\n\r\n";
        for (int m : {0, 1}) { mode = m; QElapsedTimer took; took.start(); QTcpSocket s; s.setProxy(QNetworkProxy::NoProxy); s.connectToHost("127.0.0.1", r.port()); QVERIFY(s.waitForConnected()); QVERIFY(talk(s, req, 20).startsWith(m ? "HTTP/1.1 502" : "HTTP/1.1 403")); qInfo() << "Modus" << m << took.elapsed() << "ms"; }
        QVERIFY(e.got.isEmpty()); // toter Proxy darf nie zu direkter Verbindung führen
        mode = 2; QTcpSocket s; s.setProxy(QNetworkProxy::NoProxy); s.connectToHost("127.0.0.1", r.port()); QVERIFY(s.waitForConnected()); QVERIFY(talk(s, req, 30).startsWith("HTTP/1.1 200")); QCOMPARE(talk(s, "ping", 4), "ping"); QCOMPARE(upstream.tunnels(), 1);
        mode = 0; r.recheck(); QTRY_COMPARE(s.state(), QAbstractSocket::UnconnectedState); QTRY_COMPARE(r.tunnels(), 0);
    }
    void firewall()
    {
        gOwnLayer = 1;
        // Nur Loopback-Ziele: beeinflusst keine echten Verbindungen. Braucht Adminrechte.
        Firewall f; if (!winsys::isAdmin()) { QVERIFY(!f.open() || !f.apply({}, false, false)); QVERIFY(!f.error().isEmpty()); QSKIP("Ohne Adminrechte nur die Fehlermeldung geprüft"); }
        QVERIFY2(f.open(), qPrintable(f.error()));
        const QString me = QDir::toNativeSeparators(QCoreApplication::applicationFilePath()); QTcpSocket s; s.setProxy(QNetworkProxy::NoProxy);
        const auto reach = [&] { s.abort(); s.connectToHost("1.1.1.1", 443); return s.waitForConnected(4000); };
        QVERIFY(reach()); QVERIFY2(f.apply({{me, "", ""}}, false, false), qPrintable(f.error())); QVERIFY(!reach());
        QVERIFY(f.apply({{me, "9.9.9.9", ""}}, false, false)); QVERIFY(reach());
        QVERIFY(f.apply({{me, "1.1.1.1", "", 443, 1}}, false, false)); QVERIFY(!reach());
        QVERIFY(f.apply({{"C:\\gibtsnicht.exe", "", ""}, {me, "", ""}}, false, false)); QVERIFY(!f.error().isEmpty()); QVERIFY(!reach());
        FwRule open; open.allow = open.lanOnly = true; open.dir = 2; open.lport = 27015; open.lportTo = 27020; FwRule shut; shut.lport = 1; shut.proto = 17; shut.dir = 2;
        QVERIFY2(f.apply({open, shut}, true, false), qPrintable(f.error())); QVERIFY(reach()); // 4 Loopback, 2 Eingang, 2 + 2 Regeln
        QCOMPARE(f.filterCount(), 10);
        QVERIFY(f.apply({}, false, false)); QVERIFY(reach());
        // Nachfrage: gilt hier nur für dieses Testprogramm, andere bleiben unberührt
        QMutex mx; QList<Firewall::Drop> drops; f.onDrop = [&](const Firewall::Drop &d) { QMutexLocker l(&mx); drops << d; };
        Firewall::State st; st.ask = true; st.onlyFor = me; QVERIFY2(f.apply(st), qPrintable(f.error())); QVERIFY(!reach());
        QTRY_VERIFY([&] { QMutexLocker l(&mx); return !drops.isEmpty(); }()); QCOMPARE(drops[0].path.toLower(), me.toLower()); QCOMPARE(drops[0].ip, "1.1.1.1"); QCOMPARE(drops[0].port, 443); QVERIFY(!drops[0].inbound);
        st.out = QStringList{me.toLower()}; QVERIFY(f.apply(st)); QVERIFY(reach());
        QVERIFY(f.apply({{me, "", ""}}, false, false)); f.close(); QVERIFY(reach());
    }
};
QTEST_GUILESS_MAIN(Tests)
#include "tests.moc"
