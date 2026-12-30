#include "mainwindow.h"
#include "stabilitypage.h"
#include "threatpage.h"
#include "dnspage.h"
#include "migrate.h"
#include "rulestore.h"
#include <QFileInfo>
#include <QLineEdit>
#include "lang.h"
#include <QScrollBar>
#include <QStandardPaths>
#include <QDir>
#include <QApplication>
#include <QCommandLineParser>
#include <QDialog>
#include <QLocalServer>
#include <QLocalSocket>
#include <QProcess>
#include <QPushButton>

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    app.setQuitOnLastWindowClosed(false); app.setStyle("Fusion");
#ifdef NM_DEV
    app.setApplicationName("NetMonitorDev");
#else
    app.setApplicationName("NetMonitor");
#endif
    QCommandLineParser args; QCommandLineOption autostart("autostart"), shot("shot", {}, "prefix"), language("lang", {}, "id"), show("showcase", {}, "folder"), focus("focus", {}, "WxH"); args.addOptions({autostart, shot, language, show, focus}); args.process(app);

#ifdef NM_DEV
    if (args.isSet(show)) { // Bilder für docs/img: nur Beispieldaten, unsichtbare Fenster, eigene Einstellungen
        struct Hide : QObject { bool eventFilter(QObject *o, QEvent *e) override { if (e->type() == QEvent::Polish) if (auto *x = qobject_cast<QWidget *>(o); x && x->isWindow()) x->setAttribute(Qt::WA_DontShowOnScreen); return false; } } hide; app.installEventFilter(&hide);
        QStandardPaths::setTestModeEnabled(true); const QString dir = args.value(show) + '/'; QDir().mkpath(dir); Engine engine; engine.cfg.ask = false; engine.cfg.learned = true; lang::install(args.value(language), lang::folder()); MainWindow w(&engine); w.resize(1440, 900); w.show(); engine.demo(app.applicationDirPath() + "/data"); int at = 0;
        if (args.value(focus).startsWith("dns")) { // alle Reiter von „DNS & Adblocker“ in einer Fenstergröße
            const auto wh = args.value(focus).mid(3).split('x'); w.resize(wh[0].toInt(), wh.value(1).toInt()); w.showPage(7); int t = 1500; for (int i = 0; i < 10; ++i) { QTimer::singleShot(t, Qt::PreciseTimer, &w, [&w, i] { w.dnsPage()->showTab(i); }); t += 700; QTimer::singleShot(t, Qt::PreciseTimer, &w, [&w, i, dir] { w.grab().save(dir + QString("dns%1.png").arg(i)); }); t += 50; } QTimer::singleShot(t, Qt::PreciseTimer, &w, [&w, dir] { DnsSetup s(w.engine(), &w); s.setAttribute(Qt::WA_DeleteOnClose, false); s.show(); QCoreApplication::processEvents(); s.grab().save(dir + "dns-setup.png"); }); QTimer::singleShot(t + 300, &app, [&] { w.prepareQuit(); std::_Exit(0); }); return app.exec(); }
        if (args.isSet(focus)) { // nur Stabilitätstest, Lastspitzen und Sockets in einer bestimmten Fenstergröße
            const auto wh = args.value(focus).split('x'); w.resize(wh[0].toInt(), wh.value(1).toInt()); const auto grab = [&w, dir](const QString &n) { w.grab().save(dir + n + ".png"); }; const auto scroll = [&w](bool end) { for (auto *b : w.findChildren<QScrollBar *>()) if (b->isVisible() && b->orientation() == Qt::Vertical && b->maximum() > 0) b->setValue(end ? b->maximum() : 0); }; int t = 4500; const auto step = [&](int wait, std::function<void()> go) { QTimer::singleShot(t, Qt::PreciseTimer, &w, go); t += wait; };
            const auto path = [&w, &engine, dir](const char *ip, const QString &n, QSize z, int row) { for (const auto &f : engine.table().flows()) if (f->key.rip.str() == ip) if (auto *v = w.showConnectionPath(f->id)) { v->resize(z); QTimer::singleShot(2600, v, [=] { if (row >= 0) v->chain()->select(row); v->grab().save(dir + n + ".png"); }); } }; // Verbindungspfad breit, schmal, stumm und über einen Proxy
            step(1500, [=] { path("142.250.185.78", "pfad", {980, 720}, 5); path("185.15.59.224", "pfad-schmal", {420, 760}, -1); path("34.107.221.82", "pfad-stumm", {980, 720}, -1); path("192.168.1.40", "pfad-lokal", {760, 560}, -1); }); step(1500, [=, &engine] { ProxyDef p; p.name = "Firma"; p.host = "104.18.32.10"; p.port = 443; engine.cfg.proxies = {p}; path("104.18.32.10", "pfad-proxy", {980, 720}, -1); });
            step(100, [=, &w, &engine] { std::vector<FlowPtr> l; for (const auto &f : engine.table().flows()) l.push_back(f); FlowChooser c(l, &w); c.show(); c.grab().save(dir + "pfad-wahl.png"); auto *n = w.findChild<NetView *>(); emit n->flowPicked(l[0]->id); QCoreApplication::processEvents(); grab("pfad-netz"); });
            step(600, [&] { w.showPage(1); w.showFirewallTab(3); }); step(300, [=, &w] { grab("drohung"); auto *t = w.findChild<ThreatPage *>(); if (auto *d = t->details()) { d->grab().save(dir + "drohung-details.png"); d->close(); } ThreatExceptions x(w.engine(), &w); x.show(); x.grab().save(dir + "drohung-ausnahmen.png"); QTimer::singleShot(150, t, [dir] { for (auto *q : qApp->topLevelWidgets()) if (q->objectName() == "threatAdd") { q->findChild<QLineEdit *>()->setText("198.51.100.0/24"); q->grab().save(dir + "drohung-neu.png"); static_cast<QDialog *>(q)->reject(); } }); ThreatExceptions::add(w.engine(), &w, "203.0.113.42", 1); });
            step(300, [=, &w, &engine] { ThreatPage p(&engine); p.setObjectName("page"); p.resize(620, 760); p.show(); for (int i = 0; i < 5; ++i) QCoreApplication::processEvents(); p.grab().save(dir + "drohung-schmal.png"); w.showFirewallTab(0); QCoreApplication::processEvents(); grab("firewall"); });
            step(1500, [&] { w.showPage(4); w.linePage()->showTab(7); }); step(100, [=, &w] { grab("box"); if (auto *b = w.findChild<QPushButton *>("boxDetail")) b->click(); scroll(true); }); step(300, [=] { grab("boxd"); });
            step(1500, [&] { for (auto *x : w.findChildren<StabilityPage *>()) x->setProperty("more", true); w.linePage()->demo(); w.showPage(4); w.linePage()->showTab(5); }); step(300, [=] { grab("a"); scroll(true); }); step(300, [=] { grab("b"); }); step(1500, [&] { w.diagPage()->demo(false); w.showPage(5); w.diagPage()->showTab(7); }); step(100, [=] { grab("c"); scroll(true); }); step(300, [=] { grab("d"); }); for (int i : {7, 8}) { step(900, [&w, i] { w.diagPage()->showTab(i); }); step(100, [=] { grab(QString("t%1").arg(i)); }); } QTimer::singleShot(t + 100, &app, [&] { w.prepareQuit(); std::_Exit(0); }); return app.exec(); }
        const auto page = [&](int wait, const QString &name, std::function<void()> go, int height) { QTimer::singleShot(at, Qt::PreciseTimer, &w, go); at += wait; QTimer::singleShot(at, Qt::PreciseTimer, &w, [&w, dir, name, height] { w.grab(QRect(0, 57, w.width(), height)).save(dir + name); }); at += 60; };
        QTimer::singleShot(4500, &w, [&] { w.findChild<NetView *>()->grab().save(dir + "netz.png"); for (auto *t : app.topLevelWidgets()) if (qobject_cast<TrafficWidget *>(t)) t->grab().save(dir + "widget.png"); emit engine.permissionWanted({"C:\\Windows\\System32\\curl.exe", false, "140.82.121.4", 443}); }); QTimer::singleShot(5000, &w, [&] { for (auto *t : app.topLevelWidgets()) if (qobject_cast<QDialog *>(t)) { t->grab().save(dir + "nachfrage.png"); t->close(); } });
        at = 5200; page(1300, "leitung.png", [&] { w.linePage()->demo(); w.showPage(4); w.linePage()->showTab(0); }, 560); QTimer::singleShot(at, Qt::PreciseTimer, &w, [&] { w.linePage()->showTab(4); }); at += 2200; QTimer::singleShot(at, Qt::PreciseTimer, &w, [&] { w.linePage()->findChild<QWidget *>("shapeView")->parentWidget()->grab().save(dir + "bandbreite.png"); }); at += 60;
        page(2500, "stabilitaet.png", [&] { w.linePage()->showTab(5); }, 843); page(1800, "wlan.png", [&] { w.diagPage()->demo(false); w.showPage(5); w.diagPage()->showTab(3); }, 560); page(2600, "dnstest.png", [&] { w.diagPage()->showTab(6); }, 843); page(2600, "dns.png", [&] { w.showPage(7); w.dnsPage()->showTab(0); emit w.dnsPage()->widgetWanted(true); }, 843); page(900, "dns-regeln.png", [&] { w.dnsPage()->showTab(4); }, 640); QTimer::singleShot(at, &w, [&, dir] { for (auto *t : app.topLevelWidgets()) if (qobject_cast<DnsWidget *>(t)) t->grab().save(dir + "widget-dns.png"); }); at += 60; QTimer::singleShot(at + 100, &app, [&] { w.prepareQuit(); std::_Exit(0); }); return app.exec();
    }
#endif
    // Nur einmal starten; ein zweiter Start holt das vorhandene Fenster nach vorn.
    const QString pipe = app.applicationName() + "-" + qEnvironmentVariable("USERNAME");
    { QLocalSocket s; s.connectToServer(pipe); if (s.waitForConnected(300)) { s.write("show"); s.waitForBytesWritten(500); return 0; } }
    QLocalServer server; server.setSocketOptions(QLocalServer::UserAccessOption); server.listen(pipe);

    const QString data = QFileInfo(Config::file()).path(); lang::install(args.value(language), lang::folder()); const auto moved = migrate::run(data); // vor dem ersten Laden
    Engine engine; { QString e; const auto s = engine.cfg.load(Config::file(), &e); if (s == store::Previous) store::complain(QObject::tr("Der gespeicherte Stand „%1“ war beschädigt. Es gilt der vorige. %2").arg("config", e));
        if (s == store::Broken || moved.configLost) { const auto v = rulestore::versions(Engine::backupDir()); QJsonObject o; const bool back = !v.empty() && rulestore::read(v[0].file, &o, nullptr); if (back) engine.cfg.setFirewallJson(o); store::complain(back ? QObject::tr("Die Einstellungen waren unlesbar. Die Firewallregeln stammen aus der letzten Sicherung, alles andere steht auf Standard.") : QObject::tr("Die Einstellungen waren unlesbar und stehen jetzt auf Standard. Die alte Datei ist noch da.")); }
        if (!moved.done) store::complain(QObject::tr("Die Umstellung der gespeicherten Daten ist noch nicht fertig. Der alte Stand gilt weiter, der nächste Start setzt fort. %1").arg(moved.problems.join(' '))); else if (!moved.problems.isEmpty()) store::complain(QObject::tr("Bei der Umstellung der gespeicherten Daten waren einzelne Dateien unlesbar. Sie liegen unverändert in %1. %2").arg(QDir::toNativeSeparators(migrate::archive(data)), moved.problems.join(' '))); }
    lang::install(args.isSet(language) ? args.value(language) : engine.cfg.language, lang::folder()); MainWindow w(&engine);
    QObject::connect(&server, &QLocalServer::newConnection, &w, [&] { delete server.nextPendingConnection(); w.reveal(); });
    QObject::connect(&app, &QCoreApplication::aboutToQuit, &engine, &Engine::shutdown);
    QObject::connect(&app, &QGuiApplication::commitDataRequest, &w, [&] { w.prepareQuit(); engine.shutdown(); }); // Windows fährt herunter
    if (!args.isSet(autostart) || !engine.cfg.startMinimized) w.show();
#ifdef NM_DEV
    if (args.isSet(shot)) { FwRule a, b; a.dir = 2; a.allow = a.lanOnly = true; a.lport = 27015; a.lportTo = 27020; b.lport = 3389; b.proto = 6; b.dir = 2; FwRule x; x.path = "C:\\Windows\\System32\\curl.exe"; engine.cfg.rules = {a, b, x}; engine.cfg.allowedOut = {"c:\\windows\\explorer.exe"}; engine.cfg.learned = false; } // Beispiele fürs Bild
#endif
    engine.start(app.applicationDirPath() + "/data");
#ifdef NM_DEV
    if (args.isSet(shot)) { for (int i = 0; i < 3; ++i) QTimer::singleShot(5500 + i * 700, &w, [&, i] { for (auto *t : app.topLevelWidgets()) if (qobject_cast<TrafficWidget *>(t)) t->grab().save(args.value(shot) + "w" + QString::number(i) + ".png"); });
        QTimer::singleShot(8000, &w, [&] { emit engine.permissionWanted({"C:\\Windows\\System32\\curl.exe", false, "140.82.121.4", 443}); }); QTimer::singleShot(8600, &w, [&] { for (auto *t : app.topLevelWidgets()) if (qobject_cast<QDialog *>(t)) { t->grab().save(args.value(shot) + "q.png"); t->close(); } }); }
    if (args.isSet(shot)) QTimer::singleShot(9000, &w, [&] { engine.windowsProxy = [] { return QJsonObject(); }; /* das Skript des installierten NetMonitor */ for (const auto &f : engine.table().flows()) { const auto e = cpath::Endpoint::of(*f); if (!e.hasPid || e.proc.exe.startsWith("NetMonitor", Qt::CaseInsensitive) || cpath::judge(e, engine.paths.route(e.key.rip, e.key.lip), engine.pathFacts(e)).measure != cpath::Verdict::Auto) continue; if (auto *v = w.showConnectionPath(f->id)) QTimer::singleShot(5500, v, [&, v] { v->grab().save(args.value(shot) + "path.png"); v->close(); }); break; } }); // echte Verbindung, echte Messung
    if (args.isSet(shot)) { int at = 9000, n = 0; const auto snap = [&](int wait, std::function<void()> go) { QTimer::singleShot(at, Qt::PreciseTimer, &w, go); at += wait; QTimer::singleShot(at, Qt::PreciseTimer, &w, [&, n] { w.grab().save(args.value(shot) + QString::number(n) + ".png"); }); ++n; at += 50; };
        snap(300, [&] { w.showPage(0); }); snap(400, [&] { w.showPage(1); }); snap(400, [&] { w.showPage(2); }); snap(5000, [&] { w.showPage(3); }); snap(500, [&] { w.adapterPage()->showTab(1); }); snap(500, [&] { w.adapterPage()->showTab(2); w.linePage()->demo(); });
        snap(900, [&] { w.showPage(4); }); snap(300, [&] { w.linePage()->showTab(1); }); snap(4600, [&] {}); snap(1500, [&] { w.linePage()->showTab(2); }); snap(1500, [&] { w.linePage()->showTab(5); }); snap(3500, [&] { w.linePage()->showTab(3); w.diagPage()->demo(); }); snap(800, [&] { w.showPage(5); }); snap(300, [&] { w.diagPage()->showTab(1); }); snap(1500, [&] { w.diagPage()->showTab(6); }); snap(300, [&] { w.diagPage()->showTab(2); }); snap(900, [&] { w.diagPage()->showTab(3); }); snap(3000, [&] { w.diagPage()->showTab(4); }); snap(300, [&] { w.diagPage()->showTab(5); }); snap(700, [&] { w.showPage(4); w.linePage()->showTab(4); }); snap(400, [&] { w.showPage(6); }); snap(400, [&] { w.showPage(3); w.adapterPage()->openDevices(0); }); snap(400, [&] { w.showPage(4); w.linePage()->showTab(6); }); snap(9000, [&] { w.linePage()->showTab(7); QTimer::singleShot(1500, &w, [&] { if (auto *b = w.linePage()->findChild<QPushButton *>("boxLogin")) b->click(); }); QTimer::singleShot(6500, &w, [&] { for (auto *t : app.topLevelWidgets()) if (auto *d = qobject_cast<QDialog *>(t); d && d->isVisible()) { d->grab().save(args.value(shot) + "box.png"); d->close(); } }); QTimer::singleShot(1900, &w, [&] { for (auto *t : app.topLevelWidgets()) if (auto *b = t->isVisible() && qobject_cast<QDialog *>(t) ? t->findChild<QPushButton *>("boxTest") : nullptr) b->click(); }); }); snap(1500, [&] { w.showPage(1); w.showFirewallTab(1); }); snap(500, [&] { w.showFirewallTab(2); }); snap(1200, [&] { w.showPage(5); w.diagPage()->showTab(7); }); snap(1500, [&] { w.diagPage()->showTab(8); }); QTimer::singleShot(at + 300, Qt::PreciseTimer, &w, [&] { w.quit(); }); }
#endif
    const int rc = app.exec();
    if (w.restart) { server.close(); QProcess::startDetached(app.applicationFilePath(), {}); } // Engine ist hier schon heruntergefahren
    return rc;
}
