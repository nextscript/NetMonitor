#include "mainwindow.h"
#include "stabilitypage.h"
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
        if (args.isSet(focus)) { // nur Stabilitätstest, Lastspitzen und DNS-Cache in einer bestimmten Fenstergröße
            const auto wh = args.value(focus).split('x'); w.resize(wh[0].toInt(), wh.value(1).toInt()); const auto grab = [&w, dir](const QString &n) { w.grab().save(dir + n + ".png"); }; const auto scroll = [&w](bool end) { for (auto *b : w.findChildren<QScrollBar *>()) if (b->isVisible() && b->orientation() == Qt::Vertical && b->maximum() > 0) b->setValue(end ? b->maximum() : 0); }; int t = 4500; const auto step = [&](int wait, std::function<void()> go) { QTimer::singleShot(t, Qt::PreciseTimer, &w, go); t += wait; };
            step(1500, [&] { w.showPage(4); w.linePage()->showTab(7); }); step(100, [=, &w] { grab("box"); if (auto *b = w.findChild<QPushButton *>("boxDetail")) b->click(); scroll(true); }); step(300, [=] { grab("boxd"); });
            step(1500, [&] { for (auto *x : w.findChildren<StabilityPage *>()) x->setProperty("more", true); w.linePage()->demo(); w.showPage(4); w.linePage()->showTab(5); }); step(300, [=] { grab("a"); scroll(true); }); step(300, [=] { grab("b"); }); step(1500, [&] { w.diagPage()->demo(false); w.showPage(5); w.diagPage()->showTab(7); }); step(100, [=] { grab("c"); scroll(true); }); step(300, [=] { grab("d"); }); for (int i : {8, 9}) { step(900, [&w, i] { w.diagPage()->showTab(i); }); step(100, [=] { grab(QString("t%1").arg(i)); }); } QTimer::singleShot(t + 100, &app, [&] { w.prepareQuit(); std::_Exit(0); }); return app.exec(); }
        const auto page = [&](int wait, const QString &name, std::function<void()> go, int height) { QTimer::singleShot(at, Qt::PreciseTimer, &w, go); at += wait; QTimer::singleShot(at, Qt::PreciseTimer, &w, [&w, dir, name, height] { w.grab(QRect(0, 57, w.width(), height)).save(dir + name); }); at += 60; };
        QTimer::singleShot(4500, &w, [&] { w.findChild<NetView *>()->grab().save(dir + "netz.png"); for (auto *t : app.topLevelWidgets()) if (qobject_cast<TrafficWidget *>(t)) t->grab().save(dir + "widget.png"); emit engine.permissionWanted({"C:\\Windows\\System32\\curl.exe", false, "140.82.121.4", 443}); }); QTimer::singleShot(5000, &w, [&] { for (auto *t : app.topLevelWidgets()) if (qobject_cast<QDialog *>(t)) { t->grab().save(dir + "nachfrage.png"); t->close(); } });
        at = 5200; page(1300, "leitung.png", [&] { w.linePage()->demo(); w.showPage(4); w.linePage()->showTab(0); }, 560); QTimer::singleShot(at, Qt::PreciseTimer, &w, [&] { w.linePage()->showTab(4); }); at += 2200; QTimer::singleShot(at, Qt::PreciseTimer, &w, [&] { w.linePage()->findChild<QWidget *>("shapeView")->parentWidget()->grab().save(dir + "bandbreite.png"); }); at += 60;
        page(2500, "stabilitaet.png", [&] { w.linePage()->showTab(5); }, 843); page(1800, "wlan.png", [&] { w.diagPage()->demo(false); w.showPage(5); w.diagPage()->showTab(3); }, 560); page(2600, "dnstest.png", [&] { w.diagPage()->showTab(6); }, 843); QTimer::singleShot(at + 100, &app, [&] { w.prepareQuit(); std::_Exit(0); }); return app.exec();
    }
#endif
    // Nur einmal starten; ein zweiter Start holt das vorhandene Fenster nach vorn.
    const QString pipe = app.applicationName() + "-" + qEnvironmentVariable("USERNAME");
    { QLocalSocket s; s.connectToServer(pipe); if (s.waitForConnected(300)) { s.write("show"); s.waitForBytesWritten(500); return 0; } }
    QLocalServer server; server.setSocketOptions(QLocalServer::UserAccessOption); server.listen(pipe);

    Engine engine; engine.cfg.load(); lang::install(args.isSet(language) ? args.value(language) : engine.cfg.language, lang::folder()); MainWindow w(&engine);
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
    if (args.isSet(shot)) { int at = 9000, n = 0; const auto snap = [&](int wait, std::function<void()> go) { QTimer::singleShot(at, Qt::PreciseTimer, &w, go); at += wait; QTimer::singleShot(at, Qt::PreciseTimer, &w, [&, n] { w.grab().save(args.value(shot) + QString::number(n) + ".png"); }); ++n; at += 50; };
        snap(300, [&] { w.showPage(0); }); snap(400, [&] { w.showPage(1); }); snap(400, [&] { w.showPage(2); }); snap(5000, [&] { w.showPage(3); }); snap(500, [&] { w.adapterPage()->showTab(1); }); snap(500, [&] { w.adapterPage()->showTab(2); w.linePage()->demo(); });
        snap(900, [&] { w.showPage(4); }); snap(300, [&] { w.linePage()->showTab(1); }); snap(4600, [&] {}); snap(1500, [&] { w.linePage()->showTab(2); }); snap(1500, [&] { w.linePage()->showTab(5); }); snap(3500, [&] { w.linePage()->showTab(3); w.diagPage()->demo(); }); snap(800, [&] { w.showPage(5); }); snap(300, [&] { w.diagPage()->showTab(1); }); snap(1500, [&] { w.diagPage()->showTab(6); }); snap(300, [&] { w.diagPage()->showTab(2); }); snap(900, [&] { w.diagPage()->showTab(3); }); snap(3000, [&] { w.diagPage()->showTab(4); }); snap(300, [&] { w.diagPage()->showTab(5); }); snap(700, [&] { w.showPage(4); w.linePage()->showTab(4); }); snap(400, [&] { w.showPage(6); }); snap(400, [&] { w.showPage(3); w.adapterPage()->openDevices(0); }); snap(400, [&] { w.showPage(4); w.linePage()->showTab(6); }); snap(9000, [&] { w.linePage()->showTab(7); QTimer::singleShot(1500, &w, [&] { if (auto *b = w.linePage()->findChild<QPushButton *>("boxLogin")) b->click(); }); QTimer::singleShot(6500, &w, [&] { for (auto *t : app.topLevelWidgets()) if (auto *d = qobject_cast<QDialog *>(t); d && d->isVisible()) { d->grab().save(args.value(shot) + "box.png"); d->close(); } }); QTimer::singleShot(1900, &w, [&] { for (auto *t : app.topLevelWidgets()) if (auto *b = t->isVisible() && qobject_cast<QDialog *>(t) ? t->findChild<QPushButton *>("boxTest") : nullptr) b->click(); }); }); snap(1500, [&] { w.showPage(1); w.showFirewallTab(1); }); snap(500, [&] { w.showFirewallTab(2); }); snap(1200, [&] { w.showPage(5); w.diagPage()->showTab(7); }); snap(600, [&] { w.diagPage()->showTab(8); }); snap(1500, [&] { w.diagPage()->showTab(9); }); QTimer::singleShot(at + 300, Qt::PreciseTimer, &w, [&] { w.quit(); }); }
#endif
    const int rc = app.exec();
    if (w.restart) { server.close(); QProcess::startDetached(app.applicationFilePath(), {}); } // Engine ist hier schon heruntergefahren
    return rc;
}
