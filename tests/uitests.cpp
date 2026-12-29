#include "mainwindow.h"
#include "threatpage.h"
#include "lang.h"
#include <QtTest>
#include <QtWidgets>

using namespace cpath;
/** Verbindungspfad im echten Hauptfenster: erfundener Verkehr, erfundene Route und Antworten, kein Paket ins Netz. */
class UiTests : public QObject {
    Q_OBJECT
    std::unique_ptr<Engine> e; std::unique_ptr<MainWindow> w; std::atomic<int> probes{0}, names{0}; QMutex lock; QStringList asked; std::atomic<bool> slow{false};
    FlowPtr flow(const QString &ip) const { for (const auto &f : e->table().flows()) if (f->key.rip.str() == ip) return f; return nullptr; }
    static QPushButton *button(QWidget *p, const QString &t) { for (auto *b : p->findChildren<QPushButton *>()) if (b->text() == t) return b; return nullptr; }
    static std::vector<PathView *> views(QWidget *p) { std::vector<PathView *> v; for (auto *x : p->findChildren<PathView *>()) v.push_back(x); return v; }
    void closeAll() { for (auto *v : views(w.get())) v->close(); QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete); QTRY_COMPARE(e->paths.active(), 0); }
private slots:
    void initTestCase()
    {
        QStandardPaths::setTestModeEnabled(true); e = std::make_unique<Engine>(); e->cfg.ask = false; e->cfg.learned = true; e->cfg.widget = false; w = std::make_unique<MainWindow>(e.get()); w->resize(1300, 850); w->show(); e->demo("gibtsnicht");
        const auto real = e->paths.probe; e->paths.gap = 40; e->paths.probe = [this, real](const diag::Ask &a, int max, int t, const std::atomic<bool> *stop) { ++probes; { QMutexLocker l(&lock); asked << a.ip; } if (slow) { for (int i = 0; i < 100 && !*stop; ++i) QThread::msleep(10); return std::vector<diag::Reply>(size_t(max)); } return real(a, max, t, stop); };
        e->paths.reverse = [this](const QString &) { ++names; return QString("router.example"); }; QTRY_VERIFY_WITH_TIMEOUT(!w->findChild<NetView *>()->findChildren<QObject *>().isEmpty() || flow("142.250.185.78"), 5000); QTest::qWait(1300);
    }
    void cleanupTestCase() { closeAll(); w->prepareQuit(); w.reset(); e.reset(); }
    void cleanup() { slow = false; closeAll(); e->cfg.rules.clear(); e->cfg.proxies.clear(); probes = 0; names = 0; asked.clear(); e->paths.invalidate(); }

    void threatTab() // Seite mit Beispieldaten: Aufbau, Schalter, Details, leere Liste
    {
        w->showPage(1); QStringList tabs; for (auto *b : w->findChildren<QPushButton *>()) if (b->property("tab").toBool()) tabs << b->text(); QCOMPARE(tabs, (QStringList{"Regeln", "Länder und Betreiber", "Privatsphäre", "Bedrohungsschutz"})); w->showFirewallTab(3); auto *p = w->findChild<ThreatPage *>(); QVERIFY(p && p->isVisible());
        const auto has = [](QWidget *q, const QString &t) { for (auto *l : q->findChildren<QLabel *>()) if (l->isVisible() && l->text().contains(t)) return true; return false; }; QVERIFY(has(p, "Beispieldaten") && has(p, "Aktiv.") && has(p, "Spamhaus DROP IPv4") && has(p, "heute um 18:30") == (e->threats.feed(0).confirmed > QDateTime(QDate::currentDate(), QTime(0, 0)).toMSecsSinceEpoch()));
        auto *t = p->findChild<QTableWidget *>(); QCOMPARE(t->rowCount(), 4); QCOMPARE(t->item(0, 1)->text(), "updater.exe"); QCOMPARE(t->item(0, 4)->text(), "Blockiert"); QCOMPARE(t->item(0, 4)->foreground().color(), QColor("#ff7a6b")); QVERIFY(t->item(1, 3)->text().contains("Eingehend"));
        t->selectRow(2); p->fill(); QCOMPARE(t->currentRow(), 2); emit t->cellDoubleClicked(2, 0); auto *d = p->findChild<QDialog *>(); QVERIFY(d && has(d, "192.0.2.0/24") && has(d, "Die Gegenstelle liegt in einem gelisteten IP-Bereich.") && !has(d, "Malware")); button(d, "IP kopieren")->click(); QCOMPARE(QGuiApplication::clipboard()->text(), "192.0.2.86");
        QString scope; QTimer::singleShot(100, this, [&] { for (auto *x : qApp->topLevelWidgets()) if (x->objectName() == "threatAdd") { auto *ip = x->findChild<QLineEdit *>(); const auto ok = [x] { return x->findChild<QDialogButtonBox *>()->button(QDialogButtonBox::Save); }; scope = ip->text(); ip->setText("0.0.0.0/0"); if (ok()->isEnabled()) scope = "zu groß erlaubt"; ip->setText(scope); ok()->click(); } }); button(d, "Ausnahme hinzufügen …")->click(); QCOMPARE(scope, "192.0.2.86"); QCOMPARE(e->cfg.threat.exceptions.size(), size_t(1)); QCOMPARE(e->cfg.threat.exceptions[0].net, "192.0.2.86"); QCOMPARE(e->cfg.threat.exceptions[0].dir, int(threat::Out));
        QCheckBox *in = nullptr, *out = nullptr; for (auto *c : p->findChildren<QCheckBox *>()) (c->text() == "Eingehend" ? in : out) = c; in->click(); QVERIFY(!e->cfg.threat.in && e->cfg.threat.out); out->click(); QVERIFY(out->isChecked() && e->cfg.threat.out); in->click(); QVERIFY(e->cfg.threat.in); // mindestens eine Richtung bleibt
        button(p, "Nur protokollieren")->click(); QVERIFY(!e->cfg.threat.block && has(p, "Protokolliert.") && has(p, "nichts sperren")); auto *sw = p->findChild<Switch *>(); sw->setFocus(); QTest::keyClick(sw, Qt::Key_Space); QVERIFY(!e->cfg.threat.on && has(p, "Aus. ") && !button(p, "Blockieren")->isEnabled() && !button(p, "Aktualisieren")->isEnabled()); sw->click(); button(p, "Blockieren")->click(); QVERIFY(e->cfg.threat.block);
        const auto old = p->size(); auto *cards = [&] { for (auto *l : p->findChildren<QBoxLayout *>()) if (l->count() == 2 && l->itemAt(0)->widget() && l->itemAt(0)->widget()->objectName() == "card") return l; return static_cast<QBoxLayout *>(nullptr); }(); QVERIFY(cards); QCOMPARE(cards->direction(), QBoxLayout::LeftToRight); p->resize(700, 800); QCOMPARE(cards->direction(), QBoxLayout::TopToBottom); p->resize(old);
        button(p, "Treffer leeren")->click(); QCOMPARE(t->rowCount(), 0); for (auto *b : p->findChildren<QPushButton *>()) if (b->text().startsWith("Details")) QVERIFY(!b->isEnabled()); w->showFirewallTab(0); w->showPage(0);
    }
    void threatFirstTime() // echte Seite ohne Beispieldaten, nachgemachter Server
    {
        QTemporaryDir dir; Engine x; int asked = 0; auto &g = x.threats; std::vector<threat::Plan> sets; g.start(dir.path()); g.install = [&](const threat::Plan &p) { sets.push_back(p); return QString(); }; g.fetch = [&](const threat::Request &q, auto done) { ++asked; threat::Reply r; r.code = 200; r.data = QByteArray(q.url == threat::address(1) ? "{\"cidr\":\"2a0e:1::/32\"}" : "{\"cidr\":\"45.10.0.0/16\"}") + "\n{\"type\":\"metadata\",\"timestamp\":1799990000,\"records\":1}\n"; done(r); };
        ThreatPage p(&x); p.resize(1200, 800); p.show(); const auto has = [&](const QString &t) { for (auto *l : p.findChildren<QLabel *>()) if (l->isVisible() && l->text().contains(t)) return true; return false; }; QVERIFY(has("Aus. ") && !has("Beispieldaten") && has("Noch nie") && has("Keine gültigen Daten")); QTest::qWait(200); QCOMPARE(asked, 0);
        p.findChild<Switch *>()->click(); QVERIFY(x.cfg.threat.on && !x.cfg.threat.block && x.cfg.threat.in && x.cfg.threat.out); QTRY_VERIFY(has("Protokolliert. 2 Bereiche")); QCOMPARE(asked, 2); QVERIFY(sets.empty()); button(&p, "Blockieren")->click(); QTRY_VERIFY(has("Aktiv. 2 Bereiche gesperrt.")); QCOMPARE(sets.size(), size_t(1)); QSignalSpy said(&p, &ThreatPage::message); button(&p, "Aktualisieren")->click(); QCOMPARE(said.size(), 1); QCOMPARE(asked, 2);
        g.install = [](const threat::Plan &) { return QString("WFP sagt nein"); }; p.findChild<Switch *>()->click(); QTRY_VERIFY(has("Die Filter ließen sich nicht entfernen") && has("WFP sagt nein")); QVERIFY(!has("Aus. "));
    }
    void nothingWithoutAsking() { probes = 0; for (auto *t : w->findChildren<QTableView *>()) if (t->isVisible()) t->verticalScrollBar()->setValue(5); auto *net = w->findChild<NetView *>(); emit net->flowPicked(flow("142.250.185.78")->id); QTest::qWait(1500); QCOMPARE(int(probes), 0); QVERIFY(views(w.get()).empty()); }
    void sameFlowFromTableAndGraph()
    {
        const auto f = flow("142.250.185.78"); QVERIFY(f); auto *net = w->findChild<NetView *>(); emit net->flowPicked(f->id); auto *b = button(w.get(), "Verbindungspfad anzeigen"); QVERIFY(b); b->click(); QCOMPARE(views(w.get()).size(), size_t(1)); auto *a = views(w.get())[0]; QCOMPARE(a->flow(), f->id); QCOMPARE(a->endpoint().key, f->key);
        for (auto *t : w->findChildren<QTableView *>()) if (auto *m = t->model(); m && m->columnCount() == FlowModel::ColCount) for (int r = 0; r < m->rowCount(); ++r) if (m->index(r, 0).data(FlowIdRole).toULongLong() == f->id) emit t->clicked(m->index(r, 0));
        b->click(); QCOMPARE(views(w.get()).size(), size_t(1)); QCOMPARE(views(w.get())[0], a); // dasselbe Fenster, dieselben Ports
        QTRY_COMPARE(a->state().phase, State::Done); QVERIFY(a->state().trace.reached); QCOMPARE(int(probes), 3); QCOMPARE(int(names), 0); QCOMPARE(a->chain()->rows().back().node.confirmed, true);
    }
    void severalConnectionsAsk()
    {
        const auto a = flow("142.250.185.78"), b = flow("140.82.121.3"); auto *net = w->findChild<NetView *>(); emit net->groupPicked({a->id, b->id}); auto *d = w->findChild<FlowChooser *>(); QVERIFY(d); QCOMPARE(int(probes), 0); QVERIFY(views(w.get()).empty()); auto *t = d->findChild<QTableWidget *>(); QCOMPARE(t->rowCount(), 2); QCOMPARE(t->columnCount(), 6);
        for (int r = 0; r < 2; ++r) if (t->item(r, 0)->data(Qt::UserRole).toULongLong() == b->id) t->selectRow(r); button(d, "Auswählen")->click(); button(w.get(), "Verbindungspfad anzeigen")->click(); QCOMPARE(views(w.get()).size(), size_t(1)); QCOMPARE(views(w.get())[0]->flow(), b->id);
    }
    void graphCarriesEveryFlow()
    {
        NetView n; n.resize(700, 300); std::vector<FlowPtr> l; const auto mk = [&](quint64 id, int proto, quint32 pid, const char *ip) { auto f = std::make_shared<Flow>(); f->id = id; f->key = {quint8(proto), Ip::parse("192.168.1.20"), quint16(5000 + id), Ip::parse(ip), 443}; f->proc.exe = "a.exe"; f->proc.pid = pid; f->hasPid = true; f->rd = 100; f->last = QDateTime::currentMSecsSinceEpoch(); l.push_back(f); };
        mk(1, 6, 10, "9.9.9.9"); mk(2, 17, 10, "9.9.9.9"); mk(3, 6, 11, "9.9.9.9"); n.setFlows(l, 0, 0); QSignalSpy one(&n, &NetView::flowPicked), many(&n, &NetView::groupPicked); std::vector<quint64> got; connect(&n, &NetView::groupPicked, this, [&](const std::vector<quint64> &x) { got = x; }); n.show(); n.setFlows(l, 0, 0);
        const auto sweep = [&] { for (int y = 20; y < n.height() && got.empty() && one.isEmpty(); y += 8) for (int x = 10; x < n.width() && got.empty() && one.isEmpty(); x += 10) QTest::mouseClick(&n, Qt::LeftButton, {}, {x, y}); }; QTest::qWait(900); sweep(); QCOMPARE(one.size(), 0); std::sort(got.begin(), got.end()); QCOMPARE(got, (std::vector<quint64>{1, 2, 3}));
        for (int i = 0; i < 40; ++i) mk(quint64(10 + i), 6, 12, qPrintable(QString("8.8.4.%1").arg(i + 1))); n.setFlows(l, 0, 0); QTest::qWait(900); QSet<quint64> all; const auto c = connect(&n, &NetView::menuWanted, this, [&](const QString &, quint64, const QPoint &, const std::vector<quint64> &x) { all += QSet<quint64>(x.begin(), x.end()); });
        for (int y = 4; y < n.height(); y += 5) for (int x = 10; x < n.width(); x += 10) QTest::mouseClick(&n, Qt::RightButton, {}, {x, y}); disconnect(c); QCOMPARE(all.size(), qsizetype(l.size())); // auch hinter "weitere" geht keine verloren
    }
    void protectedTargets()
    {
        const auto f = flow("140.82.121.3"); FwRule r; r.ip = "140.82.121.3"; e->cfg.rules = {r}; auto *v = w->showConnectionPath(f->id); QVERIFY(v); QCOMPARE(v->verdict().measure, Verdict::No); QTest::qWait(300); QCOMPARE(int(probes), 0); QVERIFY(!button(v, "Jetzt messen")->isEnabled()); closeAll(); e->cfg.rules.clear();
        ProxyDef p; p.name = "Firma"; p.host = "104.18.32.10"; p.port = 443; e->cfg.proxies = {p}; v = w->showConnectionPath(flow("104.18.32.10")->id); QCOMPARE(v->verdict().transport, Transport::Proxy); QTest::qWait(300); QCOMPARE(int(probes), 0); QCOMPARE(v->chain()->rows().back().node.kind, Node::Origin); v->findChild<QCheckBox *>()->setChecked(true); QTest::qWait(100); QCOMPARE(int(names), 0);
        closeAll(); const auto was = e->windowsProxy; e->windowsProxy = [] { return QJsonObject{{"flags", 5}, {"pac", "http://proxy.example/a.pac"}}; }; v = w->showConnectionPath(flow("185.15.59.224")->id); QCOMPARE(v->verdict().transport, Transport::Unclear); QCOMPARE(v->verdict().measure, Verdict::No); closeAll();
        e->windowsProxy = [] { return QJsonObject{{"flags", 3}, {"server", "http=185.15.59.224:443"}}; }; v = w->showConnectionPath(flow("185.15.59.224")->id); QCOMPARE(v->verdict().transport, Transport::Proxy); closeAll(); e->windowsProxy = was; QCOMPARE(int(probes), 0); v = w->showConnectionPath(flow("104.18.32.10")->id);
        auto *go = button(v, "Weg zum Proxy messen"); QVERIFY(go && go->isEnabled()); go->click(); QTRY_COMPARE(v->state().phase, State::Done); QCOMPARE(QSet<QString>(asked.begin(), asked.end()), QSet<QString>{"104.18.32.10"}); QCOMPARE(int(names), 0);
        closeAll(); probes = 0; v = w->showConnectionPath(flow("192.168.1.40")->id); QTest::qWait(200); QCOMPARE(int(probes), 0); QCOMPARE(v->verdict().measure, Verdict::No);
    }
    void silentTargetStaysOpen()
    {
        auto *v = w->showConnectionPath(flow("34.107.221.82")->id); QTRY_COMPARE(v->state().phase, State::Done); const auto &n = v->chain()->rows().back(); QVERIFY(!n.node.confirmed && n.node.dashed); QCOMPARE(n.sub, "Ziel durch Messung nicht bestätigt"); QVERIFY(!v->endpoint().closed); bool open = false; for (auto *l : v->findChildren<QLabel *>()) open |= l->text() == "● Offen"; QVERIFY(open);
        auto *c = v->findChild<QCheckBox *>(); QVERIFY(c->isEnabled() && !c->isChecked()); QCOMPARE(int(names), 0); c->setChecked(true); QTRY_VERIFY(names > 0);
    }
    void endedKeepsLastState()
    {
        const auto f = flow("23.52.40.10"); QVERIFY(f); auto *v = new PathView(e.get(), Endpoint::of(*f), [](quint64) { return FlowPtr(); }, w.get()); v->show(); QVERIFY(v->endpoint().closed); QCOMPARE(v->endpoint().key, f->key); QTest::qWait(200); QCOMPARE(int(probes), 0); QCOMPARE(v->verdict().measure, Verdict::Ask);
    }
    void closingStopsAndCacheHelps()
    {
        slow = true; auto *v = w->showConnectionPath(flow("142.250.185.68")->id); QTRY_COMPARE(e->paths.active(), 1); v->close(); QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete); QTRY_COMPARE(e->paths.active(), 0); const int n = probes; QTest::qWait(300); QCOMPARE(int(probes), n); slow = false;
        const auto id = flow("142.250.185.78")->id; v = w->showConnectionPath(id); QTRY_COMPARE(v->state().phase, State::Done); QVERIFY(!v->state().cached); closeAll(); const int m = probes; v = w->showConnectionPath(id); QCOMPARE(v->state().phase, State::Done); QVERIFY(v->state().cached); QCOMPARE(int(probes), m); button(v, "Erneut messen")->click(); QTRY_VERIFY(probes > m);
        for (int i = 0; i < 25; ++i) { w->showConnectionPath(flow(i % 2 ? "142.250.185.68" : "185.15.59.224")->id); if (i % 3 == 0) QTest::qWait(5); closeAll(); } QCOMPARE(e->paths.active(), 0); QCOMPARE(e->paths.waiting(), 0);
    }
    void routeChangeMarksOutdated()
    {
        const auto old = e->paths.route; auto *v = w->showConnectionPath(flow("185.15.59.224")->id); QTRY_COMPARE(v->state().phase, State::Done); QVERIFY(!v->outdated()); const int n = probes; e->paths.route = [old](const Ip &t, const Ip &s) { auto r = old(t, s); r.next = Ip::parse("192.168.1.2"); return r; }; v->refresh(); QVERIFY(v->outdated()); QTest::qWait(200); QCOMPARE(int(probes), n); e->paths.route = old;
    }
    void diagnosisKeepsPriority()
    {
        auto *d = w->diagPage(); w->showPage(5); d->showTab(2); QLineEdit *to = nullptr; for (auto *x : d->findChildren<QLineEdit *>()) if (x->text() == "1.1.1.1") to = x; QVERIFY(to); to->setText("127.0.0.1"); auto *once = button(d, "Traceroute"), *mtr = button(d, "Langzeitanalyse (MTR)"); QVERIFY(once && mtr);
        once->click(); QTRY_COMPARE(int(diag::Running::count), 1); QTRY_COMPARE_WITH_TIMEOUT(once->text(), "Traceroute", 8000); QTRY_COMPARE(int(diag::Running::count), 0); mtr->click(); QTRY_COMPARE(int(diag::Running::count), 1); // eigener PC, kein Ziel im Netz
        auto *v = w->showConnectionPath(flow("142.250.185.78")->id); QTest::qWait(500); QCOMPARE(int(probes), 0); QVERIFY(v->state().hold); QCOMPARE(v->state().phase, State::Waiting); QCOMPARE(mtr->text(), "Anhalten"); mtr->click(); QTRY_COMPARE_WITH_TIMEOUT(v->state().phase, State::Done, 8000); QCOMPARE(int(probes), 3); w->showPage(0);
    }
    void narrowAndWide()
    {
        auto *v = w->showConnectionPath(flow("142.250.185.78")->id); QTRY_COMPARE(v->state().phase, State::Done); auto *s = v->findChild<QSplitter *>(); QCOMPARE(s->orientation(), Qt::Horizontal); v->resize(420, 600); QTRY_COMPARE(s->orientation(), Qt::Vertical); QVERIFY(v->width() <= 520); v->chain()->setFocus(); v->chain()->select(0); QTest::keyClick(v->chain(), Qt::Key_Down); QCOMPARE(v->chain()->selected(), 1);
    }
};
QTEST_MAIN(UiTests)
#include "uitests.moc"
