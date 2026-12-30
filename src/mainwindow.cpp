#include "mainwindow.h"
#include "keep.h"
#include "askdialog.h"
#include "fwpages.h"
#include "threatpage.h"
#include "dnspage.h"
#include "lang.h"
#include "rulestore.h"
#include "migrate.h"
#include "store.h"
#include "winsys.h"
#include <QtWidgets>
#define NOMINMAX
#include <windows.h>
#include <dwmapi.h>

static const char *kStyle = R"(
* { font-family: "Segoe UI Variable Text","Segoe UI"; font-size: 13px; color: #e6eef2; }
QMainWindow, QDialog, QMessageBox, #page { background: #0a1015; }
#header { background: #0a1015; border-bottom: 1px solid #20303c; } #title { font-size: 17px; font-weight: 600; }
#mute, #mute * { color: #8ba0ad; } #h2 { font-size: 18px; font-weight: 600; } #big { font-size: 15px; font-weight: 600; } #down { color: #54e0c0; font-size: 11px; } #up { color: #ffb163; font-size: 11px; }
QPushButton { background: #182530; border: 1px solid #263a47; border-radius: 8px; padding: 6px 14px; } QPushButton:hover { border-color: #47667a; } QPushButton:pressed { background: #0f1920; } QPushButton:disabled { color: #566a76; } QPushButton:focus { border-color: #54e0c0; }
QPushButton[nav="true"] { background: transparent; border: 0; padding: 7px 13px; color: #8ba0ad; } QPushButton[nav="true"][tight="true"] { padding: 7px 6px; } QPushButton[nav="true"]:hover { color: #e6eef2; } QPushButton[nav="true"]:checked { background: #182530; color: #e6eef2; }
QPushButton[tab="true"] { background: transparent; border: 0; border-bottom: 3px solid transparent; border-radius: 0; padding: 8px 12px 7px 12px; color: #8ba0ad; } QPushButton[tab="true"]:hover { color: #e6eef2; } QPushButton[tab="true"]:checked { color: #e6eef2; font-weight: 600; border-bottom-color: #54e0c0; } QPushButton[tab="true"]:focus { color: #54e0c0; }
QPushButton[chip="true"] { background: transparent; border: 1px solid transparent; border-radius: 13px; padding: 4px 11px; color: #8ba0ad; } QPushButton[chip="true"]:checked { background: #182530; color: #e6eef2; border-color: #263a47; }
#panic { border-color: #7a3049; color: #ff8fb0; } #panic:checked { background: #ff6190; color: #1f060e; border-color: #ff6190; font-weight: 600; } #primary { background: #54e0c0; color: #06201a; border-color: #54e0c0; font-weight: 600; } #primary:disabled { background: #13201f; color: #4f6b68; border-color: #20303c; }
QLineEdit, QComboBox, QSpinBox { background: #101920; border: 1px solid #263a47; border-radius: 8px; padding: 6px 10px; selection-background-color: #2b6b5e; } QLineEdit:focus, QComboBox:focus, QSpinBox:focus { border-color: #54e0c0; }
QComboBox::drop-down { border: 0; width: 26px; } QComboBox::down-arrow { image: url(:/arrow.png); width: 10px; height: 10px; } QHeaderView::down-arrow { image: url(:/arrow.png); width: 9px; height: 7px; subcontrol-position: top center; } QHeaderView::up-arrow { image: url(:/arrowup.png); width: 9px; height: 7px; subcontrol-position: top center; } QComboBox QAbstractItemView { background: #101920; border: 1px solid #263a47; selection-background-color: #182530; outline: 0; }
QTableView, QTableWidget, QListView { background: #0a1015; border: 0; outline: 0; gridline-color: transparent; selection-background-color: #182530; selection-color: #e6eef2; alternate-background-color: #0d151b; }
QTableView::item { padding: 0 8px; border: 0; } QTableView::item:selected { background: #182530; } QHeaderView { background: #0a1015; } QHeaderView::section { background: #0a1015; color: #8ba0ad; border: 0; border-bottom: 1px solid #20303c; padding: 5px 8px; } QTableCornerButton::section { background: #0a1015; border: 0; }
QScrollBar:vertical { background: transparent; width: 10px; } QScrollBar:horizontal { background: transparent; height: 10px; } QScrollBar::handle { background: #263946; border-radius: 4px; margin: 2px; min-height: 26px; min-width: 26px; } QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; } QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }
QSplitter::handle { background: #20303c; } QMenu { background: #101920; border: 1px solid #263a47; padding: 5px; } QMenu::item { padding: 6px 24px 6px 12px; border-radius: 5px; } QMenu::item:selected { background: #1f3240; } QMenu::item:disabled { color: #566a76; } QMenu::separator { height: 1px; background: #20303c; margin: 5px; }
QToolTip { background: #182530; border: 1px solid #263a47; padding: 4px; } #detailBox { background: #101920; border-left: 1px solid #20303c; } #card { background: #101920; border: 1px solid #20303c; border-radius: 12px; } #note { background: #14303a; } #note[error="true"] { background: #4a1a2a; }
QCheckBox { spacing: 10px; } QCheckBox::indicator { width: 18px; height: 18px; border-radius: 5px; border: 1px solid #47667a; background: #0a1015; } QCheckBox::indicator:checked { background: #54e0c0; border-color: #54e0c0; image: url(:/check.png); } QCheckBox:focus { color: #54e0c0; } QCheckBox:disabled { color: #566a76; } QCheckBox::indicator:disabled { background: #14202a; border-color: #2b3d49; } QCheckBox::indicator:checked:disabled { background: #2b6b5e; border-color: #2b6b5e; } QRadioButton { spacing: 10px; } QRadioButton::indicator { width: 16px; height: 16px; border-radius: 9px; border: 1px solid #47667a; background: #0a1015; } QRadioButton::indicator:checked { border: 5px solid #54e0c0; width: 8px; height: 8px; } QRadioButton:focus { color: #54e0c0; } QRadioButton:disabled { color: #566a76; } QTableWidget::indicator { width: 16px; height: 16px; border-radius: 4px; border: 1px solid #47667a; background: #0a1015; } QTableWidget::indicator:checked { background: #54e0c0; border-color: #54e0c0; image: url(:/check.png); }
)";

static QLabel *label(const QString &t, const char *name = "", bool wrap = false) { auto *l = new QLabel(t); l->setObjectName(name); l->setWordWrap(wrap); l->setTextFormat(Qt::PlainText); return l; }
static QPushButton *button(const QString &t, auto fn) { auto *b = new QPushButton(t); b->setAutoDefault(false); QObject::connect(b, &QPushButton::clicked, b, fn); return b; }
static void setupTable(QTableView *t, std::initializer_list<int> widths, int stretch)
{
    t->verticalHeader()->hide(); t->verticalHeader()->setDefaultSectionSize(28); t->setShowGrid(false); t->setSelectionBehavior(QAbstractItemView::SelectRows); t->setSelectionMode(QAbstractItemView::SingleSelection); t->setEditTriggers(QAbstractItemView::NoEditTriggers); t->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel); t->setWordWrap(false); t->setAlternatingRowColors(true);
    t->horizontalHeader()->setHighlightSections(false); int i = 0; for (int w : widths) t->setColumnWidth(i++, w); t->horizontalHeader()->setSectionResizeMode(stretch, QHeaderView::Stretch); t->horizontalHeader()->setMinimumSectionSize(50);
}
class HintTable : public QTableWidget {
public:
    HintTable(int cols, const QString &hint) : QTableWidget(0, cols), m_hint(hint) {}
protected:
    void paintEvent(QPaintEvent *e) override { QTableWidget::paintEvent(e); if (rowCount()) return; QPainter p(viewport()); p.setPen(ui::Mute); p.drawText(viewport()->rect().adjusted(20, 0, -20, 0), Qt::AlignCenter | Qt::TextWordWrap, m_hint); }
private:
    QString m_hint;
};
static QTableWidget *listTable(const QStringList &head, std::initializer_list<int> widths, int stretch, const QString &hint) { auto *t = new HintTable(int(head.size()), hint); t->setHorizontalHeaderLabels(head); for (int i = 0; i < head.size(); ++i) t->horizontalHeaderItem(i)->setTextAlignment(Qt::AlignLeft | Qt::AlignVCenter); setupTable(t, widths, stretch); return t; }
static QString targetName(const QString &t) { return t == "direct" ? QObject::tr("Direkt") : t == "block" ? QObject::tr("Sperren") : t; }

void SpeedGraph::paintEvent(QPaintEvent *)
{
    QPainter p(this); p.setRenderHint(QPainter::Antialiasing); const double w = width(), m = height() / 2.; double top = 5000; for (auto &[d, u] : m_v) top = std::max({top, d, u});
    p.fillRect(QRectF(0, m, w, 1), ui::Line);
    for (int s : {-1, 1}) { QPainterPath a(QPointF(w, m)); double x = w; for (size_t i = 0; i < m_v.size(); ++i) { x = w - double(i) * w / 119; a.lineTo(x, m + s * std::sqrt((s < 0 ? m_v[i].first : m_v[i].second) / top) * (m - 2)); } a.lineTo(x, m); QColor c = s < 0 ? ui::Down : ui::Up; p.setPen(QPen(c, 1.3)); c.setAlpha(60); p.setBrush(c); p.drawPath(a); }
}

MainWindow::MainWindow(Engine *e) : m_e(e)
{
    qApp->setStyleSheet(kStyle); setWindowTitle("NetMonitor"); setWindowIcon(QIcon(":/icon.ico")); resize(1440, 900); setMinimumSize(1100, 700);
    const BOOL dark = TRUE; DwmSetWindowAttribute(HWND(winId()), 20, &dark, sizeof dark); const COLORREF cap = RGB(10, 16, 21); DwmSetWindowAttribute(HWND(winId()), 35, &cap, sizeof cap);
    auto *root = new QWidget; root->setObjectName("page"); auto *v = new QVBoxLayout(root); v->setContentsMargins(0, 0, 0, 0); v->setSpacing(0); setCentralWidget(root);
    v->addWidget(buildHeader());
    m_noteBar = new QFrame; m_noteBar->setObjectName("note"); m_noteBar->setAttribute(Qt::WA_StyledBackground); auto *n = new QHBoxLayout(m_noteBar); n->setContentsMargins(16, 6, 10, 6); n->addWidget(m_note = label({}, "", true), 1);
    n->addWidget(m_noteAct = button(tr("Sperren"), [this] { m_noteBar->hide(); if (m_noteUpdate) m_updater.install(); else block({m_newProc.path}, false); })); n->addWidget(button(tr("Schließen"), [this] { m_noteBar->hide(); })); m_noteBar->hide(); v->addWidget(m_noteBar);
    m_pages = new QStackedWidget; for (auto *p : {buildNet(), buildFirewall(), buildRouting(), static_cast<QWidget *>(m_adapterPage = new AdapterPage(m_e)), static_cast<QWidget *>(m_linePage = new LinePage(m_e)), static_cast<QWidget *>(m_diagPage = new DiagPage(m_e)), buildSettings(), static_cast<QWidget *>(m_dnsPage = new DnsPage(m_e))}) m_pages->addWidget(p); v->addWidget(m_pages, 1);
    connect(m_nav, &QButtonGroup::idClicked, this, &MainWindow::showPage);
    m_saveGeo.setSingleShot(true); connect(&m_saveGeo, &QTimer::timeout, this, [this] { if (isVisible() && !isMinimized()) { m_e->cfg.geometry = saveGeometry(); m_e->save(); } });
    m_widget = std::make_unique<TrafficWidget>(); m_widget->place({e->cfg.widgetX, e->cfg.widgetY}, e->cfg.widgetPlaced); connect(m_widget.get(), &TrafficWidget::openWanted, this, &MainWindow::reveal); connect(m_widget.get(), &TrafficWidget::hideWanted, this, [this] { showWidget(false); });
    connect(m_widget.get(), &TrafficWidget::moved, this, [this](const QPoint &p) { auto &c = m_e->cfg; c.widgetPlaced = true; c.widgetX = p.x(); c.widgetY = p.y(); m_e->save(); });
    m_dnsWidget = std::make_unique<DnsWidget>(&e->dns); m_dnsWidget->place({e->cfg.dnsWidgetX, e->cfg.dnsWidgetY}, e->cfg.dnsWidgetPlaced, m_widget->height() + 10); connect(m_dnsWidget.get(), &DnsWidget::openWanted, this, [this] { reveal(); showPage(7); m_dnsPage->showTab(0); }); connect(m_dnsWidget.get(), &DnsWidget::hideWanted, this, [this] { showDnsWidget(false); });
    connect(m_dnsWidget.get(), &DnsWidget::moved, this, [this](const QPoint &p) { auto &c = m_e->cfg; c.dnsWidgetPlaced = true; c.dnsWidgetX = p.x(); c.dnsWidgetY = p.y(); m_e->save(); }); connect(m_dnsPage, &DnsPage::widgetWanted, this, &MainWindow::showDnsWidget);
    connect(m_diagPage, &DiagPage::message, this, &MainWindow::notify);
    connect(e, &Engine::outage, this, [this](bool began, bool router, int s) { if (!m_e->cfg.notifyOutage) return; const QString t = began ? tr("Verbindung unterbrochen") : tr("Verbindung wieder da"), x = began ? (router ? tr("Der Router antwortet nicht.") : tr("Der Router antwortet, das Internet nicht.")) : tr("Unterbrechung: %1 Sekunden").arg(s); if (isVisible() && !isMinimized()) notify(t + ". " + x, began); else m_tray->showMessage(t, x, began ? QSystemTrayIcon::Warning : QSystemTrayIcon::Information, 6000); });
    connect(&m_updater, &Updater::loaded, this, [this] { const QString v = m_updater.offer().version; if (isVisible() && !isMinimized()) { notify(tr("NetMonitor %1 ist geladen und wird installiert, sobald es nicht stört.").arg(v), false); m_noteAct->setText(tr("Jetzt installieren")); m_noteUpdate = true; m_noteAct->show(); } });
    connect(&m_updater, &Updater::failed, this, [this](const QString &t) { if (!t.isEmpty()) notify(t, true); }); connect(&m_updater, &Updater::installing, this, [this] { m_tray->showMessage(tr("NetMonitor wird aktualisiert"), tr("Das dauert ein paar Sekunden, danach startet es von selbst."), QSystemTrayIcon::Information, 4000); QTimer::singleShot(300, this, [this] { quit(); }); });
    m_updater.run = [this](const QString &f) { return QProcess::startDetached(f, {"/S", isVisible() && !isMinimized() ? "/UPDATE=open" : "/UPDATE=tray"}); }; m_updater.quiet = [this] { return Updater::userAway(180) && m_e->quiet() && !m_linePage->testing() && !QApplication::activeModalWidget(); }; m_updater.setAuto(e->cfg.updates);
    connect(e, &Engine::limitReached, this, [this](const QString &n, int p, int percent, bool blocked) { const QString when[] = {tr("Tageslimit"), tr("Wochenlimit"), tr("Monatslimit")}, t = percent >= 100 ? tr("%1 erreicht: %2").arg(when[p], n) : tr("%1 zu 80 % verbraucht: %2").arg(when[p], n), s = blocked ? tr("Das Programm ist bis zum Ende des Zeitraums gesperrt. Aufheben unter Leitung, Statistik.") : QString(); if (isVisible() && !isMinimized()) notify(t + (s.isEmpty() ? "" : ". " + s), percent >= 100); else m_tray->showMessage(t, s.isEmpty() ? tr("Mehr dazu unter Leitung, Statistik.") : s, percent >= 100 ? QSystemTrayIcon::Warning : QSystemTrayIcon::Information, 8000); });
    connect(&e->home, &home::Home::appeared, this, [this](const std::vector<home::Device> &d) { if (!m_e->cfg.notifyDevice) return; QStringList n; for (const auto &x : d) n << (x.vendor.isEmpty() || x.vendor == x.label() ? x.label() : x.label() + ", " + x.vendor) + " (" + x.ip + ")"; const QString t = n.size() > 1 ? tr("%1 neue Geräte im Heimnetz").arg(n.size()) : tr("Neues Gerät im Heimnetz"), s = n.mid(0, 4).join("; ") + (n.size() > 4 ? " …" : ""); if (isVisible() && !isMinimized()) notify(t + ": " + s, false); else m_tray->showMessage(t, s, QSystemTrayIcon::Information, 8000); });
    connect(m_dnsPage, &DnsPage::message, this, &MainWindow::notify); connect(m_dnsPage, &DnsPage::adaptersWanted, this, [this] { showPage(3); }); connect(m_dnsPage, &DnsPage::trafficWanted, this, [this](const QString &n) { showPage(0); m_flowFind->setText(n); });
    connect(m_dnsPage, &DnsPage::firewallWanted, this, [this](const QString &p) { showPage(1); m_fwTabs->setCurrentIndex(0); m_progFind->setText(QFileInfo(p).fileName()); });
    connect(m_linePage, &LinePage::message, this, &MainWindow::notify); connect(m_linePage, &LinePage::testRunning, this, [this](bool on) { m_nav->button(4)->setText(on ? tr("Leitung") + " ●" : tr("Leitung")); });
    connect(m_adapterPage, &AdapterPage::message, this, &MainWindow::notify);
    buildTray(); showWidget(e->cfg.widget); showDnsWidget(e->cfg.dnsWidget); if (!e->cfg.geometry.isEmpty()) restoreGeometry(e->cfg.geometry);

    connect(e, &Engine::updated, this, &MainWindow::refresh); connect(e, &Engine::message, this, &MainWindow::notify); connect(e, &Engine::rulesChanged, this, &MainWindow::fillRules); connect(&e->threats, &threat::Guard::changed, this, &MainWindow::fillRules); connect(e, &Engine::routingChanged, this, &MainWindow::fillRouting); connect(e, &Engine::adaptersChanged, this, &MainWindow::fillAdapters);
    connect(e, &Engine::packets, this, [this](const std::vector<PacketRow> &r) { if (m_paused || !isVisible() || isMinimized()) return; m_net->addPackets(r); if (m_tables->currentIndex() == 1) m_packets->add(r, m_filter); });
    connect(e, &Engine::proxyTested, this, [this](const QString &n, bool ok, const QString &t) { notify(QStringLiteral("%1: %2").arg(n, t), !ok); });
    connect(e, &Engine::newProgram, this, [this](const ProcInfo &p) {
        if (isVisible() && !isMinimized()) { notify(tr("Neues Programm im Netz: %1 (%2)").arg(p.label(), p.path), false); m_newProc = p; m_noteUpdate = false; m_noteAct->setText(tr("Sperren")); m_noteAct->show(); }
        else m_tray->showMessage(tr("Neues Programm im Netz"), p.label() + "\n" + p.path, QSystemTrayIcon::Information, 6000);
    });
    connect(e, &Engine::permissionWanted, this, [this](const Firewall::Drop &d) { m_questions.push_back(d); nextQuestion(); });
    fillRules(); fillRouting(); fitTexts();
    keep::group(e, "net/table", m_netTabs); keep::group(e, "net/filter", m_netQuick); keep::split(e, "net/height", m_split[0]); keep::split(e, "net/width", m_split[1]); keep::columns(e, "net/flows", m_flowTable->horizontalHeader()); keep::columns(e, "net/packets", m_packetTable->horizontalHeader());
}
void MainWindow::notify(const QString &t, bool error) { m_note->setText(t); m_noteAct->hide(); m_noteBar->setProperty("error", error); m_noteBar->style()->unpolish(m_noteBar); m_noteBar->style()->polish(m_noteBar); m_noteBar->show(); if (!error) QTimer::singleShot(15000, m_noteBar, [this, t] { if (m_note->text() == t) m_noteBar->hide(); }); }

QWidget *MainWindow::buildHeader()
{
    auto *h = new QFrame; h->setObjectName("header"); auto *l = new QHBoxLayout(h); l->setContentsMargins(16, 8, 14, 8); l->setSpacing(10);
    auto *ic = new QLabel; ic->setPixmap(QIcon(":/icon.ico").pixmap(28, 28)); l->addWidget(ic); l->addWidget(label("NetMonitor", "title")); l->addSpacing(12);
    m_nav = new QButtonGroup(this); const std::pair<int, QString> tabs[] = {{0, tr("Netz")}, {1, tr("Firewall")}, {2, tr("Umleitung")}, {3, tr("Adapter")}, {4, tr("Leitung")}, {5, tr("Diagnose")}, {7, tr("DNS && Adblocker")}, {6, tr("Einstellungen")}}; for (const auto &[i, t] : tabs) { auto *b = new QPushButton(t); b->setCheckable(true); b->setProperty("nav", true); b->setChecked(!i); m_nav->addButton(b, i); l->addWidget(b); }
    l->addStretch();
    const auto col = [&](const QString &t, const char *n, QLabel *&v, Qt::Alignment a) { auto *c = new QVBoxLayout; c->setSpacing(0); auto *x = label(t, n); v = label("0 B/s", "big"); v->setMinimumWidth(86); x->setAlignment(a); v->setAlignment(a); c->addWidget(x); c->addWidget(v); l->addLayout(c); };
    col(tr("Download"), "down", m_down, Qt::AlignRight); m_graph = new SpeedGraph; m_graph->setFixedHeight(42); m_graph->setMinimumWidth(40); m_graph->setMaximumWidth(190); m_graph->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed); l->addWidget(m_graph, 100); col(tr("Upload"), "up", m_up, Qt::AlignLeft); l->addStretch();
    auto *p = new QPushButton(tr("Anhalten")); p->setToolTip(tr("Hält nur die Anzeige an, nicht den Verkehr.")); p->setCheckable(true); connect(p, &QPushButton::toggled, this, [this, p](bool on) { m_paused = on; p->setText(on ? tr("Fortsetzen") : tr("Anhalten")); m_net->setFrozen(on); }); l->addWidget(p);
    m_panic = new QPushButton(tr("Alles sperren")); m_panic->setObjectName("panic"); m_panic->setCheckable(true); m_panic->setToolTip(tr("Trennt den PC sofort vom Netz, bis du wieder freigibst.")); connect(m_panic, &QPushButton::clicked, m_e, &Engine::setPanic); l->addWidget(m_panic);
    return h;
}

QWidget *MainWindow::buildNet()
{
    m_flows = new FlowModel(m_e, this); m_flowFilter = new FlowFilter(this); m_flowFilter->setSourceModel(m_flows); m_flowFilter->setSortRole(SortRole); m_packets = new PacketModel(this); m_procs = new ProcModel(m_e, this); m_procDelegate = new ProcDelegate(this);
    m_procList = new QListView; m_procList->setModel(m_procs); m_procList->setItemDelegate(m_procDelegate); m_procList->setMouseTracking(true); m_procList->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel); m_procList->setContextMenuPolicy(Qt::CustomContextMenu); m_procList->setSelectionMode(QAbstractItemView::NoSelection); m_procList->setMinimumWidth(200);
    connect(m_procList, &QListView::clicked, this, [this](const QModelIndex &i) { setProc(i.data(LabelRole).toString()); }); connect(m_procList, &QWidget::customContextMenuRequested, this, [this](const QPoint &p) { if (const auto i = m_procList->indexAt(p); i.isValid()) menuFor(i.data(LabelRole).toString(), 0, m_procList->viewport()->mapToGlobal(p)); });

    m_net = new NetView; connect(m_net, &NetView::procPicked, this, &MainWindow::setProc); connect(m_net, &NetView::flowPicked, this, &MainWindow::select); connect(m_net, &NetView::menuWanted, this, &MainWindow::menuFor); connect(m_net, &NetView::groupPicked, this, [this](const std::vector<quint64> &l) { pickFlow(l, [this](quint64 id) { select(id); }); });
    m_detailBox = new QFrame; m_detailBox->setObjectName("detailBox"); m_detailBox->setFixedWidth(318); auto *d = new QVBoxLayout(m_detailBox); d->setContentsMargins(16, 12, 14, 14);
    m_detail = new QLabel; m_detail->setWordWrap(true); m_detail->setTextInteractionFlags(Qt::TextSelectableByMouse); m_detail->setAlignment(Qt::AlignTop); auto *sc = new QScrollArea; sc->setWidget(m_detail); sc->setWidgetResizable(true); sc->setFrameShape(QFrame::NoFrame); sc->setStyleSheet("QScrollArea, QScrollArea > QWidget > QWidget { background: transparent; }"); d->addWidget(sc, 1);
    auto *g = new QGridLayout; g->setSpacing(6);
    const auto base = [this] { const auto f = m_flows->byId(m_sel); return f ? FwRule{QDir::toNativeSeparators(f->proc.path), f->key.rip.str(), f->host} : FwRule{}; };
    g->addWidget(m_dPause = button(tr("Pausieren"), [this, base] { const FwRule r = base(); if (r.ip.isEmpty()) return; if (const int i = m_e->ruleFor(r); i >= 0) m_e->removeRule(i); else block(r, true); }), 0, 0);
    g->addWidget(m_dBlock = button(tr("Sperren"), [this, base] { if (const FwRule r = base(); !r.ip.isEmpty()) block(r, false); }), 0, 1);
    g->addWidget(m_dCut = button(tr("Trennen"), [this] { if (const auto f = m_flows->byId(m_sel)) notify(Firewall::disconnect(f->key) ? tr("Verbindung getrennt. Das Programm darf sie neu aufbauen.") : tr("Diese Verbindung lässt sich nicht einzeln trennen."), false); }), 1, 0);
    g->addWidget(m_dMore = button(tr("Mehr …"), [this] { if (const auto f = m_flows->byId(m_sel)) menuFor(f->label(), f->id, m_dMore->mapToGlobal(QPoint(0, m_dMore->height()))); }), 1, 1); g->addWidget(button(tr("Verbindungspfad anzeigen"), [this] { showConnectionPath(m_sel); }), 2, 0, 1, 2); g->addWidget(button(tr("Schließen"), [this] { m_sel = 0; m_detailBox->hide(); }), 3, 0, 1, 2); d->addLayout(g); m_detailBox->hide();
    auto *stage = new QWidget; auto *sl = new QHBoxLayout(stage); sl->setContentsMargins(0, 0, 0, 0); sl->setSpacing(0); sl->addWidget(m_net, 1); sl->addWidget(m_detailBox);

    m_flowTable = new QTableView; m_flowTable->setModel(m_flowFilter); m_flowTable->setSortingEnabled(true); m_flowTable->sortByColumn(FlowModel::Sum, Qt::DescendingOrder); setupTable(m_flowTable, {210, 82, 230, 90, 170, 170, 92, 92, 92}, FlowModel::Host); m_flowTable->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_flowTable, &QTableView::clicked, this, [this](const QModelIndex &i) { select(i.data(FlowIdRole).toULongLong()); }); connect(m_flowTable, &QWidget::customContextMenuRequested, this, [this](const QPoint &p) { const auto i = m_flowTable->indexAt(p); if (const auto f = m_flows->byId(i.data(FlowIdRole).toULongLong())) menuFor(f->label(), f->id, m_flowTable->viewport()->mapToGlobal(p)); });
    m_packetTable = new QTableView; m_packetTable->setModel(m_packets); setupTable(m_packetTable, {100, 74, 190, 260, 100, 76, 200}, 6); connect(m_packetTable, &QTableView::clicked, this, [this](const QModelIndex &i) { if (const auto f = m_packets->flow(i.row())) select(f->id); });
    m_tables = new QStackedWidget; m_tables->addWidget(m_flowTable); m_tables->addWidget(m_packetTable);

    auto *bar = new QHBoxLayout; bar->setContentsMargins(10, 6, 12, 6); bar->setSpacing(4); auto *tg = m_netTabs = new QButtonGroup(this), *qg = m_netQuick = new QButtonGroup(this); int i = 0;
    for (const QString &t : {tr("Verbindungen"), tr("Pakete")}) { auto *b = new QPushButton(t); b->setCheckable(true); b->setProperty("nav", true); b->setChecked(!i); tg->addButton(b, i++); bar->addWidget(b); } connect(tg, &QButtonGroup::idClicked, this, [this](int k) { m_tables->setCurrentIndex(k); refilter(); }); bar->addSpacing(12); i = 0;
    for (const QString &t : {tr("Alle"), tr("Internet"), tr("Heimnetz"), tr("Von außen"), tr("Gerade aktiv")}) { auto *b = new QPushButton(t); b->setCheckable(true); b->setProperty("chip", true); b->setChecked(!i); qg->addButton(b, i++); bar->addWidget(b); } connect(qg, &QButtonGroup::idClicked, this, [this](int k) { m_filter.quick = k; refilter(); });
    bar->addWidget(m_procChip = button({}, [this] { setProc(m_filter.proc); })); m_procChip->hide(); bar->addStretch(); bar->addWidget(m_count = label({}, "mute")); bar->addSpacing(8); auto *s = m_flowFind = new QLineEdit; s->setPlaceholderText(tr("Prozess, Name, IP, Port, Land")); s->setClearButtonEnabled(true); s->setFixedWidth(230); connect(s, &QLineEdit::textChanged, this, [this](const QString &t) { m_filter.text = t.trimmed(); refilter(); }); bar->addWidget(s);
    auto *low = new QWidget; auto *lv = new QVBoxLayout(low); lv->setContentsMargins(0, 0, 0, 0); lv->setSpacing(0); lv->addLayout(bar); lv->addWidget(m_tables, 1);
    auto *vs = m_split[0] = new QSplitter(Qt::Vertical); vs->setHandleWidth(1); vs->addWidget(stage); vs->addWidget(low); vs->setStretchFactor(0, 3); vs->setStretchFactor(1, 2); vs->setSizes({520, 300}); vs->setChildrenCollapsible(false);
    auto *hs = m_split[1] = new QSplitter; hs->setHandleWidth(1); hs->addWidget(m_procList); hs->addWidget(vs); hs->setStretchFactor(1, 1); hs->setSizes({250, 1190}); hs->setChildrenCollapsible(false); return hs;
}

static QVBoxLayout *page(QWidget *&w, const QString &title) { auto *s = new QScrollArea; s->setWidgetResizable(true); s->setFrameShape(QFrame::NoFrame); auto *p = new QWidget; p->setObjectName("page"); s->setWidget(p); auto *l = new QVBoxLayout(p); l->setContentsMargins(28, 22, 28, 22); l->setSpacing(12); if (!title.isEmpty()) l->addWidget(label(title, "h2")); w = s; return l; }
static QVBoxLayout *card(QVBoxLayout *to, int stretch = 0) { auto *f = new QFrame; f->setObjectName("card"); auto *l = new QVBoxLayout(f); l->setContentsMargins(16, 14, 16, 14); l->setSpacing(10); to->addWidget(f, stretch); return l; }

QWidget *MainWindow::buildFirewall()
{
    QWidget *w; auto *l = page(w, {}); m_fwState = label({}, "mute", true); l->addWidget(m_fwState); auto *head = new QHBoxLayout; head->setContentsMargins(28, 18, 28, 4); head->setSpacing(14); head->addWidget(label(tr("Firewall"), "h2")); head->addWidget(m_fwLight = label({})); m_fwLight->setTextFormat(Qt::RichText); head->addStretch(); auto *bk = button(tr("Regeln sichern …"), [] {}); auto *bm = new QMenu(bk); bm->addAction(tr("Frühere Versionen …"), this, &MainWindow::ruleVersions); bm->addSeparator(); bm->addAction(tr("Exportieren …"), this, &MainWindow::exportRules); bm->addAction(tr("Importieren …"), this, &MainWindow::importRules); bk->setMenu(bm); head->addWidget(bk);
    auto *q = card(l); m_ask = new QCheckBox(tr("Neue Programme brauchen meine Erlaubnis")); connect(m_ask, &QCheckBox::clicked, m_e, &Engine::setAsk); q->addWidget(m_ask); q->addWidget(label(tr("NetMonitor hält jedes neue Programm auf und fragt, bevor es ins Internet geht oder TCP-Verbindungen von außen annimmt. Das Heimnetz ist nach draußen immer erlaubt. Windows-Kerndienste (svchost, lsass, System) dürfen ohne Frage hinaus."), "mute", true));
    auto *c = card(l); m_inbound = new QCheckBox(tr("Eingehende TCP-Verbindungen sperren")); connect(m_inbound, &QCheckBox::clicked, m_e, &Engine::setBlockInbound); c->addWidget(m_inbound); c->addWidget(label(tr("Niemand kann dann eine TCP-Verbindung zu diesem PC aufbauen, auch nicht aus dem Heimnetz (Dateifreigaben, Remotedesktop, Spieleserver). Freigegebene Ports bleiben offen."), "mute", true));
    auto *al = card(l, 2); auto *ah = new QHBoxLayout; ah->addWidget(label(tr("Programme"), "big")); ah->addWidget(label(tr("Was ist erlaubt, was nicht? Hier jederzeit änderbar."), "mute")); ah->addStretch(); auto *find = m_progFind = new QLineEdit; find->setPlaceholderText(tr("Programm suchen")); find->setClearButtonEnabled(true); find->setFixedWidth(220); ah->addWidget(find); al->addLayout(ah);
    m_allowed = listTable({tr("Programm"), tr("Ins Internet"), tr("Von außen"), tr("Datei")}, {230, 140, 140, 400}, 3, tr("Noch keine Programme gesehen.")); m_allowed->verticalHeader()->setDefaultSectionSize(36); m_allowed->setMinimumHeight(300); al->addWidget(m_allowed, 1);
    m_allowed->setSelectionMode(QAbstractItemView::ExtendedSelection);
    connect(m_allowed, &QTableWidget::cellDoubleClicked, this, [this](int row, int column) { if (column == 0 || column == 3) editFirewallPath(false, row); });
    connect(find, &QLineEdit::textChanged, this, [this](const QString &t) { m_progSearch = t.trimmed(); filterPrograms(); });
    auto *ab = new QHBoxLayout; ab->addWidget(button(tr("Programm hinzufügen"), [this] { const QString p = QFileDialog::getOpenFileName(this, tr("Programm wählen"), "C:/Program Files", tr("Programme (*.exe)")); if (p.isEmpty()) return; m_e->cfg.known.insert(QDir::toNativeSeparators(p)); m_e->save(); fillPrograms(); }));
    ab->addWidget(button(tr("Aus Liste entfernen"), [this] { QSet<int> rows; for (const auto &index : m_allowed->selectionModel()->selectedIndexes()) rows.insert(index.row()); QStringList paths; for (int row : rows) paths << m_allowed->item(row, 0)->data(Qt::UserRole).toString(); m_e->forgetPrograms(paths); })); ab->addStretch(); al->addLayout(ab);
    auto *t = card(l, 1); t->addWidget(label(tr("Einzelne Regeln für Adressen und Ports"), "big")); m_rules = listTable({tr("Aktiv"), tr("Art"), tr("Programm"), tr("Gegenstelle"), tr("Port"), tr("Richtung"), tr("Endet")}, {56, 100, 220, 240, 230, 90, 130}, 3, tr("Noch keine Regeln.")); t->addWidget(m_rules, 1);
    m_rules->setSelectionMode(QAbstractItemView::ExtendedSelection);
    connect(m_rules, &QTableWidget::cellDoubleClicked, this, [this](int row, int column) { if (column) editFirewallPath(true, row); });
    connect(m_rules, &QTableWidget::itemChanged, this, [this](QTableWidgetItem *i) { if (!m_filling && !i->column()) { const int r = i->row(); const bool on = i->checkState() == Qt::Checked; QMetaObject::invokeMethod(this, [=, this] { m_e->enableRule(r, on); }, Qt::QueuedConnection); } });
    auto *b = new QHBoxLayout; auto *add = button(tr("Port freigeben"), [this] { editRule(true); }); add->setObjectName("primary"); b->addWidget(add); b->addWidget(button(tr("Sperre hinzufügen"), [this] { editRule(false); })); b->addWidget(button(tr("Ausgewählte löschen"), [this] { QSet<int> rows; for (const auto &index : m_rules->selectionModel()->selectedIndexes()) rows.insert(index.row()); m_e->removeRules(rows); })); b->addStretch(); t->addLayout(b); m_rules->setMinimumHeight(170);
    auto *all = new QWidget; all->setObjectName("page"); auto *v = new QVBoxLayout(all); v->setContentsMargins(0, 0, 0, 0); v->setSpacing(0); auto *bar = new QHBoxLayout; bar->setContentsMargins(28, 4, 28, 0); bar->setSpacing(6); v->addLayout(head); auto *g = new QButtonGroup(all); m_fwTabs = new QStackedWidget; m_fwTabs->addWidget(w); m_fwTabs->addWidget(new GeoPage(m_e)); auto *pp = new PrivacyPage(m_e); m_fwTabs->addWidget(pp); connect(pp, &PrivacyPage::message, this, &MainWindow::notify); auto *tp = new ThreatPage(m_e); m_fwTabs->addWidget(tp); connect(tp, &ThreatPage::message, this, &MainWindow::notify);
    int n = 0; for (const QString &s : {tr("Regeln"), tr("Länder und Betreiber"), tr("Privatsphäre"), tr("Bedrohungsschutz")}) { auto *x = new QPushButton(s); x->setCheckable(true); x->setProperty("tab", true); { QFont f = x->font(); f.setPixelSize(13); f.setBold(true); x->setMinimumWidth(QFontMetrics(f).horizontalAdvance(s) + 30); } /* fett ist breiter, sonst springt oder fehlt Text */ x->setChecked(!n); g->addButton(x, n++); bar->addWidget(x); } bar->addStretch(); connect(g, &QButtonGroup::idClicked, m_fwTabs, &QStackedWidget::setCurrentIndex); connect(m_fwTabs, &QStackedWidget::currentChanged, g, [g](int k) { g->button(k)->setChecked(true); }); v->addLayout(bar); auto *rule = new QFrame; rule->setFixedHeight(1); rule->setStyleSheet("background:#20303c"); auto *rl = new QHBoxLayout; rl->setContentsMargins(28, 0, 28, 0); rl->addWidget(rule); v->addLayout(rl); v->addWidget(m_fwTabs, 1); return all;
}
QWidget *MainWindow::buildRouting()
{
    QWidget *w; auto *l = page(w, tr("Umleitung über Proxys")); auto *c = card(l); m_routing = new QCheckBox(tr("Umleitung einschalten")); connect(m_routing, &QCheckBox::clicked, m_e, &Engine::setRouting); c->addWidget(m_routing);
    m_catch = new QCheckBox(tr("Auch Programme umleiten, die den Windows-Proxy ignorieren")); m_catch->setToolTip(tr("Fängt TCP-Verbindungen von Programmen ab, für die eine Regel oder ein Standardziel gilt. Nutzt den Treiber WinDivert. Namen löst das Programm weiter selbst über DNS auf.")); connect(m_catch, &QCheckBox::clicked, m_e, &Engine::setCatchAll); c->addWidget(m_catch);
    m_routeState = label({}, "mute", true); m_routeState->setTextInteractionFlags(Qt::TextSelectableByMouse); c->addWidget(m_routeState); auto *d = new QHBoxLayout; d->addWidget(label(tr("Alles ohne eigene Regel:"))); m_default = new QComboBox; m_default->setMinimumWidth(190); connect(m_default, &QComboBox::activated, this, [this] { m_e->cfg.defaultTarget = m_default->currentData().toString(); m_e->routesChanged(); }); d->addWidget(m_default); d->addStretch(); c->addLayout(d);
    auto *p = card(l, 1); p->addWidget(label(tr("Proxys"), "big")); m_proxies = listTable({tr("Name"), tr("Art"), tr("Server"), tr("Anmeldung")}, {190, 90, 280, 150}, 2, tr("Noch kein Proxy. Ein laufender Tor-Dienst wäre zum Beispiel SOCKS5 auf 127.0.0.1, Port 9050.")); m_proxies->setMinimumHeight(110); p->addWidget(m_proxies, 1); auto *pb = new QHBoxLayout; pb->addWidget(button(tr("Proxy hinzufügen"), [this] { editProxy(-1); })); pb->addWidget(button(tr("Bearbeiten"), [this] { if (m_proxies->currentRow() >= 0) editProxy(m_proxies->currentRow()); }));
    pb->addWidget(button(tr("Testen"), [this] { if (const int r = m_proxies->currentRow(); r >= 0) { notify(tr("Test läuft …"), false); m_e->testProxy(m_e->cfg.proxies[size_t(r)]); } }));
    pb->addWidget(button(tr("Löschen"), [this] { const int r = m_proxies->currentRow(); if (r < 0) return; auto &cf = m_e->cfg; const QString n = cf.proxies[size_t(r)].name; const bool used = cf.defaultTarget == n || std::any_of(cf.routes.begin(), cf.routes.end(), [&](auto &x) { return x.target == n; }); if (used) return notify(tr("„%1“ wird noch in einer Regel verwendet. Bitte zuerst die Regel ändern.").arg(n), true); cf.proxies.erase(cf.proxies.begin() + r); m_e->routesChanged(); })); pb->addStretch(); p->addLayout(pb);
    auto *r = card(l, 1); r->addWidget(label(tr("Regeln, die oberste passende gilt"), "big")); m_routes = listTable({tr("Aktiv"), tr("Programm"), tr("Domain"), tr("Ziel")}, {56, 230, 280, 180}, 2, tr("Noch keine Regel. Schneller geht es per Rechtsklick auf ein Programm im Netz.")); m_routes->setMinimumHeight(110); r->addWidget(m_routes, 1);
    connect(m_routes, &QTableWidget::itemChanged, this, [this](QTableWidgetItem *i) { if (!m_filling && !i->column()) { m_e->cfg.routes[size_t(i->row())].enabled = i->checkState() == Qt::Checked; QMetaObject::invokeMethod(m_e, &Engine::routesChanged, Qt::QueuedConnection); } });
    auto *rb = new QHBoxLayout; rb->addWidget(button(tr("Regel hinzufügen"), [this] { editRoute(); })); rb->addWidget(button(tr("Nach oben"), [this] { const int k = m_routes->currentRow(); if (k > 0) { std::swap(m_e->cfg.routes[size_t(k)], m_e->cfg.routes[size_t(k - 1)]); m_e->routesChanged(); m_routes->selectRow(k - 1); } })); rb->addWidget(button(tr("Löschen"), [this] { const int k = m_routes->currentRow(); if (k >= 0) { m_e->cfg.routes.erase(m_e->cfg.routes.begin() + k); m_e->routesChanged(); } })); rb->addStretch(); r->addLayout(rb); return w;
}
QWidget *MainWindow::buildSettings()
{
    QWidget *w; auto *l = page(w, tr("Einstellungen")); auto *c = card(l); auto &cf = m_e->cfg;
    c->addWidget(label(tr("Autostart"), "big")); auto *a = new QCheckBox(tr("Mit Windows starten")); a->setChecked(winsys::autostart()); c->addWidget(a);
    const auto opt = [&](QBoxLayout *to, const QString &t, bool &v) { auto *b = new QCheckBox(t); b->setChecked(v); connect(b, &QCheckBox::clicked, this, [this, &v](bool on) { v = on; m_e->save(); }); to->addWidget(b); return b; };
    auto *sub = new QHBoxLayout; sub->setContentsMargins(28, 0, 0, 0); auto *mini = opt(sub, tr("Dabei minimiert starten (nur Symbol neben der Uhr)"), cf.startMinimized); mini->setEnabled(a->isChecked()); c->addLayout(sub);
    connect(a, &QCheckBox::clicked, this, [this, a, mini](bool on) { QString err; const bool ok = winsys::setAutostart(on, &err); a->setChecked(winsys::autostart()); mini->setEnabled(a->isChecked()); if (ok) notify(on ? tr("NetMonitor startet ab jetzt mit Windows.") : tr("NetMonitor startet nicht mehr mit Windows."), false); else notify(tr("Autostart ließ sich nicht ändern: %1").arg(err), true); });
    auto *lc = card(l); lc->addWidget(label(tr("Sprache der Oberfläche"), "big")); auto *lh = new QHBoxLayout; auto *lb = new QComboBox; lb->setMinimumWidth(320); lb->setAccessibleName(tr("Sprache der Oberfläche")); lb->addItem(tr("Automatisch (wie Windows)"), QString()); for (const auto &p : lang::packs(lang::folder())) lb->addItem(p.name, p.id); lb->setCurrentIndex(std::max(0, lb->findData(cf.language))); lh->addWidget(lb);
    auto *lr = button(tr("Jetzt neu starten"), [this] { restart = true; quit(); }); lr->hide(); lh->addWidget(lr); lh->addWidget(button(tr("Ordner öffnen"), [] { QProcess::startDetached("explorer.exe", {QDir::toNativeSeparators(QDir(lang::folder()).absolutePath())}); })); lh->addStretch(); lc->addLayout(lh);
    connect(lb, &QComboBox::activated, this, [this, lb, lr, was = cf.language] { m_e->cfg.language = lb->currentData().toString(); m_e->save(); lr->setVisible(m_e->cfg.language != was); }); lc->addWidget(label(tr("Die neue Sprache gilt nach einem Neustart von NetMonitor. Eigene Sprachpakete kommen als Datei in den Ordner lang."), "mute", true));
    auto *uc = card(l); auto *uh = new QHBoxLayout; uh->addWidget(label(tr("Updates"), "big")); auto *us = label(tr("Installiert: Version %1").arg(Updater::current()), "mute"); uh->addWidget(us); uh->addStretch(); auto *un = button(tr("Jetzt suchen"), [this] { if (m_updater.offer().version.isEmpty()) m_updater.check(true); else m_updater.install(); }); uh->addWidget(un); uc->addLayout(uh);
    connect(&m_updater, &Updater::changed, us, [this, us, un] { us->setText(m_updater.state()); un->setEnabled(!m_updater.busy()); un->setText(m_updater.offer().version.isEmpty() ? tr("Jetzt suchen") : tr("Jetzt installieren")); }); connect(&m_updater, &Updater::progress, us, [this, us](int p) { us->setText(m_updater.state() + QString(" %1 %").arg(p)); });
    auto *ua = new QCheckBox(tr("Updates automatisch installieren")); ua->setChecked(cf.updates); connect(ua, &QCheckBox::clicked, this, [this](bool on) { m_e->cfg.updates = on; m_e->save(); m_updater.setAuto(on); }); uc->addWidget(ua); uc->addWidget(label(tr("NetMonitor fragt einmal am Tag bei GitHub nach und installiert neue Versionen in einem ruhigen Moment, nie während eines Spiels, Anrufs, Streams oder Tests. Angenommen wird nur, was mit dem Schlüssel des Projekts unterschrieben ist."), "mute", true));
    c = card(l); c->addWidget(label(tr("Verhalten"), "big")); opt(c, tr("Beim Schließen minimieren statt beenden"), cf.closeToTray); opt(c, tr("Melden, wenn ein neues Programm ins Netz geht"), cf.notifyNew); opt(c, tr("Verbindungsabbrüche melden"), m_e->cfg.notifyOutage);
    c->addWidget(label(tr("Sperren und Umleitung wirken nur, solange NetMonitor läuft. Ganz beenden: Rechtsklick auf das Symbol neben der Uhr."), "mute", true));
    { auto *old = card(l); auto *f = old->parentWidget(); old->addWidget(label(tr("Alte Daten"), "big")); auto *t = label({}, "mute", true); old->addWidget(t); auto *h = new QHBoxLayout; auto *b = button(tr("Alte Daten löschen"), [] {}); h->addWidget(b); h->addStretch(); old->addLayout(h); const QString dir = QFileInfo(Config::file()).path(); f->hide();
        const auto look = [=, this] { const qint64 mine = migrate::removable(dir), n = mine + qint64(m_e->dns.status["old"].toDouble()); f->setVisible(n > 0); if (n) t->setText(tr("NetMonitor speichert jetzt in einem kompakteren Format und hat die neuen Dateien nach einem Neustart geprüft. Die alten Dateien (%1) liegen noch zur Sicherheit in %2.").arg(QLocale().formattedDataSize(n), QDir::toNativeSeparators(migrate::archive(dir)))); };
        connect(b, &QPushButton::clicked, this, [=, this] { QMessageBox q(QMessageBox::Question, tr("Alte Daten löschen"), tr("Die alten Dateien endgültig löschen? Deine jetzigen Einstellungen, Regeln und Listen bleiben."), QMessageBox::NoButton, this); auto *yes = q.addButton(tr("Löschen"), QMessageBox::AcceptRole); q.addButton(tr("Abbrechen"), QMessageBox::RejectRole); q.exec(); if (q.clickedButton() != yes) return; const bool ok = migrate::clean(dir); if (m_e->dns.status["old"].toDouble() > 0) m_e->dns.call("old.clean", {}, [this](bool, const QString &, const QJsonValue &) { m_e->dns.poll(); }); notify(ok ? tr("Die alten Dateien sind gelöscht.") : tr("Einige alte Dateien ließen sich nicht löschen."), !ok); look(); }); connect(&m_e->dns, &DnsLink::polled, f, [look, seen = std::make_shared<double>(-1), this] { if (const double n = m_e->dns.status["old"].toDouble(); n != *seen) { *seen = n; look(); } }); QTimer::singleShot(0, f, look); }
    auto *wc = card(l); wc->addWidget(label(tr("Widget"), "big")); m_widgetBox = new QCheckBox(tr("Download und Upload als kleines Fenster anzeigen")); connect(m_widgetBox, &QCheckBox::clicked, this, &MainWindow::showWidget); wc->addWidget(m_widgetBox); wc->addWidget(label(tr("Liegt auf dem Desktop, hinter allen Apps. Mit der Maus verschieben, Doppelklick öffnet NetMonitor. Die Position bleibt gespeichert."), "mute", true));
    auto *n = card(l); auto *h = new QHBoxLayout; h->addWidget(label(tr("Netzwerkadapter:"))); m_adapter = new QComboBox; m_adapter->setMinimumWidth(320); connect(m_adapter, &QComboBox::activated, this, [this] { m_e->cfg.adapter = m_adapter->currentData().toString(); m_e->save(); m_e->selectAdapter(m_e->cfg.adapter); }); h->addWidget(m_adapter); h->addStretch(); n->addLayout(h);
    auto *cr = new QLabel(tr("Standorte sind ungefähr und werden ohne Internetabfrage bestimmt: <a style='color:#54e0c0' href='https://db-ip.com'>IP Geolocation by DB-IP</a>. Aufzeichnung über Npcap.")); cr->setObjectName("mute"); cr->setWordWrap(true); cr->setOpenExternalLinks(true); l->addWidget(cr); l->addStretch(); return w;
}
void MainWindow::buildTray()
{
    m_tray = new QSystemTrayIcon(windowIcon(), this); m_tray->setToolTip("NetMonitor"); auto *m = new QMenu(this); m->addAction(tr("Öffnen"), this, &MainWindow::reveal); m_trayWidget = m->addAction(tr("Widget anzeigen")); m_trayWidget->setCheckable(true); connect(m_trayWidget, &QAction::triggered, this, &MainWindow::showWidget); m_trayPanic = m->addAction(tr("Alles sperren")); m_trayPanic->setCheckable(true); connect(m_trayPanic, &QAction::triggered, m_e, &Engine::setPanic); m->addSeparator();
    auto *d = m->addMenu(tr("DNS && Adblocker")); auto *state = d->addAction(QString()); state->setEnabled(false); d->addSeparator(); auto *on = d->addAction(tr("DNS-Schutz")); on->setCheckable(true); connect(on, &QAction::triggered, this, [this](bool x) { if (x) { reveal(); showPage(7); m_dnsPage->showTab(0); } m_dnsPage->turn(x); }); m_trayDnsWidget = d->addAction(tr("Widget anzeigen")); m_trayDnsWidget->setCheckable(true); connect(m_trayDnsWidget, &QAction::triggered, this, &MainWindow::showDnsWidget);
    auto *resume = d->addAction(tr("Schutz fortsetzen"), this, [this] { m_dnsPage->pause(0); }); auto *pause = d->addMenu(tr("Schutz pausieren")); for (int n : {5, 15, 30, 60}) pause->addAction(tr("%1 Minuten").arg(n), this, [this, n] { m_dnsPage->pause(n); }); pause->addAction(tr("Bis ich wieder einschalte"), this, [this] { m_dnsPage->pause(-1); });
    auto *prof = d->addMenu(tr("Filterprofil")); for (const auto &[k, t] : {std::pair{QString("light"), tr("Minimal")}, {QString("normal"), tr("Ausgewogen")}, {QString("pro"), tr("Aggressiv (sperrt eher zu viel)")}}) { auto *a = prof->addAction(t, this, [this, k] { m_dnsPage->profile(k); }); a->setCheckable(true); a->setData(k); } auto *again = d->addAction(tr("Neu verbinden"), this, [this] { m_dnsPage->restart(); });
    connect(d, &QMenu::aboutToShow, this, [=, this] { const auto &l = m_e->dns; const bool live = l.state() == DnsLink::Online, paused = l.status["pause"].toDouble() != 0; state->setText(DnsPage::stateText(l)); on->setChecked(l.on()); on->setEnabled(l.state() != DnsLink::Missing && !l.busy()); resume->setVisible(l.on() && paused); pause->menuAction()->setVisible(!paused); pause->setEnabled(l.on() && l.status["filter"].toBool()); prof->setEnabled(live); again->setEnabled(live); for (auto *a : prof->actions()) a->setChecked(live && a->data() == l.config["profile"].toString()); });
    m->addSeparator(); m->addAction(tr("Beenden"), this, &MainWindow::quit); m_tray->setContextMenu(m);
    connect(m_tray, &QSystemTrayIcon::activated, this, [this](QSystemTrayIcon::ActivationReason r) { if (r == QSystemTrayIcon::Trigger || r == QSystemTrayIcon::DoubleClick) reveal(); }); connect(m_tray, &QSystemTrayIcon::messageClicked, this, &MainWindow::reveal); m_tray->show();
}
void MainWindow::showWidget(bool on) { m_widget->setVisible(on); m_widgetBox->setChecked(on); m_trayWidget->setChecked(on); if (m_e->cfg.widget != on) { m_e->cfg.widget = on; m_e->save(); } }
void MainWindow::reveal() { if (isMinimized()) showNormal(); show(); raise(); activateWindow(); refresh(); }
void MainWindow::showDnsWidget(bool on) { m_dnsWidget->setVisible(on); m_trayDnsWidget->setChecked(on); if (m_e->cfg.dnsWidget != on) { m_e->cfg.dnsWidget = on; m_e->save(); } m_dnsPage->refreshTab(); }
void MainWindow::quit() { m_quit = true; m_widget->hide(); m_dnsWidget->hide(); close(); m_tray->hide(); QCoreApplication::quit(); }
void MainWindow::showPage(int i) { if (i == 1) fillPrograms(); m_pages->setCurrentIndex(i); m_nav->button(i)->setChecked(true); }
void MainWindow::closeEvent(QCloseEvent *e)
{
    if (isVisible()) m_e->cfg.geometry = saveGeometry();
    m_e->save();
    if (m_quit || !m_e->cfg.closeToTray || !QSystemTrayIcon::isSystemTrayAvailable()) { m_tray->hide(); e->accept(); QCoreApplication::quit(); return; }
    e->ignore(); hide(); static bool told = false; if (!told) m_tray->showMessage("NetMonitor", tr("Läuft im Hintergrund weiter. Beenden über das Symbol neben der Uhr."), QSystemTrayIcon::Information, 4000); told = true;
}

// ---- Laufende Anzeige
void MainWindow::refresh()
{
    double d = 0, u = 0; for (const auto &f : m_e->table().flows()) { d += f->rd; u += f->ru; }
    m_graph->push(d, u); m_widget->push(d, u); m_tray->setToolTip(tr("NetMonitor\nDownload %1/s, Upload %2/s").arg(ui::size(d), ui::size(u))); if (m_paused || !isVisible() || isMinimized()) return;
    m_down->setText(ui::size(d) + "/s"); m_up->setText(ui::size(u) + "/s"); if (m_pages->currentIndex()) return;
    m_flows->refresh(); m_procs->refresh(); std::vector<FlowPtr> v; for (const auto &f : m_e->table().flows()) if (m_filter.ok(*f)) v.push_back(f); m_net->setFlows(v, d, u);
    m_count->setText(tr("%1 von %2").arg(m_flowFilter->rowCount()).arg(m_flows->rowCount())); if (m_sel) showDetail();
}
void MainWindow::refilter() { m_flowFilter->filter = m_filter; m_flowFilter->update(); if (m_tables->currentIndex() == 1) m_packets->setFilter(m_filter); m_procDelegate->active = m_filter.proc; m_procList->viewport()->update(); m_procChip->setVisible(!m_filter.proc.isEmpty()); m_procChip->setText(m_filter.proc + "  ×"); refresh(); }
void MainWindow::setProc(const QString &l) { m_filter.proc = m_filter.proc == l ? QString() : l; refilter(); }
void MainWindow::select(quint64 id)
{
    m_sel = id; m_detailExtra.clear(); m_detailPid = 0;
    if (const auto f = m_flows->byId(id); f && !f->proc.path.isEmpty()) { const auto i = winsys::fileDetails(f->proc.path); const auto row = [&](const QString &k, const QString &v) { if (!v.isEmpty()) m_detailExtra += "<tr><td style='color:#8ba0ad;padding-right:10px'>" + k + "</td><td>" + v.toHtmlEscaped() + "</td></tr>"; }; row(tr("Programm"), i.description); row(tr("Hersteller"), i.company); row(tr("Datei"), f->proc.path); row(tr("Gestartet"), winsys::startTime(f->proc.pid)); }
    showDetail();
}
void MainWindow::showDetail()
{
    const auto f = m_flows->byId(m_sel); if (!f || m_detail->hasSelectedText()) return; const FwRule *r = m_e->ruleOn(*f); const bool own = m_e->ruleFor({QDir::toNativeSeparators(f->proc.path), f->key.rip.str()}) >= 0;
    QString h = "<p style='font-size:15px;font-weight:600'>" + f->label().toHtmlEscaped() + "</p><table cellspacing='0' cellpadding='3'>"; const auto row = [&](const QString &k, const QString &v, const char *c = "#e6eef2") { if (!v.isEmpty()) h += QStringLiteral("<tr><td style='color:#8ba0ad;padding-right:10px'>%1</td><td style='color:%2'>%3</td></tr>").arg(k, QLatin1String(c), v.toHtmlEscaped()); };
    row(tr("Status"), r ? (r->pause ? tr("Pausiert") : tr("Gesperrt")) : f->closed ? tr("Beendet") : tr("Offen"), r ? "#ffb163" : "#e6eef2"); row(tr("Aufbau"), f->origin == Origin::In ? tr("Von außen zum PC") : tr("Vom PC nach außen"), f->external() ? "#ff6190" : "#e6eef2"); if (f->hasPid) row(tr("PID"), QString::number(f->proc.pid)); h += m_detailExtra;
    row(tr("Name"), f->host); row(tr("Umgeleitet"), f->via.isEmpty() ? QString() : tr("über %1").arg(f->via)); row(tr("Adresse"), f->key.rport ? tr("%1 Port %2").arg(f->key.rip.str()).arg(f->key.rport) : f->key.rip.str()); row(tr("Lokal"), f->key.lport ? tr("%1 Port %2").arg(f->key.lip.str()).arg(f->key.lport) : f->key.lip.str()); row(tr("Dienst"), f->service() + ", " + protoName(f->key.proto)); row(tr("Ort"), f->place()); row(tr("Betreiber"), f->geo.org);
    row(tr("Rein"), tr("%1 in %2 Paketen").arg(ui::size(double(f->down))).arg(f->pd), "#54e0c0"); row(tr("Raus"), tr("%1 in %2 Paketen").arg(ui::size(double(f->up))).arg(f->pu), "#ffb163"); m_detail->setText(h + "</table>");
    m_dPause->setText(own ? tr("Weiter") : tr("Pausieren")); m_dBlock->setEnabled(!own); m_dCut->setEnabled(f->key.proto == 6 && !f->key.rip.v6 && !f->closed); m_detailBox->show();
}

// ---- Sperren und Umleiten
QString MainWindow::pathOf(const QString &l) const { for (const auto &f : m_e->table().flows()) if (!f->proc.path.isEmpty() && f->label() == l) return QDir::toNativeSeparators(f->proc.path); return {}; }
bool MainWindow::confirmProgram(const FwRule &r)
{
    if (!r.ip.isEmpty() || !r.path.endsWith("\\svchost.exe", Qt::CaseInsensitive)) return true;
    return QMessageBox::warning(this, tr("Windows-Dienste sperren?"), tr("Hinter svchost.exe stecken viele Windows-Dienste, auch DNS. Danach funktionieren oft keine Webseiten mehr. Trotzdem alle sperren?"), QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) == QMessageBox::Yes;
}
void MainWindow::block(FwRule r, bool pause, int minutes) { if (!confirmProgram(r)) return; r.pause = pause; r.until = minutes ? QDateTime::currentMSecsSinceEpoch() + minutes * 60000LL : 0; m_e->addRule(r); }
void MainWindow::addBlockMenu(QMenu *m, const FwRule &b)
{
    if (const int i = m_e->ruleFor(b); i >= 0) { m->addAction(m_e->cfg.rules[size_t(i)].pause ? tr("Weiter") : tr("Sperre aufheben"), this, [this, b] { m_e->removeRule(m_e->ruleFor(b)); }); return; }
    auto *p = m->addMenu(tr("Pausieren")); p->addAction(tr("Bis ich fortsetze"), this, [=, this] { block(b, true); }); for (int t : {5, 15, 60}) p->addAction(tr("%1 Minuten").arg(t), this, [=, this] { block(b, true, t); }); m->addAction(tr("Sperren"), this, [=, this] { block(b, false); });
}
void MainWindow::routeTo(const QString &exe, const QString &domain, const QString &target)
{
    auto &v = m_e->cfg.routes; std::erase_if(v, [&](const RouteRule &r) { return r.exe.compare(exe, Qt::CaseInsensitive) == 0 && r.domain == domain; }); const RouteRule r{exe, domain, target}; domain.isEmpty() ? v.push_back(r) : (void)v.insert(v.begin(), r); m_e->routesChanged();
    if (!m_e->routing()) notify(tr("Regel gespeichert. Sie wirkt, sobald du die Umleitung einschaltest."), false);
}
void MainWindow::addRouteMenu(QMenu *m, const QString &exe, const QString &domain)
{
    auto *r = m->addMenu(domain.isEmpty() ? tr("Programm umleiten über") : tr("%1 umleiten über").arg(domain)); for (const auto &p : m_e->cfg.proxies) r->addAction(p.name, this, [=, this, n = p.name] { routeTo(exe, domain, n); }); if (m_e->cfg.proxies.empty()) r->addAction(tr("Proxy anlegen …"), this, [this] { showPage(2); editProxy(-1); }); r->addSeparator(); r->addAction(tr("Immer direkt"), this, [=, this] { routeTo(exe, domain, "direct"); });
}
PathView *MainWindow::showConnectionPath(quint64 id)
{
    m_paths.removeAll(nullptr); for (const auto &p : m_paths) if (p->flow() == id) { p->show(); p->raise(); p->activateWindow(); return p; }
    const auto f = m_flows->byId(id); if (!f) { notify(tr("Diese Verbindung gibt es nicht mehr."), true); return nullptr; }
    auto *p = new PathView(m_e, cpath::Endpoint::of(*f), [this](quint64 k) -> FlowPtr { for (const auto &x : m_e->table().flows()) if (x->id == k) return x; return nullptr; }, this); m_paths << p; p->show(); return p;
}
void MainWindow::pickFlow(const std::vector<quint64> &ids, std::function<void(quint64)> then)
{
    std::vector<FlowPtr> l; for (quint64 id : ids) if (const auto f = m_flows->byId(id)) l.push_back(f); if (l.size() == 1) { then(l[0]->id); return; } if (l.empty()) { notify(tr("Diese Verbindung gibt es nicht mehr."), true); return; }
    auto *d = new FlowChooser(l, this); connect(d, &FlowChooser::picked, this, std::move(then)); d->open();
}
void MainWindow::menuFor(const QString &l, quint64 id, const QPoint &at, const std::vector<quint64> &ids)
{
    QMenu m(this); const QString path = pathOf(l), exe = QFileInfo(path).fileName(); const auto head = [&](const QString &t) { m.addAction(t)->setEnabled(false); }; const auto flows = ids.empty() && id ? std::vector<quint64>{id} : ids; if (!flows.empty()) { m.addAction(flows.size() > 1 ? tr("Verbindungspfad anzeigen …") : tr("Verbindungspfad anzeigen"), this, [this, flows] { pickFlow(flows, [this](quint64 k) { showConnectionPath(k); }); }); m.addSeparator(); }
    if (const auto f = m_flows->byId(id)) {
        const QString ip = f->key.rip.str(); head(tr("%1 mit %2").arg(l, f->hostLabel())); addBlockMenu(&m, {path, ip, f->host}); if (f->key.proto == 6 && !f->key.rip.v6) m.addAction(tr("Verbindung trennen"), this, [this, k = f->key] { if (!Firewall::disconnect(k)) notify(tr("Verbindung ließ sich nicht trennen."), true); }); if (!f->host.isEmpty()) addRouteMenu(&m, {}, f->host);
        if (f->scope == Scope::Internet && (f->geo.asn || !f->geo.code.isEmpty())) { const auto lock = [this](auto change) { auto s = m_e->cfg.fence; if (!s.on) { s.countries.clear(); s.operators.clear(); s.only = false; s.on = true; } change(s); m_e->setFence(s); showPage(1); m_fwTabs->setCurrentIndex(1); }; const auto g = f->geo; if (!g.code.isEmpty() && !(m_e->cfg.fence.on && m_e->cfg.fence.only)) m.addAction(tr("Land %1 sperren").arg(g.country), this, [=] { lock([&](auto &s) { if (!s.countries.contains(g.code)) s.countries << g.code; }); }); if (g.asn) m.addAction(tr("Netzbetreiber %1 sperren").arg(g.org), this, [=] { lock([&](auto &s) { s.operators[g.asn] = g.org; }); }); }
        m.addAction(tr("Adresse kopieren"), this, [ip] { QGuiApplication::clipboard()->setText(ip); }); if (!path.isEmpty()) { m.addSeparator(); head(tr("%1 für alle Programme").arg(f->hostLabel())); addBlockMenu(&m, {{}, ip, f->host}); } m.addSeparator();
    }
    if (path.isEmpty()) head(tr("%1: nur einzelne Adressen sperrbar").arg(l)); else { head(tr("%1, alle Verbindungen").arg(exe)); addBlockMenu(&m, {path}); addRouteMenu(&m, exe, {}); m.addAction(tr("Ordner öffnen"), this, [path] { QProcess::startDetached("explorer.exe", {"/select,", path}); }); } m.exec(at);
}

void MainWindow::fillRules()
{
    m_filling = true; const auto &v = m_e->cfg.rules; m_rules->setRowCount(int(v.size())); for (int i = 0; i < int(v.size()); ++i) { const auto &r = v[size_t(i)]; auto *c = new QTableWidgetItem; c->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable | Qt::ItemIsUserCheckable); c->setCheckState(r.enabled ? Qt::Checked : Qt::Unchecked); m_rules->setItem(i, 0, c); int k = 1; QString ports = r.lport ? tr("Eigener %1").arg(r.lport) + (r.lportTo > r.lport ? QStringLiteral("-%1").arg(r.lportTo) : QString()) : r.port ? QString::number(r.port) : tr("Alle"); if (r.lport && r.port) ports += tr(", Ziel %1").arg(r.port); if (r.proto) ports += ", " + protoName(quint8(r.proto)); else if (r.lport) ports += tr(", TCP und UDP");
        for (const QString &t : {r.allow ? tr("Freigegeben") : r.pause ? tr("Pausiert") : tr("Gesperrt"), r.program(), r.ip.isEmpty() ? (r.lanOnly ? tr("Heimnetz") : tr("Alle")) : r.host.isEmpty() ? r.ip : r.host + " (" + r.ip + ")", ports, r.dir == 1 ? tr("Raus") : r.dir == 2 ? tr("Rein") : tr("Beide"), r.until ? QDateTime::fromMSecsSinceEpoch(r.until).toString(QLocale().dateFormat(QLocale::ShortFormat) + " HH:mm") : tr("Nie")}) m_rules->setItem(i, k++, new QTableWidgetItem(t)); m_rules->item(i, 1)->setForeground(r.allow ? ui::Down : ui::Up); m_rules->item(i, 2)->setToolTip(r.path); if (!r.path.isEmpty()) m_rules->item(i, 2)->setIcon(ui::icon(r.path)); }
    fillPrograms();
    m_filling = false; m_ask->setChecked(m_e->cfg.ask); m_inbound->setChecked(m_e->cfg.blockInbound); m_panic->setChecked(m_e->panic()); m_panic->setText(m_e->panic() ? tr("Netz freigeben") : tr("Alles sperren")); m_trayPanic->setChecked(m_e->panic());
    const bool lit = m_e->firewallActive() || m_e->threats.isDemo(); m_fwLight->setText(QStringLiteral("<span style='color:%1'>●</span>&nbsp; %2").arg(lit ? "#54e0c0" : "#8ba0ad", (lit ? tr("Aktiv") : tr("Nicht aktiv")).toHtmlEscaped())); m_fwState->setText(m_e->firewallActive() ? tr("Aktiv. Pausieren und Sperren geht auch per Rechtsklick auf ein Programm oder eine Verbindung. NetMonitor entscheidet vor der Windows-Firewall; sie bleibt als Reserve an, falls NetMonitor nicht läuft. Bitdefender kann zusätzlich sperren.") : tr("Nicht aktiv. NetMonitor braucht dafür Adminrechte.")); if (m_sel) showDetail();
}
/** Auswahlfeld, das beim Scrollen über die Liste nicht versehentlich umspringt. */
class PermissionBox : public QComboBox {
protected:
    void wheelEvent(QWheelEvent *e) override { e->ignore(); }
};
/** Übersetzungen sind oft länger als die deutschen Texte: Spalten und Fenster wachsen mit. */
void MainWindow::fitTexts()
{
    for (auto *t : findChildren<QTableView *>()) { auto *h = t->horizontalHeader(); for (int i = 0; i < h->count(); ++i) if (h->sectionResizeMode(i) == QHeaderView::Interactive) h->resizeSection(i, std::max(h->sectionSize(i), h->sectionSizeHint(i))); }
    for (const QString &s : {tr("Von außen"), tr("Vom PC")}) m_flowTable->setColumnWidth(FlowModel::Dir, std::max(m_flowTable->columnWidth(FlowModel::Dir), m_flowTable->fontMetrics().horizontalAdvance(s) + 20));
    int extra = -(82 + 90 + 3 * 92); for (int c : {FlowModel::Dir, FlowModel::Service, FlowModel::Rd, FlowModel::Ru, FlowModel::Sum}) extra += m_flowTable->columnWidth(c); // die Gegenstelle soll nicht schmaler werden
    for (int c : {FlowModel::Place, FlowModel::Org}) m_flowTable->setColumnWidth(c, std::max(120, 170 - extra / 2));
    PermissionBox b; b.setStyleSheet("QComboBox{border:0;padding:3px 8px}"); for (const QString &s : {tr("Nachfragen"), tr("Erlaubt"), tr("Gesperrt")}) b.addItem(s); for (int i : {1, 2}) m_allowed->setColumnWidth(i, std::max(m_allowed->columnWidth(i), b.sizeHint().width() + 4));
    auto *h = findChild<QFrame *>("header"); tighten(false); m_roomy = h->minimumSizeHint().width(); tighten(true); setMinimumWidth(std::max(1100, h->minimumSizeHint().width())); tighten(width() < m_roomy);
}
void MainWindow::tighten(bool on)
{
    if (on == m_tight) return; m_tight = on; findChild<QLabel *>("title")->setVisible(!on); for (auto *b : m_nav->buttons()) { b->setProperty("tight", on); b->style()->unpolish(b); b->style()->polish(b); b->updateGeometry(); } if (auto *l = findChild<QFrame *>("header")->layout()) { l->invalidate(); l->activate(); }
}
void MainWindow::fillPrograms()
{
    QMap<QString, QString> all; const auto &c = m_e->cfg; // Schlüssel -> Pfad in Originalschreibweise
    for (const auto *s : {&c.allowedOut, &c.allowedIn}) for (const QString &p : *s) all.insert(p, p);
    for (const auto &r : c.rules) if (!r.path.isEmpty()) all.insert(Config::key(r.path), r.path);
    for (const QString &p : c.known) all.insert(Config::key(p), QDir::toNativeSeparators(p));
    all.remove(Config::key(QCoreApplication::applicationFilePath()));
    std::vector<QString> v(all.begin(), all.end()); const auto name = [](const QString &p) { return p.compare("system", Qt::CaseInsensitive) == 0 ? tr("Windows-Kern") : QFileInfo(p).fileName(); };
    std::sort(v.begin(), v.end(), [&](auto &a, auto &b) { const int k = name(a).compare(name(b), Qt::CaseInsensitive); return k ? k < 0 : a < b; });
    const int scroll = m_allowed->verticalScrollBar()->value(), row = m_allowed->currentRow(); m_allowed->setRowCount(0); m_allowed->setRowCount(int(v.size()));
    for (int i = 0; i < int(v.size()); ++i) {
        const QString p = v[size_t(i)]; auto *n = new QTableWidgetItem(name(p)); n->setIcon(QIcon(ui::badge(name(p), p, 20, 1))); n->setData(Qt::UserRole, p); m_allowed->setItem(i, 0, n); auto *f = new QTableWidgetItem(p); f->setForeground(ui::Mute); f->setToolTip(p); m_allowed->setItem(i, 3, f);
        for (bool in : {false, true}) {
            auto *b = new PermissionBox; b->addItem(tr("Nachfragen"), int(Config::Ask)); b->addItem(tr("Erlaubt"), int(Config::Allowed)); b->addItem(tr("Gesperrt"), int(Config::Blocked)); const auto now = c.permission(p, in); b->setCurrentIndex(b->findData(int(now)));
            b->setAccessibleName(name(p) + (in ? tr(", von außen") : tr(", ins Internet"))); b->setStyleSheet(QStringLiteral("QComboBox{background:transparent;border:0;padding:3px 8px;color:%1} QComboBox:hover,QComboBox:focus{background:#182530}").arg(now == Config::Allowed ? "#54e0c0" : now == Config::Blocked ? "#ff8fb0" : "#ffb163"));
            connect(b, &QComboBox::activated, this, [this, p, in, b, now] { // verzögert, weil die Liste dabei neu aufgebaut wird
                const auto want = Config::Permission(b->currentData().toInt()); if (want == now) return;
                QMetaObject::invokeMethod(this, [=, this] { if (want == Config::Blocked && !confirmProgram({p})) return fillPrograms(); m_e->setPermission(p, in, want); }, Qt::QueuedConnection); });
            m_allowed->setCellWidget(i, in ? 2 : 1, b);
        }
    }
    filterPrograms(); if (row >= 0 && row < m_allowed->rowCount()) m_allowed->selectRow(row); m_allowed->verticalScrollBar()->setValue(scroll);
}
void MainWindow::filterPrograms() { for (int i = 0; i < m_allowed->rowCount(); ++i) m_allowed->setRowHidden(i, !m_progSearch.isEmpty() && !m_allowed->item(i, 0)->text().contains(m_progSearch, Qt::CaseInsensitive) && !m_allowed->item(i, 3)->text().contains(m_progSearch, Qt::CaseInsensitive)); }
void MainWindow::fillRouting()
{
    m_filling = true; const auto &c = m_e->cfg; m_routing->setChecked(m_e->routing()); m_catch->setChecked(c.catchAll); m_routeState->setText(m_e->catching() ? tr("Aktiv auf 127.0.0.1, Port %1 (HTTP und SOCKS5). Auch Programme, die den Windows-Proxy ignorieren, folgen den Regeln, sobald sie sich neu verbinden. UDP-Verkehr, etwa von Spielen, geht weiter direkt.").arg(m_e->routerPort()) : m_e->routing() ? tr("Aktiv auf 127.0.0.1, Port %1 (HTTP und SOCKS5). Programme, die den Windows-Proxy nicht beachten, kannst du dort von Hand eintragen. Spiele und UDP-Verkehr gehen weiter direkt.").arg(m_e->routerPort()) : tr("Aus. Beim Einschalten setzt NetMonitor den Windows-Proxy auf sich selbst und stellt ihn beim Ausschalten oder Beenden wieder zurück. Browser und viele Apps nutzen ihn, Spiele und UDP-Verkehr nicht."));
    m_default->clear(); m_default->addItem(tr("Direkt"), "direct"); for (const auto &p : c.proxies) m_default->addItem(tr("Über %1").arg(p.name), p.name); m_default->addItem(tr("Sperren"), "block"); m_default->setCurrentIndex(m_default->findData(c.defaultTarget));
    m_proxies->setRowCount(int(c.proxies.size())); for (int i = 0; i < int(c.proxies.size()); ++i) { const auto &p = c.proxies[size_t(i)]; int k = 0; for (const QString &t : {p.name, p.type == "http" ? QString("HTTP") : QString("SOCKS5"), QStringLiteral("%1:%2").arg(p.host).arg(p.port), p.user.isEmpty() ? tr("Keine") : p.user}) m_proxies->setItem(i, k++, new QTableWidgetItem(t)); }
    m_routes->setRowCount(int(c.routes.size())); for (int i = 0; i < int(c.routes.size()); ++i) { const auto &r = c.routes[size_t(i)]; auto *x = new QTableWidgetItem; x->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable | Qt::ItemIsUserCheckable); x->setCheckState(r.enabled ? Qt::Checked : Qt::Unchecked); m_routes->setItem(i, 0, x); int k = 1; for (const QString &t : {r.exe.isEmpty() ? tr("Alle") : r.exe, r.domain.isEmpty() ? tr("Alle") : r.domain, targetName(r.target)}) m_routes->setItem(i, k++, new QTableWidgetItem(t)); } m_filling = false;
}
void MainWindow::fillAdapters() { m_adapter->clear(); for (const auto &a : m_e->adapterList()) m_adapter->addItem(QStringLiteral("%1 (%2)").arg(a.name, a.ips.value(0)), a.id); m_adapter->setCurrentIndex(m_adapter->findData(m_e->adapter())); }

// ---- Nachfrage
void MainWindow::nextQuestion()
{
    if (m_question || m_questions.empty()) return;
    const Firewall::Drop q = m_questions.front(); m_questions.pop_front(); const bool sys = q.path.compare("system", Qt::CaseInsensitive) == 0; const QString exe = sys ? tr("Windows-Kern") : QFileInfo(q.path).fileName(); const auto info = winsys::fileDetails(q.path);
    // Eigenes Fenster ohne Fokus: Tippen in einem anderen Programm darf nichts versehentlich erlauben.
    auto *d = new AskDialog(ui::badge(exe, sys ? QString() : q.path, 40, devicePixelRatioF()), q.inbound ? tr("%1 möchte Verbindungen von außen annehmen").arg(exe) : tr("%1 möchte ins Internet").arg(exe), tr("Bis zur Antwort ist es gesperrt. Manche Programme musst du nach dem Erlauben neu verbinden lassen.")); m_question = d; d->setAttribute(Qt::WA_DeleteOnClose); d->setAttribute(Qt::WA_ShowWithoutActivating); d->setWindowTitle(tr("NetMonitor fragt")); d->setWindowIcon(windowIcon());
    const BOOL dark = TRUE; DwmSetWindowAttribute(HWND(d->winId()), 20, &dark, sizeof dark);
    const Ip ip = Ip::parse(q.ip); const QString name = m_e->table().name(ip); const GeoInfo g = m_e->table().geo && !ip.isNull() ? m_e->table().geo(ip) : GeoInfo{};
    d->row(q.inbound ? tr("Von") : tr("Ziel"), (name.isEmpty() ? q.ip : name + " (" + q.ip + ")") + (q.port && !q.inbound ? tr(", Port %1").arg(q.port) : QString())); if (q.inbound && q.port) d->row(tr("Eigener Port"), QString::number(q.port)); d->row(tr("Betreiber"), QStringList({g.org, g.place()}).filter(QRegularExpression(".")).join(", ")); d->row(tr("Beschreibung"), info.description); d->row(tr("Hersteller laut Datei"), info.company); if (!sys) d->row(tr("Datei"), q.path); const QString pattern = Config::pattern(q.path); if (!pattern.isEmpty()) d->row(tr("Wechselnder Ordner"), tr("„Künftige auch“ erlaubt jedes Programm mit diesem Namen in %1, auch ein fremdes.").arg(QFileInfo(pattern).path().replace('/', '\\')));
    auto done = std::make_shared<bool>(false); const auto say = [=, this](Engine::Answer a) { return [=, this] { *done = true; m_e->answer(q, a); d->close(); }; };
    auto *yes = button(tr("Erlauben"), say(Engine::Always)); yes->setObjectName("primary"); d->add(yes); d->add(button(tr("Nur dieses Mal"), say(Engine::Once))); if (!pattern.isEmpty()) d->add(button(tr("Künftige auch"), say(Engine::Pattern))); auto *no = button(tr("Sperren"), say(Engine::Never)); no->setObjectName("panic"); d->add(no, true);
    connect(d, &QObject::destroyed, this, [=, this] { if (!*done) m_e->answer(q, Engine::Later); QTimer::singleShot(150, this, &MainWindow::nextQuestion); });
    d->place((isVisible() ? screen() : QGuiApplication::primaryScreen())->availableGeometry()); d->show();
}

// ---- Dialoge
static bool runForm(QDialog &d, QFormLayout *f, const std::function<QString()> &check) { auto *err = label({}, "", true); err->setStyleSheet("color:#ff8fb0"); f->addRow(err); auto *b = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel); b->button(QDialogButtonBox::Save)->setText(QObject::tr("Speichern")); b->button(QDialogButtonBox::Save)->setObjectName("primary"); b->button(QDialogButtonBox::Cancel)->setText(QObject::tr("Abbrechen")); f->addRow(b); QObject::connect(b, &QDialogButtonBox::rejected, &d, &QDialog::reject); QObject::connect(b, &QDialogButtonBox::accepted, &d, [&d, err, check] { const QString e = check(); e.isEmpty() ? d.accept() : err->setText(e); }); d.setMinimumWidth(460); f->setContentsMargins(20, 18, 20, 16); f->setVerticalSpacing(10); return d.exec() == QDialog::Accepted; }
void MainWindow::editFirewallPath(bool rule, int row)
{
    const auto &cfg = m_e->cfg;
    if (row < 0 || (rule ? row >= int(cfg.rules.size()) : row >= m_allowed->rowCount())) return;
    const QString old = rule ? cfg.rules[size_t(row)].path : m_allowed->item(row, 0)->data(Qt::UserRole).toString();
    if (!rule && old.compare("system", Qt::CaseInsensitive) == 0) return;
    QDialog d(this); d.setObjectName("firewallPathDialog"); d.setWindowTitle(tr("Programmpfad ändern")); auto *f = new QFormLayout(&d);
    auto *path = new QLineEdit(old); path->setObjectName("firewallPath"); path->setPlaceholderText(rule ? tr("Leer = alle Programme") : tr("Pfad zur Programmdatei"));
    auto *pick = button(tr("Wählen …"), [&] { const QString p = QFileDialog::getOpenFileName(&d, tr("Programm wählen"), QFileInfo(path->text()).absolutePath(), tr("Programme (*.exe)")); if (!p.isEmpty()) path->setText(QDir::toNativeSeparators(p)); });
    auto *line = new QHBoxLayout; line->addWidget(path); line->addWidget(pick); f->addRow(tr("Programm"), line);
    if (!runForm(d, f, [&] {
        const QString p = path->text().trimmed();
        if (p.isEmpty() && !rule) return tr("Bitte eine Programmdatei wählen.");
        if (p.isEmpty() && !cfg.rules[size_t(row)].ip.isEmpty()) return QString();
        if (p.isEmpty() && !cfg.rules[size_t(row)].lport) return tr("Diese Regel braucht ein Programm, eine IP-Adresse oder einen eigenen Port.");
        if (!p.isEmpty() && (!QFileInfo(p).isFile() || QFileInfo(p).suffix().compare("exe", Qt::CaseInsensitive))) return tr("Bitte eine vorhandene EXE-Datei wählen.");
        if (Config::key(p) == Config::key(QCoreApplication::applicationFilePath())) return tr("NetMonitor selbst lässt sich nicht sperren.");
        if (!rule && Config::key(p) != Config::key(old) && cfg.programs().contains(Config::key(p))) return tr("Dieses Programm steht schon in den Firewall-Regeln.");
        return QString();
    })) return;
    const QString p = path->text().trimmed();
    if (rule) m_e->changeRulePath(row, p);
    else m_e->changeProgramPath(old, p);
}
void MainWindow::exportRules()
{
    QString f = QFileDialog::getSaveFileName(this, tr("Regeln exportieren"), QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation) + "/NetMonitor-Firewall-" + QDate::currentDate().toString(Qt::ISODate) + store::Ext, tr("Regelsicherung") + " (*" + store::Ext + ")"); if (f.isEmpty()) return; if (!f.endsWith(store::Ext, Qt::CaseInsensitive)) f += store::Ext;
    QString e; const bool ok = rulestore::write(f, m_e->cfg.firewallJson(), &e); notify(ok ? tr("Regeln gespeichert: %1").arg(QDir::toNativeSeparators(f)) : tr("Speichern fehlgeschlagen: %1").arg(e), !ok);
}
void MainWindow::importRules()
{
    const QString f = QFileDialog::getOpenFileName(this, tr("Regeln importieren"), QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation), tr("Regelsicherung") + " (*" + store::Ext + ")"); if (f.isEmpty()) return; QJsonObject o; QString e; if (!rulestore::read(f, &o, &e)) return notify(tr("Import fehlgeschlagen: %1").arg(e), true);
    QMessageBox q(QMessageBox::Question, tr("Regeln importieren"), tr("Die Datei enthält %1 Regeln und %2 fürs Internet erlaubte Programme.").arg(o["rules"].toArray().size()).arg(o["allowedOut"].toArray().size()), QMessageBox::NoButton, this); q.setInformativeText(tr("Nur Dateien importieren, denen du vertraust: Sie bestimmen, welche Programme ohne Nachfrage ins Internet dürfen. Der jetzige Stand bleibt unter „Frühere Versionen“ erhalten."));
    auto *all = q.addButton(tr("Alles ersetzen"), QMessageBox::AcceptRole), *add = q.addButton(tr("Zu meinen hinzufügen"), QMessageBox::AcceptRole); q.setDefaultButton(q.addButton(tr("Abbrechen"), QMessageBox::RejectRole)); q.exec(); if (q.clickedButton() != all && q.clickedButton() != add) return; m_e->restoreRules(o, q.clickedButton() == add); fillPrograms(); notify(tr("Regeln übernommen."), false);
}
void MainWindow::ruleVersions()
{
    QDialog q(this); q.setWindowTitle(tr("Frühere Versionen der Firewallregeln")); q.resize(620, 440); auto *l = new QVBoxLayout(&q); l->setContentsMargins(16, 16, 16, 16); l->addWidget(label(tr("NetMonitor sichert die Regeln nach jeder Änderung und behält die letzten %1 Stände.").arg(rulestore::Keep), "mute", true)); const auto v = rulestore::versions(Engine::backupDir()); const QJsonObject now = m_e->cfg.firewallJson();
    auto *t = listTable({tr("Gespeichert"), tr("Regeln"), tr("Erlaubte Programme"), ""}, {190, 90, 160, 120}, 3, tr("Noch keine Sicherung.")); t->setRowCount(int(v.size())); for (int i = 0; i < int(v.size()); ++i) { const auto &x = v[size_t(i)]; QJsonObject o; const bool same = rulestore::read(x.file, &o, nullptr) && o == now; int c = 0; for (const QString &s : {QLocale().toString(QDateTime::fromMSecsSinceEpoch(x.at), QLocale::ShortFormat), QString::number(x.rules), QString::number(x.programs), same ? tr("aktueller Stand") : QString()}) t->setItem(i, c++, new QTableWidgetItem(s)); } l->addWidget(t, 1);
    auto *b = new QHBoxLayout; auto *go = button(tr("Diesen Stand wiederherstellen"), [&] { const int r = t->currentRow(); if (r < 0) return; QJsonObject o; QString e; if (!rulestore::read(v[size_t(r)].file, &o, &e)) return notify(e, true); m_e->restoreRules(o, false); fillPrograms(); notify(tr("Regeln vom %1 wiederhergestellt.").arg(t->item(r, 0)->text()), false); q.accept(); }); go->setObjectName("primary"); go->setEnabled(false); connect(t, &QTableWidget::itemSelectionChanged, go, [=] { go->setEnabled(t->currentRow() >= 0); }); b->addWidget(go); b->addStretch(); b->addWidget(button(tr("Schließen"), [&] { q.reject(); })); l->addLayout(b); q.exec();
}
void MainWindow::editRule(bool allow)
{
    QDialog d(this); d.setWindowTitle(allow ? tr("Port freigeben") : tr("Verbindung sperren")); auto *f = new QFormLayout(&d);
    auto *own = new QComboBox; own->setEditable(true); own->addItem({}); QSet<QString> seen; // Auswahl: worauf der PC gerade lauscht
    auto rows = winsys::connections(); std::sort(rows.begin(), rows.end(), [](auto &x, auto &y) { return x.lport < y.lport; });
    for (const auto &r : rows) { if (!(r.listening || r.proto == 17) || r.lport >= 49152 || (!r.lip.v6 && r.lip.b[0] == 127)) continue; const QString t = QStringLiteral("%1   %2, %3").arg(r.lport).arg(winsys::process(r.pid).label(), protoName(r.proto)); if (!seen.contains(t)) { seen.insert(t); own->addItem(t, QStringList{QString::number(r.lport), QString::number(r.proto)}); } }
    own->setCurrentIndex(0); own->lineEdit()->setPlaceholderText(allow ? tr("z. B. 27015 oder 27000-27050") : tr("Leer = alle")); own->setMaxVisibleItems(18);
    auto *proto = new QComboBox; proto->addItem(tr("TCP und UDP"), 0); proto->addItem("TCP", 6); proto->addItem("UDP", 17);
    connect(own, &QComboBox::activated, &d, [=] { const auto v = own->currentData().toStringList(); if (v.size() == 2) { own->setEditText(v[0]); proto->setCurrentIndex(proto->findData(v[1].toInt())); } });
    auto *path = new QLineEdit, *ip = new QLineEdit; path->setPlaceholderText(tr("Leer = alle Programme")); auto *row = new QHBoxLayout; row->addWidget(path); row->addWidget(button(tr("Wählen …"), [&] { const QString p = QFileDialog::getOpenFileName(&d, tr("Programm wählen"), "C:/Program Files", tr("Programme (*.exe)")); if (!p.isEmpty()) path->setText(QDir::toNativeSeparators(p)); }));
    auto *who = new QComboBox; who->addItems({tr("Nur Heimnetz"), tr("Alle, auch aus dem Internet"), tr("Nur diese IP-Adresse:")}); if (!allow) who->setCurrentIndex(2);
    ip->setPlaceholderText(allow ? tr("z. B. 192.168.0.50") : tr("Leer = alle Adressen")); const auto sync = [=] { ip->setVisible(!allow || who->currentIndex() == 2); }; connect(who, &QComboBox::currentIndexChanged, &d, sync);
    auto *port = new QSpinBox; port->setRange(0, 65535); port->setSpecialValueText(tr("Alle")); auto *dir = new QComboBox; dir->addItems({tr("Beide Richtungen"), tr("Nur raus"), tr("Nur rein")});
    auto *time = new QComboBox; time->addItem(tr("Dauerhaft"), 0); time->addItem(tr("1 Stunde"), 60); time->addItem(tr("4 Stunden"), 240); time->addItem(tr("24 Stunden"), 1440);
    f->addRow(allow ? tr("Port oder Bereich") : tr("Eigener Port"), own); f->addRow(tr("Protokoll"), proto); f->addRow(tr("Programm"), row);
    if (allow) { auto *w = new QVBoxLayout; w->addWidget(who); w->addWidget(ip); f->addRow(tr("Wer darf zugreifen"), w); } else { f->addRow(tr("IP-Adresse"), ip); f->addRow(tr("Port der Gegenstelle"), port); f->addRow(tr("Richtung"), dir); }
    f->addRow(tr("Dauer"), time); sync();
    if (allow) f->addRow(label(tr("Gilt, solange NetMonitor läuft. Für Zugriffe aus dem Internet muss der Port zusätzlich im Router weitergeleitet werden."), "mute", true));
    int from = 0, to = 0;
    if (!runForm(d, f, [&]() -> QString {
        const QString p = path->text().trimmed(), a = ip->text().trimmed(), o = own->currentText().trimmed(); from = to = 0;
        if ((allow || !o.isEmpty()) && !FwRule::parsePorts(o, from, to)) return tr("Bitte einen Port von 1 bis 65535 oder einen Bereich wie 27000-27050 angeben.");
        if (!allow && p.isEmpty() && a.isEmpty() && !from) return tr("Bitte Programm, IP-Adresse oder eigenen Port angeben.");
        if (!p.isEmpty() && !QFileInfo(p).isFile()) return tr("Diese Programmdatei gibt es nicht.");
        if ((!allow || who->currentIndex() == 2) && ((allow && a.isEmpty()) || (!a.isEmpty() && Ip::parse(a).isNull()))) return tr("Das ist keine gültige IP-Adresse."); return {}; })) return;
    const QString a = allow && who->currentIndex() != 2 ? QString() : ip->text().trimmed(); FwRule r{path->text().trimmed(), a.isEmpty() ? a : Ip::parse(a).str(), {}, allow ? 0 : port->value(), allow ? 2 : dir->currentIndex()};
    r.allow = allow; r.lport = from; r.lportTo = to; r.proto = proto->currentData().toInt(); r.lanOnly = allow && who->currentIndex() == 0; block(r, false, time->currentData().toInt());
}
void MainWindow::editProxy(int r)
{
    auto &v = m_e->cfg.proxies; const ProxyDef o = r >= 0 ? v[size_t(r)] : ProxyDef{}; QDialog d(this); d.setWindowTitle(r >= 0 ? tr("Proxy bearbeiten") : tr("Proxy hinzufügen")); auto *f = new QFormLayout(&d); auto *name = new QLineEdit(o.name), *host = new QLineEdit(o.host), *user = new QLineEdit(o.user), *pass = new QLineEdit(o.pass); pass->setEchoMode(QLineEdit::Password); auto *type = new QComboBox; type->addItem("SOCKS5", "socks5"); type->addItem("HTTP", "http"); type->setCurrentIndex(type->findData(o.type)); auto *port = new QSpinBox; port->setRange(1, 65535); port->setValue(o.port); name->setPlaceholderText(tr("z. B. Tor oder Mein Server")); host->setPlaceholderText(tr("z. B. 127.0.0.1")); user->setPlaceholderText(tr("Optional")); pass->setPlaceholderText(tr("Optional"));
    f->addRow(tr("Name"), name); f->addRow(tr("Art"), type); f->addRow(tr("Server"), host); f->addRow(tr("Port"), port); f->addRow(tr("Benutzer"), user); f->addRow(tr("Passwort"), pass);
    if (!runForm(d, f, [&]() -> QString { const QString n = name->text().trimmed(); if (n.isEmpty() || host->text().trimmed().isEmpty()) return tr("Bitte Name und Server angeben."); if (n == "direct" || n == "block" || (n != o.name && m_e->cfg.proxy(n))) return tr("Dieser Name ist schon vergeben."); return {}; })) return;
    const ProxyDef p{name->text().trimmed(), type->currentData().toString(), host->text().trimmed(), user->text(), pass->text(), port->value()}; if (r >= 0) { v[size_t(r)] = p; for (auto &x : m_e->cfg.routes) if (x.target == o.name) x.target = p.name; if (m_e->cfg.defaultTarget == o.name) m_e->cfg.defaultTarget = p.name; } else v.push_back(p); m_e->routesChanged();
}
void MainWindow::editRoute()
{
    QDialog d(this); d.setWindowTitle(tr("Umleitungsregel")); auto *f = new QFormLayout(&d); auto *exe = new QComboBox; exe->setEditable(true); QSet<QString> seen; for (const auto &x : m_e->table().flows()) if (!x->proc.exe.isEmpty()) seen.insert(x->proc.exe); QStringList l(seen.begin(), seen.end()); l.sort(Qt::CaseInsensitive); exe->addItem({}); exe->addItems(l); exe->lineEdit()->setPlaceholderText(tr("Leer = alle Programme")); auto *dom = new QLineEdit; dom->setPlaceholderText(tr("Leer = alle, sonst z. B. example.org")); auto *t = new QComboBox; for (const auto &p : m_e->cfg.proxies) t->addItem(tr("Über %1").arg(p.name), p.name); t->addItem(tr("Direkt"), "direct"); t->addItem(tr("Sperren"), "block"); f->addRow(tr("Programm"), exe); f->addRow(tr("Domain"), dom); f->addRow(tr("Ziel"), t);
    if (runForm(d, f, [&]() -> QString { return exe->currentText().trimmed().isEmpty() && dom->text().trimmed().isEmpty() ? tr("Bitte Programm oder Domain angeben.") : QString(); })) routeTo(exe->currentText().trimmed(), dom->text().trimmed().toLower(), t->currentData().toString());
}
