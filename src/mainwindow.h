#pragma once
#include "netview.h"
#include "pathview.h"
#include "widget.h"
#include "adapterpage.h"
#include "linepage.h"
#include "diagpage.h"
#include "homepage.h"
#include "updater.h"
#include <QMainWindow>
#include <QPointer>
#include <QSystemTrayIcon>
#include <deque>

class DnsPage; class QButtonGroup; class QCheckBox; class QComboBox; class QLabel; class QLineEdit; class QListView; class QMenu; class QPushButton; class QSplitter; class QStackedWidget; class QTableView; class QTableWidget; class QTabBar;

class SpeedGraph : public QWidget {
public:
    using QWidget::QWidget;
    void push(double d, double u) { m_v.emplace_front(d, u); if (m_v.size() > 120) m_v.pop_back(); update(); }
protected:
    void paintEvent(QPaintEvent *) override;
private:
    std::deque<std::pair<double, double>> m_v;
};

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(Engine *e);
    void reveal();
    void quit(); bool restart = false; // nach dem Beenden neu starten (Sprachwechsel)
    void showPage(int i);
    PathView *showConnectionPath(quint64 flowId); // gemeinsamer Einstieg für Tabelle, Grafik und Detail
    void fitTexts();
    DiagPage *diagPage() const { return m_diagPage; }
    DnsPage *dnsPage() const { return m_dnsPage; }
    LinePage *linePage() const { return m_linePage; }
    Engine *engine() const { return m_e; } void showFirewallTab(int i) { m_fwTabs->setCurrentIndex(i); }
    AdapterPage *adapterPage() const { return m_adapterPage; }
    void prepareQuit() { m_quit = true; }
protected:
    void closeEvent(QCloseEvent *e) override;
    void moveEvent(QMoveEvent *) override { if (isVisible()) m_saveGeo.start(600); }
    void resizeEvent(QResizeEvent *e) override { QMainWindow::resizeEvent(e); tighten(width() < m_roomy); if (isVisible()) m_saveGeo.start(600); }
private:
    void tighten(bool on); int m_roomy = 0; bool m_tight = false; // schmales Fenster: Kopfzeile rückt zusammen
    QWidget *buildHeader(); QWidget *buildNet(); QWidget *buildFirewall(); QWidget *buildRouting(); QWidget *buildSettings(); void buildTray();
    void refresh(); void refilter(); void notify(const QString &text, bool error);
    void setProc(const QString &label); void select(quint64 id); void showDetail();
    void menuFor(const QString &label, quint64 flowId, const QPoint &at, const std::vector<quint64> &ids = {});
    void pickFlow(const std::vector<quint64> &ids, std::function<void(quint64)> then); // bei mehreren Verbindungen fragen, welche gemeint ist
    void addBlockMenu(QMenu *m, const FwRule &base); void addRouteMenu(QMenu *m, const QString &exe, const QString &domain);
    bool confirmProgram(const FwRule &r); void block(FwRule r, bool pause, int minutes = 0);
    void nextQuestion(); void exportRules(); void importRules(); void ruleVersions();
    void showWidget(bool on); void showDnsWidget(bool on);
    void fillPrograms(); void filterPrograms();
    void fillRules(); void fillRouting(); void fillAdapters(); void editRule(bool allow); void editFirewallPath(bool rule, int row); void editProxy(int row); void editRoute(); void routeTo(const QString &exe, const QString &domain, const QString &target);
    QString pathOf(const QString &label) const;

    QList<QPointer<PathView>> m_paths; QStackedWidget *m_fwTabs; QLabel *m_fwLight; Updater m_updater; bool m_noteUpdate = false; QCheckBox *m_catch; AdapterPage *m_adapterPage; LinePage *m_linePage; DiagPage *m_diagPage; DnsPage *m_dnsPage; QLineEdit *m_flowFind, *m_progFind; Engine *m_e; bool m_quit = false, m_paused = false, m_filling = false; Filter m_filter; quint64 m_sel = 0; quint32 m_detailPid = 0; QString m_detailExtra; ProcInfo m_newProc; QString m_progSearch; std::deque<Firewall::Drop> m_questions; QPointer<QDialog> m_question;
    FlowModel *m_flows; FlowFilter *m_flowFilter; PacketModel *m_packets; ProcModel *m_procs; ProcDelegate *m_procDelegate;
    QStackedWidget *m_pages, *m_tables; QButtonGroup *m_nav; NetView *m_net; SpeedGraph *m_graph; QLabel *m_down, *m_up, *m_note, *m_detail, *m_count, *m_fwState, *m_routeState; QWidget *m_noteBar, *m_detailBox; QPushButton *m_noteAct, *m_panic, *m_procChip, *m_dPause, *m_dBlock, *m_dMore, *m_dCut;
    QListView *m_procList; QTableView *m_flowTable, *m_packetTable; QTableWidget *m_rules, *m_allowed, *m_proxies, *m_routes; QComboBox *m_adapter, *m_default; QCheckBox *m_inbound, *m_ask, *m_routing; QSystemTrayIcon *m_tray; QButtonGroup *m_netTabs, *m_netQuick; QSplitter *m_split[2]; QAction *m_trayPanic, *m_trayWidget, *m_trayDnsWidget; QCheckBox *m_widgetBox; QTimer m_saveGeo; std::unique_ptr<TrafficWidget> m_widget; std::unique_ptr<DnsWidget> m_dnsWidget;
};
