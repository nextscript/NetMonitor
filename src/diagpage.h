#pragma once
#include "diag.h"
#include "linepage.h"

class QLineEdit; class QVBoxLayout;

/** Tacho für den Speedtest. */
class GaugeView : public AnimView {
public:
    GaugeView() { setMinimumHeight(330); }
    void phase(int p) { m_phase = p; } void speed(double bps) { m_target = bps; }
protected:
    void step(double dt) override; void paintEvent(QPaintEvent *) override;
private:
    int m_phase = 0; double m_target = 0, m_speed = 0;
};
/** Weg zum Ziel als Kette von Stationen mit laufenden Paketen. */
class RouteView : public AnimView {
public:
    RouteView() { setFixedHeight(120); }
    diag::Trace trace; bool running = false;
    void show(const diag::Trace &t) { if (t.rounds > trace.rounds) { m_pulse = 0; m_answered = t.reached && t.hops.back().last >= 0; } trace = t; }
protected:
    void step(double dt) override { if (m_pulse < 2) m_pulse += dt * 2.4; } void paintEvent(QPaintEvent *) override;
private:
    double m_pulse = 2; bool m_answered = false;
};
/** Signalstärke und Belastung der Funkkanäle. */
class WlanView : public AnimView {
public:
    WlanView() { setMinimumHeight(300); }
    diag::Wlan data;
protected:
    void step(double dt) override { m_q += (data.quality - m_q) * ease(dt, 4); } void paintEvent(QPaintEvent *) override;
private:
    double m_q = 0;
};

class DiagPage : public QWidget {
    Q_OBJECT
public:
    explicit DiagPage(Engine *e);
    ~DiagPage() override;
    void showTab(int i);
    void demo(bool live = true); // live: auch echte Messungen starten
protected:
    void showEvent(QShowEvent *) override { showTab(current()); }
signals:
    void message(const QString &text, bool error);
private:
    int current() const;
    QWidget *buildSpeed(); QWidget *buildDns(); QWidget *buildRoute(); QWidget *buildWlan(); QWidget *buildAdapter(); QWidget *buildOutages();
    void work(std::function<void()> f); void trace(bool endless); void fillRoute(); void fillTests(); void fillOutages(); void fillWlan(); void runDns(); void runCheck(); void showDns();
    Engine *m_e; class DnsTestPage *m_dnsTest; class DnsCachePage *m_cache; class BurstPage *m_bursts; QStackedWidget *m_tabs; std::vector<QPushButton *> m_tabButtons; std::vector<std::unique_ptr<QThread>> m_threads; std::shared_ptr<std::atomic<bool>> m_quit = std::make_shared<std::atomic<bool>>(false), m_stopTrace;
    BloatTest m_test; GaugeView *m_gauge; QPushButton *m_speedStart, *m_dnsStart, *m_traceOnce, *m_traceLoop, *m_checkStart; QLabel *m_speedText, *m_speedTiles[4]{}, *m_dnsText, *m_routeText, *m_wlanText, *m_checkText, *m_outText; QTableWidget *m_tests, *m_dns, *m_route, *m_wlanList, *m_outages; QLineEdit *m_target; RouteView *m_chain; WlanView *m_wlan; QVBoxLayout *m_findings; std::vector<diag::DnsResult> m_dnsResults; QTimer m_wlanTimer; int m_wlanTick = 0; diag::Trace m_trace;
};
