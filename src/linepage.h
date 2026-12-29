#pragma once
#include "engine.h"
#include <QElapsedTimer>
#include <QJsonArray>
#include <QTimer>
#include <QWidget>

class QComboBox; class QLabel; class QPushButton; class QStackedWidget; class QTableWidget;

/** Grundlage der animierten Ansichten: läuft nur, solange sie sichtbar sind. */
class AnimView : public QWidget {
public:
    AnimView();
protected:
    virtual void step(double dt) = 0;
    void showEvent(QShowEvent *) override { m_clock.restart(); m_timer.start(m_calm ? 500 : 33); }
    void hideEvent(QHideEvent *) override { m_timer.stop(); }
    double ease(double dt, double speed) const { return m_calm ? 1 : 1 - std::exp(-dt * speed); }
    bool m_calm = false; double m_time = 0;
private:
    QTimer m_timer; QElapsedTimer m_clock;
};
class PingView : public AnimView {
public:
    explicit PingView(Engine *e) : m_e(e) { setMinimumHeight(210); }
protected:
    void step(double dt) override; void paintEvent(QPaintEvent *) override;
private:
    Engine *m_e; double m_top = 20;
};
/** Bufferbloat-Test: Pakete fließen durch den Router, dessen Warteschlange sich sichtbar füllt. */
class BloatView : public AnimView {
public:
    BloatView() { setMinimumHeight(380); }
    void reset(); void phase(int p); void latency(double ms); void speed(double bps) { m_target = bps; } void finish(const BloatTest::Result &r, bool ok);
protected:
    void step(double dt) override; void paintEvent(QPaintEvent *) override;
private:
    struct Dot { double t, y; bool out, ping = false; }; struct Point { double t, ms; int phase; };
    std::vector<Dot> m_dots; std::vector<Point> m_pts; QElapsedTimer m_run; int m_phase = 0; double m_target = 0, m_speed = 0, m_ms = 0, m_shownMs = 0, m_idle = 0, m_fill = 0, m_due = 0, m_top = 40, m_pop = 0; bool m_ok = false; BloatTest::Result m_r;
};
class HistoryView : public AnimView {
public:
    HistoryView() { setMinimumHeight(290); setMouseTracking(true); }
    void set(std::vector<History::Point> v, qint64 width);
protected:
    void step(double dt) override; void paintEvent(QPaintEvent *) override; void mouseMoveEvent(QMouseEvent *e) override; void leaveEvent(QEvent *) override { m_hover = -1; }
private:
    double left() const { return 64; } double barWidth() const { return (width() - left() - 8) / std::max<double>(1, double(m_v.size())); }
    std::vector<History::Point> m_v; qint64 m_width = 60; double m_grow = 0; int m_hover = -1;
};

/** Seite "Leitung": Überwachung, Lasttest, Verlauf und Optimierung. */
class ShapePage; class StabilityPage; class StatsPage;
class LinePage : public QWidget {
    Q_OBJECT
public:
    explicit LinePage(Engine *e);
    void showTab(int i); bool testing() const { return m_test.phase() != BloatTest::Off && m_test.phase() != BloatTest::Done; }
    void demo(); // Beispieldaten für Bildschirmfotos
signals:
    void message(const QString &text, bool error); void testRunning(bool on);
private:
    QWidget *buildMonitor(); QWidget *buildBloat(); QWidget *buildHistory(); QWidget *buildTune();
    void stats(); void fillHistory(); void readTcp(const QJsonArray &set = QJsonArray()); void showResult(const QString &err); void fillBloat(const BloatTest::Result &r); void findMtu(); void setMtu(int mtu);
    QJsonArray tcpChanges(const QJsonObject &want) const;
    Engine *m_e; ShapePage *m_shape; StabilityPage *m_stable; StatsPage *m_stats; QStackedWidget *m_tabs; std::vector<QPushButton *> m_tabButtons; QLabel *m_tile[4]{}, *m_hint, *m_bloatText, *m_bloatTiles[5]{}, *m_sum, *m_mtuText, *m_tcpState; QTableWidget *m_live, *m_progs; PingView *m_ping; BloatView *m_bloat; HistoryView *m_hist; QComboBox *m_range; QPushButton *m_start, *m_mtuSet, *m_mtuFind, *m_tcpApply, *m_tcpBack, *m_tcpBest; BloatTest m_test; QHash<QString, QComboBox *> m_tcp; QJsonObject m_tcpNow; int m_mtu = 0; bool m_tcpRead = false; std::unique_ptr<QThread> m_worker;
public:
    ~LinePage() override { if (m_worker) m_worker->wait(); }
};
