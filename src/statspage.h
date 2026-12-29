#pragma once
#include "engine.h"
#include <QWidget>
class QComboBox; class QLabel; class QTableWidget;

/** Wochentag mal Stunde: Wann ist die Leitung schlecht? */
class HeatView : public QWidget {
public:
    HeatView() { setMinimumHeight(250); setMouseTracking(true); }
    static constexpr int Enough = 20; // Minuten je Stunde und Wochentag, ab denen ein Wert zählt
    enum Metric { Bad, Ping, Jitter, Loss }; void set(const std::vector<History::Hour> &v, int metric) { m_v = v; m_metric = metric; update(); }
    static double value(const History::Hour &h, int metric); static QString shown(double v, int metric);
protected:
    void paintEvent(QPaintEvent *) override; void mouseMoveEvent(QMouseEvent *e) override;
private:
    QRectF cell(int day, int hour) const; std::vector<History::Hour> m_v; int m_metric = Bad;
};
/** Statistik: Heatmap und Datenlimits. */
class StatsPage : public QWidget {
    Q_OBJECT
public:
    explicit StatsPage(Engine *e);
    void fill();
protected:
    void showEvent(QShowEvent *) override { fill(); }
private:
    void fillHeat(); void fillLimits(); void edit(const QString &name); QString current() const;
    Engine *m_e; HeatView *m_heat; QComboBox *m_range, *m_metric; QLabel *m_worst; QTableWidget *m_limits;
};
