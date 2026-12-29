#pragma once
#include "linepage.h"

/** Weg der Daten: Internet, FRITZ!Box, Heimnetz. Die Punkte fließen nach dem gemessenen Durchsatz. */
class BoxFlow : public AnimView {
public:
    explicit BoxFlow(const home::RouterLink &l) : m_l(l) { setFixedHeight(118); }
    void pulse() { m_pulse = 0; } // kurzer Ring um die Box, wenn sie gefragt wird
protected:
    void step(double dt) override; void paintEvent(QPaintEvent *) override;
private:
    struct Dot { double t, y; bool up; }; const home::RouterLink &m_l; std::vector<Dot> m_dots; double m_down = 0, m_up = 0, m_dueDown = 0, m_dueUp = 0, m_pulse = 1, m_link = 0;
};
/** Durchsatz einer Richtung über 60 Sekunden, jede mit eigener Skala. */
class BoxRate : public AnimView {
public:
    BoxRate(const home::RouterLink &l, bool up, const QString &name) : m_l(l), m_up(up), m_name(name) { setMinimumHeight(158); setMouseTracking(true); }
protected:
    void step(double dt) override; void paintEvent(QPaintEvent *) override; void mouseMoveEvent(QMouseEvent *e) override; void leaveEvent(QEvent *) override { m_hover = -1; }
private:
    const home::RouterLink &m_l; bool m_up; QString m_name; double m_shown = 0, m_top = 1, m_hover = -1;
};
QString mbitText(double mbit); // "93,4 Mbit/s", -1: "–"
