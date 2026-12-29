#pragma once
#include <QDateTime>
#include <QJsonObject>
#include <QVariantAnimation>
#include <QWidget>
#include <vector>

/** Zugelassene und blockierte Anfragen über die Zeit. */
class DnsChart : public QWidget {
public:
    DnsChart(); std::pair<double, double> drawn(int i) const { return m_now[size_t(i)]; }
    bool moving() const { return m_anim.state() == QAbstractAnimation::Running; }
    void set(const QJsonObject &stats); QString tip(int i) const; int at(double x) const;
protected:
    void paintEvent(QPaintEvent *) override; void mouseMoveEvent(QMouseEvent *e) override; void leaveEvent(QEvent *) override { m_hover = -1; update(); } void keyPressEvent(QKeyEvent *e) override;
private:
    QRectF plot() const; std::vector<std::pair<double, double>> m_v, m_old, m_now; QVariantAnimation m_anim; qint64 m_from = 0, m_step = 60; int m_hover = -1;
};
/** Balken je Kategorie mit Anzahl und Anteil. */
class DnsBars : public QWidget {
public:
    DnsBars(); void set(const QJsonObject &cats);
protected:
    void paintEvent(QPaintEvent *) override;
private:
    QJsonObject m_v; double m_sum = 0, m_old[5] = {}, m_now[5] = {}, m_goal[5] = {}; QVariantAnimation m_anim;
};
