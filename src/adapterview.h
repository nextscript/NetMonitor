#pragma once
#include "winsys.h"
#include <QElapsedTimer>
#include <QJsonArray>
#include <QTimer>
#include <QWidget>

/** Animierte Übersicht: der PC als Leiste, daran hängen die Adapter an Kabeln mit laufendem Verkehr. */
class AdapterView : public QWidget {
    Q_OBJECT
public:
    explicit AdapterView(QWidget *parent = nullptr);
    void setAdapters(const QJsonArray &a);
    void select(int index);
    void sample(); // einmal pro Sekunde
    QSize sizeHint() const override { return {std::max(400, int(m_cards.size()) * 206 + 14), 262}; }
signals:
    void picked(int index); void opened(int index);
protected:
    void paintEvent(QPaintEvent *) override;
    void mouseMoveEvent(QMouseEvent *e) override;
    void mousePressEvent(QMouseEvent *e) override; void mouseDoubleClickEvent(QMouseEvent *e) override;
    void leaveEvent(QEvent *) override { m_hover = -1; }
    void showEvent(QShowEvent *) override { m_clock.restart(); m_timer.start(m_calm ? 500 : 33); }
    void hideEvent(QHideEvent *) override { m_timer.stop(); }
    void keyPressEvent(QKeyEvent *e) override;
private:
    struct Dot { double t; bool out; };
    struct Card { int index = 0; QString name, desc, ip, status; double speed = 0, down = 0, up = 0, sd = 0, su = 0, glow = 0, in = 0; bool on = false, enabled = false; int kind = 0; std::vector<Dot> dots; double due[2] = {0, 0}; };
    QRectF rectOf(int i) const;
    void step();
    void symbol(QPainter &p, const QRectF &r, const Card &c, const QColor &col) const;
    std::vector<Card> m_cards; QHash<int, winsys::Counters> m_last; QElapsedTimer m_since, m_clock; QTimer m_timer; int m_sel = 0, m_hover = -1; double m_time = 0; bool m_calm = false;
};
