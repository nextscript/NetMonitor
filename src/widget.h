#pragma once
#include <QElapsedTimer>
#include <QTimer>
#include <QWidget>
#include <deque>

/** Kleines Glasfenster mit Download und Upload; liegt auf dem Desktop hinter allen Apps, frei verschiebbar. */
class TrafficWidget : public QWidget {
    Q_OBJECT
public:
    TrafficWidget();
    void push(double down, double up); // einmal pro Sekunde
    void place(const QPoint &saved, bool hasSaved);
signals:
    void moved(const QPoint &pos);
    void openWanted();
    void hideWanted();
protected:
    bool nativeEvent(const QByteArray &type, void *message, qintptr *result) override;
    void paintEvent(QPaintEvent *) override;
    void showEvent(QShowEvent *) override;
    void hideEvent(QHideEvent *) override { m_timer.stop(); }
    void mousePressEvent(QMouseEvent *e) override;
    void mouseMoveEvent(QMouseEvent *e) override;
    void mouseReleaseEvent(QMouseEvent *e) override;
    void mouseDoubleClickEvent(QMouseEvent *) override { m_drag = false; emit openWanted(); }
    void contextMenuEvent(QContextMenuEvent *e) override;
    void enterEvent(QEnterEvent *) override { m_over = true; }
    void leaveEvent(QEvent *) override { m_over = false; }
private:
    struct Line { std::deque<double> v; double shown = 0, top = 5000, phase = 0; };
    void step();
    void row(QPainter &p, const Line &l, const QColor &c, double y, bool down);
    void glass();
    Line m_line[2]; QTimer m_timer; QElapsedTimer m_clock, m_since; QPoint m_grab, m_start; bool m_drag = false, m_over = false, m_calm = false; double m_time = 0, m_hover = 0, m_fade = 0;
};
