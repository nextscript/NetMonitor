#pragma once
#include <QElapsedTimer>
#include <QTimer>
#include <QWidget>
#include <deque>
#include <vector>
class DnsLink;

/** Kleines Glasfenster; liegt auf dem Desktop hinter allen Apps, frei verschiebbar. Den Inhalt malt die abgeleitete Klasse. */
class GlassWidget : public QWidget {
    Q_OBJECT
public:
    GlassWidget(const QSize &size, const QString &name, int fps);
    void place(const QPoint &saved, bool hasSaved, int below = 0); // below: so weit unter der oberen rechten Ecke, wenn nichts gespeichert ist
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
    virtual void advance(double dt, double k) = 0; virtual void content(QPainter &p) = 0; virtual double strength(int i) const = 0; virtual QColor shimmer(int i) const = 0; // k: Anteil, um den sich Werte in diesem Bild dem Ziel nähern; strength 0–1
    virtual std::vector<QRect> panes() const { return {rect()}; } // die Glasflächen; dazwischen ist nichts, auch keine Mausfläche
    bool m_calm = false; double m_time = 0;
private:
    void step(); void glass(); void pane(QPainter &p, const QSize &size, int n);
    QTimer m_timer; QElapsedTimer m_clock; QPoint m_grab, m_start; int m_pause; bool m_drag = false, m_over = false; double m_hover = 0, m_fade = 0;
};
/** Download und Upload. */
class TrafficWidget : public GlassWidget {
    Q_OBJECT
public:
    TrafficWidget();
    void push(double down, double up); // einmal pro Sekunde
protected:
    void advance(double dt, double k) override; void content(QPainter &p) override; double strength(int i) const override; QColor shimmer(int i) const override;
private:
    struct Line { std::deque<double> v; double shown = 0, top = 5000, phase = 0; };
    void row(QPainter &p, const Line &l, const QColor &c, double y, bool down);
    Line m_line[2]; QElapsedTimer m_since;
};
/** Die vier Kacheln des DNS-Dashboards für die letzten 24 Stunden, jede für sich auf dem Desktop; verschoben werden sie zusammen. */
class DnsWidget : public GlassWidget {
    Q_OBJECT
public:
    explicit DnsWidget(DnsLink *link); QString value(int i) const; QString sub(int i) const { return m_tile[i].sub; }
protected:
    void advance(double dt, double k) override; void content(QPainter &p) override; double strength(int i) const override; QColor shimmer(int i) const override; void showEvent(QShowEvent *e) override;
private:
    void fetch(); void describe(); std::vector<QRect> panes() const override; struct Tile { double goal = -1, shown = -1, flash = 0; QString sub; }; void put(int i, double v, const QString &sub);
    DnsLink *m_link; Tile m_tile[4]; QElapsedTimer m_last; bool m_asking = false;
};
