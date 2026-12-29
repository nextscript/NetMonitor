#pragma once
#include "linepage.h"

/** Netzansicht: der Router in der Mitte, ringsum die Geräte. Hängt ein Gerät laut FRITZ!Box an einem Repeater, führt die Leitung dorthin. */
class MeshView : public AnimView {
    Q_OBJECT
public:
    explicit MeshView(Engine *e);
    struct Node { QString mac, ip, parent, name, kind, symbol, logo, link, tip; bool online = true, self = false, router = false, relay = false, fresh = false, net = false; QPointF pos, to; double in = 0, glow = 0; };
    QString provider; void show(std::vector<Node> n, bool internet, const QString &empty); QString selected() const { return m_sel; } void select(const QString &mac);
    /** Verteilt die Knoten auf Ringe; center ist die Nummer des mittleren Knotens. Liefert die halbe Größe des Bildes. */
    static QSizeF arrange(std::vector<Node> &n, int center);
signals:
    void picked(const QString &mac); void opened(const QString &mac); void menu(const QString &mac, const QPoint &at);
protected:
    void step(double dt) override; void paintEvent(QPaintEvent *) override; void mouseMoveEvent(QMouseEvent *) override; void mousePressEvent(QMouseEvent *) override; void mouseReleaseEvent(QMouseEvent *) override; void mouseDoubleClickEvent(QMouseEvent *) override; void wheelEvent(QWheelEvent *) override; void keyPressEvent(QKeyEvent *) override; void contextMenuEvent(QContextMenuEvent *) override; bool event(QEvent *) override;
private:
    int hit(const QPointF &p) const; int find(const QString &mac) const; double scale() const; QPointF map(const QPointF &p) const { return QPointF(width() / 2., height() / 2.) + m_pan + p * scale(); }
    Engine *m_e; std::vector<Node> m_n; int m_center = -1, m_hover = -1; QString m_sel, m_empty; QSizeF m_half{300, 200}; double m_zoom = 1; QPointF m_pan, m_grab; bool m_drag = false; QHash<QString, std::pair<double, double>> m_rate; double m_rated = -1;
};
