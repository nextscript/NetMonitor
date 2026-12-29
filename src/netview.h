#pragma once
#include "models.h"
#include <QElapsedTimer>
#include <QTimer>
#include <QWidget>

/** "Nervensystem": PC-Kern, Prozesse und Gegenstellen als Äste, Pakete als Leuchtpunkte. */
class NetView : public QWidget {
    Q_OBJECT
public:
    explicit NetView(QWidget *parent = nullptr);
    void setFlows(const std::vector<FlowPtr> &flows, double down, double up);
    void addPackets(const std::vector<PacketRow> &rows);
    void setFrozen(bool f) { m_frozen = f; schedule(); }
signals:
    void procPicked(const QString &label);
    void flowPicked(quint64 id);
    void groupPicked(const std::vector<quint64> &ids);   // Knoten mit mehreren Verbindungen: erst wählen lassen
    void menuWanted(const QString &label, quint64 flowId, const QPoint &global, const std::vector<quint64> &ids);
protected:
    void paintEvent(QPaintEvent *) override;
    void resizeEvent(QResizeEvent *) override { layoutNodes(true); }
    void mouseMoveEvent(QMouseEvent *e) override;
    void mousePressEvent(QMouseEvent *e) override;
    void leaveEvent(QEvent *) override { m_hover = nullptr; }
    void showEvent(QShowEvent *) override { schedule(); }
    void hideEvent(QHideEvent *) override { m_timer.stop(); }
private:
    struct Node { bool isProc = false; QString id, label, sub, path; Node *parent = nullptr; int side = 1, count = 0; QPointF pos, target; double alpha = 0, rate = 0; bool ext = false; quint64 flow = 0; std::vector<quint64> flows; QColor color; }; // flow: für Regeln, 0 bei "weitere"; flows: alle enthaltenen Verbindungen
    using NodePtr = std::shared_ptr<Node>;
    struct Dot { std::weak_ptr<Node> host; bool out; double t, r; };
    struct Wave { std::weak_ptr<Node> node; double t; QColor c; };
    void schedule();
    void step();
    void layoutNodes(bool snap);
    Node *hit(const QPointF &p) const;
    QPointF along(const Node &h, double t) const;
    bool lit(const Node *n) const { return !m_hover || n == m_hover || n->parent == m_hover || m_hover->parent == n; }
    void core(QPainter &p, const QPointF &c);
    QMap<QString, NodePtr> m_procs, m_hosts; std::vector<QString> m_order; QHash<quint64, std::weak_ptr<Node>> m_route;
    std::vector<Dot> m_dots; std::vector<Wave> m_waves; Node *m_hover = nullptr; double m_down = 0, m_up = 0, m_level = 0, m_now = 0; bool m_known = false, m_frozen = false, m_calm = false;
    QTimer m_timer; QElapsedTimer m_clock; QPixmap m_glow[2], m_halo;
};
