#pragma once
#include "linepage.h"
#include <QDialog>

class QCheckBox; class QGridLayout; class QLabel; class QPushButton; class QSplitter; class QTableWidget;

/** Auswahl, wenn hinter einem Punkt der Grafik mehrere Verbindungen stecken. */
class FlowChooser : public QDialog {
    Q_OBJECT
public:
    explicit FlowChooser(const std::vector<FlowPtr> &flows, QWidget *parent = nullptr);
signals:
    void picked(quint64 id);
private:
    void take(); QTableWidget *m_list;
};

/** Zeichnet die Stationen untereinander. Durchgezogen: belegt, gestrichelt: nicht bestätigt. */
class PathChain : public AnimView {
    Q_OBJECT
public:
    struct Row { cpath::Node node; QString head, title, sub, note, right, rightSub; QColor color; };
    PathChain(); void show(std::vector<Row> rows); int selected() const { return m_sel; } void select(int i); const std::vector<Row> &rows() const { return m_rows; } bool running = false;
signals:
    void picked(int row);
protected:
    void step(double dt) override; void paintEvent(QPaintEvent *) override; void mousePressEvent(QMouseEvent *e) override; void mouseMoveEvent(QMouseEvent *e) override; void leaveEvent(QEvent *) override { m_hover = -1; } void keyPressEvent(QKeyEvent *e) override; void resizeEvent(QResizeEvent *) override { layoutRows(); }
private:
    void layoutRows(); int at(const QPointF &p) const; bool narrow() const { return width() < 430; }
    std::vector<Row> m_rows; std::vector<double> m_y, m_seen; int m_sel = 0, m_hover = -1; double m_flow = 0;
};

/** Verbindungspfad einer Verbindung: Endpunkte, Windows-Route und gemessene Stationen. */
class PathView : public QDialog {
    Q_OBJECT
public:
    PathView(Engine *e, const cpath::Endpoint &p, std::function<FlowPtr(quint64)> find, QWidget *parent = nullptr); ~PathView() override;
    quint64 flow() const { return m_p.flow; } const cpath::Endpoint &endpoint() const { return m_p; } const cpath::Verdict &verdict() const { return m_v; } const cpath::State &state() const { return m_s; } bool outdated() const { return m_old; } PathChain *chain() const { return m_chain; }
    void refresh();
protected:
    void resizeEvent(QResizeEvent *e) override;
private:
    void look(); void measure(bool fresh); void halt(); void take(quint64 viewer); void rebuild(); void fillDetail(); void askNames(); GeoInfo geo(const Ip &ip); cpath::Order order() const; QString selectedIp() const;
    Engine *m_e; cpath::Endpoint m_p; std::function<FlowPtr(quint64)> m_find; cpath::Route m_r; cpath::Facts m_f; cpath::Verdict m_v; cpath::State m_s; QString m_key; bool m_have = false, m_old = false; quint64 m_viewer = 0; QHash<QString, GeoInfo> m_geo; QTimer m_tick;
    QLabel *m_head, *m_sub, *m_chip[3], *m_why, *m_status, *m_detail; PathChain *m_chain; QSplitter *m_split; QCheckBox *m_names; QPushButton *m_go, *m_stop, *m_copy, *m_close; QGridLayout *m_buttons; bool m_tight = false; void arrange(bool tight);
};
