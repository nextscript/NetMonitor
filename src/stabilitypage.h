#pragma once
#include "linepage.h"
#include <QPixmap>

class QCheckBox; class QGridLayout; class QHBoxLayout; class QLineEdit; class QMenu; class QScrollArea; class QSpinBox; class QToolButton; class QVBoxLayout;

/** Der Weg zu einem Ziel: jeder Punkt ist eine echte Anfrage, sein Tempo kommt von der Antwortzeit, das Zittern der Leitung von der Schwankung. */
class ProbeLane : public AnimView {
public:
    ProbeLane(Stability *s, int target) : m_s(s), m_target(target) { setMinimumSize(160, 58); }
    void probed(quint32 seq); double jitter = 0;
protected:
    void step(double dt) override; void paintEvent(QPaintEvent *) override;
private:
    struct Dot { quint32 seq; double x = 0; bool back = false; int status = 0; double ms = -1, fade = 0; };
    Stability *m_s; int m_target; std::vector<Dot> m_dots; double m_wave = 0, m_ring = 1, m_shake = 0; QColor m_color;
};
/** Balken je Messung, alle Ziele auf einer Zeitachse. */
class StabilityView : public AnimView {
    Q_OBJECT
public:
    explicit StabilityView(Stability *s); enum Mode { Live, Whole, Free };
    void show(Mode m); void zoom(double factor, double at = -1); void jump(int target, qint64 t); void clear(); void fit(); Mode mode() const { return m_mode; } QString details() const;
    static QColor color(const stab::Settings &s, double ms); static const QColor Lost, Web;
signals:
    void modeChanged();
protected:
    void step(double dt) override; void paintEvent(QPaintEvent *) override; bool event(QEvent *e) override; void mouseMoveEvent(QMouseEvent *e) override; void mousePressEvent(QMouseEvent *e) override; void mouseReleaseEvent(QMouseEvent *) override; void leaveEvent(QEvent *) override; void wheelEvent(QWheelEvent *e) override; void keyPressEvent(QKeyEvent *e) override; void focusInEvent(QFocusEvent *e) override; void focusOutEvent(QFocusEvent *e) override;
private:
    void range(double &from, double &to) const; double right() const { return width() - 14.; } QRectF lane(int i) const; double x(qint64 t) const; double now() const; const stab::Probe *probe(int target, quint32 seq) const; void pick(const QPointF &p); void draw(QPainter &p); void select(int target, quint32 seq, bool reveal);
    static constexpr double Left = 58; Stability *m_s; Mode m_mode = Live; double m_span = 60000, m_from = 0, m_to = 0, m_top[3]{20, 20, 20}; int m_sel = -1; quint32 m_seq = 0; bool m_keys = false; QPointF m_drag{-1, -1}; double m_dragFrom = 0; QPixmap m_cache; QString m_key; double m_flash = 0;
};

class StabilityPage : public QWidget {
    Q_OBJECT
public:
    explicit StabilityPage(Engine *e); void demo(); std::function<bool()> otherLoad; // läuft schon ein anderer Lasttest?
signals:
    void message(const QString &text, bool error);
protected:
    void showEvent(QShowEvent *) override { layoutState(); }
private:
    QWidget *buildSetup(); void fillTargets(); void store(); void begin(bool load); void layoutState(); void refresh(); void buildLanes(); void save(bool json); void check();
    Engine *m_e; Stability *m_st; stab::Settings m_s; bool m_fill = false; int m_lanes = -1; QString m_laneId;
    QWidget *m_setup, *m_live, *m_targets; QVBoxLayout *m_targetList, *m_laneList; QLabel *m_state, *m_hint, *m_warn, *m_sum, *m_legend; QPushButton *m_start, *m_load, *m_pause, *m_stop, *m_export, *m_reset, *m_add, *m_chips[2]; QComboBox *m_minutes, *m_interval, *m_timeout, *m_method; QSpinBox *m_limit[3]; QCheckBox *m_compare; QAction *m_anon; StabilityView *m_view; QTableWidget *m_counts, *m_events; QToolButton *m_log; size_t m_shown = 0; quint64 m_version = ~0ull;
    struct Lane { ProbeLane *view; QLabel *address, *value[5]; }; std::vector<Lane> m_lane;
};
