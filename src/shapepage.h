#pragma once
#include "linepage.h"

class QCheckBox; class QDoubleSpinBox;

/** Programme fließen durch ein Ventil in die Leitung; je Richtung eine Bahn. */
class ShapeView : public AnimView {
public:
    explicit ShapeView(Engine *e) : m_e(e) { setMinimumHeight(250); }
    const shape::Driver::State *demo = nullptr; // nur für Bildschirmfotos
protected:
    void step(double dt) override; void paintEvent(QPaintEvent *) override;
private:
    const shape::Driver::State &state() const { return demo ? *demo : m_e->shapeState(); } bool on() const { return demo || m_e->shaping(); }
    struct Dot { double t; int lane; }; struct Lane { double v = 0, fill = 0; std::vector<int> ids; std::map<int, double> due; std::vector<Dot> dots; }; Engine *m_e; Lane m_l[2]; // ids: Programme auf den fünf Bahnen
};
class ShapePage : public QWidget {
    Q_OBJECT
public:
    explicit ShapePage(Engine *e);
    void demo();
signals:
    void message(const QString &text, bool error);
protected:
    void showEvent(QShowEvent *) override { fill(); live(); }
private:
    void fill(); void live(); void store(); void storeModes(); void calibrate(); void edit(const QString &path);
    Engine *m_e; ShapeView *m_view; QCheckBox *m_on, *m_dyn, *m_jit, *m_low, *m_game, *m_stream; QComboBox *m_mode; QDoubleSpinBox *m_down, *m_up, *m_reserve; QLabel *m_modes, *m_state, *m_hint; QPushButton *m_cal; QTableWidget *m_apps; BloatTest m_test; bool m_filling = false;
};
