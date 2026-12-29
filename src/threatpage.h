#pragma once
#include "engine.h"
#include <QAbstractButton>
#include <QVariantAnimation>
#include <QDialog>
#include <QPointer>
#include <QWidget>
class QBoxLayout; class QCheckBox; class QLabel; class QProgressBar; class QPushButton; class QTableWidget;

/** Schalter mit Schieber; bedient sich wie ein Kontrollkästchen. */
class Switch : public QAbstractButton {
    Q_OBJECT
public:
    explicit Switch(const QString &name); QSize sizeHint() const override { return {46, 26}; }
protected:
    void paintEvent(QPaintEvent *) override;
private:
    QVariantAnimation m_slide; // Knopf gleitet beim Umschalten
};
/** Gezeichnete Symbole der Seite; die Farbe zeigt den Zustand, der Text daneben sagt ihn. */
class Glyph : public QWidget {
public:
    enum Kind { Shield, Good, Warning, Bad, Idle }; explicit Glyph(Kind k, int size); void set(Kind k, const QColor &c); Kind kind() const { return m_kind; } static void draw(QPainter &p, Kind k, const QRectF &r, const QColor &c);
protected:
    void paintEvent(QPaintEvent *) override;
private:
    Kind m_kind; QColor m_color;
};
/** Ausnahmen des Bedrohungsschutzes ansehen, hinzufügen und entfernen. */
class ThreatExceptions : public QDialog {
    Q_OBJECT
public:
    ThreatExceptions(Engine *e, QWidget *parent); static bool add(Engine *e, QWidget *parent, const QString &net = {}, int dir = 0);
private:
    void fill(); Engine *m_e; QTableWidget *m_table; QPushButton *m_remove;
};
/** IP-Schutz, Sperrlisten und letzte Treffer. */
class ThreatPage : public QWidget {
    Q_OBJECT
public:
    explicit ThreatPage(Engine *e); void fill(); QDialog *details();
signals:
    void message(const QString &text, bool error);
protected:
    void showEvent(QShowEvent *) override { fill(); } void resizeEvent(QResizeEvent *) override;
private:
    void fillHits(); void change(const std::function<void(threat::Settings &)> &f); const threat::Hit *picked() const;
    Engine *m_e; std::vector<threat::Hit> m_hits; QBoxLayout *m_top; Glyph *m_shield, *m_mark[threat::Families]; Switch *m_on; QLabel *m_text, *m_state, *m_data[threat::Families], *m_when, *m_from, *m_demo, *m_source; QPushButton *m_log, *m_block, *m_update, *m_clear, *m_more; QCheckBox *m_in, *m_out; QProgressBar *m_progress; QTableWidget *m_table; QPointer<QDialog> m_details;
};
