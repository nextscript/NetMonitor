#pragma once
#include "dnslink.h"
#include "models.h"
#include <QtWidgets>

/** Gemeinsame Bausteine der Seite „DNS & Adblocker“. */
namespace dnsui {
inline const QColor Coral{"#ff7a6b"};
inline QLabel *text(const QString &t, const char *name = "", bool wrap = false) { auto *l = new QLabel(t); l->setObjectName(name); l->setWordWrap(wrap); l->setTextFormat(Qt::PlainText); return l; }
inline QPushButton *button(const QString &t, auto fn) { auto *b = new QPushButton(t); b->setAutoDefault(false); QObject::connect(b, &QPushButton::clicked, b, fn); return b; }
inline QVBoxLayout *card(QBoxLayout *to, int stretch = 0, const QString &title = {}) { auto *f = new QFrame; f->setObjectName("card"); auto *l = new QVBoxLayout(f); l->setContentsMargins(16, 12, 16, 14); l->setSpacing(9); to->addWidget(f, stretch); if (!title.isEmpty()) l->addWidget(text(title, "big")); return l; }
inline void tint(QLabel *l, const QColor &c) { const QString s = "color:" + c.name(); if (l->styleSheet() != s) l->setStyleSheet(s); }
inline void put(QLabel *l, const QString &t) { if (l->text() != t) l->setText(t); }
inline QString ms(double v) { return v < 0 ? QString("–") : QLocale().toString(v, 'f', v < 10 ? 1 : 0) + " ms"; }
inline QString number(double v) { return QLocale().toString(qlonglong(v)); }
inline QString percent(double part, double all) { return all > 0 ? QLocale().toString(100 * part / all, 'f', 1) + " %" : QString("–"); }
QString when(double t, bool seconds = false);        // heute nur die Uhrzeit, 0 = –
QString protocol(const QString &p); QString category(const QString &c); QString result(const QString &r); QString policy(const QString &p); QString health(const QString &s); QString reason(const QString &reason); QString resolverDetail(const QJsonObject &row); QString listName(const DnsLink *l, const QString &id); QString verdict(const DnsLink &l, const QJsonObject &answer);
QColor resultColor(const QString &r); QColor healthColor(const QString &s);
QString id();

bool calm(); // in Windows sind Animationen abgeschaltet
void roll(QLabel *l, double to, std::function<QString(double)> show); // Zahl zählt zum neuen Wert

struct Num : QTableWidgetItem { double v = 0; bool operator<(const QTableWidgetItem &o) const override { const auto *n = dynamic_cast<const Num *>(&o); return n ? v < n->v : QTableWidgetItem::operator<(o); } };
/** Tabelle, die beim Auffrischen Auswahl und Rollstand behält; in Spalte 0 steht unter UserRole die Kennung der Zeile. */
class Table : public QTableWidget {
public:
    Table(const QStringList &head, int stretch, const QString &hint = {}, int row = 30);
    void begin(int rows); void end(); QString picked() const; bool editing() const { return state() == EditingState; } QStringList allPicked() const;
    QTableWidgetItem *cell(int r, int c, const QString &t, const QString &tip = {}); void cell(int r, int c, double v, const QString &t); void key(int r, const QString &id);
    void widths(std::initializer_list<int> w); void glow(const QString &key, const QColor &c); QColor glowing(const QString &key) const; void setHint(const QString &t) { m_hint = t; viewport()->update(); }
protected:
    void paintEvent(QPaintEvent *e) override; void resizeEvent(QResizeEvent *e) override; QSize sizeHint() const override { return {300, 120}; }
private:
    QString m_hint, m_key; QList<int> m_want; int m_stretch; bool m_sort = false; QHash<QString, QPair<qint64, QColor>> m_glow; QTimer m_fade;
};
/** Bindestrich-Symbole im Stil der Seite, gezeichnet statt als Bild. */
class Sign : public QWidget {
public:
    enum Kind { Database, Block, List, Clock, Globe, Swap, Dot, Check, Shield }; explicit Sign(Kind k, int size, const QColor &c = ui::Mute) : m_kind(k), m_color(c) { setFixedSize(size, size); connect(&m_timer, &QTimer::timeout, this, QOverload<>::of(&QWidget::update)); } void set(const QColor &c) { if (c != m_color) { m_color = c; update(); } } void pulse(bool on); bool pulsing() const { return m_timer.isActive(); } static void draw(QPainter &p, Kind k, const QRectF &r, const QColor &c); static QIcon icon(Kind k, const QColor &c);
protected:
    void paintEvent(QPaintEvent *) override; void showEvent(QShowEvent *) override { pulse(m_pulse); } void hideEvent(QHideEvent *) override { m_timer.stop(); }
private:
    Kind m_kind; QColor m_color; bool m_pulse = false; QTimer m_timer; QElapsedTimer m_clock;
};
}
