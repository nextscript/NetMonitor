#include "linepage.h"
#include "keep.h"
#include "shapepage.h"
#include "stabilitypage.h"
#include "statspage.h"
#include "boxpage.h"
#include "models.h"
#include "netcfg.h"
#include <QtWidgets>
#include <cmath>
#define NOMINMAX
#include <windows.h>

static QLabel *text(const QString &t, const char *name = "", bool wrap = false) { auto *l = new QLabel(t); l->setObjectName(name); l->setWordWrap(wrap); l->setTextFormat(Qt::PlainText); return l; }
static QPushButton *button(const QString &t, auto fn) { auto *b = new QPushButton(t); QObject::connect(b, &QPushButton::clicked, b, fn); return b; }
static QFrame *box(QVBoxLayout *&l) { auto *f = new QFrame; f->setObjectName("card"); l = new QVBoxLayout(f); l->setContentsMargins(16, 14, 16, 14); l->setSpacing(9); return f; }
static QLabel *tile(QHBoxLayout *to, const QString &name) { QVBoxLayout *l; auto *f = box(l); l->setSpacing(2); l->addWidget(text(name, "mute")); auto *v = text("–"); v->setStyleSheet("font-size:22px;font-weight:600"); l->addWidget(v); to->addWidget(f, 1); return v; }
static QTableWidget *table(const QStringList &head, int stretch) { auto *t = new QTableWidget(0, int(head.size())); t->setHorizontalHeaderLabels(head); for (int i = 0; i < head.size(); ++i) t->horizontalHeaderItem(i)->setTextAlignment(Qt::AlignLeft | Qt::AlignVCenter); t->verticalHeader()->hide(); t->verticalHeader()->setDefaultSectionSize(28); t->setShowGrid(false); t->setAlternatingRowColors(true); t->setSelectionMode(QAbstractItemView::NoSelection); t->setEditTriggers(QAbstractItemView::NoEditTriggers); t->horizontalHeader()->setDefaultSectionSize(150); t->horizontalHeader()->setSectionResizeMode(stretch, QHeaderView::Stretch); return t; }
static QString ms(double v) { return v < 0 ? QObject::tr("keine Antwort") : QLocale().toString(v, 'f', v < 10 ? 1 : 0) + " ms"; }
static QString bits(double bytes) { const double b = bytes * 8; return b >= 1e9 ? QLocale().toString(b / 1e9, 'f', 2) + " Gbit/s" : QLocale().toString(b / 1e6, 'f', b < 1e7 ? 1 : 0) + " Mbit/s"; }
static QColor heat(double t) { t = std::clamp(t, 0., 1.); const QColor a = t < .5 ? ui::Down : ui::Up, b = t < .5 ? ui::Up : ui::Ext; const double k = t < .5 ? t * 2 : t * 2 - 1; return QColor(int(a.red() + (b.red() - a.red()) * k), int(a.green() + (b.green() - a.green()) * k), int(a.blue() + (b.blue() - a.blue()) * k)); }
static QColor alpha(QColor c, double a) { c.setAlphaF(float(std::clamp(a, 0., 1.))); return c; }

AnimView::AnimView() { BOOL anim = TRUE; SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &anim, 0); m_calm = !anim; connect(&m_timer, &QTimer::timeout, this, [this] { const double dt = std::min(.1, double(m_clock.restart()) / 1000); m_time += dt; step(dt); update(); }); }

// ---- Laufzeit
void PingView::step(double dt) { double t = 12; for (bool g : {true, false}) for (const auto &s : m_e->lineStats(g).v) t = std::max(t, s.ms * 1.25); m_top += (t - m_top) * ease(dt, 4); }
void PingView::paintEvent(QPaintEvent *)
{
    QPainter p(this); p.setRenderHint(QPainter::Antialiasing); const double L = 52, R = width() - 18., T = 12, B = height() - 24., now = double(QDateTime::currentMSecsSinceEpoch()) - 1000; QFont f = font(); f.setPixelSize(11); p.setFont(f);
    for (int i = 0; i <= 4; ++i) { const double y = B - (B - T) * i / 4; p.setPen(alpha(ui::Line, i ? .6 : 1)); p.drawLine(QPointF(L, y), QPointF(R, y)); p.setPen(ui::Mute); p.drawText(QRectF(0, y - 8, L - 8, 16), Qt::AlignRight | Qt::AlignVCenter, QLocale().toString(m_top * i / 4, 'f', m_top < 20 ? 1 : 0)); }
    p.drawText(QRectF(L, B + 5, 100, 16), tr("vor 60 s")); p.drawText(QRectF(R - 100, B + 5, 100, 16), Qt::AlignRight, tr("jetzt, in ms")); p.setClipRect(QRectF(L, 0, width() - L, height()));
    for (bool g : {true, false}) {
        const QColor c = g ? QColor("#6fa8ff") : ui::Down; const auto &v = m_e->lineStats(g).v; QPainterPath a; QPointF last; bool open = false;
        for (const auto &s : v) { const double x = R - (now - double(s.t)) * (R - L) / 60000; if (s.ms < 0) { open = false; if (!g) { QLinearGradient q(0, T, 0, B); q.setColorAt(0, alpha(ui::Ext, .1)); q.setColorAt(1, alpha(ui::Ext, .7)); p.fillRect(QRectF(x - 1.5, T, 3, B - T), q); } continue; } const QPointF n(x, B - s.ms / m_top * (B - T)); if (open) { const double m = (last.x() + n.x()) / 2; a.cubicTo(m, last.y(), m, n.y(), n.x(), n.y()); } else a.moveTo(n); last = n; open = true; }
        p.strokePath(a, QPen(alpha(c, .22), 6, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin)); p.strokePath(a, QPen(c, 1.9, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
        if (open) { const double r = 8 + std::sin(m_time * 4 + g) * 2; QRadialGradient q(last, r); q.setColorAt(0, alpha(c, .7)); q.setColorAt(1, alpha(c, 0)); p.setPen(Qt::NoPen); p.setBrush(q); p.drawEllipse(last, r, r); p.setBrush(Qt::white); p.drawEllipse(last, 2.2, 2.2); }
    }
}

// ---- Bufferbloat
void BloatView::reset() { m_dots.clear(); m_pts.clear(); m_run.start(); m_phase = 0; m_target = m_speed = m_ms = m_shownMs = m_idle = m_pop = 0; m_top = 40; m_r = {}; }
void BloatView::phase(int p) { if (p == BloatTest::Down) { std::vector<double> v; for (const auto &x : m_pts) v.push_back(x.ms); m_idle = std::max(0., LineStats::median(v)); } m_phase = p; }
void BloatView::latency(double v) { if (m_phase == BloatTest::Idle || m_phase == BloatTest::Rest) { if (!m_calm) m_dots.push_back({0, 0, true, true}); if (v < 0 && !m_calm) m_dots.back().out = true; } if (v < 0) return; m_ms = v; m_pts.push_back({double(m_run.elapsed()) / 1000, v, m_phase}); }
void BloatView::finish(const BloatTest::Result &r, bool ok) { m_r = r; m_ok = ok; m_phase = BloatTest::Done; m_target = 0; m_ms = std::max(0., r.idle); }
void BloatView::step(double dt)
{
    const double k = ease(dt, 5); m_speed += (m_target - m_speed) * k; m_shownMs += (m_ms - m_shownMs) * k; const bool load = m_phase == BloatTest::Down || m_phase == BloatTest::Up; const double add = load ? std::max(0., m_ms - m_idle) : 0; m_fill += (std::min(1., std::log10(1 + add) / std::log10(401.)) - m_fill) * ease(dt, 3);
    double t = 40; for (const auto &x : m_pts) t = std::max(t, x.ms * 1.15); m_top += (std::min(t, 2000.) - m_top) * k; if (m_phase == BloatTest::Done && m_ok) m_pop += (1 - m_pop) * ease(dt, 4);
    if (load && !m_calm) { m_due += dt * std::min(75., std::pow(m_speed / 1000, .37)); // Punkte nur nach gemessenem Tempo, in Ruhe je einer pro echtem Ping
         while (m_due >= 1) { m_due -= 1; if (m_dots.size() < 260) m_dots.push_back({QRandomGenerator::global()->generateDouble() * .05, QRandomGenerator::global()->generateDouble() * 2 - 1, m_phase == BloatTest::Up}); } }
    for (auto &d : m_dots) { const bool queue = d.t > .42 && d.t < .58; d.t += dt * (queue ? .9 * (1 - .82 * m_fill) : .9); } std::erase_if(m_dots, [](const Dot &d) { return d.t >= 1; });
}
void BloatView::paintEvent(QPaintEvent *)
{
    QPainter p(this); p.setRenderHint(QPainter::Antialiasing); const double W = width(), cy = 92, x0 = 80, x1 = W - 80, q0 = x0 + (x1 - x0) * .42, q1 = x0 + (x1 - x0) * .58; QFont f = font(); const auto put = [&](const QRectF &r, const QString &s, int px, const QColor &c, bool bold = false, int al = Qt::AlignCenter) { f.setPixelSize(px); f.setWeight(bold ? QFont::DemiBold : QFont::Normal); p.setFont(f); p.setPen(c); p.drawText(r, al, s); };
    const bool up = m_phase == BloatTest::Up; const QColor flow = up ? ui::Up : ui::Down, hot = heat(m_fill);
    // Rohr
    for (const auto &[a, b] : {std::pair{x0, q0}, {q1, x1}}) { QLinearGradient g(0, cy - 15, 0, cy + 15); g.setColorAt(0, QColor("#1b2c38")); g.setColorAt(.5, QColor("#0c141a")); g.setColorAt(1, QColor("#1b2c38")); p.fillRect(QRectF(a, cy - 15, b - a, 30), g); p.setPen(ui::Line); p.drawLine(QPointF(a, cy - 15), QPointF(b, cy - 15)); p.drawLine(QPointF(a, cy + 15), QPointF(b, cy + 15)); }
    // Router mit Warteschlange, die wie Wasser steigt
    const QRectF q(q0 - 6, cy - 54, q1 - q0 + 12, 108); QPainterPath sh; sh.addRoundedRect(q, 16, 16); QRadialGradient gl(q.center(), q.width() * .9); gl.setColorAt(0, alpha(hot, .12 + .28 * m_fill)); gl.setColorAt(1, alpha(hot, 0)); p.setPen(Qt::NoPen); p.setBrush(gl); p.drawEllipse(q.center(), q.width() * .9, 100); p.fillPath(sh, QColor("#0e171e")); p.save(); p.setClipPath(sh);
    for (int layer = 0; layer < 2; ++layer) { const double lvl = q.bottom() - (.05 + .9 * m_fill) * q.height(); QPainterPath w(QPointF(q.left(), q.bottom())); for (double x = q.left(); x <= q.right() + 4; x += 4) w.lineTo(x, lvl + std::sin(x * .045 + m_time * (layer ? 2.6 : -1.9) + layer) * (2 + 4 * m_fill)); w.lineTo(q.right(), q.bottom()); w.closeSubpath(); p.fillPath(w, alpha(hot, layer ? .3 : .18)); } p.restore();
    p.setPen(Qt::NoPen); for (const auto &d : m_dots) { const double t = d.out ? d.t : 1 - d.t, x = x0 + (x1 - x0) * t; const bool in = t > .42 && t < .58; const double y = cy + d.y * (in ? 11 + 34 * m_fill : 10); const QColor c = m_phase == BloatTest::Down || up ? flow : d.out ? ui::Up : ui::Down; p.setBrush(alpha(c, .22)); p.drawEllipse(QPointF(x, y), 5, 5); p.setBrush(c); p.drawEllipse(QPointF(x, y), 2.1, 2.1); }
    p.setBrush(Qt::NoBrush); p.setPen(QPen(hot, 1.5)); p.drawPath(sh);
    for (int i = 0; i < 2; ++i) { const QPointF c(i ? x1 + 10 : x0 - 10, cy); p.setBrush(QColor("#0e171e")); p.setPen(QPen(ui::Down, 1.5)); p.drawEllipse(c, 34, 34); put(QRectF(c.x() - 34, c.y() - 12, 68, 24), i ? tr("Internet") : "PC", 12, ui::Text, true); }
    put(QRectF(q.left(), q.top() + 8, q.width(), 16), tr("Warteschlange"), 11, ui::Mute); if (m_phase) put(QRectF(q.left(), cy - 15, q.width(), 30), ms(m_shownMs), 20, Qt::white, true);
    if (m_phase == BloatTest::Down || up) put(QRectF(q1 + 10, cy - 48, x1 - q1 - 50, 24), (up ? "↑ " : "↓ ") + bits(m_speed), 17, flow, true);
    static const char *names[] = {QT_TR_NOOP("Bereit"), QT_TR_NOOP("Ruhe messen"), QT_TR_NOOP("Download auslasten"), QT_TR_NOOP("Kurz warten"), QT_TR_NOOP("Upload auslasten"), QT_TR_NOOP("Fertig")}; put(QRectF(x0 + 30, cy - 48, q0 - x0 - 40, 24), tr(names[m_phase]), 14, ui::Text, true);
    // Laufzeit über den Test
    const double L = 52, R = W - (m_phase == BloatTest::Done && m_ok ? 170 : 16), T = 176, B = height() - 24.; for (int i = 0; i <= 3; ++i) { const double y = B - (B - T) * i / 3; p.setPen(alpha(ui::Line, i ? .6 : 1)); p.drawLine(QPointF(L, y), QPointF(R, y)); put(QRectF(0, y - 8, L - 8, 16), QString::number(int(m_top * i / 3)), 11, ui::Mute, false, Qt::AlignRight | Qt::AlignVCenter); }
    const double total = std::max(23.5, m_pts.empty() ? 0. : m_pts.back().t); const auto X = [&](double t) { return L + t / total * (R - L); }; size_t i = 0;
    while (i < m_pts.size()) { size_t j = i; const int ph = m_pts[i].phase; QPainterPath a; for (; j < m_pts.size() && m_pts[j].phase == ph; ++j) { const QPointF n(X(m_pts[j].t), B - std::min(1., m_pts[j].ms / m_top) * (B - T)); if (j == i) a.moveTo(n); else a.lineTo(n); } const QColor c = ph == BloatTest::Down ? ui::Down : ph == BloatTest::Up ? ui::Up : ui::Mute; QPainterPath ar = a; ar.lineTo(X(m_pts[j - 1].t), B); ar.lineTo(X(m_pts[i].t), B); ar.closeSubpath(); p.fillPath(ar, alpha(c, .16)); p.strokePath(a, QPen(c, 1.7, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin)); const QString cap = ph == BloatTest::Down ? tr("Download") : ph == BloatTest::Up ? tr("Upload") : tr("Ruhe"); QFont cf = font(); cf.setPixelSize(11); if (ph != BloatTest::Rest && (j == m_pts.size() || QFontMetrics(cf).horizontalAdvance(cap) + 4 < X(m_pts[j].t) - X(m_pts[i].t))) put(QRectF(X(m_pts[i].t) + 2, B + 4, 160, 16), cap, 11, c, false, Qt::AlignLeft | Qt::AlignVCenter); i = j; }
    if (m_pts.empty()) put(QRectF(L, T, R - L, B - T), tr("Hier erscheint die Laufzeit in Millisekunden"), 12, ui::Mute);
    if (m_phase == BloatTest::Done && m_ok) { const auto g = line::grade(m_r.added()); const QColor c = heat(g.level / 5.); const QPointF m(W - 80, (T + B) / 2); const double s = .6 + .4 * m_pop + .1 * std::sin(std::min(1., m_pop) * 3.14159); p.setOpacity(m_pop); p.setPen(QPen(alpha(c, .25), 9)); p.setBrush(QColor("#0e171e")); p.drawEllipse(m, 54 * s, 54 * s); p.setPen(QPen(c, 4, Qt::SolidLine, Qt::RoundCap)); p.drawArc(QRectF(m.x() - 54 * s, m.y() - 54 * s, 108 * s, 108 * s), 90 * 16, int(-360 * 16 * m_pop * (1 - g.level / 6.))); put(QRectF(m.x() - 50, m.y() - 36, 100, 52), g.letter, int(40 * s), c, true); put(QRectF(m.x() - 60, m.y() + 16, 120, 16), "+" + ms(m_r.added()), 12, ui::Text); }
}

// ---- Verlauf
void HistoryView::set(std::vector<History::Point> v, qint64 w) { if (w != m_width || v.size() != m_v.size()) m_grow = 0; m_v = std::move(v); m_width = w; m_hover = -1; update(); }
void HistoryView::step(double dt) { m_grow += (1 - m_grow) * ease(dt, 4); }
void HistoryView::mouseMoveEvent(QMouseEvent *e)
{
    const int i = int((e->position().x() - left()) / barWidth()); m_hover = e->position().x() >= left() && i >= 0 && i < int(m_v.size()) ? i : -1; if (m_hover < 0) { QToolTip::hideText(); return; } const auto &p = m_v[size_t(i)]; const auto t = QDateTime::fromSecsSinceEpoch(p.t);
    QString s = QLocale().toString(t, m_width >= 86400 ? "ddd, d. MMM yyyy" : "ddd, d. MMM HH:mm") + tr("\nDownload %1\nUpload %2").arg(ui::size(p.down), ui::size(p.up)); if (p.ping >= 0) s += tr("\nPing %1, Jitter %2").arg(ms(p.ping), ms(std::max(0., p.jitter))); if (p.loss >= 0) s += tr("\nPaketverlust %1 %").arg(QLocale().toString(p.loss, 'f', 1)); QToolTip::showText(e->globalPosition().toPoint(), s, this);
}
void HistoryView::paintEvent(QPaintEvent *)
{
    QPainter p(this); p.setRenderHint(QPainter::Antialiasing); QFont f = font(); f.setPixelSize(11); p.setFont(f); const double L = left(), bw = barWidth(), T = 8, B = height() - 110., mid = T + (B - T) * .68, T2 = B + 18, B2 = height() - 24.; double d = 1, u = 1, pm = 10; bool any = false; for (const auto &x : m_v) { d = std::max(d, x.down); u = std::max(u, x.up); pm = std::max(pm, x.ping * 1.2); any |= x.down + x.up > 0 || x.ping >= 0; }
    const double top = std::max(d / (mid - T), u / (B - mid)); p.setPen(ui::Mute); p.drawText(QRectF(0, T, L - 8, 14), Qt::AlignRight, ui::size(top * (mid - T))); p.drawText(QRectF(0, B - 14, L - 8, 14), Qt::AlignRight, ui::size(top * (B - mid))); p.drawText(QRectF(0, T2 - 2, L - 8, 14), Qt::AlignRight, ms(pm)); p.drawText(QRectF(0, B2 - 12, L - 8, 14), Qt::AlignRight, "Ping"); p.setPen(ui::Line); p.drawLine(QPointF(L, mid), QPointF(width() - 8, mid)); p.drawLine(QPointF(L, B2), QPointF(width() - 8, B2));
    if (m_hover >= 0) p.fillRect(QRectF(L + m_hover * bw, T, bw, B2 - T), alpha(ui::Raise, .9)); const double gap = std::min(2., bw * .2); QPainterPath line; bool open = false; p.setPen(Qt::NoPen);
    for (size_t i = 0; i < m_v.size(); ++i) { const auto &x = m_v[i]; const double X = L + double(i) * bw, g = std::clamp(m_grow * 1.6 - double(i) / double(m_v.size()) * .6, 0., 1.), hd = x.down / top * g, hu = x.up / top * g; p.setBrush(ui::Down); if (hd > 0) p.drawRoundedRect(QRectF(X + gap / 2, mid - std::max(1., hd), bw - gap, std::max(1., hd)), 1.5, 1.5); p.setBrush(ui::Up); if (hu > 0) p.drawRoundedRect(QRectF(X + gap / 2, mid + 1, bw - gap, std::max(1., hu)), 1.5, 1.5);
        if (x.loss > 0) { p.setBrush(alpha(ui::Ext, .35 + x.loss / 20)); p.drawRect(QRectF(X, T2, std::max(1.5, bw), B2 - T2)); } if (x.ping >= 0) { const QPointF n(X + bw / 2, B2 - x.ping / pm * (B2 - T2)); if (open) line.lineTo(n); else line.moveTo(n); open = true; } else open = false; }
    p.strokePath(line, QPen(QColor("#6fa8ff"), 1.6, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin)); p.setPen(ui::Mute); const int n = int(m_v.size()), k = 6; for (int i = 0; i < k && n; ++i) { const int b = n * i / k; p.drawText(QRectF(L + b * bw, B2 + 5, 120, 16), Qt::AlignLeft, QLocale().toString(QDateTime::fromSecsSinceEpoch(m_v[size_t(b)].t), m_width * n > 3 * 86400 ? "d. MMM" : "HH:mm")); }
    if (!any) p.drawText(QRectF(L, T, width() - L, mid - T), Qt::AlignCenter, tr("Noch keine Daten. NetMonitor zeichnet ab jetzt jede Minute auf."));
}

// ---- Seite
LinePage::LinePage(Engine *e) : m_e(e)
{
    setObjectName("page"); auto *l = new QVBoxLayout(this); l->setContentsMargins(20, 14, 20, 16); l->setSpacing(12); auto *h = new QHBoxLayout; h->addWidget(text(tr("Leitung"), "h2")); h->addStretch(); auto *g = new QButtonGroup(this); int i = 0;
    for (const QString &t : {tr("Überwachung"), tr("Bufferbloat-Test"), tr("Verlauf"), tr("Optimierung")}) { auto *b = new QPushButton(t); b->setCheckable(true); b->setProperty("nav", true); b->setChecked(!i); g->addButton(b, i++); h->addWidget(b); m_tabButtons.push_back(b); } { auto *b = new QPushButton(tr("Bandbreite")); b->setCheckable(true); b->setProperty("nav", true); g->addButton(b, 4); h->insertWidget(3, b); m_tabButtons.push_back(b); } { auto *b = new QPushButton(tr("Stabilitätstest")); b->setCheckable(true); b->setProperty("nav", true); g->addButton(b, 5); h->insertWidget(h->indexOf(m_tabButtons[1]) + 1, b); m_tabButtons.push_back(b); connect(&e->stability, &Stability::stateChanged, b, [this, b] { const bool on = m_e->stability.busy(); b->setText(on ? tr("Stabilitätstest") + " ●" : tr("Stabilitätstest")); emit testRunning(on); }); } { auto *b = new QPushButton(tr("Statistik")); b->setCheckable(true); b->setProperty("nav", true); g->addButton(b, 6); h->insertWidget(h->indexOf(m_tabButtons[2]) + 1, b); m_tabButtons.push_back(b); } connect(g, &QButtonGroup::idClicked, this, &LinePage::showTab); l->addLayout(h);
    { auto *b = new QPushButton(QStringLiteral("FritzBOX")); b->setCheckable(true); b->setProperty("nav", true); g->addButton(b, 7); h->insertWidget(h->indexOf(m_tabButtons[0]) + 1, b); m_tabButtons.push_back(b); }
    m_tabs = new QStackedWidget; for (auto *w : {buildMonitor(), buildBloat(), buildHistory(), buildTune()}) m_tabs->addWidget(w); auto *sp = m_shape = new ShapePage(e); m_tabs->addWidget(sp); connect(sp, &ShapePage::message, this, &LinePage::message); m_stable = new StabilityPage(e); m_tabs->addWidget(m_stable); m_tabs->addWidget(m_stats = new StatsPage(e)); m_tabs->addWidget(new WanPage(e)); connect(m_stable, &StabilityPage::message, this, &LinePage::message); m_stable->otherLoad = [this] { return m_test.phase() != BloatTest::Off && m_test.phase() != BloatTest::Done; }; l->addWidget(m_tabs, 1);
    connect(e, &Engine::updated, this, [this] { if (isVisible() && m_tabs->currentIndex() == 0) stats(); }); connect(e, &Engine::historyChanged, this, [this] { if (isVisible() && m_tabs->currentIndex() == 2) fillHistory(); });
    keep::combo(e, "line/range", m_range);
}
void LinePage::showTab(int i) { m_tabButtons[size_t(i)]->setChecked(true); m_tabs->setCurrentIndex(i); if (i == 2) fillHistory(); if (i == 3 && !m_tcpRead) { m_tcpRead = true; readTcp(); } }

QWidget *LinePage::buildMonitor()
{
    auto *w = new QWidget; auto *l = new QVBoxLayout(w); l->setContentsMargins(0, 0, 0, 0); l->setSpacing(12); auto *t = new QHBoxLayout; t->setSpacing(12); int i = 0; for (const QString &n : {tr("Ping ins Internet"), tr("Jitter"), tr("Paketverlust"), tr("Ping zum Router")}) m_tile[i++] = tile(t, n); l->addLayout(t);
    QVBoxLayout *c; auto *f = box(c); auto *h = new QHBoxLayout; h->addWidget(text(tr("Laufzeit der letzten Minute"), "big")); h->addSpacing(12); auto *a = text(tr("● Internet")), *b = text(tr("● Router")), *x = text(tr("▍Verlust")); a->setStyleSheet("color:#54e0c0"); b->setStyleSheet("color:#6fa8ff"); x->setStyleSheet("color:#ff6190"); h->addWidget(a); h->addWidget(b); h->addWidget(x); h->addStretch(); auto *on = new QCheckBox(tr("Leitung überwachen")); on->setToolTip(tr("Schickt jede Sekunde ein kleines Testpaket an deinen Router und an drei Ziele im Internet: 1.1.1.1 (Cloudflare), 8.8.8.8 (Google) und 9.9.9.9 (Quad9). Erst wenn keines der drei antwortet, gilt das Internet als ausgefallen.")); on->setChecked(m_e->cfg.monitor); connect(on, &QCheckBox::clicked, m_e, &Engine::setMonitor); h->addWidget(on); c->addLayout(h); m_ping = new PingView(m_e); c->addWidget(m_ping, 1); m_hint = text({}, "mute", true); c->addWidget(m_hint); l->addWidget(f, 3);
    QVBoxLayout *r; auto *rf = box(r); r->addWidget(text(tr("Erkannte Echtzeitverbindungen"), "big")); r->addWidget(text(tr("Sprach- und Videoanrufe erkennt NetMonitor am Aufbau ihrer Pakete."), "mute")); m_live = table({tr("Programm"), tr("Gegenstelle"), tr("Art"), tr("Verlust eingehend"), tr("Tempo")}, 1); r->addWidget(m_live, 1); l->addWidget(rf, 2); return w;
}
void LinePage::stats()
{
    const auto &n = m_e->lineStats(false), &g = m_e->lineStats(true); const bool on = !n.v.empty(); m_tile[0]->setText(on ? ms(n.average()) : "–"); m_tile[1]->setText(on && n.average() >= 0 ? ms(n.jitter()) : "–"); m_tile[2]->setText(on ? QLocale().toString(n.loss(), 'f', 1) + " %" : "–"); m_tile[3]->setText(g.v.empty() ? "–" : ms(g.average()));
    const QString bad = "font-size:22px;font-weight:600;color:#ff6190", ok = "font-size:22px;font-weight:600"; m_tile[2]->setStyleSheet(n.loss() > 1 ? bad : ok); m_tile[1]->setStyleSheet(n.jitter() > 20 ? bad : ok);
    m_hint->setText(!m_e->cfg.monitor ? tr("Überwachung ist ausgeschaltet.") : !on ? tr("Messung startet …") : n.average() < 0 ? (m_e->othersAnswer() ? tr("1.1.1.1 antwortet nicht, andere Ziele im Internet schon. Die Leitung funktioniert.") : g.average() < 0 ? tr("Weder Router noch Internet antworten.") : tr("Der Router antwortet, das Internet nicht. Die Störung liegt hinter dem Router.")) : g.loss() > 3 ? tr("Schon auf dem Weg zum Router gehen Pakete verloren. Kabel, WLAN oder Adapter prüfen.") : n.loss() > 1 ? tr("Zum Router ist alles in Ordnung, der Verlust entsteht dahinter.") : tr("Keine Auffälligkeiten."));
    m_live->setRowCount(0); for (const auto &f : m_e->table().flows()) { if (!f->realtime() || f->closed) continue; const int r = m_live->rowCount(); m_live->insertRow(r); const double loss = f->lossIn(); int c = 0; for (const QString &s : {f->label(), f->hostLabel(), f->rtpKind() + (f->teamspeak() ? " · TeamSpeak" : ""), loss < 0 ? QString("–") : QLocale().toString(loss, 'f', 1) + " %", ui::size(f->rd + f->ru) + "/s"}) m_live->setItem(r, c++, new QTableWidgetItem(s)); }
}

QWidget *LinePage::buildBloat()
{
    auto *w = new QWidget; auto *l = new QVBoxLayout(w); l->setContentsMargins(0, 0, 0, 0); l->setSpacing(12); QVBoxLayout *c; auto *f = box(c); auto *h = new QHBoxLayout; m_start = new QPushButton(tr("Test starten")); m_start->setObjectName("primary"); h->addWidget(m_start); m_bloatText = text(tr("Lastet deine Leitung etwa 25 Sekunden lang voll aus und misst, wie träge sie dabei wird. Verbraucht je nach Tempo bis zu 1 GB. Testserver: Hetzner, Cloudflare und weitere."), "mute", true); h->addWidget(m_bloatText, 1); c->addLayout(h); m_bloat = new BloatView; c->addWidget(m_bloat, 1); l->addWidget(f, 1);
    auto *t = new QHBoxLayout; t->setSpacing(12); int i = 0; for (const QString &n : {tr("Ping in Ruhe"), tr("Ping bei Download"), tr("Ping bei Upload"), tr("Kapazität Download"), tr("Kapazität Upload")}) m_bloatTiles[i++] = tile(t, n); l->addLayout(t);
    for (i = 0; i < 3; ++i) { m_bloatTiles[i]->setTextFormat(Qt::RichText); m_bloatTiles[i]->setToolTip(tr("Große Zahl: der Median, also der typische Wert. P95: 95 % der Antworten kamen in dieser Zeit oder schneller.")); }
    connect(m_start, &QPushButton::clicked, this, [this] { if (m_test.phase() != BloatTest::Off && m_test.phase() != BloatTest::Done) { m_test.cancel(); m_bloat->reset(); m_start->setText(tr("Test starten")); m_bloatText->setText(tr("Test abgebrochen.")); return; } if (m_e->stability.busy() && m_e->stability.session()->loadTest) { emit message(tr("Es läuft schon ein anderer Lasttest."), true); return; } for (auto *x : m_bloatTiles) x->setText("–"); m_bloat->reset(); m_start->setText(tr("Abbrechen")); m_bloatText->setText(tr("Test läuft. Andere Downloads verfälschen das Ergebnis.")); m_test.start(); });
    connect(&m_test, &BloatTest::phaseChanged, this, [this](int p) { m_bloat->phase(p); }); connect(&m_test, &BloatTest::latency, this, [this](double v) { m_bloat->latency(v); }); connect(&m_test, &BloatTest::speed, this, [this](double v) { m_bloat->speed(v); }); connect(&m_test, &BloatTest::finished, this, [this](const QString &e) { m_bloat->finish(m_test.result(), e.isEmpty()); showResult(e); }); return w;
}
void LinePage::showResult(const QString &err)
{
    m_start->setText(tr("Nochmal testen")); if (!err.isEmpty()) { m_bloatText->setText(err); return; } const auto &r = m_test.result(); m_e->history.addTest({QDateTime::currentSecsSinceEpoch(), r.downRate, r.upRate, r.idle, r.added()}); fillBloat(r);
}
void LinePage::fillBloat(const BloatTest::Result &r)
{
    const auto both = [](double m, double p95, bool bad) { return ms(m) + (p95 < 0 ? QString() : QString("&nbsp; <span style=\"font-size:12px;font-weight:400;color:%1\">P95&nbsp;%2</span>").arg(bad ? QString("#ff6190") : ui::Mute.name(), ms(p95))); };
    int i = 0; for (const QString &s : {both(r.idle, r.idle95, false), both(r.down, r.down95, r.spikes(false)), both(r.up, r.up95, r.spikes(true)), bits(r.downRate), bits(r.upRate)}) m_bloatTiles[i++]->setText(s);
    QString t = tr("%1 Verbraucht: %2, Paketverlust beim Test: %3 %.").arg(line::grade(r.added()).text, ui::size(double(r.bytes)), QLocale().toString(r.loss, 'f', 1));
    if (r.spikes(false)) t += "\n" + tr("Starke Spitzen beim Download: Etwa jede zwanzigste Antwort brauchte %1 oder länger.").arg(ms(r.down95));
    if (r.spikes(true)) t += "\n" + tr("Starke Spitzen beim Upload: Etwa jede zwanzigste Antwort brauchte %1 oder länger.").arg(ms(r.up95));
    if (r.spikes(false) || r.spikes(true)) t += ' ' + tr("Spiele und Anrufe können dabei kurz ruckeln, auch bei guter Note.");
    m_bloatText->setText(t);
}

QWidget *LinePage::buildHistory()
{
    auto *w = new QWidget; auto *l = new QVBoxLayout(w); l->setContentsMargins(0, 0, 0, 0); l->setSpacing(12); QVBoxLayout *c; auto *f = box(c); auto *h = new QHBoxLayout; m_range = new QComboBox; m_range->addItem(tr("Letzte 24 Stunden"), 1); m_range->addItem(tr("Letzte 7 Tage"), 7); m_range->addItem(tr("Letzte 30 Tage"), 30); m_range->addItem(tr("Letzte 12 Monate"), 364); connect(m_range, &QComboBox::currentIndexChanged, this, &LinePage::fillHistory); h->addWidget(m_range); m_sum = text({}, "mute"); h->addWidget(m_sum); h->addStretch();
    h->addWidget(button(tr("Verlauf löschen"), [this] { if (QMessageBox::question(this, tr("Verlauf löschen?"), tr("Alle gespeicherten Statistiken löschen? Das lässt sich nicht rückgängig machen."), QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) == QMessageBox::Yes) { m_e->history.clear(); fillHistory(); } })); c->addLayout(h); m_hist = new HistoryView; c->addWidget(m_hist, 1); l->addWidget(f, 3);
    QVBoxLayout *r; auto *rf = box(r); r->addWidget(text(tr("Programme mit dem meisten Internetverkehr"), "big")); m_progs = table({tr("Programm"), tr("Download"), tr("Upload"), tr("Gesamt")}, 0); r->addWidget(m_progs, 1); l->addWidget(rf, 2); return w;
}
void LinePage::fillHistory()
{
    const int days = m_range->currentData().toInt(), bins = days == 1 ? 96 : days == 7 ? 84 : days == 30 ? 30 : 52; const qint64 bin = days * 86400LL / bins; qint64 to = QDateTime::currentSecsSinceEpoch(); if (days >= 30) to = QDate::currentDate().addDays(1).startOfDay().toSecsSinceEpoch(); else to = (to / bin + 1) * bin; const qint64 from = to - bin * bins; auto v = m_e->history.points(from, to, bins); double d = 0, u = 0; for (const auto &p : v) { d += p.down; u += p.up; } m_sum->setText(tr("Internet: Download %1, Upload %2").arg(ui::size(d), ui::size(u))); m_hist->set(std::move(v), bin);
    const auto l = m_e->history.programs(from, to - 1, 50); m_progs->setRowCount(int(l.size())); for (int i = 0; i < int(l.size()); ++i) { const auto &p = l[size_t(i)]; int c = 0; for (const QString &s : {p.name, ui::size(p.down), ui::size(p.up), ui::size(p.down + p.up)}) m_progs->setItem(i, c++, new QTableWidgetItem(s)); }
}

struct TcpOption { const char *key, *name, *help, *best; QStringList values; };
static const std::vector<TcpOption> &options()
{
    static const QStringList sw{"enabled", "disabled"}; static const std::vector<TcpOption> o{{"autotuning", QT_TR_NOOP("TCP Auto-Tuning"), QT_TR_NOOP("Passt das Empfangsfenster laufend an die Leitung an. „Normal“ nutzt schnelle Leitungen voll aus."), "normal", {"disabled", "highlyrestricted", "restricted", "normal", "experimental"}}, {"heuristics", QT_TR_NOOP("Fenster-Heuristik"), QT_TR_NOOP("Lässt Windows das Empfangsfenster eigenmächtig verkleinern. Bremst oft."), "disabled", sw}, {"congestion", QT_TR_NOOP("Überlastungssteuerung"), QT_TR_NOOP("Bestimmt, wie schnell der Upload nach Paketverlust wieder hochfährt."), "cubic", {"cubic", "ctcp", "newreno", "dctcp"}}, {"rsc", QT_TR_NOOP("Empfangspakete bündeln (RSC)"), QT_TR_NOOP("Spart CPU bei Downloads. Ausschalten kann die Latenz minimal senken."), "enabled", sw}, {"rss", QT_TR_NOOP("Empfang auf Kerne verteilen (RSS)"), QT_TR_NOOP("Verteilt schnellen Verkehr auf mehrere CPU-Kerne."), "enabled", sw}, {"pacing", QT_TR_NOOP("Packet Pacing"), QT_TR_NOOP("Verteilt ausgehende Pakete gleichmäßiger, statt sie stoßweise zu senden. Das schont die Warteschlange im Router."), "always", {"off", "initialwindow", "slowstart", "always"}}, {"ecn", QT_TR_NOOP("Staumeldung (ECN)"), QT_TR_NOOP("Router melden Stau, statt Pakete zu verwerfen. Einzelne Gegenstellen kommen damit nicht zurecht."), "", sw}, {"timestamps", QT_TR_NOOP("Zeitstempel (RFC 1323)"), QT_TR_NOOP("Nur auf sehr schnellen, weiten Strecken nützlich. Kostet 12 Byte je Paket."), "disabled", sw}}; return o;
}
QWidget *LinePage::buildTune()
{
    auto *in = new QWidget; in->setObjectName("page"); auto *l = new QVBoxLayout(in); l->setContentsMargins(0, 0, 6, 0); l->setSpacing(12); QVBoxLayout *c; auto *f = box(c); c->addWidget(text(tr("Auto-MTU: passende Paketgröße"), "big")); m_mtuText = text(tr("Sucht mit unzerteilbaren Testpaketen die größte Paketgröße, die ohne Zerlegen durch deine Leitung passt. Dauert wenige Sekunden."), "", true); c->addWidget(m_mtuText); auto *h = new QHBoxLayout; h->addWidget(m_mtuFind = button(tr("Paketgröße ermitteln"), [this] { findMtu(); })); m_mtuSet = button(tr("Übernehmen"), [this] { setMtu(m_mtu); }); m_mtuSet->setObjectName("primary"); m_mtuSet->hide(); h->addWidget(m_mtuSet); h->addStretch(); c->addLayout(h); l->addWidget(f);
    f = box(c); c->addWidget(text(tr("TCP-Optimierung"), "big")); m_tcpState = text(tr("Gilt für ganz Windows und bleibt auch ohne NetMonitor bestehen."), "mute", true); c->addWidget(m_tcpState); auto *g = new QGridLayout; g->setHorizontalSpacing(16); g->setVerticalSpacing(8); g->setColumnStretch(2, 1); int r = 0;
    for (const auto &o : options()) { auto *b = new QComboBox; b->setMinimumWidth(170); static const QHash<QString, QString> nice{{"enabled", tr("Ein")}, {"disabled", tr("Aus")}, {"highlyrestricted", tr("Stark begrenzt")}, {"restricted", tr("Begrenzt")}, {"normal", tr("Normal")}, {"experimental", tr("Experimentell")}, {"off", tr("Aus")}, {"initialwindow", tr("Nur am Anfang")}, {"slowstart", tr("Beim Hochfahren")}, {"always", tr("Immer")}, {"cubic", "CUBIC"}, {"ctcp", "CTCP"}, {"newreno", "NewReno"}, {"dctcp", "DCTCP"}}; for (const QString &v : o.values) b->addItem(nice.value(v, v), v); b->setCurrentIndex(-1); b->setEnabled(false); b->setAccessibleName(tr(o.name)); connect(b, &QComboBox::currentIndexChanged, this, [this] { if (m_tcpApply->property("fill").toBool()) return; QJsonObject w; for (auto it = m_tcp.begin(); it != m_tcp.end(); ++it) w[it.key()] = it.value()->currentData().toString(); m_tcpApply->setEnabled(!tcpChanges(w).isEmpty()); }); m_tcp[o.key] = b; g->addWidget(text(tr(o.name)), r, 0); g->addWidget(b, r, 1); g->addWidget(text(tr(o.help), "mute", true), r++, 2); } c->addLayout(g);
    h = new QHBoxLayout; m_tcpBest = button(tr("Empfohlene Werte einsetzen"), [this] { for (const auto &o : options()) if (*o.best) m_tcp[o.key]->setCurrentIndex(m_tcp[o.key]->findData(QString(o.best))); }); h->addWidget(m_tcpBest); m_tcpBack = button(tr("Ursprüngliche Werte wiederherstellen"), [this] { const auto s = tcpChanges(m_e->cfg.tcpOriginal); if (!s.isEmpty()) readTcp(s); else emit message(tr("Die ursprünglichen Werte sind schon eingestellt."), false); }); h->addWidget(m_tcpBack); h->addStretch(); m_tcpApply = button(tr("Übernehmen"), [this] { QJsonObject w; for (auto it = m_tcp.begin(); it != m_tcp.end(); ++it) w[it.key()] = it.value()->currentData().toString(); if (m_e->cfg.tcpOriginal.isEmpty()) { m_e->cfg.tcpOriginal = m_tcpNow; m_e->save(); } readTcp(tcpChanges(w)); }); m_tcpApply->setObjectName("primary"); m_tcpApply->setEnabled(false); m_tcpBack->setEnabled(false); m_tcpBest->setEnabled(false); h->addWidget(m_tcpApply); c->addLayout(h); l->addWidget(f); l->addStretch();
    auto *s = new QScrollArea; s->setWidget(in); s->setWidgetResizable(true); s->setFrameShape(QFrame::NoFrame); return s;
}
QJsonArray LinePage::tcpChanges(const QJsonObject &w) const { QJsonArray r; for (const auto &o : options()) { const QString v = w[QLatin1String(o.key)].toString(); if (!v.isEmpty() && v != m_tcpNow[QLatin1String(o.key)].toString()) r << QJsonObject{{"key", o.key}, {"value", v}}; } return r; }
void LinePage::readTcp(const QJsonArray &set)
{
    m_tcpApply->setEnabled(false); m_tcpBack->setEnabled(false); m_tcpBest->setEnabled(false); m_tcpState->setText(set.isEmpty() ? tr("Werte werden gelesen …") : tr("Wird übernommen …"));
    netcfg::run(this, "tcp.ps1", {{"dry", false}, {"set", set}}, [this, set](const QJsonDocument &d, const QString &err) {
        QStringList e; if (!err.isEmpty()) e << err; for (const auto &x : d.object()["errors"].toArray()) e << x.toString(); if (err.isEmpty()) m_tcpNow = d.object()["values"].toObject(); m_tcpApply->setProperty("fill", true);
        for (auto it = m_tcp.begin(); it != m_tcp.end(); ++it) { const QString v = m_tcpNow.value(it.key()).toString(); auto *b = it.value(); b->setEnabled(!v.isEmpty()); if (!v.isEmpty() && b->findData(v) < 0) b->addItem(v, v); b->setCurrentIndex(b->findData(v)); } m_tcpApply->setProperty("fill", false); m_tcpBest->setEnabled(!m_tcpNow.isEmpty()); m_tcpBack->setEnabled(!m_e->cfg.tcpOriginal.isEmpty()); m_tcpState->setText(tr("Gilt für ganz Windows und bleibt auch ohne NetMonitor bestehen."));
        if (!e.isEmpty()) emit message(tr("TCP-Einstellungen: %1").arg(e.join("; ")), true); else if (!set.isEmpty()) emit message(tr("TCP-Einstellungen übernommen. Neue Verbindungen nutzen sie sofort."), false); });
}
void LinePage::findMtu()
{
    if (m_worker && m_worker->isRunning()) return; m_mtuFind->setEnabled(false); m_mtuSet->hide(); m_mtuText->setText(tr("Testpakete laufen …"));
    m_worker.reset(QThread::create([this] { const auto r = line::route(); const int m = line::findMtu(Engine::PingTarget, 1500); QMetaObject::invokeMethod(this, [this, r, m] { m_mtu = m; m_mtuFind->setEnabled(true); const bool lan = r.mtu > 1500;
        m_mtuText->setText(!m ? tr("Keine Antwort auf die Testpakete. Bitte später noch einmal versuchen.") : m == r.mtu ? tr("Eingestellt sind %1 Byte, und genau das passt. Es gibt nichts zu ändern.").arg(m) : m < r.mtu ? tr("Eingestellt sind %1 Byte, durch die Leitung passen %2.%3").arg(r.mtu).arg(m).arg(lan ? tr(" Der hohe Wert nützt nur im Heimnetz, wenn auch Switch und Gegenstelle Jumbo Frames können.") : QString()) : tr("Eingestellt sind %1 Byte. Größere Pakete lassen sich damit nicht testen.").arg(r.mtu)); m_mtuSet->setText(tr("%1 übernehmen").arg(m)); m_mtuSet->setVisible(m && m < r.mtu); }, Qt::QueuedConnection); })); m_worker->start();
}
void LinePage::setMtu(int mtu)
{
    const auto r = line::route(); if (!r.index || !mtu) return; m_mtuSet->setEnabled(false);
    netcfg::run(this, "net_apply.ps1", {{"index", r.index}, {"dry", false}, {"changes", QJsonArray{QJsonObject{{"op", "mtu"}, {"label", "MTU"}, {"family", "ipv4"}, {"value", mtu}}}}}, [this, r, mtu](const QJsonDocument &d, const QString &err) { m_mtuSet->setEnabled(true); QStringList e; if (!err.isEmpty()) e << err; for (const auto &x : d.object()["errors"].toArray()) e << x.toString(); if (e.isEmpty()) { m_mtuSet->hide(); m_mtuText->setText(tr("Paketgröße ist jetzt %1 Byte, vorher waren es %2. Zurückstellen kannst du sie auf der Seite Adapter.").arg(mtu).arg(r.mtu)); } else emit message(e.join("; "), true); });
}
void LinePage::demo()
{
    m_shape->demo(); m_stable->demo();
    const qint64 now = QDateTime::currentSecsSinceEpoch(); QRandomGenerator g(7); for (int i = 0; i < 1440; i += 5) { const double b = std::pow(std::sin(i / 1440. * 9), 2) * 4e8 + g.bounded(6e7); m_e->history.addMinute({now - i * 60, b, b * .12, 11 + g.bounded(6.), 1 + g.bounded(2.), g.bounded(40) ? 0. : 5.}); } m_e->history.addUsage(now, {{"chrome.exe", 5e9, 2e8}, {"steam.exe", 1.2e9, 9e8}});
    for (int i = 72; i < 21 * 72; ++i) { const qint64 at = now - i * 1200; const auto d = QDateTime::fromSecsSinceEpoch(at); const int h = d.time().hour(); const double busy = std::exp(-std::pow((h - 20.5) / 2., 2)) * (d.date().dayOfWeek() > 4 ? 1.5 : .8); const bool bad = g.bounded(1.) < busy * .25; m_e->history.addMinute({at, 1e6, 1e5, 12 + busy * 9 + (bad ? 45 : 0) + g.bounded(3.), 1 + busy * 6, bad ? 4. : 0.}); }
    { struct D { const char *n, *s, *o, *c; quint32 asn; int every; double up, down; }; for (int i = 0; i < 20; ++i) { std::vector<History::Contact> l; for (const D &x : {D{"chrome.exe", "google.com", "Google LLC", "US", 15169, 1, 3e6, 6e7}, {"chrome.exe", "doubleclick.net", "Google LLC", "US", 15169, 1, 8e5, 2e6}, {"chrome.exe", "wikipedia.org", "Wikimedia Foundation", "NL", 14907, 3, 2e5, 9e6}, {"Discord.exe", "discord.gg", "Cloudflare, Inc.", "US", 13335, 1, 6e6, 9e6}, {"Discord.exe", "sentry.io", "Google LLC", "US", 15169, 2, 4e4, 1e4}, {"steam.exe", "steampowered.com", "Valve Corporation", "DE", 32590, 2, 4e5, 3e8}, {"spiel.exe", "unityads.unity3d.com", "Google LLC", "US", 15169, 9, 1e5, 4e6}, {"thunderbird.exe", "gmail.com", "Google LLC", "BE", 15169, 1, 5e5, 4e6}}) if (i % x.every == 0) { History::Contact c; c.name = x.n; c.service = x.s; c.org = x.o; c.country = x.c; c.asn = x.asn; c.up = x.up; c.down = x.down; l.push_back(c); } m_e->history.addContacts(now - i * 86400LL, l); }
      const auto &f = m_e->table().flows(); const qint64 ms = (now - 3) * 1000; int n = 0; for (auto i = f.begin(); i != f.end() && n < 2; ++i, ++n) for (int t = 0; t < 40; ++t) for (int k = 0; k < 14; ++k) m_e->bursts.add(i.key(), ms + 200 + n * 1000 + t + (t > 25 ? 90 : 0), n, 1500); }
    if (m_e->cfg.limits.isEmpty()) { m_e->setLimit("chrome.exe", {{8e9, 0, 1e11}, false}); m_e->setLimit("steam.exe", {{2e9, 0, 0}, true}); }
    m_bloat->reset(); auto *t = new QTimer(this); auto n = std::make_shared<int>(0); connect(t, &QTimer::timeout, this, [=, this] { const int i = ++*n; const int ph = i < 10 ? 1 : i < 45 ? 2 : i < 50 ? 3 : 4; if (i == 1 || i == 10 || i == 45 || i == 50) m_bloat->phase(ph); m_bloat->latency(12 + (ph == 2 ? 70 : ph == 4 ? 35 : 0) + QRandomGenerator::global()->bounded(9.)); m_bloat->speed(ph == 2 ? 7e7 : ph == 4 ? 6e6 : 0); if (i == 90) { BloatTest::Result r; r.idle = 12; r.down = 86; r.up = 50; r.idle95 = 19; r.down95 = 190; r.up95 = 57; r.downRate = 7e7; r.upRate = 6e6; r.bytes = 700000000; m_bloat->finish(r, true); fillBloat(r); t->stop(); } }); t->start(60);
}
