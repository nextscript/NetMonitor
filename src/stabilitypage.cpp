#include "stabilitypage.h"
#include "models.h"
#include <QtWidgets>
#include <cmath>
using namespace stab;

static QLabel *text(const QString &t, const char *name = "", bool wrap = false) { auto *l = new QLabel(t); l->setObjectName(name); l->setWordWrap(wrap); l->setTextFormat(Qt::PlainText); return l; }
static QPushButton *button(const QString &t, auto fn) { auto *b = new QPushButton(t); QObject::connect(b, &QPushButton::clicked, b, fn); return b; }
static QFrame *box(QVBoxLayout *&l) { auto *f = new QFrame; f->setObjectName("card"); l = new QVBoxLayout(f); l->setContentsMargins(16, 14, 16, 14); l->setSpacing(9); return f; }
static QTableWidget *table(const QStringList &head, int stretch) { auto *t = new QTableWidget(0, int(head.size())); t->setHorizontalHeaderLabels(head); for (int i = 0; i < head.size(); ++i) t->horizontalHeaderItem(i)->setTextAlignment(Qt::AlignLeft | Qt::AlignVCenter); t->verticalHeader()->hide(); t->verticalHeader()->setDefaultSectionSize(28); t->setShowGrid(false); t->setAlternatingRowColors(true); t->setSelectionBehavior(QAbstractItemView::SelectRows); t->setEditTriggers(QAbstractItemView::NoEditTriggers); t->horizontalHeader()->setDefaultSectionSize(110); t->horizontalHeader()->setSectionResizeMode(stretch, QHeaderView::Stretch); return t; }
static QString num(double v) { return QLocale().toString(v, 'f', v < 10 ? 1 : 0); }
static QString ms(double v) { return v < 0 ? QString("–") : num(v) + " ms"; }
static QString bits(double bytes) { return QLocale().toString(bytes * 8 / 1e6, 'f', bytes < 1.25e6 ? 1 : 0) + " Mbit/s"; }
static QString clockText(qint64 t) { t = (t + 500) / 1000; return t >= 3600 ? QString("%1:%2:%3").arg(t / 3600).arg(t / 60 % 60, 2, 10, QChar('0')).arg(t % 60, 2, 10, QChar('0')) : QString("%1:%2").arg(t / 60).arg(t % 60, 2, 10, QChar('0')); }
static QColor alpha(QColor c, double a) { c.setAlphaF(float(std::clamp(a, 0., 1.))); return c; }
static QString reasonText(Reason r) { return r == Pause ? QObject::tr("Pause") : r == Standby ? QObject::tr("Standby") : QObject::tr("Netzwechsel"); }

// ---- Weg zum Ziel
const QColor StabilityView::Lost{"#c79bff"}, StabilityView::Web{"#6fa8ff"};
QColor StabilityView::color(const Settings &s, double v) { return s.method == Https ? Web : v <= s.limit[0] ? ui::Down : v <= s.limit[1] ? QColor("#ffe066") : v <= s.limit[2] ? QColor("#ff9f45") : QColor("#ff4d4d"); }
void ProbeLane::probed(quint32 seq)
{
    const auto *x = m_s->session(); if (!x || m_target >= x->count()) return; const auto &v = x->data(m_target).v; if (v.empty() || seq < v.front().seq || seq > v.back().seq) return; const Probe &p = v[seq - v.front().seq];
    auto d = std::find_if(m_dots.begin(), m_dots.end(), [&](const Dot &o) { return o.seq == seq; }); if (d == m_dots.end()) { if (p.status == Missed || p.status == Aborted || !isVisible()) return; m_dots.push_back({seq}); d = m_dots.end() - 1; } d->status = p.status; d->ms = p.ms; if (p.status == Ok) m_color = StabilityView::color(x->s, p.ms); else if (p.status != Open) m_color = StabilityView::Lost;
}
void ProbeLane::step(double dt)
{
    if (m_calm) { m_dots.clear(); m_shake = 0; return; } if (m_s->state() == Stability::Running) m_wave += dt; m_shake += ((m_s->state() == Stability::Running ? std::min(jitter, 40.) / 40 * 9 : 0) - m_shake) * ease(dt, 3); m_ring = std::min(1., m_ring + dt * 2);
    for (auto &d : m_dots) { const double leg = .28 + std::clamp(d.ms, 0., 800.) / 320; // langsame Antwort, langsamer Punkt
        if (d.status > Ok) { if (d.x < .97) d.x = std::min(.97, d.x + dt / .35); else d.fade += dt * .9; } else if (!d.back) { d.x = std::min(1., d.x + dt / leg); if (d.x >= 1 && d.status == Ok) { d.back = true; m_ring = 0; } } else { d.x -= dt / leg; if (d.x <= 0) d.fade = 1; } }
    std::erase_if(m_dots, [](const Dot &d) { return d.fade >= 1; });
}
void ProbeLane::paintEvent(QPaintEvent *)
{
    QPainter p(this); p.setRenderHint(QPainter::Antialiasing); const auto *x = m_s->session(); const double L = 14, R = width() - 18., y = height() / 2.; const bool on = m_s->state() == Stability::Running || m_s->state() == Stability::Finishing; const QColor c = m_color.isValid() ? m_color : ui::Mute;
    const auto wire = [&](double t) { return y + m_shake * std::sin(t * 22 - m_wave * 9) * std::sin(t * 3.14159); }; QPainterPath w; for (int i = 0; i <= 80; ++i) { const double t = i / 80.; const QPointF q(L + (R - L) * t, wire(t)); if (i) w.lineTo(q); else w.moveTo(q); } p.strokePath(w, QPen(alpha(c, on ? .16 : .08), 9, Qt::SolidLine, Qt::RoundCap)); p.strokePath(w, QPen(on ? c.darker(190) : ui::Line, 2, Qt::SolidLine, Qt::RoundCap));
    for (const auto &d : m_dots) {
        const double t = std::clamp(d.x, 0., 1.); const QPointF q(L + (R - L) * t, wire(t)); if (d.status > Ok && d.x >= .97) { const double r = 6 + 8 * d.fade; p.setPen(QPen(alpha(StabilityView::Lost, 1 - d.fade), 2.4, Qt::SolidLine, Qt::RoundCap)); p.drawLine(q + QPointF(-r, -r), q + QPointF(r, r)); p.drawLine(q + QPointF(-r, r), q + QPointF(r, -r)); continue; }
        const QColor k = d.status == Ok && x ? StabilityView::color(x->s, d.ms) : d.status > Ok ? StabilityView::Lost : ui::Text; const double tail = d.back ? .09 : -.09; QLinearGradient g(q, QPointF(L + (R - L) * std::clamp(t + tail, 0., 1.), q.y())); g.setColorAt(0, alpha(k, .8)); g.setColorAt(1, alpha(k, 0)); if (d.status != Open || d.x < 1) p.strokePath([&] { QPainterPath s(q); for (int i = 1; i <= 6; ++i) { const double u = std::clamp(t + tail * i / 6, 0., 1.); s.lineTo(L + (R - L) * u, wire(u)); } return s; }(), QPen(g, 4, Qt::SolidLine, Qt::RoundCap)); p.setPen(Qt::NoPen);
        const double wait = d.status == Open && d.x >= 1 ? 1.5 + 1.5 * std::sin(m_time * 7) : 0; p.setBrush(alpha(k, .25)); p.drawEllipse(q, 8 + wait, 8 + wait); p.setBrush(k); p.drawEllipse(q, 4, 4);
    }
    p.setPen(QPen(on ? ui::Text : ui::Mute, 2)); p.setBrush(ui::Panel); p.drawEllipse(QPointF(L, y), 7, 7); if (m_ring < 1) { p.setPen(QPen(alpha(c, 1 - m_ring), 2)); p.setBrush(Qt::NoBrush); p.drawEllipse(QPointF(R, y), 8 + 8 * m_ring, 8 + 8 * m_ring); } p.setPen(QPen(on ? c : ui::Mute, 2)); p.setBrush(on ? alpha(c, .35) : ui::Panel); p.drawEllipse(QPointF(R, y), 8, 8);
    if (m_s->state() == Stability::Paused) { p.setPen(ui::Mute); p.drawText(rect().adjusted(0, 0, 0, -36), Qt::AlignCenter, QObject::tr("Pausiert")); }
}

// ---- Diagramm
StabilityView::StabilityView(Stability *s) : m_s(s) { setMouseTracking(true); setFocusPolicy(Qt::StrongFocus); setAccessibleName(tr("Antwortzeiten im Zeitverlauf")); fit(); }
void StabilityView::fit() { const auto *x = m_s->session(); const int n = x ? x->count() : 2; setFixedHeight(n * (n > 2 ? 108 : 132) + (x && (x->s.load || x->loadTest) ? 54 : 0) + 26); m_key.clear(); }
double StabilityView::now() const { const auto *x = m_s->session(); return x && x->end ? double(x->end) : double(m_s->now()); }
void StabilityView::range(double &a, double &b) const
{
    const auto *x = m_s->session(); if (!x) { a = 0; b = m_span; return; } if (m_mode == Free) { a = m_from; b = m_to; return; } b = now(); if (m_mode == Whole) { a = double(x->start); b = std::max(b, a + 10000); const double q = 1000 * std::ceil((b - a) / 600000); b = a + std::ceil((b - a) / q) * q; } else a = b - m_span;
}
double StabilityView::x(qint64 t) const { double a, b; range(a, b); return Left + (double(t) - a) / (b - a) * (right() - Left); }
QRectF StabilityView::lane(int i) const { const auto *s = m_s->session(); const int n = s ? s->count() : 1; const double h = (height() - 26 - (s && (s->s.load || s->loadTest) ? 54 : 0)) / double(n); return {Left, i * h + 20, right() - Left, h - 26}; }
void StabilityView::show(Mode m) { m_mode = m; if (m == Live) m_span = 60000; m_key.clear(); update(); emit modeChanged(); }
void StabilityView::zoom(double f, double at)
{
    const auto *s = m_s->session(); if (!s) return; double a, b; range(a, b); const double end = now(), whole = std::max(10000., end - double(s->start)); if (at < 0) at = m_mode == Live ? 1 : .5; const double span = std::clamp((b - a) * f, 3000., std::max(whole, 60000.)), c = a + (b - a) * at;
    m_from = c - span * at; m_to = m_from + span; m_span = span; m_mode = m_to >= end - span * .02 ? Live : Free; if (span >= whole && f > 1) m_mode = Whole; m_key.clear(); update(); emit modeChanged();
}
void StabilityView::jump(int i, qint64 t)
{
    const auto *s = m_s->session(); if (!s) return; double a, b; range(a, b); const double span = m_mode == Whole ? 60000 : b - a; m_from = double(t) - span * .4; m_to = m_from + span; m_mode = Free; m_flash = 1; m_key.clear(); if (i < 0) i = 0; const auto &v = s->data(i).v; const auto p = std::lower_bound(v.begin(), v.end(), t, [](const Probe &q, qint64 w) { return q.t < w; }); if (p != v.end()) { m_keys = true; m_sel = i; m_seq = p->seq; setAccessibleDescription(details()); } update(); emit modeChanged();
}
void StabilityView::clear() { m_sel = -1; m_keys = false; m_mode = Live; m_span = 60000; for (double &t : m_top) t = 20; fit(); emit modeChanged(); }
const Probe *StabilityView::probe(int i, quint32 q) const { const auto *s = m_s->session(); if (!s || i < 0 || i >= s->count()) return nullptr; const auto &v = s->data(i).v; return v.empty() || q < v.front().seq || q > v.back().seq ? nullptr : &v[q - v.front().seq]; }
QString StabilityView::details() const
{
    const auto *p = probe(m_sel, m_seq); if (!p) return {}; const auto *s = m_s->session(); QStringList l{QDateTime::fromMSecsSinceEpoch(p->t).toString("HH:mm:ss.zzz").chopped(2) + "  ·  " + s->name(m_sel), (s->s.method == Icmp ? QString("ICMP") : QString("HTTPS")) + "  ·  " + (p->status == Ok ? ms(p->ms) : statusText(p->status, p->code))};
    if (p->first) l << tr("Mit neuem Verbindungsaufbau"); if (p->down >= 0 && p->up >= 0) l << "↓ " + bits(p->down) + "   ↑ " + bits(p->up); return l.join('\n');
}
void StabilityView::step(double dt)
{
    const auto *s = m_s->session(); m_flash = std::max(0., m_flash - dt * .8); if (!s) return; double a, b; range(a, b);
    for (int i = 0; i < std::min(3, s->count()); ++i) { double t = 12; const auto &d = s->data(i); const auto &v = d.v; auto p = std::lower_bound(v.begin(), v.end(), qint64(a), [](const Probe &q, qint64 w) { return q.t < w; }); for (; p != v.end() && p->t <= b; ++p) t = std::max(t, p->ms); if (!v.empty() && a < v.front().t) for (size_t k = size_t(std::max(0., a - double(s->start)) / d.width); k < d.old.size() && double(s->start) + double(k) * d.width < double(v.front().t); ++k) t = std::max(t, double(d.old[k].max)); m_top[i] += (t * 1.18 - m_top[i]) * ease(dt, 5); if (std::abs(t * 1.18 - m_top[i]) < .2) m_top[i] = t * 1.18; }
}
void StabilityView::draw(QPainter &p)
{
    p.setRenderHint(QPainter::Antialiasing); QFont f = font(); f.setPixelSize(11); p.setFont(f); const auto *s = m_s->session(); double a, b; range(a, b); const double R = right(), W = R - Left, px = W / (b - a), n = now(), end = height() - 24.; const bool single = s->s.interval * px >= 3;
    const auto X = [&](double t) { return Left + (t - a) * px; }; const auto cross = [&](double x, double w, const QRectF &r, double k) { p.fillRect(QRectF(x, r.top(), std::max(1.5, w), r.height()), alpha(Lost, .16 * k)); p.setPen(QPen(alpha(Lost, .95 * k), 1.8, Qt::SolidLine, Qt::RoundCap)); const double g = std::min(5., w * .15); p.drawLine(QPointF(x + g, r.top()), QPointF(x + w - g, r.bottom())); p.drawLine(QPointF(x + w - g, r.top()), QPointF(x + g, r.bottom())); };
    // Zeitachse
    static const int steps[] = {1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 21600, 43200, 86400}; int st = steps[16]; for (int k : steps) if (k * 1000 * px >= 74) { st = k; break; } const qint64 off = QDateTime::fromMSecsSinceEpoch(qint64(b)).offsetFromUtc() * 1000LL;
    for (qint64 t = (qint64(a) + off) / (st * 1000LL) * st * 1000LL - off; t <= b; t += st * 1000LL) { if (t < a) continue; p.setPen(alpha(ui::Line, .7)); p.drawLine(QPointF(X(double(t)), 16), QPointF(X(double(t)), end)); p.setPen(ui::Mute); if (X(double(t)) < R - 24) p.drawText(QRectF(X(double(t)) - 40, end + 5, 80, 16), Qt::AlignCenter, QDateTime::fromMSecsSinceEpoch(t).toString(st < 60 ? "HH:mm:ss" : "HH:mm")); }
    if (s->loadTest) { static const char *names[] = {"", QT_TR_NOOP("Leerlauf"), QT_TR_NOOP("Download"), QT_TR_NOOP("Erholung"), QT_TR_NOOP("Upload")}; const auto &v = s->data(0).v; for (size_t i = 0; i < v.size();) { size_t k = i; while (k < v.size() && v[k].phase == v[i].phase) ++k; const double x0 = std::max(Left, X(double(v[i].t))), x1 = std::min(R, X(double(v[k - 1].t + s->s.interval))); if (v[i].phase != None && x1 > x0) { const QColor c = v[i].phase == Down ? ui::Down : v[i].phase == Up ? ui::Up : ui::Mute; p.fillRect(QRectF(x0, 16, x1 - x0, end - 16), alpha(c, .06)); p.setPen(c); p.drawText(QRectF(x0 + 4, 2, x1 - x0, 14), Qt::AlignRight | Qt::TextSingleLine, tr(names[v[i].phase])); } i = k; } }
    for (int i = 0; i < s->count(); ++i) {
        const QRectF r = lane(i); const double T = r.top(), B = r.bottom(), top = m_top[std::min(i, 2)]; const auto H = [&](double v) { return std::min(1., v / top) * (B - T); }; p.setPen(ui::Text); p.drawText(QRectF(4, T - 18, Left + 260, 14), Qt::AlignLeft, s->name(i)); p.setPen(ui::Mute); p.drawText(QRectF(0, T - 3, Left - 8, 14), Qt::AlignRight, num(top)); p.drawText(QRectF(0, B - 12, Left - 8, 14), Qt::AlignRight, "0 ms");
        if (s->s.method == Icmp) for (double l : s->s.limit) if (l < top) { p.setPen(QPen(alpha(color(s->s, l + .01), .3), 1, Qt::DashLine)); p.drawLine(QPointF(Left, B - H(l)), QPointF(R, B - H(l))); } p.setPen(ui::Line); p.drawLine(QPointF(Left, B), QPointF(R, B)); p.save(); p.setClipRect(QRectF(Left, 0, W, height()));
        const auto &d = s->data(i); const auto &v = d.v; auto q = std::lower_bound(v.begin(), v.end(), qint64(a) - s->s.interval, [](const Probe &o, qint64 w) { return o.t < w; });
        if (single) for (; q != v.end() && q->t <= b; ++q) { const double x0 = X(double(q->t)), w = s->s.interval * px, bw = std::max(1.5, w * .74), age = m_calm ? 1 : std::clamp((n - double(q->t) - std::max(0., q->ms)) / 260, 0., 1.), k = 1 - std::pow(1 - age, 3);
            if (q->status == Ok) { const double h = std::max(2., H(q->ms) * k); const QColor c = color(s->s, q->ms); QLinearGradient g(0, B - h, 0, B); g.setColorAt(0, c); g.setColorAt(1, alpha(c, .45)); p.setPen(Qt::NoPen); p.setBrush(g); const double rad = std::min(3., bw / 3); p.drawRoundedRect(QRectF(x0, B - h, bw, h), rad, rad); }
            else if (q->status == Open) { p.setPen(Qt::NoPen); p.setBrush(alpha(ui::Text, m_calm ? .25 : .18 + .12 * std::sin(m_time * 7))); p.drawRect(QRectF(x0, B - 3, bw, 3)); }
            else if (q->status == Missed || q->status == Aborted) { p.setPen(QPen(ui::Mute, 1, Qt::DotLine)); p.drawLine(QPointF(x0 + bw / 2, T), QPointF(x0 + bw / 2, B)); } else cross(x0, bw, r, 1); }
        else { // mehrere Messungen je Bildpunkt: Minimum, Maximum und Fehler bleiben sichtbar
            std::vector<Bucket> c(size_t(W) + 1); const auto put = [&](double t, double lo, double hi, quint32 ok, quint32 bad) { const auto k = size_t(std::clamp((t - a) * px, 0., W)); auto &o = c[k]; if (ok) { o.min = float(o.ok ? std::min(double(o.min), lo) : lo); o.max = float(std::max(double(o.max), hi)); } o.ok += ok; o.bad += bad; };
            if (!v.empty() && a < v.front().t) for (size_t k = size_t(std::max(0., a - double(s->start)) / d.width); k < d.old.size(); ++k) { const double t = double(s->start) + double(k) * d.width; if (t >= v.front().t || t > b) break; if (d.old[k].ok + d.old[k].bad) { const int m = std::max(1, int(d.width * px)); for (int z = 0; z < m; ++z) put(t + z / px, d.old[k].min, d.old[k].max, d.old[k].ok, d.old[k].bad); } }
            for (; q != v.end() && q->t <= b; ++q) if (q->t >= a) { if (q->status == Ok) put(double(q->t), q->ms, q->ms, 1, 0); else if (q->status > Ok && q->status < Local) put(double(q->t), 0, 0, 0, 1); }
            const int hold = std::max(1, int(s->s.interval * px)); p.setRenderHint(QPainter::Antialiasing, false); for (size_t k = 0; k < c.size(); ++k) if (c[k].ok) { const double x0 = Left + double(k); const QColor h = color(s->s, c[k].max); p.fillRect(QRectF(x0, B - H(c[k].max), hold, H(c[k].max)), alpha(h, .6)); p.fillRect(QRectF(x0, B - H(c[k].min), hold, H(c[k].min)), color(s->s, c[k].min)); }
            p.setRenderHint(QPainter::Antialiasing); double lastX = -99; for (size_t k = 0; k < c.size(); ++k) if (c[k].bad) { const double x0 = Left + double(k); p.fillRect(QRectF(x0, T, 1.5, B - T), alpha(Lost, .85)); if (x0 - lastX > 9) { p.setPen(QPen(Lost, 1.6)); p.drawLine(QPointF(x0 - 3, T), QPointF(x0 + 4, T + 7)); p.drawLine(QPointF(x0 + 4, T), QPointF(x0 - 3, T + 7)); lastX = x0; } }
        }
        for (const auto &g : s->gaps) { const double x0 = X(double(g.from)), x1 = X(g.to ? double(g.to) : n); if (x1 < Left || x0 > R) continue; const QRectF z(x0, T, std::max(2., x1 - x0), B - T); p.fillRect(z, ui::Panel); p.fillRect(z, QBrush(alpha(ui::Mute, .4), Qt::BDiagPattern)); if (z.width() > 60) { p.setPen(ui::Mute); p.drawText(z, Qt::AlignCenter, reasonText(g.reason)); } } p.restore();
    }
    if (s->s.load || s->loadTest) { // Auslastung im gleichen Zeitraster
        const double B = end - 4, T = B - 34; const auto &v = s->data(0).v; double top[2]{1, 1}; bool any = false; auto q0 = std::lower_bound(v.begin(), v.end(), qint64(a) - s->s.interval, [](const Probe &o, qint64 w) { return o.t < w; }); for (auto q = q0; q != v.end() && q->t <= b; ++q) { top[0] = std::max({top[0], q->down, q->up}); any |= q->down >= 0; } top[1] = top[0]; p.setPen(ui::Mute); p.drawText(QRectF(4, T - 15, 300, 14), Qt::AlignLeft, tr("Auslastung")); if (any) { p.setPen(ui::Down); p.drawText(QRectF(R - 300, T - 15, 300, 14), Qt::AlignRight, tr("höchstens %1").arg(bits(top[0]))); } p.setPen(ui::Line); p.drawLine(QPointF(Left, B), QPointF(R, B)); p.save(); p.setClipRect(QRectF(Left, T - 2, W, B - T + 4));
        if (!any) { p.setPen(ui::Mute); p.drawText(QRectF(Left, T, W, B - T), Qt::AlignCenter, tr("Keine Lastdaten")); } else for (int k : {0, 1}) { QPainterPath l; bool open = false; double x0 = 0, lx = -9; for (auto q = q0; q != v.end() && q->t <= b; ++q) { const double y = k ? q->up : q->down; if (y < 0 || q->gap) { if (open) { l.lineTo(lx, B); l.closeSubpath(); open = false; } if (y < 0) continue; } x0 = X(double(q->t)); const double yy = B - y / top[k] * (B - T); if (!open) { l.moveTo(x0, B); open = true; } l.lineTo(x0, yy); lx = x0; } if (open) { l.lineTo(lx, B); l.closeSubpath(); } const QColor c = k ? ui::Up : ui::Down; p.fillPath(l, alpha(c, .22)); p.strokePath(l, QPen(c, 1.4)); } p.restore();
    }
}
void StabilityView::paintEvent(QPaintEvent *)
{
    QPainter p(this); const auto *s = m_s->session(); if (!s) return; double a, b; range(a, b); const double px = (right() - Left) / (b - a);
    if (s->s.interval * px >= 3) draw(p); else { // lange Zeiträume nur neu zeichnen, wenn sich etwas geändert hat
        const QString key = QString("%1 %2 %3 %4 %5 %6 %7 %8").arg(s->version).arg(qint64(a * px)).arg(qint64(b * px)).arg(width()).arg(height()).arg(int(m_top[0] * 5)).arg(int(m_top[1] * 5)).arg(int(m_top[2] * 5)); if (key != m_key || m_cache.isNull()) { m_key = key; m_cache = QPixmap(size() * devicePixelRatioF()); m_cache.setDevicePixelRatio(devicePixelRatioF()); m_cache.fill(Qt::transparent); QPainter c(&m_cache); c.setFont(font()); draw(c); } p.drawPixmap(0, 0, m_cache); }
    p.setRenderHint(QPainter::Antialiasing); if (hasFocus()) { p.setPen(QPen(alpha(ui::Down, .7), 1)); p.setBrush(Qt::NoBrush); p.drawRoundedRect(QRectF(rect()).adjusted(.5, .5, -.5, -.5), 6, 6); }
    const auto *q = probe(m_sel, m_seq); if (!q) return; const double x0 = x(q->t), w = std::max(2., s->s.interval * px * .74); if (x0 < Left - w || x0 > right()) return; for (int i = 0; i < s->count(); ++i) p.fillRect(QRectF(x0, lane(i).top(), w, lane(i).height()), alpha(Qt::white, i == m_sel ? .16 + .3 * m_flash : .06));
    const QRectF r = lane(m_sel); p.setPen(QPen(Qt::white, 1.2)); p.setBrush(Qt::NoBrush); p.drawRect(QRectF(x0 - 1, r.top(), w + 2, r.height())); const QStringList l = details().split('\n'); QFont f = font(); f.setPixelSize(12); p.setFont(f); const QFontMetricsF m(f); double bw = 0; for (const auto &t : l) bw = std::max(bw, m.horizontalAdvance(t)); bw += 22; const double bh = double(l.size()) * 18 + 12; QRectF z(x0 + w + 10, r.top() + 4, bw, bh); if (z.right() > right()) z.moveRight(x0 - 10); if (z.left() < 2) z.moveLeft(2); if (z.bottom() > height() - 2) z.moveBottom(height() - 2.); p.setPen(QPen(ui::Line.lighter(170), 1)); p.setBrush(ui::Raise); p.drawRoundedRect(z, 7, 7); p.setPen(ui::Text); int k = 0; for (const auto &t : l) p.drawText(QRectF(z.left() + 11, z.top() + 6 + 18 * k++, bw, 18), Qt::AlignLeft | Qt::AlignVCenter, t);
}
void StabilityView::pick(const QPointF &pos)
{
    const auto *s = m_s->session(); m_sel = -1; if (!s || pos.x() < Left || pos.x() > right()) { return; } double a, b; range(a, b); const double t = a + (pos.x() - Left) / (right() - Left) * (b - a), per = (b - a) / (right() - Left); for (int i = 0; i < s->count(); ++i) { if (pos.y() < lane(i).top() - 20 || pos.y() > lane(i).bottom() + 6) continue; const auto &v = s->data(i).v; const double reach = std::max(double(s->s.interval), 3 * per); const Probe *best = nullptr;
        for (auto p = std::lower_bound(v.begin(), v.end(), qint64(t - reach), [](const Probe &q, qint64 w) { return q.t < w; }); p != v.end() && p->t <= t + (per > s->s.interval ? reach : 0); ++p) { const auto weight = [](const Probe &q) { return q.status > Ok ? 1e9 : q.ms; }; if (!best || per * 3 < s->s.interval || weight(*p) > weight(*best)) best = &*p; } if (best) { m_sel = i; m_seq = best->seq; } }
}
void StabilityView::select(int i, quint32 q, bool reveal) { const auto *p = probe(i, q); if (!p) return; m_sel = i; m_seq = q; m_keys = true; double a, b; range(a, b); if (reveal && (p->t < a || p->t > b)) { const double span = b - a; m_from = double(p->t) - span / 2; m_to = m_from + span; m_mode = Free; emit modeChanged(); } setAccessibleDescription(details()); update(); }
void StabilityView::mouseMoveEvent(QMouseEvent *e)
{
    if (m_drag.x() >= 0 && m_mode != Whole && std::abs(e->position().x() - m_drag.x()) > 3) { double a, b; range(a, b); const double span = b - a, n = now(); m_from = m_dragFrom - (e->position().x() - m_drag.x()) / (right() - Left) * span; m_to = m_from + span; m_mode = Free; if (m_to >= n) m_mode = Live; m_key.clear(); emit modeChanged(); return; } m_keys = false; pick(e->position());
}
void StabilityView::mousePressEvent(QMouseEvent *e) { double b; range(m_dragFrom, b); m_drag = e->position(); }
void StabilityView::mouseReleaseEvent(QMouseEvent *) { m_drag = {-1, -1}; }
void StabilityView::leaveEvent(QEvent *) { if (!m_keys) m_sel = -1; }
void StabilityView::wheelEvent(QWheelEvent *e) { if (!(e->modifiers() & Qt::ControlModifier)) { e->ignore(); return; } zoom(e->angleDelta().y() > 0 ? .75 : 1.33, std::clamp((e->position().x() - Left) / (right() - Left), 0., 1.)); e->accept(); } // ohne Strg blättert das Rad die Seite
bool StabilityView::event(QEvent *e) { return AnimView::event(e); }
void StabilityView::focusInEvent(QFocusEvent *e) { AnimView::focusInEvent(e); const auto *s = m_s->session(); if (s && e->reason() != Qt::MouseFocusReason && m_sel < 0 && s->latest(0)) select(0, s->latest(0)->seq, false); }
void StabilityView::focusOutEvent(QFocusEvent *e) { AnimView::focusOutEvent(e); if (m_keys && e->reason() != Qt::ActiveWindowFocusReason) { m_keys = false; m_sel = -1; } }
void StabilityView::keyPressEvent(QKeyEvent *e)
{
    const auto *s = m_s->session(); if (!s) return AnimView::keyPressEvent(e); if (m_sel < 0) { m_sel = 0; m_seq = s->latest(0) ? s->latest(0)->seq : 0; } const auto &v = s->data(m_sel).v; if (v.empty()) return AnimView::keyPressEvent(e); const quint32 step = e->modifiers() & Qt::ControlModifier ? 10 : 1, lo = v.front().seq, hi = v.back().seq;
    switch (e->key()) { case Qt::Key_Left: select(m_sel, m_seq > lo + step ? m_seq - step : lo, true); break; case Qt::Key_Right: select(m_sel, std::min(hi, m_seq + step), true); break; case Qt::Key_Up: if (m_sel > 0) select(m_sel - 1, m_seq, true); break; case Qt::Key_Down: if (m_sel + 1 < s->count()) select(m_sel + 1, m_seq, true); break; case Qt::Key_Home: select(m_sel, lo, true); break; case Qt::Key_End: select(m_sel, hi, true); break; case Qt::Key_Plus: zoom(.6); break; case Qt::Key_Minus: zoom(1.7); break; default: AnimView::keyPressEvent(e); }
}

// ---- Seite
StabilityPage::StabilityPage(Engine *e) : m_e(e), m_st(&e->stability), m_s(Settings::from(e->cfg.stability))
{
    auto *outer = new QVBoxLayout(this); outer->setContentsMargins(0, 0, 0, 0); auto *in = new QWidget; in->setObjectName("page"); auto *l = new QVBoxLayout(in); l->setContentsMargins(0, 0, 6, 0); l->setSpacing(12); auto *sc = new QScrollArea; sc->setWidget(in); sc->setWidgetResizable(true); sc->setFrameShape(QFrame::NoFrame); sc->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff); outer->addWidget(sc);
    QVBoxLayout *c; auto *f = box(c); auto *h = new QHBoxLayout; auto *t = new QVBoxLayout; t->setSpacing(3); t->addWidget(text(tr("Stabilitätstest"), "big")); t->addWidget(m_state = text({}, "mute", true)); h->addLayout(t, 1);
    m_start = button({}, [this] { begin(false); }); m_start->setObjectName("primary"); m_pause = button({}, [this] { if (m_st->state() == Stability::Paused) m_st->resume(); else m_st->pause(); }); m_stop = button(tr("Stoppen"), [this] { m_st->stop(); }); m_export = new QPushButton(tr("Exportieren")); auto *m = new QMenu(m_export); m->addAction(tr("Als CSV speichern"), this, [this] { save(false); }); m->addAction(tr("Als JSON speichern"), this, [this] { save(true); }); m->addSeparator(); m_anon = m->addAction(tr("Zieladressen anonymisieren")); m_anon->setCheckable(true); m_export->setMenu(m); m_reset = button(tr("Zurücksetzen"), [this] { m_st->reset(); }); m_reset->setToolTip(tr("Leert nur diese Ansicht. Gespeicherte Messungen bleiben erhalten."));
    m_load = button(tr("Lasttest starten"), [this] { begin(true); }); for (auto *b : {m_pause, m_stop, m_export, m_reset, m_load, m_start}) h->addWidget(b, 0, Qt::AlignTop); c->addLayout(h); m_warn = text({}, "", true); m_warn->setStyleSheet("color:#ffb163"); c->addWidget(m_warn); c->addWidget(m_setup = buildSetup()); l->addWidget(f);
    m_live = new QWidget; auto *v = new QVBoxLayout(m_live); v->setContentsMargins(0, 0, 0, 0); v->setSpacing(12); QVBoxLayout *k; auto *lf = box(k); m_laneList = k; v->addWidget(lf);
    auto *cf = box(k); h = new QHBoxLayout; h->addWidget(text(tr("Antwortzeiten im Zeitverlauf"), "big")); h->addStretch(); m_view = new StabilityView(m_st); int i = 0; for (const QString &n : {tr("Letzte 60 s"), tr("Gesamter Test")}) { auto *b = button(n, [this, i] { m_view->show(i ? StabilityView::Whole : StabilityView::Live); }); b->setCheckable(true); b->setProperty("chip", true); h->addWidget(m_chips[i++] = b); } for (const auto &[n, tip, z] : {std::tuple{QString("−"), tr("Verkleinern"), 1.7}, {QString("+"), tr("Vergrößern"), .6}}) { auto *b = button(n, [this, z] { m_view->zoom(z); }); b->setToolTip(tip); b->setAccessibleName(tip); b->setFixedWidth(38); b->setStyleSheet("padding:4px"); h->addWidget(b); } k->addLayout(h);
    k->addWidget(m_legend = text({}, "", true)); m_legend->setTextFormat(Qt::RichText); k->addWidget(m_view); k->addWidget(text(tr("Ziehen verschiebt, Strg und Mausrad zoomen. Mit den Pfeiltasten gehst du von Messung zu Messung."), "mute", true)); m_counts = table({tr("Ziel"), tr("Gesendet"), tr("Erfolgreich"), tr("Offen"), tr("Timeouts"), tr("Sonstige Fehler"), tr("Min."), tr("Ø"), tr("Max.")}, 0); m_counts->setSelectionMode(QAbstractItemView::NoSelection); m_counts->setFocusPolicy(Qt::NoFocus); m_counts->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff); k->addWidget(m_counts); v->addWidget(cf);
    auto *sf = box(k); k->addWidget(text(tr("Zusammenfassung"), "big")); k->addWidget(m_sum = text({}, "", true)); m_sum->setTextInteractionFlags(Qt::TextSelectableByMouse); m_log = new QToolButton; m_log->setCheckable(true); m_log->setToolButtonStyle(Qt::ToolButtonTextBesideIcon); m_log->setArrowType(Qt::RightArrow); m_log->setStyleSheet("QToolButton{border:0;padding:4px 0;color:#8ba0ad} QToolButton:focus{color:#54e0c0}"); k->addWidget(m_log); m_events = table({tr("Zeit"), tr("Ereignis")}, 1); m_events->setSelectionMode(QAbstractItemView::SingleSelection); m_events->setFixedHeight(190); m_events->hide(); k->addWidget(m_events); v->addWidget(sf);
    connect(m_log, &QToolButton::toggled, this, [this](bool on) { m_log->setArrowType(on ? Qt::DownArrow : Qt::RightArrow); m_events->setVisible(on); }); const auto go = [this](int r) { if (auto *it = m_events->item(r, 0)) m_view->jump(it->data(Qt::UserRole + 1).toInt(), it->data(Qt::UserRole).toLongLong()); }; connect(m_events, &QTableWidget::cellClicked, this, go); connect(m_events, &QTableWidget::cellActivated, this, go);
    l->addWidget(m_live); l->addStretch(); connect(m_view, &StabilityView::modeChanged, this, [this] { m_chips[0]->setChecked(m_view->mode() == StabilityView::Live); m_chips[1]->setChecked(m_view->mode() == StabilityView::Whole); }); m_chips[0]->setChecked(true);
    connect(m_st, &Stability::stateChanged, this, &StabilityPage::layoutState); connect(m_st, &Stability::probed, this, [this](int i, quint32 q) { if (i < int(m_lane.size())) m_lane[size_t(i)].view->probed(q); }); connect(m_st, &Stability::storageFailed, this, [this](const QString &t) { emit message(tr("Der Stabilitätstest lässt sich nicht speichern: %1").arg(t), true); }); auto *tm = new QTimer(this); connect(tm, &QTimer::timeout, this, [this] { if (isVisible() && m_st->session()) refresh(); }); tm->start(400); layoutState();
}
QWidget *StabilityPage::buildSetup()
{
    auto *w = new QWidget; auto *l = new QVBoxLayout(w); l->setContentsMargins(0, 4, 0, 0); l->setSpacing(10); auto *g = new QGridLayout; g->setHorizontalSpacing(14); g->setVerticalSpacing(4); l->addLayout(g); int c = 0; const auto put = [&](const QString &n, QWidget *x) { auto *b = text(n, "mute"); b->setBuddy(x); x->setAccessibleName(n); g->addWidget(b, 0, c); g->addWidget(x, 1, c++); }; const auto changed = [this] { store(); };
    m_minutes = new QComboBox; for (int m : {1, 5, 15, 30, 60, 0}) m_minutes->addItem(!m ? tr("Bis zum Stopp") : m == 1 ? tr("1 Minute") : tr("%1 Minuten").arg(m), m); m_minutes->setCurrentIndex(m_minutes->findData(m_s.minutes)); put(tr("Dauer"), m_minutes); m_interval = new QComboBox; for (int i : {250, 500, 1000, 2000, 5000}) m_interval->addItem(i < 1000 ? QString("%1 ms").arg(i) : tr("%1 s").arg(i / 1000), i); m_interval->setCurrentIndex(m_interval->findData(m_s.interval)); put(tr("Intervall je Ziel"), m_interval);
    m_timeout = new QComboBox; for (int i = 1; i <= 10; ++i) m_timeout->addItem(tr("%1 s").arg(i), i * 1000); m_timeout->setCurrentIndex(m_s.timeout / 1000 - 1); put(tr("Zeitlimit"), m_timeout); m_method = new QComboBox; m_method->addItem(tr("ICMP (Ping)"), Icmp); m_method->addItem("HTTPS", Https); m_method->setCurrentIndex(m_method->findData(m_s.method)); put(tr("Verfahren"), m_method);
    auto *lim = new QWidget; auto *h = new QHBoxLayout(lim); h->setContentsMargins(0, 0, 0, 0); h->setSpacing(6); for (int i = 0; i < 3; ++i) { auto *b = m_limit[i] = new QSpinBox; b->setRange(1 + i, 5000); b->setButtonSymbols(QAbstractSpinBox::NoButtons); b->setFixedWidth(58); b->setValue(int(m_s.limit[i])); b->setAccessibleName(tr("Farbgrenzen in ms")); connect(b, &QSpinBox::editingFinished, this, [this] { for (int k = 1; k < 3; ++k) if (m_limit[k]->value() <= m_limit[k - 1]->value()) m_limit[k]->setValue(m_limit[k - 1]->value() + 1); store(); }); h->addWidget(b); } put(tr("Farbgrenzen in ms"), lim); g->setColumnStretch(c, 1);
    for (auto *b : {m_minutes, m_interval, m_timeout}) connect(b, &QComboBox::currentIndexChanged, this, changed); connect(m_method, &QComboBox::currentIndexChanged, this, [this] { store(); fillTargets(); }); m_compare = new QCheckBox(tr("Mit der Auslastung vergleichen")); m_compare->setChecked(m_s.load); connect(m_compare, &QCheckBox::toggled, this, changed); l->addWidget(m_compare);
    l->addWidget(text(tr("Ziele"), "mute")); m_targets = new QWidget; m_targetList = new QVBoxLayout(m_targets); m_targetList->setContentsMargins(0, 0, 0, 0); m_targetList->setSpacing(6); l->addWidget(m_targets); h = new QHBoxLayout; h->addWidget(m_add = button(tr("Ziel hinzufügen"), [this] { m_s.targets().push_back({}); fillTargets(); store(); })); h->addSpacing(8); h->addWidget(m_hint = text({}, "mute", true), 1); l->addLayout(h); fillTargets(); return w;
}
void StabilityPage::fillTargets()
{
    while (auto *i = m_targetList->takeAt(0)) { if (i->widget()) { i->widget()->hide(); i->widget()->deleteLater(); } delete i; } auto &v = m_s.targets(); bool gate = false;
    for (int i = 0; i < int(v.size()); ++i) {
        auto *w = new QWidget; auto *h = new QHBoxLayout(w); h->setContentsMargins(0, 0, 0, 0); const auto &t = v[size_t(i)]; gate |= t.gateway;
        if (t.gateway) { const QString g = line::route().gateway; const bool have = !g.isEmpty() && g != "0.0.0.0"; auto *l = text(tr("Router (Standardgateway): %1").arg(have ? g : tr("Nicht verfügbar"))); if (!have) l->setStyleSheet("color:#ffb163"); l->setMinimumHeight(30); h->addWidget(l, 1); } // die Adresse kommt aus der Routentabelle, nicht aus dem Netz
        else { auto *e = new QLineEdit(t.host); e->setPlaceholderText(m_s.method == Https ? "https://server.example/ping" : tr("Hostname oder IP-Adresse")); e->setAccessibleName(tr("Ziel %1").arg(i + 1)); connect(e, &QLineEdit::textChanged, this, [this, i](const QString &x) { m_s.targets()[size_t(i)].host = x.trimmed(); store(); }); h->addWidget(e, 1); auto *b = new QCheckBox(tr("Eigenes oder freigegebenes Ziel")); b->setToolTip(tr("Nur ankreuzen, wenn der Server dir gehört oder häufige Anfragen erlaubt sind.")); b->setChecked(t.own); connect(b, &QCheckBox::toggled, this, [this, i](bool on) { m_s.targets()[size_t(i)].own = on; store(); }); h->addWidget(b); }
        h->addWidget(button(tr("Entfernen"), [this, i] { m_s.targets().erase(m_s.targets().begin() + i); fillTargets(); store(); })); m_targetList->addWidget(w);
    }
    if (!gate && m_s.method == Icmp && v.size() < 3) { auto *b = button(tr("Router hinzufügen"), [this] { m_s.icmp.insert(m_s.icmp.begin(), Target{{}, true, true}); fillTargets(); store(); }); auto *w = new QWidget; auto *h = new QHBoxLayout(w); h->setContentsMargins(0, 0, 0, 0); h->addWidget(b); h->addStretch(); m_targetList->addWidget(w); } m_add->setEnabled(v.size() < 3); check();
}
void StabilityPage::store()
{
    m_s.minutes = m_minutes->currentData().toInt(); m_s.interval = m_interval->currentData().toInt(); m_s.timeout = m_timeout->currentData().toInt(); m_s.method = Method(m_method->currentData().toInt()); m_s.load = m_compare->isChecked(); for (int i = 0; i < 3; ++i) m_s.limit[i] = m_limit[i]->value(); m_e->cfg.stability = m_s.json(); m_e->save(); check();
}
void StabilityPage::check()
{
    const QString p = m_s.problem(); m_hint->setText(!p.isEmpty() ? p : m_s.method == Https ? tr("Der Prüfendpunkt muss mit Status 200 oder 204 und wenigen Byte antworten.") : QString()); m_hint->setStyleSheet(p.isEmpty() ? "" : "color:#ffb163"); m_start->setEnabled(p.isEmpty()); m_load->setEnabled(p.isEmpty());
}
void StabilityPage::begin(bool load)
{
    if (m_st->busy()) return; if (load) {
        if (otherLoad && otherLoad()) { emit message(tr("Es läuft schon ein anderer Lasttest."), true); return; }
        if (QMessageBox::question(this, tr("Lasttest starten?"), tr("Der Lasttest lastet die Leitung je 20 Sekunden mit Download und Upload voll aus und dauert 70 Sekunden. Auf schnellen Leitungen verbraucht er mehrere Gigabyte."), QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes) return;
        m_st->capacity[0] = m_st->capacity[1] = 0; for (const auto &t : m_e->history.tests(5)) { m_st->capacity[0] = std::max(m_st->capacity[0], t.down); m_st->capacity[1] = std::max(m_st->capacity[1], t.up); }
    }
    m_st->start(m_s, load);
}
static void drop(QLayout *l) { while (auto *i = l->takeAt(0)) { if (i->layout()) drop(i->layout()); if (i->widget()) { i->widget()->hide(); i->widget()->deleteLater(); } delete i; } }
void StabilityPage::buildLanes()
{
    drop(m_laneList); m_lane.clear(); const auto *s = m_st->session(); m_laneId = s->id; m_shown = 0; m_version = ~0ull; m_events->setRowCount(0);
    for (int i = 0; i < s->count(); ++i) {
        Lane n{}; auto *h = new QHBoxLayout; h->setSpacing(14); auto *v = new QVBoxLayout; v->setSpacing(1); v->addStretch(); auto *t = text(s->name(i), "big"); t->setMaximumWidth(210); t->setToolTip(s->name(i)); v->addWidget(t); v->addWidget(n.address = text({}, "mute")); v->addStretch(); n.address->setFixedWidth(170); h->addLayout(v); h->addWidget(n.view = new ProbeLane(m_st, i), 1); int k = 0;
        for (const QString &x : {s->s.method == Https ? tr("HTTPS-Antwortzeit") : tr("Aktuell"), tr("Median"), QString("P95"), tr("Schwankung"), s->s.method == Https ? tr("Fehlerrate") : tr("Timeouts")}) { auto *q = new QVBoxLayout; q->setSpacing(1); q->addStretch(); auto *u = text(x, "mute"); q->addWidget(u); auto *z = n.value[k] = text("–"); z->setStyleSheet("font-size:17px;font-weight:600"); z->setMinimumWidth(k == 4 ? 92 : 72); z->setAccessibleName(s->name(i) + " " + x); q->addWidget(z); q->addStretch(); h->addLayout(q); if (k == 1) u->setToolTip(tr("Der mittlere Wert: Die Hälfte der Antworten kam schneller.")); if (k == 2) u->setToolTip(tr("95 % der Antworten kamen höchstens so spät.")); if (k == 3) u->setToolTip(tr("Mittlerer Unterschied zwischen zwei Antworten in Folge.")); ++k; }
        m_laneList->addLayout(h); m_lane.push_back(n);
    }
    const auto dot = [](const QColor &c, const QString &t, const char *mark = "■") { return QString("<span style='color:%1'>%2</span>&nbsp;<span style='color:#8ba0ad'>%3</span>").arg(c.name(), mark, t.toHtmlEscaped().replace(' ', "&nbsp;")); }; const auto &l = s->s.limit;
    m_legend->setText((s->s.method == Https ? QStringList{dot(StabilityView::Web, tr("HTTPS-Antwortzeit")), dot(StabilityView::Lost, tr("Fehler oder Timeout"), "✕")} : QStringList{dot(StabilityView::color(s->s, 0), tr("Bis %1 ms").arg(l[0])), dot(StabilityView::color(s->s, l[1]), tr("%1–%2 ms").arg(l[0] + 1).arg(l[1])), dot(StabilityView::color(s->s, l[2]), tr("Erhöht") + QString(" (%1–%2 ms)").arg(l[1] + 1).arg(l[2])), dot(StabilityView::color(s->s, l[2] + 1), tr("Hohe Latenz") + QString(" (>%1 ms)").arg(l[2])), dot(StabilityView::Lost, tr("Timeout"), "✕")}).join(" &nbsp;&nbsp; ")); m_view->clear();
}
void StabilityPage::layoutState()
{
    const auto st = m_st->state(); const bool busy = m_st->busy(), off = st == Stability::Off; m_setup->setVisible(!busy && off); m_live->setVisible(!off); m_start->setVisible(!busy); m_load->setVisible(!busy); m_pause->setVisible((st == Stability::Running || st == Stability::Paused) && m_st->session() && !m_st->session()->loadTest); m_stop->setVisible(st == Stability::Running || st == Stability::Paused); m_export->setVisible(st == Stability::Done || st == Stability::Paused); m_reset->setVisible(st == Stability::Done); m_start->setText(st == Stability::Done ? tr("Erneut testen") : tr("Test starten")); m_pause->setText(st == Stability::Paused ? tr("Fortsetzen") : tr("Pausieren"));
    if (off) { m_state->setText(tr("Miss Ping, Schwankungen und kurze Aussetzer über einen längeren Zeitraum.")); m_warn->hide(); m_view->clear(); m_laneId.clear(); if (isVisible()) fillTargets(); return; } if (m_st->session()->id != m_laneId) buildLanes(); m_version = ~0ull; refresh();
}
void StabilityPage::refresh()
{
    const auto *s = m_st->session(); if (!s || int(m_lane.size()) != s->count()) return; const qint64 done = s->active(m_st->now()), all = s->s.minutes * 60000LL; QString t; static const char *names[] = {"", QT_TR_NOOP("Leerlauf"), QT_TR_NOOP("Download"), QT_TR_NOOP("Erholung"), QT_TR_NOOP("Upload")};
    switch (m_st->state()) { case Stability::Running: t = m_st->phase() ? tr("Lasttest läuft: %1, noch %2.").arg(tr(names[m_st->phase()]), clockText(m_st->phaseLeft())) : all ? tr("Läuft seit %1, noch %2.").arg(clockText(done), clockText(std::max<qint64>(0, all - done))) : tr("Läuft seit %1, bis zum Stopp.").arg(clockText(done)); break; case Stability::Paused: t = all ? tr("Pausiert nach %1, noch %2.").arg(clockText(done), clockText(std::max<qint64>(0, all - done))) : tr("Pausiert nach %1.").arg(clockText(done)); break; case Stability::Finishing: t = tr("Letzte Antworten werden abgewartet …"); break; default: t = tr("Fertig nach %1.").arg(clockText(done)); } QStringList n; for (int i = 0; i < s->count(); ++i) n << s->name(i); m_state->setText(t + ' ' + tr("Ziele: %1").arg(n.join(", ")));
    m_warn->setVisible(!m_st->storageError().isEmpty()); m_warn->setText(tr("Messungen werden gerade nicht gespeichert: %1").arg(m_st->storageError())); if (s->version == m_version) return; m_version = s->version; m_counts->setRowCount(s->count());
    for (int i = 0; i < s->count(); ++i) {
        const auto m = s->metrics(i); auto &l = m_lane[size_t(i)]; const auto *p = s->latest(i); const auto &a = s->data(i).addresses; const QString ip = a.empty() ? QString() : a.back().ip; l.address->setText(ip.isEmpty() ? s->s.targets()[size_t(i)].gateway ? tr("Nicht verfügbar") : QString() : ip == s->name(i) ? a.back().family : ip); l.address->setToolTip(a.empty() ? QString() : a.back().adapter); l.view->jitter = std::max(0., m.jitter);
        const bool gone = p && p->status != Ok && p->status != Aborted && p->status != Missed; l.value[0]->setText(!p ? QString("–") : p->status == Ok ? ms(p->ms) : statusText(p->status, p->code)); l.value[0]->setStyleSheet(QString("font-size:%1px;font-weight:600;color:%2").arg(p && p->status != Ok ? 13 : 17).arg((gone ? StabilityView::Lost : p && p->status == Ok ? StabilityView::color(s->s, p->ms) : ui::Text).name())); l.value[1]->setText(ms(m.median)); l.value[2]->setText(ms(m.p95)); l.value[3]->setText(ms(m.jitter));
        l.value[4]->setText(m.quota < 0 ? QString("–") : QString("%1 (%2 %)").arg(s->s.method == Https ? m.timeouts + m.other : m.timeouts).arg(QLocale().toString(m.quota, 'f', 1))); l.value[4]->setStyleSheet(QString("font-size:17px;font-weight:600") + (m.quota > 0 ? ";color:" + StabilityView::Lost.name() : QString())); int c = 0;
        for (const QString &x : {s->name(i), QString::number(m.sent), QString::number(m.ok), QString::number(m.open()), QString::number(m.timeouts), m.local ? tr("%1 (lokal %2)").arg(m.other + m.local).arg(m.local) : QString::number(m.other), ms(m.min), ms(m.mean), ms(m.max)}) { auto *it = m_counts->item(i, c); if (!it) m_counts->setItem(i, c, it = new QTableWidgetItem); it->setText(x); ++c; }
    }
    m_counts->setFixedHeight(m_counts->horizontalHeader()->sizeHint().height() + s->count() * 28 + 4); m_sum->setText(s->summary().join('\n')); m_log->setText(tr("Ereignisse: %1").arg(s->events.size())); const int from = std::max(0, int(s->events.size()) - 500), rows = int(s->events.size()) - from; m_events->setRowCount(rows);
    for (int r = 0; r < rows; ++r) { const auto &e = s->events[s->events.size() - 1 - size_t(r)]; int c = 0; for (const QString &x : {QDateTime::fromMSecsSinceEpoch(e.t).toString("HH:mm:ss"), s->eventText(e)}) { auto *it = m_events->item(r, c); if (!it) m_events->setItem(r, c, it = new QTableWidgetItem); it->setText(x); if (!c) { it->setData(Qt::UserRole, e.t); it->setData(Qt::UserRole + 1, e.target); } ++c; } } // neueste zuerst
}
void StabilityPage::save(bool json)
{
    const auto *s = m_st->session(); if (!s) return; const QString ext = json ? "json" : "csv", n = QFileDialog::getSaveFileName(this, tr("Messung speichern"), QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation) + "/stabilitaet-" + QDateTime::fromMSecsSinceEpoch(s->start).toString("yyyy-MM-dd-HHmm") + '.' + ext, ext.toUpper() + " (*." + ext + ")"); if (n.isEmpty()) return;
    bool whole = true; const auto rows = m_st->rows(&whole); QSaveFile o(n); if (!o.open(QIODevice::WriteOnly)) { emit message(o.errorString(), true); return; } o.write(json ? QJsonDocument(s->json(rows, m_anon->isChecked())).toJson() : s->csv(rows, m_anon->isChecked())); if (!o.commit()) emit message(o.errorString(), true); else emit message(whole ? tr("Gespeichert: %1").arg(QDir::toNativeSeparators(n)) : tr("Gespeichert, aber ältere Messungen fehlen, weil der lokale Speicher ausgefallen war."), !whole);
}
void StabilityPage::demo()
{
    Settings s; s.icmp.push_back({"9.9.9.9"}); const qint64 now = QDateTime::currentMSecsSinceEpoch(), start = now - 150000; auto x = std::make_unique<Session>("demo", s, start); x->segment(1, {{"192.168.1.1", "IPv4", "Ethernet"}, {"1.1.1.1", "IPv4", "Ethernet"}, {"9.9.9.9", "IPv4", "Ethernet"}}); QRandomGenerator g(5); quint32 q = 0; bool gap = false;
    for (qint64 t = start; t < now - 900; t += 1000) { const int k = int((t - start) / 1000); if (k == 120) { x->gapBegin(t, Pause); } if (k >= 120 && k < 126) continue; if (k == 126) { x->gapEnd(t); gap = true; } ++q; const double load = k > 98 && k < 112 ? 1 : 0; for (int i = 0; i < 3; ++i) { Probe p; p.t = t; p.seq = q; p.gap = gap; p.down = load * 4e7 + g.bounded(2e6); p.up = 2e5 + g.bounded(3e5); const double v = i == 0 ? .6 + g.bounded(1.2) : 12 + i * 6 + g.bounded(5.) + load * (30 + g.bounded(70.)); const bool lost = (i == 2 && k >= 134 && k < 138) || (i == 1 && k == 141); x->sent(i, p); x->result(i, q, lost ? Timeout : Ok, v); } gap = false; }
    m_st->adopt(std::move(x), Stability::Running, now); for (auto &l : m_lane) { l.view->show(); } auto *t = new QTimer(this); connect(t, &QTimer::timeout, this, [this] { const auto *y = m_st->session(); if (y && y->id == "demo") for (auto &l : m_lane) l.view->probed(y->data(0).v.back().seq - quint32(QRandomGenerator::global()->bounded(8))); }); t->start(500);
}
