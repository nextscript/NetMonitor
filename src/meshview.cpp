#include "meshview.h"
#include "brand.h"
#include "models.h"
#include <QtWidgets>
#include <cmath>
#include <numbers>

static QColor alpha(QColor c, double a) { c.setAlphaF(float(std::clamp(a, 0., 1.))); return c; }
MeshView::MeshView(Engine *e) : m_e(e) { setMouseTracking(true); setFocusPolicy(Qt::StrongFocus); setMinimumHeight(300); setAccessibleName(tr("Geräte im Netz")); }

QSizeF MeshView::arrange(std::vector<Node> &n, int center)
{
    constexpr double pi = std::numbers::pi; struct Slot { int ring; double t; bool used = false; }; const auto rx = [](int r) { return 70 + 190. * r; }; const auto ry = [](int r) { return 46 + 138. * r; }; const auto cap = [](int r) { return 2 + 8 * r; };
    QHash<QString, int> relays; std::vector<int> first, under, rest; const auto key = [&](int i) { quint32 k = 0; for (const auto &p : n[size_t(i)].ip.split('.')) k = k << 8 | p.toUInt(); return std::tuple(!n[size_t(i)].online, k, n[size_t(i)].mac); };
    for (int i = 0; i < int(n.size()); ++i) if (i != center && n[size_t(i)].relay) relays[n[size_t(i)].mac] = i;
    for (int i = 0; i < int(n.size()); ++i) { if (i == center) { n[size_t(i)].to = {}; continue; } const auto &x = n[size_t(i)]; (x.net || x.relay || x.self ? first : relays.contains(x.parent) ? under : rest).push_back(i); }
    for (auto *v : {&under, &rest}) std::sort(v->begin(), v->end(), [&](int a, int b) { return key(a) < key(b); });
    // So viele Ringe wie nötig; reicht der erste, stehen die Geräte gleichmäßig verteilt. Geräte an einem Repeater kommen nach außen.
    std::vector<Slot> places; int left = int(first.size() + rest.size() + under.size()), rings = 0; const int inner = int(first.size() + rest.size()); while (left > 0) { ++rings; int k = std::min(cap(rings), left); if (rings == 1) k = std::min(cap(1), std::max(inner, 1)); else if (!under.empty()) k = cap(rings); for (int i = 0; i < k; ++i) places.push_back({rings, -pi / 2 + 2 * pi * i / k + (rings % 2 ? 0 : pi / k)}); left -= k; if (rings == 1 && !under.empty() && left < int(under.size())) left = int(under.size()); }
    const auto at = [&](const Slot &s) { return QPointF(rx(s.ring) * std::cos(s.t), ry(s.ring) * std::sin(s.t)); };
    const auto put = [&](int i, const QPointF &goal, int from) { int best = -1; double d = 1e18; for (int k = 0; k < int(places.size()); ++k) { if (places[size_t(k)].used || places[size_t(k)].ring < from) continue; const QPointF q = at(places[size_t(k)]) - goal; const double e = q.x() * q.x() + q.y() * q.y(); if (e < d - 1e-6) { d = e; best = k; } } if (best < 0) return false; places[size_t(best)].used = true; n[size_t(i)].to = at(places[size_t(best)]); return true; };
    int r = 0; const int nr = int(relays.size()); for (int i : first) { const auto &x = n[size_t(i)]; if (x.net) put(i, {0, -ry(1)}, 1); } for (int i : first) if (n[size_t(i)].self) put(i, {0, ry(1)}, 1);
    for (int i : first) if (const auto &x = n[size_t(i)]; x.relay && !x.net && !x.self) { const double t = 2 * pi * r++ / nr; put(i, {rx(1) * std::cos(t), ry(1) * std::sin(t)}, 1); }
    for (int i : under) if (!put(i, n[size_t(relays[n[size_t(i)].parent])].to, 2)) rest.push_back(i);
    for (int i : rest) for (int k = 0; k < int(places.size()); ++k) if (!places[size_t(k)].used) { places[size_t(k)].used = true; n[size_t(i)].to = at(places[size_t(k)]); break; }
    return {rx(std::max(1, rings)) + 72, ry(std::max(1, rings)) + 84};
}
void MeshView::show(std::vector<Node> v, bool internet, const QString &empty)
{
    m_empty = empty; const bool fresh = m_n.empty(); if (v.empty()) { m_n.clear(); m_center = m_hover = -1; update(); return; } if (internet) { Node x; x.mac = "net"; x.name = tr("Internet"); x.symbol = "🌍"; x.logo = brand::provider(provider); x.kind = provider; x.net = true; v.push_back(x); }
    int c = -1; for (int i = 0; i < int(v.size()); ++i) if (v[size_t(i)].router) c = i; if (c < 0) for (int i = 0; i < int(v.size()); ++i) if (v[size_t(i)].self) c = i; if (c < 0) c = 0; m_half = arrange(v, c); const QString over = m_hover >= 0 ? m_n[size_t(m_hover)].mac : QString();
    for (auto &x : v) { const int i = find(x.mac); if (i >= 0) { x.pos = m_n[size_t(i)].pos; x.in = m_n[size_t(i)].in; x.glow = m_n[size_t(i)].glow; } else { x.pos = fresh ? x.to * .4 : x.to * .8; } } m_n = std::move(v); m_center = c; m_hover = find(over); if (find(m_sel) < 0) m_sel.clear(); update();
}
int MeshView::find(const QString &m) const { if (!m.isEmpty()) for (int i = 0; i < int(m_n.size()); ++i) if (m_n[size_t(i)].mac == m) return i; return -1; }
void MeshView::select(const QString &m) { if (m == m_sel) return; m_sel = m; update(); emit picked(m); }
double MeshView::scale() const { return m_zoom * std::clamp(std::min(width() / 2. / m_half.width(), height() / 2. / m_half.height()), .3, 1.25); }
int MeshView::hit(const QPointF &p) const { const double s = scale(); for (int i = 0; i < int(m_n.size()); ++i) { const QPointF q = map(m_n[size_t(i)].pos); if (QRectF(q.x() - 46 * s, q.y() - 30 * s, 92 * s, 92 * s).contains(p)) return i; } return -1; }
void MeshView::step(double dt)
{
    const double k = ease(dt, 6); for (int i = 0; i < int(m_n.size()); ++i) { auto &x = m_n[size_t(i)]; x.pos += (x.to - x.pos) * k; x.in += (1 - x.in) * k; x.glow += ((x.mac == m_sel ? 1. : i == m_hover ? .5 : 0.) - x.glow) * k; }
    if (m_rated >= 0 && m_time - m_rated < .5) return; m_rated = m_time; m_rate.clear(); for (const auto &f : m_e->table().flows()) if (!f->closed && f->rd + f->ru > 0) { auto &r = m_rate[f->scope == Scope::Internet ? QString("net") : f->key.rip.str()]; r.first += f->rd; r.second += f->ru; }
}
void MeshView::paintEvent(QPaintEvent *)
{
    QPainter p(this); p.setRenderHint(QPainter::Antialiasing); if (m_n.empty()) { p.setPen(ui::Mute); p.drawText(rect().adjusted(30, 0, -30, 0), Qt::AlignCenter | Qt::TextWordWrap, m_empty); return; } const double s = scale();
    { const QPointF c = map({}); QRadialGradient g(c, std::min(330 * s, height() / 2.)); g.setColorAt(0, alpha(ui::Down, .1)); g.setColorAt(1, alpha(ui::Down, 0)); p.fillRect(rect(), g); }
    for (int i = 0; i < int(m_n.size()); ++i) { // Leitungen
        const auto &x = m_n[size_t(i)]; if (i == m_center) continue; int up = find(x.parent); if (up < 0 || up == i) up = m_center; const auto &y = m_n[size_t(up)]; const QPointF a = map(y.pos), b = map(x.pos); const QColor c = !x.online ? QColor("#3a4e5b") : x.net ? QColor("#6fa8ff") : ui::Down; p.setOpacity(x.in);
        QPen pen(alpha(c, x.online ? .35 + .4 * x.glow : .5), (x.net ? 2.4 : 1.5) * std::max(.7, s), Qt::SolidLine, Qt::RoundCap); if (x.link == "WLAN") pen.setDashPattern({3, 4}); p.setPen(pen); p.drawLine(a, b);
        auto r = m_rate.value(x.net ? QString("net") : x.ip); if (x.self && !x.router) for (auto q = m_rate.begin(); q != m_rate.end(); ++q) { r.first += q->second; r.second += q->first; } // alles, was dieser PC sendet und empfängt
        if (!x.online || m_calm) continue; for (bool out : {false, true}) { const double v = out ? r.second : r.first; if (v < 50) continue; const int n = std::clamp(int(std::log10(v)), 1, 6); p.setPen(Qt::NoPen); p.setBrush(out ? ui::Up : ui::Down); for (int d = 0; d < n; ++d) { double t = std::fmod(m_time * .55 + double(d) / n + (out ? .07 : 0), 1.); if (!out) t = 1 - t; p.drawEllipse(a + (b - a) * t, 2.3, 2.3); } } }
    QFont f = font(); for (int i = 0; i < int(m_n.size()); ++i) {
        const auto &x = m_n[size_t(i)]; const QPointF q = map(x.pos); const double r = (i == m_center ? 31 : x.relay ? 27 : 23) * s; p.setOpacity(x.in * (x.online ? 1 : .5)); const QColor c = x.fresh ? ui::Up : !x.online ? QColor("#5b6f7b") : x.net ? QColor("#6fa8ff") : ui::Down;
        if (x.glow > .02) { QRadialGradient g(q, r * 2); g.setColorAt(.4, alpha(c, .4 * x.glow)); g.setColorAt(1, alpha(c, 0)); p.setPen(Qt::NoPen); p.setBrush(g); p.drawEllipse(q, r * 2, r * 2); }
        p.setBrush(ui::Raise); p.setPen(QPen(c, x.mac == m_sel ? 2.6 : i == m_center || x.relay ? 2 : 1.3)); p.drawEllipse(q, r, r); f.setPixelSize(std::max(8, int(r * .85))); f.setWeight(QFont::Normal); p.setFont(f); p.setPen(ui::Text); const QPixmap logo = brand::logo(x.logo); if (logo.isNull()) p.drawText(QRectF(q.x() - r, q.y() - r, 2 * r, 2 * r), Qt::AlignCenter, x.symbol);
        else { const double k = r * .62; p.setRenderHint(QPainter::SmoothPixmapTransform); p.drawPixmap(QRectF(q.x() - k, q.y() - k, 2 * k, 2 * k), logo, logo.rect()); if (x.symbol != "❔" && !x.net) { const QPointF b(q.x() + r * .8, q.y() + r * .72); const double g = r * .42; p.setPen(QPen(c, 1)); p.drawEllipse(b, g, g); f.setPixelSize(std::max(7, int(g * 1.05))); p.setFont(f); p.setPen(ui::Text); p.drawText(QRectF(b.x() - g, b.y() - g, 2 * g, 2 * g), Qt::AlignCenter, x.symbol); } } // Logo groß, Gerätetyp klein daneben
        const double w = 150 * s; double y = q.y() + r + 3 * s; const auto line = [&](const QString &t, double px, const QColor &col, bool bold) { if (t.isEmpty()) return; f.setPixelSize(std::max(8, int(px * s))); f.setWeight(bold ? QFont::DemiBold : QFont::Normal); p.setFont(f); p.setPen(col); p.drawText(QRectF(q.x() - w / 2, y, w, (px + 4) * s), Qt::AlignHCenter | Qt::AlignVCenter, QFontMetrics(f).elidedText(t, Qt::ElideRight, int(w))); y += (px + 3.5) * s; };
        if (x.net) y = q.y() - r - (x.kind.isEmpty() ? 20 : 36) * s; line(x.name, 12.5, ui::Text, true); if (s <= .45) continue; line(x.fresh ? tr("Neu") + (x.kind.isEmpty() ? QString() : " · " + x.kind) : x.kind, 11, x.fresh ? ui::Up : ui::Down, false); line(x.ip, 11, ui::Mute, false); if (!x.net) line(x.mac, 10.5, ui::Mute, false); }
    p.setOpacity(1); if (std::any_of(m_n.begin(), m_n.end(), [](const Node &x) { return x.link == "WLAN"; })) { f.setPixelSize(11); f.setWeight(QFont::Normal); p.setFont(f); const double y = height() - 14; double x = 12; for (bool air : {false, true}) { QPen pen(alpha(ui::Down, .7), 1.5); if (air) pen.setDashPattern({3, 4}); p.setPen(pen); p.drawLine(QPointF(x, y), QPointF(x + 26, y)); p.setPen(ui::Mute); const QString t = air ? "WLAN" : "LAN"; p.drawText(QPointF(x + 32, y + 4), t); x += 48 + QFontMetrics(f).horizontalAdvance(t); } }
}
void MeshView::mouseMoveEvent(QMouseEvent *e)
{
    if (e->buttons() & Qt::LeftButton && (m_drag || (e->position() - m_grab).manhattanLength() > 6) && m_hover < 0) { if (!m_drag) { m_drag = true; setCursor(Qt::ClosedHandCursor); } m_pan += e->position() - m_grab; m_pan = {std::clamp(m_pan.x(), -width() * m_zoom, width() * m_zoom), std::clamp(m_pan.y(), -height() * m_zoom, height() * m_zoom)}; m_grab = e->position(); update(); return; }
    if (!e->buttons()) { m_hover = hit(e->position()); setCursor(m_hover >= 0 ? Qt::PointingHandCursor : Qt::ArrowCursor); }
}
void MeshView::mousePressEvent(QMouseEvent *e) { m_grab = e->position(); m_drag = false; m_hover = hit(e->position()); if (m_hover >= 0 && !m_n[size_t(m_hover)].net) select(m_n[size_t(m_hover)].mac); }
void MeshView::mouseReleaseEvent(QMouseEvent *e) { if (!m_drag && m_hover < 0 && e->button() == Qt::LeftButton) select({}); m_drag = false; m_hover = hit(e->position()); setCursor(m_hover >= 0 ? Qt::PointingHandCursor : Qt::ArrowCursor); }
void MeshView::mouseDoubleClickEvent(QMouseEvent *e) { const int i = hit(e->position()); if (i >= 0 && !m_n[size_t(i)].net) { select(m_n[size_t(i)].mac); emit opened(m_sel); } else if (i < 0) { m_zoom = 1; m_pan = {}; update(); } }
void MeshView::contextMenuEvent(QContextMenuEvent *e) { const int i = e->reason() == QContextMenuEvent::Mouse ? hit(e->pos()) : find(m_sel); if (i < 0 || m_n[size_t(i)].net) return; select(m_n[size_t(i)].mac); emit menu(m_sel, e->reason() == QContextMenuEvent::Mouse ? e->globalPos() : mapToGlobal(map(m_n[size_t(i)].pos).toPoint())); }
void MeshView::wheelEvent(QWheelEvent *e)
{
    const double old = m_zoom; m_zoom = std::clamp(m_zoom * std::pow(1.0015, e->angleDelta().y()), 1., 4.); const QPointF c = e->position() - QPointF(width() / 2., height() / 2.); m_pan = c - (c - m_pan) * (m_zoom / old); if (m_zoom <= 1) m_pan = {}; update(); e->accept(); // Punkt unter der Maus bleibt stehen
}
void MeshView::keyPressEvent(QKeyEvent *e)
{
    if ((e->key() == Qt::Key_Return || e->key() == Qt::Key_Enter || e->key() == Qt::Key_F2) && !m_sel.isEmpty()) return emit opened(m_sel); const int d = e->key() == Qt::Key_Right || e->key() == Qt::Key_Down ? 1 : e->key() == Qt::Key_Left || e->key() == Qt::Key_Up ? -1 : 0; const int n = int(m_n.size()); if (!d || !n) return QWidget::keyPressEvent(e);
    int i = find(m_sel); if (i < 0) i = d > 0 ? -1 : n; for (int k = 0; k < n; ++k) { i = (i + d + n) % n; if (!m_n[size_t(i)].net) return select(m_n[size_t(i)].mac); }
}
bool MeshView::event(QEvent *e) { if (e->type() == QEvent::ToolTip) { auto *h = static_cast<QHelpEvent *>(e); const int i = hit(h->pos()); if (i >= 0 && !m_n[size_t(i)].tip.isEmpty()) QToolTip::showText(h->globalPos(), m_n[size_t(i)].tip, this); else QToolTip::hideText(); return true; } if (e->type() == QEvent::Leave) m_hover = -1; return AnimView::event(e); }
