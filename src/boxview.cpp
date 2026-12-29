#include "boxview.h"
#include "models.h"
#include <QtWidgets>

using home::RouterLink;
static const QColor kDown{"#1fa88c"}, kUp{"#cf7f33"}; // dunklere Stufen von ui::Down und ui::Up, als Linie auf der Karte gut lesbar
static QColor alpha(QColor c, double a) { c.setAlphaF(float(std::clamp(a, 0., 1.))); return c; }
QString mbitText(double v) { return v < 0 ? QString("–") : QLocale().toString(v, 'f', v < 1 ? 2 : v < 100 ? 1 : 0) + " Mbit/s"; }

void BoxFlow::step(double dt)
{
    const double d = std::max(0., m_l.down()), u = std::max(0., m_l.up()), k = ease(dt, 5); m_down += (d - m_down) * k; m_up += (u - m_up) * k; m_pulse = std::min(1., m_pulse + dt / .9);
    m_link += ((m_l.info().status == "Connected" ? 1 : 0) - m_link) * ease(dt, 4); for (auto &x : m_dots) x.t += dt * .28; std::erase_if(m_dots, [](const Dot &x) { return x.t > 1; });
    const auto feed = [&](double &due, double mbit, bool up) { if (m_calm || mbit < .005) return; due += dt * std::clamp(2.2 * std::pow(mbit, .42), .6, 26.); for (; due >= 1; due -= 1) m_dots.push_back({0, QRandomGenerator::global()->generateDouble() * 8 - 4, up}); }; feed(m_dueDown, d, false); feed(m_dueUp, u, true); update();
}
void BoxFlow::paintEvent(QPaintEvent *)
{
    QPainter p(this); p.setRenderHint(QPainter::Antialiasing); const double w = width(), y = 42, r = 30; const QPointF c[3] = {{std::max(70., w * .1), y}, {w / 2, y}, {w - std::max(70., w * .1), y}}; const auto &i = m_l.info(); const bool known = i.fritz || i.upnp, on = i.status == "Connected"; const double a = c[0].x() + r + 6, b = c[2].x() - r - 6;
    // Bahnen: oben herein, unten hinaus
    for (int s = 0; s < 2; ++s) { const double from = c[s].x() + r + 8, to = c[s + 1].x() - r - 8; const bool ok = s ? known : on; for (int k : {-1, 1}) { p.setPen(QPen(ok ? alpha(k < 0 ? kDown : kUp, .35) : alpha(ui::Ext, .55), 2, ok ? Qt::SolidLine : Qt::DashLine, Qt::RoundCap)); p.drawLine(QPointF(from, y + k * 9), QPointF(to, y + k * 9)); } }
    p.setPen(Qt::NoPen); for (const auto &d : m_dots) { const double x = d.up ? b - (b - a) * d.t : a + (b - a) * d.t, fade = std::min({1., d.t * 12, (1 - d.t) * 12}) * m_link; if (std::fabs(x - c[1].x()) < r) continue; const QPointF at(x, y + (d.up ? 9 : -9) + d.y * .6); const QColor q = d.up ? ui::Up : ui::Down; p.setBrush(alpha(q, .22 * fade)); p.drawEllipse(at, 5.5, 5.5); p.setBrush(alpha(q, fade)); p.drawEllipse(at, 2.6, 2.6); }
    if (m_pulse < 1 && !m_calm) { p.setBrush(Qt::NoBrush); p.setPen(QPen(alpha(ui::Down, .7 * (1 - m_pulse)), 2)); p.drawEllipse(c[1], r + 22 * m_pulse, r + 22 * m_pulse); }
    for (int k = 0; k < 3; ++k) {
        const bool ok = k == 0 ? on : known; const double glow = ok && !m_calm ? .5 + .5 * std::sin(m_time * 1.6 + k) : .4; p.setPen(Qt::NoPen); if (ok) { p.setBrush(alpha(ui::Down, .05 + .05 * glow)); p.drawEllipse(c[k], r + 7, r + 7); } p.setBrush(ui::Raise); p.setPen(QPen(ok ? ui::Down : ui::Line, 1.6)); p.drawEllipse(c[k], r, r);
        p.setPen(QPen(ok ? ui::Text : ui::Mute, 1.8, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin)); p.setBrush(Qt::NoBrush); const double x = c[k].x();
        if (k == 0) { p.drawEllipse(c[k], 12, 12); p.drawEllipse(c[k], 5, 12); p.drawLine(QPointF(x - 12, y), QPointF(x + 12, y)); }
        else if (k == 1) { p.drawRoundedRect(QRectF(x - 14, y - 2, 28, 12), 3, 3); p.drawLine(QPointF(x - 9, y - 2), QPointF(x - 12, y - 12)); p.drawLine(QPointF(x + 9, y - 2), QPointF(x + 12, y - 12)); for (int n = 0; n < 3; ++n) { p.setPen(Qt::NoPen); p.setBrush(ok ? alpha(ui::Down, m_calm ? 1 : .35 + .65 * std::max(0., std::sin(m_time * 3 - n * .9))) : ui::Mute); p.drawEllipse(QPointF(x - 7 + n * 7, y + 4), 1.8, 1.8); } }
        else { QPolygonF h; h << QPointF(x - 13, y - 1) << QPointF(x, y - 12) << QPointF(x + 13, y - 1); p.drawPolyline(h); p.drawPolyline(QPolygonF() << QPointF(x - 9, y - 3) << QPointF(x - 9, y + 11) << QPointF(x + 9, y + 11) << QPointF(x + 9, y - 3)); p.drawRect(QRectF(x - 3, y + 3, 6, 8)); }
        const QString name = k == 0 ? QObject::tr("Internet") : k == 1 ? (i.model.isEmpty() ? QObject::tr("Router") : i.model) : QObject::tr("Heimnetz"), sub = k == 0 ? (on ? i.link.isEmpty() ? QObject::tr("verbunden") : i.link : i.status.isEmpty() ? QString("–") : QObject::tr("getrennt")) : k == 1 ? m_l.ip() : i.devices >= 0 ? QObject::tr("%1 Geräte online").arg(i.devices) : QString();
        const double half = k == 1 ? w * .22 : std::min(x, w - x); const QRectF t(x - half, y + r + 8, half * 2, 18); QFont f = font(); f.setWeight(QFont::DemiBold); p.setFont(f); p.setPen(ui::Text); p.drawText(t, Qt::AlignCenter, QFontMetricsF(f).elidedText(name, Qt::ElideRight, t.width())); p.setFont(font()); p.setPen(ui::Mute); p.drawText(t.translated(0, 18), Qt::AlignCenter, sub); }
    if (m_l.down() >= 0) { QFont f = font(); f.setPixelSize(12); p.setFont(f); p.setPen(ui::Text); const double m = (c[0].x() + c[1].x()) / 2; p.drawText(QRectF(m - 90, y - 34, 180, 16), Qt::AlignCenter, "↓ " + mbitText(m_down)); p.drawText(QRectF(m - 90, y + 18, 180, 16), Qt::AlignCenter, "↑ " + mbitText(m_up)); }
}

void BoxRate::step(double dt)
{
    const double v = m_up ? m_l.up() : m_l.down(); m_shown += (std::max(0., v) - m_shown) * ease(dt, 5); double top = 0; const qint64 t = m_l.clock(); for (const auto &s : m_l.samples()) if (s.ms > t - 64000) top = std::max(top, m_up ? s.up : s.down);
    const double e = std::pow(10, std::floor(std::log10(std::max(top, .1)))); double nice = 10 * e; for (double q : {1., 2., 5.}) if (top <= q * e) { nice = q * e; break; } m_top += (nice - m_top) * ease(dt, 4); update();
}
void BoxRate::mouseMoveEvent(QMouseEvent *e) { m_hover = e->position().x(); }
void BoxRate::paintEvent(QPaintEvent *)
{
    QPainter p(this); p.setRenderHint(QPainter::Antialiasing); const QColor c = m_up ? kUp : kDown; const double v = m_up ? m_l.up() : m_l.down(); QFont big = font(); big.setPixelSize(24); big.setWeight(QFont::DemiBold);
    p.setPen(Qt::NoPen); p.setBrush(c); p.drawRoundedRect(QRectF(0, 5, 10, 10), 3, 3); p.setPen(ui::Mute); p.drawText(QRectF(18, 0, width() - 18, 20), Qt::AlignLeft | Qt::AlignVCenter, m_name); p.setFont(big); p.setPen(ui::Text); p.drawText(QRectF(0, 20, width(), 32), Qt::AlignLeft | Qt::AlignVCenter, v < 0 ? QString("–") : mbitText(m_shown)); p.setFont(font());
    const double L = 0, R = width() - 46, T = 66, B = height() - 20, W = R - L; QFont small = font(); small.setPixelSize(11); p.setFont(small);
    for (int i = 0; i < 3; ++i) { const double y = B - (B - T) * i / 2; p.setPen(QPen(ui::Line, 1)); p.drawLine(QPointF(L, y), QPointF(R, y)); p.setPen(ui::Mute); const double q = m_top * i / 2; p.drawText(QRectF(R + 6, y - 8, 40, 16), Qt::AlignLeft | Qt::AlignVCenter, QLocale().toString(q, 'f', q > 0 && m_top < 1.5 ? 2 : q > 0 && m_top < 15 ? 1 : 0)); }
    p.setPen(ui::Mute); p.drawText(QRectF(L, B + 3, 90, 16), Qt::AlignLeft, QObject::tr("vor 60 s")); p.drawText(QRectF(R - 90, B + 3, 90, 16), Qt::AlignRight, QObject::tr("jetzt"));
    // Ein Takt Verzögerung: neue Werte gleiten herein, statt zu springen
    const double t = double(m_l.clock() - (m_calm ? 0 : m_l.liveEvery + 150)); const auto X = [&](qint64 ms) { return R - (t - double(ms)) / 60000 * W; }; const auto Y = [&](double q) { return B - std::min(1.02, q / m_top) * (B - T); };
    p.save(); p.setClipRect(QRectF(L, T - 8, W + 5, B - T + 9)); QPolygonF line; const auto flush = [&] { if (line.size() > 1) { QPainterPath f; f.moveTo(line.first().x(), B); for (const auto &q : line) f.lineTo(q); f.lineTo(line.last().x(), B); f.closeSubpath(); QLinearGradient g(0, T, 0, B); g.setColorAt(0, alpha(c, .34)); g.setColorAt(1, alpha(c, .03)); p.fillPath(f, g); p.setPen(QPen(c, 2, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin)); p.setBrush(Qt::NoBrush); p.drawPolyline(line); } line.clear(); };
    qint64 last = 0; const RouterLink::Sample *near = nullptr; for (const auto &s : m_l.samples()) { if (!line.isEmpty() && s.ms - last > 4 * m_l.liveEvery) flush(); last = s.ms; line << QPointF(X(s.ms), Y(m_up ? s.up : s.down)); if (m_hover >= L && X(s.ms) >= L && X(s.ms) <= R && (!near || std::fabs(X(s.ms) - m_hover) < std::fabs(X(near->ms) - m_hover))) near = &s; } flush(); p.restore();
    if (near) { const double q = m_up ? near->up : near->down, x = X(near->ms); p.setPen(QPen(ui::Mute, 1)); p.drawLine(QPointF(x, T), QPointF(x, B)); p.setPen(QPen(ui::Panel, 2)); p.setBrush(c); p.drawEllipse(QPointF(x, Y(q)), 5, 5); const QString s = mbitText(q) + "  ·  " + QObject::tr("vor %1 s").arg((m_l.clock() - near->ms) / 1000); const double w = QFontMetricsF(small).horizontalAdvance(s) + 18; const QRectF box(std::clamp(x - w / 2, L, std::max(L, R - w)), T - 26, w, 22); p.setPen(QPen(ui::Line, 1)); p.setBrush(ui::Raise); p.drawRoundedRect(box, 6, 6); p.setPen(ui::Text); p.drawText(box, Qt::AlignCenter, s); }
    if (m_l.samples().empty()) { p.setPen(ui::Mute); p.drawText(QRectF(L, T, W, B - T), Qt::AlignCenter, v < 0 && !m_l.check(RouterLink::Traffic).error.isEmpty() ? m_l.check(RouterLink::Traffic).error : QObject::tr("Warte auf Messwerte …")); }
}
