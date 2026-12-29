#include "adapterview.h"
#include "models.h"
#include <QKeyEvent>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <cmath>
#define NOMINMAX
#include <windows.h>

AdapterView::AdapterView(QWidget *parent) : QWidget(parent)
{
    setMouseTracking(true); setFocusPolicy(Qt::StrongFocus); setFixedHeight(262); setAccessibleName(tr("Netzwerkadapter"));
    BOOL anim = TRUE; SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &anim, 0); m_calm = !anim; connect(&m_timer, &QTimer::timeout, this, &AdapterView::step);
}
void AdapterView::setAdapters(const QJsonArray &a)
{
    std::vector<Card> v;
    for (const auto &x : a) {
        const auto o = x.toObject(); Card c; for (const auto &q : m_cards) if (q.index == o["index"].toInt()) c = q;
        c.index = o["index"].toInt(); c.name = o["name"].toString(); c.desc = o["desc"].toString(); c.speed = o["speed"].toDouble(); c.enabled = o["admin"].toBool(); c.on = o["status"].toString() == "Up"; c.ip = o["v4"]["addresses"].toArray().first().toString().section('/', 0, 0);
        c.status = !c.enabled ? tr("Ausgeschaltet") : c.on ? tr("Verbunden") : tr("Nicht verbunden"); const QString m = o["media"].toString() + c.desc;
        c.kind = m.contains("802.11") || m.contains("wireless", Qt::CaseInsensitive) || m.contains("wi-fi", Qt::CaseInsensitive) ? 1 : m.contains("bluetooth", Qt::CaseInsensitive) ? 2 : o["virtual"].toBool() || m.contains("virtual", Qt::CaseInsensitive) || m.contains("NDIS 6.0") || m.contains("Host-Only") ? 3 : 0; v.push_back(c);
    }
    m_cards = std::move(v); setMinimumWidth(sizeHint().width()); updateGeometry(); update();
}
void AdapterView::select(int i) { m_sel = i; update(); }
void AdapterView::sample()
{
    const auto now = winsys::interfaceCounters(); const double dt = m_since.isValid() ? std::max(.3, double(m_since.restart()) / 1000) : (m_since.start(), 0.);
    for (auto &c : m_cards) if (dt > 0 && now.contains(c.index) && m_last.contains(c.index)) { const auto a = m_last[c.index], b = now[c.index]; c.down = b.in >= a.in ? double(b.in - a.in) / dt : 0; c.up = b.out >= a.out ? double(b.out - a.out) / dt : 0; if (c.enabled && c.on != b.up) { c.on = b.up; c.status = c.on ? tr("Verbunden") : tr("Nicht verbunden"); } }
    m_last = now;
}
QRectF AdapterView::rectOf(int i) const { const double n = double(m_cards.size()), w = std::min(260., (width() - 14) / std::max(1., n)), x = (width() - n * w) / 2; return {x + i * w + 7, 104, w - 14, 148}; }

void AdapterView::step()
{
    const double dt = std::min(.1, double(m_clock.restart()) / 1000), k = m_calm ? 1 : 1 - std::exp(-dt * 7); m_time += dt; double delay = 0;
    for (size_t i = 0; i < m_cards.size(); ++i) {
        auto &c = m_cards[i]; delay = double(i) * .07; if (m_time > delay || c.in > 0) c.in += (1 - c.in) * k; c.sd += (c.down - c.sd) * k; c.su += (c.up - c.su) * k;
        c.glow += ((c.index == m_sel ? 1. : int(i) == m_hover ? .45 : 0.) - c.glow) * k;
        for (int d = 0; d < 2 && !m_calm; ++d) { const double r = d ? c.su : c.sd; if (!c.on || r < 1) continue; c.due[d] += dt * std::min(20., std::pow(r / 1000, .3)); while (c.due[d] >= 1) { c.due[d] -= 1; if (c.dots.size() < 40) c.dots.push_back({0, d == 1}); } }
        for (auto &d : c.dots) d.t += dt * 1.1; std::erase_if(c.dots, [](const Dot &d) { return d.t >= 1; });
    }
    update();
}
void AdapterView::symbol(QPainter &p, const QRectF &r, const Card &c, const QColor &col) const
{
    p.setBrush(Qt::NoBrush); p.setPen(QPen(col, 1.8, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin)); const QPointF m = r.center();
    if (c.kind == 1) { const int lit = c.on ? (m_calm ? 3 : int(m_time * 2) % 4) : 3; for (int i = 0; i < 3; ++i) { p.setOpacity(p.opacity() * (i <= lit ? 1 : .45)); const double s = 5 + i * 5; p.drawArc(QRectF(m.x() - s, m.y() + 6 - s, 2 * s, 2 * s), 45 * 16, 90 * 16); } p.setBrush(col); p.drawEllipse(QPointF(m.x(), m.y() + 7), 1.3, 1.3); }
    else if (c.kind == 2) { QPainterPath b; b.moveTo(m.x() - 6, m.y() - 5); b.lineTo(m.x() + 5, m.y() + 5); b.lineTo(m.x(), m.y() + 10); b.lineTo(m.x(), m.y() - 10); b.lineTo(m.x() + 5, m.y() - 5); b.lineTo(m.x() - 6, m.y() + 5); p.drawPath(b); }
    else if (c.kind == 3) { p.drawRoundedRect(QRectF(m.x() - 10, m.y() - 8, 14, 12), 2.5, 2.5); p.setBrush(ui::Raise); p.drawRoundedRect(QRectF(m.x() - 4, m.y() - 3, 14, 12), 2.5, 2.5); }
    else { p.drawRoundedRect(QRectF(m.x() - 10, m.y() - 9, 20, 18), 3, 3); QPainterPath j; j.moveTo(m.x() - 6, m.y() + 5); j.lineTo(m.x() - 6, m.y() - 2); j.lineTo(m.x() - 3, m.y() - 2); j.lineTo(m.x() - 3, m.y() - 5); j.lineTo(m.x() + 3, m.y() - 5); j.lineTo(m.x() + 3, m.y() - 2); j.lineTo(m.x() + 6, m.y() - 2); j.lineTo(m.x() + 6, m.y() + 5); j.closeSubpath(); p.drawPath(j); }
}
void AdapterView::paintEvent(QPaintEvent *)
{
    QPainter p(this); p.setRenderHint(QPainter::Antialiasing); if (m_cards.empty()) { p.setPen(ui::Mute); p.drawText(rect(), Qt::AlignCenter, tr("Adapter werden gelesen …")); return; }
    const double cx = width() / 2., top = 26; double all = 0; for (const auto &c : m_cards) if (c.on) all += c.sd + c.su;
    const auto path = [&](const QRectF &r, double hang) { QPainterPath a(QPointF(cx, top + 18)); const double x = r.center().x(), y = r.top() - hang; a.cubicTo(cx, top + 56, x, top + 24, x, y); return a; };
    for (size_t i = 0; i < m_cards.size(); ++i) { // Kabel
        const auto &c = m_cards[i]; const QRectF r = rectOf(int(i)); QColor col = c.on ? ui::Down : QColor("#3a4e5b"); const double hang = c.on ? 0 : 15 + (m_calm ? 0 : std::sin(m_time * 1.8 + double(i)) * 2.5); const QPainterPath cable = path(r, hang); p.setOpacity(c.in);
        if (c.on) { QColor g = col; g.setAlphaF(float(.1 + .12 * c.glow + .08 * std::min(1., std::log10(1 + c.sd + c.su) / 7))); p.strokePath(cable, QPen(g, 8, Qt::SolidLine, Qt::RoundCap)); }
        QColor l = col; l.setAlphaF(c.on ? .55f : .8f); QPen pen(l, 1.8, Qt::SolidLine, Qt::RoundCap); if (!c.enabled) pen.setDashPattern({2, 4}); p.strokePath(cable, pen);
        p.setPen(Qt::NoPen); p.setBrush(col); p.drawRoundedRect(QRectF(r.center().x() - 5, r.top() - hang - 6, 10, 8), 2, 2);
        for (const auto &d : c.dots) { const double t = d.out ? d.t : 1 - d.t; const QColor dc = d.out ? ui::Up : ui::Down; for (int j = 4; j >= 0; --j) { const double q = d.out ? t - j * .022 : t + j * .022; if (q < 0 || q > 1) continue; QColor z = dc; z.setAlphaF(float(j ? .3 * (1 - j / 5.) : 1)); p.setBrush(z); const double s = 2.4 - j * .3; p.drawEllipse(cable.pointAtPercent(q), s, s); } }
    }
    p.setOpacity(1); { const double pulse = 8 + std::min(1., std::log10(1 + all) / 7) * 14 + std::sin(m_time * 3) * 2; QRadialGradient g(QPointF(cx, top), 70 + pulse); QColor a = ui::Down; a.setAlpha(60); g.setColorAt(0, a); a.setAlpha(0); g.setColorAt(1, a); p.setPen(Qt::NoPen); p.setBrush(g); p.drawEllipse(QPointF(cx, top), 110 + pulse, 42 + pulse / 2); }
    p.setBrush(QColor("#0e171e")); p.setPen(QPen(ui::Down, 1.5)); p.drawRoundedRect(QRectF(cx - 62, top - 18, 124, 36), 18, 18); QFont f = font(); f.setPixelSize(13); f.setWeight(QFont::DemiBold); p.setFont(ui::fitted(f, tr("Dein PC"), 108)); p.setPen(ui::Text); p.drawText(QRectF(cx - 62, top - 18, 124, 36), Qt::AlignCenter, tr("Dein PC"));

    for (size_t i = 0; i < m_cards.size(); ++i) {
        const auto &c = m_cards[i]; QRectF r = rectOf(int(i)); r.translate(0, (1 - c.in) * 22 - c.glow * 2); p.setOpacity(c.in * (c.enabled ? 1 : .6)); const QColor led = !c.enabled ? QColor("#5b6f7b") : c.on ? ui::Down : ui::Up;
        if (c.glow > .02) for (int k = 3; k > 0; --k) { QColor g = ui::Down; g.setAlphaF(float(.05 * c.glow)); p.setPen(Qt::NoPen); p.setBrush(g); p.drawRoundedRect(r.adjusted(-k * 2.5, -k * 2.5, k * 2.5, k * 2.5), 14 + k * 2, 14 + k * 2); }
        const auto mix = [&](const QColor &a, const QColor &b) { const double t = c.glow; return QColor(int(a.red() + (b.red() - a.red()) * t), int(a.green() + (b.green() - a.green()) * t), int(a.blue() + (b.blue() - a.blue()) * t)); };
        QLinearGradient bg(r.topLeft(), r.bottomLeft()); bg.setColorAt(0, mix(ui::Panel, QColor("#1b2d39"))); bg.setColorAt(1, ui::Panel); p.setBrush(bg); p.setPen(QPen(mix(ui::Line, ui::Down), 1.2)); p.drawRoundedRect(r, 13, 13);
        p.save(); symbol(p, QRectF(r.left() + 12, r.top() + 13, 26, 26), c, led); p.restore();
        const double w = r.width() - 24, x = r.left() + 12; f.setPixelSize(13); f.setWeight(QFont::DemiBold); p.setFont(f); p.setPen(ui::Text); p.drawText(QRectF(x + 34, r.top() + 9, w - 34, 18), Qt::AlignVCenter, QFontMetrics(f).elidedText(c.name, Qt::ElideRight, int(w - 34)));
        f.setPixelSize(11); f.setWeight(QFont::Normal); p.setFont(f); const QFontMetrics fm(f); const double breathe = c.on && !m_calm ? 3 + std::sin(m_time * 2.6 + double(i)) * 1.1 : 0; if (breathe > 0) { QColor h = led; h.setAlpha(70); p.setPen(Qt::NoPen); p.setBrush(h); p.drawEllipse(QPointF(x + 38, r.top() + 35), 3 + breathe, 3 + breathe); }
        p.setPen(Qt::NoPen); p.setBrush(led); p.drawEllipse(QPointF(x + 38, r.top() + 35), 3, 3); p.setPen(led); p.drawText(QRectF(x + 47, r.top() + 27, w - 47, 16), Qt::AlignVCenter, fm.elidedText(c.status, Qt::ElideRight, int(w - 47)));
        p.setPen(ui::Mute); p.drawText(QRectF(x, r.top() + 50, w, 16), Qt::AlignVCenter, fm.elidedText(c.desc, Qt::ElideRight, int(w))); p.setPen(ui::Text); p.drawText(QRectF(x, r.top() + 70, w, 16), Qt::AlignVCenter, c.ip.isEmpty() ? tr("Keine IPv4-Adresse") : c.ip);
        const double b = c.speed; p.setPen(ui::Mute); if (c.on && b > 0) p.drawText(QRectF(x, r.top() + 88, w, 16), Qt::AlignVCenter, b >= 1e9 ? tr("%1 Gbit/s").arg(b / 1e9) : tr("%1 Mbit/s").arg(b / 1e6));
        if (c.on) { p.setPen(ui::Line); p.drawLine(QPointF(x, r.top() + 111), QPointF(x + w, r.top() + 111)); p.setPen(ui::Down); p.drawText(QRectF(x, r.top() + 119, w / 2, 16), Qt::AlignVCenter, "↓ " + ui::size(c.sd) + "/s"); p.setPen(ui::Up); p.drawText(QRectF(x + w / 2, r.top() + 119, w / 2, 16), Qt::AlignVCenter | Qt::AlignRight, "↑ " + ui::size(c.su) + "/s"); }
    }
}
void AdapterView::mouseMoveEvent(QMouseEvent *e) { m_hover = -1; for (int i = 0; i < int(m_cards.size()); ++i) if (rectOf(i).contains(e->position())) m_hover = i; setCursor(m_hover >= 0 ? Qt::PointingHandCursor : Qt::ArrowCursor); }
void AdapterView::mousePressEvent(QMouseEvent *) { if (m_hover >= 0) emit picked(m_cards[size_t(m_hover)].index); }
void AdapterView::mouseDoubleClickEvent(QMouseEvent *e) { if (m_hover >= 0 && e->button() == Qt::LeftButton && m_cards[size_t(m_hover)].index == m_sel) emit opened(m_sel); }
void AdapterView::keyPressEvent(QKeyEvent *e)
{
    if ((e->key() == Qt::Key_Return || e->key() == Qt::Key_Enter) && !m_cards.empty()) return emit opened(m_sel);
    const int d = e->key() == Qt::Key_Right ? 1 : e->key() == Qt::Key_Left ? -1 : 0; if (!d || m_cards.empty()) return QWidget::keyPressEvent(e);
    for (int i = 0, n = int(m_cards.size()); i < n; ++i) if (m_cards[size_t(i)].index == m_sel) { emit picked(m_cards[size_t((i + d + n) % n)].index); return; }
}
