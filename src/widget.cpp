#include "widget.h"
#include "models.h"
#include <QContextMenuEvent>
#include <QGuiApplication>
#include <QMenu>
#include <QPainter>
#include <QPainterPath>
#include <QScreen>
#include <cmath>
#define NOMINMAX
#include <windows.h>

static constexpr int W = 264, H = 96; static constexpr double Radius = 16;

TrafficWidget::TrafficWidget() : QWidget(nullptr, Qt::Tool | Qt::FramelessWindowHint | Qt::WindowStaysOnBottomHint | Qt::WindowDoesNotAcceptFocus | Qt::NoDropShadowWindowHint)
{
    setAttribute(Qt::WA_TranslucentBackground); setAttribute(Qt::WA_ShowWithoutActivating); setFixedSize(W, H); setWindowTitle("NetMonitor Widget"); setCursor(Qt::SizeAllCursor);
    setAccessibleName(tr("Download und Upload")); setToolTip(tr("Ziehen zum Verschieben, Doppelklick öffnet NetMonitor"));
    BOOL anim = TRUE; SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &anim, 0); m_calm = !anim;
    connect(&m_timer, &QTimer::timeout, this, &TrafficWidget::step); m_since.start();
    for (auto &l : m_line) l.v.assign(34, 0.);
}
/** Unschärfe hinter dem Fenster; ohne sie bleibt es einfach durchscheinend dunkel. */
void TrafficWidget::glass()
{
    struct Accent { int state, flags; DWORD color; int animation; }; struct Data { int attribute; void *data; SIZE_T size; };
    const auto set = reinterpret_cast<BOOL(WINAPI *)(HWND, Data *)>(GetProcAddress(GetModuleHandleW(L"user32.dll"), "SetWindowCompositionAttribute"));
    const HWND h = HWND(winId()); Accent a{3, 0, 0, 0}; Data d{19, &a, sizeof a}; if (set) set(h, &d);
    const double s = devicePixelRatioF(); const int r = int(2 * Radius * s); // Unschärfe auf die runde Form begrenzen
    SetWindowRgn(h, CreateRoundRectRgn(0, 0, int(W * s) + 1, int(H * s) + 1, r, r), TRUE);
}
/** Was auch immer das Fenster nach vorn holen will (Klick, Verschieben): es bleibt ganz hinten. */
bool TrafficWidget::nativeEvent(const QByteArray &type, void *message, qintptr *result)
{
    const auto *m = static_cast<MSG *>(message);
    if (m->message == WM_WINDOWPOSCHANGING) { auto *p = reinterpret_cast<WINDOWPOS *>(m->lParam); p->hwndInsertAfter = HWND_BOTTOM; p->flags &= ~UINT(SWP_NOZORDER); }
    if (m->message == WM_MOUSEACTIVATE) { *result = MA_NOACTIVATE; return true; }
    return QWidget::nativeEvent(type, message, result);
}
void TrafficWidget::showEvent(QShowEvent *) { glass(); SetWindowPos(HWND(winId()), HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE); m_fade = m_calm ? 1 : 0; m_clock.restart(); m_timer.start(m_calm ? 1000 : 33); }
void TrafficWidget::place(const QPoint &saved, bool has)
{
    if (has) for (const QScreen *s : QGuiApplication::screens()) { const QRect in = s->availableGeometry() & QRect(saved, size()); if (in.width() >= 60 && in.height() >= 40) { move(saved); return; } }
    const QRect r = QGuiApplication::primaryScreen()->availableGeometry(); move(r.right() - W - 24, r.top() + 24); // Bildschirm fehlt oder erster Start
}
void TrafficWidget::push(double d, double u)
{
    const double v[2] = {d, u}; for (int i = 0; i < 2; ++i) { m_line[i].v.push_front(v[i]); if (m_line[i].v.size() > 34) m_line[i].v.pop_back(); } m_since.restart();
}
void TrafficWidget::step()
{
    const double dt = std::min(.2, double(m_clock.restart()) / 1000); m_time += dt; const double k = m_calm ? 1 : 1 - std::exp(-dt * 5);
    for (auto &l : m_line) {
        l.shown += (l.v.front() - l.shown) * k; if (l.shown < 1 && l.v.front() < 1) l.shown = 0;
        l.top += (std::max(5000., *std::max_element(l.v.begin(), l.v.end())) - l.top) * k * .6;
        l.phase = std::fmod(l.phase + dt * (l.shown < 1 ? 0 : .15 + std::pow(l.shown / 1000, .22) * .35), 1.);
    }
    m_hover += ((m_over ? 1 : 0) - m_hover) * k; m_fade += (1 - m_fade) * k; update();
}

void TrafficWidget::row(QPainter &p, const Line &l, const QColor &c, double y, bool down)
{
    // Laufende Pfeile
    for (int i = 0; i < 3; ++i) {
        const double t = std::fmod(l.phase + i / 3., 1.), at = down ? y - 9 + t * 18 : y + 9 - t * 18; QColor k = c; k.setAlphaF(float(std::sin(t * 3.14159) * (l.shown < 1 ? .45 : 1)));
        QPainterPath a; const double s = down ? 1 : -1; a.moveTo(19, at - 2.5 * s); a.lineTo(24, at + 2.5 * s); a.lineTo(29, at - 2.5 * s); p.setBrush(Qt::NoBrush); p.setPen(QPen(k, 2.2, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin)); p.drawPath(a);
    }
    QFont f = font(); f.setPixelSize(11); p.setFont(f); p.setPen(QColor(230, 238, 242, 165)); p.drawText(QRectF(42, y - 18, 90, 14), Qt::AlignVCenter, down ? tr("Download") : tr("Upload"));
    f.setPixelSize(17); f.setWeight(QFont::DemiBold); p.setFont(f); p.setPen(Qt::white); p.drawText(QRectF(42, y - 5, 100, 22), Qt::AlignVCenter, ui::size(l.shown) + "/s");

    // Kurve gleitet: der Kopf läuft vom vorletzten zum letzten Messwert
    const double x0 = 146, x1 = W - 20, bottom = y + 14, high = 27, st = (x1 - x0) / 30, q = m_calm ? 1 : std::min(1., double(m_since.elapsed()) / 1000), e = q * q * (3 - 2 * q);
    const auto Y = [&](double v) { return bottom - std::sqrt(std::min(1., v / l.top)) * high; };
    std::vector<QPointF> pt{{x1, Y(l.v[0] * e + l.v[1] * (1 - e))}}; for (size_t i = 1; i < l.v.size(); ++i) pt.push_back({x1 - (double(i) - 1 + q) * st, Y(l.v[i])});
    QPainterPath line(pt[0]); for (size_t i = 1; i < pt.size(); ++i) { const double m = (pt[i - 1].x() + pt[i].x()) / 2; line.cubicTo(m, pt[i - 1].y(), m, pt[i].y(), pt[i].x(), pt[i].y()); }
    QPainterPath area = line; area.lineTo(pt.back().x(), bottom); area.lineTo(x1, bottom); area.closeSubpath();
    const auto fadeX = [&](int a) { QLinearGradient g(x0, 0, x1, 0); QColor z = c, k = c; z.setAlpha(0); k.setAlpha(a); g.setColorAt(0, z); g.setColorAt(.45, k); g.setColorAt(1, k); return g; };
    p.save(); p.setClipRect(QRectF(x0, y - 18, x1 - x0 + 12, 36)); p.fillPath(area, fadeX(55)); p.strokePath(line, QPen(QBrush(fadeX(60)), 5, Qt::SolidLine, Qt::RoundCap)); p.strokePath(line, QPen(QBrush(fadeX(255)), 1.8, Qt::SolidLine, Qt::RoundCap)); p.restore();
    const double r = 7 + std::sin(m_time * 4 + (down ? 0 : 1.6)) * 1.6; QRadialGradient g(pt[0], r); QColor k = c; k.setAlpha(170); g.setColorAt(0, k); k.setAlpha(0); g.setColorAt(1, k); p.setPen(Qt::NoPen); p.setBrush(g); p.drawEllipse(pt[0], r, r); p.setBrush(Qt::white); p.drawEllipse(pt[0], 2.1, 2.1);
}
void TrafficWidget::paintEvent(QPaintEvent *)
{
    QPainter p(this); p.setRenderHint(QPainter::Antialiasing); p.setOpacity(m_fade); const QRectF r = QRectF(rect()).adjusted(.75, .75, -.75, -.75); QPainterPath shape; shape.addRoundedRect(r, Radius, Radius);
    QLinearGradient body(0, 0, W * .4, H); body.setColorAt(0, QColor(52, 78, 92, 150)); body.setColorAt(.5, QColor(20, 32, 42, 165)); body.setColorAt(1, QColor(10, 18, 25, 185)); p.fillPath(shape, body);
    p.save(); p.setClipPath(shape);
    // Farbschimmer wandert langsam und wird mit dem Verkehr stärker
    for (int i = 0; i < 2; ++i) { const double lv = std::min(1., std::log10(1 + m_line[i].shown) / 7), a = m_time * .35 + i * 3.14159; const QPointF c(W / 2. + std::cos(a) * W * .38, H / 2. + std::sin(a * 1.3) * H * .4); QRadialGradient g(c, 95); QColor k = i ? ui::Up : ui::Down; k.setAlphaF(float(.07 + lv * .2)); g.setColorAt(0, k); k.setAlpha(0); g.setColorAt(1, k); p.fillRect(rect(), g); }
    QPainterPath top; top.moveTo(0, 0); top.lineTo(W, 0); top.lineTo(W, 20); top.cubicTo(W * .65, 42, W * .3, 26, 0, 46); top.closeSubpath(); QLinearGradient sh(0, 0, 0, 44); sh.setColorAt(0, QColor(255, 255, 255, 46)); sh.setColorAt(1, QColor(255, 255, 255, 6)); p.fillPath(top, sh);
    if (const double t = std::fmod(m_time, 8.) / 1.5; t < 1 && !m_calm) { const double x = -70 + t * (W + 140); QLinearGradient g(x - 34, 0, x + 34, 18); g.setColorAt(0, QColor(255, 255, 255, 0)); g.setColorAt(.5, QColor(255, 255, 255, 48)); g.setColorAt(1, QColor(255, 255, 255, 0)); p.fillRect(rect(), g); }
    p.restore();
    row(p, m_line[0], ui::Down, 27, true); row(p, m_line[1], ui::Up, 68, false);
    QLinearGradient edge(0, 0, W, H); edge.setColorAt(0, QColor(255, 255, 255, int(120 + 70 * m_hover))); edge.setColorAt(.45, QColor(255, 255, 255, int(30 + 50 * m_hover))); edge.setColorAt(1, QColor(255, 255, 255, int(70 + 60 * m_hover))); p.setBrush(Qt::NoBrush); p.setPen(QPen(QBrush(edge), 1.5)); p.drawPath(shape);
}

void TrafficWidget::mousePressEvent(QMouseEvent *e) { if (e->button() == Qt::LeftButton) { m_drag = true; m_grab = e->globalPosition().toPoint() - pos(); m_start = pos(); } }
void TrafficWidget::mouseMoveEvent(QMouseEvent *e)
{
    if (!m_drag) return;
    QPoint t = e->globalPosition().toPoint() - m_grab; const QScreen *s = QGuiApplication::screenAt(e->globalPosition().toPoint());
    if (s) { const QRect r = s->availableGeometry(); const auto snap = [](int v, int a, int b) { return std::abs(v - a) < 12 ? a : std::abs(v - b) < 12 ? b : v; }; t = {snap(t.x(), r.left() + 8, r.right() - W - 7), snap(t.y(), r.top() + 8, r.bottom() - H - 7)}; } // rastet am Rand ein
    move(t);
}
void TrafficWidget::mouseReleaseEvent(QMouseEvent *) { if (m_drag && pos() != m_start) emit moved(pos()); m_drag = false; }
void TrafficWidget::contextMenuEvent(QContextMenuEvent *e) { QMenu m; m.addAction(tr("NetMonitor öffnen"), this, &TrafficWidget::openWanted); m.addAction(tr("Widget ausblenden"), this, &TrafficWidget::hideWanted); m.exec(e->globalPos()); }
