#include "widget.h"
#include "dnsui.h"
#include <QContextMenuEvent>
#include <QGuiApplication>
#include <QMenu>
#include <QPainter>
#include <QPainterPath>
#include <QScreen>
#include <cmath>
#define NOMINMAX
#include <windows.h>

static constexpr int W = 264; static constexpr double Radius = 16;

GlassWidget::GlassWidget(const QSize &size, const QString &name, int fps) : QWidget(nullptr, Qt::Tool | Qt::FramelessWindowHint | Qt::WindowStaysOnBottomHint | Qt::WindowDoesNotAcceptFocus | Qt::NoDropShadowWindowHint), m_pause(1000 / fps)
{
    setAttribute(Qt::WA_TranslucentBackground); setAttribute(Qt::WA_ShowWithoutActivating); setFixedSize(size); setWindowTitle("NetMonitor Widget"); setCursor(Qt::SizeAllCursor);
    setAccessibleName(name); setToolTip(tr("Ziehen zum Verschieben, Doppelklick öffnet NetMonitor"));
    BOOL anim = TRUE; SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &anim, 0); m_calm = !anim;
    connect(&m_timer, &QTimer::timeout, this, &GlassWidget::step);
}
/** Unschärfe hinter dem Fenster; ohne sie bleibt es einfach durchscheinend dunkel. */
void GlassWidget::glass()
{
    struct Accent { int state, flags; DWORD color; int animation; }; struct Data { int attribute; void *data; SIZE_T size; };
    const auto set = reinterpret_cast<BOOL(WINAPI *)(HWND, Data *)>(GetProcAddress(GetModuleHandleW(L"user32.dll"), "SetWindowCompositionAttribute"));
    const HWND h = HWND(winId()); Accent a{3, 0, 0, 0}; Data d{19, &a, sizeof a}; if (set) set(h, &d);
    const double s = devicePixelRatioF(); const int r = int(2 * Radius * s); // Unschärfe auf die runde Form begrenzen
    const HRGN all = CreateRectRgn(0, 0, 0, 0); for (const QRect &q : panes()) { const HRGN one = CreateRoundRectRgn(int(q.x() * s), int(q.y() * s), int((q.x() + q.width()) * s) + 1, int((q.y() + q.height()) * s) + 1, r, r); CombineRgn(all, all, one, RGN_OR); DeleteObject(one); } SetWindowRgn(h, all, TRUE);
}
/** Was auch immer das Fenster nach vorn holen will (Klick, Verschieben): es bleibt ganz hinten. Reines Verschieben darf die Reihenfolge nicht anfassen: sonst rutscht das Fenster bei jeder Mausbewegung kurz hinter den Desktop und flackert. */
bool GlassWidget::nativeEvent(const QByteArray &type, void *message, qintptr *result)
{
    const auto *m = static_cast<MSG *>(message);
    if (m->message == WM_WINDOWPOSCHANGING) { if (auto *p = reinterpret_cast<WINDOWPOS *>(m->lParam); !(p->flags & SWP_NOZORDER)) p->hwndInsertAfter = HWND_BOTTOM; }
    if (m->message == WM_MOUSEACTIVATE) { *result = MA_NOACTIVATE; return true; }
    return QWidget::nativeEvent(type, message, result);
}
void GlassWidget::showEvent(QShowEvent *) { glass(); SetWindowPos(HWND(winId()), HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE); m_fade = m_calm ? 1 : 0; m_clock.restart(); m_timer.start(m_calm ? 1000 : m_pause); }
void GlassWidget::place(const QPoint &saved, bool has, int below)
{
    if (has) for (const QScreen *s : QGuiApplication::screens()) { const QRect in = s->availableGeometry() & QRect(saved, size()); if (in.width() >= 60 && in.height() >= 40) { move(saved); return; } }
    const QRect r = QGuiApplication::primaryScreen()->availableGeometry(); move(r.right() - width() - 24, r.top() + 24 + below); // Bildschirm fehlt oder erster Start
}
void TrafficWidget::push(double d, double u)
{
    const double v[2] = {d, u}; for (int i = 0; i < 2; ++i) { m_line[i].v.push_front(v[i]); if (m_line[i].v.size() > 34) m_line[i].v.pop_back(); } m_since.restart();
}
void GlassWidget::step()
{
    const double dt = std::min(.2, double(m_clock.restart()) / 1000); m_time += dt; const double k = m_calm ? 1 : 1 - std::exp(-dt * 5);
    advance(dt, k); m_hover += ((m_over ? 1 : 0) - m_hover) * k; m_fade += (1 - m_fade) * k; update();
}

TrafficWidget::TrafficWidget() : GlassWidget({W, 96}, tr("Download und Upload"), 30) { m_since.start(); for (auto &l : m_line) l.v.assign(34, 0.); }
void TrafficWidget::advance(double dt, double k)
{
    for (auto &l : m_line) {
        l.shown += (l.v.front() - l.shown) * k; if (l.shown < 1 && l.v.front() < 1) l.shown = 0;
        l.top += (std::max(5000., *std::max_element(l.v.begin(), l.v.end())) - l.top) * k * .6;
        l.phase = std::fmod(l.phase + dt * (l.shown < 1 ? 0 : .15 + std::pow(l.shown / 1000, .22) * .35), 1.);
    }
}
double TrafficWidget::strength(int i) const { return std::min(1., std::log10(1 + m_line[i].shown) / 7); }
QColor TrafficWidget::shimmer(int i) const { return i ? ui::Up : ui::Down; }
void TrafficWidget::content(QPainter &p) { row(p, m_line[0], ui::Down, 27, true); row(p, m_line[1], ui::Up, 68, false); }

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
void GlassWidget::paintEvent(QPaintEvent *)
{
    QPainter p(this); p.setRenderHint(QPainter::Antialiasing); p.setOpacity(m_fade); const auto all = panes();
    for (size_t n = 0; n < all.size(); ++n) { p.save(); p.translate(all[n].topLeft()); pane(p, all[n].size(), int(n)); p.restore(); }
    content(p); p.setOpacity(m_fade);
    for (const QRect &q : all) { QPainterPath shape; shape.addRoundedRect(QRectF(q).adjusted(.75, .75, -.75, -.75), Radius, Radius); QLinearGradient edge(q.topLeft(), q.bottomRight()); edge.setColorAt(0, QColor(255, 255, 255, int(120 + 70 * m_hover))); edge.setColorAt(.45, QColor(255, 255, 255, int(30 + 50 * m_hover))); edge.setColorAt(1, QColor(255, 255, 255, int(70 + 60 * m_hover))); p.setBrush(Qt::NoBrush); p.setPen(QPen(QBrush(edge), 1.5)); p.drawPath(shape); }
}
void GlassWidget::pane(QPainter &p, const QSize &size, int n)
{
    const int w = size.width(), h = size.height(); const QRect area({}, size); const QRectF r = QRectF(area).adjusted(.75, .75, -.75, -.75); QPainterPath shape; shape.addRoundedRect(r, Radius, Radius);
    QLinearGradient body(0, 0, w * .4, h); body.setColorAt(0, QColor(52, 78, 92, 150)); body.setColorAt(.5, QColor(20, 32, 42, 165)); body.setColorAt(1, QColor(10, 18, 25, 185)); p.fillPath(shape, body);
    p.save(); p.setClipPath(shape);
    // Farbschimmer wandert langsam und wird mit den Werten stärker
    for (int i = 0; i < 2; ++i) { const double lv = strength(i), a = m_time * .35 + i * 3.14159 + n * 1.3; const QPointF c(w / 2. + std::cos(a) * w * .38, h / 2. + std::sin(a * 1.3) * h * .4); QRadialGradient g(c, 95); QColor k = shimmer(i); k.setAlphaF(float(.07 + lv * .2)); g.setColorAt(0, k); k.setAlpha(0); g.setColorAt(1, k); p.fillRect(area, g); }
    QPainterPath top; top.moveTo(0, 0); top.lineTo(w, 0); top.lineTo(w, 20); top.cubicTo(w * .65, 42, w * .3, 26, 0, 46); top.closeSubpath(); QLinearGradient sh(0, 0, 0, 44); sh.setColorAt(0, QColor(255, 255, 255, 46)); sh.setColorAt(1, QColor(255, 255, 255, 6)); p.fillPath(top, sh);
    if (const double t = (std::fmod(m_time, 8.) - n * .25) / 1.5; t >= 0 && t < 1 && !m_calm) { const double x = -70 + t * (w + 140); QLinearGradient g(x - 34, 0, x + 34, 18); g.setColorAt(0, QColor(255, 255, 255, 0)); g.setColorAt(.5, QColor(255, 255, 255, 48)); g.setColorAt(1, QColor(255, 255, 255, 0)); p.fillRect(area, g); }
    p.restore();
}

void GlassWidget::mousePressEvent(QMouseEvent *e) { if (e->button() == Qt::LeftButton) { m_drag = true; m_grab = e->globalPosition().toPoint() - pos(); m_start = pos(); } }
void GlassWidget::mouseMoveEvent(QMouseEvent *e)
{
    if (!m_drag) return;
    QPoint t = e->globalPosition().toPoint() - m_grab; const QScreen *s = QGuiApplication::screenAt(e->globalPosition().toPoint());
    if (s) { const QRect r = s->availableGeometry(); const auto snap = [](int v, int a, int b) { return std::abs(v - a) < 12 ? a : std::abs(v - b) < 12 ? b : v; }; t = {snap(t.x(), r.left() + 8, r.right() - width() - 7), snap(t.y(), r.top() + 8, r.bottom() - height() - 7)}; } // rastet am Rand ein
    move(t);
}
void GlassWidget::mouseReleaseEvent(QMouseEvent *) { if (m_drag && pos() != m_start) emit moved(pos()); m_drag = false; }
void GlassWidget::contextMenuEvent(QContextMenuEvent *e) { QMenu m; m.addAction(tr("NetMonitor öffnen"), this, &GlassWidget::openWanted); m.addAction(tr("Widget ausblenden"), this, &GlassWidget::hideWanted); m.exec(e->globalPos()); }

// ---- DNS-Schutz

DnsWidget::DnsWidget(DnsLink *link) : GlassWidget({320, 176}, tr("DNS-Schutz"), 20), m_link(link) { connect(link, &DnsLink::polled, this, &DnsWidget::fetch); }
void DnsWidget::showEvent(QShowEvent *e) { GlassWidget::showEvent(e); m_last.invalidate(); fetch(); }
void DnsWidget::put(int i, double v, const QString &sub) { auto &t = m_tile[i]; if (v < 0 || t.shown < 0) t.shown = v < 0 ? -1 : 0; else if (t.goal >= 0 && v > t.goal && i < 2) t.flash = 1; t.goal = v; t.sub = sub; }
/** Fragt nicht selbst im Takt, sondern hängt sich an die Abfrage des Dienstes und holt die Statistik höchstens alle fünf Sekunden. */
void DnsWidget::fetch()
{
    if (!isVisible()) return; if (m_link->state() != DnsLink::Online) { for (int i = 0; i < 4; ++i) put(i, -1, {}); describe(); return; }
    put(2, m_link->status["rules"].toDouble(), tr("ohne Doppelte")); if (m_asking || (m_last.isValid() && m_last.elapsed() < 4500)) return; m_asking = true; m_last.start();
    m_link->call("stats", {{"Hours", 24}}, [this](bool ok, const QString &, const QJsonValue &v) {
        m_asking = false; if (!ok || m_link->state() != DnsLink::Online) return; const auto sum = v["sum"].toObject(); const double n = sum["n"].toDouble(), b = sum["b"].toDouble(), p95 = v["p95"].toDouble(-1);
        put(0, n, tr("letzte 24 Stunden")); put(1, b, dnsui::percent(b, n)); put(3, v["median"].toDouble(-1), p95 < 0 ? QString() : "95 % < " + dnsui::ms(p95)); describe();
    });
}
QString DnsWidget::value(int i) const { const auto &t = m_tile[i]; return t.shown < 0 ? QString("–") : i == 3 ? QLocale().toString(t.shown, 'f', t.goal < 10 ? 1 : 0) + " ms" : dnsui::number(std::round(t.shown)); }
void DnsWidget::describe() { const auto &l = *m_link; const QString t = tr("DNS-Schutz") + ": " + (l.filtering() ? tr("Aktiviert") : l.on() ? tr("Blockieren pausiert, DNS läuft weiter") : tr("Aus")); if (accessibleDescription() != t) { setAccessibleDescription(t); setToolTip(t + "\n" + tr("Ziehen zum Verschieben, Doppelklick öffnet NetMonitor")); } }
void DnsWidget::advance(double dt, double k) { for (auto &t : m_tile) { if (t.goal >= 0) { t.shown += (t.goal - t.shown) * k; if (std::abs(t.goal - t.shown) < std::max(.02, t.goal * 1e-6)) t.shown = t.goal; } t.flash = m_calm ? 0 : std::max(0., t.flash - dt * 1.2); } }
double DnsWidget::strength(int) const { return m_link->filtering() ? .75 : .1; }
QColor DnsWidget::shimmer(int i) const { return !m_link->on() ? ui::Mute : !m_link->filtering() ? ui::Up : i ? dnsui::Coral : ui::Down; }
void DnsWidget::content(QPainter &p)
{
    using dnsui::Sign; const QString name[] = {tr("DNS-Anfragen"), tr("Blockiert"), tr("Filterregeln"), tr("Antwortzeit")}; const Sign::Kind sign[] = {Sign::Database, Sign::Block, Sign::List, Sign::Clock}; const auto all = panes();
    for (int i = 0; i < 4; ++i) {
        const auto &t = m_tile[i]; const QRectF r = all[size_t(i)]; const QColor c = i == 1 ? dnsui::Coral : ui::Down; if (t.flash > 0) { QColor k = c; k.setAlphaF(float(.16 * t.flash)); p.setPen(Qt::NoPen); p.setBrush(k); p.drawRoundedRect(r, Radius, Radius); }
        Sign::draw(p, sign[i], QRectF(r.x() + 13, r.y() + 11, 19, 19), t.shown < 0 ? ui::Mute : c);
        QFont f = font(); const auto line = [&](double y, double high, int px, QFont::Weight b, const QColor &k, const QString &s, double x) { f.setPixelSize(px); f.setWeight(b); p.setFont(f); p.setPen(k); const double room = r.right() - 11 - x; while (px > 9 && QFontMetricsF(f).horizontalAdvance(s) > room) f.setPixelSize(--px); p.setFont(f); p.drawText(QRectF(x, r.y() + y, room, high), Qt::AlignVCenter, QFontMetricsF(f).elidedText(s, Qt::ElideRight, room)); };
        line(11, 19, 13, QFont::Normal, QColor(230, 238, 242, 185), name[i], r.x() + 39); line(32, 27, 22, QFont::DemiBold, i == 1 && t.shown >= 0 ? dnsui::Coral : QColor(Qt::white), value(i), r.x() + 14); line(59, 15, 11, QFont::Normal, QColor(230, 238, 242, 150), t.sub, r.x() + 14);
    }
}
std::vector<QRect> DnsWidget::panes() const { constexpr int gap = 8; const int w = (width() - gap) / 2, h = (height() - gap) / 2; return {{0, 0, w, h}, {w + gap, 0, w, h}, {0, h + gap, w, h}, {w + gap, h + gap, w, h}}; }
