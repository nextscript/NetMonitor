#include "netview.h"
#include <QDateTime>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QRandomGenerator>
#include <cmath>
#define NOMINMAX
#include <windows.h>

static QPixmap glow(const QColor &c, int px)
{
    QPixmap m(px, px); m.fill(Qt::transparent); QPainter p(&m); QRadialGradient g(px / 2., px / 2., px / 2.); QColor a = c, z = c; a.setAlphaF(.45f); z.setAlphaF(0); g.setColorAt(0, a); g.setColorAt(1, z); p.fillRect(m.rect(), g); return m;
}
NetView::NetView(QWidget *parent) : QWidget(parent)
{
    setMouseTracking(true); setAttribute(Qt::WA_OpaquePaintEvent); setMinimumSize(420, 240);
    m_glow[0] = glow(ui::Down, 48); m_glow[1] = glow(ui::Up, 48); m_halo = glow(ui::Down, 300);
    BOOL anim = TRUE; SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &anim, 0); m_calm = !anim;
    connect(&m_timer, &QTimer::timeout, this, &NetView::step); m_clock.start();
}
void NetView::schedule() { if (isVisible() && !m_frozen) { m_clock.restart(); m_timer.start(m_calm ? 250 : 33); } else m_timer.stop(); }

void NetView::setFlows(const std::vector<FlowPtr> &flows, double down, double up)
{
    m_down = down; m_up = up;
    struct H { double score = 0, rate = 0; bool ext = false; FlowPtr first; std::vector<quint64> ids; };
    struct P { double score = 0; QString path; QMap<QString, H> hosts; };
    QMap<QString, P> groups; const qint64 now = QDateTime::currentMSecsSinceEpoch();
    for (const auto &f : flows) {
        const double r = f->rd + f->ru; if (f->closed && r < 1) continue;
        P &p = groups[f->label()]; if (p.path.isEmpty()) p.path = f->proc.path; H &h = p.hosts[f->hostLabel()];
        h.rate += r; h.ext |= f->external(); if (!h.first) h.first = f; h.ids.push_back(f->id);
        h.score = std::max(h.score, std::log2(1 + r) + std::max(0., 12 - double(now - f->last) / 5000));
    }
    std::vector<std::pair<double, QString>> rank;
    for (auto it = groups.begin(); it != groups.end(); ++it) { for (const H &h : it->hosts) it->score = std::max(it->score, h.score); rank.emplace_back(it->score + (m_procs.contains(it.key()) ? 5 : 0), it.key()); }
    std::sort(rank.begin(), rank.end(), [](auto &a, auto &b) { return a.first != b.first ? a.first > b.first : a.second < b.second; });
    const int slots_ = std::max(8, int((height() - 60) / 24) * 2); if (int(rank.size()) > std::min(12, slots_ / 2)) rank.resize(size_t(std::min(12, slots_ / 2)));
    const int per = std::max(1, slots_ / std::max(1, int(rank.size())));
    QSet<QString> liveP, liveH; m_route.clear();
    for (const auto &[score, name] : rank) {
        const P &g = groups[name]; liveP.insert(name); NodePtr &n = m_procs[name];
        if (!n) { int bal = 0; for (const auto &q : m_procs) if (q) bal += q->side * q->count; n = std::make_shared<Node>(); n->isProc = true; n->id = n->label = name; n->side = bal > 0 ? -1 : 1; n->pos = QPointF(width() / 2., height() / 2.); m_order.push_back(name); }
        n->path = g.path; n->color = ui::procColor(name); n->rate = 0; n->count = std::min(int(g.hosts.size()), per);
        std::vector<std::pair<double, QString>> hs; for (auto it = g.hosts.begin(); it != g.hosts.end(); ++it) hs.emplace_back(it->score + (m_hosts.contains(name + '|' + it.key()) ? 4 : 0), it.key());
        std::sort(hs.begin(), hs.end(), [](auto &a, auto &b) { return a.first != b.first ? a.first > b.first : a.second < b.second; });
        const int direct = int(hs.size()) > per ? per - 1 : per;
        for (int i = 0; i < int(hs.size()); ++i) {
            const H &h = g.hosts[hs[size_t(i)].second]; const bool rest = i >= direct; const QString id = name + '|' + (rest ? QStringLiteral("\n") : hs[size_t(i)].second);
            NodePtr &q = m_hosts[id]; n->rate += h.rate; const bool firstRest = rest && !liveH.contains(id); liveH.insert(id);
            if (!q) { q = std::make_shared<Node>(); q->id = id; q->parent = n.get(); q->side = n->side; q->pos = n->pos; if (m_known && !rest) m_waves.push_back({q, 0, h.ext ? ui::Ext : ui::Down}); }
            if (rest) { q->label = tr("%1 weitere").arg(hs.size() - size_t(direct)); q->rate = (firstRest ? 0 : q->rate) + h.rate; if (firstRest) q->flows.clear(); q->flows.insert(q->flows.end(), h.ids.begin(), h.ids.end()); q->flow = 0; q->sub.clear(); q->ext = false; }
            else { q->label = hs[size_t(i)].second; q->rate = h.rate; q->ext = h.ext; q->flow = h.first->id; q->flows = h.ids; q->sub = h.first->via.isEmpty() ? (h.first->host.isEmpty() && !h.first->geo.org.isEmpty() ? h.first->geo.org : h.first->place()) : tr("über %1").arg(h.first->via); }
            q->color = q->ext ? ui::Ext : n->color; for (quint64 k : h.ids) m_route[k] = q;
        }
    }
    m_hover = nullptr;
    m_hosts.removeIf([&](auto it) { return !liveH.contains(it.key()); }); m_procs.removeIf([&](auto it) { return !liveP.contains(it.key()); }); std::erase_if(m_order, [&](const QString &s) { return !liveP.contains(s); });
    m_known = true; layoutNodes(false); m_hover = hit(mapFromGlobal(QCursor::pos())); if (m_frozen || !m_timer.isActive()) update();
}
void NetView::layoutNodes(bool snap)
{
    const double w = width(), h = height(), dx = std::min(w * .29, 440.), cy = h / 2;
    const auto bend = [&](double y) { const double k = (y - cy) / cy; return 1 - k * k * .22; };
    for (int side : {-1, 1}) {
        std::vector<Node *> ps, hs; QHash<Node *, std::pair<double, int>> mean;
        for (const auto &o : m_order) { const auto p = m_procs.value(o); if (!p || p->side != side) continue; ps.push_back(p.get()); for (const auto &q : m_hosts) if (q->parent == p.get()) hs.push_back(q.get()); }
        const double st = std::min(46., (h - 60) / std::max<size_t>(1, hs.size())), y0 = cy - st * (double(hs.size()) - 1) / 2;
        for (size_t i = 0; i < hs.size(); ++i) { const double y = y0 + double(i) * st; hs[i]->target = {w / 2 + side * dx * bend(y), y}; auto &m = mean[hs[i]->parent]; m.first += y; ++m.second; }
        const double gap = std::min(54., (h - 60) / std::max<size_t>(1, ps.size())); double prev = 28 - gap;
        for (auto *p : ps) { const auto m = mean.value(p); prev = std::max(prev + gap, m.second ? m.first / m.second : cy); p->target.setY(prev); }
        for (double lim = h - 38; auto *p : std::vector<Node *>(ps.rbegin(), ps.rend())) { p->target.setY(std::min(p->target.y(), lim)); lim = p->target.y() - gap; }
        for (auto *p : ps) p->target.setX(w / 2 + side * dx * .54 * bend(p->target.y()));
        if (snap) { for (auto *n : ps) n->pos = n->target; for (auto *n : hs) n->pos = n->target; }
    }
}
void NetView::addPackets(const std::vector<PacketRow> &rows)
{
    if (!m_timer.isActive() || m_calm) return;
    for (const auto &r : rows) { // jeder Punkt ist ein echtes Paket, bei viel Verkehr eine Auswahl
        if (m_dots.size() >= 220) break;
        if (auto h = m_route.value(r.flow->id).lock()) m_dots.push_back({h, r.out, -QRandomGenerator::global()->generateDouble() * .25, 1.4 + std::min(2.2, r.len / 600.)});
    }
}
NetView::Node *NetView::hit(const QPointF &p) const
{
    if (!rect().contains(p.toPoint())) return nullptr;
    for (const auto &n : m_procs) if (QLineF(n->pos, p).length() < 24) return n.get();
    for (const auto &n : m_hosts) if (std::abs(n->pos.y() - p.y()) < 11 && (n->side < 0 ? p.x() < n->pos.x() + 12 : p.x() > n->pos.x() - 12)) return n.get();
    return nullptr;
}
void NetView::mouseMoveEvent(QMouseEvent *e) { m_hover = hit(e->position()); setCursor(m_hover ? Qt::PointingHandCursor : Qt::ArrowCursor); if (m_frozen) update(); }
void NetView::mousePressEvent(QMouseEvent *e)
{
    const Node *n = hit(e->position()); if (!n) return;
    if (e->button() == Qt::RightButton) emit menuWanted(n->isProc ? n->label : n->parent->label, n->flow, e->globalPosition().toPoint(), std::vector<quint64>(n->flows));
    else if (n->isProc) emit procPicked(QString(n->label)); else if (n->flows.size() == 1) emit flowPicked(n->flows[0]); else if (!n->flows.empty()) emit groupPicked(std::vector<quint64>(n->flows));
}
QPointF NetView::along(const Node &h, double t) const
{
    const QPointF c(width() / 2., height() / 2.), a = t < 1 ? c : h.parent->pos, b = t < 1 ? h.parent->pos : h.pos; const double k = t < 1 ? t : t - 1, u = 1 - k, m = (a.x() + b.x()) / 2;
    const double k0 = u * u * u, k1 = 3 * u * u * k, k2 = 3 * u * k * k, k3 = k * k * k; return {k0 * a.x() + (k1 + k2) * m + k3 * b.x(), (k0 + k1) * a.y() + (k2 + k3) * b.y()};
}
void NetView::step()
{
    if (window()->isMinimized()) return;
    const double dt = std::min(.12, double(m_clock.restart()) / 1000.), ease = m_calm ? 1 : 1 - std::exp(-dt * 6); m_now += dt;
    for (auto *map : {&m_procs, &m_hosts}) for (const auto &n : *map) { n->pos += (n->target - n->pos) * ease; n->alpha += (1 - n->alpha) * ease; }
    std::erase_if(m_dots, [&](Dot &d) { return (d.t += dt * .85) >= 2 || d.host.expired(); }); std::erase_if(m_waves, [&](Wave &v) { return (v.t += dt * .9) >= 1 || v.node.expired(); });
    const double total = m_down + m_up; m_level += (std::min(1., std::log10(1 + total / 200) / 5.5) - m_level) * std::min(1., dt * 3); update();
}
void NetView::paintEvent(QPaintEvent *)
{
    QPainter p(this); p.fillRect(rect(), ui::Bg); p.setRenderHint(QPainter::Antialiasing); p.setRenderHint(QPainter::SmoothPixmapTransform);
    const QPointF c(width() / 2., height() / 2.);
    const auto curve = [&](const QPointF &a, const QPointF &b, QColor col, double alpha, double w) { QPainterPath path(a); const double m = (a.x() + b.x()) / 2; path.cubicTo(m, a.y(), m, b.y(), b.x(), b.y()); col.setAlphaF(float(alpha)); p.strokePath(path, QPen(col, w, Qt::SolidLine, Qt::RoundCap)); };
    for (const auto &n : m_procs) curve(c, n->pos, n->color, n->alpha * (lit(n.get()) ? .5 : .1), 1.2 + std::min(4., std::log10(1 + n->rate) * .8));
    for (const auto &q : m_hosts) curve(q->parent->pos, q->pos, q->color, q->alpha * (lit(q.get()) ? .36 : .07), .9 + std::min(2.6, std::log10(1 + q->rate) / 2));
    p.setPen(Qt::NoPen);
    for (const auto &d : m_dots) {
        const auto h = d.host.lock(); if (!h || d.t < 0) continue; const double dim = lit(h.get()) ? 1 : .15; p.setBrush(d.out ? ui::Up : ui::Down);
        for (int i = 5; i >= 0; --i) {
            const double t = d.t - i * .03; if (t < 0) continue; const QPointF x = along(*h, d.out ? t : 2 - t); const double r = d.r * (1 - i / 9.);
            if (!i) { p.setOpacity(dim); const double g = d.r * 5; p.drawPixmap(QRectF(x.x() - g, x.y() - g, 2 * g, 2 * g), m_glow[d.out], QRectF(0, 0, 48, 48)); }
            p.setOpacity(dim * (i ? .34 * (1 - i / 6.) : 1)); p.drawEllipse(x, r, r);
        }
    }
    p.setBrush(Qt::NoBrush); for (const auto &v : m_waves) if (const auto n = v.node.lock()) { p.setOpacity(1 - v.t); p.setPen(QPen(v.c, 2)); p.drawEllipse(n->pos, 4 + v.t * 30, 4 + v.t * 30); }

    QFont f = font(); f.setPixelSize(12); p.setFont(f); const QFontMetrics fm(f);
    for (const auto &q : m_hosts) {
        p.setOpacity(q->alpha * (lit(q.get()) ? 1 : .2)); p.setPen(Qt::NoPen); p.setBrush(q->rate > 0 || q->ext ? q->color : QColor("#486070")); p.drawEllipse(q->pos, 3.5, 3.5);
        if (q->ext) { p.setBrush(Qt::NoBrush); p.setPen(QPen(ui::Ext, 1.5)); const double r = 7 + std::sin(m_now * 4) * 1.5; p.drawEllipse(q->pos, r, r); }
        const double x = q->pos.x() + q->side * 13; const int room = int(q->side < 0 ? x - 12 : width() - x - 12); if (room < 20) continue;
        const auto text = [&](const QString &s, double at, const QColor &col) { const int tw = fm.horizontalAdvance(s); p.setPen(col); p.drawText(QPointF(q->side < 0 ? at - tw : at, q->pos.y() + 4), s); return tw; };
        const int lw = text(fm.elidedText(q->label, Qt::ElideMiddle, room), x, q->flow ? ui::Text : ui::Mute) + 9;
        if (!q->sub.isEmpty() && room - lw > 60) text(fm.elidedText(q->sub, Qt::ElideRight, room - lw), x + q->side * lw, ui::Mute);
    }
    QFont b = f; b.setPixelSize(11); b.setWeight(QFont::DemiBold); p.setFont(b); const QFontMetrics bm(b);
    for (const auto &n : m_procs) {
        const double pulse = std::min(3., std::log10(1 + n->rate)) * (1 + std::sin(m_now * 3 + n->target.y())) * .8; p.setOpacity(n->alpha * (lit(n.get()) ? 1 : .25));
        p.setBrush(ui::Panel); p.setPen(QPen(n->color, 1.8)); p.drawEllipse(n->pos, 17 + pulse, 17 + pulse); p.drawPixmap(QPointF(n->pos.x() - 10, n->pos.y() - 10), ui::badge(n->label, n->path, 20, devicePixelRatioF()));
        const QString s = bm.elidedText(n->label, Qt::ElideRight, 130); const QPointF at(n->pos.x() - bm.horizontalAdvance(s) / 2., n->pos.y() + 32);
        p.setPen(Qt::NoPen); QColor back = ui::Bg; back.setAlpha(200); p.setBrush(back); p.drawRoundedRect(QRectF(at.x() - 5, at.y() - 11, bm.horizontalAdvance(s) + 10, 15), 5, 5); p.setPen(ui::Text); p.drawText(at, s);
    }
    p.setOpacity(1); core(p, c);
}
void NetView::core(QPainter &p, const QPointF &c)
{
    const double g = 80 + m_level * 70, R = 46; p.drawPixmap(QRectF(c.x() - g, c.y() - g, 2 * g, 2 * g), m_halo, QRectF(m_halo.rect()));
    p.setBrush(QColor("#0e171e")); p.setPen(QPen(QColor("#2c4351"), 1.5)); p.drawEllipse(c, R, R); p.setBrush(Qt::NoBrush);
    const double total = m_down + m_up, share = total > 0 ? m_down / total : .5, len = 40 + m_level * 270; const auto arc = [&](double r, const QColor &k, double start, double span) { p.setPen(QPen(k, 3.5, Qt::SolidLine, Qt::RoundCap)); p.drawArc(QRectF(c.x() - r, c.y() - r, 2 * r, 2 * r), int(start * 16), int(span * 16)); };
    const double spin = m_calm ? 0 : m_now; arc(R + 7, ui::Down, -std::fmod(spin * 30, 360), len * std::max(.08, share)); arc(R + 13, ui::Up, std::fmod(spin * 24, 360), len * std::max(.08, 1 - share));
    QFont f = font(); f.setPixelSize(13); f.setWeight(QFont::DemiBold); p.setFont(ui::fitted(f, tr("Dein PC"), 2 * R - 14)); p.setPen(ui::Text); p.drawText(QRectF(c.x() - R, c.y() - 26, 2 * R, 18), Qt::AlignCenter, tr("Dein PC"));
    f.setPixelSize(11); f.setWeight(QFont::Normal); p.setFont(f); p.setPen(ui::Down); p.drawText(QRectF(c.x() - R, c.y() - 5, 2 * R, 15), Qt::AlignCenter, ui::size(m_down) + "/s"); p.setPen(ui::Up); p.drawText(QRectF(c.x() - R, c.y() + 11, 2 * R, 15), Qt::AlignCenter, ui::size(m_up) + "/s");
}
