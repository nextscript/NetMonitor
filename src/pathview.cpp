#include "pathview.h"
#include "keep.h"
#include "models.h"
#include <QtWidgets>

using namespace cpath;
static const QColor kVpn{"#5aa9ff"}, kProxy{"#b18cff"}, kGrey{"#5b6f7b"};
static QColor alpha(QColor c, double a) { c.setAlphaF(float(std::clamp(a, 0., 1.))); return c; }
static QLabel *text(const QString &t, const char *name = "", bool wrap = false) { auto *l = new QLabel(t); l->setObjectName(name); l->setWordWrap(wrap); return l; }
static QString ms(double v) { return v < 0 ? QString("–") : QLocale().toString(v, 'f', v < 10 ? 1 : 0) + " ms"; }
static QString span(qint64 t) { const qint64 s = t / 1000; return s < 60 ? QObject::tr("%1 s").arg(s) : s < 3600 ? QObject::tr("%1 min").arg(s / 60) : QObject::tr("%1 h %2 min").arg(s / 3600).arg(s / 60 % 60); }
static QString clockText(qint64 t) { return QLocale().toString(QDateTime::fromMSecsSinceEpoch(t), "HH:mm:ss"); }

// ---- Auswahl
FlowChooser::FlowChooser(const std::vector<FlowPtr> &flows, QWidget *parent) : QDialog(parent)
{
    setAttribute(Qt::WA_DeleteOnClose); setWindowTitle(tr("Verbindung auswählen")); resize(760, 380); auto *l = new QVBoxLayout(this); l->setContentsMargins(18, 16, 18, 16); l->setSpacing(10); l->addWidget(text(tr("Hier stecken %1 Verbindungen. Welche ist gemeint?").arg(flows.size()), "big", true));
    const QStringList head{tr("Lokale IP"), tr("Lokaler Port"), tr("Gegenstelle"), tr("Zielport"), tr("Protokoll"), tr("PID")}; m_list = new QTableWidget(int(flows.size()), int(head.size())); m_list->setHorizontalHeaderLabels(head); m_list->verticalHeader()->hide(); m_list->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter); m_list->setShowGrid(false); m_list->setSelectionBehavior(QAbstractItemView::SelectRows); m_list->setSelectionMode(QAbstractItemView::SingleSelection); m_list->setEditTriggers(QAbstractItemView::NoEditTriggers); m_list->setAlternatingRowColors(true); m_list->setWordWrap(false);
    auto v = flows; std::sort(v.begin(), v.end(), [](const FlowPtr &a, const FlowPtr &b) { return std::tuple(a->hostLabel(), a->key.rip.str(), a->key.proto, a->key.lport) < std::tuple(b->hostLabel(), b->key.rip.str(), b->key.proto, b->key.lport); });
    for (int i = 0; i < int(v.size()); ++i) { const Flow &f = *v[size_t(i)]; const QString ip = f.key.rip.str(); int c = 0; for (const QString &t : {f.key.lip.str(), f.key.lport ? QString::number(f.key.lport) : QString("–"), f.host.isEmpty() ? ip : f.host + " (" + ip + ")", f.key.rport ? QString::number(f.key.rport) : QString("–"), protoName(f.key.proto), f.hasPid ? QString::number(f.proc.pid) : tr("Unbekannt")}) { auto *x = new QTableWidgetItem(t); x->setToolTip(t); x->setData(Qt::UserRole, f.id); m_list->setItem(i, c++, x); } }
    m_list->resizeColumnsToContents(); for (int c = 0; c < head.size(); ++c) m_list->setColumnWidth(c, std::min(210, m_list->columnWidth(c) + 14)); m_list->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch); m_list->selectRow(0); l->addWidget(m_list, 1);
    auto *h = new QHBoxLayout; h->addStretch(); auto *no = new QPushButton(tr("Abbrechen")), *ok = new QPushButton(tr("Auswählen")); ok->setObjectName("primary"); ok->setDefault(true); h->addWidget(no); h->addWidget(ok); l->addLayout(h); connect(no, &QPushButton::clicked, this, &QDialog::reject); connect(ok, &QPushButton::clicked, this, &FlowChooser::take); connect(m_list, &QTableWidget::cellDoubleClicked, this, &FlowChooser::take);
}
void FlowChooser::take() { const auto *i = m_list->item(m_list->currentRow(), 0); if (!i) return; const quint64 id = i->data(Qt::UserRole).toULongLong(); accept(); emit picked(id); }

// ---- Kette
PathChain::PathChain() { setMouseTracking(true); setFocusPolicy(Qt::StrongFocus); setMinimumWidth(260); setAccessibleName(tr("Verbindungspfad")); }
void PathChain::layoutRows()
{
    m_y.clear(); double y = 6; const double h = narrow() ? 66 : 54; for (const auto &r : m_rows) { if (!r.head.isEmpty()) y += 28; m_y.push_back(y); y += h; } setMinimumHeight(int(y) + 6); update();
}
void PathChain::show(std::vector<Row> rows)
{
    const auto same = [](const Node &a, const Node &b) { return a.kind == b.kind && a.ttl == b.ttl; }; const bool keep = m_sel < int(m_rows.size()); const Node was = keep ? m_rows[size_t(m_sel)].node : Node{}; const bool last = m_rows.empty(); m_rows = std::move(rows); m_seen.resize(m_rows.size(), 0); int next = last ? 0 : std::min(m_sel, int(m_rows.size()) - 1);
    if (keep) for (int i = 0; i < int(m_rows.size()); ++i) if (same(m_rows[size_t(i)].node, was) || (was.kind == Node::Target && m_rows[size_t(i)].node.kind == Node::Target)) { next = i; break; } m_sel = std::max(0, next); layoutRows();
}
void PathChain::select(int i) { if (i < 0 || i >= int(m_rows.size())) return; m_sel = i; update(); emit picked(i); }
int PathChain::at(const QPointF &p) const { for (size_t i = 0; i < m_y.size(); ++i) if (p.y() >= m_y[i] && p.y() < m_y[i] + (narrow() ? 66 : 54)) return int(i); return -1; }
void PathChain::mousePressEvent(QMouseEvent *e) { if (e->button() == Qt::LeftButton) select(at(e->position())); }
void PathChain::mouseMoveEvent(QMouseEvent *e) { m_hover = at(e->position()); setCursor(m_hover >= 0 ? Qt::PointingHandCursor : Qt::ArrowCursor); }
void PathChain::keyPressEvent(QKeyEvent *e) { if (e->key() == Qt::Key_Down) select(m_sel + 1); else if (e->key() == Qt::Key_Up) select(m_sel - 1); else AnimView::keyPressEvent(e); }
void PathChain::step(double dt) { for (size_t i = 0; i < m_seen.size(); ++i) m_seen[i] += (1 - m_seen[i]) * ease(dt, 7); m_flow = std::fmod(m_flow + dt * .55, 1.); }
void PathChain::paintEvent(QPaintEvent *)
{
    QPainter p(this); p.setRenderHint(QPainter::Antialiasing); const double x = 30, R = 11, h = narrow() ? 66 : 54, w = width(); const auto mid = [&](size_t i) { return m_y[i] + h / 2; }; QFont bold = font(), small = font(); bold.setWeight(QFont::DemiBold); small.setPixelSize(12);
    for (size_t i = 0; i < m_rows.size(); ++i) {
        const auto &r = m_rows[i]; const double a = m_seen[i], y = mid(i); p.setOpacity(1);
        if (!r.head.isEmpty()) { QFont f = small; f.setWeight(QFont::DemiBold); p.setFont(f); p.setPen(ui::Mute); p.drawText(QRectF(54, m_y[i] - 24, w - 60, 20), Qt::AlignLeft | Qt::AlignVCenter, QFontMetricsF(f).elidedText(r.head, Qt::ElideRight, w - 60)); }
        if (int(i) == m_sel || int(i) == m_hover) { p.setPen(int(i) == m_sel ? QPen(hasFocus() ? ui::Down : ui::Line, 1) : QPen(Qt::NoPen)); p.setBrush(int(i) == m_sel ? ui::Raise : alpha(ui::Raise, .5)); p.drawRoundedRect(QRectF(50, m_y[i] + 2, w - 56, h - 4), 9, 9); }
        if (i) { const double from = mid(i - 1) + R + 3, to = y - R - 3; p.setOpacity(a); p.setPen(QPen(r.node.dashed ? kGrey : alpha(r.color, .65), 2, r.node.dashed ? Qt::DashLine : Qt::SolidLine, Qt::RoundCap)); p.drawLine(QPointF(x, from), QPointF(x, to)); }
        p.setOpacity(a); const bool dim = r.node.grey || r.node.dashed; p.setBrush(ui::Panel); p.setPen(QPen(dim ? kGrey : r.color, 2, dim ? Qt::DashLine : Qt::SolidLine)); p.drawEllipse(QPointF(x, y), R, R); p.setPen(dim ? ui::Mute : ui::Text); QFont f = small; f.setPixelSize(11); f.setWeight(QFont::DemiBold); p.setFont(f);
        if (r.node.kind == Node::Stop || (r.node.kind == Node::Gateway && r.node.ttl) || (r.node.kind == Node::Target && r.node.ttl)) p.drawText(QRectF(x - R, y - R, 2 * R, 2 * R), Qt::AlignCenter, QString::number(r.node.ttl)); else if (r.node.kind == Node::Silent) p.drawText(QRectF(x - R, y - R, 2 * R, 2 * R), Qt::AlignCenter, "?"); else { p.setPen(Qt::NoPen); p.setBrush(dim ? kGrey : r.color); p.drawEllipse(QPointF(x, y), 4, 4); }
        // Text: rechts die Messwerte, bei wenig Platz darunter der Herkunftshinweis
        double right = 0; if (!r.right.isEmpty()) { p.setFont(bold); right = std::max(QFontMetricsF(bold).horizontalAdvance(r.right), QFontMetricsF(small).horizontalAdvance(r.rightSub)) + 16; p.setPen(dim ? ui::Mute : ui::Text); p.drawText(QRectF(w - 18 - right, m_y[i] + 8, right, 19), Qt::AlignRight | Qt::AlignVCenter, r.right); p.setFont(small); p.setPen(ui::Mute); p.drawText(QRectF(w - 18 - right, m_y[i] + 27, right, 18), Qt::AlignRight | Qt::AlignVCenter, r.rightSub); }
        const double L = 62, W = w - 18 - L - right; p.setFont(bold); p.setPen(dim ? ui::Mute : ui::Text); const double tw = std::min(W, QFontMetricsF(bold).horizontalAdvance(r.title)); p.drawText(QRectF(L, m_y[i] + 8, W, 19), Qt::AlignLeft | Qt::AlignVCenter, QFontMetricsF(bold).elidedText(r.title, Qt::ElideMiddle, W)); p.setFont(small); p.setPen(ui::Mute); p.drawText(QRectF(L, m_y[i] + 27, W, 18), Qt::AlignLeft | Qt::AlignVCenter, QFontMetricsF(small).elidedText(r.sub, Qt::ElideRight, W));
        if (narrow()) { p.setPen(alpha(ui::Mute, .8)); p.drawText(QRectF(L, m_y[i] + 44, w - 18 - L, 17), Qt::AlignLeft | Qt::AlignVCenter, QFontMetricsF(small).elidedText(r.note, Qt::ElideRight, w - 18 - L)); } else if (const double room = W - tw - 14; room > 60) { p.setPen(alpha(ui::Mute, .8)); p.drawText(QRectF(L + tw + 14, m_y[i] + 8, room, 19), Qt::AlignRight | Qt::AlignVCenter, QFontMetricsF(small).elidedText(r.note, Qt::ElideRight, room)); }
    }
    p.setOpacity(1); if (running && !m_calm && m_rows.size() > 1) { const double t = mid(0) + (mid(m_rows.size() - 1) - mid(0)) * m_flow; const double fade = std::min({1., m_flow * 8, (1 - m_flow) * 8}); p.setPen(Qt::NoPen); p.setBrush(alpha(ui::Down, .25 * fade)); p.drawEllipse(QPointF(x, t), 7, 7); p.setBrush(alpha(ui::Down, fade)); p.drawEllipse(QPointF(x, t), 3, 3); }
}

// ---- Ansicht
PathView::PathView(Engine *e, const Endpoint &p, std::function<FlowPtr(quint64)> find, QWidget *parent) : QDialog(parent), m_e(e), m_p(p), m_find(std::move(find))
{
    setAttribute(Qt::WA_DeleteOnClose); setWindowFlag(Qt::WindowMaximizeButtonHint); setWindowTitle(tr("Verbindungspfad") + ", " + p.label); resize(980, 720); setMinimumSize(400, 420); auto *l = new QVBoxLayout(this); l->setContentsMargins(18, 14, 18, 14); l->setSpacing(10);
    auto *h = new QHBoxLayout; h->setSpacing(12); auto *ic = new QLabel; ic->setPixmap(ui::badge(p.label, p.proc.path, 34, devicePixelRatioF())); h->addWidget(ic, 0, Qt::AlignTop); auto *t = new QVBoxLayout; t->setSpacing(2); t->addWidget(m_head = text({}, "h2", true)); t->addWidget(m_sub = text({}, "mute", true)); h->addLayout(t, 1); l->addLayout(h); for (auto *x : {m_head, m_sub}) { x->setTextFormat(Qt::PlainText); x->setTextInteractionFlags(Qt::TextSelectableByMouse); }
    auto *c = new QGridLayout; c->setHorizontalSpacing(8); c->setVerticalSpacing(6); for (int i = 0; i < 3; ++i) { m_chip[i] = text({}); c->addWidget(m_chip[i], 0, i); } c->setColumnStretch(3, 1); l->addLayout(c); l->addWidget(m_why = text({}, "mute", true));
    m_split = new QSplitter; m_split->setChildrenCollapsible(false); m_split->setHandleWidth(9); m_split->setStyleSheet("QSplitter::handle{background:transparent}"); const auto card = [&](QWidget *in) { auto *f = new QFrame; f->setObjectName("card"); auto *v = new QVBoxLayout(f); v->setContentsMargins(6, 6, 6, 6); auto *s = new QScrollArea; s->setWidget(in); s->setWidgetResizable(true); s->setFrameShape(QFrame::NoFrame); s->setStyleSheet("QScrollArea, QScrollArea > QWidget > QWidget { background: transparent; }"); s->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff); v->addWidget(s); m_split->addWidget(f); return f; };
    card(m_chain = new PathChain); m_detail = text({}, "", true); m_detail->setTextFormat(Qt::RichText); m_detail->setTextInteractionFlags(Qt::TextSelectableByMouse); m_detail->setAlignment(Qt::AlignTop); m_detail->setContentsMargins(10, 8, 10, 8); card(m_detail)->setMinimumWidth(230); m_split->setStretchFactor(0, 3); m_split->setStretchFactor(1, 2); m_split->setSizes({570, 370}); l->addWidget(m_split, 1);
    l->addWidget(m_status = text({}, "", true)); l->addWidget(text(tr("Die Messung zeigt den aktuellen Weg separater ICMP-Anfragen. Der Datenverkehr der Anwendung kann einen anderen Weg nehmen. Manche Router antworten nicht."), "mute", true));
    m_names = new QCheckBox(tr("Namen der Stationen per DNS abfragen")); m_names->setToolTip(tr("Fragt deinen DNS-Server nach den Namen der gemessenen Adressen.")); l->addWidget(m_names); connect(m_names, &QCheckBox::toggled, this, [this] { askNames(); rebuild(); });
    m_buttons = new QGridLayout; m_buttons->setSpacing(8); const auto btn = [&](const QString &n, auto fn) { auto *x = new QPushButton(n); x->setAutoDefault(false); connect(x, &QPushButton::clicked, this, fn); return x; };
    m_go = btn(tr("Erneut messen"), [this] { measure(true); }); m_go->setObjectName("primary"); m_stop = btn(tr("Anhalten"), [this] { halt(); }); m_copy = btn(tr("IP kopieren"), [this] { QGuiApplication::clipboard()->setText(selectedIp()); }); m_close = btn(tr("Schließen"), [this] { close(); }); arrange(false); l->addLayout(m_buttons);
    connect(m_chain, &PathChain::picked, this, [this] { fillDetail(); }); connect(&m_e->paths, &Meter::changed, this, &PathView::take); connect(&m_e->paths, &Meter::named, this, [this] { if (m_names->isChecked()) rebuild(); });
    connect(m_e, &Engine::rulesChanged, this, &PathView::refresh); connect(m_e, &Engine::fenceChanged, this, &PathView::refresh); connect(m_e, &Engine::routingChanged, this, &PathView::refresh); connect(&m_tick, &QTimer::timeout, this, &PathView::refresh); m_tick.start(1000);
    look(); if (m_v.measure == Verdict::Auto) measure(false); else rebuild(); m_chain->select(int(m_chain->rows().size()) - 1);
    keep::check(m_e, "path/names", m_names); keep::split(m_e, "path/split", m_split);
}
PathView::~PathView() { m_e->paths.close(m_viewer); }
void PathView::arrange(bool tight)
{
    m_tight = tight; int i = 0; for (auto *b : {m_go, m_stop, m_copy, m_close}) { m_buttons->removeWidget(b); if (tight) m_buttons->addWidget(b, i / 2, i % 2); else m_buttons->addWidget(b, 0, i < 3 ? i : 4); ++i; } m_buttons->setColumnStretch(0, tight); m_buttons->setColumnStretch(1, tight); m_buttons->setColumnStretch(3, !tight);
}
void PathView::resizeEvent(QResizeEvent *e)
{
    QDialog::resizeEvent(e); if (const bool tight = width() < 600; tight != m_tight) arrange(tight); const auto o = width() < 700 ? Qt::Vertical : Qt::Horizontal; if (m_split->orientation() != o) { m_split->setOrientation(o); m_split->setSizes(o == Qt::Vertical ? QList<int>{300, 170} : QList<int>{570, 370}); }
}
Order PathView::order() const { return {m_p.key.rip, m_r, QString::number(int(m_v.transport)) + '|' + (m_f.proxy.isEmpty() ? m_p.via : m_f.proxy)}; }
void PathView::look()
{
    if (const auto f = m_find(m_p.flow)) m_p = Endpoint::of(*f); else m_p.closed = true; // entfernt: der letzte Stand bleibt stehen
    m_r = m_e->paths.route(m_p.key.rip, m_p.key.lip); m_f = m_e->pathFacts(m_p); m_v = judge(m_p, m_r, m_f); if (m_have && order().key() != m_key) m_old = true;
}
void PathView::refresh() { look(); if (m_viewer && m_s.phase <= State::Running && (m_v.measure == Verdict::No || m_old)) halt(); rebuild(); }
void PathView::measure(bool fresh)
{
    look(); if (m_v.measure == Verdict::No) { rebuild(); return; } const quint64 before = m_viewer; const Order o = order(); m_viewer = m_e->paths.open(o, fresh); m_e->paths.close(before); m_key = o.key(); m_have = true; m_old = false; take(m_viewer);
}
void PathView::halt() { if (m_s.phase <= State::Running) m_s.phase = m_old ? State::Stale : State::Stopped; m_e->paths.close(m_viewer); m_viewer = 0; rebuild(); }
void PathView::take(quint64 id) { if (!id || id != m_viewer) return; const auto *s = m_e->paths.state(id); if (!s) return; m_s = *s; if (m_s.phase == State::Stale) m_old = true; askNames(); rebuild(); } // Antworten früherer Aufträge haben eine andere Nummer
void PathView::askNames() { if (!m_names->isChecked() || !m_v.names) return; for (const auto &s : stations(m_s.trace)) for (const QString &ip : s.ips()) if (scopeOf(Ip::parse(ip)) == Scope::Internet) m_e->paths.name(ip); }
GeoInfo PathView::geo(const Ip &ip) { const QString k = ip.str(); if (!m_geo.contains(k)) m_geo[k] = m_e->geoOf(ip); return m_geo[k]; }
QString PathView::selectedIp() const
{
    const int i = m_chain->selected(); const auto &l = m_chain->rows(); if (i >= 0 && i < int(l.size())) { const auto &n = l[size_t(i)].node; if (!n.ip.isNull()) return n.ip.str(); } return m_p.key.rip.str();
}
void PathView::rebuild()
{
    const bool proxied = m_v.transport == Transport::Proxy, ended = m_p.closed, near_ = nearby(m_p.key.rip, m_r); const QString port = m_p.key.rport ? QString::number(m_p.key.rport) : QString("–");
    m_head->setText(tr("%1 mit %2").arg(m_p.label, m_p.host.isEmpty() ? m_p.key.rip.str() : m_p.host)); m_sub->setText(QStringList{m_p.hasPid ? tr("PID %1").arg(m_p.proc.pid) : tr("PID unbekannt"), (proxied ? tr("Proxy %1") : tr("Gegenstelle %1")).arg(m_p.key.rip.str()), m_p.family(), protoName(m_p.key.proto), tr("Port %1").arg(port)}.join("  ·  "));
    static const QColor tc[] = {ui::Up, ui::Down, kVpn, kProxy}; const QString tn[] = {"? " + tr("Unklar"), "→ " + tr("Direkt"), "◆ " + tr("VPN"), "⇄ " + tr("Proxy")}, fn[] = {"○ " + tr("Keine eigene Regel"), "✓ " + tr("Freigegeben"), "‖ " + tr("Pausiert"), "✕ " + tr("Gesperrt")}; const QColor fc[] = {ui::Mute, ui::Down, ui::Ext, ui::Ext}, main = tc[int(m_v.transport)];
    const auto chip = [&](int i, const QString &t, const QColor &c, const QString &tip) { m_chip[i]->setText(t); m_chip[i]->setToolTip(tip); m_chip[i]->setStyleSheet(QStringLiteral("QLabel{color:%1;border:1px solid %1;border-radius:11px;padding:3px 11px}").arg(c.name())); };
    chip(0, tn[int(m_v.transport)], main, m_v.why); chip(1, fn[int(m_f.fire)], fc[int(m_f.fire)], m_f.reason); chip(2, ended ? "■ " + tr("Beendet") : "● " + tr("Offen"), ended ? ui::Mute : ui::Text, tr("Zustand der beobachteten Verbindung"));
    QStringList why{m_v.why}; if (!m_f.reason.isEmpty()) why << m_f.reason + (m_f.seen ? ' ' + tr("Beobachtet um %1.").arg(clockText(m_f.seen)) : QString()); if (!m_v.hint.isEmpty()) why << m_v.hint; m_why->setText(why.join(' '));

    const auto st = stations(m_s.trace); std::vector<PathChain::Row> rows; bool measured = false; const bool busy = m_have && m_s.phase <= State::Running && m_viewer; const auto count = [&](const Station &s) { return QStringLiteral("%1/%2").arg(s.got()).arg(s.tries.size()); };
    for (const auto &n : cpath::chain(m_p, m_r, m_v, m_s.trace)) {
        PathChain::Row r; r.node = n; r.color = main; const Station *s = n.measured && n.ttl && n.ttl <= int(st.size()) ? &st[size_t(n.ttl - 1)] : nullptr; if (s) { r.right = s->got() ? ms(s->median()) : QString("–"); r.rightSub = tr("%1 Antworten").arg(count(*s)); }
        const auto who = [&](const Ip &ip) { const QString g = geoText(geo(ip), ip), name = m_names->isChecked() && m_v.names ? m_e->paths.nameOf(ip.str()) : QString(); return name.isEmpty() ? g : name + " · " + g; };
        if (n.kind == Node::App) { r.head = tr("Bekannter Abschnitt"); r.title = m_p.label; r.sub = (m_p.hasPid ? tr("PID %1").arg(m_p.proc.pid) : tr("PID unbekannt")) + " · " + protoName(m_p.key.proto); r.note = tr("Beobachtete Verbindung"); }
        else if (n.kind == Node::Local) { r.title = withPort(m_p.key.lip, m_p.key.lport); r.sub = m_r.bound ? m_r.adapter : tr("Adapter unbekannt"); r.note = m_r.bound ? tr("Beobachtet, lokal zugeordnet") : tr("Beobachtet"); }
        else if (n.kind == Node::Gateway) { r.title = tr("Nächster Hop") + "  " + n.ip.str(); r.sub = n.measured ? tr("Station %1").arg(1) + " · " + who(n.ip) : m_r.bound ? m_r.adapter : tr("Allgemeine Systemroute über %1").arg(m_r.adapter); r.note = !m_r.bound ? tr("Systemroute") : n.measured ? tr("Windows-Route und Messung") : tr("Aktuelle Windows-Route"); measured |= n.measured; }
        else if (n.kind == Node::Stop) { const auto ips = s->ips(); r.title = tr("Station %1").arg(n.ttl) + "  " + ips.join(tr(" oder ")); r.sub = s->got() ? who(n.ip) : tr("Meldet das Ziel als nicht erreichbar"); r.note = tr("Messung"); }
        else if (n.kind == Node::Silent) { const bool rest = n.dashed; r.title = rest ? tr("Ab Station %1 keine Antwort").arg(n.ttl) : tr("Station %1").arg(n.ttl) + "  " + tr("Keine Antwort"); r.sub = s && s->error() ? tr("Lokaler Fehler %1 beim Senden").arg(s->error()) : tr("Sagt nichts über einen Ausfall oder Paketverlust"); r.note = tr("Messung"); }
        else if (n.kind == Node::Target) { r.title = (proxied ? tr("Proxy") : tr("Gegenstelle")) + "  " + withPort(n.ip, m_p.key.rport); r.sub = n.confirmed ? who(n.ip) : near_ && m_r.onLink ? tr("Im lokalen Netz") : n.measured ? busy ? tr("Noch keine Antwort des Ziels") : tr("Ziel durch Messung nicht bestätigt") : tr("Nicht gemessen") + " · " + who(n.ip); r.note = n.confirmed ? tr("Beobachtet und durch Messung bestätigt") : tr("Ziel aus der Verbindung bekannt"); }
        else { r.title = tr("Ursprüngliches Ziel") + "  " + (m_p.host.isEmpty() ? tr("Unbekannt") : m_p.host); r.sub = tr("Der Weg hinter dem Proxy ist unbekannt"); r.note = tr("Nicht gemessen"); }
        if (!measured && n.measured && n.kind != Node::Target) { r.head = m_p.back() ? tr("Rückweg zur Gegenstelle, gemessene Zwischenstationen") : tr("Gemessene Zwischenstationen"); measured = true; } else if (n.kind == Node::Target && m_p.back() && !measured) r.head = tr("Rückweg zur Gegenstelle");
        if (n.kind == Node::Gateway && n.measured) r.head = m_p.back() ? tr("Rückweg zur Gegenstelle, gemessene Zwischenstationen") : tr("Gemessene Zwischenstationen"); rows.push_back(std::move(r));
    }
    m_chain->running = busy && !m_s.hold; m_chain->show(std::move(rows));

    QString s; const QString when = m_s.at ? tr("Gemessen um %1, vor %2.").arg(clockText(m_s.at), span(std::max<qint64>(0, m_e->paths.clock() - m_s.at))) : QString();
    if (!m_have) s = m_v.measure == Verdict::Ask ? tr("Noch nicht gemessen.") : tr("Nur bekannte Angaben, keine Messung."); else if (m_old) s = tr("Veraltet: Route oder Umleitung hat sich seit der Messung geändert.") + ' ' + when; else if (busy) s = m_s.hold ? tr("Wartet, weil gerade eine Diagnose oder ein Test läuft.") : m_s.phase == State::Waiting ? tr("Wartet auf andere Messungen.") : tr("Messung läuft, Runde %1 von %2").arg(std::min(m_s.trace.rounds + 1, m_e->paths.rounds)).arg(m_e->paths.rounds);
    else if (m_s.phase == State::Failed) s = tr("Windows konnte die Anfragen nicht senden, Fehler %1.").arg(m_s.error); else if (m_s.phase == State::Stopped) s = tr("Messung angehalten.") + (m_s.trace.rounds ? ' ' + when : QString()); else s = (m_s.cached ? tr("Aus dem Zwischenspeicher.") + ' ' : QString()) + when + (m_s.trace.reached ? QString() : ' ' + tr("Ziel durch Messung nicht bestätigt."));
    m_status->setText(s); const bool can = m_v.measure != Verdict::No; m_go->setText(m_have ? tr("Erneut messen") : proxied ? tr("Weg zum Proxy messen") : tr("Jetzt messen")); m_go->setEnabled(can && !busy); m_go->setToolTip(can ? QString() : m_v.hint); m_stop->setEnabled(busy); m_names->setEnabled(m_v.names); if (!m_v.names && m_names->isChecked()) m_names->setChecked(false); fillDetail();
}
void PathView::fillDetail()
{
    const int i = m_chain->selected(); const auto &l = m_chain->rows(); if (i < 0 || i >= int(l.size()) || m_detail->hasSelectedText()) return; const auto &n = l[size_t(i)].node; const auto st = stations(m_s.trace); const Station *s = n.measured && n.ttl && n.ttl <= int(st.size()) ? &st[size_t(n.ttl - 1)] : nullptr;
    QString h = "<p style='font-size:15px;font-weight:600'>" + l[size_t(i)].title.toHtmlEscaped() + "</p><table cellspacing='0' cellpadding='3'>"; const auto row = [&](const QString &k, const QString &v) { if (!v.isEmpty()) h += "<tr><td style='color:#8ba0ad;padding-right:10px'>" + k.toHtmlEscaped() + "</td><td>" + v.toHtmlEscaped() + "</td></tr>"; }; const auto note = [&](const QString &t) { h += "</table><p style='color:#8ba0ad'>" + t.toHtmlEscaped() + "</p><table cellspacing='0' cellpadding='3'>"; };
    const auto place = [&](const Ip &ip) { const auto g = geo(ip); if (scopeOf(ip) != Scope::Internet) { row(tr("Netz"), tr("Lokales Netz")); return; } const QString none = tr("Nicht verfügbar"); row(tr("Betreiber"), g.org.isEmpty() ? none : g.org); row(tr("ASN"), g.asn ? "AS" + QString::number(g.asn) : none); row(tr("Land"), g.country.isEmpty() ? none : g.country); if (!g.city.isEmpty()) row(tr("Ort (ungefähr)"), g.city); };
    const auto answers = [&](const Station &x) {
        row(tr("Antworten"), tr("%1 von %2 Anfragen").arg(x.got()).arg(x.tries.size())); if (x.got()) row(tr("Median"), ms(x.median())); const bool many = x.ips().size() > 1; for (const auto &t : x.tries) row(tr("Runde %1").arg(t.round), t.r.ms >= 0 ? ms(t.r.ms) + (many ? "  " + t.r.ip : QString()) : t.r.state == diag::Reply::Unreachable ? tr("%1 meldet: nicht erreichbar").arg(t.r.ip) : t.r.state == diag::Reply::Failed ? tr("Lokaler Fehler %1").arg(t.r.code) : tr("Keine Antwort"));
        note(tr("Zeiten gelten für Hin- und Rückweg zwischen diesem PC und der Station. Sie lassen sich nicht addieren.") + (many ? ' ' + tr("Mehrere Adressen sind Alternativen an derselben Stelle, je nach Runde.") : QString())); };
    const auto station = [&](const Station &x) { for (const QString &ip : x.ips()) { row(tr("IP"), ip); if (m_names->isChecked() && m_v.names) { const QString q = m_e->paths.nameOf(ip); row(tr("Name"), q.isEmpty() ? tr("Kein Name bekannt") : q); } place(Ip::parse(ip)); } answers(x); };
    if (n.kind == Node::App) { row(tr("Programm"), m_p.proc.path); row(tr("PID"), m_p.hasPid ? QString::number(m_p.proc.pid) : tr("Unbekannt")); row(tr("Dienst"), m_p.service); row(tr("Aufbau"), m_p.origin == Origin::In ? tr("Von außen zum PC") : m_p.origin == Origin::Out ? tr("Vom PC nach außen") : tr("Unbekannt")); row(tr("Zustand"), m_p.closed ? tr("Beendet") : tr("Offen")); row(tr("Beobachtet seit"), clockText(m_p.first)); row(tr("Laufzeit"), span(m_p.age(QDateTime::currentMSecsSinceEpoch()))); row(tr("Rein"), ui::size(double(m_p.down))); row(tr("Raus"), ui::size(double(m_p.up))); }
    else if (n.kind == Node::Local) { row(tr("IP"), m_p.key.lip.str()); if (m_p.key.lport) row(tr("Port"), QString::number(m_p.key.lport)); row(tr("Adapter"), m_r.bound ? m_r.adapter : m_r.ambiguous ? tr("Mehrere möglich") : tr("Unbekannt")); if (m_r.bound) row(tr("Gerät"), m_r.desc); }
    else if (n.kind == Node::Gateway) {
        row(tr("Nächster Hop"), n.ip.str()); row(tr("Quelladresse"), m_r.source.str()); row(tr("Adapter"), m_r.adapter); if (s) answers(*s);
        const auto &w = m_e->home.addresses(); if (m_v.transport == Transport::Direct && !n.ip.v6 && !w.empty() && !w.back().ip.isEmpty() && m_e->home.addressSure() && m_e->home.gateway() == n.ip.str()) { row(tr("WAN-Adresse des Routers"), w.back().ip); row(tr("Quelle"), tr("%1, seit %2").arg(w.back().source, QLocale().toString(QDateTime::fromMSecsSinceEpoch(w.back().at), QLocale::ShortFormat))); note(tr("Keine weitere Station. Sie belegt nicht, mit welcher Adresse genau diese Verbindung hinausgeht.")); }
        if (!m_r.bound) note(tr("Allgemeine Systemroute. Ob diese Verbindung sie nutzt, ist nicht belegt.")); else note(tr("Die Route gilt für neue Pakete. Eine ältere Verbindung kann anders begonnen haben.")); }
    else if (n.kind == Node::Stop && s) station(*s); else if (n.kind == Node::Silent) { if (s) answers(*s); else row(tr("Antworten"), tr("Keine in %1 Runden").arg(m_s.trace.rounds)); note(tr("Viele Router antworten absichtlich nicht. Das ist kein Hinweis auf eine Störung.")); }
    else if (n.kind == Node::Target) { row(tr("IP"), n.ip.str()); if (m_p.key.rport) row(tr("Port"), QString::number(m_p.key.rport)); if (m_v.transport != Transport::Proxy) row(tr("Beobachteter Name"), m_p.host); place(n.ip); if (s) answers(*s); else if (n.measured) note(tr("Das Ziel hat auf ICMP nicht geantwortet. Die Verbindung selbst kann trotzdem einwandfrei laufen.")); if (m_p.back()) note(tr("Diese Verbindung kam von außen. Vom PC aus lässt sich nur der Rückweg zur Gegenstelle messen.")); }
    else { row(tr("Name"), m_p.host.isEmpty() ? tr("Unbekannt") : m_p.host); row(tr("Umgeleitet"), tr("über %1").arg(m_f.proxy.isEmpty() ? m_p.via : m_f.proxy)); note(tr("Dieses Ziel wird weder aufgelöst noch angefragt, damit die Umleitung geschützt bleibt.")); }
    m_detail->setText(h + "</table>");
}
