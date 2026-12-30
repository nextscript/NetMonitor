#include "dnsviews.h"
#include "dnsui.h"
#define NOMINMAX
#include <QCollator>
#include <windows.h>
using namespace dnsui;

QString dnsui::when(double t, bool seconds) { if (t <= 0) return "–"; const auto d = QDateTime::fromMSecsSinceEpoch(qint64(t)); const QString h = d.toString(seconds ? "HH:mm:ss" : "HH:mm"); return d.date() == QDate::currentDate() ? h : QLocale().toString(d.date(), QLocale::ShortFormat) + " " + h; }
QString dnsui::protocol(const QString &p) { static const QHash<QString, QString> m{{"https", "DoH"}, {"h3", "DoH (HTTP/3)"}, {"tls", "DoT"}, {"quic", "DoQ"}, {"sdns", "DNSCrypt"}, {"dnscrypt", "DNSCrypt"}, {"udp", "DNS"}, {"tcp", "DNS (TCP)"}}; return p == "dhcp" ? QObject::tr("DNS (Router)") : m.value(p, p); }
QString dnsui::category(const QString &c) { return c == "ads" ? QObject::tr("Werbung") : c == "tracking" ? QObject::tr("Tracking") : c == "telemetry" ? QObject::tr("Telemetrie") : c == "malware" ? QObject::tr("Malware") : c == "other" ? QObject::tr("Sonstige") : QString(); }
QString dnsui::result(const QString &r) { return r == "blocked" ? QObject::tr("Blockiert") : r == "cache" ? QObject::tr("Aus dem Cache") : r == "stale" ? QObject::tr("Alter Stand") : r == "rewrite" ? QObject::tr("Eigene Antwort") : r == "local" ? QObject::tr("Heimnetz") : r == "timeout" ? QObject::tr("Keine Antwort") : r == "failure" ? QObject::tr("Fehler") : QObject::tr("Zugelassen"); }
QString dnsui::policy(const QString &p) { return p == "security" ? QObject::tr("Bedrohungsschutz") : p == "ads" ? QObject::tr("Werbung") : p == "family" ? QObject::tr("Familie") : QObject::tr("Ungefiltert"); }
QString dnsui::health(const QString &s) { return s == "ok" ? QObject::tr("Erreichbar") : s == "down" ? QObject::tr("Antwortet nicht") : s == "limited" ? QObject::tr("Eingeschränkt") : s == "security" ? QObject::tr("Sicherheitsfehler") : s == "stale" ? QObject::tr("Veraltet") : s == "waiting" ? QObject::tr("Wartet auf Netzwerk") : s == "checking" ? QObject::tr("Wird geprüft") : s == "invalid" ? QObject::tr("Konfiguration fehlerhaft") : s == "disabled" ? QObject::tr("Deaktiviert") : s == "unused" ? QObject::tr("Nicht ausgewählt") : QObject::tr("Noch nicht geprüft"); }
QString dnsui::reason(const QString &reason) { return reason == "timeout" ? QObject::tr("Zeitüberschreitung") : reason == "certificate" ? QObject::tr("Sicherheitsfehler") : reason == "refused" ? QObject::tr("Verbindung abgelehnt") : reason == "wrong-answer" ? QObject::tr("Antwort passt nicht zur Frage") : reason == "dns-error" ? QObject::tr("DNS-Fehler") : reason == "ipv6" ? QObject::tr("Nur über IPv6 erreichbar, dein Netz hat kein IPv6. Trage eine IPv4-Adresse des Servers ein.") : reason == "transport" ? QObject::tr("Netzwerkfehler") : QObject::tr("Konfiguration fehlerhaft"); }
QString dnsui::resolverDetail(const QJsonObject &row)
{
    QStringList lines; const QString state = row["state"].toString(); lines << health(state);
    if (row["checking"].toBool() && state != "checking") lines << health("checking");
    const double rtt = row["lastRttMs"].toDouble(); if (rtt > 0) lines << ms(rtt);
    const qint64 now = QDateTime::currentMSecsSinceEpoch(), success = qint64(row["lastSuccessAt"].toDouble());
    if (success > 0) lines << QObject::tr("Letzter Erfolg: %1").arg(QObject::tr("vor %1 s").arg(std::max<qint64>(0, (now - success) / 1000)));
    const QString source = row["source"].toString();
    if (!source.isEmpty()) lines << QObject::tr("Prüfquelle: %1").arg(source == "request" ? QObject::tr("Produktive Anfrage") : source == "adaptive" ? QObject::tr("Hintergrundprüfung") : source == "check" ? QObject::tr("Direkte Prüfung") : source == "benchmark" ? QObject::tr("Tempo messen") : QObject::tr("Unbekannt"));
    const QString reason = row["reasonCode"].toString();
    if (!reason.isEmpty()) lines << dnsui::reason(reason);
    if (const qint64 next = qint64(row["nextCheckAt"].toDouble()); next > 0 && state != "disabled" && state != "unused") lines << QObject::tr("Nächste Prüfung: %1").arg(when(next, true));
    return lines.join('\n');
}
QColor dnsui::resultColor(const QString &r) { return r == "blocked" ? Coral : r == "timeout" || r == "failure" || r == "stale" ? ui::Up : ui::Down; }
QColor dnsui::healthColor(const QString &s) { return s == "ok" ? ui::Down : s == "down" || s == "invalid" || s == "security" ? Coral : s == "limited" || s == "stale" ? ui::Up : ui::Mute; }
QString dnsui::listName(const DnsLink *l, const QString &id) { for (const auto &x : l->config["lists"].toArray()) if (x.toObject()["id"] == id) return x.toObject()["name"].toString(); return id; }
QString dnsui::id() { return "u" + QString::number(QRandomGenerator::global()->generate64(), 36); }

// ---- Bewegung
bool dnsui::calm() { BOOL on = TRUE; SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &on, 0); return !on; }
void dnsui::roll(QLabel *l, double to, std::function<QString(double)> show)
{
    auto *a = l->findChild<QVariantAnimation *>("roll", Qt::FindDirectChildrenOnly); if (a && a->state() == QAbstractAnimation::Running && a->endValue().toDouble() == to) return; const bool fresh = l->text() == "–"; const double from = a && !fresh ? a->currentValue().toDouble() : 0; if (a) { a->stop(); delete a; }
    a = new QVariantAnimation(l); a->setObjectName("roll"); a->setStartValue(from); a->setEndValue(to); a->setEasingCurve(QEasingCurve::OutCubic); if (from == to || !l->isVisible() || calm()) { a->setDuration(0); a->setCurrentTime(0); put(l, show(to)); return; } a->setDuration(fresh ? 900 : 600); QObject::connect(a, &QVariantAnimation::valueChanged, l, [=](const QVariant &v) { put(l, show(v.toDouble())); }); QObject::connect(a, &QVariantAnimation::finished, l, [=] { put(l, show(to)); }); a->start();
}

// ---- Tabelle
class DnsCell : public QStyledItemDelegate { // ohne den gepunkteten Rahmen um einzelne Zellen
public:
    using QStyledItemDelegate::QStyledItemDelegate; void paint(QPainter *p, const QStyleOptionViewItem &o, const QModelIndex &i) const override { auto x = o; x.state &= ~QStyle::State_HasFocus; if (const QColor c = static_cast<const Table *>(parent())->glowing(i.siblingAtColumn(0).data(Qt::UserRole).toString()); c.isValid()) p->fillRect(o.rect, c); QStyledItemDelegate::paint(p, x, i); }
};
namespace { struct Word : QTableWidgetItem { // sortiert nach dem Alphabet, Groß- und Kleinschreibung egal
    bool operator<(const QTableWidgetItem &o) const override { static const QCollator c = [] { QCollator x; x.setCaseSensitivity(Qt::CaseInsensitive); x.setNumericMode(true); return x; }(); return c.compare(text(), o.text()) < 0; } }; }
Table::Table(const QStringList &head, int stretch, const QString &hint, int row) : QTableWidget(0, int(head.size())), m_hint(hint), m_stretch(stretch)
{
    m_fade.setInterval(40); connect(&m_fade, &QTimer::timeout, this, [this] { const qint64 now = QDateTime::currentMSecsSinceEpoch(); m_glow.removeIf([now](const auto &i) { return now - i.value().first > 1400; }); if (m_glow.isEmpty() || !isVisible()) { m_glow.clear(); m_fade.stop(); } viewport()->update(); }); setItemDelegate(new DnsCell(this)); setHorizontalHeaderLabels(head); for (int i = 0; i < head.size(); ++i) horizontalHeaderItem(i)->setTextAlignment(Qt::AlignLeft | Qt::AlignVCenter); verticalHeader()->hide(); verticalHeader()->setDefaultSectionSize(row); setShowGrid(false); setWordWrap(false); setTabKeyNavigation(false); setSelectionBehavior(SelectRows); setSelectionMode(SingleSelection); setEditTriggers(NoEditTriggers); setHorizontalScrollMode(ScrollPerPixel); setContextMenuPolicy(Qt::CustomContextMenu); horizontalHeader()->setHighlightSections(false); horizontalHeader()->setMinimumSectionSize(60); horizontalHeader()->setSectionResizeMode(stretch, QHeaderView::Stretch);
    setStyleSheet("QTableWidget{background:transparent}QTableWidget::item{border-bottom:1px solid #1a2832;padding:0 8px}QTableWidget::item:selected{background:#1f3640}QHeaderView,QHeaderView::section{background:#101920}");
}
void Table::glow(const QString &k, const QColor &c) { if (calm()) return; m_glow[k] = {QDateTime::currentMSecsSinceEpoch(), c}; m_fade.start(); }
QColor Table::glowing(const QString &k) const { const auto i = m_glow.find(k); if (i == m_glow.end()) return {}; QColor c = i->second; const double t = std::clamp(double(QDateTime::currentMSecsSinceEpoch() - i->first) / 1400, 0., 1.); c.setAlphaF(float(.28 * (1 - t) * (1 - t))); return c; }
void Table::widths(std::initializer_list<int> w) { m_want = w; int i = 0; for (int x : w) { if (x) setColumnWidth(i, x); ++i; } }
void Table::resizeEvent(QResizeEvent *e) // wird es eng, geben die festen Spalten Platz an die dehnbare ab, aber nie weniger als ihre Überschrift braucht
{
    if (e->oldSize().width() != e->size().width() && !m_want.isEmpty()) { int all = 0; for (int x : m_want) all += x; const double f = std::clamp(double(viewport()->width() - 220) / std::max(1, all), 0., 1.); for (int i = 0; i < m_want.size(); ++i) if (i != m_stretch && m_want[i]) setColumnWidth(i, std::max(std::min(m_want[i], horizontalHeader()->sectionSizeHint(i)), int(m_want[i] * f))); } QTableWidget::resizeEvent(e);
}
void Table::paintEvent(QPaintEvent *e) { QTableWidget::paintEvent(e); if (rowCount() || m_hint.isEmpty()) return; QPainter p(viewport()); p.setPen(ui::Mute); p.drawText(viewport()->rect().adjusted(20, 4, -20, -4), Qt::AlignCenter | Qt::TextWordWrap, m_hint); }
void Table::begin(int rows) { m_key = picked(); m_sort = isSortingEnabled(); if (m_sort) setSortingEnabled(false); if (rowCount() != rows) setRowCount(rows); }
void Table::end() { if (m_sort) setSortingEnabled(true); if (selectionMode() != SingleSelection) return; int at = -1; if (!m_key.isEmpty()) for (int r = 0; r < rowCount(); ++r) if (item(r, 0) && item(r, 0)->data(Qt::UserRole).toString() == m_key) at = r; if (at != currentRow()) { const QSignalBlocker b(this); if (at < 0) { clearSelection(); setCurrentItem(nullptr); } else { const int v = verticalScrollBar()->value(); setCurrentCell(at, 0); verticalScrollBar()->setValue(v); } } }
QString Table::picked() const { const int r = currentRow(); return r < 0 || !item(r, 0) || !item(r, 0)->isSelected() ? QString() : item(r, 0)->data(Qt::UserRole).toString(); }
QStringList Table::allPicked() const { QStringList l; for (const auto &i : selectionModel()->selectedRows()) l << item(i.row(), 0)->data(Qt::UserRole).toString(); return l; }
QTableWidgetItem *Table::cell(int r, int c, const QString &t, const QString &tip) { auto *i = item(r, c); if (!i) setItem(r, c, i = new Word); if (i->text() != t) i->setText(t); const QString x = tip.isEmpty() ? t : tip; if (i->toolTip() != x) i->setToolTip(x); return i; }
void Table::cell(int r, int c, double v, const QString &t) { auto *i = dynamic_cast<Num *>(item(r, c)); if (!i) setItem(r, c, i = new Num); i->v = v; if (i->text() != t) i->setText(t); }
void Table::key(int r, const QString &id) { if (!item(r, 0)) setItem(r, 0, new Word); item(r, 0)->setData(Qt::UserRole, id); }

// ---- Symbole
void Sign::draw(QPainter &p, Kind k, const QRectF &r, const QColor &c)
{
    p.save(); p.setRenderHint(QPainter::Antialiasing); p.translate(r.topLeft()); p.scale(r.width() / 24, r.height() / 24); p.setPen(QPen(c, 1.6, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin)); p.setBrush(Qt::NoBrush); const auto line = [&](double a, double b, double x, double y) { p.drawLine(QPointF(a, b), QPointF(x, y)); };
    switch (k) {
    case Database: p.drawEllipse(QRectF(4, 3, 16, 5)); line(4, 5.5, 4, 18.5); line(20, 5.5, 20, 18.5); for (double y : {8.3, 12.6, 16.}) p.drawArc(QRectF(4, y, 16, 5), 180 * 16, 180 * 16); break;
    case Block: p.drawEllipse(QRectF(3, 3, 18, 18)); line(5.8, 5.8, 18.2, 18.2); break;
    case List: for (double y : {6., 12., 18.}) { line(9, y, 21, y); p.drawPoint(QPointF(4, y)); line(3.6, y, 4.4, y); } break;
    case Clock: p.drawEllipse(QRectF(3, 3, 18, 18)); line(12, 7, 12, 12); line(12, 12, 15.5, 14); break;
    case Globe: p.drawEllipse(QRectF(3, 3, 18, 18)); p.drawEllipse(QRectF(8, 3, 8, 18)); line(3.4, 9.5, 20.6, 9.5); line(3.4, 14.5, 20.6, 14.5); break;
    case Swap: line(4, 8, 19, 8); line(15.5, 4.5, 19, 8); line(15.5, 11.5, 19, 8); line(20, 16, 5, 16); line(8.5, 12.5, 5, 16); line(8.5, 19.5, 5, 16); break;
    case Dot: p.setPen(Qt::NoPen); p.setBrush(c); p.drawEllipse(QRectF(6, 6, 12, 12)); break;
    case Check: line(5, 12.5, 10, 17.5); line(10, 17.5, 19.5, 7); break;
    case Shield: { QPainterPath s(QPointF(12, 2.5)); s.lineTo(20, 5.5); s.lineTo(20, 11.5); s.cubicTo(20, 16.5, 16.5, 20, 12, 21.8); s.cubicTo(7.5, 20, 4, 16.5, 4, 11.5); s.lineTo(4, 5.5); s.closeSubpath(); p.drawPath(s); line(8.2, 11.8, 11, 14.6); line(11, 14.6, 16, 9); break; } }
    p.restore();
}
void Sign::pulse(bool on) { m_pulse = on; if (!on || calm() || !isVisible()) { if (m_timer.isActive()) { m_timer.stop(); update(); } return; } if (!m_timer.isActive()) { m_clock.restart(); m_timer.start(50); } }
void Sign::paintEvent(QPaintEvent *)
{
    QPainter p(this); const double room = m_kind == Shield && width() > 40 ? .14 : 0; const QRectF r = QRectF(rect()).adjusted(width() * room, height() * room, -width() * room, -height() * room); // Platz für den Ring um das Schild
    if (m_timer.isActive()) { const double t = std::fmod(double(m_clock.elapsed()) / 2600, 1.), s = 1 + t * (m_kind == Shield ? .38 : 1); QColor c = m_color; c.setAlphaF(float(.5 * (1 - t) * (1 - t))); if (m_kind == Shield) { p.setRenderHint(QPainter::Antialiasing); p.translate(rect().center() + QPointF(.5, .5)); p.scale(s, s); p.translate(-r.center()); QPainterPath o; const double u = r.width() / 24; const auto q = [&](double x, double y) { return r.topLeft() + QPointF(x, y) * u; }; o.moveTo(q(12, 2.5)); o.lineTo(q(20, 5.5)); o.lineTo(q(20, 11.5)); o.cubicTo(q(20, 16.5), q(16.5, 20), q(12, 21.8)); o.cubicTo(q(7.5, 20), q(4, 16.5), q(4, 11.5)); o.lineTo(q(4, 5.5)); o.closeSubpath(); p.setPen(Qt::NoPen); p.setBrush(c); p.drawPath(o); p.resetTransform(); } else { const QRectF b = r.adjusted(r.width() * (.5 - .25 * s), r.height() * (.5 - .25 * s), -r.width() * (.5 - .25 * s), -r.height() * (.5 - .25 * s)); p.setRenderHint(QPainter::Antialiasing); p.setPen(Qt::NoPen); p.setBrush(c); p.drawEllipse(b); } }
    draw(p, m_kind, r, m_color);
}
QIcon Sign::icon(Kind k, const QColor &c) { static QHash<QString, QIcon> all; auto &i = all[QString::number(k) + c.name()]; if (i.isNull()) { QPixmap m(48, 48); m.fill(Qt::transparent); QPainter p(&m); draw(p, k, QRectF(0, 0, 48, 48), c); p.end(); i.addPixmap(m); i.addPixmap(m, QIcon::Selected); } return i; }

// ---- Verlauf
DnsChart::DnsChart()
{
    setMinimumHeight(150); setMouseTracking(true); setFocusPolicy(Qt::StrongFocus); m_anim.setStartValue(0.); m_anim.setEndValue(1.); m_anim.setEasingCurve(QEasingCurve::OutCubic); connect(&m_anim, &QVariantAnimation::valueChanged, this, [this](const QVariant &v) { const double t = v.toDouble(); for (size_t i = 0; i < m_v.size() && i < m_old.size(); ++i) m_now[i] = {m_old[i].first + (m_v[i].first - m_old[i].first) * t, m_old[i].second + (m_v[i].second - m_old[i].second) * t}; update(); });
}
void DnsChart::set(const QJsonObject &s) { const auto before = m_v; const qint64 step = m_step, from = m_from; m_v.clear(); for (const auto &x : s["points"].toArray()) { const auto a = x.toArray(); m_v.emplace_back(a[0].toDouble(), a[1].toDouble()); } m_from = qint64(s["from"].toDouble()); m_step = std::max<qint64>(1, qint64(s["step"].toDouble())); if (m_hover >= int(m_v.size())) m_hover = -1;
    if (m_v == before && step == m_step) { update(); return; } m_anim.stop(); if (!isVisible() || calm() || m_v.empty()) { m_now = m_v; update(); return; }
    // Gleicher Zeitraum: weich weiter, rückt das Fenster, rückt die alte Kurve mit. Sonst wächst die Kurve von unten.
    const bool same = step == m_step && before.size() == m_v.size(); const qint64 off = same ? (m_from - from) / m_step : 0; std::vector<std::pair<double, double>> old(m_v.size(), {0, 0}); if (same) for (size_t i = 0; i < old.size(); ++i) if (const qint64 k = qint64(i) + off; k >= 0 && k < qint64(m_now.size())) old[i] = m_now[size_t(k)]; m_old = old; m_now = old; m_anim.setDuration(same ? 500 : 900); m_anim.start(); }
QRectF DnsChart::plot() const { double top = 0; for (const auto &[a, b] : m_v) top = std::max({top, a, b}); const int left = std::max(34, fontMetrics().horizontalAdvance(number(top * 1.3)) + 12); return QRectF(left, 8, width() - left - 14, height() - 34); }
int DnsChart::at(double x) const { if (m_v.empty()) return -1; const auto r = plot(); return x < r.left() - 6 || x > r.right() + 6 ? -1 : std::clamp(int(std::round((x - r.left()) / r.width() * double(m_v.size() - 1))), 0, int(m_v.size()) - 1); }
QString DnsChart::tip(int i) const
{
    if (i < 0 || i >= int(m_v.size())) return {}; const auto a = QDateTime::fromSecsSinceEpoch(m_from + i * m_step), b = a.addSecs(m_step); return QLocale().toString(a.date(), QLocale::ShortFormat) + ", " + a.toString("HH:mm") + "–" + b.toString("HH:mm") + " (" + a.timeZoneAbbreviation() + ")\n" + QObject::tr("Zugelassen") + ": " + number(m_v[size_t(i)].first) + "\n" + QObject::tr("Blockiert") + ": " + number(m_v[size_t(i)].second);
}
void DnsChart::mouseMoveEvent(QMouseEvent *e) { const int i = at(e->position().x()); if (i == m_hover) return; m_hover = i; update(); if (i >= 0) QToolTip::showText(e->globalPosition().toPoint() + QPoint(12, 0), tip(i), this); else QToolTip::hideText(); }
void DnsChart::keyPressEvent(QKeyEvent *e) { const int d = e->key() == Qt::Key_Left ? -1 : e->key() == Qt::Key_Right ? 1 : 0; if (!d || m_v.empty()) return QWidget::keyPressEvent(e); m_hover = std::clamp(m_hover < 0 ? int(m_v.size()) - 1 : m_hover + d, 0, int(m_v.size()) - 1); update(); const auto r = plot(); QToolTip::showText(mapToGlobal(QPoint(int(r.left() + r.width() * m_hover / std::max<double>(1, double(m_v.size()) - 1)) + 12, 20)), tip(m_hover), this); }
void DnsChart::paintEvent(QPaintEvent *)
{
    QPainter p(this); p.setRenderHint(QPainter::Antialiasing); const auto r = plot(); double top = 0; for (const auto &[a, b] : m_v) top = std::max({top, a, b}); QFont f = font(); f.setPixelSize(11); p.setFont(f);
    // Teilung mit runden Zahlen: 1, 2 oder 5 mal Zehnerpotenz, nie unter 1
    const double raw = std::max(1., top / 5), ten = std::pow(10, std::floor(std::log10(raw))), step = std::max(1., raw / ten <= 1 ? ten : raw / ten <= 2 ? 2 * ten : raw / ten <= 5 ? 5 * ten : 10 * ten), max = std::max(step * std::ceil(top / step), step * 4);
    for (double v = 0; v <= max + step / 2; v += step) { const double y = r.bottom() - v / max * r.height(); p.setPen(QPen(ui::Line, 1)); p.drawLine(QPointF(r.left(), y), QPointF(r.right(), y)); p.setPen(ui::Mute); p.drawText(QRectF(0, y - 8, r.left() - 7, 16), Qt::AlignRight | Qt::AlignVCenter, number(v)); }
    if (m_v.size() < 2) { p.setPen(ui::Mute); p.drawText(r, Qt::AlignCenter, "–"); return; }
    const qint64 span = m_step * qint64(m_v.size()); const bool days = span > 2 * 86400; const qint64 every = span <= 3600 ? 600 : span <= 86400 ? 7200 : span <= 7 * 86400 ? 86400 : 5 * 86400; const double w = r.width() / double(m_v.size() - 1); const int zone = QDateTime::fromSecsSinceEpoch(m_from).offsetFromUtc(); double free = -1e9;
    for (qint64 t = ((m_from + zone + every - 1) / every) * every - zone; t < m_from + span; t += every) { const double x = r.left() + double(t - m_from) / double(m_step) * w; if (x > r.right() + 1) break; p.setPen(QPen(ui::Line, 1)); p.drawLine(QPointF(x, r.top()), QPointF(x, r.bottom())); const auto d = QDateTime::fromSecsSinceEpoch(t); const QString s = days ? QLocale().toString(d.date(), "dd.MM.") : d.toString("HH:mm"); const double tw = p.fontMetrics().horizontalAdvance(s); const double left = std::clamp(x - tw / 2, 0., width() - tw); if (left < free) continue; free = left + tw + 10; p.setPen(ui::Mute); p.drawText(QPointF(left, r.bottom() + 18), s); }
    for (int k : {0, 1}) { QPainterPath a; for (size_t i = 0; i < m_v.size(); ++i) { const QPointF q(r.left() + double(i) * w, r.bottom() - (k ? m_now[i].second : m_now[i].first) / max * r.height()); i ? a.lineTo(q) : a.moveTo(q); } const QColor c = k ? Coral : ui::Down; QPainterPath area = a; area.lineTo(r.right(), r.bottom()); area.lineTo(r.left(), r.bottom()); QLinearGradient g(0, r.top(), 0, r.bottom()); QColor x = c; x.setAlpha(k ? 50 : 42); g.setColorAt(0, x); x.setAlpha(4); g.setColorAt(1, x); p.fillPath(area, g); p.setPen(QPen(c, 1.8, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin)); p.setBrush(Qt::NoBrush); p.drawPath(a); }
    if (m_hover >= 0) { const double x = r.left() + m_hover * w; p.setPen(QPen(ui::Mute, 1, Qt::DashLine)); p.drawLine(QPointF(x, r.top()), QPointF(x, r.bottom())); p.setPen(QPen(ui::Panel, 2)); for (int k : {0, 1}) { p.setBrush(k ? Coral : ui::Down); p.drawEllipse(QPointF(x, r.bottom() - (k ? m_now[size_t(m_hover)].second : m_now[size_t(m_hover)].first) / max * r.height()), 4.5, 4.5); } }
}

// ---- Kategorien
DnsBars::DnsBars() { setMinimumHeight(150); m_anim.setStartValue(0.); m_anim.setEndValue(1.); m_anim.setEasingCurve(QEasingCurve::OutCubic); m_anim.setDuration(900); connect(&m_anim, &QVariantAnimation::valueChanged, this, [this](const QVariant &v) { for (int i = 0; i < 5; ++i) m_now[i] = m_old[i] + (m_goal[i] - m_old[i]) * v.toDouble(); update(); }); }
void DnsBars::set(const QJsonObject &c) { m_v = c; m_sum = 0; QStringList l; for (const auto &x : c) m_sum += x.toDouble(); for (const char *k : {"ads", "tracking", "telemetry", "malware", "other"}) l << category(k) + ": " + number(c[QLatin1String(k)].toDouble()) + " (" + percent(c[QLatin1String(k)].toDouble(), m_sum) + ")"; setAccessibleDescription(l.join(", ")); bool moved = false; int i = 0; for (const char *k : {"ads", "tracking", "telemetry", "malware", "other"}) { const double g = m_sum > 0 ? c[QLatin1String(k)].toDouble() / m_sum : 0; moved = moved || std::abs(g - m_goal[i]) > 1e-6; m_goal[i++] = g; } if (moved) { m_anim.stop(); std::copy(m_now, m_now + 5, m_old); if (isVisible() && !calm()) m_anim.start(); else std::copy(m_goal, m_goal + 5, m_now); } update(); }
void DnsBars::paintEvent(QPaintEvent *)
{
    QPainter p(this); p.setRenderHint(QPainter::Antialiasing); const char *keys[] = {"ads", "tracking", "telemetry", "malware", "other"}; const auto fm = p.fontMetrics(); int left = 0, right = 0; for (const char *k : keys) { left = std::max(left, fm.horizontalAdvance(category(k))); const double v = m_v[QLatin1String(k)].toDouble(); right = std::max(right, fm.horizontalAdvance(number(v) + "  (" + percent(v, m_sum) + ")")); }
    left = std::min(left + 14, width() / 3); right += 12; const double row = std::min(40., height() / 5.); const QRectF bar(left, 0, std::max(20, width() - left - right), 13);
    for (int i = 0; i < 5; ++i) { const double v = m_v[QLatin1String(keys[i])].toDouble(), y = i * row + row / 2; p.setPen(ui::Text); p.drawText(QRectF(0, y - 10, left - 8, 20), Qt::AlignLeft | Qt::AlignVCenter, fm.elidedText(category(keys[i]), Qt::ElideRight, left - 8)); QRectF b = bar.translated(0, y - 6.5); p.fillRect(b, ui::Raise); if (m_sum > 0 && v > 0) { b.setWidth(std::max(2., b.width() * m_now[i])); p.fillRect(b, ui::Up); }
        const QString n = m_v.isEmpty() ? "–" : number(v); p.drawText(QRectF(width() - right, y - 10, right, 20), Qt::AlignRight | Qt::AlignVCenter, m_sum > 0 ? n + "  (" + percent(v, m_sum) + ")" : n); }
}
