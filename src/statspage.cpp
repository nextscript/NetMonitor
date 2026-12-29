#include "statspage.h"
#include "keep.h"
#include "models.h"
#include <QtWidgets>

static QLabel *text(const QString &t, const char *name = "", bool wrap = false) { auto *l = new QLabel(t); l->setObjectName(name); l->setWordWrap(wrap); l->setTextFormat(Qt::PlainText); return l; }
static QPushButton *button(const QString &t, auto fn) { auto *b = new QPushButton(t); b->setAutoDefault(false); QObject::connect(b, &QPushButton::clicked, b, fn); return b; }
static QVBoxLayout *card(QBoxLayout *to, int stretch) { auto *f = new QFrame; f->setObjectName("card"); auto *l = new QVBoxLayout(f); l->setContentsMargins(16, 14, 16, 14); l->setSpacing(9); to->addWidget(f, stretch); return l; }
static QColor heat(double t) { t = std::clamp(t, 0., 1.); const QColor a = t < .5 ? QColor("#1d6f62") : ui::Up, b = t < .5 ? ui::Up : ui::Ext; const double k = t < .5 ? t * 2 : t * 2 - 1; return QColor(int(a.red() + (b.red() - a.red()) * k), int(a.green() + (b.green() - a.green()) * k), int(a.blue() + (b.blue() - a.blue()) * k)); }

double HeatView::value(const History::Hour &h, int m) { if (!h.minutes) return -1; return m == Bad ? 100. * h.bad / h.minutes : m == Ping ? h.ping : m == Jitter ? h.jitter : h.loss; }
QString HeatView::shown(double v, int m) { return v < 0 ? QObject::tr("keine Messung") : m == Bad ? QObject::tr("%1 % schlechte Minuten").arg(QLocale().toString(v, 'f', v < 10 ? 1 : 0)) : m == Loss ? QObject::tr("%1 % Verlust").arg(QLocale().toString(v, 'f', 1)) : QLocale().toString(v, 'f', v < 10 ? 1 : 0) + " ms"; }
QRectF HeatView::cell(int d, int h) const { const double L = 92, T = 20, w = (width() - L) / 24., y = (height() - T) / 7.; return {L + h * w, T + d * y, w - 3, y - 3}; }
void HeatView::paintEvent(QPaintEvent *)
{
    QPainter p(this); p.setRenderHint(QPainter::Antialiasing); QFont f = font(); f.setPixelSize(11); p.setFont(f); std::vector<double> all; for (const auto &h : m_v) if (const double v = value(h, m_metric); v >= 0) all.push_back(v); std::sort(all.begin(), all.end());
    // Bei Ping und Jitter zählt der Abstand zum üblichen Wert, bei Anteilen eine feste Skala
    const double low = m_metric == Ping || m_metric == Jitter ? (all.empty() ? 0 : all[all.size() / 10]) : 0, span = m_metric == Bad ? 25 : m_metric == Loss ? 3 : std::max(low * 1.5, m_metric == Ping ? 25. : 10.);
    for (int h = 0; h < 24; ++h) { p.setPen(ui::Mute); if (h % 2 == 0) p.drawText(QRectF(cell(0, h).left(), 0, 40, 16), Qt::AlignLeft | Qt::AlignVCenter, QString::number(h)); }
    for (int d = 0; d < 7; ++d) { p.setPen(ui::Mute); p.drawText(QRectF(0, cell(d, 0).top(), 86, cell(d, 0).height()), Qt::AlignLeft | Qt::AlignVCenter, QLocale().standaloneDayName(d + 1)); for (int h = 0; h < 24; ++h) { const double v = m_v.size() == 168 ? value(m_v[size_t(d * 24 + h)], m_metric) : -1; p.setPen(Qt::NoPen); QColor c = v < 0 ? QColor("#131e26") : heat((v - low) / span); if (v >= 0 && m_v[size_t(d * 24 + h)].minutes < Enough) c.setAlphaF(.35f); p.setBrush(c); /* blass: erst wenige Minuten gemessen */ p.drawRoundedRect(cell(d, h), 4, 4); } }
}
void HeatView::mouseMoveEvent(QMouseEvent *e)
{
    for (int d = 0; d < 7; ++d) for (int h = 0; h < 24; ++h) if (cell(d, h).contains(e->position()) && m_v.size() == 168) { const auto &x = m_v[size_t(d * 24 + h)]; QString t = QLocale().standaloneDayName(d + 1) + QString(", %1:00–%2:00\n").arg(h).arg(h + 1); if (!x.minutes) t += tr("Keine Messung"); else t += tr("%1 % schlechte Minuten").arg(QLocale().toString(100. * x.bad / x.minutes, 'f', 1)) + "\n" + tr("Ping %1 ms, Jitter %2 ms, Verlust %3 %").arg(QLocale().toString(x.ping, 'f', 1), QLocale().toString(x.jitter, 'f', 1), QLocale().toString(x.loss, 'f', 1)) + "\n" + tr("%1 Minuten gemessen").arg(x.minutes); QToolTip::showText(e->globalPosition().toPoint(), t, this); return; } QToolTip::hideText();
}

StatsPage::StatsPage(Engine *e) : m_e(e)
{
    auto *l = new QVBoxLayout(this); l->setContentsMargins(0, 0, 0, 0); l->setSpacing(12); auto *c = card(l, 3); auto *h = new QHBoxLayout; h->addWidget(text(tr("Wann ist die Verbindung schlecht?"), "big")); h->addStretch(); m_metric = new QComboBox; for (const QString &s : {tr("Schlechte Minuten"), tr("Ping"), tr("Jitter"), tr("Paketverlust")}) m_metric->addItem(s); h->addWidget(m_metric); m_range = new QComboBox; m_range->addItem(tr("Letzte 7 Tage"), 7); m_range->addItem(tr("Letzte 30 Tage"), 30); m_range->addItem(tr("Letzte 12 Monate"), 364); m_range->setCurrentIndex(1); h->addWidget(m_range); c->addLayout(h);
    for (auto *b : {m_metric, m_range}) connect(b, &QComboBox::currentIndexChanged, this, &StatsPage::fillHeat); c->addWidget(m_heat = new HeatView, 1); c->addWidget(m_worst = text({}, "", true)); auto *how = text(tr("Schlecht heißt: mindestens 2 % Paketverlust oder ein Ping weit über dem üblichen Wert. Gemessen wird nur, solange NetMonitor läuft und „Leitung überwachen“ eingeschaltet ist."), "mute", true); c->addWidget(how);
    auto *d = card(l, 2); auto *t = new QHBoxLayout; t->addWidget(text(tr("Datenlimits pro Programm"), "big")); t->addWidget(text(tr("Gezählt wird der Internetverkehr, Download und Upload zusammen."), "mute")); t->addStretch(); auto *add = button(tr("Limit hinzufügen"), [this] { edit({}); }); add->setObjectName("primary"); t->addWidget(add); d->addLayout(t);
    const QStringList head{tr("Programm"), tr("Heute"), tr("Diese Woche"), tr("Dieser Monat"), tr("Wenn erreicht"), tr("Status")}; m_limits = new QTableWidget(0, int(head.size())); m_limits->setHorizontalHeaderLabels(head); for (int i = 0; i < head.size(); ++i) m_limits->horizontalHeaderItem(i)->setTextAlignment(Qt::AlignLeft | Qt::AlignVCenter); m_limits->verticalHeader()->hide(); m_limits->verticalHeader()->setDefaultSectionSize(30); m_limits->setShowGrid(false); m_limits->setAlternatingRowColors(true); m_limits->setSelectionBehavior(QAbstractItemView::SelectRows); m_limits->setSelectionMode(QAbstractItemView::SingleSelection); m_limits->setEditTriggers(QAbstractItemView::NoEditTriggers); m_limits->horizontalHeader()->setHighlightSections(false); int i = 0; for (int w : {200, 160, 160, 160, 170, 210}) m_limits->setColumnWidth(i++, w); m_limits->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch); m_limits->setMinimumHeight(110); d->addWidget(m_limits, 1);
    connect(m_limits, &QTableWidget::cellDoubleClicked, this, [this] { edit(current()); }); auto *b = new QHBoxLayout; b->addWidget(button(tr("Bearbeiten"), [this] { if (!current().isEmpty()) edit(current()); })); b->addWidget(button(tr("Löschen"), [this] { if (!current().isEmpty()) m_e->setLimit(current(), {}); })); auto *up = button(tr("Sperre aufheben"), [this] { if (!current().isEmpty()) m_e->liftLimit(current()); }); up->setToolTip(tr("Gilt bis zum Ende des laufenden Zeitraums.")); b->addWidget(up); b->addStretch(); d->addLayout(b);
    connect(e, &Engine::limitsChanged, this, &StatsPage::fillLimits); connect(e, &Engine::historyChanged, this, [this] { if (isVisible()) fill(); });
    keep::combo(e, "stats/metric", m_metric); keep::combo(e, "stats/range", m_range); keep::columns(e, "stats/limits", m_limits->horizontalHeader());
}
QString StatsPage::current() const { const int r = m_limits->currentRow(); return r < 0 ? QString() : m_limits->item(r, 0)->text(); }
void StatsPage::fill() { fillHeat(); fillLimits(); }
void StatsPage::fillHeat()
{
    const qint64 to = QDateTime::currentSecsSinceEpoch(); const auto v = m_e->history.hours(to - m_range->currentData().toInt() * 86400LL, to); const int m = m_metric->currentIndex(); m_heat->set(v, m); int worst = -1, total = 0; for (int i = 0; i < int(v.size()); ++i) { total += v[size_t(i)].minutes; if (v[size_t(i)].minutes >= HeatView::Enough && (worst < 0 || HeatView::value(v[size_t(i)], m) > HeatView::value(v[size_t(worst)], m))) worst = i; }
    if (worst < 0 || total < 600) m_worst->setText(tr("Noch zu wenige Messwerte. Nach ein paar Tagen zeigt sich hier ein Muster.")); else { const double w = HeatView::value(v[size_t(worst)], m); m_worst->setText(w <= 0 ? tr("Keine schlechte Zeit gefunden.") : tr("Am schlechtesten: %1, %2 bis %3 Uhr, %4").arg(QLocale().standaloneDayName(worst / 24 + 1)).arg(worst % 24).arg(worst % 24 + 1).arg(HeatView::shown(w, m))); }
}
void StatsPage::fillLimits()
{
    const auto &l = m_e->cfg.limits; const QString sel = current(); const qint64 now = QDateTime::currentSecsSinceEpoch(); m_limits->setRowCount(int(l.size())); int r = 0; for (auto i = l.begin(); i != l.end(); ++i, ++r) {
        const auto until = m_e->quota().blockedUntil(i.key(), *i, now); double top = 0; QStringList c{i.key()}; for (int p = 0; p < 3; ++p) { const double u = m_e->quota().used(i.key(), p, now); if (i->most[p] > 0) top = std::max(top, u / i->most[p]); c << (i->most[p] > 0 ? tr("%1 von %2").arg(ui::size(u), ui::size(i->most[p])) : ui::size(u)); }
        c << (i->block ? tr("Melden und sperren") : tr("Nur melden")) << (until ? tr("Gesperrt bis %1").arg(QLocale().toString(QDateTime::fromSecsSinceEpoch(*until), QLocale::ShortFormat)) : top >= 1 ? tr("Erreicht") : tr("%1 % verbraucht").arg(int(top * 100)));
        for (int k = 0; k < c.size(); ++k) { auto *it = m_limits->item(r, k); if (!it) m_limits->setItem(r, k, it = new QTableWidgetItem); it->setText(c[k]); it->setForeground(k == 5 ? (top >= 1 ? ui::Ext : top >= .8 ? ui::Up : ui::Down) : ui::Text); } if (i.key() == sel) m_limits->selectRow(r); }
}
void StatsPage::edit(const QString &name)
{
    QDialog q(this); q.setWindowTitle(name.isEmpty() ? tr("Limit hinzufügen") : tr("Datenlimit für %1").arg(name)); q.setMinimumWidth(440); auto *f = new QFormLayout(&q); f->setContentsMargins(20, 18, 20, 18); f->setSpacing(12); auto *who = new QComboBox; who->setEditable(true); const qint64 now = QDateTime::currentSecsSinceEpoch(); if (name.isEmpty()) { for (const auto &p : m_e->history.programs(now - 30 * 86400LL, now, 60)) who->addItem(p.name); who->setCurrentIndex(-1); who->lineEdit()->setPlaceholderText("chrome.exe"); f->addRow(tr("Programm"), who); }
    const DataLimit old = m_e->cfg.limits.value(name.toLower()); QDoubleSpinBox *box[3]; const QString names[] = {tr("Pro Tag"), tr("Pro Woche"), tr("Pro Monat")}; for (int p = 0; p < 3; ++p) { box[p] = new QDoubleSpinBox; box[p]->setRange(0, 100000); box[p]->setDecimals(2); box[p]->setSuffix(" GB"); box[p]->setSpecialValueText(tr("kein Limit")); box[p]->setValue(old.most[p] / 1e9); f->addRow(names[p], box[p]); }
    auto *block = new QCheckBox(tr("Bei Erreichen sperren, bis der Zeitraum endet")); block->setChecked(old.block); f->addRow(block); f->addRow(text(tr("Bei 80 % und bei 100 % kommt eine Meldung. Gesperrt wird nur, solange NetMonitor läuft; Windows-Kerndienste werden nie gesperrt."), "mute", true));
    auto *b = new QDialogButtonBox; auto *ok = b->addButton(tr("Speichern"), QDialogButtonBox::AcceptRole); ok->setObjectName("primary"); b->addButton(tr("Abbrechen"), QDialogButtonBox::RejectRole); connect(b, &QDialogButtonBox::accepted, &q, &QDialog::accept); connect(b, &QDialogButtonBox::rejected, &q, &QDialog::reject); f->addRow(b); if (q.exec() != QDialog::Accepted) return;
    const QString n = (name.isEmpty() ? QFileInfo(who->currentText().trimmed()).fileName() : name).toLower(); if (n.isEmpty()) return; DataLimit d; d.block = block->isChecked(); for (int p = 0; p < 3; ++p) d.most[p] = box[p]->value() * 1e9; m_e->setLimit(n, d);
}
