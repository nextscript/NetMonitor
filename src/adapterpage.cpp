#include "adapterpage.h"
#include "models.h"
#include "netcfg.h"
#include <QtWidgets>

static QLabel *text(const QString &t, const char *name = "", bool wrap = false) { auto *l = new QLabel(t); l->setObjectName(name); l->setWordWrap(wrap); l->setTextFormat(Qt::PlainText); return l; }
static QStringList split(const QString &s) { return s.split(QRegularExpression("[,;\\s]+"), Qt::SkipEmptyParts); }
class CalmBox : public QComboBox { // ändert sich nicht beim Scrollen über die Liste
protected:
    void wheelEvent(QWheelEvent *e) override { e->ignore(); }
};
static QFrame *box(QVBoxLayout *&l) { auto *f = new QFrame; f->setObjectName("card"); l = new QVBoxLayout(f); l->setContentsMargins(16, 14, 16, 14); l->setSpacing(9); return f; }

void AdapterPage::openDevices(int i) { QString n = m_old["name"].toString(); for (const auto &a : m_all) if (a.toObject()["index"].toInt() == i) n = a.toObject()["name"].toString(); m_devices->open(i ? i : current(), n); m_stack->setCurrentIndex(1); }
AdapterPage::AdapterPage(Engine *e, QWidget *parent) : QWidget(parent)
{
    setObjectName("page"); auto *all = new QVBoxLayout(this); all->setContentsMargins(0, 0, 0, 0); m_stack = new QStackedWidget; all->addWidget(m_stack); auto *main = new QWidget; m_stack->addWidget(main); m_stack->addWidget(m_devices = new HomePage(e)); connect(m_devices, &HomePage::back, this, [this] { m_stack->setCurrentIndex(0); m_view->setFocus(); }); auto *l = new QVBoxLayout(main); l->setContentsMargins(20, 12, 20, 14); l->setSpacing(10);
    m_view = new AdapterView; auto *vs = new QScrollArea; vs->setWidget(m_view); vs->setWidgetResizable(true); vs->setFrameShape(QFrame::NoFrame); vs->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff); vs->setFixedHeight(272); vs->setStyleSheet("QScrollArea,QScrollArea>QWidget>QWidget{background:transparent}"); l->addWidget(vs); connect(m_view, &AdapterView::picked, this, &AdapterPage::pick); connect(m_view, &AdapterView::opened, this, &AdapterPage::openDevices); m_view->setToolTip(tr("Doppelklick: Geräte an diesem Adapter zeigen"));
    auto *h = new QHBoxLayout; m_title = text({}, "h2"); h->addWidget(m_title); m_info = text({}, "mute"); m_info->setTextInteractionFlags(Qt::TextSelectableByMouse); m_info->setMinimumWidth(50); m_info->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred); h->addWidget(m_info, 1); m_show = new QPushButton(tr("Geräte zeigen")); m_show->setToolTip(tr("Auch per Doppelklick auf den Adapter")); connect(m_show, &QPushButton::clicked, this, [this] { openDevices(0); }); h->addWidget(m_show); h->addSpacing(10);
    const char *names[] = {QT_TR_NOOP("Adresse"), QT_TR_NOOP("Erweitert"), QT_TR_NOOP("Protokolle")}; auto *g = new QButtonGroup(this); for (int i = 0; i < 3; ++i) { auto *b = new QPushButton(tr(names[i])); b->setCheckable(true); b->setProperty("nav", true); b->setChecked(!i); g->addButton(b, i); h->addWidget(b); m_tabButtons.push_back(b); } connect(g, &QButtonGroup::idClicked, this, &AdapterPage::showTab); l->addLayout(h);

    m_body = new QWidget; auto *bl = new QVBoxLayout(m_body); bl->setContentsMargins(0, 0, 0, 0); m_tabs = new QStackedWidget; bl->addWidget(m_tabs); l->addWidget(m_body, 1);
    const auto scroll = [](QWidget *w) { auto *s = new QScrollArea; s->setWidget(w); s->setWidgetResizable(true); s->setFrameShape(QFrame::NoFrame); w->setObjectName("page"); return s; };
    { auto *w = new QWidget; auto *v = new QVBoxLayout(w); v->setContentsMargins(0, 0, 6, 0); v->setSpacing(10); auto *n = new QHBoxLayout; n->addWidget(text(tr("Name"))); m_name = new QLineEdit; m_name->setMaximumWidth(320); connect(m_name, &QLineEdit::textChanged, this, &AdapterPage::changed); n->addWidget(m_name); n->addStretch(); v->addLayout(n); auto *two = new QHBoxLayout; two->setSpacing(12); two->addWidget(buildFamily(m_f[0], false), 1); two->addWidget(buildFamily(m_f[1], true), 1); v->addLayout(two); v->addStretch(); m_tabs->addWidget(scroll(w)); }
    { QVBoxLayout *v; auto *f = box(v); auto *t = new QHBoxLayout; t->addWidget(text(tr("Treibereinstellungen. Beim Übernehmen startet der Adapter kurz neu."), "mute")); t->addStretch(); m_find = new QLineEdit; m_find->setPlaceholderText(tr("Einstellung suchen")); m_find->setClearButtonEnabled(true); m_find->setFixedWidth(220); t->addWidget(m_find); auto *def = new QPushButton(tr("Alle auf Standard")); t->addWidget(def); v->addLayout(t);
      m_adv = new QTableWidget(0, 3); m_adv->setHorizontalHeaderLabels({tr("Eigenschaft"), tr("Wert"), tr("Standard")}); for (int i = 0; i < 3; ++i) m_adv->horizontalHeaderItem(i)->setTextAlignment(Qt::AlignLeft | Qt::AlignVCenter); m_adv->verticalHeader()->hide(); m_adv->verticalHeader()->setDefaultSectionSize(38); m_adv->setShowGrid(false); m_adv->setAlternatingRowColors(true); m_adv->setSelectionMode(QAbstractItemView::NoSelection); m_adv->setEditTriggers(QAbstractItemView::NoEditTriggers); m_adv->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch); m_adv->setColumnWidth(1, 300); m_adv->setColumnWidth(2, 220); v->addWidget(m_adv, 1); m_tabs->addWidget(f);
      connect(m_find, &QLineEdit::textChanged, this, [this](const QString &s) { for (int i = 0; i < m_adv->rowCount(); ++i) m_adv->setRowHidden(i, !m_adv->item(i, 0)->text().contains(s.trimmed(), Qt::CaseInsensitive)); });
      connect(def, &QPushButton::clicked, this, [this] { for (const auto &x : m_old["adv"].toArray()) { const auto p = x.toObject(); if (!p["def"].toString().isEmpty()) m_advNew[p["key"].toString()] = p["def"].toString(); } m_filling = true; for (int i = 0; i < m_adv->rowCount(); ++i) { const QString d = m_adv->item(i, 2)->data(Qt::UserRole).toString(); if (d.isEmpty()) continue; if (auto *c = qobject_cast<QComboBox *>(m_adv->cellWidget(i, 1))) c->setCurrentIndex(c->findData(d)); else if (auto *e = qobject_cast<QLineEdit *>(m_adv->cellWidget(i, 1))) e->setText(d); } m_filling = false; changed(); }); }
    { auto *w = new QWidget; auto *v = new QVBoxLayout(w); v->setContentsMargins(0, 0, 6, 0); auto *f = box(m_bind); v->addWidget(f); v->addStretch(); m_tabs->addWidget(scroll(w)); }

    auto *b = new QHBoxLayout; m_reload = new QPushButton(tr("Neu einlesen")); connect(m_reload, &QPushButton::clicked, this, [this] { reload(current()); }); b->addWidget(m_reload); m_power = new QPushButton; connect(m_power, &QPushButton::clicked, this, [this] { auto n = m_old; n["admin"] = !m_old["admin"].toBool(); if (m_old["admin"].toBool() && QMessageBox::question(this, tr("Adapter ausschalten?"), tr("„%1“ ausschalten? Verbindungen über diesen Adapter brechen sofort ab.").arg(m_old["name"].toString()), QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes) return; const auto o = m_old; send(netcfg::diff(o, n), [=, this](const QStringList &e) { askKeep(o, n, e); }); }); b->addWidget(m_power);
    b->addStretch(); m_state = text({}, "mute"); b->addWidget(m_state); m_reset = new QPushButton(tr("Verwerfen")); connect(m_reset, &QPushButton::clicked, this, [this] { fill(); }); b->addWidget(m_reset); m_apply = new QPushButton(tr("Übernehmen")); m_apply->setObjectName("primary"); connect(m_apply, &QPushButton::clicked, this, &AdapterPage::apply); b->addWidget(m_apply); l->addLayout(b);
    connect(&m_sample, &QTimer::timeout, this, [this] { if (isVisible()) m_view->sample(); }); m_sample.start(1000); m_body->setEnabled(false); m_apply->setEnabled(false); m_reset->setEnabled(false); m_power->setEnabled(false); m_power->setText(tr("Ausschalten"));
}
QWidget *AdapterPage::buildFamily(Family &f, bool six)
{
    QVBoxLayout *v; auto *w = box(v); v->addWidget(text(six ? "IPv6" : "IPv4", "big")); auto *g = new QFormLayout; g->setHorizontalSpacing(14); g->setVerticalSpacing(8); v->addLayout(g); v->addStretch();
    const auto edit = [&](const QString &n, const QString &hint = {}) { auto *e = new QLineEdit; e->setPlaceholderText(hint); connect(e, &QLineEdit::textChanged, this, &AdapterPage::changed); g->addRow(n, e); return e; };
    const auto mode = [&](const QString &n, const QString &a, const QString &m) { auto *c = new CalmBox; c->addItem(a, true); c->addItem(m, false); connect(c, &QComboBox::currentIndexChanged, this, &AdapterPage::changed); g->addRow(n, c); return c; };
    if (six) { f.mode = nullptr; f.mask = nullptr; f.ip = nullptr; f.current = text({}, "", true); f.current->setTextInteractionFlags(Qt::TextSelectableByMouse); g->addRow(tr("Automatisch"), f.current); f.extra = edit(tr("Feste Adressen"), tr("Optional, z. B. fd00::10/64")); }
    else { f.current = nullptr; f.mode = mode(tr("Vergabe"), tr("Automatisch (DHCP)"), tr("Manuell")); f.ip = edit(tr("IP-Adresse"), "192.168.0.10"); f.mask = edit(tr("Subnetzmaske"), tr("255.255.255.0 oder 24")); f.extra = edit(tr("Weitere Adressen"), tr("Optional, z. B. 10.0.0.5/24")); }
    f.gateway = edit(tr("Gateway"), six ? tr("Leer = automatisch") : tr("Optional")); f.dnsMode = mode("DNS", tr("Automatisch"), tr("Manuell")); f.dns = edit(tr("DNS-Server"), six ? "2606:4700:4700::1111" : "192.168.0.1, 1.1.1.1"); f.mtu = edit("MTU", "1500"); f.metricMode = mode(tr("Metrik"), tr("Automatisch"), tr("Manuell")); f.metric = edit(tr("Metrikwert"), tr("Niedriger = bevorzugt")); return w;
}
void AdapterPage::showEvent(QShowEvent *) { if (!m_loaded && !m_busy) reload(); }
void AdapterPage::showTab(int i) { m_tabButtons[size_t(i)]->setChecked(true); m_tabs->setCurrentIndex(i); fade(); }
void AdapterPage::fade()
{
    auto *e = new QGraphicsOpacityEffect(m_body); m_body->setGraphicsEffect(e); auto *a = new QPropertyAnimation(e, "opacity", e); a->setDuration(220); a->setStartValue(0.); a->setEndValue(1.); a->setEasingCurve(QEasingCurve::OutCubic); connect(a, &QAbstractAnimation::finished, this, [this, e] { if (m_body->graphicsEffect() == e) m_body->setGraphicsEffect(nullptr); }, Qt::QueuedConnection); a->start();
}
void AdapterPage::busy(bool on, const QString &t) { m_busy = on; m_body->setEnabled(!on && !m_old.isEmpty()); m_reload->setEnabled(!on); m_power->setEnabled(!on && !m_old.isEmpty()); m_view->setEnabled(!on); m_show->setEnabled(!on && !m_old.isEmpty()); if (on) { m_apply->setEnabled(false); m_reset->setEnabled(false); m_state->setText(t); } else changed(); }
void AdapterPage::reload(int sel)
{
    busy(true, tr("Adapter werden gelesen …"));
    netcfg::run(this, "net_read.ps1", {}, [this, sel](const QJsonDocument &d, const QString &err) {
        if (!err.isEmpty() || !d.isArray()) { busy(false); m_state->setText(tr("Lesen fehlgeschlagen")); emit message(tr("Adapter konnten nicht gelesen werden: %1").arg(err), true); return; }
        m_loaded = true; m_all = d.array(); m_view->setAdapters(m_all); m_view->sample(); int s = sel; bool have = false; for (const auto &a : m_all) have |= a.toObject()["index"].toInt() == s;
        if (!have) { s = m_all.first().toObject()["index"].toInt(); for (const auto &x : m_all) { const auto a = x.toObject(); if (a["status"].toString() == "Up" && !a["v4"]["gateway"].toString().isEmpty()) { s = a["index"].toInt(); break; } } }
        m_old = {}; pick(s); busy(false);
    });
}
void AdapterPage::pick(int i)
{
    if (current() == i && !m_old.isEmpty()) return;
    if (!m_old.isEmpty() && !netcfg::diff(m_old, collect()).isEmpty() && QMessageBox::question(this, tr("Änderungen verwerfen?"), tr("„%1“ hat Änderungen, die noch nicht übernommen sind. Verwerfen?").arg(m_old["name"].toString()), QMessageBox::Discard | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Discard) return;
    for (const auto &a : m_all) if (a.toObject()["index"].toInt() == i) m_old = a.toObject(); m_view->select(i); fill(); fade();
}
void AdapterPage::fill()
{
    m_filling = true; m_advNew.clear(); const auto &a = m_old; m_title->setText(a["name"].toString()); m_info->setText(QStringList({a["desc"].toString(), a["mac"].toString(), tr("Treiber: %1").arg(a["driver"].toString())}).join("   ")); m_name->setText(a["name"].toString()); m_power->setText(a["admin"].toBool() ? tr("Ausschalten") : tr("Einschalten"));
    for (int s = 0; s < 2; ++s) {
        const auto o = a[s ? "v6" : "v4"].toObject(); auto &f = m_f[s]; QStringList ad; for (const auto &x : o["addresses"].toArray()) ad << x.toString(); QStringList dns; for (const auto &x : o["dns"].toArray()) dns << x.toString();
        if (s) { QStringList c; for (const auto &x : o["current"].toArray()) c << x.toString(); f.current->setText(c.isEmpty() ? tr("Keine") : c.join("\n")); }
        else { f.mode->setCurrentIndex(o["dhcp"].toBool() ? 0 : 1); const QString first = ad.isEmpty() ? QString() : ad.takeFirst(); f.ip->setText(first.section('/', 0, 0)); f.mask->setText(first.isEmpty() ? QString() : netcfg::maskOf(first.section('/', 1).toInt())); }
        f.extra->setText(ad.join(", ")); f.gateway->setText(o["gateway"].toString()); f.dnsMode->setCurrentIndex(o["dnsAuto"].toBool() ? 0 : 1); f.dns->setText(dns.join(", ")); f.mtu->setText(o["mtu"].toInt() ? QString::number(o["mtu"].toInt()) : QString()); f.metricMode->setCurrentIndex(o["autoMetric"].toBool() ? 0 : 1); f.metric->setText(o["metric"].toInt() ? QString::number(o["metric"].toInt()) : QString());
    }
    const auto adv = a["adv"].toArray(); m_adv->setRowCount(0); m_adv->setRowCount(int(adv.size()));
    for (int i = 0; i < adv.size(); ++i) {
        const auto p = adv[i].toObject(); const QString key = p["key"].toString(), val = p["value"].toString(), def = p["def"].toString(); QString defText = def; auto *n = new QTableWidgetItem(p["name"].toString()); n->setToolTip(key); m_adv->setItem(i, 0, n);
        const auto ch = p["choices"].toArray();
        if (!ch.isEmpty()) { auto *c = new CalmBox; for (const auto &x : ch) { c->addItem(x.toObject()["t"].toString(), x.toObject()["v"].toString()); if (x.toObject()["v"].toString() == def) defText = x.toObject()["t"].toString(); } if (c->findData(val) < 0) c->addItem(val.isEmpty() ? tr("Nicht gesetzt") : val, val); c->setCurrentIndex(c->findData(val)); connect(c, &QComboBox::currentIndexChanged, this, [this, c, key] { if (m_filling) return; m_advNew[key] = c->currentData().toString(); changed(); }); c->setAccessibleName(p["name"].toString()); m_adv->setCellWidget(i, 1, c); }
        else { auto *e = new QLineEdit(val); e->setAccessibleName(p["name"].toString()); if (p["numeric"].toBool()) e->setPlaceholderText(tr("%1 bis %2").arg(p["min"].toDouble(), 0, 'f', 0).arg(p["max"].toDouble(), 0, 'f', 0)); else e->setPlaceholderText(tr("Nicht gesetzt")); e->setToolTip(e->placeholderText()); connect(e, &QLineEdit::textChanged, this, [this, key](const QString &t) { if (m_filling) return; m_advNew[key] = t.trimmed(); changed(); }); m_adv->setCellWidget(i, 1, e); }
        auto *d = new QTableWidgetItem(defText); d->setData(Qt::UserRole, def); d->setForeground(val == def || def.isEmpty() ? ui::Mute : ui::Up); m_adv->setItem(i, 2, d);
    }
    emit m_find->textChanged(m_find->text());
    while (auto *it = m_bind->takeAt(0)) { delete it->widget(); delete it; } m_binds.clear(); m_bind->addWidget(text(tr("Was dieser Adapter verwendet. Ohne den Npcap-Treiber sieht NetMonitor hier keinen Verkehr mehr; Filter von Schutzprogrammen besser eingeschaltet lassen."), "mute", true));
    for (const auto &x : a["bind"].toArray()) { const auto o = x.toObject(); auto *c = new QCheckBox(o["name"].toString()); c->setChecked(o["on"].toBool()); c->setToolTip(o["id"].toString()); connect(c, &QCheckBox::toggled, this, &AdapterPage::changed); m_bind->addWidget(c); m_binds.push_back(c); }
    m_filling = false; changed();
}
QJsonObject AdapterPage::collect() const
{
    QJsonObject r = m_old; r["name"] = m_name->text().trimmed();
    for (int s = 0; s < 2; ++s) {
        const char *k = s ? "v6" : "v4"; auto o = r[k].toObject(); const auto &f = m_f[s]; QStringList ad = split(f.extra->text());
        if (!s) { o["dhcp"] = f.mode->currentData().toBool(); if (const QString ip = f.ip->text().trimmed(); !ip.isEmpty()) ad.prepend(ip + '/' + QString::number(netcfg::prefixOf(f.mask->text()))); }
        if (s || !o["dhcp"].toBool()) { o["addresses"] = QJsonArray::fromStringList(ad); o["gateway"] = f.gateway->text().trimmed(); }
        o["dnsAuto"] = f.dnsMode->currentData().toBool(); if (!o["dnsAuto"].toBool()) o["dns"] = QJsonArray::fromStringList(split(f.dns->text())); if (!f.mtu->text().trimmed().isEmpty()) { bool ok; const int m = f.mtu->text().trimmed().toInt(&ok); o["mtu"] = ok ? m : -1; }
        o["autoMetric"] = f.metricMode->currentData().toBool(); if (!o["autoMetric"].toBool()) o["metric"] = f.metric->text().trimmed().toInt(); r[k] = o;
    }
    auto adv = r["adv"].toArray(); for (int i = 0; i < adv.size(); ++i) { auto p = adv[i].toObject(); if (auto it = m_advNew.find(p["key"].toString()); it != m_advNew.end()) { p["value"] = *it; adv[i] = p; } } r["adv"] = adv;
    auto b = r["bind"].toArray(); for (int i = 0; i < b.size() && i < int(m_binds.size()); ++i) { auto o = b[i].toObject(); o["on"] = m_binds[size_t(i)]->isChecked(); b[i] = o; } r["bind"] = b; return r;
}
void AdapterPage::changed()
{
    if (m_filling || m_busy || m_old.isEmpty()) return;
    const bool man = !m_f[0].mode->currentData().toBool(); for (auto *e : {m_f[0].ip, m_f[0].mask, m_f[0].extra, m_f[0].gateway}) e->setEnabled(man); for (auto &f : m_f) { f.dns->setEnabled(!f.dnsMode->currentData().toBool()); f.metric->setEnabled(!f.metricMode->currentData().toBool()); }
    const auto now = collect(); int n = 0; for (const auto &c : netcfg::diff(m_old, now)) n += c.toObject()["op"].toString() != "restart"; const QString err = n ? netcfg::validate(now, m_old) : QString();
    m_state->setText(!err.isEmpty() ? err : n == 0 ? tr("Keine Änderungen") : n == 1 ? tr("1 Änderung") : tr("%1 Änderungen").arg(n)); m_state->setStyleSheet(err.isEmpty() ? (n ? "color:#54e0c0" : "") : "color:#ff8fb0"); m_apply->setEnabled(n && err.isEmpty()); m_reset->setEnabled(n);
}
void AdapterPage::send(const QJsonArray &ch, std::function<void(const QStringList &)> done)
{
    busy(true, tr("Wird übernommen …")); netcfg::run(this, "net_apply.ps1", {{"index", m_old["index"]}, {"name", m_old["name"]}, {"dry", false}, {"changes", ch}}, [this, done](const QJsonDocument &d, const QString &err) { QStringList e; if (!err.isEmpty()) e << err; for (const auto &x : d.object()["errors"].toArray()) e << x.toString(); emit applied(); done(e); });
}
void AdapterPage::apply()
{
    const auto now = collect(), old = m_old; const auto ch = netcfg::diff(old, now); QStringList l; for (const auto &c : ch) l << "•  " + c.toObject()["label"].toString();
    QMessageBox q(QMessageBox::Question, tr("Änderungen übernehmen?"), tr("„%1“ wird geändert:").arg(old["name"].toString()), QMessageBox::NoButton, this); q.setInformativeText(l.join('\n') + "\n\n" + tr("Die Verbindung kann dabei kurz abbrechen.")); q.setTextFormat(Qt::PlainText); auto *ok = q.addButton(tr("Übernehmen"), QMessageBox::AcceptRole); q.setDefaultButton(q.addButton(tr("Abbrechen"), QMessageBox::RejectRole)); q.exec(); if (q.clickedButton() != ok) return;
    send(ch, [=, this](const QStringList &e) { askKeep(old, now, e); });
}
/** Wie beim Ändern der Bildschirmauflösung: ohne Bestätigung geht alles zurück, falls das Netz weg ist. */
void AdapterPage::askKeep(const QJsonObject &before, const QJsonObject &after, const QStringList &errors)
{
    auto *q = new QMessageBox(errors.isEmpty() ? QMessageBox::Question : QMessageBox::Warning, tr("Einstellungen behalten?"), errors.isEmpty() ? tr("Funktioniert die Verbindung noch?") : tr("Nicht alles ließ sich übernehmen."), QMessageBox::NoButton, this); q->setAttribute(Qt::WA_DeleteOnClose); q->setTextFormat(Qt::PlainText);
    auto *keep = q->addButton(tr("Behalten"), QMessageBox::AcceptRole); auto *back = q->addButton(tr("Zurücksetzen"), QMessageBox::RejectRole); q->setDefaultButton(back); q->setEscapeButton(back); auto left = std::make_shared<int>(30); const QString why = errors.isEmpty() ? QString() : errors.join('\n') + "\n\n"; const auto say = [=] { q->setInformativeText(why + tr("Ohne Antwort werden die alten Werte in %1 Sekunden wiederhergestellt.").arg(*left)); }; say();
    auto *t = new QTimer(q); connect(t, &QTimer::timeout, q, [=] { if (--*left <= 0) back->click(); else say(); }); t->start(1000);
    connect(q, &QDialog::finished, this, [=, this] {
        if (q->clickedButton() == keep) { emit message(tr("Einstellungen übernommen."), false); reload(before["index"].toInt()); return; }
        send(netcfg::diff(after, before), [=, this](const QStringList &e) { emit message(e.isEmpty() ? tr("Alte Einstellungen wiederhergestellt.") : tr("Zurücksetzen teilweise fehlgeschlagen: %1").arg(e.join("; ")), !e.isEmpty()); reload(before["index"].toInt()); });
    }); q->open(); if (!isVisible()) window()->show();
}
