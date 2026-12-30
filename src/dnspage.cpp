#include "dnspage.h"
#include "keep.h"
#include "dnsui.h"
#include "threatpage.h"
using namespace dnsui;

static QMenu *pauseMenu(QWidget *parent, std::function<void(int)> go) { auto *m = new QMenu(parent); for (int n : {5, 15, 30, 60}) m->addAction(QObject::tr("%1 Minuten").arg(n), parent, [=] { go(n); }); m->addAction(QObject::tr("Bis ich wieder einschalte"), parent, [=] { go(-1); }); return m; }

// ---- Gemeinsames aller Reiter
DnsTab::DnsTab(Engine *e) : m_e(e) { const auto again = [this] { if (isVisible()) refresh(); }; connect(&e->dns, &DnsLink::polled, this, again); connect(&e->dns, &DnsLink::configured, this, again); }
void DnsTab::send(const QJsonObject &p, std::function<void()> then) { link().patch(p, [this, then](bool ok, const QString &e, const QJsonValue &) { if (!ok) emit message(e, true); else if (then) then(); refresh(); }); }
void DnsTab::replace(const QString &list, const QString &id, const QJsonObject &item) { QJsonArray a; bool found = false; for (const auto &x : link().config[list].toArray()) if (x.toObject()["id"] == id) { found = true; if (!item.isEmpty()) a << item; } else a << x; if (!found && !item.isEmpty()) a << item; send({{list, a}}); }
void DnsTab::addRule(const QString &d, bool allow, int minutes)
{
    QJsonArray a; for (const auto &x : link().config["rules"].toArray()) if (x.toObject()["domain"].toString().compare(d, Qt::CaseInsensitive)) a << x; if (minutes) a << QJsonObject{{"id", id()}, {"domain", d}, {"kind", "sub"}, {"allow", true}, {"on", true}, {"until", double(QDateTime::currentMSecsSinceEpoch() + minutes * 60000ll)}}; QJsonObject p{{"rules", a}};
    if (!minutes) { // neue Zeile; die gegenteilige für dieselbe Domain fällt weg, sonst hebt die eine die andere auf
        const QString no = "||" + d + "^", yes = "@@" + no; auto l = link().config["own"].toString().split('\n'); l.removeIf([&](const QString &x) { const QString t = x.trimmed(); return t == no || t == yes || (allow && t == d) || (!allow && t == "@@" + d); }); while (!l.isEmpty() && l.last().trimmed().isEmpty()) l.removeLast(); l << (allow ? yes : no); p["own"] = l.join('\n') + '\n'; }
    send(p, [=, this] { emit message(minutes ? tr("%1 ist für %2 Minuten erlaubt.").arg(d).arg(minutes) : allow ? tr("%1 ist jetzt erlaubt. Die Regel steht unter „Eigene Regeln“.").arg(d) : tr("%1 ist jetzt gesperrt. Die Regel steht unter „Eigene Regeln“.").arg(d), false); });
}
void DnsTab::searcher(QVBoxLayout *to)
{
    auto *c = card(to);
    auto *h = new QHBoxLayout;
    h->setSpacing(8);
    auto *in = new QLineEdit;
    in->setObjectName("try");
    in->setPlaceholderText(tr("Domain oder Link eingeben, zum Beispiel https://www.example.com/"));
    auto *out = text(tr("Zeigt, welche Regel für eine Domain gilt und aus welcher Liste sie kommt."), "mute", true);
    h->addWidget(in, 1);
    const auto search = [=, this] {
        QString name = in->text().trimmed();
        const QUrl url(name);
        if ((url.scheme() == "http" || url.scheme() == "https") && !url.host().isEmpty()) {
            name = url.host();
            in->setText(name);
        }
        if (name.isEmpty()) return;
        link().call("lists.find", {{"Name", name}}, [=, this, label = QPointer<QLabel>(out)](bool ok, const QString &error, const QJsonValue &value) {
            if (!label) return;
            if (!ok) {
                // Ein aelterer Dienst kennt lists.find noch nicht.
                link().call("test", {{"Name", name}}, [=, this](bool oldOK, const QString &, const QJsonValue &old) {
                    if (!label) return;
                    label->setText(oldOK ? verdict(link(), old.toObject()) : error);
                    tint(label, oldOK ? ui::Mute : ui::Up);
                });
                return;
            }
            const auto result = value.toObject();
            QStringList lines{verdict(link(), result)};
            const auto matches = result["matches"].toArray();
            for (const auto &entry : matches) {
                const auto row = entry.toObject();
                lines << (row["kind"].toString() == "allow" ? tr("Erlaubnisliste: %1") : tr("Sperrliste: %1")).arg(row["name"].toString());
            }
            if (matches.isEmpty()) lines << tr("Kein Eintrag in geladenen, eingeschalteten Listen.");
            if (!result["filterReady"].toBool()) lines << (result["filterError"].toString() == "integrity" ? tr("Filterstand beschädigt. Bitte Filter aktualisieren.") : tr("Filterstand nicht bereit."));
            label->setText(lines.join('\n'));
            tint(label, result["verdict"].toObject()["blocked"].toBool() && result["active"].toBool() ? Coral : ui::Mute);
        });
    };
    h->addWidget(button(tr("In Listen suchen"), search));
    connect(in, &QLineEdit::returnPressed, this, search);
    c->addLayout(h);
    c->addWidget(out);
}

QString dnsui::verdict(const DnsLink &l, const QJsonObject &r)
{
    const auto v = r["verdict"].toObject(); const QString why = v["reason"].toString(), rule = v["rule"].toString(), list = listName(&l, v["list"].toString()); QStringList t; if (r["rewrite"].toBool()) t << QObject::tr("Eine eigene DNS-Antwort gilt, noch vor allen Filtern.") + (r["answer"].toString().isEmpty() ? QString() : " " + r["answer"].toString()); else if (r["local"].toBool()) t << QObject::tr("Ein Name aus dem Heimnetz. Er geht nie an DNS-Server im Internet.");
    else if (why == "user-allow") t << QObject::tr("Erlaubt durch deine eigene Regel: %1").arg(rule); else if (why == "strict") t << QObject::tr("Blockiert, weil kein Programm eigenes DNS benutzen soll (Einstellungen)."); else if (why == "user-block") t << QObject::tr("Blockiert durch deine eigene Regel: %1").arg(rule); else if (why == "list-allow") t << QObject::tr("Erlaubt durch eine Ausnahme in der Liste %1: %2").arg(list, rule); else if (why == "wall") t << QObject::tr("Trotz Sperrliste erlaubt, damit Seiten den Werbeblocker nicht bemerken (Einstellungen): %1").arg(rule); else if (why == "list") t << QObject::tr("Blockiert durch die Liste %1: %2").arg(list, rule) << QObject::tr("Kategorie") + ": " + category(v["cat"].toString()); else t << QObject::tr("Zugelassen. Keine Regel trifft zu.");
    if (const QString o = r["only"].toString(); !o.isEmpty()) t << QObject::tr("Das gilt nur für Anfragen der Art %1.").arg(o); if (!r["active"].toBool() && v["blocked"].toBool()) t << QObject::tr("Der Werbeblocker ist gerade aus, deshalb gilt das im Moment nicht."); return t.join("\n");
}
void DnsTab::explainName(const QString &n) { link().call("test", {{"Name", n}}, [this, n](bool ok, const QString &e, const QJsonValue &v) { if (!ok) { emit message(e, true); return; } QMessageBox b(QMessageBox::NoIcon, n, verdict(link(), v.toObject()) + "\n\n" + tr("Reihenfolge: eigene Antwort, eigene Freigabe, Whitelist, eigene Sperre, Blacklist."), QMessageBox::Close, this); b.setTextFormat(Qt::PlainText); b.setTextInteractionFlags(Qt::TextSelectableByMouse); b.button(QMessageBox::Close)->setText(tr("Schließen")); b.exec(); }); }
void DnsTab::queryMenu(const QJsonObject &o, const QPoint &at)
{
    const QString n = o["name"].toString(), path = o["path"].toString(); if (n.isEmpty()) return; QMenu m(this); m.addAction(tr("Domain blockieren"), this, [=, this] { addRule(n, false); }); m.addAction(tr("Domain erlauben"), this, [=, this] { addRule(n, true); }); auto *t = m.addMenu(tr("Vorübergehend erlauben")); for (int x : {5, 15, 30, 60}) t->addAction(tr("%1 Minuten").arg(x), this, [=, this] { addRule(n, true, x); });
    m.addAction(tr("Welche Regel gilt?"), this, [=, this] { explainName(o["via"].toString().isEmpty() ? n : o["via"].toString()); }); m.addSeparator(); m.addAction(tr("Domain kopieren"), this, [n] { QGuiApplication::clipboard()->setText(n); }); m.addAction(tr("Aus dem DNS-Cache löschen"), this, [=, this] { link().call("cache.flush", {{"Name", n}}, [=, this](bool ok, const QString &e, const QJsonValue &) { emit message(ok ? tr("%1 wird beim nächsten Mal neu abgefragt.").arg(n) : e, !ok); }); });
    m.addSeparator(); m.addAction(tr("Verbindungen dazu anzeigen"), this, [=, this] { emit trafficWanted(n); }); m.addAction(tr("Programm in der Firewall zeigen"), this, [=, this] { emit firewallWanted(path); })->setEnabled(!path.isEmpty()); m.exec(at);
}

// ---- Dashboard
DnsDashboard::Tile DnsDashboard::tile(QBoxLayout *to, int sign, const QColor &c, const QString &name)
{
    auto *f = new QFrame; f->setObjectName("card"); auto *h = new QHBoxLayout(f); h->setContentsMargins(18, 12, 14, 12); h->setSpacing(16); h->addWidget(new Sign(Sign::Kind(sign), 28, c), 0, Qt::AlignVCenter); auto *v = new QVBoxLayout; v->setSpacing(1); Tile t; v->addWidget(text(name)); auto *n = new QHBoxLayout; n->setSpacing(8); n->addWidget(t.value = text("–")); t.value->setStyleSheet("font-size:22px;font-weight:600"); n->addWidget(t.extra = text({}), 0, Qt::AlignBottom); t.extra->setStyleSheet("font-size:14px;color:#ffb163;padding-bottom:3px"); n->addStretch(); v->addLayout(n); v->addWidget(t.sub = text({}, "mute")); h->addLayout(v, 1); to->addWidget(f, 1); return t;
}
Switch *DnsDashboard::option(QVBoxLayout *to, int sign, const QString &name, const QString &hint, const char *key)
{
    auto *h = new QHBoxLayout; h->setSpacing(14); h->addWidget(new Sign(Sign::Kind(sign), 24)); auto *v = new QVBoxLayout; v->setSpacing(0); auto *t = text(name); t->setStyleSheet("font-weight:600"); v->addWidget(t); v->addWidget(text(hint, "mute", true)); h->addLayout(v, 1); auto *s = new Switch(name); connect(s, &QAbstractButton::clicked, this, [=, this](bool on) { send({{key, on}}); }); h->addWidget(s); to->addLayout(h); return s;
}
DnsDashboard::DnsDashboard(Engine *e) : DnsTab(e)
{
    auto *outer = new QVBoxLayout(this); outer->setContentsMargins(0, 0, 0, 0); outer->setSpacing(8); auto *area = new QScrollArea; area->setWidgetResizable(true); area->setFrameShape(QFrame::NoFrame); auto *in = new QWidget; in->setObjectName("dnsIn"); area->setStyleSheet("QScrollArea,#dnsIn{background:transparent}"); area->setWidget(in); outer->addWidget(area, 1); auto *l = new QVBoxLayout(in); l->setContentsMargins(0, 0, 0, 0); l->setSpacing(12);
    auto *h = new QHBoxLayout; h->setSpacing(14); h->addWidget(m_shield = new Sign(Sign::Shield, 48)); h->addWidget(text(tr("DNS-Schutz"), "h2")); h->addWidget(m_on = new Switch(tr("DNS-Schutz"))); h->addWidget(m_state = text({}), 1); m_state->setStyleSheet("font-weight:600"); m_state->setWordWrap(true);
    h->addWidget(m_pause = button(tr("Schutz pausieren"), [this] { const auto go = [this](int n) { link().call("pause", {{"Minutes", n}}, [this](bool ok, const QString &t, const QJsonValue &) { if (!ok) emit message(t, true); link().poll(); }); }; if (link().status["pause"].toDouble()) return go(0); auto *m = pauseMenu(this, go); m->setAttribute(Qt::WA_DeleteOnClose); m->popup(m_pause->mapToGlobal(QPoint(0, m_pause->height() + 2))); })); h->addWidget(m_update = button(tr("Filter aktualisieren"), [this] { link().call("lists.update", {}, [this](bool ok, const QString &t, const QJsonValue &) { const int bad = link().status["listsBad"].toInt(); emit message(!ok ? t : bad ? tr("%1 Filterlisten ließen sich nicht aktualisieren. Der letzte gute Stand gilt weiter.").arg(bad) : tr("Die Filterlisten sind aktuell."), !ok || bad); link().poll(); }, 300000); m_update->setEnabled(false); link().poll(); })); l->addLayout(h); connect(m_on, &QAbstractButton::clicked, this, &DnsDashboard::toggle);
    l->addWidget(m_trouble = text({}, "", true)); m_trouble->setStyleSheet("color:#ffb163"); m_trouble->hide();
    auto *t = new QHBoxLayout; t->setSpacing(12); for (auto *&x : m_tiles) { x = new QBoxLayout(QBoxLayout::LeftToRight); x->setSpacing(12); t->addLayout(x, 1); } l->addLayout(t); m_tile[0] = tile(m_tiles[0], Sign::Database, ui::Text, tr("DNS-Anfragen")); m_tile[1] = tile(m_tiles[0], Sign::Block, Coral, tr("Blockiert")); m_tile[2] = tile(m_tiles[1], Sign::List, ui::Text, tr("Filterregeln")); m_tile[3] = tile(m_tiles[1], Sign::Clock, ui::Text, tr("Antwortzeit")); m_tile[3].value->setToolTip(tr("Mittlere Antwortzeit (Median) der DNS-Resolver. Antworten aus dem Cache zählen nicht mit."));
    m_mid = new QBoxLayout(QBoxLayout::LeftToRight); m_mid->setSpacing(12); auto *c = card(m_mid, 7); auto *ch = new QHBoxLayout; ch->addWidget(text(tr("DNS-Aktivität"), "big")); ch->addSpacing(12); m_span = new QButtonGroup(this); for (const auto &[n, s] : {std::pair{1, tr("1 Stunde")}, {24, tr("24 Stunden")}, {168, tr("7 Tage")}, {720, tr("30 Tage")}}) { auto *b = new QPushButton(s); b->setCheckable(true); b->setProperty("chip", true); b->setChecked(n == 24); m_span->addButton(b, n); ch->addWidget(b); } connect(m_span, &QButtonGroup::idClicked, this, [this](int n) { m_hours = n; m_ticks = 0; refresh(); }); ch->addStretch(); for (const auto &[k, s] : {std::pair{ui::Down, tr("Zugelassen")}, {Coral, tr("Blockiert")}}) { ch->addWidget(new Sign(Sign::Dot, 14, k)); ch->addWidget(text(s, "mute")); } c->addLayout(ch); c->addWidget(m_chart = new DnsChart, 1); m_chart->setAccessibleName(tr("DNS-Aktivität"));
    c = card(m_mid, 4, tr("Blockierungen nach Kategorie")); c->addWidget(m_bars = new DnsBars, 1); m_bars->setAccessibleName(tr("Blockierungen nach Kategorie")); l->addLayout(m_mid, 5);
    m_low = new QBoxLayout(QBoxLayout::LeftToRight); m_low->setSpacing(12); c = card(m_low, 6, tr("Letzte DNS-Abfragen")); m_log = new Table({tr("Zeit"), tr("Domain"), tr("Programm"), tr("Status")}, 1, tr("Noch keine Anfragen."), 28); m_log->widths({90, 0, 170, 150}); m_log->setMinimumHeight(190); c->addWidget(m_log, 1); connect(m_log, &QWidget::customContextMenuRequested, this, [this](const QPoint &p) { const auto *i = m_log->itemAt(p); if (i && i->row() < m_rows.size()) queryMenu(m_rows[i->row()].toObject(), m_log->viewport()->mapToGlobal(p)); }); connect(m_log, &QTableWidget::cellDoubleClicked, this, [this](int r, int) { if (r < m_rows.size()) explainName(m_rows[r].toObject()["name"].toString()); });
    c = card(m_low, 5, tr("Aktive Resolver")); m_res = new Table({tr("Resolver"), tr("Adresse"), tr("Protokoll"), tr("Antwortzeit")}, 0, {}, 32); m_res->widths({0, 130, 90, 100}); m_res->setMinimumHeight(98); c->addWidget(m_res, 1); connect(m_res, &QTableWidget::cellDoubleClicked, this, [this] { emit tabWanted(1); });
    m_filter = option(c, Sign::Shield, tr("Werbeblocker"), tr("Sperrt Werbung, Tracking und gefährliche Seiten nach Filterlisten"), "filter"); m_prefetch = option(c, Sign::Globe, tr("DNS-Prefetch"), tr("Erneuert oft benutzte Namen, kurz bevor sie ablaufen"), "prefetch"); m_failover = option(c, Sign::Swap, tr("Automatischer Failover"), tr("Wechselt bei einem Ausfall zum nächsten gewählten Resolver"), "failover"); l->addLayout(m_low, 6);
    auto *s = new QHBoxLayout; s->setSpacing(8); s->addWidget(m_dot = new Sign(Sign::Dot, 14)); s->addWidget(m_service = text({})); s->addSpacing(14); s->addWidget(new Sign(Sign::Database, 16)); s->addWidget(m_cache = text({})); s->addStretch(); s->addWidget(m_listDot = new Sign(Sign::Check, 16)); s->addWidget(m_lists = text({})); outer->addLayout(s);
    keep::group(e, "dns/span", m_span);
}
void DnsDashboard::resizeEvent(QResizeEvent *e) { DnsTab::resizeEvent(e); const auto d = width() < 1000 ? QBoxLayout::TopToBottom : QBoxLayout::LeftToRight; m_mid->setDirection(d); m_low->setDirection(d); for (auto *t : m_tiles) t->setDirection(width() < 900 ? QBoxLayout::TopToBottom : QBoxLayout::LeftToRight); }
void DnsDashboard::toggle(bool on) { m_on->setChecked(link().on()); auto *p = qobject_cast<DnsPage *>(parentWidget() ? parentWidget()->parentWidget() : nullptr); if (p) p->turn(on); }
void DnsDashboard::refresh()
{
    const auto &l = link(); const auto &s = l.status; const bool live = l.state() == DnsLink::Online, on = l.on(), paused = s["pause"].toDouble() != 0; m_on->setChecked(on); m_on->setEnabled(!l.busy() && l.state() != DnsLink::Missing); put(m_state, DnsPage::stateText(l)); const QColor k = !on ? ui::Mute : l.filtering() ? ui::Down : ui::Up; tint(m_state, k); m_shield->set(k); m_shield->pulse(l.filtering());
    const auto bad = l.troubles(); put(m_trouble, bad.join("\n")); m_trouble->setVisible(!bad.isEmpty()); m_pause->setEnabled(on && s["filter"].toBool()); m_pause->setText(paused ? tr("Schutz fortsetzen") : tr("Schutz pausieren")); m_pause->setToolTip(tr("Pausiert nur das Blockieren. Der DNS-Dienst beantwortet weiter alle Anfragen.")); const bool loading = s["listsBusy"].toBool(); m_update->setEnabled(live && !loading); m_update->setText(loading ? tr("Wird aktualisiert …") : tr("Filter aktualisieren"));
    for (auto [w, key] : {std::pair{m_filter, "filter"}, {m_prefetch, "prefetch"}, {m_failover, "failover"}}) { w->setEnabled(live); w->setChecked(live && l.config[key].toBool()); } if (live) roll(m_tile[2].value, s["rules"].toDouble(), number); else put(m_tile[2].value, "–"); put(m_tile[2].sub, live ? tr("ohne Doppelte") : QString());
    QJsonArray r; for (const auto &row : s["resolvers"].toArray()) { const QString state = row.toObject()["state"].toString(); if (state != "unused" && state != "disabled") r.append(row); } m_res->begin(int(r.size())); for (int i = 0; i < r.size(); ++i) { const auto o = r[i].toObject(); const QString st = o["state"].toString(); m_res->key(i, o["id"].toString()); m_res->cell(i, 0, o["name"].toString(), o["name"].toString() + "\n" + health(st) + (o["detail"].toString().isEmpty() ? QString() : "\n" + o["detail"].toString()))->setIcon(Sign::icon(Sign::Dot, healthColor(st))); m_res->cell(i, 1, o["addr"].toString()); m_res->cell(i, 2, protocol(o["proto"].toString())); const double t = o["ms"].toDouble(-1) >= 0 ? o["ms"].toDouble(-1) : o["lastRttMs"].toDouble(-1); m_res->cell(i, 3, st == "down" ? health(st) : ms(t))->setForeground(st == "down" ? Coral : t < 0 ? ui::Mute : ui::Down); } m_res->end(); m_res->setHint(live ? tr("Noch kein Resolver gewählt.") : QString());
    m_dot->set(on && s["active"].toBool() ? ui::Down : live ? ui::Mute : ui::Up); m_dot->pulse(on && s["active"].toBool()); put(m_service, tr("DNS-Dienst: %1").arg(l.state() == DnsLink::Missing ? tr("fehlt") : l.state() == DnsLink::None ? tr("nicht eingerichtet") : l.state() == DnsLink::Stopped ? tr("angehalten") : !live ? tr("startet …") : on ? tr("aktiv") : tr("bereit"))); put(m_cache, live ? tr("DNS-Cache: %1 Einträge (%2)").arg(number(s["cache"].toDouble()), ui::size(s["cacheSize"].toDouble())) : tr("DNS-Cache: –"));
    const double up = s["updated"].toDouble(); m_listDot->set(!live || up <= 0 ? ui::Mute : s["listsBad"].toInt() ? ui::Up : ui::Down); put(m_lists, up > 0 ? tr("Filterlisten: zuletzt aktualisiert %1").arg(when(up)) : tr("Filterlisten: noch nicht geladen"));
    if (!live) { m_ticks = 0; m_newest = 0; m_rows = {}; m_log->begin(0); m_log->end(); m_chart->set({}); m_bars->set({}); for (int i : {0, 1, 3}) { put(m_tile[i].value, "–"); put(m_tile[i].extra, {}); put(m_tile[i].sub, {}); } return; }
    if (m_ticks++ % 3 == 0) fillStats(); if (m_asking) return; m_asking = true;
    link().call("log", {{"Limit", 12}}, [this](bool ok, const QString &, const QJsonValue &v) { m_asking = false; if (!ok || (m_rows == v["rows"].toArray() && !m_rows.isEmpty())) return; m_rows = v["rows"].toArray(); m_log->setHint(link().config["log"].toBool() ? tr("Noch keine Anfragen.") : tr("Der Abfrageverlauf ist ausgeschaltet.")); m_log->begin(int(m_rows.size()));
        for (int i = 0; i < m_rows.size(); ++i) { const auto o = m_rows[i].toObject(); const QString res = o["result"].toString(), app = o["app"].toString(), client = o["client"].toString(); m_log->key(i, QString::number(o["id"].toDouble(), 'f', 0)); m_log->cell(i, 0, when(o["t"].toDouble(), true)); m_log->cell(i, 1, o["name"].toString(), o["name"].toString() + " (" + o["type"].toString() + ")"); auto *a = m_log->cell(i, 2, !client.isEmpty() ? client : app.isEmpty() ? tr("Unbekannt") : app, o["path"].toString()); a->setIcon(app.isEmpty() ? QIcon() : ui::icon(o["path"].toString())); a->setForeground(app.isEmpty() && client.isEmpty() ? ui::Mute : ui::Text); auto *x = m_log->cell(i, 3, dnsui::result(res)); x->setForeground(resultColor(res)); x->setIcon(Sign::icon(res == "blocked" ? Sign::Block : res == "timeout" || res == "failure" ? Sign::Clock : Sign::Check, resultColor(res))); if (m_newest > 0 && o["id"].toDouble() > m_newest) m_log->glow(QString::number(o["id"].toDouble(), 'f', 0), resultColor(res)); } m_log->end(); m_newest = m_rows.isEmpty() ? 0 : m_rows[0].toObject()["id"].toDouble(); });
}
void DnsDashboard::fillStats()
{
    const int h = m_hours; link().call("stats", {{"Hours", h}}, [this, h](bool ok, const QString &, const QJsonValue &v) { if (!ok || h != m_hours) return; const auto s = v.toObject(), sum = s["sum"].toObject(); const double n = sum["n"].toDouble(), b = sum["b"].toDouble(); const QString span = h == 1 ? tr("letzte Stunde") : h == 24 ? tr("letzte 24 Stunden") : h == 168 ? tr("letzte 7 Tage") : tr("letzte 30 Tage");
        roll(m_tile[0].value, n, number); put(m_tile[0].sub, span); roll(m_tile[1].value, b, number); put(m_tile[1].extra, n > 0 ? "(" + percent(b, n) + ")" : QString()); put(m_tile[1].sub, span); const double med = s["median"].toDouble(-1), p95 = s["p95"].toDouble(-1); if (med < 0) put(m_tile[3].value, "–"); else roll(m_tile[3].value, med, [med](double v) { return QLocale().toString(v, 'f', med < 10 ? 1 : 0) + " ms"; }); put(m_tile[3].sub, p95 < 0 ? span : "95 % < " + ms(p95)); m_chart->set(s); m_bars->set(n > 0 ? s["cats"].toObject() : QJsonObject()); });
}

// ---- Erstes Einschalten
DnsSetup::DnsSetup(Engine *e, QWidget *parent) : QDialog(parent), m_e(e)
{
    setWindowTitle(tr("DNS-Schutz einschalten")); setAttribute(Qt::WA_DeleteOnClose); auto *l = new QVBoxLayout(this); l->setContentsMargins(22, 20, 22, 18); l->setSpacing(12); setMinimumWidth(560);
    l->addWidget(text(tr("NetMonitor richtet einen Windows-Dienst ein und trägt ihn als DNS-Server deiner Netzwerkadapter ein. Beim Ausschalten kommt die alte Einstellung zurück."), "", true)); auto *f = new QFormLayout; f->setHorizontalSpacing(16); f->setVerticalSpacing(10); m_resolver = new QComboBox; const auto &c = e->dns.config; if (c["custom"].toBool() && !c["upstreams"].toArray().isEmpty()) m_resolver->addItem(tr("Meine Auswahl unter DNS-Resolver"), "own"); m_resolver->addItem(tr("Wie bisher: DNS deines Routers (unverschlüsselt)"), "router");
    static const struct { const char *id, *name, *doh, *boot, *policy; } known[] = {{"cloudflare-doh", "Cloudflare", "https://cloudflare-dns.com/dns-query", "1.1.1.1 1.0.0.1 2606:4700:4700::1111", "none"}, {"quad9-doh", "Quad9", "https://dns.quad9.net/dns-query", "9.9.9.9 149.112.112.112 2620:fe::fe", "security"}, {"google-doh", "Google Public DNS", "https://dns.google/dns-query", "8.8.8.8 8.8.4.4 2001:4860:4860::8888", "none"}};
    for (const auto &k : known) m_resolver->addItem(tr("%1, verschlüsselt (DoH)").arg(k.name), QJsonObject{{"id", k.id}, {"name", k.name}, {"addr", k.doh}, {"bootstrap", QJsonArray::fromStringList(QString(k.boot).split(' '))}, {"policy", k.policy}, {"on", true}}); m_profile = new QComboBox; m_profile->addItem(tr("Ausgewogen"), "normal"); m_profile->addItem(tr("Minimal"), "light"); m_profile->addItem(tr("Aggressiv (sperrt eher zu viel)"), "pro"); m_profile->addItem(tr("Meine Auswahl unter Blacklist"), ""); if (e->dns.state() == DnsLink::Online && !c["lists"].toArray().isEmpty()) for (const auto &x : c["lists"].toArray()) if (x.toObject()["on"].toBool()) { const int i = m_profile->findData(c["profile"].toString()); m_profile->setCurrentIndex(i < 0 ? 3 : i); break; }
    f->addRow(tr("DNS-Resolver"), m_resolver); f->addRow(tr("Filterprofil"), m_profile); l->addLayout(f); l->addWidget(m_auto = new QCheckBox(tr("Dienst mit Windows starten, auch ohne NetMonitor"))); m_auto->setChecked(e->dns.state() != DnsLink::Online || e->dns.status["auto"].toBool());
    l->addWidget(text(tr("Gut zu wissen: Der Filter sperrt ganze Domains. Werbung in YouTube-Videos kommt von denselben Servern wie die Videos und bleibt deshalb. Der Schutz gilt für alle Programme; einen fest im Browser eingetragenen DNS-Anbieter musst du dort abschalten."), "mute", true)); l->addWidget(m_state = text({}, "", true)); m_state->hide();
    auto *b = new QHBoxLayout; b->addStretch(); b->addWidget(m_no = button(tr("Abbrechen"), [this] { reject(); })); b->addWidget(m_yes = button(tr("Einschalten"), [this] { go(); })); m_yes->setObjectName("primary"); l->addLayout(b);
}
void DnsSetup::go()
{
    m_running = true; for (QWidget *w : std::initializer_list<QWidget *>{m_yes, m_no, m_resolver, m_profile, m_auto}) w->setEnabled(false); tint(m_state, ui::Mute); m_state->setText(tr("Wird eingerichtet und geprüft …")); m_state->show(); QJsonObject c{{"filter", true}}; const auto v = m_resolver->currentData(); if (v.toString() == "router") c["custom"] = false; else if (v.toString() != "own") { c["custom"] = true; const auto one = v.toJsonObject(); QJsonArray a{one}; for (const auto &x : m_e->dns.config["upstreams"].toArray()) if (x.toObject()["addr"] != one["addr"]) { auto o = x.toObject(); o["on"] = false; a << o; } c["upstreams"] = a; }
    m_e->dns.enable(c, m_profile->currentData().toString(), m_auto->isChecked(), [me = QPointer<DnsSetup>(this)](bool ok, const QString &err, const QJsonValue &) { if (!me) return; me->m_running = false; if (ok) { emit me->message(tr("Der DNS-Schutz ist an."), false); me->accept(); return; } for (QWidget *w : std::initializer_list<QWidget *>{me->m_yes, me->m_no, me->m_resolver, me->m_profile, me->m_auto}) w->setEnabled(true); tint(me->m_state, ui::Up); me->m_state->setText(err); });
}

// ---- Seite
DnsPage::DnsPage(Engine *e) : m_e(e)
{
    setObjectName("page"); auto *l = new QVBoxLayout(this); l->setContentsMargins(20, 6, 20, 10); l->setSpacing(12); auto *h = new QHBoxLayout; h->setSpacing(0); h->addWidget(m_left = button("‹", [this] { m_bar->horizontalScrollBar()->setValue(m_bar->horizontalScrollBar()->value() - 200); })); m_bar = new QScrollArea; m_bar->setFrameShape(QFrame::NoFrame); m_bar->setWidgetResizable(true); m_bar->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff); m_bar->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff); m_bar->setStyleSheet("QScrollArea,#dnsBar{background:transparent}"); h->addWidget(m_bar, 1); h->addWidget(m_right = button("›", [this] { m_bar->horizontalScrollBar()->setValue(m_bar->horizontalScrollBar()->value() + 200); })); l->addLayout(h);
    for (auto *b : {m_left, m_right}) { b->setFixedWidth(28); b->setStyleSheet("padding:4px 0"); } m_left->setAccessibleName(tr("Weiter links")); m_right->setAccessibleName(tr("Weiter rechts")); auto *in = new QWidget; in->setObjectName("dnsBar"); auto *t = new QHBoxLayout(in); t->setContentsMargins(0, 0, 0, 0); t->setSpacing(2); m_group = new QButtonGroup(this); m_tabs = new QStackedWidget;
    auto *history = new DnsHistory(e); auto *apps = new DnsApps(e); const std::pair<QString, DnsTab *> tabs[] = {{tr("Dashboard"), new DnsDashboard(e)}, {tr("DNS-Resolver"), new DnsResolvers(e)}, {tr("Blacklist"), new DnsLists(e, false)}, {tr("Whitelist"), new DnsLists(e, true)}, {tr("Eigene Regeln"), new DnsOwn(e)}, {tr("Abfrageverlauf"), history}, {tr("Anwendungen"), apps}, {tr("DNS-Rewrite"), new DnsRewrites(e)}, {tr("DNS-Cache"), new DnsCacheTab(e)}, {tr("Einstellungen"), new DnsSettings(e)}}; int i = 0;
    for (const auto &[n, w] : tabs) { auto *b = new QPushButton(n); b->setCheckable(true); b->setProperty("tab", true); { QFont f = b->font(); f.setPixelSize(13); f.setBold(true); b->setMinimumWidth(QFontMetrics(f).horizontalAdvance(n) + 26); } b->setChecked(!i); m_group->addButton(b, i++); t->addWidget(b); m_tabs->addWidget(w); connect(w, &DnsTab::message, this, &DnsPage::message); connect(w, &DnsTab::firewallWanted, this, &DnsPage::firewallWanted); connect(w, &DnsTab::trafficWanted, this, &DnsPage::trafficWanted); connect(w, &DnsTab::adaptersWanted, this, &DnsPage::adaptersWanted); connect(w, &DnsTab::widgetWanted, this, &DnsPage::widgetWanted); connect(w, &DnsTab::tabWanted, this, &DnsPage::showTab); }
    connect(apps, &DnsApps::historyWanted, this, [=, this](const QString &a) { history->only(a); showTab(5); }); t->addStretch(); m_bar->setWidget(in); m_bar->setFixedHeight(in->sizeHint().height() + 2); connect(m_group, &QButtonGroup::idClicked, this, &DnsPage::showTab); connect(m_bar->horizontalScrollBar(), &QAbstractSlider::rangeChanged, this, &DnsPage::arrows); connect(m_bar->horizontalScrollBar(), &QAbstractSlider::valueChanged, this, &DnsPage::arrows); l->addWidget(m_tabs, 1); arrows();
}
void DnsPage::arrows() { auto *b = m_bar->horizontalScrollBar(); const bool need = m_bar->widget() && m_bar->widget()->minimumSizeHint().width() > width() - 40; m_left->setVisible(need); m_right->setVisible(need); m_left->setEnabled(b->value() > 0); m_right->setEnabled(b->value() < b->maximum()); }
void DnsPage::showTab(int i) { m_group->button(i)->setChecked(true); m_bar->ensureWidgetVisible(m_group->button(i), 30, 0); m_tabs->setCurrentIndex(i); }
void DnsPage::refreshTab() { if (isVisible()) static_cast<DnsTab *>(m_tabs->currentWidget())->refresh(); }
int DnsPage::current() const { return m_tabs->currentIndex(); }
QString DnsPage::stateText(const DnsLink &l)
{
    if (l.busy()) return tr("Einen Moment …"); if (!l.on()) return l.state() == DnsLink::Waiting ? tr("Der Dienst startet …") : tr("Ausgeschaltet"); const double p = l.status["pause"].toDouble(); if (!l.status["filter"].toBool()) return tr("DNS läuft, Werbeblocker aus"); return p < 0 ? tr("Blockieren pausiert, DNS läuft weiter") : p > 0 ? tr("Blockieren pausiert bis %1, DNS läuft weiter").arg(when(p)) : tr("Aktiviert");
}
void DnsPage::turn(bool on)
{
    if (on) { if (m_e->dns.on() || m_e->dns.busy()) return; if (m_setup) { m_setup->raise(); return; } m_setup = new DnsSetup(m_e, window()); connect(m_setup, &DnsSetup::message, this, &DnsPage::message); m_setup->open(); return; }
    m_e->dns.call("deactivate", {}, [this](bool ok, const QString &t, const QJsonValue &) { emit message(ok ? tr("Der DNS-Schutz ist aus. Windows benutzt wieder den alten DNS-Server.") : t, !ok); m_e->dns.poll(); }, 60000);
}
void DnsPage::pause(int m) { m_e->dns.call("pause", {{"Minutes", m}}, [this](bool ok, const QString &t, const QJsonValue &) { if (!ok) emit message(t, true); m_e->dns.poll(); }); }
void DnsPage::profile(const QString &p) { m_e->dns.call("profile", {{"Profile", p}}, [this](bool ok, const QString &t, const QJsonValue &) { if (!ok) emit message(t, true); m_e->dns.poll(); }); }
void DnsPage::restart() { m_e->dns.call("restart", {}, [this](bool ok, const QString &t, const QJsonValue &) { emit message(ok ? tr("Der DNS-Dienst hat alle Verbindungen neu aufgebaut.") : t, !ok); m_e->dns.poll(); }, 60000); }
