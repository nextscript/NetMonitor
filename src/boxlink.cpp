#include "boxlink.h"
#include "dnstest.h"
#include <QAuthenticator>
#include <QHostInfo>
#include <QJsonDocument>
#include <QNetworkProxy>
#include <QPointer>
#include <QRegularExpression>
#include <QXmlStreamReader>
#include <cmath>
#include <utility>

namespace home {
static qint64 now() { return QDateTime::currentMSecsSinceEpoch(); }

Description description(const QByteArray &xml)
{
    Description d; QXmlStreamReader x(xml); Service s; bool system = false;
    while (!x.atEnd()) {
        const auto t = x.readNext(); const auto n = x.name();
        if (t == QXmlStreamReader::EndElement) { if (n == u"service") { if (!s.type.isEmpty() && !s.control.isEmpty()) d.services.push_back(s); s = {}; } else if (n == u"systemVersion") system = false; }
        if (t != QXmlStreamReader::StartElement) continue;
        const auto text = [&x] { return x.readElementText(QXmlStreamReader::SkipChildElements).trimmed(); };
        if (n == u"serviceType") s.type = text(); else if (n == u"controlURL") s.control = text(); else if (n == u"SCPDURL") s.scpd = text(); else if (n == u"systemVersion") system = true;
        else if (system && n == u"Display") d.firmware = text(); else if (d.model.isEmpty() && n == u"modelName") d.model = text(); else if (d.id.isEmpty() && n == u"UDN") d.id = text(); }
    d.valid = !x.hasError() && !xml.isEmpty(); return d;
}
std::vector<Service> services(const QByteArray &xml, QString *model) { const auto d = description(xml); if (model && model->isEmpty()) *model = d.model; return d.services; }
QStringList actions(const QByteArray &scpd)
{
    QStringList r; QXmlStreamReader x(scpd); bool open = false; // auch Argumente haben einen Namen, gemeint ist nur der erste je Aktion
    while (!x.atEnd()) if (x.readNext() == QXmlStreamReader::StartElement) { if (x.name() == u"action") open = true; else if (open && x.name() == u"name") { r << x.readElementText(QXmlStreamReader::SkipChildElements).trimmed(); open = false; } }
    return x.hasError() ? QStringList() : r;
}
QString lastUser(const QByteArray &xml)
{
    QString first; QXmlStreamReader x(xml); while (!x.atEnd()) if (x.readNext() == QXmlStreamReader::StartElement && x.name() == u"Username") { const bool last = x.attributes().value("last_user") == u"1"; const QString n = x.readElementText(QXmlStreamReader::SkipChildElements).trimmed(); if (last) return n; if (first.isEmpty()) first = n; } return x.hasError() ? QString() : first;
}
QString targetHost(const QString &input, int port, QString *error)
{
    const auto bad = [&](const QString &t) { if (error) *error = t; return QString(); }; if (error) error->clear(); const QString t = input.trimmed(); if (t.isEmpty()) return {};
    if (const QHostAddress a(t); !a.isNull()) return a.protocol() == QHostAddress::IPv4Protocol && t.count('.') != 3 ? bad(QObject::tr("Das ist keine gültige Adresse. Beispiele: fritz.box oder 192.168.178.1")) : dnst::homeAddress(t) ? a.toString() : bad(QObject::tr("%1 liegt nicht im Heimnetz. NetMonitor meldet sich nur an lokalen Routern an.").arg(t));
    const bool scheme = t.contains("://"); const QUrl u(scheme ? t : "http://" + t, QUrl::StrictMode); const QString s = u.scheme(), host = u.host();
    if (!u.isValid() || host.isEmpty() || (s != "http" && s != "https")) return bad(QObject::tr("Das ist keine gültige Adresse. Beispiele: fritz.box oder 192.168.178.1"));
    if (!u.userInfo().isEmpty() || t.contains('@')) return bad(QObject::tr("Bitte ohne Zugangsdaten in der Adresse. Benutzername und Kennwort haben eigene Felder."));
    if (u.port() != -1 && u.port() != port) return bad(QObject::tr("Port %1 wird nicht unterstützt. Bitte nur den Namen oder die IP-Adresse eingeben.").arg(u.port()));
    if (!QStringList{"", "/", "/tr64desc.xml", "/igddesc.xml"}.contains(u.path()) || u.hasQuery() || u.hasFragment()) return bad(QObject::tr("Bitte nur den Namen oder die IP-Adresse eingeben, ohne den Teil nach dem Schrägstrich."));
    if (QHostAddress a(host); !a.isNull()) return dnst::homeAddress(host) ? a.toString() : bad(QObject::tr("%1 liegt nicht im Heimnetz. NetMonitor meldet sich nur an lokalen Routern an.").arg(host));
    static const QRegularExpression name("^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$"), digits("^[0-9.]+$"); if (!name.match(host).hasMatch() || digits.match(host).hasMatch()) return bad(QObject::tr("Das ist keine gültige Adresse. Beispiele: fritz.box oder 192.168.178.1"));
    return host;
}
double Meter::add(quint64 bytes, qint64 ns)
{
    if (m_ns >= 0 && ns > m_ns && ns - m_ns < Min) return -1; // zu dicht, die Basis bleibt
    const bool ok = m_ns >= 0 && ns > m_ns && ns - m_ns <= Max && bytes >= m_bytes; const double r = ok ? double(bytes - m_bytes) * 8 / (double(ns - m_ns) / 1e9) / 1e6 : -1; m_bytes = bytes; m_ns = ns; return r;
}

RouterLink::RouterLink(QObject *parent) : QObject(parent)
{
    m_clock.start(); m_ssdp.setProxy(QNetworkProxy::NoProxy); m_ssdpWait.setSingleShot(true); m_liveTimer.setSingleShot(true); connect(&m_liveTimer, &QTimer::timeout, this, &RouterLink::measure); cancel();
    connect(&m_ssdpWait, &QTimer::timeout, this, [this] { m_igdBusy = false; finish(Igd, m_igdState, m_igdError); reached(); wanDone(false, false); m_planned = false; });
    connect(&m_ssdp, &QUdpSocket::readyRead, this, [this] { while (m_ssdp.hasPendingDatagrams()) { QByteArray d(int(m_ssdp.pendingDatagramSize()), 0); QHostAddress from; m_ssdp.readDatagram(d.data(), d.size(), &from); static const QRegularExpression re("^location:\\s*(\\S+)", QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
        const QUrl u(re.match(QString::fromLatin1(d)).captured(1)); if (m_ssdpWait.isActive() && !m_ip.isEmpty() && from.toString() == m_ip && u.scheme() == "http" && u.host() == m_ip) { m_ssdpWait.stop(); describeIgd(u); } } }); // nur der gewählte Router
}
RouterLink::~RouterLink() { blockSignals(true); cancel(); }

// ---- Zustand
void RouterLink::cancel() // alles Laufende verwerfen; späte Antworten erkennt man an der alten Generation
{
    ++m_gen; const auto open = std::exchange(m_active, {}); for (auto *r : open) r->abort(); m_ssdpWait.stop(); m_liveTimer.stop(); m_lookup = m_trBusy = m_igdBusy = m_loginBusy = m_wanBusy = m_listBusy = m_measuring = false; for (auto &c : m_check) if (c.state == Busy) c.state = Idle;
    if (m_net) m_net->deleteLater(); m_net = new QNetworkAccessManager(this); m_net->setProxy(QNetworkProxy::NoProxy); m_net->setRedirectPolicy(QNetworkRequest::ManualRedirectPolicy); // ein neuer Verwalter kennt keine alte Anmeldung
    connect(m_net, &QNetworkAccessManager::authenticationRequired, this, [this](QNetworkReply *r, QAuthenticator *a) { if (r->property("tried").toBool() || !r->property("login").toBool() || m_pass.isEmpty() || r->url().host() != m_base.host() || r->url().port() != m_base.port()) return; r->setProperty("tried", true); a->setUser(m_user.isEmpty() ? m_name : m_user); a->setPassword(m_pass); }); // nur ein Versuch: die FRITZ!Box sperrt nach Fehlversuchen
}
void RouterLink::clear()
{
    cancel(); m_tr.clear(); m_igd.clear(); m_base.clear(); m_igdBase.clear(); m_ip.clear(); m_lastIp.clear(); m_id.clear(); m_name.clear(); m_boxFirmware.clear(); m_netError.clear(); m_igdError.clear(); m_wanError.clear(); m_info = {}; m_answered = false; for (auto &c : m_check) c = {}; m_log.clear();
    m_ways.clear(); m_planned = false; m_fails = 0; m_source = None; m_down = m_up = -1; m_meterDown.reset(); m_meterUp.reset(); m_meterWay = -1; m_samples.clear(); if (m_bad) m_check[Login] = {Denied, 0, 0, tr("Anmeldung an der FRITZ!Box abgelehnt. Benutzername und Kennwort prüfen.")};
}
void RouterLink::begin(Area a) { auto &c = m_check[a]; c.tried = now(); if (c.state != Ok && c.state != Busy) { c.state = Busy; emit changed(); } }
void RouterLink::finish(Area a, State s, const QString &error) { auto &c = m_check[a]; c.state = s; c.error = error; if (!c.tried) c.tried = now(); if (s == Ok) c.ok = now(); if (a == Traffic) emit measured(); else emit changed(); }
qint64 RouterLink::updated() const { qint64 t = 0; for (int a : {Tr64, Igd, Login, Wan}) t = std::max(t, m_check[a].ok); return t; }
void RouterLink::start() { m_run = true; m_ssdp.bind(QHostAddress::AnyIPv4, 0); refresh(); if (m_live) kick(); }
void RouterLink::stop() { m_run = false; cancel(); }
void RouterLink::setTarget(const QString &host, const QString &error)
{
    if (m_demo || (m_set && host == m_host && error == m_hostError)) return; m_set = true; m_host = host; m_hostError = error; clear(); emit changed(); refresh(); if (m_live) schedule(0);
}
void RouterLink::reset() { if (m_demo) return; clear(); emit changed(); refresh(); if (m_live) schedule(0); }
void RouterLink::setLogin(const QString &user, const QString &pass, const QString &trust, bool rejected)
{
    const bool viaTr = m_igd.empty(); cancel(); m_user = user; m_name.clear(); m_pass = pass; m_trust = trust; m_bad = rejected; for (int a : {Login, Hosts, Mesh}) m_check[a] = {}; if (m_bad) m_check[Login] = {Denied, now(), 0, tr("Anmeldung an der FRITZ!Box abgelehnt. Benutzername und Kennwort prüfen.")};
    m_info.login = false; m_info.devices = -1; m_info.uptime = -1; m_info.firmware = m_boxFirmware; if (viaTr) { m_check[Wan] = {}; m_check[Traffic] = {}; m_info.status.clear(); m_info.ip.clear(); m_info.ip6.clear(); m_info.online = -1; m_info.down = m_info.up = -1; m_source = None; m_down = m_up = -1; m_samples.clear(); } // ohne IGD kamen diese Werte über die alte Anmeldung
    m_planned = false; emit changed(); refresh(); if (m_live) schedule(0);
}
void RouterLink::hold(bool on) { if (m_hold == on || m_demo) return; m_hold = on; if (on) { cancel(); emit changed(); } else { refresh(); if (m_live) schedule(0); } }

// ---- Anfragen
void RouterLink::note(const QString &service, const QString &action, const Reply &r, const QString &text) { m_log.push_back({now(), service, action, r.net, r.http, r.soap, text.isEmpty() ? r.ok ? tr("in Ordnung") : r.error : text}); if (m_log.size() > 60) m_log.pop_front(); }
void RouterLink::send(const QUrl &base, const QString &path, const QByteArray &body, const QString &service, const QString &action, bool login, Done done)
{
    const QUrl u = base.resolved(QUrl(path)); if (u.scheme() != "http" || u.host() != base.host() || u.port() != base.port() || !u.userInfo().isEmpty()) { Reply r; r.error = tr("Der Router nennt eine fremde Adresse. NetMonitor fragt dort nicht nach."); note(service, action, r); return done(r); }
    QNetworkRequest q(u); q.setTransferTimeout(timeout); q.setHeader(QNetworkRequest::UserAgentHeader, "NetMonitor"); q.setAttribute(QNetworkRequest::CookieSaveControlAttribute, QNetworkRequest::Manual); if (!body.isEmpty()) { q.setHeader(QNetworkRequest::ContentTypeHeader, "text/xml; charset=\"utf-8\""); q.setRawHeader("SOAPAction", '"' + (service + '#' + action).toUtf8() + '"'); }
    auto *r = body.isEmpty() ? m_net->get(q) : m_net->post(q, body); r->setProperty("login", login); m_active.push_back(r); connect(r, &QNetworkReply::readyRead, r, [r] { if (r->bytesAvailable() > 4 << 20) { r->setProperty("big", true); r->abort(); } });
    connect(r, &QNetworkReply::finished, this, [this, r, done, gen = m_gen, soap = !body.isEmpty(), service, action, where = u.host() + ':' + QString::number(u.port())] {
        r->deleteLater(); if (gen != m_gen) return; std::erase(m_active, r); Reply x; x.http = r->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt(); if (r->isOpen()) x.data = r->readAll(); const auto e = r->error();
        if (!x.http || r->property("big").toBool()) { x.http = 0; x.net = e; x.error = where + ": " + (r->property("big").toBool() ? tr("Antwort zu groß") : e == QNetworkReply::ConnectionRefusedError ? tr("Verbindung abgelehnt") : e == QNetworkReply::OperationCanceledError || e == QNetworkReply::TimeoutError ? tr("Zeitüberschreitung") : e == QNetworkReply::HostNotFoundError ? tr("Name nicht gefunden") : e == QNetworkReply::RemoteHostClosedError ? tr("Verbindung vom Router beendet") : tr("nicht erreichbar (Netzwerkfehler %1)").arg(int(e))); }
        else { if (e != QNetworkReply::NoError) x.net = e; if (soap) x.v = soapValues(x.data);
            if (soap && x.v.contains("errorCode")) { x.soap = x.v["errorCode"].toInt(); x.error = tr("%1 meldet Fehler %2 (%3)").arg(action).arg(x.soap).arg(x.v.value("errorDescription").left(80)); }
            else if (x.http >= 300 && x.http < 400) x.error = tr("Weiterleitung nicht erlaubt (HTTP %1)").arg(x.http); else if (x.http != 200) x.error = tr("Antwort HTTP %1").arg(x.http);
            else if (soap) { QXmlStreamReader c(x.data); while (!c.atEnd()) c.readNext(); if (c.hasError()) x.error = tr("Antwort unlesbar (kein gültiges XML)"); else x.ok = true; } else x.ok = true; }
        note(service, action, x); if (x.http) m_answered = true; else m_netError = x.error; done(x); if (gen == m_gen && m_active.empty() && !m_ssdpWait.isActive()) reached(); });
}
const Service *RouterLink::find(bool tr, const QString &type) const { for (const auto &s : tr ? m_tr : m_igd) if (s.type.contains(type)) return &s; return nullptr; }
void RouterLink::call(bool tr, const Service &s, const QString &action, Done done) { send(tr ? m_base : m_igdBase, s.control, soapBody(s.type, action), s.type, action, tr, std::move(done)); }

// ---- Erkennung
void RouterLink::refresh(bool again)
{
    if (!m_run || m_hold || m_demo) return; if (m_host.isEmpty()) { m_check[Reach].tried = now(); return finish(Reach, Missing, m_hostError.isEmpty() ? tr("Kein Router erkannt. Adresse manuell eingeben.") : m_hostError); }
    if (m_active.empty()) m_answered = false; if (m_ip.isEmpty()) return resolve(); if (again) { m_planned = false; m_wanError.clear(); }
    if (m_tr.empty() || again) describeTr(); else askLogin();
    if (m_igd.empty() || again) describeIgd(); else askWan(false);
}
void RouterLink::resolve()
{
    const auto go = [this](const QString &ip) { if (!m_lastIp.isEmpty() && m_lastIp != ip) { clear(); emit changed(); } m_ip = m_lastIp = ip; refresh(); }; // derselbe Name kann später zu einem anderen Router führen
    if (const QHostAddress a(m_host); !a.isNull()) { if (dnst::homeAddress(m_host)) return go(a.toString()); return finish(Reach, Failed, tr("%1 liegt nicht im Heimnetz. NetMonitor meldet sich nur an lokalen Routern an.").arg(m_host)); }
    if (m_lookup) return; m_lookup = true; begin(Reach); QHostInfo::lookupHost(m_host, this, [this, go, gen = m_gen](const QHostInfo &h) {
        if (gen != m_gen) return; m_lookup = false; if (h.error() || h.addresses().isEmpty()) { Reply r; r.net = QNetworkReply::HostNotFoundError; r.error = m_host + ": " + tr("Name nicht gefunden"); note("DNS", m_host, r); return finish(Reach, Failed, r.error); }
        QString best; for (const auto &a : h.addresses()) if (dnst::homeAddress(a.toString()) && (best.isEmpty() || (a.protocol() == QHostAddress::IPv4Protocol && best.contains(':')))) best = a.toString();
        if (best.isEmpty()) return finish(Reach, Failed, tr("%1 liegt nicht im Heimnetz. NetMonitor meldet sich nur an lokalen Routern an.").arg(m_host)); go(best); });
}
void RouterLink::reached()
{
    if (m_answered) { if (m_check[Reach].state != Ok) finish(Reach, Ok); m_check[Reach].ok = now(); return; } if (m_trBusy || m_igdBusy) return; finish(Reach, Failed, m_netError); if (QHostAddress(m_host).isNull()) m_ip.clear(); // Namen beim nächsten Mal neu auflösen
}
static QUrl at(const QString &ip, int port, const QString &path) { QUrl u; u.setScheme("http"); u.setHost(ip); u.setPort(port); u.setPath(path); return u; }
void RouterLink::describeTr()
{
    if (m_trBusy) return; m_trBusy = true; begin(Reach); begin(Tr64); const QUrl u = at(m_ip, port, "/tr64desc.xml");
    send(u, u.path(), {}, "TR-064", tr("Beschreibung"), false, [this, u](const Reply &r) {
        m_trBusy = false; const auto d = description(r.data); QString why = r.error; if (r.ok) why = !d.valid ? tr("Antwort unlesbar (kein gültiges XML)") : d.services.empty() ? tr("Die Beschreibung nennt keine Dienste") : QString();
        if (!why.isEmpty()) { const State s = r.http ? Missing : Failed; if (s == Missing) { m_tr.clear(); m_info.login = false; } finish(Tr64, s, tr("TR-064 nicht verfügbar. Zugriff für Anwendungen prüfen.") + " (" + why + ')'); if (!m_pass.isEmpty() && !m_bad && m_tr.empty()) finish(Login, Failed, tr("Ohne TR-064 ist keine Anmeldung möglich.")); reached(); return; }
        m_tr = d.services; m_base = u; m_info.fritz = true; if (!d.model.isEmpty()) m_info.model = d.model; m_boxFirmware = d.firmware; if (!m_info.login || m_info.firmware.isEmpty()) m_info.firmware = d.firmware; m_id = !d.id.isEmpty() ? d.id : "net:" + m_place + '/' + m_ip; reached(); finish(Tr64, Ok); askLogin(); });
}
void RouterLink::describeIgd(const QUrl &found)
{
    if (m_igdBusy && found.isEmpty()) return; m_igdBusy = true; begin(Reach); begin(Igd); const QUrl u = found.isEmpty() ? at(m_ip, port, "/igddesc.xml") : found;
    send(u, u.toString(), {}, "IGD", tr("Beschreibung"), false, [this, u, first = found.isEmpty()](const Reply &r) {
        const auto d = description(r.data); QString why = r.error; if (r.ok) why = !d.valid ? tr("Antwort unlesbar (kein gültiges XML)") : d.services.empty() ? tr("Die Beschreibung nennt keine Dienste") : QString();
        if (!why.isEmpty()) { m_igdState = r.http ? Missing : Failed; m_igdError = tr("UPnP-Auskunft (IGD) nicht verfügbar") + " (" + why + ')'; if (m_igdState == Missing) m_igd.clear(); if (first) return discover(); m_igdBusy = false; finish(Igd, m_igdState, m_igdError); reached(); wanDone(false, false); m_planned = false; return; }
        m_igdBusy = false; m_igd = d.services; m_igdBase = u; m_info.upnp = true; if (m_info.model.isEmpty()) m_info.model = d.model; reached(); finish(Igd, Ok); askWan(false); kick(); });
}
void RouterLink::discover()
{
    // Direkt an den Router und zusätzlich an alle, falls er nur auf Sammelanfragen hört
    const QByteArray q = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    m_ssdp.writeDatagram(q, QHostAddress(m_ip), 1900); if (!QHostAddress(m_ip).isLoopback()) m_ssdp.writeDatagram(q, QHostAddress("239.255.255.250"), 1900); m_ssdpWait.start(ssdpWait);
}

// ---- Anmeldung
void RouterLink::askLogin()
{
    if (m_pass.isEmpty()) { if (m_check[Login].state != Idle) finish(Login, Idle); return; } if (m_bad || m_loginBusy || m_tr.empty()) return; // ein abgelehntes Kennwort geht erst nach einer Änderung wieder hinaus
    if (m_trust.isEmpty()) { m_trust = m_id; emit trusted(m_id); } else if (m_trust != m_id) { m_info.login = false; return finish(Login, Confirm, tr("Das ist ein anderer Router als bisher. NetMonitor hat das Kennwort nicht gesendet. Öffne die Anmeldung und bestätige sie.")); }
    if (m_user.isEmpty() && m_name.isEmpty()) { // ohne Benutzername wie die Anmeldeseite der FRITZ!Box: der zuletzt angemeldete
        const auto *l = find(true, "LANConfigSecurity"); const auto go = [this](const QString &n) { m_loginBusy = false; m_name = n.isEmpty() ? QString("dslf-config") : n; askLogin(); }; if (!l) return go({}); m_loginBusy = true; begin(Login);
        return send(m_base, l->control, soapBody(l->type, "X_AVM-DE_GetUserList"), l->type, "X_AVM-DE_GetUserList", false, [go](const Reply &r) { go(lastUser(r.v.value("NewX_AVM-DE_UserList").toUtf8())); }); }
    const auto *s = find(true, "DeviceInfo:"); if (!s) return finish(Login, Missing, tr("Der Router bietet den Dienst DeviceInfo nicht an.")); m_loginBusy = true; begin(Login); // immer nur eine Anmeldung zugleich, sonst ginge ein falsches Kennwort doppelt hinaus
    call(true, *s, "GetInfo", [this](const Reply &r) {
        m_loginBusy = false; const QString fw = r.v.value("NewSoftwareVersion"), model = r.v.value("NewModelName");
        const auto no = [this](State s, const QString &t) { finish(Login, s, t); if (!m_igdBusy && !m_wanBusy && m_check[Wan].state != Ok) wanDone(false, false); }; if (r.http == 401) { m_bad = true; m_info.login = false; return no(Denied, tr("Anmeldung an der FRITZ!Box abgelehnt. Benutzername und Kennwort prüfen.")); }
        if (r.http == 403 || r.soap == 606) { m_info.login = false; return no(Failed, tr("Dieser Benutzer darf die Einstellungen der FRITZ!Box nicht sehen. Berechtigung prüfen.")); }
        if (!r.ok || (fw.isEmpty() && model.isEmpty())) return no(Failed, r.ok ? tr("Die FRITZ!Box gibt keine Auskunft. Darf dieser Benutzer die Einstellungen sehen?") : r.error);
        m_info.login = true; if (!fw.isEmpty()) m_info.firmware = fw; if (!model.isEmpty()) m_info.model = model; bool ok; const qint64 up = r.v.value("NewUpTime").toLongLong(&ok); m_info.uptime = ok ? up : -1; finish(Login, Ok);
        askLists(); if (!m_igdBusy && !m_wanBusy && m_check[Wan].state != Ok) askWan(true); if (m_check[Traffic].state == Missing) kick(); });
}
void RouterLink::askLists()
{
    if (m_listBusy) return; m_listBusy = true; begin(Hosts); begin(Mesh); const auto *s = find(true, "Hosts:"); if (!s) { m_listBusy = false; finish(Hosts, Missing, tr("Geräteliste wird nicht angeboten.")); return finish(Mesh, Missing, tr("Mesh-Übersicht wird nicht angeboten.")); }
    const Service h = *s; const auto list = [this](const QString &p, const QString &name, std::function<void(const Reply &)> done) { if (!p.startsWith('/')) { Reply r; r.http = 404; return done(r); } send(m_base, p, {}, "Hosts", name, true, std::move(done)); }; // der Pfad enthält eine Sitzungsnummer und kommt deshalb nie ins Protokoll
    const auto mesh = [this, h, list] { call(true, h, "X_AVM-DE_GetMeshListPath", [this, list](const Reply &r) { const auto end = [this](const Reply &d) { m_listBusy = false; if (!d.ok || !QJsonDocument::fromJson(d.data).isObject()) return finish(Mesh, d.ok || !d.unsupported() ? Failed : Missing, d.unsupported() ? tr("Mesh-Übersicht wird nicht angeboten.") : d.ok ? tr("Mesh-Übersicht unlesbar.") : d.error); finish(Mesh, Ok); emit this->mesh(meshList(d.data)); };
        if (!r.ok) return end(r); list(r.v.value("NewX_AVM-DE_MeshListPath"), tr("Mesh-Übersicht"), end); }); };
    call(true, h, "X_AVM-DE_GetHostListPath", [this, list, mesh](const Reply &r) { const auto end = [this, mesh](const Reply &d) { const auto l = d.ok ? hostList(d.data) : std::vector<Seen>(); if (l.empty()) finish(Hosts, d.ok || !d.unsupported() ? Failed : Missing, d.unsupported() ? tr("Geräteliste wird nicht angeboten.") : d.ok ? tr("Geräteliste leer oder unlesbar.") : d.error); else { m_info.devices = int(std::count_if(l.begin(), l.end(), [](const Seen &s) { return s.online; })); finish(Hosts, Ok); }
        const quint64 gen = m_gen; if (!l.empty()) emit hosts(l); if (gen == m_gen) mesh(); };
        if (!r.ok) return end(r); list(r.v.value("NewX_AVM-DE_HostListPath"), tr("Geräteliste"), end); });
}

// ---- Internetstatus
void RouterLink::askWan(bool tr)
{
    if (m_wanBusy) return; m_wanBusy = true; begin(Wan); std::vector<Service> l; for (const auto &s : tr ? m_tr : m_igd) if (s.type.contains("WANIPConnection") || s.type.contains("WANPPPConnection")) l.push_back(s);
    if (const auto *c = find(tr, "WANCommonInterfaceConfig")) call(tr, *c, "GetCommonLinkProperties", [this](const Reply &r) { if (!r.ok) return; bool a, b; const double d = r.v.value("NewLayer1DownstreamMaxBitRate").toDouble(&a), u = r.v.value("NewLayer1UpstreamMaxBitRate").toDouble(&b); if (a) m_info.down = d; if (b) m_info.up = u; if (const QString t = r.v.value("NewWANAccessType"); !t.isEmpty()) m_info.link = t; emit changed(); });
    if (l.empty()) { m_wanError.clear(); return wanDone(tr, false); } askStatus(tr, l, 0, -1);
}
void RouterLink::askStatus(bool tr, std::vector<Service> l, size_t i, int pick) // Router nennen oft beide Verbindungsarten, benutzt wird die verbundene
{
    if (i == l.size()) return askAddress(tr, l[size_t(std::max(0, pick))], pick >= 0);
    call(tr, l[i], "GetStatusInfo", [this, tr, l, i, pick](const Reply &r) mutable {
        const QString s = r.v.value("NewConnectionStatus"); if (!r.ok) m_wanError = r.error; if (!r.ok && !r.http) return wanDone(tr, false);
        if (r.ok && !s.isEmpty() && (pick < 0 || s == "Connected")) { pick = int(i); m_info.status = s; bool ok; const qint64 t = r.v.value("NewUptime").toLongLong(&ok); if (ok && t < m_info.online) { m_meterDown.reset(); m_meterUp.reset(); } m_info.online = ok ? t : -1; if (s == "Connected") return askAddress(tr, l[i], true); }
        askStatus(tr, l, i + 1, pick); });
}
void RouterLink::askAddress(bool tr, const Service &s, bool have)
{
    call(tr, s, "GetExternalIPAddress", [this, tr, s, have](const Reply &r) {
        const QString t = r.v.value("NewExternalIPAddress"); const bool got = r.ok && r.v.contains("NewExternalIPAddress"); if (got) { const QHostAddress a(t); m_info.ip = a.isNull() || a.protocol() != QHostAddress::IPv4Protocol || t == "0.0.0.0" ? QString() : a.toString(); } else if (!r.ok) m_wanError = r.error;
        if (tr || !m_info.model.contains("FRITZ", Qt::CaseInsensitive)) return wanDone(tr, have || got);
        call(false, s, "X_AVM_DE_GetExternalIPv6Address", [this, ok = have || got](const Reply &v) { if (v.ok) { const QHostAddress a(v.v.value("NewExternalIPv6Address")); m_info.ip6 = a.isNull() || a.protocol() != QHostAddress::IPv6Protocol || a == QHostAddress::AnyIPv6 ? QString() : a.toString(); } wanDone(false, ok); }); });
}
void RouterLink::wanDone(bool tr, bool ok)
{
    m_wanBusy = false; if (!ok && !tr && m_info.login) return askWan(true); if (!ok && !tr && m_loginBusy) return; // die Anmeldung fragt danach selbst
    if (!ok) { finish(Wan, m_answered && m_wanError.isEmpty() ? Missing : Failed, !m_answered ? this->tr("WAN-Status nicht verfügbar.") : this->tr("Router erreichbar. WAN-Status nicht verfügbar.") + (m_wanError.isEmpty() ? QString() : " (" + m_wanError + ')')); emit noAddress(); return; }
    finish(Wan, Ok); if (!m_info.ip.isEmpty() || !m_info.ip6.isEmpty()) emit address(m_info.ip, m_info.ip6); if (m_info.ip.isEmpty()) emit noAddress();
}

// ---- Durchsatz des ganzen Anschlusses
void RouterLink::setLive(bool on) { if (m_live == on) return; m_live = on; if (!on) { m_liveTimer.stop(); return; } m_fails = 0; if (m_demo) return demo(m_info); measure(); }
void RouterLink::kick() { m_planned = false; m_fails = 0; if (m_live) schedule(0); }
void RouterLink::schedule(int ms) { if (m_live && !m_measuring) m_liveTimer.start(ms); }
void RouterLink::measure()
{
    if (m_demo) return demo(m_info); if (!m_live || !m_run || m_hold || m_measuring || m_host.isEmpty()) return; if (m_active.empty()) m_answered = false; if (m_ip.isEmpty() && !m_lookup) { Reply r; r.error = m_check[Reach].error; missed(r); return refresh(); } if (m_lookup || m_ssdpWait.isActive() || m_trBusy || m_igdBusy || m_loginBusy) return schedule(500); if (m_planned) return measureNow();
    const auto *c = find(false, "WANCommonInterfaceConfig"); m_ways.clear();
    if (!c) { m_planned = true; if (m_info.login && find(true, "WANCommonInterfaceConfig")) m_ways = {TrTotals}; else if (m_check[Igd].state == Failed) { m_planned = false; Reply r; r.error = m_check[Igd].error; missed(r); return; } return measureNow(); }
    m_measuring = true; const auto plan = [this](const QStringList &a) { m_measuring = false; m_planned = true; if (a.isEmpty() || a.contains("GetAddonInfos")) m_ways.push_back(Addon); if (a.isEmpty() || (a.contains("GetTotalBytesReceived") && a.contains("GetTotalBytesSent"))) m_ways.push_back(Totals); if (m_info.login && find(true, "WANCommonInterfaceConfig")) m_ways.push_back(TrTotals); schedule(0); };
    if (c->scpd.isEmpty()) return plan({}); send(m_igdBase, c->scpd, {}, c->type, tr("Aktionsliste"), false, [plan](const Reply &r) { plan(r.ok ? actions(r.data) : QStringList()); });
}
void RouterLink::measureNow()
{
    m_check[Traffic].tried = now(); if (m_ways.empty()) { m_source = None; m_down = m_up = -1; return finish(Traffic, Missing, tr("Keine unterstützte Traffic-Quelle")); } // erst nach einer neuen Diensterkennung wieder
    if (m_check[Traffic].state == Idle) m_check[Traffic].state = Busy; if (m_meterWay != m_ways.front()) { m_meterWay = m_ways.front(); m_meterDown.reset(); m_meterUp.reset(); } m_measuring = true; if (m_ways.front() != Addon) return totals(m_ways.front() == TrTotals);
    const auto *c = find(false, "WANCommonInterfaceConfig"); if (!c) { m_measuring = false; return kick(); }
    call(false, *c, "GetAddonInfos", [this](const Reply &r) {
        const qint64 t = m_clock.nsecsElapsed(); if (!r.ok) return missed(r); const auto num = [&r](const char *n, quint64 &v) { bool ok; v = r.v.value(n).toULongLong(&ok); return ok; }; quint64 d = 0, u = 0, d2 = 0, u2 = 0; QStringList dns; for (const char *n : {"NewDNSServer1", "NewDNSServer2"}) if (const QHostAddress a(r.v.value(n)); !a.isNull() && a != QHostAddress::AnyIPv4) dns << a.toString(); m_info.dns = dns;
        if (quint64 a, b; num("NewX_AVM_DE_Layer1DownstreamMaxBitRate64", a) && num("NewX_AVM_DE_Layer1UpstreamMaxBitRate64", b)) { m_info.down = double(a); m_info.up = double(b); } if (const QString l = r.v.value("NewX_AVM_DE_WANAccessType"); !l.isEmpty()) m_info.link = l;
        bool sum = num("NewX_AVM_DE_TotalBytesReceived64", d2) && num("NewX_AVM_DE_TotalBytesSent64", u2); if (sum) { m_info.totalDown = double(d2); m_info.totalUp = double(u2); } else sum = num("NewTotalBytesReceived", d2) && num("NewTotalBytesSent", u2);
        if (num("NewByteReceiveRate", d) && num("NewByteSendRate", u)) return sample(double(d) * 8 / 1e6, double(u) * 8 / 1e6, Direct); if (sum) return counted(d2, u2, t, t); Reply no; no.soap = 602; no.error = r.error; missed(no); });
}
void RouterLink::totals(bool tr)
{
    const auto *c = find(tr, "WANCommonInterfaceConfig"); if (!c) { m_measuring = false; return kick(); } const Service s = *c;
    call(tr, s, "GetTotalBytesReceived", [this, tr, s](const Reply &a) { const qint64 t1 = m_clock.nsecsElapsed(); bool ok; const quint64 d = a.v.value("NewTotalBytesReceived").toULongLong(&ok); Reply no; no.soap = 602; if (!a.ok) return missed(a); if (!ok) return missed(no);
        call(tr, s, "GetTotalBytesSent", [this, tr, d, t1](const Reply &b) { const qint64 t2 = m_clock.nsecsElapsed(); bool ok; const quint64 u = b.v.value("NewTotalBytesSent").toULongLong(&ok); if (!b.ok) return missed(b); if (!ok || (tr && !d && !u)) { Reply no; no.soap = 602; return missed(no); } counted(d, u, t1, t2); }); }); // bei abgeschaltetem UPnP bleiben die TR-064-Zähler auf null
}
void RouterLink::counted(quint64 down, quint64 up, qint64 t1, qint64 t2)
{
    const double d = m_meterDown.add(down, t1), u = m_meterUp.add(up, t2); if (d >= 0 && u >= 0) return sample(d, u, Counter);
    m_measuring = false; m_fails = 0; m_down = m_up = -1; m_source = Counter; finish(Traffic, Busy, tr("Warte auf zweite Messung")); schedule(liveEvery);
}
void RouterLink::sample(double down, double up, Source s)
{
    m_measuring = false; m_fails = 0; m_down = down; m_up = up; m_source = s; const qint64 t = clock(); m_samples.push_back({t, down, up}); while (m_samples.front().ms < t - 70000) m_samples.pop_front(); finish(Traffic, Ok); schedule(liveEvery);
}
void RouterLink::missed(const Reply &r)
{
    m_measuring = false; if (r.unsupported() && !m_ways.empty()) { m_ways.pop_front(); return schedule(0); } // diese Quelle gibt es nicht, die nächste versuchen
    static const int wait[] = {5, 15, 30, 60}; const int k = std::min(m_fails++, 3); finish(Traffic, Failed, r.error.isEmpty() ? tr("Keine Antwort") : r.error); if (m_fails > 1 && !m_ip.isEmpty()) { if (m_tr.empty() && m_check[Tr64].state == Failed) describeTr(); if (m_igd.empty() && m_check[Igd].state == Failed) describeIgd(); } schedule(wait[k] * second);
}
/** Beispielwerte für Bildschirmfotos. */
void RouterLink::demo(const RouterInfo &i)
{
    m_info = i; m_host = m_ip = "192.168.1.1"; const auto rate = [](qint64 t, double &d, double &u) { const double s = double(t) / 1000; d = 92 + 46 * std::sin(s / 6) + 18 * std::sin(s / 1.9) + (std::fmod(s + 200, 31) < 6 ? 70 : 0); u = 9 + 4 * std::sin(s / 5 + 1) + 2 * std::sin(s / 1.3); };
    const qint64 t = clock(); if (!m_demo) { m_demo = true; for (auto &c : m_check) c = {Ok, now(), now(), {}}; for (qint64 k = 60000; k > 0; k -= 2000) { double d, u; rate(t - k, d, u); m_samples.push_back({t - k, d, u}); } }
    double d, u; rate(t, d, u); sample(d, u, Direct); for (auto &c : m_check) c.ok = now();
}
}
