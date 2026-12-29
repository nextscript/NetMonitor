#include "dnslink.h"
#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QJsonDocument>
#include <QLocalSocket>
#include <QPointer>
#include <QProcess>
#include <QSaveFile>
#include <QSet>
#include <QStandardPaths>
#define NOMINMAX
#include <windows.h>
#include <memory>

static const wchar_t *kService = L"NetMonitorDNS";
namespace { struct Sc { SC_HANDLE h; ~Sc() { if (h) CloseServiceHandle(h); } operator SC_HANDLE() const { return h; } }; }
/** Zustand und PID des Dienstes; -1: nicht eingerichtet. */
static int serviceState(quint32 *pid = nullptr)
{
    const Sc m{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)}; if (!m.h) return -1; const Sc s{OpenServiceW(m, kService, SERVICE_QUERY_STATUS)}; if (!s.h) return -1;
    SERVICE_STATUS_PROCESS p{}; DWORD n = 0; if (!QueryServiceStatusEx(s, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE *>(&p), sizeof p, &n)) return -1; if (pid) *pid = p.dwProcessId; return int(p.dwCurrentState);
}
static bool startService() { const Sc m{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)}; if (!m.h) return false; const Sc s{OpenServiceW(m, kService, SERVICE_START)}; return s.h && (StartServiceW(s, 0, nullptr) || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING); }

DnsLink::DnsLink(QObject *parent) : QObject(parent), m_socket(new QLocalSocket(this)), m_pipe("NetMonitorDNS")
{
#ifndef NDEBUG
    const bool dev = true;
#else
    const bool dev = QCoreApplication::applicationName() == "NetMonitorDev";
#endif
    if (dev && qEnvironmentVariableIsSet("NM_DNS_PIPE")) m_pipe = qEnvironmentVariable("NM_DNS_PIPE"); // nur beim Entwickeln: Dienst in einem Konsolenfenster
    connect(m_socket, &QLocalSocket::readyRead, this, &DnsLink::read); connect(m_socket, &QLocalSocket::disconnected, this, [this] { drop(tr("Der DNS-Dienst antwortet nicht.")); setState(look()); }); connect(&m_timer, &QTimer::timeout, this, &DnsLink::poll);
}
DnsLink::~DnsLink() { m_socket->disconnect(this); for (auto &c : m_calls) delete c.timer; }
QString DnsLink::exe() { return QDir::toNativeSeparators(QCoreApplication::applicationDirPath() + "/netmonitor-dns.exe"); }
DnsLink::State DnsLink::look() const
{
    if (fake) return Online; if (m_pipe != "NetMonitorDNS") return m_socket->state() == QLocalSocket::ConnectedState ? Online : Waiting;
    const int s = serviceState(); return s < 0 ? QFileInfo::exists(exe()) ? None : Missing : s == SERVICE_STOPPED ? Stopped : s == SERVICE_RUNNING && m_socket->state() == QLocalSocket::ConnectedState ? Online : Waiting;
}
void DnsLink::setState(State s) { if (s == m_state) return; m_state = s; if (s != Online) { status = {}; m_version = -1; } judge(); emit polled(); }
void DnsLink::begin(bool wake) { m_running = true; if (wake && serviceState() == SERVICE_STOPPED) startService(); m_timer.start(m_watchers.isEmpty() ? 10000 : 1000); poll(); }
void DnsLink::end() { m_running = false; m_timer.stop(); }
void DnsLink::watch(QObject *who, bool on)
{
    if (on == m_watchers.contains(who)) return; if (on) { m_watchers.insert(who); connect(who, &QObject::destroyed, this, [this, who] { m_watchers.remove(who); }); } else { m_watchers.remove(who); disconnect(who, &QObject::destroyed, this, nullptr); }
    if (m_running) m_timer.start(m_watchers.isEmpty() ? 10000 : 1000); if (on && m_running) poll();
}
void DnsLink::connectPipe()
{
    if (fake || m_socket->state() != QLocalSocket::UnconnectedState) return; m_in.clear(); quint32 pid = 0; if (m_pipe == "NetMonitorDNS" && serviceState(&pid) != SERVICE_RUNNING) return;
    m_socket->connectToServer(m_pipe); if (m_socket->state() != QLocalSocket::ConnectedState) return;
    if (m_pipe == "NetMonitorDNS") { ULONG owner = 0; if (!GetNamedPipeServerProcessId(HANDLE(m_socket->socketDescriptor()), &owner) || owner != pid) m_socket->abort(); } // nur mit dem Dienst sprechen, den Windows unter diesem Namen führt
}
void DnsLink::poll()
{
    if (m_polling) return; connectPipe(); const State s = look(); if (s != Online) { setState(s); return; }
    m_polling = true; call("status", {}, [this](bool ok, const QString &, const QJsonValue &v) { m_polling = false; if (ok) take(v.toObject()); }, 8000);
}
void DnsLink::judge()
{
    const bool now = strict(); if (now == m_was) return; m_was = now; if (!now || !strictAddrs.isEmpty()) { emit switched(now); return; }
    call("strict", {}, [this](bool ok, const QString &, const QJsonValue &v) { if (ok) for (const auto &x : v.toArray()) strictAddrs << x.toString(); if (m_was) emit switched(true); });
}
void DnsLink::take(const QJsonObject &s)
{
    status = s; if (m_state != Online) { m_state = Online; } judge();
    if (s["config"].toDouble() != m_version) call("config.get", {}, [this](bool ok, const QString &, const QJsonValue &v) { if (!ok) return; config = v.toObject(); m_version = config["version"].toDouble(); judge(); emit configured(); emit polled(); }); else emit polled();
}
void DnsLink::call(const QString &cmd, const QJsonObject &data, Done done, int timeout)
{
    if (fake) { const auto r = fake(cmd, data); QPointer<DnsLink> me = this; QTimer::singleShot(0, this, [=] { if (done) done(r["ok"].toBool(), r["ok"].toBool() ? QString() : explain(r["code"].toString(), r["detail"].toString()), r["result"]); }); return; }
    connectPipe(); if (m_socket->state() != QLocalSocket::ConnectedState) { if (done) QTimer::singleShot(0, this, [=] { done(false, tr("Der DNS-Dienst antwortet nicht."), {}); }); return; }
    const qint64 id = ++m_next; auto *t = new QTimer(this); t->setSingleShot(true); m_calls[id] = {done, t, {}}; connect(t, &QTimer::timeout, this, [this, id] { if (const auto c = m_calls.take(id); c.timer) { c.timer->deleteLater(); if (c.done) c.done(false, tr("Der DNS-Dienst antwortet nicht."), {}); } }); t->start(timeout);
    m_socket->write(QJsonDocument(QJsonObject{{"id", id}, {"cmd", cmd}, {"data", data}}).toJson(QJsonDocument::Compact) + '\n');
}
void DnsLink::read()
{
    m_in += m_socket->readAll(); qsizetype at; while ((at = m_in.indexOf('\n')) >= 0) {
        const auto r = QJsonDocument::fromJson(m_in.left(at)).object(); m_in.remove(0, at + 1); const auto c = m_calls.take(qint64(r["id"].toDouble())); if (!c.timer) continue; c.timer->deleteLater(); const bool ok = r["ok"].toBool(); if (c.done) c.done(ok, ok ? QString() : explain(r["code"].toString(), r["detail"].toString()), r["result"]); }
    if (m_in.size() > 64 << 20) m_socket->abort();
}
void DnsLink::drop(const QString &why) { const auto all = std::exchange(m_calls, {}); m_polling = false; for (const auto &c : all) { c.timer->deleteLater(); if (c.done) c.done(false, why, {}); } }
void DnsLink::patch(const QJsonObject &change, Done done)
{
    call("config.set", {{"version", config["version"]}, {"patch", change}}, [this, done](bool ok, const QString &err, const QJsonValue &v) { if (ok) { config = v.toObject(); m_version = config["version"].toDouble(); judge(); emit configured(); } else m_version = -1; if (done) done(ok, err, v); poll(); });
}
void DnsLink::helper(const QString &cmd, Done done)
{
    auto *p = new QProcess(this); auto told = std::make_shared<bool>(false); const auto end = [=, this](bool ok, const QString &t) { if (*told) return; *told = true; m_busy = false; p->deleteLater(); poll(); done(ok, t, {}); }; m_busy = true;
    connect(p, &QProcess::errorOccurred, this, [=](QProcess::ProcessError e) { if (e == QProcess::FailedToStart) end(false, tr("Der DNS-Dienst lässt sich nicht einrichten.") + " " + p->errorString()); });
    connect(p, &QProcess::finished, this, [=](int code, QProcess::ExitStatus s) { const bool ok = !code && s == QProcess::NormalExit; end(ok, ok ? QString() : tr("Der DNS-Dienst lässt sich nicht einrichten.") + " " + QString::fromUtf8(p->readAllStandardError()).trimmed()); }); p->start(exe(), {cmd});
}
void DnsLink::enable(const QJsonObject &change, const QString &profile, int autostart, Done done)
{
    if (m_busy) return; const auto fail = [this, done](const QString &t) { m_busy = false; done(false, t, {}); poll(); };
    // Schritt für Schritt; jeder Fehler beendet die Kette, und Windows bleibt, wie es war
    const auto last = [=, this] { m_busy = true; call("activate", {}, [=, this](bool ok, const QString &e, const QJsonValue &v) { if (!ok) return fail(e); m_busy = false; take(v.toObject()); done(true, {}, {}); }, 60000); };
    const auto start = [=, this] { if (autostart < 0 || fake) last(); else call("autostart", {{"On", autostart > 0}}, [=](bool ok, const QString &e, const QJsonValue &) { ok ? last() : fail(e); }); };
    const auto lists = [=, this] { if (profile.isEmpty()) start(); else call("profile", {{"Profile", profile}}, [=](bool ok, const QString &e, const QJsonValue &) { ok ? start() : fail(e); }); };
    const auto settings = [=, this] { if (change.isEmpty()) lists(); else call("config.set", {{"version", 0}, {"patch", change}}, [=](bool ok, const QString &e, const QJsonValue &) { ok ? lists() : fail(e); }); };
    const auto online = [=, this] { m_busy = true; auto *t = new QTimer(this); auto n = std::make_shared<int>(0); connect(t, &QTimer::timeout, this, [=, this] { connectPipe(); if (look() == Online) { t->deleteLater(); t->stop(); settings(); } else if (++*n > 60) { t->deleteLater(); t->stop(); fail(tr("Der DNS-Dienst antwortet nicht.")); } }); t->start(250); };
    if (look() == Online) { m_busy = true; settings(); } else if (m_state == Stopped && startService()) online(); else helper("install", [=](bool ok, const QString &e, const QJsonValue &) { ok ? online() : fail(e); });
}
QString DnsLink::explain(const QString &c, const QString &d)
{
    const auto with = [&](const QString &t) { return d.trimmed().isEmpty() ? t : t + " (" + d.trimmed() + ")"; };
    if (c == "port") return with(tr("Ein anderes Programm belegt den DNS-Anschluss (Port 53).")); if (c == "unreachable") return with(tr("Kein DNS-Resolver antwortet.")); if (c == "no-resolver") return tr("Wähle zuerst mindestens einen DNS-Resolver."); if (c == "policy") return tr("Dein PC wird verwaltet und gibt den DNS-Server fest vor."); if (c == "no-adapter") return tr("Kein passender Netzwerkadapter ist verbunden."); if (c == "adapter" || c == "restore") return with(tr("Die DNS-Einstellung von Windows ließ sich nicht ändern.")); if (c == "selftest") return with(tr("Die Probeabfrage ist gescheitert. Windows bleibt unverändert."));
    if (c == "version") return tr("Die Einstellungen wurden gerade woanders geändert. Bitte noch einmal versuchen."); if (c == "duplicate") return with(tr("Das gibt es schon.")); if (c == "upstream") return with(tr("Diese Resolver-Adresse ist ungültig.")); if (c == "rule") return with(tr("Diese Domain oder Regel ist ungültig.")); if (c == "rewrite") return with(tr("Diese DNS-Antwort ist ungültig.")); if (c == "ttl") return tr("Der TTL-Minimalwert darf nicht größer sein als der Höchstwert."); if (c == "address") return with(tr("Diese IP-Adresse ist ungültig.")); if (c == "own") return tr("Der Text mit den eigenen Regeln ist zu groß."); if (c == "zone") return with(tr("Diese Zone oder ihr DNS-Server ist ungültig.")); if (c == "list" || c == "lists") return with(tr("Diese Filterliste ist unbrauchbar.")); if (c == "download") return with(tr("Herunterladen hat nicht geklappt.")); if (c == "signature") return tr("Die Unterschrift des Katalogs stimmt nicht. Der alte bleibt."); if (c == "schema") return tr("Diese Datei gehört zu einer anderen Version."); return with(tr("Der DNS-Dienst meldet einen Fehler: %1").arg(c)).trimmed();
}
QStringList DnsLink::troubles() const
{
    QStringList l; if (m_state == Missing) l << tr("Die Datei netmonitor-dns.exe fehlt. Installiere NetMonitor neu."); if (m_state != Online) return l;
    if (!status["damaged"].toString().isEmpty()) l << tr("Die gespeicherten DNS-Einstellungen waren beschädigt. Es gelten die Standardwerte."); if (!status["on"].toBool()) return l;
    if (!status["active"].toBool()) l << tr("Der DNS-Anschluss ist gerade nicht offen. Windows benutzt wieder den alten DNS-Server."); if (status["bypass"].toBool()) l << tr("Windows fragt gerade an NetMonitor vorbei, zum Beispiel wegen eines VPN oder eines anderen DNS-Programms."); QStringList f; for (const auto &x : status["foreign"].toArray()) f << x.toString(); if (!f.isEmpty()) l << tr("Ein anderes Programm hat den DNS-Server geändert: %1").arg(f.join(", "));
    bool any = false, all = true; for (const auto &x : status["resolvers"].toArray()) { const QString s = x.toObject()["state"].toString(); if (s == "unused") continue; any = true; all &= s == "down"; } if (any && all) l << tr("Kein DNS-Resolver antwortet."); else if (status["degraded"].toBool()) l << tr("Ersatz im Klartext: Der Router beantwortet gerade die Anfragen."); if (const int n = status["listsBad"].toInt()) l << tr("%1 Filterlisten ließen sich nicht aktualisieren. Der letzte gute Stand gilt weiter.").arg(n); if (const QString e = status["lanError"].toString(); !e.isEmpty()) l << tr("Der Zugang aus dem Heimnetz ist nicht offen: %1").arg(e); if (status["nrpt"].toInt()) l << tr("Für einzelne Namen gelten eigene Regeln von Windows, meist durch ein VPN. NetMonitor sieht diese Anfragen nicht."); return l;
}

QString adblock::file() { return QStandardPaths::writableLocation(QStandardPaths::AppDataLocation) + "/adblock.json"; }
QJsonObject adblock::pack(QJsonObject c)
{
    QJsonArray black, white; for (const auto &x : c.take("lists").toArray()) (x.toObject()["allow"].toBool() ? white : black) << x; auto l = c.take("own").toString().split('\n'); while (!l.isEmpty() && l.last().trimmed().isEmpty()) l.removeLast();
    const int schema = c.take("schema").toInt(1); for (const char *k : {"version", "on", "pauseUntil", "rules"}) c.remove(QLatin1String(k)); // Zustand von jetzt, keine Einstellung; befristete Freigaben enden von selbst
    return {{"kind", "netmonitor-adblock"}, {"schema", schema}, {"settings", c}, {"blacklist", black}, {"whitelist", white}, {"rules", QJsonArray::fromStringList(l)}};
}
QJsonObject adblock::unpack(const QJsonObject &f)
{
    if (f["kind"] != "netmonitor-adblock" || f["schema"].toInt() != 1) return {}; auto c = f["settings"].toObject(); c["schema"] = 1;
    if (f["blacklist"].isArray() || f["whitelist"].isArray()) { QJsonArray l; for (const bool allow : {false, true}) for (const auto &x : f[allow ? "whitelist" : "blacklist"].toArray()) { auto o = x.toObject(); if (allow) o["allow"] = true; else o.remove("allow"); l << o; } c["lists"] = l; } // der Abschnitt zählt, nicht ein vergessenes Feld
    if (f["rules"].isArray()) { QString t; for (const auto &x : f["rules"].toArray()) t += x.toString() + '\n'; c["own"] = t; } return c;
}
bool adblock::save(const QJsonObject &c)
{
    const QByteArray b = QJsonDocument(pack(c)).toJson(QJsonDocument::Indented); { QFile old(file()); if (old.open(QIODevice::ReadOnly) && old.readAll() == b) return true; } QDir().mkpath(QFileInfo(file()).path()); QSaveFile f(file()); return f.open(QIODevice::WriteOnly) && f.write(b) == b.size() && f.commit();
}
