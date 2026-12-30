#include "dnstest.h"
#include "packet.h"
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QHostAddress>
#include <QJsonArray>
#include <QLocale>
#include <QMap>
#include <QNetworkAccessManager>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QThreadPool>
#include <QUdpSocket>
#include <QUuid>
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <windns.h>

using namespace dnst;
using O = QObject;

// ---- Konfiguration dieses PCs
std::vector<AdapterDns> dnst::adapters()
{
    std::vector<AdapterDns> r; ULONG n = 32768; QByteArray b; IP_ADAPTER_ADDRESSES *a = nullptr; for (int i = 0; i < 3; ++i) { b.resize(int(n)); a = reinterpret_cast<IP_ADAPTER_ADDRESSES *>(b.data()); const ULONG e = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_INCLUDE_GATEWAYS, nullptr, a, &n); if (e == NO_ERROR) break; a = nullptr; if (e != ERROR_BUFFER_OVERFLOW) break; }
    DWORD best = 0; IN_ADDR to{}; InetPtonW(AF_INET, L"1.1.1.1", &to); if (GetBestInterface(to.S_un.S_addr, &best) != NO_ERROR) { sockaddr_in6 six{}; six.sin6_family = AF_INET6; InetPtonW(AF_INET6, L"2606:4700:4700::1111", &six.sin6_addr); if (GetBestInterfaceEx(reinterpret_cast<sockaddr *>(&six), &best) != NO_ERROR) best = 0; }
    static const QRegularExpression vpn("vpn|wireguard|wintun|nordlynx|tailscale|zerotier|openconnect|anyconnect|fortinet|\\btap\\b|\\btun\\b", QRegularExpression::CaseInsensitiveOption), virt("virtual|hyper-v|vmware|virtualbox|vethernet", QRegularExpression::CaseInsensitiveOption);
    for (; a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue; AdapterDns x; x.scope = a->Ipv6IfIndex; x.name = QString::fromWCharArray(a->FriendlyName); const QString d = x.name + ' ' + QString::fromWCharArray(a->Description); x.active = best && (a->IfIndex == best || a->Ipv6IfIndex == best); x.vpn = a->IfType == IF_TYPE_PPP || d.contains(vpn); x.virt = !x.vpn && d.contains(virt);
        for (auto *s = a->FirstDnsServerAddress; s; s = s->Next) { wchar_t t[64]{}; const auto *p = s->Address.lpSockaddr; if (p->sa_family == AF_INET) { InetNtopW(AF_INET, &reinterpret_cast<const sockaddr_in *>(p)->sin_addr, t, 64); x.v4 << QString::fromWCharArray(t); } else if (p->sa_family == AF_INET6) { InetNtopW(AF_INET6, &reinterpret_cast<const sockaddr_in6 *>(p)->sin6_addr, t, 64); const QString q = QString::fromWCharArray(t); if (!q.startsWith("fec0:0:0:ffff::")) x.v6 << q; } } // Windows trägt diese drei Platzhalter ein, wenn es keinen IPv6-DNS gibt
        if (x.active || !x.v4.isEmpty() || !x.v6.isEmpty()) r.push_back(x);
    }
    std::stable_sort(r.begin(), r.end(), [](const auto &p, const auto &q) { return p.active > q.active; }); return r;
}
QString dnst::fingerprint(const std::vector<AdapterDns> &l) { QStringList r; for (const auto &a : l) r << a.name + (a.active ? "*" : "") + a.v4.join(',') + a.v6.join(','); r.sort(); return r.join('|'); }

// ---- Abfrage über Windows
namespace { struct Call { std::wstring name; std::function<void(const Answer &)> done; DNS_QUERY_REQUEST q{}; DNS_QUERY_RESULT r{}; DNS_QUERY_CANCEL cancel{}; LARGE_INTEGER t0{}; }; }
static void finishCall(Call *c, DNS_QUERY_RESULT *r)
{
    LARGE_INTEGER f, t; QueryPerformanceCounter(&t); QueryPerformanceFrequency(&f); Answer a; a.ms = double(t.QuadPart - c->t0.QuadPart) * 1000 / double(f.QuadPart); a.status = int(r->QueryStatus); a.timeout = a.status == ERROR_TIMEOUT || a.status == WSAETIMEDOUT;
    for (auto *p = r->pQueryRecords; p; p = p->pNext) { if (p->Flags.S.Section != DnsSectionAnswer) continue; if (p->wType == DNS_TYPE_TEXT) { QString s; for (DWORD i = 0; i < p->Data.TXT.dwStringCount; ++i) s += QString::fromWCharArray(reinterpret_cast<const wchar_t *>(p->Data.TXT.pStringArray[i])); a.text << s; } else if (p->wType == DNS_TYPE_PTR) a.text << QString::fromWCharArray(reinterpret_cast<const wchar_t *>(p->Data.PTR.pNameHost)); }
    if (r->pQueryRecords) DnsRecordListFree(r->pQueryRecords, DnsFreeRecordList); const auto done = std::move(c->done); delete c; if (auto *app = QCoreApplication::instance()) QMetaObject::invokeMethod(app, [done, a] { done(a); }, Qt::QueuedConnection);
}
static void WINAPI onDns(void *ctx, DNS_QUERY_RESULT *r) { finishCall(static_cast<Call *>(ctx), r); }
void dnst::ask(const QString &name, int kind, std::function<void(const Answer &)> done)
{
    auto *c = new Call; c->name = name.toStdWString(); c->done = std::move(done); c->q.Version = DNS_QUERY_REQUEST_VERSION1; c->q.QueryName = c->name.c_str(); c->q.QueryType = kind == Ptr ? DNS_TYPE_PTR : DNS_TYPE_TEXT; c->q.QueryOptions = kind == Unchecked ? DNS_QUERY_DNSSEC_CHECKING_DISABLED : DNS_QUERY_STANDARD; c->q.pQueryCompletionCallback = onDns; c->q.pQueryContext = c; c->r.Version = DNS_QUERY_RESULTS_VERSION1; QueryPerformanceCounter(&c->t0);
    if (const DNS_STATUS s = DnsQueryEx(&c->q, &c->r, &c->cancel); s != DNS_REQUEST_PENDING) { c->r.QueryStatus = s; finishCall(c, &c->r); } // abgelaufene Abfragen beendet Windows selbst, ihre Antwort wird verworfen
}

// ---- DNS-Server im Heimnetz
bool dnst::homeAddress(const QString &ip) { const QHostAddress a(ip.section('%', 0, 0)); if (a.isNull()) return false; for (const char *n : {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8", "::1/128", "fc00::/7", "fe80::/10"}) if (a.isInSubnet(QHostAddress::parseSubnet(n))) return true; return false; }
void dnst::probe(const QString &ip, std::function<void(double)> done)
{
    QThreadPool::globalInstance()->start([ip, done] { // eigener Thread, damit die Oberfläche die Zeit nicht verfälscht
        const quint16 id = quint16(QRandomGenerator::system()->bounded(65536)); QByteArray q; const auto w = [&q](int v) { q += char(v >> 8); q += char(v & 255); }; w(id); w(0); w(1); w(0); w(0); w(0); q += '\x09'; q += "localhost"; q += '\0'; w(1); w(1); // ohne "recursion desired": der Server soll selbst antworten und nichts weitergeben
        QUdpSocket s; s.setProxy(QNetworkProxy::NoProxy); s.connectToHost(QHostAddress(ip), 53); double ms = -1; for (int k = 0; k < 2 && ms < 0; ++k) { QElapsedTimer t; t.start(); s.write(q); while (ms < 0 && t.elapsed() < 1200 && s.waitForReadyRead(int(1200 - t.elapsed()))) while (ms < 0 && s.hasPendingDatagrams()) { QByteArray d(int(s.pendingDatagramSize()), 0); s.readDatagram(d.data(), d.size()); if (d.size() >= 12 && quint8(d[0]) == id >> 8 && quint8(d[1]) == (id & 255) && (quint8(d[2]) & 0x80)) ms = double(t.nsecsElapsed()) / 1e6; } } // jede Antwort zählt, auch eine Ablehnung
        if (auto *app = QCoreApplication::instance()) QMetaObject::invokeMethod(app, [done, ms] { done(ms); }, Qt::QueuedConnection);
    });
}

// ---- Auswertung
/** Format des Dienstes: "FROM: Adresse#Port (Protokoll) - Betreiber - Region"; Betreiber und Region können fehlen. */
std::optional<Observation> dnst::parse(const QStringList &txt)
{
    static const QRegularExpression from("^FROM: ([0-9a-fA-F:.]+)#\\d{1,5} \\([^)]+\\)(?: - (.+))?$"), region("^(?:[^,]+, )*[A-Z]{2}$"); std::optional<Observation> r;
    for (const QString &t : txt) { const auto m = from.match(t); if (!m.hasMatch()) continue; const Ip ip = Ip::parse(m.captured(1)); if (ip.isNull() || r) return {}; Observation o; o.ip = ip.str(); QString rest = m.captured(2); const auto i = rest.lastIndexOf(" - "); const QString last = i < 0 ? rest : rest.mid(i + 3); if (region.match(last).hasMatch()) { o.region = last; rest = i < 0 ? QString() : rest.left(i); } o.org = rest.trimmed(); r = o; }
    return r;
}
Check dnst::judge(const Answer &a)
{
    if (a.timeout) return NoAnswer; if (a.status == 0) return parse(a.text) ? Accepted : Unknown;
    switch (a.status) { case DNS_ERROR_RCODE_SERVER_FAILURE: return Generic; case DNS_ERROR_UNSECURE_PACKET: case DNS_ERROR_RCODE_BADSIG: case DNS_ERROR_RCODE_BADKEY: case DNS_ERROR_RCODE_BADTIME: return Rejected; default: return a.status >= WSABASEERR && a.status < WSABASEERR + 2000 && a.status != DNS_ERROR_RCODE_NAME_ERROR && (a.status < 9000 || a.status > 9999) ? NoAnswer : Unknown; }
}
Dnssec dnst::dnssec(const std::vector<Case> &c, bool complete)
{
    if (c.size() < 2) return Unclear; if (c[0].result != Accepted) return Unclear; for (size_t i = 1; i < c.size(); ++i) if (c[i].result == Accepted) return AcceptedBad; if (!complete) return Unclear; bool all = true; for (size_t i = 1; i < c.size(); ++i) { if (c[i].result != Rejected && c[i].result != Generic) return Unclear; all &= c[i].result == Rejected; } return all ? Validated : Hint;
}
static QString plain(QString s) { return s.toLower().remove(QRegularExpression("[^\\p{L}\\p{N}]+")); }
bool dnst::matches(const Resolver &r, const QStringList &e) { for (const QString &x : e) { if (const Ip ip = Ip::parse(x.trimmed()); !ip.isNull()) { if (ip.str() == r.ip) return true; continue; } const QString p = plain(x); if (p.size() >= 2 && plain(r.org).contains(p)) return true; } return false; }
Leak dnst::leak(const std::vector<Resolver> &r, const QStringList &e)
{
    if (r.empty()) return NoData; QStringList use; for (const QString &x : e) if (!x.trimmed().isEmpty()) use << x; if (use.isEmpty()) return NoProfile; bool open = false; for (const auto &x : r) { if (matches(x, use) && !x.conflict) continue; if (x.org.isEmpty() || x.conflict) open = true; else return Unexpected; } return open ? Unassigned : Expected;
}
void Result::observe(const Observation &o)
{
    for (auto &r : resolvers) if (r.ip == o.ip) { ++r.count; if (!o.org.isEmpty()) { if (r.org.isEmpty()) r.org = o.org; else if (r.org != o.org) r.conflict = true; } if (r.region.isEmpty()) r.region = o.region; return; } resolvers.push_back({o.ip, o.org, o.region, {}, Ip::parse(o.ip).v6, false, 1});
}

// ---- Texte
QString dnst::homeText(const Server &s) { switch (s.state) { case Waiting: return "…"; case Answers: return "✔ " + QLocale().toString(s.ms, 'f', s.ms < 10 ? 1 : 0) + " ms"; case Silent: return "✖ " + O::tr("Keine Antwort"); case Skipped: return "○ " + O::tr("Nicht gefragt"); } return {}; }
QString dnst::homeSummary(const std::vector<Server> &l)
{
    int good = 0, bad = 0; for (const auto &s : l) { good += s.state == Answers; bad += s.state == Silent; } return bad ? "✖ " + O::tr("Mindestens ein DNS-Server in deinem Heimnetz antwortet nicht.") : good ? "✔ " + O::tr("Alle DNS-Server in deinem Heimnetz antworten.") : "○ " + O::tr("Im Heimnetz ist kein DNS-Server eingetragen. Öffentliche Server fragt der lokale Test nicht.");
}
QString dnst::caseName(const QString &v) { return v.isEmpty() ? O::tr("Gültige Signatur") : v == "badsig" ? O::tr("Ungültige Signatur") : v == "expiredsig" ? O::tr("Abgelaufene Signatur") : O::tr("Fehlende Signatur"); }
QString dnst::statusName(int s, bool timeout)
{
    if (timeout) return "Timeout"; switch (s) { case 0: return "NOERROR"; case DNS_ERROR_RCODE_SERVER_FAILURE: return "SERVFAIL"; case DNS_ERROR_RCODE_NAME_ERROR: return "NXDOMAIN"; case DNS_ERROR_RCODE_REFUSED: return "REFUSED"; case DNS_ERROR_RCODE_FORMAT_ERROR: return "FORMERR"; case DNS_ERROR_RCODE_NOT_IMPLEMENTED: return "NOTIMP"; case DNS_ERROR_UNSECURE_PACKET: return "DNSSEC (9505)"; case DNS_ERROR_RCODE_BADSIG: return "BADSIG"; case DNS_ERROR_RCODE_BADKEY: return "BADKEY"; case DNS_ERROR_RCODE_BADTIME: return "BADTIME"; case DNS_INFO_NO_RECORDS: return "NODATA"; default: return O::tr("Fehler %1").arg(s); }
}
QString dnst::checkText(const Case &c)
{
    const bool good = c.variant.isEmpty(); switch (c.result) { case Pending: return "… " + O::tr("wird geprüft"); case Accepted: return good ? "✔ " + O::tr("Gültige Antwort erhalten") : "✖ " + O::tr("Fehlerhafte Antwort wurde akzeptiert"); case Rejected: return good ? "⚠ " + O::tr("Gültige Antwort wurde abgelehnt") : "✔ " + O::tr("Als ungültig abgelehnt"); case Generic: return good ? "⚠ " + O::tr("Nur ein allgemeiner Serverfehler") : "✔ " + O::tr("Abgelehnt, Grund nicht genannt"); case NoAnswer: return "⚠ " + O::tr("Keine Antwort, sagt nichts über DNSSEC"); case Unknown: return "⚠ " + (c.status ? O::tr("Unerwartete Antwort, vielleicht gefiltert") : O::tr("Antwortformat nicht unterstützt")); } return {};
}
QString dnst::dnssecText(Dnssec d, const std::vector<Case> &c)
{
    switch (d) { case NotChecked: return "○ " + O::tr("Nicht geprüft"); case Validated: return "✔ " + O::tr("DNSSEC funktioniert: Dein DNS-Weg erkennt gefälschte Antworten und blockiert sie."); case Hint: return "✔ " + O::tr("Hinweis auf Validierung: Fehlerhafte Antworten kamen nicht durch, der genaue Grund wurde aber nicht genannt."); case Unclear: return "⚠ " + O::tr("Nicht eindeutig");
    case AcceptedBad: { QStringList l; for (size_t i = 1; i < c.size(); ++i) if (c[i].result == Accepted) l << caseName(c[i].variant); return "✖ " + O::tr("Ungültige Antwort akzeptiert: %1").arg(l.join(", ")); } } return {};
}
QString dnst::leakText(Leak l)
{
    switch (l) { case LeakNotChecked: return "○ " + O::tr("Nicht geprüft"); case NoProfile: return "○ " + O::tr("Resolver erkannt. Für einen Vergleich fehlt das erwartete DNS-Profil."); case Expected: return "✔ " + O::tr("Im Test wurden nur erwartete Resolver erkannt."); case Unexpected: return "⚠ " + O::tr("Unerwarteter Resolver erkannt. VPN und DNS-Weiterleitung prüfen."); case Unassigned: return "⚠ " + O::tr("Zuordnung unklar."); case NoData: return "○ " + O::tr("DNS-Leak-Test nicht auswertbar."); } return {};
}

// ---- Export
namespace { /** Ersetzt Adressen und Hostnamen durch gleichbleibende Platzhalter, auch mitten im Text. */
struct Mask {
    bool on; QMap<QString, QString> known; QStringList hosts;
    Mask(const Result &r, bool o) : on(o) { if (!on) return; const auto add = [&](const QString &ip) { if (!ip.isEmpty() && !known.contains(ip)) known[ip] = QString("[IP %1]").arg(known.size() + 1); }; for (const auto &a : r.local) for (const auto &x : a.v4 + a.v6) add(x); for (const auto &x : r.resolvers) { add(x.ip); if (!x.host.isEmpty() && !hosts.contains(x.host)) hosts << x.host; } add(r.ip[0]); add(r.ip[1]); std::sort(hosts.begin(), hosts.end(), [](const auto &a, const auto &b) { return a.size() > b.size(); }); }
    QString operator()(QString s) const
    {
        if (!on || s.isEmpty()) return s; for (int i = 0; i < hosts.size(); ++i) s.replace(hosts[i], QString("[Host %1]").arg(i + 1), Qt::CaseInsensitive);
        static const QRegularExpression ip("(?<![\\w.:])(?:\\d{1,3}(?:\\.\\d{1,3}){3}|(?=[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:)[0-9A-Fa-f:.]{3,})(?:%\\w+)?(?![\\w:])"); QString r; qsizetype at = 0; for (auto it = ip.globalMatch(s); it.hasNext();) { const auto m = it.next(); const QString t = m.captured().section('%', 0, 0); const Ip p = Ip::parse(t); r += s.mid(at, m.capturedStart() - at) + (p.isNull() && !t.contains("::") ? m.captured() : known.value(t, known.value(p.str(), "[IP]"))); at = m.capturedEnd(); } return r + s.mid(at);
    }
};
}
static QString stamp(qint64 t) { if (!t) return {}; const auto d = QDateTime::fromMSecsSinceEpoch(t); return d.toOffsetFromUtc(d.offsetFromUtc()).toString(Qt::ISODateWithMs); }
static const char *checkId(Check c) { static const char *n[] = {"pending", "accepted", "rejected", "servfail", "no_answer", "unknown"}; return n[c]; }
static QJsonValue num(double v) { return v < 0 ? QJsonValue() : QJsonValue(std::round(v * 100) / 100); }
QJsonObject Result::json(bool mask) const
{
    const Mask m(*this, mask); QJsonArray l, q, r, c, sv; static const char *hn[] = {"pending", "answers", "no_answer", "not_asked"}; for (const auto &x : servers) sv << QJsonObject{{"adapter", m(x.adapter)}, {"ip", m(x.ip)}, {"state", hn[x.state]}, {"ms", num(x.ms)}}; const auto list = [&](const QStringList &s) { QJsonArray a; for (const auto &x : s) a << m(x); return a; }; static const char *dn[] = {"not_checked", "validated", "accepted_invalid", "hint", "unclear"}, *ln[] = {"not_checked", "no_profile", "expected", "unexpected", "unassigned", "no_data"};
    for (const auto &a : local) l << QJsonObject{{"adapter", m(a.name)}, {"active", a.active}, {"vpn", a.vpn}, {"virtual", a.virt}, {"ipv4", list(a.v4)}, {"ipv6", list(a.v6)}}; for (const auto &x : queries) q << QJsonObject{{"time", stamp(x.t)}, {"name", x.name}, {"answered", x.answered}, {"ms", num(x.ms)}, {"error", m(x.error)}};
    for (const auto &x : resolvers) r << QJsonObject{{"ip", m(x.ip)}, {"family", x.v6 ? "IPv6" : "IPv4"}, {"operator", x.org}, {"region", x.region}, {"host", m(x.host)}, {"count", x.count}, {"conflict", x.conflict}}; for (const auto &x : cases) c << QJsonObject{{"time", stamp(x.t)}, {"case", x.variant.isEmpty() ? "valid" : x.variant}, {"result", checkId(x.result)}, {"status", statusName(x.status, x.result == NoAnswer && !x.status)}, {"ms", num(x.ms)}, {"reason", m(x.reason)}, {"proven", x.proven}, {"text", checkText(x)}};
    return {{"session", session}, {"start", stamp(start)}, {"end", stamp(end)}, {"mode", external ? "external" : "local"}, {"provider", external ? QJsonValue(provider) : QJsonValue()}, {"network_changed", changed}, {"cancelled", cancelled}, {"local_dns", l}, {"local_servers", sv}, {"queries", q}, {"unsupported_answers", unsupported}, {"resolvers", r}, {"public_ipv4", m(ip[0])}, {"public_ipv4_error", m(ipError[0])}, {"public_ipv6", m(ip[1])}, {"public_ipv6_error", m(ipError[1])}, {"dnssec", dn[dnssecState()]}, {"dnssec_text", dnssecText(dnssecState(), cases)}, {"dnssec_cases", c}, {"leak", ln[leakState()]}, {"leak_text", leakText(leakState())}, {"expected", list(expected)}, {"masked", mask}};
}
QByteArray Result::csv(bool mask) const
{
    const Mask m(*this, mask); QByteArray o = "\xEF\xBB\xBFZeitpunkt;Verfahren;Prüffall;Ergebnis;Fehlergrund;Laufzeit ms;Anzahl\r\n"; const auto cell = [](QString t) { if (!t.isEmpty() && QString("=+-@").contains(t[0])) t.prepend('\''); if (t.contains(';') || t.contains('"') || t.contains('\n')) t = '"' + t.replace('"', "\"\"") + '"'; return t; }; const QLocale loc; const auto row = [&](qint64 t, const QString &a, const QString &b, const QString &c, const QString &e, double ms, int n = -1) { o += (QStringList{stamp(t), a, cell(b), cell(c), cell(e), ms < 0 ? QString() : loc.toString(ms, 'f', 2).remove(loc.groupSeparator()), n < 0 ? QString() : QString::number(n)}.join(';') + "\r\n").toUtf8(); };
    for (const auto &a : local) row(start, "Konfiguration", m(a.name), m((a.v4 + a.v6).join(' ')), {}, -1); for (const auto &x : servers) row(start, "DNS-Server", m(x.ip), homeText(x), {}, x.ms); for (const auto &x : queries) row(x.t, "Abfrage", x.name, x.answered ? "Antwort" : "Keine Antwort", m(x.error), x.ms); for (const auto &x : resolvers) row(end, "Resolver", m(x.ip), QStringList{x.org, x.region, m(x.host)}.join(" | "), x.conflict ? "Betreiber widersprüchlich" : "", -1, x.count); if (external) for (int i = 0; i < 2; ++i) row(end, "Öffentliche IP", i ? "IPv6" : "IPv4", m(ip[i]), m(ipError[i]), -1); for (const auto &x : cases) row(x.t, "DNSSEC", caseName(x.variant), checkText(x), m(x.reason), x.ms); row(end, "DNSSEC", "Gesamt", dnssecText(dnssecState(), cases), changed ? "Netzwerk gewechselt" : cancelled ? "Abgebrochen" : "", -1); row(end, "DNS-Leak", "Gesamt", leakText(leakState()), {}, -1); return o;
}
QString Result::text(bool mask) const
{
    const Mask m(*this, mask); QStringList l{O::tr("DNS-Test") + ", " + QLocale().toString(QDateTime::fromMSecsSinceEpoch(start), QLocale::ShortFormat)}; for (const auto &a : local) l << QString("%1: %2").arg(m(a.name), m((a.v4 + a.v6).join(", "))); for (const auto &x : servers) l << QString("  %1: %2").arg(m(x.ip), homeText(x)); if (!external) return l.join('\n');
    l << QString() << O::tr("Beobachtete Resolver: %1").arg(resolvers.size()); for (const auto &r : resolvers) { QStringList p{m(r.ip)}; for (const auto &x : {r.org, r.region, m(r.host)}) if (!x.isEmpty()) p << x; l << "  " + p.join(" · ") + QString(" (%1×)").arg(r.count); } l << leakText(leakState()) << QString() << "DNSSEC: " + dnssecText(dnssecState(), cases); for (const auto &c : cases) l << "  " + caseName(c.variant) + ": " + checkText(c) + " (" + statusName(c.status, c.result == NoAnswer && !c.status) + ")"; l << QString(); for (int i = 0; i < 2; ++i) l << (i ? "IPv6: " : "IPv4: ") + (ip[i].isEmpty() ? O::tr("nicht ermittelt") : m(ip[i])); return l.join('\n');
}

// ---- Ablauf
DnsTest::DnsTest(QObject *p) : QObject(p)
{
    m_total.setSingleShot(true); connect(&m_total, &QTimer::timeout, this, &DnsTest::end); m_watch.setInterval(1000); connect(&m_watch, &QTimer::timeout, this, &DnsTest::look);
    fetch = [this](int family, std::function<void(const QString &, const QString &)> done) {
        if (!m_net) { m_net = new QNetworkAccessManager(this); m_net->setProxy(QNetworkProxy::NoProxy); } QNetworkRequest q(QUrl(provider.ipUrls.value(family))); q.setAttribute(QNetworkRequest::Http2AllowedAttribute, false); q.setAttribute(QNetworkRequest::CacheLoadControlAttribute, QNetworkRequest::AlwaysNetwork); q.setHeader(QNetworkRequest::UserAgentHeader, "NetMonitor/1.0"); q.setTransferTimeout(5000); auto *r = m_net->get(q);
        connect(r, &QNetworkReply::finished, this, [r, done, family] { r->deleteLater(); const QByteArray d = r->read(200).trimmed(); const Ip ip = Ip::parse(QString::fromLatin1(d)); if (r->error() != QNetworkReply::NoError) done({}, r->errorString()); else if (ip.isNull() || ip.v6 != (family == 1)) done({}, tr("Antwortformat nicht unterstützt")); else done(ip.str(), {}); });
    };
}
DnsTest::~DnsTest() = default;
static QString fresh() { return QString("%1").arg(QRandomGenerator::system()->generate(), 8, 16, QChar('0')); }
bool DnsTest::start(bool external, bool meta, const QStringList &expected)
{
    if (m_busy) return false; ++m_run; m_open = 0; m_r = {}; m_r.session = QUuid::createUuid().toString(QUuid::WithoutBraces); m_r.start = QDateTime::currentMSecsSinceEpoch(); m_r.external = external; m_r.meta = meta; m_r.expected = expected; m_r.local = local(); m_print = fingerprint(m_r.local);
    QStringList seen; for (const auto &a : m_r.local) for (const QString &x : a.v4 + a.v6) { if (seen.contains(x)) continue; seen << x; m_r.servers.push_back({a.name, x, a.vpn || !homeAddress(x) ? Skipped : Waiting}); } m_open = int(std::count_if(m_r.servers.begin(), m_r.servers.end(), [](const auto &s) { return s.state == Waiting; }));
    if (external) { m_r.provider = provider.name; for (const char *v : {"", "badsig", "expiredsig", "nosig"}) m_r.cases.push_back({v}); m_open += 3 + 4 + 2; } m_busy = true; if (!m_open) { end(); return true; } m_total.start(total); m_watch.start(); emit changed(); const int now = m_run;
    for (size_t i = 0; i < m_r.servers.size() && run(now); ++i) { auto &s = m_r.servers[i]; if (s.state != Waiting) continue; const int id = ++m_id; if (!external) emit sent(id, "home"); unsigned scope = 0; for (const auto &a : m_r.local) if (a.name == s.adapter) scope = a.scope; QPointer<DnsTest> self(this); const QString ip = s.ip;
        probe(ip.startsWith("fe80:") ? ip + '%' + QString::number(scope) : ip, [this, self, now, i, id, external](double ms) { if (!self || !run(now)) return; auto &h = m_r.servers[i]; h.state = ms < 0 ? Silent : Answers; h.ms = ms; if (!external) emit answered(id, ms < 0 ? NoAnswer : Accepted, ms); one(); }); }
    if (!external || !run(now)) return true;
    for (int i = 0; i < 3; ++i) query({}, Txt, {}, true, [this](const Answer &a) {
        if (a.status || a.timeout) return one(); const auto o = parse(a.text); if (!o) { ++m_r.unsupported; return one(); } const bool known = std::any_of(m_r.resolvers.begin(), m_r.resolvers.end(), [&](const auto &r) { return r.ip == o->ip; }); m_r.observe(*o); if (known || !m_r.meta) return one(); ++m_open; one(); // Hostname nur einmal je Adresse
        const Ip ip = Ip::parse(o->ip); QString n; if (ip.v6) { for (int k = 15; k >= 0; --k) n += QString("%1.%2.").arg(ip.b[size_t(k)] & 15, 0, 16).arg(ip.b[size_t(k)] >> 4, 0, 16); n += "ip6.arpa"; } else { n = QStringList{o->ip.section('.', 3, 3), o->ip.section('.', 2, 2), o->ip.section('.', 1, 1), o->ip.section('.', 0, 0)}.join('.') + ".in-addr.arpa"; }
        query({}, Ptr, n, false, [this, k = o->ip](const Answer &p) { if (!p.status && !p.text.isEmpty()) for (auto &r : m_r.resolvers) if (r.ip == k) r.host = p.text.first(); one(); }); });
    for (size_t i = 0; i < 4; ++i) query(m_r.cases[i].variant, Txt, {}, true, [this, i](const Answer &a) { auto &c = m_r.cases[i]; c.result = judge(a); c.status = a.status; c.ms = a.timeout ? -1 : a.ms; c.reason = c.result == Accepted ? QString() : c.result == Unknown && !a.status ? tr("Antwortformat nicht unterstützt") : statusName(a.status, a.timeout); if (!i || c.result != Generic) return one();
        query(c.variant, Unchecked, {}, true, [this, i](const Answer &b) { auto &k = m_r.cases[i]; if (judge(b) == Accepted) { k.result = Rejected; k.proven = true; } one(); }); }); // Gegenprobe: kommt die Antwort ohne Prüfung durch, war die Prüfung der Grund und keine Störung
    for (int f = 0; f < 2; ++f) { const int run = m_run; fetch(f, [this, f, run](const QString &ip, const QString &err) { if (run != m_run || !m_busy) return; m_r.ip[f] = ip; m_r.ipError[f] = err; one(); }); } return true;
}
/** Eine Abfrage mit eigenem Zeitlimit; bei Zeitablauf einmal mit neuem Namen wiederholen. */
void DnsTest::query(const QString &variant, int kind, const QString &name, bool again, std::function<void(const Answer &)> done)
{
    const bool ptr = kind == Ptr; const QString seen = kind == Unchecked ? QString() : variant; const int run = m_run, id = ++m_id; const QString n = ptr ? name : provider.query(fresh(), variant); const size_t row = m_r.queries.size(); const qint64 t = QDateTime::currentMSecsSinceEpoch(); if (!ptr) m_r.queries.push_back({n, t}); if (kind == Txt) for (auto &c : m_r.cases) if (!variant.isEmpty() && c.variant == variant) c.t = t; if (m_r.cases[0].t == 0) m_r.cases[0].t = t; if (!ptr) emit sent(id, seen);
    auto over = std::make_shared<bool>(false); const auto settle = [=, this](const Answer &a) {
        if (*over) return; *over = true; if (run != m_run || !m_busy) return; if (!ptr) { auto &q = m_r.queries[row]; q.answered = !a.timeout; q.ms = a.timeout ? -1 : a.ms; if (a.timeout || a.status) q.error = statusName(a.status, a.timeout); emit answered(id, judge(a), a.ms); } if (a.timeout && again) return query(variant, kind, name, false, done); done(a); };
    QTimer::singleShot(limit, this, [settle] { settle({0, true, {}, -1}); }); QPointer<DnsTest> self(this); ask(n, kind, [settle, self](const Answer &a) { if (self) settle(a); });
}
void DnsTest::one(bool) { emit changed(); if (--m_open <= 0) end(); }
void DnsTest::look() { if (m_busy && fingerprint(local()) != m_print) { m_r.changed = true; end(); } }
void DnsTest::end()
{
    if (!m_busy) return; m_busy = false; ++m_run; m_total.stop(); m_watch.stop(); m_r.end = QDateTime::currentMSecsSinceEpoch(); for (auto &c : m_r.cases) if (c.result == Pending) { c.result = NoAnswer; c.reason = m_r.changed ? tr("Netzwerk gewechselt") : m_r.cancelled ? tr("Abgebrochen") : statusName(0, true); } for (auto &s : m_r.servers) if (s.state == Waiting) s.state = Silent; if (m_r.external) for (int i = 0; i < 2; ++i) if (m_r.ip[i].isEmpty() && m_r.ipError[i].isEmpty()) m_r.ipError[i] = tr("Keine Antwort"); emit changed(); emit finished();
}
void DnsTest::cancel() { if (!m_busy) return; m_r.cancelled = true; end(); }
void DnsTest::reset() { if (m_busy) return; m_r = {}; emit changed(); }
