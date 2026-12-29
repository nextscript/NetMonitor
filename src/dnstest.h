#pragma once
#include <QDateTime>
#include <QElapsedTimer>
#include <QJsonObject>
#include <QObject>
#include <QPointer>
#include <QStringList>
#include <QTimer>
#include <functional>
#include <memory>
#include <optional>
#include <vector>

/** DNS-Test: welche Resolver sieht das Internet, und prüfen sie DNSSEC? Ändert nichts am System. */
namespace dnst {
// ---- Konfiguration dieses PCs
struct AdapterDns { QString name; bool active = false, vpn = false, virt = false; QStringList v4, v6; unsigned scope = 0; }; // scope: Schnittstelle für fe80-Adressen
std::vector<AdapterDns> adapters();                       // liest nur, schickt nichts
QString fingerprint(const std::vector<AdapterDns> &a);    // ändert sich bei Adapter-, VPN- oder DNS-Wechsel

// ---- Antworten
struct Answer { int status = 0; bool timeout = false; QStringList text; double ms = -1; }; // status: Windows-Fehlernummer
enum Kind { Txt, Ptr, Unchecked };                        // Unchecked: DNSSEC-Prüfung für diese Abfrage abgeschaltet
void ask(const QString &name, int kind, std::function<void(const Answer &)> done);      // über die normale Namensauflösung von Windows; die Antwort kommt im Hauptthread
bool homeAddress(const QString &ip);                      // private, link-lokale oder eigene Adresse
void probe(const QString &ip, std::function<void(double)> done); // fragt einen DNS-Server im Heimnetz nach "localhost", ohne Weiterleitung; ms oder -1
struct Observation { QString ip, org, region; };
std::optional<Observation> parse(const QStringList &txt); // leer: Antwortformat nicht unterstützt

/** Der Testdienst; austauschbar, etwa gegen einen eigenen Server. */
struct Provider { QString name = "dnscheck.tools", zone = "test.dnscheck.tools"; QStringList ipUrls{"https://api.ipify.org", "https://api6.ipify.org"}; QString query(const QString &id, const QString &variant = {}) const { return id + (variant.isEmpty() ? QString() : "-" + variant) + "." + zone; } };

enum Check { Pending, Accepted, Rejected, Generic, NoAnswer, Unknown }; // Rejected: ausdrücklicher Prüffehler, Generic: nur ein allgemeiner Serverfehler
struct Case { QString variant; Check result = Pending; int status = 0; double ms = -1; QString reason; qint64 t = 0; bool proven = false; }; // proven: ohne Prüfung kam dieselbe Antwort durch, die Prüfung ist also der Grund
enum Home { Waiting, Answers, Silent, Skipped };          // Skipped: öffentlich oder im VPN, wird nicht gefragt
struct Server { QString adapter, ip; Home state = Waiting; double ms = -1; };
Check judge(const Answer &a);
enum Dnssec { NotChecked, Validated, AcceptedBad, Hint, Unclear };
Dnssec dnssec(const std::vector<Case> &c, bool complete);  // erster Fall ist die gültige Kontrolle
struct Resolver { QString ip, org, region, host; bool v6 = false, conflict = false; int count = 0; };
enum Leak { LeakNotChecked, NoProfile, Expected, Unexpected, Unassigned, NoData };
Leak leak(const std::vector<Resolver> &r, const QStringList &expected);
bool matches(const Resolver &r, const QStringList &expected);
struct Query { QString name; qint64 t; double ms = -1; bool answered = false; QString error; };

struct Result {
    QString session; qint64 start = 0, end = 0; bool external = false, meta = false, changed = false, cancelled = false; QString provider;
    std::vector<AdapterDns> local; std::vector<Server> servers; std::vector<Query> queries; std::vector<Resolver> resolvers; int unsupported = 0; std::vector<Case> cases; QString ip[2], ipError[2]; QStringList expected;
    void observe(const Observation &o); bool complete() const { return external && end && !changed && !cancelled; }
    Dnssec dnssecState() const { return external ? dnssec(cases, complete()) : NotChecked; } Leak leakState() const { return !external ? LeakNotChecked : leak(resolvers, expected); }
    QJsonObject json(bool mask) const; QByteArray csv(bool mask) const; QString text(bool mask) const;
};
QString caseName(const QString &variant); QString homeText(const Server &s); QString homeSummary(const std::vector<Server> &s); QString checkText(const Case &c); QString dnssecText(Dnssec d, const std::vector<Case> &c); QString leakText(Leak l); QString statusName(int status, bool timeout = false);
}

class DnsTest : public QObject {
    Q_OBJECT
public:
    explicit DnsTest(QObject *p = nullptr); ~DnsTest() override;
    bool start(bool external, bool meta, const QStringList &expected); void cancel(); void reset();
    bool busy() const { return m_busy; } const dnst::Result &result() const { return m_r; } bool has() const { return m_r.start > 0; } void expect(const QStringList &e) { m_r.expected = e; emit changed(); }
    void adopt(dnst::Result r) { m_r = std::move(r); emit changed(); }
    dnst::Provider provider; int limit = 3000, total = 30000;
    // in Tests austauschbar
    std::function<void(const QString &, int, std::function<void(const dnst::Answer &)>)> ask = dnst::ask; std::function<void(const QString &, std::function<void(double)>)> probe = dnst::probe; std::function<std::vector<dnst::AdapterDns>()> local = dnst::adapters; std::function<void(int, std::function<void(const QString &, const QString &)>)> fetch; // Familie, dann (Adresse, Fehler)
signals:
    void changed(); void finished();
    void sent(int id, const QString &variant); void answered(int id, int check, double ms); // für die Animation
private:
    void query(const QString &variant, int kind, const QString &name, bool again, std::function<void(const dnst::Answer &)> done); bool run(int n) const { return n == m_run && m_busy; } void one(bool finishedOne = true); void end(); void look();
    dnst::Result m_r; bool m_busy = false; int m_run = 0, m_open = 0, m_id = 0; QTimer m_watch, m_total; QString m_print; class QNetworkAccessManager *m_net = nullptr;
};
