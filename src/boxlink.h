#pragma once
#include <QDateTime>
#include <QElapsedTimer>
#include <QHash>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QTimer>
#include <QUdpSocket>
#include <deque>
#include <functional>
#include <vector>

/** Auskünfte des Routers über TR-064 (FRITZ!Box) und IGD (UPnP). Liest nur und ändert nichts. */
namespace home {
struct Seen { QString mac, ip, name, link; bool online = true; };
struct RouterInfo { QString model, firmware, status, link, ip, ip6; double down = -1, up = -1; /* Leitungsrate in Bit/s, -1: unbekannt */ qint64 uptime = -1, online = -1; double totalDown = -1, totalUp = -1; /* Bytes */ QStringList dns; int devices = -1; /* gerade online laut Geräteliste */ bool fritz = false, upnp = false, login = false; };

// Antworten der Router
QHash<QString, QString> soapValues(const QByteArray &xml);
struct Service { QString type, control, scpd; }; std::vector<Service> services(const QByteArray &xml, QString *model = nullptr);
struct Description { std::vector<Service> services; QString model, firmware, id; bool valid = false; }; Description description(const QByteArray &xml); // valid: wohlgeformtes XML
QStringList actions(const QByteArray &scpd);      // Namen der angebotenen Aktionen
QString lastUser(const QByteArray &xml);          // aus der Benutzerliste der FRITZ!Box
std::vector<Seen> hostList(const QByteArray &xml);
struct Hop { QString parent, link; double speed = 0; bool relay = false; QString cls, model, maker; bool byUser = false; }; QHash<QString, Hop> meshList(const QByteArray &json); // je MAC, wo das Gerät hängt
QByteArray soapBody(const QString &service, const QString &action, const QList<std::pair<QString, QString>> &args = {});
/** Eingabe des Nutzers als Hostname oder IP. Leer ohne Fehler heißt automatisch. */
QString targetHost(const QString &input, int port, QString *error);

/** Durchsatz aus einem Zähler, je Richtung einer. Liefert Mbit/s oder -1, wenn der Abstand nichts hergibt. */
class Meter {
public:
    static constexpr qint64 Min = 100'000'000, Max = 30'000'000'000; // ns
    double add(quint64 bytes, qint64 ns);
    void reset() { m_ns = -1; }
private:
    quint64 m_bytes = 0; qint64 m_ns = -1;
};

class RouterLink : public QObject {
    Q_OBJECT
public:
    enum State { Idle, Busy, Ok, Failed, Missing, Denied, Confirm }; // Missing: gibt es dort nicht, Confirm: anderer Router als bisher
    enum Area { Reach, Tr64, Igd, Login, Wan, Traffic, Hosts, Mesh, Areas };
    enum Source { None, Direct, Counter };
    struct Check { State state = Idle; qint64 tried = 0, ok = 0; QString error; bool stale() const { return state != Ok && ok > 0; } };
    struct Line { qint64 at = 0; QString service, action; int net = 0, http = 0, soap = 0; QString text; }; // nie mit Kennwort, Sitzung oder Inhalt
    struct Sample { qint64 ms = 0; double down = 0, up = 0; }; // Mbit/s
    explicit RouterLink(QObject *parent = nullptr); ~RouterLink() override;
    void start(); void stop();
    void setTarget(const QString &host, const QString &error = {}); // leer: kein Router bekannt
    void setNetwork(const QString &id) { m_place = id; }
    void setLogin(const QString &user, const QString &pass, const QString &trust, bool rejected = false); // trust: diesem Router gehört das Kennwort
    void reset();                                  // gleiche Adresse, aber anderes Netz
    void refresh(bool rediscover = false); void setLive(bool on); bool live() const { return m_live; } void hold(bool on);
    bool busy() const { return !m_active.empty() || m_lookup || m_ssdpWait.isActive() || (m_live && m_measuring); }
    const RouterInfo &info() const { return m_info; } const Check &check(Area a) const { return m_check[a]; } const std::deque<Line> &log() const { return m_log; }
    QString host() const { return m_host; } QString ip() const { return m_ip; } QString place() const { return m_place; } QString id() const { return m_id; } bool rejected() const { return m_bad; } qint64 updated() const; // letzte erfolgreiche Auskunft
    const std::deque<Sample> &samples() const { return m_samples; } double down() const { return m_down; } double up() const { return m_up; } Source source() const { return m_source; } qint64 clock() const { return m_clock.elapsed(); }
    void demo(const RouterInfo &i);
    int port = 49000, timeout = 8000, ssdpWait = 4000, liveEvery = 2000, second = 1000; // im Test andere
signals:
    void changed(); void measured(); void trusted(const QString &id);
    void address(const QString &ip, const QString &ip6); void noAddress();
    void hosts(const std::vector<home::Seen> &h); void mesh(const QHash<QString, home::Hop> &m);
private:
    struct Reply { bool ok = false; int net = 0, http = 0, soap = 0; QString error; QByteArray data; QHash<QString, QString> v; bool unsupported() const { return soap == 401 || soap == 602 || soap == 606 || http == 401 || http == 403 || http == 404 || http == 405 || http == 501; } };
    using Done = std::function<void(const Reply &)>; enum Way { Addon, Totals, TrTotals };
    void clear(); void cancel(); void begin(Area a); void finish(Area a, State s, const QString &error = {}); void note(const QString &service, const QString &action, const Reply &r, const QString &text = {});
    void send(const QUrl &base, const QString &path, const QByteArray &body, const QString &service, const QString &action, bool login, Done done); void call(bool tr, const Service &s, const QString &action, Done done); const Service *find(bool tr, const QString &type) const;
    void resolve(); void describeTr(); void describeIgd(const QUrl &at = {}); void igdFailed(State s, const QString &error); void discover(); void reached(); void askLogin(); void askLists();
    void askWan(bool tr); void askStatus(bool tr, std::vector<Service> l, size_t i, int pick); void askAddress(bool tr, const Service &s, bool have); void wanDone(bool tr, bool ok);
    void kick(); void schedule(int ms); void measure(); void measureNow(); void totals(bool tr); void counted(quint64 down, quint64 up, qint64 t1, qint64 t2); void sample(double down, double up, Source s); void missed(const Reply &r);
    QNetworkAccessManager *m_net = nullptr; std::vector<QNetworkReply *> m_active; QUdpSocket m_ssdp; QTimer m_ssdpWait, m_liveTimer; QElapsedTimer m_clock;
    QString m_host, m_hostError, m_ip, m_lastIp, m_user, m_name, m_pass, m_trust, m_id, m_place, m_boxFirmware, m_netError, m_igdError, m_wanError; State m_igdState = Failed; RouterInfo m_info; Check m_check[Areas]; std::deque<Line> m_log; std::vector<Service> m_tr, m_igd; QUrl m_base, m_igdBase;
    quint64 m_gen = 0; bool m_run = false, m_hold = false, m_lookup = false, m_trBusy = false, m_igdBusy = false, m_loginBusy = false, m_wanBusy = false, m_listBusy = false, m_bad = false, m_answered = false, m_demo = false, m_set = false;
    bool m_live = false, m_measuring = false, m_planned = false; std::deque<Way> m_ways; int m_fails = 0; Source m_source = None; double m_down = -1, m_up = -1; Meter m_meterDown, m_meterUp; int m_meterWay = -1; std::deque<Sample> m_samples;
};
}
