#pragma once
#include "capture.h"
#include "config.h"
#include "firewall.h"
#include "flows.h"
#include "history.h"
#include "stability.h"
#include "line.h"
#include "diag.h"
#include "router.h"
#include "redirect.h"
#include "modes.h"
#include "home.h"
#include "connectionpath.h"
#include "burst.h"
#include "dnslink.h"
#include "shortevents.h"
#include <QThreadPool>
#include <QTimer>

/** Verbindet Aufzeichnung, Firewall und Umleitung; die Oberfläche spricht nur hiermit. */
class Engine : public QObject {
    Q_OBJECT
public:
    explicit Engine(QObject *parent = nullptr);
    ~Engine() override { shutdown(); }
    Config cfg;
    void start(const QString &geoDir);
    void shutdown();
    void demo(const QString &geoDir);               // erfundener Verkehr für Bildschirmfotos, ohne Netz und Firewall
    void save(); void saveSoon() { m_soon.start(400); } // Ziehen an Spalten soll nicht bei jedem Bildpunkt schreiben

    const FlowTable &table() const { return m_table; }
    std::vector<Adapter> adapterList() const { return m_adapters; }
    QString adapter() const { return m_adapter; }
    void selectAdapter(const QString &id);

    bool firewallActive() const { return m_fw.active(); }
    bool panic() const { return m_panic; }
    void setPanic(bool on);
    void setBlockInbound(bool on);
    void addRule(FwRule r);
    void changeRulePath(int i, const QString &path);
    bool changeProgramPath(const QString &oldPath, const QString &newPath);
    void removeRule(int i);
    void removeRules(const QSet<int> &rows);
    void enableRule(int i, bool on);
    enum Answer { Always, Once, Never, Later, Pattern };
    void wantPermission(Firewall::Drop d) const; // fragt höchstens einmal je Programm und Richtung
    void setAsk(bool on);
    void answer(const Firewall::Drop &d, Answer a);
    void setPermission(const QString &path, bool inbound, Config::Permission p);
    void forget(const QString &path);
    void forgetPrograms(const QStringList &paths);
    bool learning() const { return m_learning; }
    int ruleFor(const FwRule &r) const;             // gleiche Regel schon vorhanden?
    const FwRule *ruleOn(const Flow &f) const;      // welche Regel trifft diese Verbindung?

    static constexpr const char *PingTarget = "1.1.1.1";
    void setMonitor(bool on);
    const Quota &quota() const { return m_quota; } void setLimit(const QString &name, const DataLimit &l); void liftLimit(const QString &name);
    void setFence(const fence::Settings &s); const fence::Guard &fence() const { return m_fence; } QString dataDir() const { return m_dataDir; }
    void setThreat(threat::Settings s); void scanThreats(qint64 now); Router::Decision decide(const ProcInfo &p, const QString &host, int port, const QString &ip); threat::Guard threats;    // Bedrohungsschutz: Listen gesperrter IP-Bereiche
    struct Blocked { qint64 at = 0; QString path, ip, host, country, org; bool inbound = false; int count = 1; }; const std::deque<Blocked> &blocked() const { return m_blocked; } // neueste zuerst
    burst::Detector bursts; brief::Log shorts; brief::Traffic traffic; FineProbe fine{shorts}; void collectBursts(qint64 now); QString otherTest() const; /* aktiver Test, neben dem keine Feinmessung laufen soll */ void applyBurstLimit(); double lineSpeed(bool up) const; // Byte/s aus dem letzten Speedtest, 0 unbekannt
    static QString backupDir(); void restoreRules(const QJsonObject &firewall, bool add);
    const LineStats &lineStats(bool gateway) const { return m_line[gateway ? 0 : 1]; }
    GeoInfo geoOf(const Ip &ip) { return m_geo.find(ip); }
    bool othersAnswer() const { return !m_outage.down() && (m_outage.answers(2) || m_outage.answers(3)); } // andere Internetziele als PingTarget
    bool offline() const { return m_outage.down(); }
    QString gateway() const { return m_gateway; }
    History history;
    DnsLink dns;                                     // lokaler DNS-Dienst
    Stability stability{&history};
    home::Home home;
    cpath::Meter paths; std::function<QJsonObject()> windowsProxy; cpath::Facts pathFacts(const cpath::Endpoint &e) const; // Verbindungspfad: Messungen und was über den Weg dieser Verbindung belegt ist

    bool shaping() const { return m_shaper.active(); }
    void setShaping(bool on);
    void pauseShaping(bool pause);                  // während der Kalibrierung
    void setShape(const shape::Settings &s);
    void setModes(bool gaming, bool streaming, double reserve); void setGame(const QString &path, std::optional<bool> game); const modes::Active &activeModes() const { return m_modes; } shape::Settings effectiveShape() const { return modes::settings(cfg.shape, m_modes); }
    double reserved() const;                        // tatsächlich zugesichertes Upload aller Streamingprogramme
    void setBand(const QString &key, const shape::Band &b);
    const shape::Driver::State &shapeState() const { return m_shapeState; }
    QString shapeError() const { return m_shapeError; }
    QString shapeKey(int id) const { return id > 0 && id <= m_shapeKeys.size() ? m_shapeKeys[id - 1] : QString(); }
    QString shapeName(int id) const;

    bool quiet() const;                             // kein Spiel, Stream, Anruf oder Test, den ein Neustart stören würde
    bool routing() const { return m_router.active(); }
    bool catching() const { return m_catch.active(); } void setCatchAll(bool on);
    quint16 routerPort() const { return m_router.port(); }
    void setRouting(bool on);
    void routesChanged();
    void testProxy(const ProxyDef &p);
signals:
    void updated();
    void pinged(bool gateway, double ms);
    void historyChanged(); void limitsChanged();
    void limitReached(const QString &name, int period, int percent, bool blocked);
    void shapingChanged();
    void outage(bool began, bool router, int seconds);
    void packets(const std::vector<PacketRow> &rows);
    void message(const QString &text, bool error);
    void rulesChanged(); void fenceChanged(); void threatChanged();
    void routingChanged();
    void adaptersChanged();
    void newProgram(const ProcInfo &p);
    void permissionWanted(const Firewall::Drop &d);
    void proxyTested(const QString &name, bool ok, const QString &text);
private:
    void applyRules(); std::vector<FwRule> activeRules() const { auto r = cfg.rules; r.insert(r.end(), m_quotaRules.begin(), m_quotaRules.end()); return r; } void checkLimits(qint64 now); bool limitRules(qint64 sec);
    fence::Guard m_fence; QString m_dataDir; mutable std::deque<Blocked> m_blocked; void noteBlocked(const QString &path, const QString &ip, const QString &host, bool inbound) const; QHash<QString, History::Contact> m_contacts;
    void threatDrop(const Firewall::Drop &d); QSet<quint64> m_checked, m_reported; qint64 m_checkedAt = 0; // geprüfte und schon gemeldete Verbindungen
    Quota m_quota; std::vector<FwRule> m_quotaRules; QTimer m_backup; quint64 m_lost = 0;
    bool mayConnect(const QString &path) const;
    void drain();
    void refreshNames();
    void poll();
    void tick();
    bool startShaper(); int shapeId(const QString &path); void feedShaper(const std::vector<ConnRow> &rows); void applyBands(); void startPings();
    void record(qint64 now);
    static QNetworkProxy toProxy(const ProxyDef &p);
    void startPing(int which, const QString &ip); void answered(int target, qint64 t, bool ok);
    void updateModes(const std::vector<ConnRow> &rows); void applyModes(); QMap<QString, shape::Band> effectiveBands() const; bool startCatch(QString *error); void stopCatch(); void catchRules(); void cutDirect(); static QString driverDir();
    modes::Active m_modes; QSet<QString> m_known; QHash<QString, modes::Kind> m_kinds; QHash<QString, qint64> m_modeSeen; std::unique_ptr<Pinger> m_more[2]; redirect::Catcher m_catch;
    std::unique_ptr<Pinger> m_ping[2]; LineStats m_line[2]; diag::OutageDetector m_outage; shape::Driver m_shaper; shape::Driver::State m_shapeState; QString m_shapeError, m_saveError; QStringList m_shapeKeys; QHash<QString, int> m_shapeIds; QHash<quint32, std::pair<int, qint64>> m_shapePorts; QString m_gateway; struct Seen { quint64 down, up; }; QHash<quint64, Seen> m_seen; QHash<QString, History::Program> m_use; double m_minDown = 0, m_minUp = 0; qint64 m_minute = 0;
    Geo m_geo; FlowTable m_table; Capture m_capture; Firewall m_fw; Router m_router;
    std::vector<Adapter> m_adapters; QString m_adapter; bool m_panic = false, m_learning = false, m_running = false;
    QTimer m_drain, m_poll, m_tick, m_soon; qint64 m_started = 0; int m_ticks = 0; std::unique_ptr<QThread> m_namer, m_cleaner; GoneList m_goneList; QString m_told; void cleanRules(); QThreadPool m_twinReader; void askTwin(const Firewall::Drop &d); QSet<QString> m_onceOut, m_onceIn; mutable QSet<QString> m_asked;
};
