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
    void save() { cfg.save(); }

    const FlowTable &table() const { return m_table; }
    std::vector<Adapter> adapterList() const { return m_adapters; }
    QString adapter() const { return m_adapter; }
    void selectAdapter(const QString &id);

    bool firewallActive() const { return m_fw.active(); }
    bool panic() const { return m_panic; }
    void setPanic(bool on);
    void setBlockInbound(bool on);
    void addRule(FwRule r);
    void removeRule(int i);
    void enableRule(int i, bool on);
    enum Answer { Always, Once, Never, Later };
    void setAsk(bool on);
    void answer(const Firewall::Drop &d, Answer a);
    void setPermission(const QString &path, bool inbound, Config::Permission p);
    void forget(const QString &path);
    bool learning() const { return m_learning; }
    int ruleFor(const FwRule &r) const;             // gleiche Regel schon vorhanden?
    const FwRule *ruleOn(const Flow &f) const;      // welche Regel trifft diese Verbindung?

    static constexpr const char *PingTarget = "1.1.1.1";
    void setMonitor(bool on);
    const LineStats &lineStats(bool gateway) const { return m_line[gateway ? 0 : 1]; }
    GeoInfo geoOf(const Ip &ip) { return m_geo.find(ip); }
    bool offline() const { return m_outage.down(); }
    QString gateway() const { return m_gateway; }
    History history;
    Stability stability{&history};

    bool shaping() const { return m_shaper.active(); }
    void setShaping(bool on);
    void pauseShaping(bool pause);                  // während der Kalibrierung
    void setShape(const shape::Settings &s);
    void setBand(const QString &key, const shape::Band &b);
    const shape::Driver::State &shapeState() const { return m_shapeState; }
    QString shapeError() const { return m_shapeError; }
    QString shapeKey(int id) const { return id > 0 && id <= m_shapeKeys.size() ? m_shapeKeys[id - 1] : QString(); }
    QString shapeName(int id) const;

    bool routing() const { return m_router.active(); }
    quint16 routerPort() const { return m_router.port(); }
    void setRouting(bool on);
    void routesChanged();
    void testProxy(const ProxyDef &p);
signals:
    void updated();
    void pinged(bool gateway, double ms);
    void historyChanged();
    void shapingChanged();
    void outage(bool began, bool router, int seconds);
    void packets(const std::vector<PacketRow> &rows);
    void message(const QString &text, bool error);
    void rulesChanged();
    void routingChanged();
    void adaptersChanged();
    void newProgram(const ProcInfo &p);
    void permissionWanted(const Firewall::Drop &d);
    void proxyTested(const QString &name, bool ok, const QString &text);
private:
    void applyRules();
    void wantPermission(Firewall::Drop d) const;
    bool mayConnect(const QString &path) const;
    void drain();
    void refreshNames();
    void poll();
    void tick();
    bool startShaper(); int shapeId(const QString &path); void feedShaper(const std::vector<ConnRow> &rows); void applyBands(); void startPings();
    void record(qint64 now);
    Router::Decision decide(const ProcInfo &p, const QString &host, int port, const QString &ip) const;
    static QNetworkProxy toProxy(const ProxyDef &p);
    void startPing(int which, const QString &ip);
    std::unique_ptr<Pinger> m_ping[2]; LineStats m_line[2]; diag::OutageDetector m_outage; shape::Driver m_shaper; shape::Driver::State m_shapeState; QString m_shapeError; QStringList m_shapeKeys; QHash<QString, int> m_shapeIds; QHash<quint32, std::pair<int, qint64>> m_shapePorts; QString m_gateway; struct Seen { quint64 down, up; }; QHash<quint64, Seen> m_seen; QHash<QString, History::Program> m_use; double m_minDown = 0, m_minUp = 0; qint64 m_minute = 0;
    Geo m_geo; FlowTable m_table; Capture m_capture; Firewall m_fw; Router m_router;
    std::vector<Adapter> m_adapters; QString m_adapter; bool m_panic = false, m_learning = false, m_running = false;
    QTimer m_drain, m_poll, m_tick; qint64 m_started = 0; int m_ticks = 0; std::unique_ptr<QThread> m_namer; QSet<QString> m_onceOut, m_onceIn; mutable QSet<QString> m_asked;
};
