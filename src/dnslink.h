#pragma once
#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QObject>
#include <QSet>
#include <QStringList>
#include <QTimer>
#include <functional>

class QLocalSocket;

/** Verbindung zum DNS-Dienst (netmonitor-dns.exe). Alles läuft nebenher; die Oberfläche wartet nie auf eine Antwort. */
class DnsLink : public QObject {
    Q_OBJECT
public:
    enum State { Missing, None, Stopped, Waiting, Online }; // Datei fehlt, nicht eingerichtet, angehalten, startet, erreichbar
    using Done = std::function<void(bool ok, const QString &error, const QJsonValue &result)>;
    explicit DnsLink(QObject *parent = nullptr); ~DnsLink() override;

    void begin(bool wake);                          // wake: angehaltenen Dienst starten, wenn der Schutz zuletzt an war
    void end();
    void watch(QObject *who, bool on);              // solange jemand zusieht, jede Sekunde nachfragen, sonst alle zehn
    void call(const QString &cmd, const QJsonObject &data = {}, Done done = {}, int timeout = 15000);
    void patch(const QJsonObject &change, Done done = {});
    /** Dienst einrichten oder starten, Einstellungen setzen, dann Windows umstellen. */
    void enable(const QJsonObject &change, const QString &profile, int autostart, Done done);
    void helper(const QString &cmd, Done done);     // install, uninstall, restore
    void poll();

    State state() const { return m_state; } bool on() const { return m_state == Online && status["on"].toBool(); } bool filtering() const { return on() && status["filter"].toBool() && status["pause"].toDouble() == 0; } bool strict() const { return filtering() && config["strict"].toBool(); } bool busy() const { return m_busy; }
    QStringList troubles() const;                   // was gerade nicht stimmt, in Worten
    static QString explain(const QString &code, const QString &detail); static QString exe();
    QJsonObject status, config; QStringList strictAddrs; // bekannte DNS-Server, die andere Programme nicht erreichen sollen
    std::function<QJsonObject(const QString &cmd, const QJsonObject &data)> fake; // Tests und Beispieldaten: Antwort ohne Dienst
signals:
    void polled(); void configured(); void switched(bool strict); // Programme dürfen (nicht) mehr selbst DNS-Server fragen
private:
    void connectPipe(); void read(); void drop(const QString &why); void take(const QJsonObject &s); void judge(); void setState(State s); State look() const;
    struct Call { Done done; QTimer *timer; QByteArray line; };
    QLocalSocket *m_socket; QByteArray m_in; QHash<qint64, Call> m_calls; qint64 m_next = 0; State m_state = None; QTimer m_timer; QSet<QObject *> m_watchers; bool m_busy = false, m_polling = false, m_was = false, m_running = false; double m_version = -1; QString m_pipe;
};
/** adblock.json: Einstellungen, Sperrlisten, Erlaubnislisten und eigene Regeln (Zeile für Zeile) in lesbarer Form. */
namespace adblock { QString file(); QJsonObject pack(QJsonObject config); QJsonObject unpack(const QJsonObject &file); bool save(const QJsonObject &config); } // unpack: Änderung für den Dienst, leer: fremde Datei
void dnsDemo(DnsLink &l); // Beispieldaten für Bilder und Oberflächentests, ohne Dienst
