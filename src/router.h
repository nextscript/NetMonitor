#pragma once
#include "flows.h"
#include <QNetworkProxy>
#include <QPointer>
#include <QTcpServer>
#include <QTcpSocket>
#include <functional>

/**
 * Lokaler Umleitungs-Router auf 127.0.0.1. Spricht HTTP-Proxy und SOCKS5, erkennt das
 * aufrufende Programm am Port und leitet je nach Regel direkt, über einen Proxy oder gar nicht weiter.
 */
class Router : public QObject {
    Q_OBJECT
public:
    struct Decision { enum Kind { Direct, Proxy, Block } kind = Direct; QNetworkProxy proxy{QNetworkProxy::NoProxy}; QString name; };
    std::function<ProcInfo(quint16 clientPort, quint16 routerPort)> whoIs;
    std::function<Decision(const ProcInfo &, const QString &host, int port, const QString &ip)> decide;

    /** Abgefangene Verbindungen sprechen kein Proxy-Protokoll; ihr Ziel und ihr Programm kennt der Treiber. */
    struct Origin { QString ip; int port = 0; ProcInfo proc; };
    std::function<std::optional<Origin>(const QString &peer, quint16 peerPort)> origin; std::function<void(const QString &peer, quint16 peerPort)> released;
    std::function<QString(const QString &ip)> nameOf; // bekannter Name einer Adresse, falls die Verbindung selbst keinen nennt
    std::function<bool(const ProcInfo &)> byName; // zählt der Name der Gegenstelle? Sonst muss eine abgefangene Verbindung nicht auf ihn warten
    std::function<void(const QString &host, std::function<void(bool)> answer)> adBlocked; // sperrt der Werbefilter diesen Namen? Antwort kommt später
    static QString hostIn(const QByteArray &first, bool *more); // Name aus TLS-Start oder HTTP-Kopf; more: noch nicht genug Daten

    explicit Router(QObject *parent = nullptr);
    ~Router() override { close(); }
    bool listenCatch(const QHostAddress &on = QHostAddress::Any); void closeCatch(); quint16 catchPort() const { return m_catch.serverPort(); }
    bool listen(quint16 port = 8766);
    void close();
    bool active() const { return m_server.isListening(); }
    quint16 port() const { return m_server.serverPort(); }
    QString pacUrl() const { return QStringLiteral("http://127.0.0.1:%1/proxy.pac").arg(port()); }
    QByteArray pac() const;
    void recheck(); bool rechecking() const { return m_rechecking; } // nach Regeländerungen: jetzt verbotene Tunnel beenden
    int tunnels() const;
signals:
    void opened(quint16 localPort, const ProcInfo &proc, const QString &host, const QString &via);
    void closed(quint16 localPort);
private:
    bool m_rechecking = false;
    QTcpServer m_server, m_catch;
};

class Tunnel : public QObject {
    Q_OBJECT
public:
    Tunnel(QTcpSocket *client, Router *router, std::optional<Router::Origin> caught = {});
    ~Tunnel() override;
    bool caught() const { return m_caught; }
    void recheck();
private:
    enum State { Start, SocksRequest, Connecting, Piping, Done } m_state = Start;
    void read();
    void readHttp();
    void readSocks();
    void readCaught(bool enough);
    void connectTo(const QString &host, int port);
    void connected();
    void dialSocks();
    void refuse(int code, const QByteArray &text);
    void blank(); // gesperrte Werbung: nichts zeigen statt einer Fehlermeldung
    void pump(QTcpSocket *from, QTcpSocket *to);
    void finish();
    Router *m_router; QTcpSocket *m_client, *m_up = nullptr; QByteArray m_buf, m_first, m_accept; ProcInfo m_proc;
    QNetworkProxy m_proxy; enum Dial { Direct, Greeting, Login, Request } m_dial = Direct; // Anmeldung am SOCKS5-Proxy
    QString m_host, m_addr, m_via, m_peer; bool m_caught = false; quint16 m_peerPort = 0; int m_port = 0; bool m_socks = false, m_connect = false, m_plain = false; quint16 m_lport = 0;
};
