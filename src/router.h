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

    explicit Router(QObject *parent = nullptr);
    bool listen(quint16 port = 8766);
    void close();
    bool active() const { return m_server.isListening(); }
    quint16 port() const { return m_server.serverPort(); }
    QString pacUrl() const { return QStringLiteral("http://127.0.0.1:%1/proxy.pac").arg(port()); }
    QByteArray pac() const;
    void recheck(); // nach Regeländerungen: jetzt verbotene Tunnel beenden
    int tunnels() const;
signals:
    void opened(quint16 localPort, const ProcInfo &proc, const QString &host, const QString &via);
    void closed(quint16 localPort);
private:
    QTcpServer m_server;
};

class Tunnel : public QObject {
    Q_OBJECT
public:
    Tunnel(QTcpSocket *client, Router *router);
    void recheck();
private:
    enum State { Start, SocksRequest, Connecting, Piping, Done } m_state = Start;
    void read();
    void readHttp();
    void readSocks();
    void connectTo(const QString &host, int port);
    void connected();
    void refuse(int code, const QByteArray &text);
    void pump(QTcpSocket *from, QTcpSocket *to);
    void finish();
    Router *m_router; QTcpSocket *m_client, *m_up = nullptr; QByteArray m_buf, m_first; ProcInfo m_proc;
    QString m_host, m_via; int m_port = 0; bool m_socks = false, m_connect = false; quint16 m_lport = 0;
};
