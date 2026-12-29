#include "router.h"
#include <QTimer>
#include <QUrl>

static constexpr qint64 kChunk = 256 * 1024;

Router::Router(QObject *parent) : QObject(parent)
{
    connect(&m_server, &QTcpServer::newConnection, this, [this] { while (auto *c = m_server.nextPendingConnection()) new Tunnel(c, this); });
    connect(&m_catch, &QTcpServer::newConnection, this, [this] { while (auto *c = m_catch.nextPendingConnection()) {
        auto o = origin ? origin(Ip::parse(c->peerAddress().toString()).str(), c->peerPort()) : std::nullopt; if (o) new Tunnel(c, this, std::move(o)); else { c->abort(); c->deleteLater(); } } }); // nur, was der Treiber hergeschickt hat
}
bool Router::listenCatch(const QHostAddress &on) { return m_catch.isListening() || m_catch.listen(on, 0); }
void Router::closeCatch() { m_catch.close(); for (auto *t : findChildren<Tunnel *>()) if (t->caught()) delete t; }
QString Router::hostIn(const QByteArray &d, bool *more)
{
    *more = false; if (d.isEmpty()) { *more = true; return {}; }
    if (d[0] == 0x16) { if (d.size() < 5 || d.size() < 5 + (quint8(d[3]) << 8 | quint8(d[4]))) *more = d.size() < 17000; return parseSni({reinterpret_cast<const quint8 *>(d.constData()), size_t(d.size())}); }
    static const QByteArrayList verbs{"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH "}; if (std::none_of(verbs.begin(), verbs.end(), [&](const QByteArray &v) { return d.startsWith(v.left(d.size())); })) return {};
    const qsizetype end = d.indexOf("\r\n\r\n"); *more = end < 0 && d.size() < 16384; for (const auto &l : (end < 0 ? d : d.left(end) + '\r').split('\n')) if (l.left(5).compare("host:", Qt::CaseInsensitive) == 0 && l.endsWith('\r')) return QUrl("http://" + QString::fromLatin1(l.mid(5).trimmed())).host(); return {};
}
bool Router::listen(quint16 port) { return active() || m_server.listen(QHostAddress::LocalHost, port) || m_server.listen(QHostAddress::LocalHost, 0); }
void Router::close() { m_server.close(); m_catch.close(); qDeleteAll(findChildren<Tunnel *>()); }
void Router::recheck() { m_rechecking = true; for (auto *t : findChildren<Tunnel *>()) t->recheck(); m_rechecking = false; }
int Router::tunnels() const { return int(findChildren<Tunnel *>().size()); }
QByteArray Router::pac() const
{
    // Ist NetMonitor nicht erreichbar, gehen Programme von selbst direkt ins Netz.
    return QStringLiteral(R"(function FindProxyForURL(url, host) {
  if (isPlainHostName(host) || shExpMatch(host, "*.local") || /^(127|10|169\.254|192\.168|172\.(1[6-9]|2\d|3[01]))\.[\d.]+$/.test(host) || /^\[?(::1|f[cde])/i.test(host) && host.indexOf(":") >= 0) return "DIRECT";
  return "PROXY 127.0.0.1:%1; DIRECT";
})").arg(port()).toLatin1();
}

Tunnel::Tunnel(QTcpSocket *client, Router *router, std::optional<Router::Origin> caught) : QObject(router), m_router(router), m_client(client)
{
    client->setParent(this); client->setReadBufferSize(kChunk); client->setSocketOption(QAbstractSocket::LowDelayOption, 1); // kleine Pakete nicht sammeln
    if (caught) { m_caught = true; m_proc = caught->proc; m_addr = caught->ip; m_port = caught->port; m_peer = Ip::parse(client->peerAddress().toString()).str(); m_peerPort = client->peerPort(); QTimer::singleShot(router->byName && !router->byName(m_proc) ? 30 : 300, this, [this] { if (m_state == Start) readCaught(true); }); } // Manche Dienste reden zuerst. Länger warten nur, wenn eine Regel vom Namen abhängt.
    else if (router->whoIs) m_proc = router->whoIs(client->peerPort(), router->port());
    connect(client, &QTcpSocket::readyRead, this, &Tunnel::read);
    connect(client, &QTcpSocket::disconnected, this, &Tunnel::finish);
    QTimer::singleShot(30000, this, [this] { if (m_state < Piping) finish(); });
    if (client->bytesAvailable()) QMetaObject::invokeMethod(this, &Tunnel::read, Qt::QueuedConnection);
}
Tunnel::~Tunnel() { if (m_caught && m_router->released) m_router->released(m_peer, m_peerPort); }
void Tunnel::readCaught(bool enough)
{
    bool more = false; QString h = Router::hostIn(m_buf, &more); if (h.isEmpty() && more && !enough) return; if (h.isEmpty() && m_router->nameOf) h = m_router->nameOf(m_addr);
    m_first = m_buf; connectTo(h.isEmpty() ? m_addr : h, m_port); // der Name entscheidet über die Regel, verbunden wird mit der Adresse, die das Programm wollte
}
void Tunnel::read()
{
    if (m_state == Piping) return pump(m_client, m_up);
    if (m_state != Start && m_state != SocksRequest) return;
    m_buf += m_client->readAll();
    if (m_buf.isEmpty()) return;
    if (m_caught) return readCaught(false);
    if (m_buf[0] == 5) m_socks = true;
    m_socks ? readSocks() : readHttp();
}
void Tunnel::readSocks()
{
    const auto at = [&](qsizetype i) { return quint8(m_buf[i]); };
    if (m_state == Start) {
        if (m_buf.size() < 2 || m_buf.size() < 2 + at(1)) return;
        const bool open = m_buf.mid(2, at(1)).contains('\0'); m_buf.remove(0, 2 + at(1));
        m_client->write(open ? QByteArray("\x05\x00", 2) : QByteArray("\x05\xff", 2));
        if (!open) return m_client->disconnectFromHost();
        m_state = SocksRequest;
    }
    if (m_buf.size() < 5) return;
    const int type = at(3); const qsizetype n = type == 1 ? 4 : type == 4 ? 16 : type == 3 ? 1 + at(4) : 0;
    if (!n || at(1) != 1) return refuse(7, {}); // nur CONNECT, kein UDP
    if (m_buf.size() < 4 + n + 2) return;
    const auto *p = reinterpret_cast<const quint8 *>(m_buf.constData()) + 4;
    const QString host = type == 1 ? Ip::v4(p).str() : type == 4 ? Ip::v6From(p).str() : QString::fromLatin1(m_buf.mid(5, at(4)));
    const int port = at(4 + n) << 8 | at(5 + n); m_buf.remove(0, 6 + n); m_first = m_buf; m_buf.clear();
    connectTo(host, port);
}
void Tunnel::readHttp()
{
    const qsizetype end = m_buf.indexOf("\r\n\r\n");
    if (end < 0) { if (m_buf.size() > 65536) refuse(431, "Header zu groß"); return; }
    QList<QByteArray> lines = m_buf.left(end).split('\n'); for (auto &l : lines) l = l.trimmed();
    const QList<QByteArray> req = lines[0].split(' ');
    if (req.size() != 3) return refuse(400, tr("Ungültige Anfrage").toUtf8());
    if (req[0] == "CONNECT") {
        const QUrl u("http://" + QString::fromLatin1(req[1])); m_connect = true; m_first = m_buf.mid(end + 4);
        return u.isValid() && u.port() > 0 && !u.host().isEmpty() ? connectTo(u.host(), u.port()) : refuse(400, tr("Ungültiges Ziel").toUtf8());
    }
    if (req[0] == "GET" && req[1] == "/proxy.pac") {
        const QByteArray b = m_router->pac(); m_state = Done;
        m_client->write("HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: " + QByteArray::number(b.size()) + "\r\n\r\n" + b);
        return m_client->disconnectFromHost();
    }
    const QUrl u = QUrl::fromEncoded(req[1]);
    if (u.scheme() != "http" || u.host().isEmpty()) return refuse(400, tr("Dies ist der NetMonitor-Proxy.").toUtf8());
    QByteArray path = u.toEncoded(QUrl::RemoveScheme | QUrl::RemoveAuthority | QUrl::RemoveFragment); if (!path.startsWith('/')) path.prepend('/');
    m_first = req[0] + ' ' + path + ' ' + req[2] + "\r\n"; bool upgrade = false;
    for (const auto &l : lines) upgrade |= l.toLower().startsWith("upgrade:");
    for (qsizetype i = 1; i < lines.size(); ++i) { const QByteArray k = lines[i].toLower(); if (k.startsWith("proxy-") || (!upgrade && k.startsWith("connection:"))) continue; m_first += lines[i] + "\r\n"; }
    if (!upgrade) m_first += "Connection: close\r\n"; // je Anfrage eine Verbindung, damit jede geprüft wird
    m_accept = req[0] == "GET" ? QByteArray("*/*") : QByteArray(); for (const auto &l : lines) if (req[0] == "GET" && l.left(7).toLower() == "accept:") m_accept = l.mid(7).trimmed().toLower();
    m_plain = true; m_first += "\r\n" + m_buf.mid(end + 4); connectTo(u.host(), u.port(80));
}
void Tunnel::connectTo(const QString &host, int port)
{
    m_host = host; m_port = port; m_state = Connecting; m_buf.clear();
    const Ip lit = Ip::parse(m_caught ? m_addr : host); const bool self = host.compare("localhost", Qt::CaseInsensitive) == 0 || (!lit.isNull() && (lit == Ip::parse("::1") || (!lit.v6 && lit.b[0] == 127)));
    if (self && port == m_router->port()) return refuse(403, "Schleife");
    const auto d = m_router->decide ? m_router->decide(m_proc, host, port, lit.isNull() ? QString() : lit.str()) : Router::Decision{};
    if (d.kind == Router::Decision::Block) return refuse(403, tr("Von NetMonitor gesperrt").toUtf8());
    m_up = new QTcpSocket(this); m_up->setReadBufferSize(kChunk); m_proxy = d.proxy; const bool socks = d.proxy.type() == QNetworkProxy::Socks5Proxy; m_up->setProxy(socks ? QNetworkProxy(QNetworkProxy::NoProxy) : d.proxy); m_via = d.kind == Router::Decision::Proxy ? d.name : QString();
    connect(m_up, &QTcpSocket::connected, this, [this, socks] {
        m_up->setSocketOption(QAbstractSocket::LowDelayOption, 1); if (!socks) return connected();
        m_dial = Greeting; m_up->write(m_proxy.user().isEmpty() ? QByteArray("\x05\x01\x00", 3) : QByteArray("\x05\x02\x00\x02", 4));
    });
    connect(m_up, &QTcpSocket::errorOccurred, this, [this] {
        if (m_state != Connecting) return; const QByteArray why = tr("Ziel oder Proxy nicht erreichbar: %1").arg(m_up->errorString()).toUtf8();
        if (!m_plain || !m_via.isEmpty() || !m_router->adBlocked) return refuse(502, why); // bei https zeigt der Browser seine eigene Seite, da käme nichts von uns an
        m_router->adBlocked(m_host, [me = QPointer<Tunnel>(this), why](bool ad) { if (me && me->m_state == Connecting) ad ? me->blank() : me->refuse(502, why); });
    });
    connect(m_up, &QTcpSocket::disconnected, this, &Tunnel::finish);
    connect(m_up, &QTcpSocket::readyRead, this, [this] { if (m_state == Piping) pump(m_up, m_client); else if (m_state == Connecting && m_dial != Direct) dialSocks(); });
    if (socks) m_up->connectToHost(m_proxy.hostName(), m_proxy.port()); else m_up->connectToHost(m_caught ? m_addr : host, quint16(port));
}
/** Qts eigener SOCKS5-Client bleibt stehen, sobald sein begrenzter Lesepuffer einmal voll war. Unbegrenzt füllte ein langsames Programm den Speicher. */
void Tunnel::dialSocks()
{
    const auto fail = [this](const QString &t) { refuse(502, tr("Ziel oder Proxy nicht erreichbar: %1").arg("SOCKS5, " + t).toUtf8()); };
    const auto request = [&] {
        const QString to = m_caught ? m_addr : m_host; const Ip ip = Ip::parse(to); QByteArray q("\x05\x01\x00", 3);
        if (!ip.isNull()) { q += char(ip.v6 ? 4 : 1); q.append(reinterpret_cast<const char *>(ip.b.data()), ip.v6 ? 16 : 4); }
        else { const QByteArray n = QUrl::toAce(to); if (n.isEmpty() || n.size() > 255) return fail(to); q += char(3); q += char(n.size()); q += n; }
        q += char(m_port >> 8); q += char(m_port); m_dial = Request; m_up->write(q);
    };
    if (m_dial == Greeting) {
        if (m_up->bytesAvailable() < 2) return; const QByteArray a = m_up->read(2); if (a[0] != 5) return fail("?");
        if (a[1] == 0) return request(); if (a[1] != 2 || m_proxy.user().isEmpty()) return fail("Auth");
        const QByteArray u = m_proxy.user().toUtf8().left(255), p = m_proxy.password().toUtf8().left(255); m_dial = Login; m_up->write(QByteArray(1, 1) + char(u.size()) + u + char(p.size()) + p); return;
    }
    if (m_dial == Login) { if (m_up->bytesAvailable() < 2) return; if (m_up->read(2)[1] != 0) return fail("Auth"); return request(); }
    const QByteArray a = m_up->peek(5); if (a.size() < 2) return; if (a[0] != 5 || a[1] != 0) return fail(QString::number(quint8(a[1]))); if (a.size() < 5) return;
    const int n = a[3] == 1 ? 10 : a[3] == 4 ? 22 : a[3] == 3 ? 7 + quint8(a[4]) : 0; if (!n) return fail("?"); if (m_up->bytesAvailable() < n) return;
    m_up->read(n); m_dial = Direct; connected(); // was danach kommt, gehört schon dem Programm
}
void Tunnel::connected()
{
    // Jetzt ist die echte Adresse bekannt: Adress-Sperren noch einmal prüfen, bevor Daten fließen.
    const QString ip = m_via.isEmpty() ? Ip::parse(m_up->peerAddress().toString()).str() : QString();
    if (m_router->decide && m_router->decide(m_proc, m_host, m_port, ip).kind == Router::Decision::Block) return refuse(403, tr("Von NetMonitor gesperrt").toUtf8());
    m_lport = m_up->localPort(); if (m_lport) emit m_router->opened(m_lport, m_proc, m_host, m_via);
    m_state = Piping;
    if (m_socks) m_client->write(QByteArray("\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00", 10));
    else if (m_connect) m_client->write("HTTP/1.1 200 Connection established\r\n\r\n");
    if (!m_first.isEmpty()) m_up->write(std::exchange(m_first, {}));
    connect(m_client, &QTcpSocket::bytesWritten, this, [this] { pump(m_up, m_client); });
    connect(m_up, &QTcpSocket::bytesWritten, this, [this] { pump(m_client, m_up); });
    pump(m_client, m_up); pump(m_up, m_client);
}
void Tunnel::pump(QTcpSocket *from, QTcpSocket *to)
{
    if (m_state != Piping) return;
    while (from->bytesAvailable() && to->bytesToWrite() < 4 * kChunk) { const QByteArray d = from->read(kChunk); if (d.isEmpty()) break; to->write(d); }
}
void Tunnel::refuse(int code, const QByteArray &text)
{
    m_state = Done;
    if (m_caught) { if (m_up) m_up->abort(); m_client->abort(); return finish(); }
    if (m_socks) { QByteArray r("\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00", 10); r[1] = char(code == 403 ? 2 : code == 7 ? 7 : 4); m_client->write(r); }
    else m_client->write("HTTP/1.1 " + QByteArray::number(code) + " NetMonitor\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\nContent-Length: " + QByteArray::number(text.size()) + "\r\n\r\n" + text);
    if (m_up) m_up->abort();
    m_client->disconnectFromHost();
    if (m_client->state() == QAbstractSocket::UnconnectedState) finish();
}
void Tunnel::blank()
{
    static const QByteArray gif = QByteArray::fromBase64("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7"); // 1 x 1 Pixel, durchsichtig
    // Nie ein Text (Wunsch des Nutzers): In einem Rahmen oder Fenster steht nur dieses Bild auf durchsichtigem Grund.
    const bool page = m_accept.contains("text/html"), image = !page && m_accept.contains("image/"); const QByteArray body = page ? "<!DOCTYPE html><meta charset=utf-8><style>html,body{margin:0;background:transparent}</style><img alt=\"\" width=1 height=1 src=\"data:image/gif;base64," + gif.toBase64() + "\">" : image ? gif : QByteArray();
    m_state = Done; m_client->write((body.isEmpty() ? QByteArray("HTTP/1.1 204 No Content\r\n") : "HTTP/1.1 200 OK\r\nContent-Type: " + QByteArray(page ? "text/html; charset=utf-8" : "image/gif") + "\r\nContent-Length: " + QByteArray::number(body.size()) + "\r\n") + "Cache-Control: no-store\r\nConnection: close\r\n\r\n" + body);
    if (m_up) m_up->abort(); m_client->disconnectFromHost(); if (m_client->state() == QAbstractSocket::UnconnectedState) finish();
}
void Tunnel::recheck()
{
    if (m_state != Piping || !m_router->decide) return;
    const auto d = m_router->decide(m_proc, m_host, m_port, m_via.isEmpty() ? Ip::parse(m_up->peerAddress().toString()).str() : QString());
    if (d.kind == Router::Decision::Block || (d.kind == Router::Decision::Proxy ? d.name : QString()) != m_via) { m_client->abort(); finish(); }
}
void Tunnel::finish()
{
    if (m_lport) { emit m_router->closed(m_lport); m_lport = 0; }
    if (m_state == Piping) { // Rest noch zustellen
        m_state = Done;
        if (m_up && m_client->state() == QAbstractSocket::ConnectedState) { while (m_up->bytesAvailable()) m_client->write(m_up->read(kChunk)); m_client->disconnectFromHost(); if (m_client->state() != QAbstractSocket::UnconnectedState) return; }
    }
    m_state = Done; if (m_client->state() == QAbstractSocket::UnconnectedState || m_client->state() == QAbstractSocket::ClosingState) deleteLater(); else m_client->disconnectFromHost();
}
