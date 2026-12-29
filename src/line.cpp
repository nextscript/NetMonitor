#include "line.h"
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <algorithm>
#include <cmath>
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <windows.h>

double LineStats::loss() const { return v.empty() ? 0 : 100. * double(std::count_if(v.begin(), v.end(), [](const Sample &s) { return s.ms < 0; })) / double(v.size()); }
double LineStats::average() const { double s = 0; int n = 0; for (const auto &x : v) if (x.ms >= 0) { s += x.ms; ++n; } return n ? s / n : -1; }
double LineStats::jitter() const { double s = 0, last = -1; int n = 0; for (const auto &x : v) { if (x.ms < 0) continue; if (last >= 0) { s += std::abs(x.ms - last); ++n; } last = x.ms; } return n ? s / n : 0; }
double LineStats::median(std::vector<double> x) { if (x.empty()) return -1; std::sort(x.begin(), x.end()); const size_t n = x.size(); return n % 2 ? x[n / 2] : (x[n / 2 - 1] + x[n / 2]) / 2; }
double LineStats::percentile95(std::vector<double> x) { if (x.empty()) return -1; std::sort(x.begin(), x.end()); return x[(x.size() * 95 + 99) / 100 - 1]; }

double Pinger::once(const QString &ip, int timeout, int payload, bool df, quint32 *status)
{
    IN_ADDR a{}; if (InetPtonW(AF_INET, reinterpret_cast<PCWSTR>(ip.utf16()), &a) != 1) return -1;
    const HANDLE h = IcmpCreateFile(); if (h == INVALID_HANDLE_VALUE) return -1;
    QByteArray data(payload, 'n'), reply(int(sizeof(ICMP_ECHO_REPLY)) + payload + 64, 0); IP_OPTION_INFORMATION o{}; o.Ttl = 128; o.Flags = df ? IP_FLAG_DF : 0;
    LARGE_INTEGER f, t0, t1; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&t0); // die API selbst liefert nur ganze Millisekunden
    const DWORD n = IcmpSendEcho(h, a.S_un.S_addr, data.data(), WORD(payload), &o, reply.data(), DWORD(reply.size()), DWORD(timeout)); QueryPerformanceCounter(&t1);
    const DWORD st = n ? reinterpret_cast<ICMP_ECHO_REPLY *>(reply.data())->Status : GetLastError(); IcmpCloseHandle(h); if (status) *status = st;
    return n && st == IP_SUCCESS ? double(t1.QuadPart - t0.QuadPart) * 1000 / double(f.QuadPart) : -1;
}
void Pinger::run()
{
    setPriority(QThread::TimeCriticalPriority); // rechnet fast nichts, soll aber pünktlich sein
    while (!m_stop) { QElapsedTimer t; t.start(); const double ms = once(m_ip); if (m_stop) break; emit sample(ms); while (!m_stop && t.elapsed() < interval) QThread::msleep(ulong(std::clamp<qint64>(interval - t.elapsed(), 1, 50))); }
}

line::Route line::route()
{
    Route r; MIB_IPFORWARDROW f{}; IN_ADDR dst{}; InetPtonW(AF_INET, L"1.1.1.1", &dst); if (GetBestRoute(dst.S_un.S_addr, 0, &f) != NO_ERROR) return r;
    IN_ADDR g{}; g.S_un.S_addr = f.dwForwardNextHop; wchar_t b[32]{}; InetNtopW(AF_INET, &g, b, 32); r.gateway = QString::fromWCharArray(b); r.index = int(f.dwForwardIfIndex);
    MIB_IPINTERFACE_ROW i{}; InitializeIpInterfaceEntry(&i); i.Family = AF_INET; i.InterfaceIndex = f.dwForwardIfIndex; if (GetIpInterfaceEntry(&i) == NO_ERROR) r.mtu = int(i.NlMtu);
    return r;
}
int line::searchMtu(int lo, int hi, const std::function<bool(int)> &fits)
{
    if (hi < lo || !fits(lo)) return 0; if (fits(hi)) return hi;
    while (hi - lo > 1) { const int m = (lo + hi) / 2; if (fits(m)) lo = m; else hi = m; } return lo;
}
int line::findMtu(const QString &ip, int high)
{
    // Zu große Pakete verschwinden oft ohne Fehlermeldung, deshalb zählt erst mehrfaches Schweigen
    return searchMtu(576, std::clamp(high, 576, 9000), [&](int mtu) { for (int i = 0; i < 3; ++i) { quint32 st = 0; if (Pinger::once(ip, 700, mtu - 28, true, &st) >= 0) return true; if (st == IP_PACKET_TOO_BIG) return false; } return false; });
}
line::Grade line::grade(double ms)
{
    if (ms < 5) return {"A+", QObject::tr("Ausgezeichnet. Auch unter Volllast bleibt alles flüssig."), 0}; if (ms < 30) return {"A", QObject::tr("Sehr gut. Spiele und Anrufe leiden kaum unter Downloads."), 1};
    if (ms < 60) return {"B", QObject::tr("Gut. Unter Volllast ist eine kleine Verzögerung spürbar."), 2}; if (ms < 200) return {"C", QObject::tr("Mittel. Bei Downloads ruckeln Spiele und Videoanrufe."), 3};
    if (ms < 400) return {"D", QObject::tr("Schlecht. Unter Last reagiert die Leitung sehr träge."), 4}; return {"F", QObject::tr("Sehr schlecht. Unter Last ist die Leitung kaum benutzbar."), 5};
}

namespace { // endloser Datenstrom für den Upload, ohne ihn im Speicher anzulegen
class Zeros : public QIODevice {
public:
    Zeros(qint64 n, QObject *p) : QIODevice(p), m_n(n) { QIODevice::open(ReadOnly | Unbuffered); }
    qint64 size() const override { return m_n; }
    qint64 bytesAvailable() const override { return m_n - pos(); }
protected:
    qint64 readData(char *d, qint64 max) override { const qint64 n = std::min(max, m_n - pos()); if (n <= 0) return -1; memset(d, '0', size_t(n)); return n; }
    qint64 writeData(const char *, qint64) override { return -1; }
private:
    qint64 m_n;
};
}
BloatTest::BloatTest(QObject *p) : QObject(p)
{ s_all.insert(this);
    m_next.setSingleShot(true); connect(&m_next, &QTimer::timeout, this, [this] { enter(Phase(m_phase + 1)); }); connect(&m_tick, &QTimer::timeout, this, &BloatTest::sample);
}
void BloatTest::start()
{
    cancel(); m_r = {}; for (auto &x : m_ms) x.clear(); m_rate.clear(); m_bytes = m_last = 0; m_lost = m_sent = m_errors = 0; m_error.clear();
    m_net = new QNetworkAccessManager(this); m_net->setProxy(QNetworkProxy::NoProxy); m_ping = std::make_unique<Pinger>(target); m_ping->interval = 100;
    connect(m_ping.get(), &Pinger::sample, this, [this](double ms) { if (m_phase == Off || m_phase == Done) return; ++m_sent; if (ms < 0) ++m_lost; else if (m_clock.elapsed() > (m_phase == Idle ? 0 : 1500)) m_ms[m_phase].push_back(ms); emit latency(ms); }); // Anlauf zählt nicht mit
    enter(Idle); if (ownPing) m_ping->start(); else m_ping.reset(); m_tick.start(250);
}
void BloatTest::enter(Phase p)
{
    const auto rate = [this] { if (m_rate.size() > 8) m_rate.erase(m_rate.begin(), m_rate.begin() + long(m_rate.size() / 4)); return std::max(0., LineStats::median(m_rate)); };
    if (m_phase == Down) m_r.downRate = rate(); if (m_phase == Up) m_r.upRate = rate();
    stopLoad(); m_rate.clear(); m_last = m_bytes; m_phase = p; m_clock.start();
    if (p == Rest && m_r.downRate <= 0) return end(tr("Der Testserver ist nicht erreichbar. %1").arg(m_error));
    if (p == Down && ownPing && m_ms[Idle].empty()) return end(tr("Keine Antwort auf Ping. Ohne Laufzeit lässt sich nichts messen."));
    if (p == Done) return end(m_r.upRate <= 0 ? tr("Der Upload-Test ist fehlgeschlagen. %1").arg(m_error) : QString());
    emit phaseChanged(p); m_errors = 0; if (p == Down || p == Up) for (int i = 0; i < streams; ++i) open(i);
    m_next.start(p == Idle ? secIdle * 1000 : p == Rest ? int(secRest * 1000) : secLoad * 1000);
}
void BloatTest::open(int server)
{
    const Phase my = m_phase; const auto &list = my == Down ? downServers : upServers; const int count = int(list.size()); QNetworkRequest q(QUrl(list.value(server % count))); q.setAttribute(QNetworkRequest::Http2AllowedAttribute, false); q.setAttribute(QNetworkRequest::CacheLoadControlAttribute, QNetworkRequest::AlwaysNetwork); q.setHeader(QNetworkRequest::UserAgentHeader, "NetMonitor/1.0"); q.setTransferTimeout(stallMs); // als Browser getarnt lehnt Hetzner ab
    QNetworkReply *r; if (my == Down) { r = m_net->get(q); connect(r, &QNetworkReply::readyRead, this, [this, r] { m_bytes += quint64(r->readAll().size()); }); }
    else { q.setHeader(QNetworkRequest::ContentTypeHeader, "application/octet-stream"); auto *z = new Zeros(25000000, nullptr); r = m_net->post(q, z); z->setParent(r); auto last = std::make_shared<qint64>(0); connect(r, &QNetworkReply::uploadProgress, this, [this, last](qint64 n, qint64) { if (n > *last) { m_bytes += quint64(n - *last); *last = n; } }); }
    m_replies << r; connect(r, &QNetworkReply::finished, this, [this, r, my, server, count] { r->deleteLater(); if (m_phase != my) return; if (r->error() != QNetworkReply::NoError) { m_error = r->errorString(); if (++m_errors > streams * 6) return; QTimer::singleShot(m_errors > streams * count ? 400 : 0, this, [this, my, server] { if (m_phase == my) open(server + 1); }); } else open(server); });
}
void BloatTest::sample() { const double s = double(m_bytes - m_last) * 4; m_last = m_bytes; if (m_phase == Down || m_phase == Up) { m_rate.push_back(s); emit speed(s); } else emit speed(0); }
void BloatTest::stopLoad() { const auto l = std::exchange(m_replies, {}); for (const auto &o : l) if (auto *r = qobject_cast<QNetworkReply *>(o.data())) { r->disconnect(this); r->abort(); r->deleteLater(); } }
void BloatTest::end(const QString &err)
{
    m_tick.stop(); m_next.stop(); stopLoad(); m_ping.reset(); m_phase = Done; m_r.idle = LineStats::median(m_ms[Idle]); m_r.down = LineStats::median(m_ms[Down]); m_r.up = LineStats::median(m_ms[Up]);
    const auto p95 = [this](Phase p) { return m_ms[p].size() < 20 ? -1. : LineStats::percentile95(m_ms[p]); }; m_r.idle95 = p95(Idle); m_r.down95 = p95(Down); m_r.up95 = p95(Up); m_r.loss = m_sent ? 100. * m_lost / m_sent : 0; m_r.bytes = m_bytes;
    if (m_net) { m_net->deleteLater(); m_net = nullptr; } emit phaseChanged(Done); emit finished(err);
}
void BloatTest::cancel() { m_tick.stop(); m_next.stop(); m_phase = Off; stopLoad(); m_ping.reset(); if (m_net) { m_net->deleteLater(); m_net = nullptr; } }
