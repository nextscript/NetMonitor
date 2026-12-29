#pragma once
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <atomic>
#include <vector>

/** Bausteine der Netzwerkdiagnose. Alles mit "blockiert" gehört in einen eigenen Thread. */
namespace diag {
struct Reply { QString ip; double ms = -1; bool reached = false; enum State : quint8 { Silent, Answer, Unreachable, Failed } state = Silent; quint32 code = 0; }; // Unreachable: eine Station meldet das Ziel als unerreichbar. Failed: Windows konnte nicht senden, code ist die Fehlernummer
struct Ask { QString ip, source; quint32 scope = 0; }; // source: eigene Adresse, an die die Anfragen gebunden sind (leer: Windows wählt); scope: Schnittstelle für fe80-Adressen
/** Wie probe(), für IPv4 und IPv6, mit fester Quelladresse und Abbruch. Trennt fehlende Antworten von lokalen Fehlern. */
std::vector<Reply> probeFrom(const Ask &a, int maxTtl, int timeout = 1000, const std::atomic<bool> *stop = nullptr);
/** Solange eine Diagnose läuft, warten Messungen im Hintergrund. */
struct Running { Running() { ++count; } ~Running() { --count; } Running(const Running &) = delete; static inline std::atomic<int> count{0}; };
/** Fragt alle Stationen bis maxTtl gleichzeitig an; blockiert höchstens timeout ms. */
std::vector<Reply> probe(const QString &ip, int maxTtl, int timeout = 1000);
QString resolve(const QString &name);        // IPv4 oder leer, blockiert
QString reverse(const QString &ip);          // Name oder leer, blockiert

/** Sammelt Runden zu einer MTR-Tabelle. */
struct Trace {
    struct Hop { QString ip, name; int sent = 0, got = 0; double last = -1, best = -1, worst = -1, sum = 0, jitter = 0; double loss() const { return sent ? 100. * (sent - got) / sent : 0; } double average() const { return got ? sum / got : -1; } };
    std::vector<Hop> hops; int rounds = 0; bool reached = false; int keep = 0; std::vector<std::vector<Reply>> single; // einzelne Antworten der ersten keep Runden
    void add(const std::vector<Reply> &r);
    /** Erste Station, ab der Verlust bis zum Ziel anhält; -1 = keine. Verlust nur unterwegs ist harmlos. */
    int lossFrom(double percent = 2) const;
};

struct DnsServer { QString name, ip; };
struct DnsResult { DnsServer server; std::vector<double> ms; int failed = 0; double median() const; };
QByteArray dnsQuery(quint16 id, const QString &host);
bool dnsAnswer(const QByteArray &d, quint16 id);   // passende, fehlerfreie Antwort?
double askDns(const QString &server, const QString &host, int timeout = 1500); // ms oder -1, blockiert
bool dnsIntercepted();                              // antwortet jemand im Namen einer Adresse, die es nicht gibt? blockiert
std::vector<DnsServer> dnsServers();               // eingestellte zuerst, dann bekannte öffentliche

struct Bss { QString ssid, bssid; int rssi = -100, quality = 0, channel = 0, band = 0; bool own = false; };
struct Wlan { bool present = false; QString adapter, ssid, error; int quality = 0, rssi = 0, channel = 0, band = 0; double rx = 0, tx = 0; std::vector<Bss> all; };
Wlan wlan(); 
void wlanScan();
int channelOf(quint32 kHz, int *band);
/** Belastung je 2,4-GHz-Kanal: Nachbarn stören bis vier Kanäle weit. */
double congestion(const std::vector<Bss> &l, int channel, int band);

struct Counters { quint64 inErrors = 0, outErrors = 0, inDiscards = 0, outDiscards = 0, inPackets = 0, outPackets = 0; };
Counters counters(int index);
struct Probe { double router = -1, internet = -1, dns = -1; int mtu = 0; Counters c; };
struct Finding { int level; QString title, text; }; // 0 gut, 1 Hinweis, 2 Problem
std::vector<Finding> check(const QJsonObject &adapter, const Probe &p);

/** Erkennt Abbrüche aus den laufenden Messungen: drei fehlende Antworten nacheinander. */
/** Ziel 0 ist der Router, 1 bis 3 sind unabhängige Ziele im Internet. Ausfall heißt: Keines davon antwortet noch. */
class OutageDetector {
public:
    struct Outage { qint64 start = 0, end = 0; bool router = false; };
    enum Event { None, Began, Ended };
    static constexpr int Targets = 4;
    Event add(int target, qint64 t, bool answered);
    bool answers(int target) const { return m_seen[target] && !m_miss[target]; }
    Outage current; bool down() const { return m_down; }
    void reset() { *this = {}; }
private:
    bool m_down = false, m_seen[Targets]{}; int m_miss[Targets]{}; qint64 m_first[Targets]{};
};
}
