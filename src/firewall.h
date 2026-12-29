#pragma once
#include "config.h"
#include "flows.h"
#include <QMutex>
#include <functional>

/**
 * Sperren über die Windows Filtering Platform. Die Sitzung ist dynamisch:
 * Endet NetMonitor (auch durch Absturz), entfernt Windows alle Filter von selbst.
 */
inline unsigned long gOwnLayer = 0; // nur Tests: eigene Kennung, damit sie neben einem laufenden NetMonitor arbeiten
class Firewall {
public:
    ~Firewall() { close(); }
    bool open();
    void close();
    bool active() const { return m_engine; }
    QString error() const { return m_error; }
    struct State {
        std::vector<FwRule> rules; bool blockInbound = false, panic = false;
        bool ask = false; QStringList out, in; // erlaubte Programme, wenn neue erst fragen müssen
        quint16 catchPort = 0;                 // hier nimmt NetMonitor abgefangene Verbindungen an
        bool dnsOnly = false; QStringList dns, dnsBlock; QString dnsFor; /* nur Tests: auf ein Programm begrenzt */ // Leck-Schutz: nur diese Programme fragen DNS-Server im Internet
        QString onlyFor;                       // für Tests: Nachfrage nur auf dieses Programm anwenden
    };
    bool apply(const State &s);
    bool apply(const std::vector<FwRule> &rules, bool blockInbound, bool panic) { State s; s.rules = rules; s.blockInbound = blockInbound; s.panic = panic; return apply(s); }
    /** Ein Programm ohne Erlaubnis wurde aufgehalten. Wird aus einem Windows-Thread gerufen. */
    struct Drop { QString path; bool inbound = false; QString ip; int port = 0; bool fence = false; quint64 threat = 0; int proto = 0; qint64 at = 0; }; // fence: Land oder Netzbetreiber gesperrt; threat: Filter des Bedrohungsschutzes, dann darf der Pfad fehlen
    void setFence(const QSet<quint64> &filters) { QMutexLocker l(&m_mutex); m_fence = filters; }
    void setThreat(const QHash<quint64, int> &filters) { QMutexLocker l(&m_mutex); m_threat = filters; } // Filter und Richtung (2: eingehend)
    std::function<void(const Drop &)> onDrop;
    void event(const void *netEvent);
    int filterCount() const { return int(m_ids.size()); }
    static bool disconnect(const FlowKey &k); // trennt eine TCP-Verbindung (nur IPv4)
private:
    bool fail(const char *what, unsigned long code);
    void *m_engine = nullptr; void *m_events = nullptr; std::vector<quint64> m_ids; QString m_error; QMutex m_mutex; QSet<quint64> m_askOut, m_askIn, m_fence; QHash<quint64, int> m_threat;
};
