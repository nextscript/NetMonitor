#pragma once
#include "packet.h"
#include <QMutex>
#include <QStringList>
#include <QThread>
#include <atomic>

struct Adapter { QString id, name; QStringList ips; bool isDefault = false; };
std::vector<Adapter> adapters();

/** Liest Pakete über Npcap in einem eigenen Thread und zerlegt sie dort. */
class Capture : public QThread {
    Q_OBJECT
public:
    ~Capture() override { stop(); }
    void begin(const QString &adapterId);
    void stop();
    std::vector<Packet> take();
    quint64 dropped() const { return m_dropped; }
signals:
    void failed(const QString &message);
protected:
    void run() override;
private:
    QString m_id; QMutex m_mutex; std::vector<Packet> m_queue; std::atomic<bool> m_stop{false}; std::atomic<quint64> m_dropped{0};
};
