#pragma once
#include "packet.h"
#include <QJsonObject>
#include <QMap>
#include <QObject>
#include <QSet>
#include <QStringList>
#include <QThread>
#include <atomic>
#include <memory>

/** Sperren nach Land und Netzbetreiber. Grundlage sind die mitgelieferten Standortdaten. */
namespace fence {
struct Settings {
    bool on = false, only = false;                 // only: nur die gewählten Länder erlauben statt sie zu sperren
    QStringList countries;                         // Kürzel wie "DE"
    QMap<quint32, QString> operators;              // AS-Nummer und Name, immer gesperrt
    QStringList programs, addresses;               // Ausnahmen; Adressen einzeln oder als Netz (1.2.3.0/24)
    bool useful() const { return on && (!countries.empty() || !operators.empty()); }
    QJsonObject json() const; static Settings from(const QJsonObject &o); bool operator==(const Settings &) const = default;
};
struct Range { std::array<quint8, 16> a{}, b{}; bool operator==(const Range &) const = default; };  // IPv4 belegt die ersten vier Byte
struct Ranges { std::vector<Range> v4, v6; bool contains(const Ip &ip) const; bool empty() const { return v4.empty() && v6.empty(); } bool operator==(const Ranges &) const = default; };
bool parseNet(const QString &text, Range *r, bool *v6);
void tidy(std::vector<Range> &v, int bytes);        // sortieren und zusammenfassen, ohne eine Adresse mehr
std::vector<Range> without(const std::vector<Range> &v, const std::vector<Range> &holes, int bytes); // beide sortiert
/** Durchsucht die Standortdaten; dauert ein bis zwei Sekunden, daher im Hintergrund. */
bool collect(const QString &dir, const Settings &s, Ranges *r, const std::atomic<bool> *stop = nullptr);
std::vector<std::pair<quint32, QString>> operators(const QString &dir);
QStringList countryCodes();

class Guard : public QObject {
    Q_OBJECT
public:
    ~Guard() override { close(); }
    void apply(const Settings &s, const QString &dir, bool filters); // filters: auch in Windows sperren, braucht Adminrechte
    void close();
    bool blocks(const QString &program, const Ip &ip) const;
    bool busy() const { return m_busy; } bool exemptSelf = true; /* nur Tests schalten das ab */ QString error() const { return m_error; } size_t rangeCount() const { return m_ranges ? m_ranges->v4.size() + m_ranges->v6.size() : 0; }
    QSet<quint64> filters() const { return m_ids; }
signals:
    void changed();
private:
    void work(); QString install(const Settings &s, const Ranges &r, std::vector<quint64> *ids);
    Settings m_want, m_active; QString m_dir, m_error, m_key; bool m_filters = false, m_again = false, m_busy = false; int m_round = 0; std::shared_ptr<const Ranges> m_ranges; Ranges m_except; QSet<quint64> m_ids; std::vector<quint64> m_old; void *m_engine = nullptr; std::unique_ptr<QThread> m_thread; std::atomic<bool> m_stop{false};
};
}
