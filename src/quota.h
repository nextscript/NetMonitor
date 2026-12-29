#pragma once
#include <QJsonObject>
#include <QMap>
#include <QString>
#include <optional>
#include <vector>

/** Datenlimit eines Programms in Byte, 0 = keins. */
struct DataLimit { double most[3] = {0, 0, 0}; bool block = false; bool any() const { return most[0] > 0 || most[1] > 0 || most[2] > 0; } };

/** Zählt den Verbrauch je Tag, Woche und Monat und sagt, wann ein Limit erreicht ist. Zeiten in Sekunden, Zeiträume nach Ortszeit. */
class Quota {
public:
    enum Period { Day, Week, Month };
    static qint64 begin(int period, qint64 now); static qint64 end(int period, qint64 now); // die Woche beginnt am Montag
    void seed(const QString &name, int period, double bytes, qint64 now);
    void add(const QString &name, double bytes, qint64 now);
    double used(const QString &name, int period, qint64 now) const;
    struct Event { QString name; int period = 0, percent = 0; bool block = false; };
    std::vector<Event> check(const QMap<QString, DataLimit> &limits, qint64 now);          // jede Meldung nur einmal je Zeitraum
    std::optional<qint64> blockedUntil(const QString &name, const DataLimit &l, qint64 now) const;
    void lift(const QString &name, const DataLimit &l, qint64 now);                         // Sperre bis zum Ende des Zeitraums aufheben
    void forget(const QString &name);
    QJsonObject json() const; void load(const QJsonObject &o);
private:
    struct Use { double v[3] = {0, 0, 0}; qint64 at[3] = {0, 0, 0}; }; QMap<QString, Use> m_use;
    struct Told { qint64 at = 0; int percent = 0; bool lifted = false; }; QMap<QString, Told> m_told; static QString key(const QString &n, int p) { return n + '|' + QString::number(p); }
};
