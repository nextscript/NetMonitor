#pragma once
#include "stability.h"
#include <QSqlDatabase>
#include <QString>
#include <vector>

/** Verlauf auf der Platte: Minutenwerte der Leitung und Tageswerte je Programm. Nur Internetverkehr. */
class History {
public:
    ~History() { close(); }
    bool open(const QString &file);
    void close();
    bool ok() const { return m_db.isOpen(); }
    QString error() const { return m_error; }
    struct Point { qint64 t = 0; double down = 0, up = 0, ping = -1, jitter = -1, loss = -1; };
    struct Program { QString name; double down = 0, up = 0; };
    bool addMinute(const Point &p);                                     // t in Sekunden
    bool addUsage(qint64 t, const std::vector<Program> &programs);      // auf den Tag addiert
    std::vector<Point> points(qint64 from, qint64 to, int bins) const;  // immer genau bins Einträge
    std::vector<Program> programs(qint64 from, qint64 to, int limit) const;
    struct Outage { qint64 start, end; bool router; }; bool addOutage(const Outage &o); std::vector<Outage> outages(int limit) const; // Millisekunden
    struct Test { qint64 t; double down, up, ping, added; }; bool addTest(const Test &t); std::vector<Test> tests(int limit) const;
    // Stabilitätstest; start ist der Beginn der Sitzung in Millisekunden
    bool addSession(qint64 start, const QString &id, const QJsonObject &settings); bool addProbes(qint64 start, const std::vector<stab::Row> &rows); std::vector<stab::Row> probes(qint64 start) const;
    void prune(qint64 now);
    bool clear();
private:
    QSqlDatabase m_db; QString m_name, m_error;
};
