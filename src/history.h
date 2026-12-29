#pragma once
#include "stability.h"
#include <QSqlDatabase>
#include <QSqlQuery>
#include <QString>
#include <QElapsedTimer>
#include <deque>
#include <functional>
#include <vector>

/**
 * Verlauf auf der Platte: Minutenwerte der Leitung und Tageswerte je Programm. Nur Internetverkehr.
 * Misslingt das Schreiben (Datei gesperrt, Platte voll), wartet der Eintrag im Speicher und wird in gleicher Reihenfolge nachgeholt.
 * Schreibende Aufrufe geben false zurück, solange noch etwas wartet.
 */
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
    double used(const QString &name, qint64 from) const;                // Byte seit diesem Tag, Groß- und Kleinschreibung egal
    struct Hour { int minutes = 0, bad = 0; double ping = 0, jitter = 0, loss = 0; }; std::vector<Hour> hours(qint64 from, qint64 to) const; // 7 × 24 ab Montag 0 Uhr, Ortszeit
    struct Outage { qint64 start, end; bool router; }; bool addOutage(const Outage &o); std::vector<Outage> outages(int limit) const; // Millisekunden
    struct Test { qint64 t; double down, up, ping, added; }; bool addTest(const Test &t); std::vector<Test> tests(int limit) const;
    // Stabilitätstest; start ist der Beginn der Sitzung in Millisekunden
    bool addSession(qint64 start, const QString &id, const QJsonObject &settings); bool addProbes(qint64 start, const std::vector<stab::Row> &rows); std::vector<stab::Row> probes(qint64 start) const; bool addSessionInfo(qint64 start, const QJsonObject &o); QJsonObject sessionInfo(qint64 start) const; // Lücken und Phasengrenzen; leer bei Sitzungen aus älteren Versionen
    // Welches Programm sprach an welchem Tag mit welchem Dienst; hours: Bit je Stunde
    struct Contact { QString name, service, org, country; quint32 asn = 0; double down = 0, up = 0; quint32 hours = 0; int days = 0, observed = 0, perDay = 0; qint64 first = 0, last = 0; // days von observed Tagen, an denen das Programm online war; perDay: Stunden an einem dieser Tage
        enum Habit { New, Rare, Regular, Daily }; Habit habit() const; };
    static QString site(const QString &host);                           // "a.b.example.co.uk" wird zu "example.co.uk"
    bool addContacts(qint64 t, const std::vector<Contact> &l); std::vector<Contact> contacts(qint64 from) const; bool clearContacts();
    void prune(qint64 now);
    bool clear();
    bool flush();                                                       // Wartendes jetzt schreiben
    size_t pending() const { return m_pending.size(); }
private:
    using Write = std::function<bool()>;
    bool connect(); void disconnect(); bool put(Write w); bool failed(const QSqlQuery &q);
    bool writeContacts(qint64 t, const std::vector<Contact> &l); bool writeMinute(const Point &p); bool writeUsage(qint64 t, const std::vector<Program> &l);
    static constexpr size_t MaxPending = 20000; std::deque<Write> m_pending; QElapsedTimer m_tried;
    QSqlDatabase m_db; QString m_file, m_name, m_error;
};
