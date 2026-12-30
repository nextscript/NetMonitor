#pragma once
#include "geofence.h"
#include <QCborMap>
#include <QUrl>
#include <functional>
#include <optional>

/** Bedrohungsschutz: öffentliche Listen gesperrter IP-Bereiche laden, prüfen und lesen. Einzelne Gegenstellen werden nie abgefragt. */
namespace threat {
constexpr qint64 Hour = 3600000, Day = 24 * Hour;
enum { V4, V6, Families };
QString source(int family);                         // Name der Liste
QUrl address(int family);

struct Entry { fence::Range r; QString cidr, id; };  // wie in der Quelle, id: Nummer des Eintrags dort
struct List {
    bool six = false; std::vector<Entry> entries;   // nach Anfang sortiert
    std::vector<fence::Range> ranges;                // zusammengefasst
    qint64 stamp = 0; QString copyright; QByteArray sha;
    const Entry *find(const Ip &ip) const;           // der engste Eintrag, in dem die Adresse liegt
};
using ListPtr = std::shared_ptr<const List>;
/** Prüft die ganze Datei; ein einziger unzulässiger Eintrag verwirft sie. */
ListPtr parse(const QByteArray &data, bool six, QString *error, QCborMap *doc = nullptr); // Zeilen aus dem Netz; doc: alles daraus, zum Speichern
ListPtr load(const QCborMap &doc, bool six, QString *error);                            // aus der gespeicherten Datei; sha bleibt die der Quelle
QString netText(const fence::Range &r, bool six);    // 1.2.3.0/24, einzelne Adresse ohne Länge
QString netSize(const fence::Range &r, bool six);    // Anzahl der Adressen, bei großen IPv6-Netzen als Zweierpotenz

struct Request { QUrl url; QByteArray etag, modified; };
struct Reply { int code = 0; QByteArray data, etag, modified; QString error; qint64 wait = 0; }; // wait: vom Server gewünschte Pause in ms
using Fetch = std::function<void(const Request &, std::function<void(const Reply &)>)>;
Fetch download(QObject *owner);                      // echte Abfrage, nur HTTPS, ohne Weiterleitung
}
