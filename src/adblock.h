#pragma once
#include <QJsonArray>
#include <QJsonObject>
#include <QStringList>

/** adblock.json: die einzige JSON-Datei, die NetMonitor schreibt und liest. Eine Austauschkopie zum Bearbeiten; gespeichert wird beim DNS-Dienst. */
namespace adblock {
QJsonObject pack(QJsonObject config);               // Einstellungen des Dienstes -> Aufbau der Datei
QByteArray text(const QJsonObject &file);           // vier Leerzeichen eingerückt
bool rightName(const QString &path);                // nur adblock.json, Groß- und Kleinschreibung egal
bool managed(const QString &path);                  // liegt in einem Ordner, den NetMonitor selbst verwaltet
struct Import {
    QJsonObject patch; QString error; int black = -1, white = -1, rules = -1, settings = 0, dropped = 0; // -1: nicht in der Datei; dropped: eingefügte Listen, deren Inhalt hier fehlt
    QStringList where;                              // Fundstelle je Filterliste, in der Reihenfolge von patch["lists"]
    QString place(const QString &path) const;       // Stelle aus der Antwort des Dienstes -> Stelle in der Datei
};
/** Prüft die ganze Datei gegen die jetzigen Einstellungen; bei einem Fehler ist patch leer. */
Import read(const QByteArray &data, const QJsonObject &config);
}
