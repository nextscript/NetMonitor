#pragma once
#include <QString>
#include <QStringList>

/** Einmalige Umstellung der alten JSON-Speicherstände. Läuft vor dem ersten Laden; ein Fehler lässt alles Alte liegen, der nächste Start setzt fort. */
namespace migrate {
struct Result { bool ran = false, done = false, configLost = false; int files = 0; QStringList problems; }; // configLost: die alten Einstellungen waren unlesbar
Result run(const QString &dir);
QString archive(const QString &dir);                // Altbestand neben dem Datenordner
qint64 removable(const QString &dir);               // Größe des Altbestands; 0, solange er noch gebraucht werden könnte
bool clean(const QString &dir);
}
