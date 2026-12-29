#pragma once
#include "shaper.h"
#include <QMap>
#include <QSet>
#include <QStringList>

/** Gaming Mode und Streaming Mode: erkennt laufende Programme und legt ein Profil über die Einstellungen des Nutzers. */
namespace modes {
enum Kind { None, Game, Stream, Bulk }; // Bulk: Launcher, Cloud-Abgleich und Tauschbörsen, die beim Spielen zurückstehen
QSet<QString> knownGames();             // was die Windows-Spieleleiste als Spiel führt, Pfade klein geschrieben
Kind kindOf(const QString &path, const QSet<QString> &known = {});
struct Active { QStringList games, streams, bulk; bool operator==(const Active &) const = default; }; // Schlüssel wie Config::key
shape::Settings settings(shape::Settings s, const Active &a);
/** Eigene Einstellungen je Programm gehen vor. reserve und capacity in Byte/s Upload; ohne bekannte Kapazität keine Garantie. */
QMap<QString, shape::Band> bands(QMap<QString, shape::Band> own, const Active &a, double reserve, double capacity);
}
