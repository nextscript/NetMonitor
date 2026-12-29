#pragma once
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QObject>
#include <functional>

/** Konfiguration der Netzwerkadapter lesen, vergleichen und anwenden. */
namespace netcfg {
/** Was muss geschehen, um von "from" nach "to" zu kommen? Umgekehrt aufgerufen ergibt es das Rückgängigmachen. */
QJsonArray diff(const QJsonObject &from, const QJsonObject &to);
/** Leere Zeichenkette, wenn alles stimmt, sonst eine verständliche Erklärung. */
QString validate(const QJsonObject &adapter, const QJsonObject &old = {}); // was schon vorher so stand, wird nicht bemängelt
int prefixOf(const QString &mask);   // "255.255.255.0" oder "24" -> 24, sonst -1
QString maskOf(int prefix);
/** Führt eines der eingebauten Skripte im Hintergrund aus; das Ergebnis kommt als JSON. */
void run(QObject *owner, const QString &script, const QJsonObject &data, std::function<void(const QJsonDocument &, const QString &error)> done);
}
