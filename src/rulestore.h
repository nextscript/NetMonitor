#pragma once
#include <QJsonObject>
#include <QString>
#include <vector>

/** Sicherungen der Firewallregeln als einzelne JSON-Dateien. */
namespace rulestore {
struct Version { QString file; qint64 at = 0; int rules = 0, programs = 0; };
constexpr int Keep = 50;
QJsonObject wrap(const QJsonObject &firewall);                    // mit Kennung, damit nichts Fremdes eingelesen wird
bool write(const QString &file, const QJsonObject &firewall, QString *error);
bool read(const QString &file, QJsonObject *firewall, QString *error);
bool snapshot(const QString &dir, const QJsonObject &firewall, qint64 now); // nur wenn sich etwas geändert hat; alte fallen weg
std::vector<Version> versions(const QString &dir);                // neueste zuerst
}
