#pragma once
#include <QByteArray>
#include <QJsonObject>
#include <QString>

/** Erkennt dasselbe Programm an einem anderen Ort, etwa nach einer Neuinstallation auf einem anderen Laufwerk. */
namespace twin {
struct Id {
    QString name, signer; QByteArray sha; qint64 size = -1, time = 0; // name klein geschrieben; signer nur bei gültiger Signatur
    bool out = false, in = false;                                     // zuletzt erlaubt; bleibt, wenn das Programm verschwindet
    bool operator==(const Id &) const = default;
    QJsonObject json() const; static Id from(const QJsonObject &o);
};
Id glance(const QString &path);  // nur Name, Größe und Datum
Id read(const QString &path);    // liest die ganze Datei, nicht im Oberflächen-Thread rufen; ohne Prüfsumme: nicht lesbar
QString signer(const QString &path); // Inhaber des Zertifikats, leer ohne gültige Signatur
bool same(const Id &a, const Id &b); // gleicher Inhalt, oder gleicher Dateiname und gleicher Hersteller. Der Name allein genügt nie
bool likely(const Id &a, const Id &b); // lohnt sich das Lesen?
}
