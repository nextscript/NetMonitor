#pragma once
#include <QHash>
#include <QString>
#include <QTranslator>
#include <vector>

/** Sprachpakete: JSON-Dateien im Ordner "lang" neben der EXE. Deutsch steckt im Programm, die deutschen Texte sind die Schlüssel. */
namespace lang {
struct Pack { QString id, name; }; // id: Dateiname ohne .json
using Texts = QHash<QString, QString>;
std::vector<Pack> packs(const QString &dir);                       // Deutsch zuerst, dann nach Namen
bool read(const QString &file, QString *name, QString *locale, Texts *texts); // false: Datei unbrauchbar
bool fits(const QString &source, const QString &text);             // gleiche Platzhalter (%1, %L2 …)?
QString choose(const QString &wanted, const QString &dir, const QStringList &system); // leer = nach Windows
/** Lädt die Sprache und stellt Zahlen und Datum um. Muss vor dem ersten Fenster laufen. */
void install(const QString &wanted, const QString &dir);
QString folder();                                                  // Ordner der Pakete
}

class PackTranslator : public QTranslator {
public:
    using QTranslator::QTranslator;
    lang::Texts texts;
    bool isEmpty() const override { return false; }
    QString translate(const char *, const char *source, const char * = nullptr, int = -1) const override { return texts.value(QString::fromUtf8(source)); }
};
