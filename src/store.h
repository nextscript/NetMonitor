#pragma once
#include <QCborMap>
#include <QString>
#include <QStringList>

/** Speicherstände: CBOR in einer Hülle (Kennung, Art, Formatversion, Nutzdaten), mit Zstandard gepackt. JSON-Text kommt nicht vor. */
namespace store {
struct Kind { const char *name; qint64 most; }; // Art und Obergrenze der entpackten Größe
inline constexpr Kind Config{"config", 32 << 20}, Home{"home", 64 << 20}, Rules{"rules", 32 << 20}, ThreatList{"threat-list", 64 << 20}, ThreatState{"threat-state", 1 << 20}, Journal{"migration", 16 << 20}, Resolvers{"dns-resolvers", 4 << 20}, Report{"report", 1 << 30};
inline const QString Ext = QStringLiteral(".cbor.zst");
enum State { Ok, Previous, Missing, Broken }; // Previous: der letzte Stand war unlesbar, der davor gilt

QByteArray pack(Kind k, const QCborMap &data, QString *error = nullptr);
bool unpack(const QByteArray &file, Kind k, QCborMap *data, QString *error = nullptr);
/** Schreibt nur bei einer Änderung. keep: den vorigen lesbaren Stand als Rückfallkopie behalten. */
bool write(const QString &file, Kind k, const QCborMap &data, QString *error = nullptr, bool keep = false);
/** Ein unlesbarer Stand kommt beiseite (.defekt) und wird nie überschrieben. sum: SHA-256 der gepackten Datei. */
State read(const QString &file, Kind k, QCborMap *data, QString *error = nullptr, QByteArray *sum = nullptr);
QString stem(const QString &file);                  // Dateiname ohne den ganzen Doppelsuffix
QString last(const QString &file);                  // Rückfallkopie

/** Umstellung unterbrochen: Solange kein neuer Stand geschrieben ist, gilt der alte aus dem Speicher. */
void pending(const QString &file, const QCborMap &data);
void complain(const QString &text); QStringList complaints(); // Meldungen aus dem Laden, für die Oberfläche; complaints leert die Liste
}
