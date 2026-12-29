#pragma once
#include "packet.h"
#include <QFile>
#include <QVariant>
#include <functional>

/** Schlanker Leser für das MaxMind-DB-Format (mmdb). */
class Mmdb {
public:
    bool open(const QString &path);
    QVariantMap find(const Ip &ip) const;
    /** Ruft fn(Anfang, Länge, Eintrag) für jedes Netz in aufsteigender Folge, bis fn false liefert. */
    void each(bool v6, const std::function<bool(const std::array<quint8, 16> &, int, size_t)> &fn) const;
    size_t dataSize() const { return m_d.size() > m_data ? m_d.size() - m_data : 0; } QVariantMap entry(size_t at) const { size_t o = m_data + at; return decode(o).toMap(); }
    QByteArray text(size_t at, QByteArrayView key) const; // ein Feld lesen, ohne den ganzen Eintrag aufzubauen
private:
    quint32 node(quint32 n, int bit) const;
    QVariant decode(size_t &o, int depth = 0) const; bool head(size_t &o, int &type, size_t &n) const; void skip(size_t &o, int depth = 0) const;
    QFile m_file; Bytes m_d; quint32 m_nodes = 0; int m_rec = 0, m_ver = 0; size_t m_data = 0;
};

QString countryName(const QString &code); // in der eingestellten Sprache
struct GeoInfo { QString city, code, country, org; quint32 asn = 0; QString place() const; };

class Geo {
public:
    bool open(const QString &dir);
    GeoInfo find(const Ip &ip) const;
private:
    Mmdb m_c4, m_c6, m_asn;
};
