#pragma once
#include "packet.h"
#include <QFile>
#include <QVariant>

/** Schlanker Leser für das MaxMind-DB-Format (mmdb). */
class Mmdb {
public:
    bool open(const QString &path);
    QVariantMap find(const Ip &ip) const;
private:
    quint32 node(quint32 n, int bit) const;
    QVariant decode(size_t &o, int depth = 0) const;
    QFile m_file; Bytes m_d; quint32 m_nodes = 0; int m_rec = 0, m_ver = 0; size_t m_data = 0;
};

QString countryName(const QString &code); // in der eingestellten Sprache
struct GeoInfo { QString city, code, country, org; QString place() const; };

class Geo {
public:
    bool open(const QString &dir);
    GeoInfo find(const Ip &ip) const;
private:
    Mmdb m_c4, m_c6, m_asn;
};
