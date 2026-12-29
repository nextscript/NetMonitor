#include "geo.h"
#include <QLocale>
#include <QStringList>
#include <algorithm>
#include <bit>
#define NOMINMAX
#include <windows.h>

bool Mmdb::open(const QString &path)
{
    m_file.setFileName(path);
    if (!m_file.open(QIODevice::ReadOnly)) return false;
    const uchar *p = m_file.map(0, m_file.size());
    if (!p) return false;
    m_d = {p, size_t(m_file.size())};
    static constexpr quint8 mark[] = {0xab, 0xcd, 0xef, 'M', 'a', 'x', 'M', 'i', 'n', 'd', '.', 'c', 'o', 'm'};
    const auto it = std::find_end(m_d.end() - std::min<size_t>(m_d.size(), 131072), m_d.end(), std::begin(mark), std::end(mark));
    if (it == m_d.end()) return false;
    size_t o = size_t(it - m_d.begin()) + sizeof mark;
    m_data = o; // Zeiger in den Metadaten zählen ab hier
    const QVariantMap meta = decode(o).toMap();
    m_nodes = meta["node_count"].toUInt(); m_rec = meta["record_size"].toInt(); m_ver = meta["ip_version"].toInt();
    m_data = size_t(m_nodes) * m_rec / 4 + 16;
    return m_nodes && (m_rec == 24 || m_rec == 28 || m_rec == 32) && m_data < m_d.size();
}

quint32 Mmdb::node(quint32 n, int bit) const
{
    const quint8 *p = &m_d[size_t(n) * m_rec / 4];
    if (m_rec == 24) { p += bit * 3; return p[0] << 16 | p[1] << 8 | p[2]; }
    if (m_rec == 32) { p += bit * 4; return quint32(p[0]) << 24 | p[1] << 16 | p[2] << 8 | p[3]; }
    return bit ? quint32(p[3] & 15) << 24 | p[4] << 16 | p[5] << 8 | p[6] : quint32(p[3] >> 4) << 24 | p[0] << 16 | p[1] << 8 | p[2];
}

QVariant Mmdb::decode(size_t &o, int depth) const
{
    const auto need = [&](size_t n) { return o + n <= m_d.size(); };
    if (depth > 12 || !need(1)) return {};
    const quint8 c = m_d[o++]; int type = c >> 5;
    if (type == 1) {
        const int s = c >> 3 & 3; if (!need(s + 1)) return {};
        quint32 v = s == 3 ? 0 : c & 7;
        for (int i = 0; i <= s; ++i) v = v << 8 | m_d[o++];
        size_t t = m_data + v + (s == 1 ? 2048 : s == 2 ? 526336 : 0);
        return decode(t, depth + 1);
    }
    if (type == 0) { if (!need(1)) return {}; type = 7 + m_d[o++]; }
    size_t n = c & 31;
    if (n >= 29) { const int k = int(n) - 28; if (!need(k)) return {}; size_t v = 0; for (int i = 0; i < k; ++i) v = v << 8 | m_d[o++]; n = v + (k == 1 ? 29 : k == 2 ? 285 : 65821); }
    if (type == 7) { QVariantMap m; while (n-- && need(1)) { const QString k = decode(o, depth + 1).toString(); m[k] = decode(o, depth + 1); } return m; }
    if (type == 11) { QVariantList l; while (n-- && need(1)) l << decode(o, depth + 1); return l; }
    if (type == 14) return n != 0;
    if (!need(n)) return {};
    const quint8 *p = m_d.data() + o; o += n;
    if (type == 2) return QString::fromUtf8(reinterpret_cast<const char *>(p), qsizetype(n));
    quint64 v = 0; for (size_t i = 0; i < n; ++i) v = v << 8 | p[i];
    if (type == 3) return std::bit_cast<double>(v);
    if (type == 15) return std::bit_cast<float>(quint32(v));
    return v;
}

QVariantMap Mmdb::find(const Ip &ip) const
{
    if (!m_nodes || (ip.v6 && m_ver == 4)) return {};
    quint32 n = 0;
    if (!ip.v6 && m_ver == 6) for (int i = 0; i < 96 && n < m_nodes; ++i) n = node(n, 0);
    for (int i = 0; i < (ip.v6 ? 128 : 32) && n < m_nodes; ++i) n = node(n, ip.b[i / 8] >> (7 - i % 8) & 1);
    if (n <= m_nodes) return {};
    size_t o = m_data + (n - m_nodes - 16);
    return decode(o).toMap();
}

void Mmdb::each(bool v6, const std::function<bool(const std::array<quint8, 16> &, int, size_t)> &fn) const
{
    if (!m_nodes || (v6 && m_ver == 4)) return; quint32 root = 0; if (!v6 && m_ver == 6) for (int i = 0; i < 96 && root < m_nodes; ++i) root = node(root, 0); if (root >= m_nodes) return; const quint32 v4 = v6 ? [&] { quint32 n = 0; for (int i = 0; i < 96 && n < m_nodes; ++i) n = node(n, 0); return n; }() : m_nodes;
    struct Step { quint32 n; int depth, bit; }; std::vector<Step> st{{root, 0, 0}}; std::array<quint8, 16> a{}; const int most = v6 ? 128 : 32;
    while (!st.empty()) {
        auto &s = st.back(); if (s.bit > 1 || s.depth >= most) { st.pop_back(); continue; } const int d = s.depth, b = s.bit++; const quint8 m = quint8(0x80 >> d % 8); if (b) a[size_t(d / 8)] |= m; else a[size_t(d / 8)] &= quint8(~m); for (int i = d + 1; i < (d / 8 + 1) * 8; ++i) a[size_t(i / 8)] &= quint8(~(0x80 >> i % 8)); std::fill(a.begin() + d / 8 + 1, a.end(), quint8(0));
        const quint32 n = node(s.n, b); if (n < m_nodes) { if (n != v4) st.push_back({n, d + 1, 0}); } else if (n > m_nodes && !fn(a, d + 1, n - m_nodes - 16)) return; } // IPv4 und seine Verweise stehen im IPv6-Baum noch einmal
}
/** Kopf eines Wertes; folgt Verweisen nicht (type 1, n = Ziel). */
bool Mmdb::head(size_t &o, int &type, size_t &n) const
{
    const auto need = [&](size_t k) { return o + k <= m_d.size(); }; if (!need(1)) return false; const quint8 c = m_d[o++]; type = c >> 5;
    if (type == 1) { const int s = c >> 3 & 3; if (!need(size_t(s) + 1)) return false; quint32 v = s == 3 ? 0 : c & 7; for (int i = 0; i <= s; ++i) v = v << 8 | m_d[o++]; n = m_data + v + (s == 1 ? 2048 : s == 2 ? 526336 : 0); return n < m_d.size(); }
    if (!type) { if (!need(1)) return false; type = 7 + m_d[o++]; } n = c & 31; if (n >= 29) { const int k = int(n) - 28; if (!need(size_t(k))) return false; size_t v = 0; for (int i = 0; i < k; ++i) v = v << 8 | m_d[o++]; n = v + (k == 1 ? 29 : k == 2 ? 285 : 65821); } return true;
}
void Mmdb::skip(size_t &o, int depth) const
{
    int t; size_t n; if (depth > 12 || !head(o, t, n)) { o = m_d.size(); return; } if (t == 1 || t == 14) return; if (t == 7 || t == 11) { for (size_t i = 0; i < n * (t == 7 ? 2 : 1) && o < m_d.size(); ++i) skip(o, depth + 1); return; } o = std::min(m_d.size(), o + n);
}
QByteArray Mmdb::text(size_t at, QByteArrayView key) const
{
    size_t o = m_data + at, n; int t; if (!head(o, t, n)) return {}; if (t == 1) { o = n; if (!head(o, t, n)) return {}; } if (t != 7) return {};
    const auto str = [&](size_t &p) -> QByteArrayView { int y; size_t k; if (!head(p, y, k)) { p = m_d.size(); return {}; } if (y == 1) { size_t q = k; if (!head(q, y, k) || y != 2 || q + k > m_d.size()) return {}; return {reinterpret_cast<const char *>(m_d.data() + q), qsizetype(k)}; } if (p + k > m_d.size()) { p = m_d.size(); return {}; } const QByteArrayView r(reinterpret_cast<const char *>(m_d.data() + p), y == 2 ? qsizetype(k) : 0); p += k; return r; };
    while (n-- && o < m_d.size()) { if (str(o) == key) return str(o).toByteArray(); skip(o); } return {};
}
QString GeoInfo::place() const { QStringList l{city, country}; l.removeAll(QString()); return l.join(QStringLiteral(", ")); }

bool Geo::open(const QString &dir)
{
    const bool a = m_c4.open(dir + "/dbip-city-ipv4.mmdb"), b = m_c6.open(dir + "/dbip-city-ipv6.mmdb"), c = m_asn.open(dir + "/asn.mmdb");
    return a && b && c;
}
/** Ländername in der eingestellten Sprache. Windows selbst nennt ihn nur in der eigenen, die mitgelieferte ICU (ab 1903) in jeder. */
QString countryName(const QString &code)
{
    if (code.isEmpty()) return code; if (code == "AC") return "Ascension"; // kennt Windows nicht
    if (const QLocale l; l.language() != QLocale::system().language()) {
        using Fn = int32_t (*)(const char *, const char *, char16_t *, int32_t, int *);
        static const Fn fn = [] { const HMODULE m = LoadLibraryExW(L"icu.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32); return m ? reinterpret_cast<Fn>(reinterpret_cast<void *>(GetProcAddress(m, "uloc_getDisplayCountry"))) : nullptr; }();
        char16_t name[128]; int err = 0; const int n = fn ? fn(("und_" + code.toLatin1()).constData(), l.name().toLatin1().constData(), name, 128, &err) : 0;
        if (err <= 0 && n > 0 && n < 128) return QString::fromUtf16(name, n);
    }
    wchar_t buf[128];
    return GetGeoInfoEx(const_cast<wchar_t *>(reinterpret_cast<const wchar_t *>(code.utf16())), GEO_FRIENDLYNAME, buf, 128) ? QString::fromWCharArray(buf) : code;
}
GeoInfo Geo::find(const Ip &ip) const
{
    GeoInfo g;
    if (scopeOf(ip) != Scope::Internet) return g;
    const QVariantMap c = (ip.v6 ? m_c6 : m_c4).find(ip);
    g.city = c["city"].toString(); g.code = c["country_code"].toString();
    const auto as = m_asn.find(ip); g.org = as["autonomous_system_organization"].toString(); g.asn = as["autonomous_system_number"].toUInt();
    g.country = countryName(g.code);
    return g;
}
