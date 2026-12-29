#define NOMINMAX
#include <winsock2.h>
#include <windows.h>
#include <initguid.h>
#include "wfp.h"
#include "geofence.h"
#include "geo.h"
#include <QCoreApplication>
#include <QDir>
#include <QJsonArray>
#include <QLocale>
#include <algorithm>

namespace fence {
// {A1D7C0B2-0E0B-4F64-8F2E-2C6B5B0E7D33}
static const GUID kLayer = {0xa1d7c0b2, 0x0e0b, 0x4f64, {0x8f, 0x2e, 0x2c, 0x6b, 0x5b, 0x0e, 0x7d, 0x33}};
QJsonObject Settings::json() const { QJsonObject o; for (auto i = operators.begin(); i != operators.end(); ++i) o[QString::number(i.key())] = i.value(); return {{"on", on}, {"only", only}, {"countries", QJsonArray::fromStringList(countries)}, {"operators", o}, {"programs", QJsonArray::fromStringList(programs)}, {"addresses", QJsonArray::fromStringList(addresses)}}; }
Settings Settings::from(const QJsonObject &o)
{
    Settings s; s.on = o["on"].toBool(); s.only = o["only"].toBool(); const auto list = [&](const char *k) { QStringList r; for (const auto &v : o[k].toArray()) if (!v.toString().isEmpty() && !r.contains(v.toString())) r << v.toString(); return r; }; const auto all = countryCodes(); for (const QString &c : list("countries")) if (all.contains(c)) s.countries << c;
    const auto n = o["operators"].toObject(); for (auto i = n.begin(); i != n.end(); ++i) if (const quint32 k = i.key().toUInt()) s.operators[k] = i->toString(); s.programs = list("programs"); for (const QString &a : list("addresses")) { Range r; bool six; if (parseNet(a, &r, &six)) s.addresses << a; } return s;
}
bool parseNet(const QString &t, Range *r, bool *v6)
{
    const Ip ip = Ip::parse(t.section('/', 0, 0).trimmed()); if (ip.isNull()) return false; const int most = ip.v6 ? 128 : 32; int bits = most; if (t.contains('/')) { bool ok; bits = t.section('/', 1).trimmed().toInt(&ok); if (!ok || bits < 1 || bits > most) return false; }
    *v6 = ip.v6; r->a = r->b = ip.b; for (int i = bits; i < most; ++i) { r->a[size_t(i / 8)] &= quint8(~(0x80 >> i % 8)); r->b[size_t(i / 8)] |= quint8(0x80 >> i % 8); } return true;
}
bool Ranges::contains(const Ip &ip) const { const auto &v = ip.v6 ? v6 : v4; auto i = std::upper_bound(v.begin(), v.end(), ip.b, [](const auto &x, const Range &r) { return x < r.a; }); return i != v.begin() && ip.b <= (--i)->b; }
QStringList countryCodes()
{
    static const QStringList all = [] { QStringList r; for (int i = QLocale::AnyTerritory + 1; i <= QLocale::LastTerritory; ++i) { const QString c = QLocale::territoryToCode(QLocale::Territory(i)); if (c.size() == 2 && c[0].isLetter() && !QStringList{"EU", "EZ", "UN", "XK", "ZZ"}.contains(c)) r << c; } r << "XK"; r.sort(); r.removeDuplicates(); return r; }(); return all;
}
static bool nextTo(const std::array<quint8, 16> &end, const std::array<quint8, 16> &start, int bytes) { auto x = end; for (int i = bytes - 1; i >= 0; --i) if (++x[size_t(i)]) return x == start; return false; }
static void tidy(std::vector<Range> &v, int bytes) // sortieren und zusammenfassen
{
    std::sort(v.begin(), v.end(), [](const Range &x, const Range &y) { return x.a < y.a; }); std::vector<Range> r; for (const auto &x : v) if (!r.empty() && (x.a <= r.back().b || nextTo(r.back().b, x.a, bytes))) r.back().b = std::max(r.back().b, x.b); else r.push_back(x); v = std::move(r);
}
bool collect(const QString &dir, const Settings &s, Ranges *out, const std::atomic<bool> *stop)
{
    *out = {}; const auto take = [&](Mmdb &db, bool v6, const std::function<bool(size_t)> &want) {
        std::vector<quint8> known(db.dataSize()); auto &v = v6 ? out->v6 : out->v4; const int bytes = v6 ? 16 : 4; // viele Netze teilen sich einen Eintrag, daher jeden nur einmal lesen
        db.each(v6, [&](const std::array<quint8, 16> &a, int bits, size_t at) { if (stop && *stop) return false; auto &k = known[at]; if (!k) k = want(at) ? 2 : 1; if (k == 2) { Range r{a, a}; for (int i = bits; i < bytes * 8; ++i) r.b[size_t(i / 8)] |= quint8(0x80 >> i % 8); if (!v.empty() && nextTo(v.back().b, a, bytes)) v.back().b = r.b; else v.push_back(r); } return true; }); };
    if (!s.countries.empty()) { QSet<QByteArray> set; for (const auto &c : s.countries) set.insert(c.toLatin1()); for (bool six : {false, true}) { Mmdb db; if (!db.open(dir + (six ? "/dbip-city-ipv6.mmdb" : "/dbip-city-ipv4.mmdb"))) return false; take(db, six, [&](size_t at) { const QByteArray c = db.text(at, "country_code"); return c.size() == 2 && c != "ZZ" && set.contains(c) != s.only; }); } } // Unbekanntes bleibt erlaubt
    if (!s.operators.empty()) for (bool six : {false, true}) { Mmdb db; if (!db.open(dir + "/asn.mmdb")) return false; take(db, six, [&](size_t at) { return s.operators.contains(db.entry(at)["autonomous_system_number"].toUInt()); }); }
    tidy(out->v4, 4); tidy(out->v6, 16); return !(stop && *stop);
}
std::vector<std::pair<quint32, QString>> operators(const QString &dir)
{
    QMap<quint32, QString> r; Mmdb db; if (!db.open(dir + "/asn.mmdb")) return {}; std::vector<quint8> known(db.dataSize()); for (bool six : {false, true}) db.each(six, [&](const auto &, int, size_t at) { if (!known[at]) { known[at] = 1; const auto m = db.entry(at); if (const quint32 n = m["autonomous_system_number"].toUInt()) r[n] = m["autonomous_system_organization"].toString(); } return true; });
    std::vector<std::pair<quint32, QString>> v; for (auto i = r.begin(); i != r.end(); ++i) v.emplace_back(i.key(), i.value()); return v;
}

void Guard::apply(const Settings &s, const QString &dir, bool filters)
{
    m_want = s; m_dir = dir; m_filters = filters; if (busy()) { m_again = true; m_stop = true; return; } if (!s.useful() && !m_ranges && !m_engine) { m_active = s; m_error.clear(); emit changed(); return; } work();
}
void Guard::close() { m_again = false; m_stop = true; ++m_round; if (m_thread) m_thread->wait(); m_thread.reset(); m_busy = false; if (m_engine) FwpmEngineClose0(m_engine); m_engine = nullptr; m_old.clear(); m_ids.clear(); m_ranges.reset(); m_key.clear(); }
void Guard::work()
{
    m_stop = false; m_again = false; m_busy = true; const Settings s = m_want; const bool on = s.useful(); QStringList k{s.only ? "1" : "0", s.countries.join(',')}; for (const auto n : s.operators.keys()) k << QString::number(n); const QString key = k.join('|'); auto have = on && key == m_key ? m_ranges : nullptr;
    if (m_thread) m_thread->wait(); m_thread.reset(QThread::create([this, s, on, key, have, dir = m_dir, filters = m_filters, round = m_round] {
        auto r = have; QString e; if (on && !r) { auto n = std::make_shared<Ranges>(); if (!collect(dir, s, n.get(), &m_stop)) e = m_stop ? QString() : tr("Standortdaten fehlen (Ordner data)."); else r = n; } std::vector<quint64> ids; const bool stopped = m_stop; if (!stopped && filters) { static const Ranges none; if (const QString x = install(s, r && on ? *r : none, &ids); !x.isEmpty()) e = x; }
        QMetaObject::invokeMethod(this, [=, this] { if (round != m_round) return; /* inzwischen geschlossen */ if (m_thread) m_thread->wait(); if (!stopped) { m_ranges = on ? r : nullptr; m_key = on && r ? key : QString(); m_active = s; m_error = e; m_ids = QSet<quint64>(ids.begin(), ids.end()); m_except = {}; for (const auto &a : s.addresses) { Range x; bool six; if (parseNet(a, &x, &six)) (six ? m_except.v6 : m_except.v4).push_back(x); } tidy(m_except.v4, 4); tidy(m_except.v6, 16); } m_busy = false; if (m_again) work(); else emit changed(); }, Qt::QueuedConnection); }));
    m_thread->start(QThread::LowPriority); emit changed();
}
bool Guard::blocks(const QString &p, const Ip &ip) const { if (!m_ranges || !m_active.useful() || ip.isNull() || !m_ranges->contains(ip) || m_except.contains(ip)) return false; for (const auto &x : m_active.programs) if (!x.compare(p, Qt::CaseInsensitive)) return false; return true; }

/** Eigene Sitzung und eigene Ebene, die Windows vor der mit den Einzelregeln prüft. Erlaubt heißt hier nur: weiter zur nächsten Ebene. */
QString Guard::install(const Settings &s, const Ranges &r, std::vector<quint64> *ids)
{
    const auto text = [](DWORD e) { wchar_t *m = nullptr; FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, e, 0, reinterpret_cast<wchar_t *>(&m), 0, nullptr); const QString t = tr("Ländersperren wurden nicht übernommen: %1 (0x%2)").arg(m ? QString::fromWCharArray(m).trimmed() : QString()).arg(e, 0, 16); LocalFree(m); return t; };
    if (!m_engine) { FWPM_SESSION0 q{}; q.flags = FWPM_SESSION_FLAG_DYNAMIC; q.displayData.name = const_cast<wchar_t *>(L"NetMonitor"); q.txnWaitTimeoutInMSec = 15000; if (DWORD e = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &q, &m_engine)) { m_engine = nullptr; return text(e); }
        FWPM_SUBLAYER0 l{}; l.subLayerKey = own(kLayer); l.displayData.name = const_cast<wchar_t *>(L"NetMonitor Länder"); l.weight = 0xFFFF; if (DWORD e = FwpmSubLayerAdd0(m_engine, &l, nullptr)) { FwpmEngineClose0(m_engine); m_engine = nullptr; return text(e); } }
    if (DWORD e = FwpmTransactionBegin0(m_engine, 0)) return text(e); DWORD err = 0; for (quint64 id : m_old) if (DWORD e = FwpmFilterDeleteById0(m_engine, id); e && e != DWORD(FWP_E_FILTER_NOT_FOUND)) err = e; std::vector<quint64> all;
    const auto add = [&](const GUID &layer, quint8 weight, bool permit, std::vector<FWPM_FILTER_CONDITION0> c) { if (err) return; FWPM_FILTER0 f{}; f.displayData.name = const_cast<wchar_t *>(L"NetMonitor-Länder"); f.layerKey = layer; f.subLayerKey = own(kLayer); f.weight.type = FWP_UINT8; f.weight.uint8 = weight; f.action.type = permit ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK; f.numFilterConditions = UINT32(c.size()); f.filterCondition = c.data(); UINT64 id = 0; if (DWORD e = FwpmFilterAdd0(m_engine, &f, nullptr, &id)) err = e; else { all.push_back(id); if (!permit) ids->push_back(id); } };
    const GUID out[] = {FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6}, in[] = {FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6};
    if (!r.v4.empty() || !r.v6.empty()) {
        FWPM_FILTER_CONDITION0 loop{}; loop.fieldKey = FWPM_CONDITION_FLAGS; loop.matchType = FWP_MATCH_FLAGS_ALL_SET; loop.conditionValue.type = FWP_UINT32; loop.conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK; for (const auto *l : {out, in}) for (int k : {0, 1}) add(l[k], 15, true, {loop});
        QStringList free = s.programs; if (exemptSelf) free << QDir::toNativeSeparators(QCoreApplication::applicationFilePath()); for (const QString &p : free) if (const AppId a(p); a.blob) for (const auto *l : {out, in}) for (int k : {0, 1}) add(l[k], 14, true, {a.condition()}); // umgeleitete Verbindungen prüft NetMonitor selbst
        // Paketfilter wie WinDivert oder ein Virenschutz schicken Pakete erneut ab, dann als "System". Das Programm selbst hat Windows da schon geprüft; ohne das gälte keine Ausnahme.
        if (const AppId sys("System"); sys.blob) for (int k : {0, 1}) add(out[k], 13, true, {sys.condition()});
        if (const AppId dns(QDir::toNativeSeparators(qEnvironmentVariable("SystemRoot") + "/System32/svchost.exe")); dns.blob) { std::vector<FWPM_FILTER_CONDITION0> c{dns.condition()}; for (UINT16 p : {53, 853}) { FWPM_FILTER_CONDITION0 x{}; x.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT; x.matchType = FWP_MATCH_EQUAL; x.conditionValue.type = FWP_UINT16; x.conditionValue.uint16 = p; c.push_back(x); } for (int k : {0, 1}) add(out[k], 13, true, c); } // ohne DNS ginge gar nichts mehr
        const auto each = [&](const std::vector<Range> &v, bool six, quint8 weight, bool permit) { constexpr size_t Most = 1500; for (size_t from = 0; from < v.size() && !err; from += Most) { const size_t n = std::min(Most, v.size() - from); std::vector<FWP_RANGE0> q(n); std::vector<FWP_BYTE_ARRAY16> b(six ? n * 2 : 0); std::vector<FWPM_FILTER_CONDITION0> c(n);
            for (size_t i = 0; i < n; ++i) { const auto &x = v[from + i]; if (six) { memcpy(b[2 * i].byteArray16, x.a.data(), 16); memcpy(b[2 * i + 1].byteArray16, x.b.data(), 16); q[i].valueLow.type = q[i].valueHigh.type = FWP_BYTE_ARRAY16_TYPE; q[i].valueLow.byteArray16 = &b[2 * i]; q[i].valueHigh.byteArray16 = &b[2 * i + 1]; } else { const auto n4 = [](const auto &y) { return quint32(y[0]) << 24 | quint32(y[1]) << 16 | quint32(y[2]) << 8 | y[3]; }; q[i].valueLow.type = q[i].valueHigh.type = FWP_UINT32; q[i].valueLow.uint32 = n4(x.a); q[i].valueHigh.uint32 = n4(x.b); }
                c[i] = {}; c[i].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS; c[i].matchType = FWP_MATCH_RANGE; c[i].conditionValue.type = FWP_RANGE_TYPE; c[i].conditionValue.rangeValue = &q[i]; }
            add(out[six], weight, permit, c); add(in[six], weight, permit, c); } };
        std::vector<Range> e4, e6; for (const auto &a : s.addresses) { Range x; bool six; if (parseNet(a, &x, &six)) (six ? e6 : e4).push_back(x); } each(e4, false, 12, true); each(e6, true, 12, true); each(r.v4, false, 5, false); each(r.v6, true, 5, false);
    }
    if (!err) err = FwpmTransactionCommit0(m_engine); if (err) { FwpmTransactionAbort0(m_engine); ids->clear(); return text(err); } m_old = std::move(all); return {};
}
}
