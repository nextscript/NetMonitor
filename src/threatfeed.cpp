#include "threatfeed.h"
#include <QCborArray>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QJsonDocument>
#include <QLocale>
#include <QNetworkAccessManager>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QTimer>
#include <algorithm>

namespace threat {
using fence::Range;
static QString tr(const char *s) { return QCoreApplication::translate("QObject", s); }
static constexpr qint64 kMost = 8 << 20; // die echten Dateien haben etwa 0,1 MB
QString source(int f) { return f == V6 ? QStringLiteral("Spamhaus DROP IPv6") : QStringLiteral("Spamhaus DROP IPv4"); }
QUrl address(int f) { return QUrl(f == V6 ? QStringLiteral("https://www.spamhaus.org/drop/drop_v6.json") : QStringLiteral("https://www.spamhaus.org/drop/drop_v4.json")); }

const Entry *List::find(const Ip &ip) const
{
    if (ip.v6 != six || ip.isNull()) return nullptr; const auto m = std::upper_bound(ranges.begin(), ranges.end(), ip.b, [](const auto &x, const Range &r) { return x < r.a; }); if (m == ranges.begin() || std::prev(m)->b < ip.b) return nullptr; const auto &first = std::prev(m)->a;
    for (auto i = std::upper_bound(entries.begin(), entries.end(), ip.b, [](const auto &x, const Entry &e) { return x < e.r.a; }); i != entries.begin();) { --i; if (ip.b <= i->r.b) return &*i; if (i->r.a < first) break; } return nullptr; // Netze sind verschachtelt oder getrennt, der späteste Anfang ist also das engste
}
/** Netze, die nie in einer solchen Liste stehen dürfen: eigenes Netz, Beispiele, Sammeladressen. */
static bool reserved(const Range &r, bool six)
{
    static const auto list = [](std::initializer_list<const char *> l) { std::vector<Range> v; for (const char *s : l) { Range x; bool v6; if (fence::parseNet(s, &x, &v6)) v.push_back(x); } return v; };
    static const auto v4 = list({"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3"}), v6 = list({"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"});
    if (six && ((r.a[0] & 0xe0) != 0x20 || (r.b[0] & 0xe0) != 0x20)) return true; const auto &v = six ? v6 : v4; return std::any_of(v.begin(), v.end(), [&](const Range &x) { return r.a <= x.b && x.a <= r.b; });
}
/** Prüft Einträge und Angaben, gleich ob aus dem Netz oder aus der gespeicherten Datei. lines: Zeilen der Quelle für Fehlermeldungen. */
static ListPtr build(const QCborMap &doc, bool six, const std::vector<int> &lines, QString *error)
{
    const auto fail = [&](const QString &t) { if (error) *error = t; return ListPtr(); }; auto l = std::make_shared<List>(); l->six = six; const auto a = doc[QStringLiteral("prefixes")].toArray(); double share = 0; bool meta = false; qint64 records = -1; l->entries.reserve(size_t(a.size()));
    if (doc[QStringLiteral("family")].toInteger() != (six ? 6 : 4)) return fail(tr("falsche Adressfamilie")); if (doc[QStringLiteral("metadata")].isMap()) { const auto o = doc[QStringLiteral("metadata")].toMap(); meta = true; l->stamp = qint64(o[QStringLiteral("timestamp")].toDouble()) * 1000; l->copyright = o[QStringLiteral("copyright")].toString().left(200); if (o.contains(QStringLiteral("records"))) records = qint64(o[QStringLiteral("records")].toDouble(-2)); }
    for (qsizetype i = 0; i < a.size(); ++i) {
        const auto bad = [&](const QString &why) { return fail(tr("Zeile %1: %2").arg(size_t(i) < lines.size() ? lines[size_t(i)] : int(i) + 1).arg(why)); }; const auto o = a.at(i).toMap(); const QString cidr = o[QStringLiteral("cidr")].toString(); Range r; bool v6; if (!cidr.contains('/') || !fence::parseNet(cidr, &r, &v6)) return bad(tr("kein gültiger Adressbereich")); if (v6 != six) return bad(tr("falsche Adressfamilie"));
        const int bits = cidr.section('/', 1).toInt(); if (bits < (six ? 16 : 8)) return bad(tr("Adressbereich zu groß")); if (Ip::parse(cidr.section('/', 0, 0)).b != r.a) return bad(tr("kein gültiger Adressbereich")); if (reserved(r, six)) return bad(tr("lokales oder reserviertes Netz"));
        l->entries.push_back({r, cidr, o[QStringLiteral("sblid")].toString().left(40)}); }
    if (l->entries.empty()) return fail(tr("Die Liste enthält keine Adressbereiche.")); if (!meta || l->stamp <= 0 || (records != -1 && records != qint64(l->entries.size()))) return fail(tr("Die Liste ist unvollständig.")); // die Angaben stehen in der letzten Zeile
    std::sort(l->entries.begin(), l->entries.end(), [](const Entry &a, const Entry &b) { return a.r.a != b.r.a ? a.r.a < b.r.a : a.r.b != b.r.b ? b.r.b < a.r.b : a.id < b.id; }); l->entries.erase(std::unique(l->entries.begin(), l->entries.end(), [](const Entry &a, const Entry &b) { return a.r == b.r; }), l->entries.end());
    for (const auto &e : l->entries) l->ranges.push_back(e.r); fence::tidy(l->ranges, six ? 16 : 4); if (!six) { for (const auto &r : l->ranges) { double n = 1; for (size_t i = 0; i < 4; ++i) n += double(int(r.b[i]) - int(r.a[i])) * double(1u << (24 - 8 * i)); share += n; } if (share > 268435456.) return fail(tr("Die Liste sperrt unglaubwürdig viele Adressen.")); } // ein Sechzehntel aller IPv4-Adressen
    l->sha = doc[QStringLiteral("sha256")].toByteArray().toHex(); return l;
}
ListPtr load(const QCborMap &doc, bool six, QString *error) { if (error) error->clear(); return build(doc, six, {}, error); }
ListPtr parse(const QByteArray &data, bool six, QString *error, QCborMap *out)
{
    const auto fail = [&](const QString &t) { if (error) *error = t; return ListPtr(); }; if (error) error->clear(); const QByteArray head = data.left(200).trimmed(); if (head.isEmpty()) return fail(tr("Die Liste ist leer.")); if (data.size() > kMost) return fail(tr("Die Datei ist zu groß.")); if (head.startsWith('<')) return fail(tr("Statt der Liste kam eine Webseite."));
    QCborArray prefixes; QCborMap meta; std::vector<int> lines; int line = 0; bool have = false;
    for (const QByteArray &raw : data.split('\n')) {
        ++line; const QByteArray t = raw.trimmed(); if (t.isEmpty()) continue; QJsonParseError e; const auto d = QJsonDocument::fromJson(t, &e); const auto bad = [&](const QString &why) { return fail(tr("Zeile %1: %2").arg(line).arg(why)); }; if (e.error || !d.isObject()) return bad(tr("kein gültiges JSON")); const auto o = d.object();
        if (o.contains("type")) { if (o["type"].toString() != "metadata") return bad(tr("unbekannter Datensatz")); if (have) return bad(tr("doppelte Angaben zur Liste")); have = true; meta = QCborMap::fromJsonObject(o); continue; } prefixes << QCborMap::fromJsonObject(o); lines.push_back(line); }
    QCborMap doc{{QStringLiteral("family"), six ? 6 : 4}, {QStringLiteral("sha256"), QCryptographicHash::hash(data, QCryptographicHash::Sha256)}, {QStringLiteral("prefixes"), prefixes}}; if (have) doc[QStringLiteral("metadata")] = meta; const auto l = build(doc, six, lines, error); if (l && out) *out = doc; return l; // alle Felder der Quelle bleiben erhalten
}
static int length(const Range &r, bool six) { int n = 0; const int most = six ? 128 : 32; while (n < most && !((r.a[size_t(n / 8)] ^ r.b[size_t(n / 8)]) & (0x80 >> n % 8))) ++n; return n; }
QString netText(const Range &r, bool six) { Ip ip; ip.v6 = six; ip.b = r.a; const int n = length(r, six); return n == (six ? 128 : 32) ? ip.str() : ip.str() + '/' + QString::number(n); }
QString netSize(const Range &r, bool six) { const int n = (six ? 128 : 32) - length(r, six); return n < 40 ? QLocale().toString(qulonglong(1) << n) : QStringLiteral("2^%1").arg(n); }

Fetch download(QObject *owner)
{
    auto *net = new QNetworkAccessManager(owner); net->setProxy(QNetworkProxy::NoProxy); // nicht über die eigene Umleitung
    return [net](const Request &q, std::function<void(const Reply &)> done) {
        if (q.url.scheme() != "https" || (q.url != address(V4) && q.url != address(V6))) { Reply r; r.error = tr("Unzulässige Quelle"); return done(r); }
        QNetworkRequest n(q.url); n.setAttribute(QNetworkRequest::Http2AllowedAttribute, false); n.setHeader(QNetworkRequest::UserAgentHeader, "NetMonitor"); n.setTransferTimeout(30000); n.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy); n.setAttribute(QNetworkRequest::CookieSaveControlAttribute, QNetworkRequest::Manual); n.setAttribute(QNetworkRequest::CookieLoadControlAttribute, QNetworkRequest::Manual); n.setAttribute(QNetworkRequest::CacheLoadControlAttribute, QNetworkRequest::AlwaysNetwork);
        if (!q.etag.isEmpty()) n.setRawHeader("If-None-Match", q.etag); if (!q.modified.isEmpty()) n.setRawHeader("If-Modified-Since", q.modified); auto *r = net->get(n); QTimer::singleShot(90000, r, &QNetworkReply::abort); // auch ein tröpfelnder Server hält nicht ewig auf
        QObject::connect(r, &QNetworkReply::readyRead, r, [r] { if (r->bytesAvailable() > kMost) { r->setProperty("big", true); r->abort(); } });
        QObject::connect(r, &QNetworkReply::finished, net, [r, done] { r->deleteLater(); Reply x; x.code = r->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt(); x.etag = r->rawHeader("ETag").left(200); x.modified = r->rawHeader("Last-Modified").left(100); x.wait = std::clamp<qint64>(r->rawHeader("Retry-After").toLongLong(), 0, 86400) * 1000;
            if (r->property("big").toBool()) x.error = tr("Die Datei ist zu groß."); else if (r->error()) x.error = x.code >= 400 ? tr("Antwort HTTP %1").arg(x.code) : r->error() == QNetworkReply::OperationCanceledError ? tr("Zeitüberschreitung") : r->errorString(); else if (x.code == 200) x.data = r->readAll(); else if (x.code != 304) x.error = tr("Antwort HTTP %1").arg(x.code); done(x); });
    };
}
}
