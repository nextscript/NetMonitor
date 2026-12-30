#include "store.h"
#include <QCborArray>
#include <QCborStreamReader>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QMutex>
#include <QSaveFile>
#include <memory>
#include <zstd.h>

namespace store {
static QString tr(const char *s) { return QCoreApplication::translate("QObject", s); }
static constexpr int kFormat = 1;
static QRecursiveMutex &lock() { static QRecursiveMutex m; return m; } // Schreibzugriffe nacheinander
static QHash<QString, QCborMap> &waiting() { static QHash<QString, QCborMap> h; return h; }
static QStringList &told() { static QStringList l; return l; }
static bool fail(QString *e, const QString &t) { if (e) *e = t; return false; }

QString stem(const QString &f) { const QString n = QFileInfo(f).fileName(); return n.endsWith(Ext, Qt::CaseInsensitive) ? n.chopped(Ext.size()) : n; }
static QString beside(const QString &f, const char *what) { return QFileInfo(f).path() + '/' + stem(f) + '.' + QLatin1String(what) + Ext; }
QString last(const QString &f) { return beside(f, "last"); }
void pending(const QString &f, const QCborMap &d) { const QMutexLocker l(&lock()); waiting()[QDir::cleanPath(f)] = d; }
void complain(const QString &t) { const QMutexLocker l(&lock()); if (!told().contains(t)) told() << t; }
QStringList complaints() { const QMutexLocker l(&lock()); return std::exchange(told(), {}); }

QByteArray pack(Kind k, const QCborMap &data, QString *e)
{
    const QByteArray in = QCborValue(QCborMap{{QStringLiteral("id"), QStringLiteral("netmonitor")}, {QStringLiteral("kind"), QLatin1String(k.name)}, {QStringLiteral("format"), kFormat}, {QStringLiteral("data"), data}}).toCbor(); if (in.size() > k.most) { fail(e, tr("Die Datei ist zu groß.")); return {}; }
    const std::unique_ptr<ZSTD_CCtx, decltype(&ZSTD_freeCCtx)> c(ZSTD_createCCtx(), ZSTD_freeCCtx); QByteArray out(qsizetype(ZSTD_compressBound(size_t(in.size()))), Qt::Uninitialized); size_t n = 0;
    for (const auto &[p, v] : {std::pair{ZSTD_c_compressionLevel, 3}, std::pair{ZSTD_c_checksumFlag, 1}, std::pair{ZSTD_c_contentSizeFlag, 1}}) if (!c || ZSTD_isError(n = ZSTD_CCtx_setParameter(c.get(), p, v))) { fail(e, tr("Packen fehlgeschlagen.")); return {}; }
    n = ZSTD_compress2(c.get(), out.data(), size_t(out.size()), in.constData(), size_t(in.size())); if (ZSTD_isError(n)) { fail(e, tr("Packen fehlgeschlagen.") + ' ' + QLatin1String(ZSTD_getErrorName(n))); return {}; } out.resize(qsizetype(n)); return out;
}
bool unpack(const QByteArray &file, Kind k, QCborMap *data, QString *e)
{
    const QString bad = tr("Die Datei ist beschädigt."); if (file.isEmpty()) return fail(e, bad); const std::unique_ptr<ZSTD_DCtx, decltype(&ZSTD_freeDCtx)> c(ZSTD_createDCtx(), ZSTD_freeDCtx); if (!c) return fail(e, bad);
    QByteArray out, part(qsizetype(ZSTD_DStreamOutSize()), Qt::Uninitialized); ZSTD_inBuffer in{file.constData(), size_t(file.size()), 0}; size_t left = 1;
    while (left) { ZSTD_outBuffer o{part.data(), size_t(part.size()), 0}; const size_t before = in.pos; left = ZSTD_decompressStream(c.get(), &o, &in); if (ZSTD_isError(left)) return fail(e, bad); out.append(part.constData(), qsizetype(o.pos)); if (out.size() > k.most) return fail(e, tr("Die Datei ist zu groß.")); if (left && in.pos == before && !o.pos) return fail(e, bad); } // die Ausgabe wird gezählt, der Größenangabe der Datei traut niemand
    if (in.pos != in.size) return fail(e, bad); QCborStreamReader r(out); const QCborValue v = QCborValue::fromCbor(r); if (r.lastError() != QCborError::NoError || r.currentOffset() != out.size() || !v.isMap()) return fail(e, bad); const QCborMap m = v.toMap();
    if (m[QStringLiteral("id")].toString() != "netmonitor") return fail(e, bad); if (m[QStringLiteral("kind")].toString() != QLatin1String(k.name)) return fail(e, tr("Die Datei enthält andere Daten.")); if (m[QStringLiteral("format")].toInteger() != kFormat) return fail(e, tr("Die Datei stammt aus einer anderen Version von NetMonitor.")); if (!m[QStringLiteral("data")].isMap()) return fail(e, bad); *data = m[QStringLiteral("data")].toMap(); return true;
}
static bool put(const QString &f, const QByteArray &b, QString *e) { QSaveFile s(f); s.setDirectWriteFallback(false); return s.open(QIODevice::WriteOnly) && s.write(b) == b.size() && s.commit() ? true : fail(e, s.errorString()); }
bool write(const QString &file, Kind k, const QCborMap &data, QString *e, bool keep)
{
    const QByteArray b = pack(k, data, e); if (b.isEmpty()) return false; const QMutexLocker l(&lock()); QDir().mkpath(QFileInfo(file).path());
    { QFile f(file); if (f.open(QIODevice::ReadOnly)) { const QByteArray was = f.readAll(); f.close(); if (was == b) return true; QCborMap x; if (keep && unpack(was, k, &x) && !put(last(file), was, e)) return false; } }
    if (!put(file, b, e)) return false; waiting().remove(QDir::cleanPath(file)); return true;
}
State read(const QString &file, Kind k, QCborMap *data, QString *e, QByteArray *sum)
{
    const QMutexLocker l(&lock()); if (e) e->clear(); const auto one = [&](const QString &p, QString *why) { QFile f(p); if (!f.exists()) return Missing; if (!f.open(QIODevice::ReadOnly)) { fail(why, f.errorString()); return Broken; } if (f.size() > k.most) { fail(why, tr("Die Datei ist zu groß.")); return Broken; } const QByteArray b = f.readAll(); if (f.error() != QFileDevice::NoError) { fail(why, f.errorString()); return Broken; } if (!unpack(b, k, data, why)) return Broken; if (sum) *sum = QCryptographicHash::hash(b, QCryptographicHash::Sha256); return Ok; };
    QString why; const State s = one(file, &why); if (s == Ok) return Ok;
    if (s == Missing) if (const auto i = waiting().constFind(QDir::cleanPath(file)); i != waiting().constEnd()) { *data = *i; if (sum) *sum = QCryptographicHash::hash(pack(k, *i), QCryptographicHash::Sha256); return Ok; }
    if (s == Broken) { QFile f(file); if (f.open(QIODevice::ReadOnly)) { f.close(); QFile::remove(beside(file, "defekt")); QFile::rename(file, beside(file, "defekt")); } if (e) *e = why; } // eine nur gesperrte Datei bleibt liegen
    if (one(last(file), nullptr) == Ok) { if (e && e->isEmpty()) *e = tr("Die Datei fehlt."); return Previous; } return s;
}
}
