#include "updater.h"
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <sddl.h>
#include <shellapi.h>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QProcess>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QUuid>

QByteArray Updater::key() { return QByteArray::fromHex("19cb13b6d124c16004fa6c210c3c1018238a8411418bdedffe37062debc103327ca3cf0a417ca17d8a15e2dd873b336f5ac27d30234056306cec036608cabdc8"); } // X und Y; der private Teil liegt nur beim Herausgeber und im GitHub-Secret UPDATE_KEY
QString Updater::current() { return QStringLiteral(NM_VERSION); }
static std::vector<int> parts(const QString &v) { std::vector<int> r; for (const auto &p : v.split('.')) { bool ok; const int n = p.toInt(&ok); if (!ok || n < 0) return {}; r.push_back(n); } r.resize(std::max<size_t>(4, r.size())); return r; }
bool Updater::newer(const QString &a, const QString &b) { const auto x = parts(a), y = parts(b); return !x.empty() && !y.empty() && x > y; }

/** OpenSSL schreibt zwei ASN.1-Zahlen, Windows erwartet zweimal 32 Byte. */
static QByteArray raw(const QByteArray &d)
{
    const auto at = [&](qsizetype i) { return i < d.size() ? quint8(d[i]) : 0; }; if (at(0) != 0x30 || at(1) != d.size() - 2) return {}; QByteArray r; qsizetype p = 2;
    for (int i = 0; i < 2; ++i) { if (at(p) != 2) return {}; qsizetype n = at(p + 1); p += 2; if (!n || p + n > d.size()) return {}; QByteArray v = d.mid(p, n); p += n; while (v.size() > 1 && !v[0]) v.remove(0, 1); if (v.size() > 32) return {}; r += QByteArray(32 - v.size(), 0) + v; } return p == d.size() ? r : QByteArray();
}
bool Updater::verify(const QByteArray &data, const QByteArray &der, const QByteArray &pub)
{
    QByteArray sig = raw(der); if (sig.size() != 64 || pub.size() != 64) return false; BCRYPT_ALG_HANDLE a = nullptr; BCRYPT_KEY_HANDLE k = nullptr; if (BCryptOpenAlgorithmProvider(&a, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) < 0) return false;
    BCRYPT_ECCKEY_BLOB h{BCRYPT_ECDSA_PUBLIC_P256_MAGIC, 32}; QByteArray blob(reinterpret_cast<const char *>(&h), sizeof h); blob += pub; QByteArray hash = QCryptographicHash::hash(data, QCryptographicHash::Sha256);
    bool ok = BCryptImportKeyPair(a, nullptr, BCRYPT_ECCPUBLIC_BLOB, &k, reinterpret_cast<PUCHAR>(blob.data()), ULONG(blob.size()), 0) >= 0 && BCryptVerifySignature(k, nullptr, reinterpret_cast<PUCHAR>(hash.data()), ULONG(hash.size()), reinterpret_cast<PUCHAR>(sig.data()), ULONG(sig.size()), 0) >= 0;
    if (k) BCryptDestroyKey(k); BCryptCloseAlgorithmProvider(a, 0); return ok;
}
bool Updater::read(const QByteArray &m, const QByteArray &sig, const QString &tag, const QString &have, Offer *o, QString *e, const QByteArray &pub)
{
    const auto fail = [&](const QString &t) { *e = t; return false; }; if (!verify(m, sig, pub)) return fail(tr("Die Unterschrift des Updates stimmt nicht. Es wird nicht installiert."));
    const auto j = QJsonDocument::fromJson(m).object(); Offer x; x.version = j["version"].toString(); x.file = j["file"].toString(); x.size = qint64(j["size"].toDouble()); x.sha256 = QByteArray::fromHex(j["sha256"].toString().toLatin1());
    if (tag != "v" + x.version || j["product"].toString() != "NetMonitor" || x.file.isEmpty() || x.file.contains('/') || x.file.contains('\\') || x.size <= 0 || x.size > 1 << 30 || x.sha256.size() != 32) return fail(tr("Die Beschreibung des Updates passt nicht zum Release."));
    if (!newer(x.version, have)) return fail({}); *o = x; return true; // ältere Versionen nie anbieten, auch unterschriebene nicht
}

Updater::Updater(QObject *p) : QObject(p)
{
    m_net.setProxy(QNetworkProxy::NoProxy); m_timer.setSingleShot(true); connect(&m_timer, &QTimer::timeout, this, [this] { if (!m_ready && !m_busy) tidy(); m_timer.start(23 * 3600000 + QRandomGenerator::global()->bounded(2 * 3600000)); /* nicht alle zur gleichen Zeit */ check(false); });
    run = [](const QString &f) { return QProcess::startDetached(f, {"/S", "/UPDATE"}); }; m_quiet.setInterval(30000); connect(&m_quiet, &QTimer::timeout, this, &Updater::beat);
}
void Updater::setAuto(bool on) { m_auto = on; if (on) m_timer.start(60000 + QRandomGenerator::global()->bounded(60000)); else m_timer.stop(); } // die erste Minute gehört dem Start
void Updater::say(const QString &t, bool busy) { if (!busy && m_auto && m_busy && !m_ready && m_timer.remainingTime() > 3600000 && !t.contains(current())) m_timer.start(3600000); /* misslungen: in einer Stunde noch einmal */ m_state = t; m_busy = busy; emit changed(); }
static QNetworkRequest request(const QUrl &u) { QNetworkRequest q(u); q.setAttribute(QNetworkRequest::Http2AllowedAttribute, false); q.setHeader(QNetworkRequest::UserAgentHeader, "NetMonitor"); q.setTransferTimeout(30000); q.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::NoLessSafeRedirectPolicy); q.setAttribute(QNetworkRequest::CookieSaveControlAttribute, QNetworkRequest::Manual); return q; }
static int status(QNetworkReply *r) { return r->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt(); }
static bool worthRetry(int code) { return !code || code == 200 || code == 206 || code == 403 || code == 408 || code == 429 || code >= 500; } // abgerissen, überlastet oder begrenzt
int Updater::pause(int tries, const QByteArray &after) const { bool ok; const int s = after.toInt(&ok); return ok && s > 0 ? std::min(s, 120) * 1000 : wait << std::min(tries, 5); }
void Updater::get(const QUrl &u, qint64 limit, std::function<void(int, const QByteArray &, const QString &)> done, int tries)
{
    auto *r = m_net.get(request(u)); connect(r, &QNetworkReply::readyRead, r, [r, limit] { if (r->bytesAvailable() > limit) r->abort(); });
    connect(r, &QNetworkReply::finished, this, [=, this] { r->deleteLater(); const int code = status(r); if (r->error() && worthRetry(code) && tries < 3) { QTimer::singleShot(pause(tries, r->rawHeader("Retry-After")), this, [=, this] { get(u, limit, done, tries + 1); }); return; } done(code, r->error() ? QByteArray() : r->readAll(), r->error() ? r->errorString() : QString()); });
}
void Updater::check(bool asked)
{
    if (m_busy || m_ready) return; m_asked = asked; m_now = false; say(tr("Suche nach Updates …"), true); const auto stop = [this](const QString &t) { say(t, false); if (m_asked) emit failed(t); };
    get(QUrl(base + "/latest/download/update.json"), 65536, [this, stop](int code, const QByteArray &man, const QString &err) {
        if (code == 404) return say(tr("NetMonitor %1 ist aktuell.").arg(current()), false); // Release ohne Update-Beschreibung
        if (!err.isEmpty()) return stop(tr("Updates lassen sich gerade nicht abfragen: %1").arg(err)); const QString v = QJsonDocument::fromJson(man).object()["version"].toString(); static const QRegularExpression num("^\\d+(\\.\\d+){1,3}$");
        if (!num.match(v).hasMatch()) return stop(tr("Die Beschreibung des Updates passt nicht zum Release.")); if (!newer(v, current())) return say(tr("NetMonitor %1 ist aktuell.").arg(current()), false);
        const QString at = base + "/download/v" + v + '/'; get(QUrl(at + "update.json.sig"), 4096, [=, this](int, const QByteArray &sig, const QString &e2) { // feste Version, falls inzwischen eine neuere erscheint
            if (!e2.isEmpty()) return stop(tr("Updates lassen sich gerade nicht abfragen: %1").arg(e2)); Offer x; QString e; if (!read(man, sig, "v" + v, current(), &x, &e, publicKey)) return stop(e); x.url = QUrl(at + QString::fromLatin1(QUrl::toPercentEncoding(x.file))); m_offer = x; say(tr("Version %1 ist verfügbar.").arg(x.version), false); emit found(); if (m_auto) load(); }); });
}
/** Ordner, in den nur Administratoren schreiben dürfen. Sonst könnte ein anderes Programm die geprüfte Datei vor dem Start austauschen. */
static QString safeFolder()
{
    const QString name = "NetMonitor-Update-" + QUuid::createUuid().toString(QUuid::WithoutBraces), at = QDir(qEnvironmentVariable("SystemRoot") + "/Temp").filePath(name); BOOL admin = FALSE; { PSID g = nullptr; if (ConvertStringSidToSidW(L"S-1-5-32-544", &g)) { CheckTokenMembership(nullptr, g, &admin); LocalFree(g); } }
    if (!admin) { const QString p = QDir::tempPath() + '/' + name; return QDir().mkpath(p) ? p : QString(); } // Entwicklung ohne Adminrechte
    SECURITY_ATTRIBUTES s{sizeof s, nullptr, FALSE}; if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)", SDDL_REVISION_1, &s.lpSecurityDescriptor, nullptr)) return {}; const bool ok = CreateDirectoryW(reinterpret_cast<const wchar_t *>(QDir::toNativeSeparators(at).utf16()), &s); LocalFree(s.lpSecurityDescriptor); return ok ? at : QString();
}
struct Updater::Load { QFile file; QString dir; int tries = 0; qint64 before = 0; };
void Updater::install() { m_now = true; if (m_ready) launch(); else load(); }
void Updater::load()
{
    if (m_busy || m_ready || m_offer.url.isEmpty()) return; auto l = std::make_shared<Load>(); l->dir = safeFolder(); if (l->dir.isEmpty()) { say(tr("Der Ordner für das Update ließ sich nicht anlegen."), false); emit failed(m_state); return; }
    m_file = l->dir + "/NetMonitor-Setup.exe"; l->file.setFileName(m_file); if (!l->file.open(QIODevice::ReadWrite | QIODevice::NewOnly)) { const QString e = l->file.errorString(); QDir(l->dir).removeRecursively(); say(e, false); emit failed(e); return; } say(tr("Version %1 wird geladen …").arg(m_offer.version), true); fetch(l);
}
void Updater::fetch(std::shared_ptr<Load> l) // setzt nach einem Abbruch dort fort, wo es aufgehört hat
{
    const auto stop = [this, l](const QString &t) { l->file.close(); QDir(l->dir).removeRecursively(); say(t, false); emit failed(t); }; auto q = request(m_offer.url); l->before = l->file.size(); if (l->before) q.setRawHeader("Range", "bytes=" + QByteArray::number(l->before) + "-"); auto *r = m_net.get(q); r->setReadBufferSize(4 << 20);
    connect(r, &QNetworkReply::metaDataChanged, this, [r, l] { const int c = status(r); if (c == 200 && l->before) { l->file.resize(0); l->before = 0; } l->file.seek(l->file.size()); }); // Server kann nicht fortsetzen: von vorn
    const auto pull = [this, r, l] { const int c = status(r); if (c != 200 && c != 206) return; const QByteArray d = r->readAll(); if (l->file.size() + d.size() > m_offer.size || l->file.write(d) != d.size()) { r->abort(); return; } emit progress(int(l->file.size() * 100 / m_offer.size)); }; connect(r, &QNetworkReply::readyRead, this, pull);
    connect(r, &QNetworkReply::finished, this, [=, this] {
        r->deleteLater(); if (!r->error()) pull(); l->file.flush(); if (l->file.error() != QFileDevice::NoError) return stop(l->file.errorString()); const bool whole = l->file.size() == m_offer.size; if (l->file.size() > l->before) l->tries = 0; // es ging voran
        if (!whole && worthRetry(status(r)) && l->tries < 6) { QTimer::singleShot(pause(l->tries++, r->rawHeader("Retry-After")), this, [=, this] { fetch(l); }); return; } if (!whole) return stop(tr("Das Laden ist fehlgeschlagen: %1").arg(r->errorString()));
        QCryptographicHash h(QCryptographicHash::Sha256); l->file.seek(0); if (!h.addData(&l->file) || h.result() != m_offer.sha256) return stop(tr("Die geladene Datei ist beschädigt oder verändert. Sie wurde gelöscht.")); l->file.close(); m_ready = true; say(tr("Version %1 ist bereit und wird installiert, sobald es nicht stört.").arg(m_offer.version), false); emit loaded(); if (m_now) launch(); else m_quiet.start(); });
}
void Updater::tidy()
{
    static const QRegularExpression own("^NetMonitor-Update-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$"); for (const QString &at : {qEnvironmentVariable("SystemRoot") + "/Temp", QDir::tempPath()}) for (const auto &n : QDir(at).entryList({"NetMonitor-Update-*"}, QDir::Dirs | QDir::NoDotAndDotDot | QDir::NoSymLinks)) if (own.match(n).hasMatch()) { QFile::remove(at + '/' + n + "/NetMonitor-Setup.exe"); QDir(at).rmdir(n); } // nur die eigene Datei
}
bool Updater::userAway(int seconds)
{
    LASTINPUTINFO i{sizeof i, 0}; if (!GetLastInputInfo(&i) || GetTickCount() - i.dwTime < DWORD(seconds) * 1000) return false; QUERY_USER_NOTIFICATION_STATE q; return FAILED(SHQueryUserNotificationState(&q)) || (q != QUNS_BUSY && q != QUNS_RUNNING_D3D_FULL_SCREEN && q != QUNS_PRESENTATION_MODE);
}
void Updater::launch()
{
    // Offen halten, ohne anderen das Schreiben zu erlauben, und genau diese Datei noch einmal prüfen
    const HANDLE h = CreateFileW(reinterpret_cast<const wchar_t *>(QDir::toNativeSeparators(m_file).utf16()), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr); QCryptographicHash s(QCryptographicHash::Sha256); if (h != INVALID_HANDLE_VALUE) { QByteArray b(1 << 20, 0); DWORD n = 0; while (ReadFile(h, b.data(), DWORD(b.size()), &n, nullptr) && n) s.addData(QByteArrayView(b.constData(), n)); }
    m_ready = false; m_quiet.stop(); const bool ok = h != INVALID_HANDLE_VALUE && s.result() == m_offer.sha256 && run(m_file); if (h != INVALID_HANDLE_VALUE) CloseHandle(h); if (!ok) { QDir(QFileInfo(m_file).path()).removeRecursively(); say(tr("Der Installer ließ sich nicht starten."), false); emit failed(m_state); return; } say(tr("Version %1 wird installiert …").arg(m_offer.version), true); emit installing();
}
