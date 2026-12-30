#define NOMINMAX
#include <windows.h>
#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>
#include "twin.h"
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>

namespace twin {
QJsonObject Id::json() const { return {{"name", name}, {"signer", signer}, {"sha", QString::fromLatin1(sha.toHex())}, {"size", double(size)}, {"time", double(time)}, {"out", out}, {"in", in}}; }
Id Id::from(const QJsonObject &o) { return {o["name"].toString(), o["signer"].toString(), QByteArray::fromHex(o["sha"].toString().toLatin1()), qint64(o["size"].toDouble(-1)), qint64(o["time"].toDouble()), o["out"].toBool(), o["in"].toBool()}; }

QString signer(const QString &path)
{
    const std::wstring file = QDir::toNativeSeparators(path).toStdWString(); WINTRUST_FILE_INFO f{}; f.cbStruct = sizeof f; f.pcwszFilePath = file.c_str();
    WINTRUST_DATA d{}; d.cbStruct = sizeof d; d.dwUIChoice = WTD_UI_NONE; d.fdwRevocationChecks = WTD_REVOKE_NONE; d.dwUnionChoice = WTD_CHOICE_FILE; d.pFile = &f; d.dwStateAction = WTD_STATEACTION_VERIFY; d.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE; // fragt nichts im Internet
    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2; const HWND none = static_cast<HWND>(INVALID_HANDLE_VALUE); QString r;
    if (WinVerifyTrust(none, &policy, &d) == ERROR_SUCCESS)
        if (auto *p = WTHelperProvDataFromStateData(d.hWVTStateData)) if (auto *s = WTHelperGetProvSignerFromChain(p, 0, FALSE, 0)) if (auto *c = WTHelperGetProvCertFromChain(s, 0); c && c->pCert) {
            wchar_t t[1024]; if (CertNameToStrW(X509_ASN_ENCODING, &c->pCert->pCertInfo->Subject, CERT_X500_NAME_STR, t, 1024) > 1) r = QString::fromWCharArray(t);
        }
    d.dwStateAction = WTD_STATEACTION_CLOSE; WinVerifyTrust(none, &policy, &d); return r;
}
Id glance(const QString &path) { const QFileInfo i(path); if (!i.isFile()) return {}; Id r; r.name = i.fileName().toLower(); r.size = i.size(); r.time = i.lastModified().toMSecsSinceEpoch(); return r; }
Id read(const QString &path)
{
    Id r = glance(path); QFile f(path); if (r.size <= 0 || !f.open(QIODevice::ReadOnly)) return r; QCryptographicHash h(QCryptographicHash::Sha256); if (!h.addData(&f)) return r;
    r.sha = h.result(); r.signer = signer(path); return r;
}
bool same(const Id &a, const Id &b) { return (!a.sha.isEmpty() && a.sha == b.sha) || (!a.signer.isEmpty() && a.signer == b.signer && !a.name.isEmpty() && a.name == b.name); }
bool likely(const Id &a, const Id &b) { return (a.size > 0 && a.size == b.size) || (!a.name.isEmpty() && a.name == b.name); }
}
