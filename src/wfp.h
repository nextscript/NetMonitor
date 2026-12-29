#pragma once
#include "firewall.h"
#include <QString>
#include <fwpmu.h>

/** Kennung eines Programms für WFP; "System" steht für den Windows-Kern. */
struct AppId {
    FWP_BYTE_BLOB *blob = nullptr; FWP_BYTE_BLOB own{}; bool alloc = false;
    explicit AppId(const QString &path)
    {
        if (path.compare("system", Qt::CaseInsensitive) == 0) { static wchar_t s[] = L"System"; own = {sizeof s, reinterpret_cast<UINT8 *>(s)}; blob = &own; }
        else alloc = FwpmGetAppIdFromFileName0(reinterpret_cast<const wchar_t *>(path.utf16()), &blob) == 0;
    }
    AppId(const AppId &) = delete;
    ~AppId() { if (alloc) FwpmFreeMemory0(reinterpret_cast<void **>(&blob)); }
    FWPM_FILTER_CONDITION0 condition() const { FWPM_FILTER_CONDITION0 x{}; x.fieldKey = FWPM_CONDITION_ALE_APP_ID; x.matchType = FWP_MATCH_EQUAL; x.conditionValue.type = FWP_BYTE_BLOB_TYPE; x.conditionValue.byteBlob = blob; return x; }
};
inline GUID own(GUID g) { g.Data1 ^= gOwnLayer; return g; }
