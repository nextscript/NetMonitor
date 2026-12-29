#pragma once
#include "firewall.h"
#include "geofence.h"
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
/** Adressbereiche als Bedingungen eines Filters. Mehrere Bedingungen auf dasselbe Feld gelten als "oder". */
struct RangeSet {
    static constexpr size_t Most = 1500; std::vector<FWP_RANGE0> q; std::vector<FWP_BYTE_ARRAY16> b; std::vector<FWPM_FILTER_CONDITION0> c; RangeSet(const RangeSet &) = delete;
    RangeSet(const std::vector<fence::Range> &v, size_t from, bool six)
    {
        const size_t n = std::min(Most, v.size() - from); q.resize(n); b.resize(six ? n * 2 : 0); c.resize(n); const auto n4 = [](const auto &y) { return quint32(y[0]) << 24 | quint32(y[1]) << 16 | quint32(y[2]) << 8 | y[3]; };
        for (size_t i = 0; i < n; ++i) {
            const auto &x = v[from + i]; if (six) { memcpy(b[2 * i].byteArray16, x.a.data(), 16); memcpy(b[2 * i + 1].byteArray16, x.b.data(), 16); q[i].valueLow.type = q[i].valueHigh.type = FWP_BYTE_ARRAY16_TYPE; q[i].valueLow.byteArray16 = &b[2 * i]; q[i].valueHigh.byteArray16 = &b[2 * i + 1]; } else { q[i].valueLow.type = q[i].valueHigh.type = FWP_UINT32; q[i].valueLow.uint32 = n4(x.a); q[i].valueHigh.uint32 = n4(x.b); }
            c[i].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS; c[i].matchType = FWP_MATCH_RANGE; c[i].conditionValue.type = FWP_RANGE_TYPE; c[i].conditionValue.rangeValue = &q[i]; }
    }
};
inline GUID own(GUID g) { g.Data1 ^= gOwnLayer; return g; }
