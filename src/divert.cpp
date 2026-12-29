#include "divert.h"
#include <QDir>
#include <mutex>

namespace divert {
Api &api(const QString &dir)
{
    static Api a; static std::mutex lock; std::lock_guard g0(lock); if (a.m) return a; const QString f = QDir::toNativeSeparators(QDir(dir).absoluteFilePath("WinDivert.dll")); a.m = LoadLibraryExW(reinterpret_cast<LPCWSTR>(f.utf16()), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32); if (!a.m) { a.error = GetLastError(); return a; }
    const auto g = [&](auto &p, const char *n) { p = reinterpret_cast<std::remove_reference_t<decltype(p)>>(GetProcAddress(a.m, n)); }; g(a.open, "WinDivertOpen"); g(a.recv, "WinDivertRecvEx"); g(a.send, "WinDivertSendEx"); g(a.shutdown, "WinDivertShutdown"); g(a.close, "WinDivertClose"); g(a.param, "WinDivertSetParam"); g(a.compile, "WinDivertHelperCompileFilter"); g(a.eval, "WinDivertHelperEvalFilter"); g(a.sums, "WinDivertHelperCalcChecksums"); return a;
}
QString openError(DWORD c)
{
    return c == 5 ? QObject::tr("Der Netzwerkfilter braucht Adminrechte, oder ein Schutzprogramm blockiert ihn.") : c == 2 ? QObject::tr("Der Treiber WinDivert64.sys fehlt. Vielleicht hat ihn ein Schutzprogramm entfernt.") : c == 577 || c == 1275 ? QObject::tr("Windows lässt den Treiber nicht zu (Fehler %1).").arg(c) : c == 225 || c == 1235 ? QObject::tr("Der Virenschutz blockiert den Treiber.") : QObject::tr("Der Netzwerkfilter startet nicht (Fehler %1).").arg(c);
}
}
