#pragma once
#include <QString>
#ifndef NOMINMAX
#define NOMINMAX
#endif
#define WINDIVERTEXPORT extern
#include "../third_party/windivert/windivert.h"

/** Gemeinsamer Zugang zu WinDivert für Bandbreitensteuerung und Umleitung. */
namespace divert {
struct Api { decltype(&WinDivertOpen) open; decltype(&WinDivertRecvEx) recv; decltype(&WinDivertSendEx) send; decltype(&WinDivertShutdown) shutdown; decltype(&WinDivertClose) close; decltype(&WinDivertSetParam) param; decltype(&WinDivertHelperCompileFilter) compile; decltype(&WinDivertHelperEvalFilter) eval; decltype(&WinDivertHelperCalcChecksums) sums; HMODULE m = nullptr; DWORD error = 0;
    bool complete() const { return open && recv && send && shutdown && close && param && sums; } };
Api &api(const QString &dir);
QString openError(DWORD code);
}
// Nur Internetverkehr: Heimnetz, Rundrufe und der PC selbst bleiben unberührt und schnell.
#define DIVERT_NOT4(a) "(" a " < 10.0.0.0 or " a " > 10.255.255.255) and (" a " < 172.16.0.0 or " a " > 172.31.255.255) and (" a " < 192.168.0.0 or " a " > 192.168.255.255) and (" a " < 169.254.0.0 or " a " > 169.254.255.255) and (" a " < 127.0.0.0 or " a " > 127.255.255.255) and " a " < 224.0.0.0"
#define DIVERT_ONLY6(a) a " >= 2000:: and " a " <= 3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
