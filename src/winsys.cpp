#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <windows.h>
#include <windns.h>
#include <wininet.h>
#include <wincrypt.h>
#include "winsys.h"
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QLocale>
#include <QProcess>
#include <QTemporaryDir>

namespace winsys {
namespace {
struct Handle { HANDLE h; ~Handle() { if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h); } operator HANDLE() const { return h; } };
const wchar_t *w(const QString &s) { return reinterpret_cast<const wchar_t *>(s.utf16()); }
Ip ip4(DWORD v) { return Ip::v4(reinterpret_cast<const quint8 *>(&v)); }
quint16 port(DWORD p) { return ntohs(u_short(p)); }

template <class T, class F> void table(F call, auto each)
{
    static thread_local std::vector<char> buf(65536);
    DWORD size = DWORD(buf.size()), r;
    while ((r = call(buf.data(), &size)) == ERROR_INSUFFICIENT_BUFFER) { buf.resize(size + 4096); size = DWORD(buf.size()); }
    if (r != NO_ERROR) return;
    const auto *t = reinterpret_cast<const T *>(buf.data());
    for (DWORD i = 0; i < t->dwNumEntries; ++i) each(t->table[i]);
}

QHash<quint32, QString> services()
{
    QHash<quint32, QString> m;
    const SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) return m;
    DWORD need = 0, n = 0, resume = 0;
    EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, nullptr, 0, &need, &n, &resume, nullptr);
    std::vector<BYTE> buf(need + 8192); resume = 0;
    if (EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, buf.data(), DWORD(buf.size()), &need, &n, &resume, nullptr)) {
        const auto *s = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW *>(buf.data());
        for (DWORD i = 0; i < n; ++i) { QString &e = m[s[i].ServiceStatusProcess.dwProcessId]; e += (e.isEmpty() ? "" : ", ") + QString::fromWCharArray(s[i].lpServiceName); }
    }
    CloseServiceHandle(scm);
    return m;
}
QHash<quint32, ProcInfo> g_procs;
}

std::vector<ConnRow> connections()
{
    std::vector<ConnRow> r;
    table<MIB_TCPTABLE_OWNER_PID>([](void *b, DWORD *s) { return GetExtendedTcpTable(b, s, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0); }, [&](const auto &e) {
        r.push_back({6, ip4(e.dwLocalAddr), port(e.dwLocalPort), ip4(e.dwRemoteAddr), port(e.dwRemotePort), e.dwOwningPid, e.dwState == MIB_TCP_STATE_LISTEN, int(e.dwState)}); });
    table<MIB_TCP6TABLE_OWNER_PID>([](void *b, DWORD *s) { return GetExtendedTcpTable(b, s, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0); }, [&](const auto &e) {
        r.push_back({6, Ip::v6From(e.ucLocalAddr), port(e.dwLocalPort), Ip::v6From(e.ucRemoteAddr), port(e.dwRemotePort), e.dwOwningPid, e.dwState == MIB_TCP_STATE_LISTEN, int(e.dwState)}); });
    table<MIB_UDPTABLE_OWNER_PID>([](void *b, DWORD *s) { return GetExtendedUdpTable(b, s, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0); }, [&](const auto &e) {
        r.push_back({17, ip4(e.dwLocalAddr), port(e.dwLocalPort), {}, 0, e.dwOwningPid, false}); });
    table<MIB_UDP6TABLE_OWNER_PID>([](void *b, DWORD *s) { return GetExtendedUdpTable(b, s, FALSE, AF_INET6, UDP_TABLE_OWNER_PID, 0); }, [&](const auto &e) {
        r.push_back({17, Ip::v6From(e.ucLocalAddr), port(e.dwLocalPort), {}, 0, e.dwOwningPid, false}); });
    return r;
}

ProcInfo process(quint32 pid)
{
    if (auto it = g_procs.constFind(pid); it != g_procs.constEnd()) return *it;
    ProcInfo p; p.pid = pid;
    if (pid == 4) p.exe = QStringLiteral("System");
    else {
        const Handle h{OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)};
        wchar_t buf[2048]; DWORD n = 2048;
        if (h && QueryFullProcessImageNameW(h, 0, buf, &n)) { p.path = QString::fromWCharArray(buf, n); p.exe = QFileInfo(QDir::fromNativeSeparators(p.path)).fileName(); }
        if (p.exe.compare("svchost.exe", Qt::CaseInsensitive) == 0) p.service = services().value(pid);
    }
    if (!p.exe.isEmpty()) g_procs[pid] = p;
    return p;
}
void forgetProcesses() { g_procs.clear(); }

FileDetails fileDetails(const QString &path)
{
    FileDetails d; DWORD z = 0; const DWORD n = GetFileVersionInfoSizeW(w(path), &z);
    std::vector<BYTE> b(n); if (!n || !GetFileVersionInfoW(w(path), 0, n, b.data())) return d;
    struct { WORD lang, cp; } *t = nullptr; UINT len = 0;
    if (!VerQueryValueW(b.data(), L"\\VarFileInfo\\Translation", reinterpret_cast<void **>(&t), &len) || len < 4) return d;
    const auto get = [&](const char *key) { wchar_t *v = nullptr; UINT l = 0; const QString q = QString::asprintf("\\StringFileInfo\\%04x%04x\\%s", t->lang, t->cp, key); return VerQueryValueW(b.data(), w(q), reinterpret_cast<void **>(&v), &l) && l ? QString::fromWCharArray(v).trimmed() : QString(); };
    d.description = get("FileDescription"); d.company = get("CompanyName"); return d;
}
QString startTime(quint32 pid)
{
    const Handle h{OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)}; FILETIME c, e, k, u;
    if (!h || !GetProcessTimes(h, &c, &e, &k, &u)) return {};
    const qint64 ms = (qint64(c.dwHighDateTime) << 32 | c.dwLowDateTime) / 10000 - 11644473600000LL;
    return QLocale().toString(QDateTime::fromMSecsSinceEpoch(ms), QLocale::ShortFormat);
}

static HMODULE dnsapi() { static const HMODULE m = LoadLibraryExW(L"dnsapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32); return m; }
QSet<QString> hostsNames(const QByteArray &file)
{
    QSet<QString> r; for (QByteArray l : file.split('\n')) {
        if (const auto c = l.indexOf('#'); c >= 0) l.truncate(c); const auto p = l.simplified().split(' '); if (p.size() < 2) continue; const Ip ip = Ip::parse(QString::fromLatin1(p[0]).section('%', 0, 0)); if (ip.isNull() && p[0] != "0.0.0.0" && p[0] != "::") continue; for (int i = 1; i < p.size(); ++i) r.insert(QString::fromUtf8(p[i]).toLower());
        QString back; if (p[0].contains(':')) { for (int i = 15; i >= 0; --i) back += QString("%1.%2.").arg(ip.b[size_t(i)] & 15, 0, 16).arg(ip.b[size_t(i)] >> 4, 0, 16); back += "ip6.arpa"; } else { for (int i = 3; i >= 0; --i) back += QString::number(ip.b[size_t(i)]) + '.'; back += "in-addr.arpa"; } r.insert(back); }
    return r;
}
std::vector<DnsEntry> dnsTable()
{
    QSet<QString> own; for (const char *n : {"hosts", "hosts.ics"}) if (QFile file(qEnvironmentVariable("SystemRoot") + "\\System32\\drivers\\etc\\" + n); file.open(QIODevice::ReadOnly)) own += hostsNames(file.readAll()); /* hosts.ics schreibt die Internetfreigabe von Windows */ const auto fixed = [&](const QString &name, const QString &type) { return (type == "A" || type == "AAAA" || type == "PTR") && own.contains((name.endsWith('.') ? name.chopped(1) : name).toLower()); };
    struct Entry { Entry *next; PWSTR name; WORD type, len; ULONG flags; }; std::vector<DnsEntry> r; const auto get = reinterpret_cast<BOOL(WINAPI *)(Entry **)>(reinterpret_cast<void *>(GetProcAddress(dnsapi(), "DnsGetCacheDataTable"))); Entry *list = nullptr; if (!get || !get(&list)) return r;
    static const QHash<int, QString> types{{1, "A"}, {2, "NS"}, {5, "CNAME"}, {6, "SOA"}, {12, "PTR"}, {15, "MX"}, {16, "TXT"}, {28, "AAAA"}, {33, "SRV"}, {64, "SVCB"}, {65, "HTTPS"}}; const auto kind = [](int t) { return types.value(t, QString::number(t)); }; QSet<QString> seen;
    for (Entry *e = list; e;) {
        if (e->name) { const QString name = QString::fromWCharArray(e->name); PDNS_RECORD rec = nullptr; const DNS_STATUS st = DnsQuery_W(e->name, e->type, DNS_QUERY_NO_WIRE_QUERY, nullptr, &rec, nullptr); bool any = false;
            if (!st) for (auto *q = rec; q; q = q->pNext) { DnsEntry d{QString::fromWCharArray(q->pName), kind(q->wType), {}, qint64(q->dwTtl)}; if (q->wType == DNS_TYPE_A) d.data = ip4(q->Data.A.IpAddress).str(); else if (q->wType == DNS_TYPE_AAAA) d.data = Ip::v6From(reinterpret_cast<const quint8 *>(&q->Data.AAAA.Ip6Address)).str(); else if (q->wType == DNS_TYPE_CNAME || q->wType == DNS_TYPE_PTR || q->wType == DNS_TYPE_NS) d.data = QString::fromWCharArray(q->Data.CNAME.pNameHost); else if (q->wType == DNS_TYPE_SRV) d.data = QString("%1:%2").arg(QString::fromWCharArray(q->Data.SRV.pNameTarget)).arg(q->Data.SRV.wPort); else if (q->wType == DNS_TYPE_MX) d.data = QString::fromWCharArray(q->Data.MX.pNameExchange); else if (q->wType == DNS_TYPE_TEXT) { QStringList t; for (DWORD i = 0; i < q->Data.TXT.dwStringCount; ++i) t << QString::fromWCharArray(q->Data.TXT.pStringArray[i]); d.data = t.join(' '); }
                any = true; const QString key = d.name.toLower() + '|' + d.type + '|' + d.data; if (!seen.contains(key)) { seen.insert(key); r.push_back(d); } }
            if (!any && (st == DNS_INFO_NO_RECORDS || st == DNS_ERROR_RCODE_NAME_ERROR)) if (const QString key = name.toLower() + '|' + kind(e->type); !seen.contains(key)) { seen.insert(key); r.push_back({name, kind(e->type), {}, st == DNS_INFO_NO_RECORDS ? -1 : -2}); } // gemerkter Fehlschlag
            if (rec) DnsRecordListFree(rec, DnsFreeRecordList); }
        Entry *n = e->next; if (e->name) DnsFree(e->name, DnsFreeFlat); DnsFree(e, DnsFreeFlat); e = n; }
    for (auto &d : r) d.hosts = fixed(d.name, d.type); return r;
}
bool flushDns(const QString &name)
{
    if (name.isEmpty()) { const auto f = reinterpret_cast<BOOL(WINAPI *)()>(reinterpret_cast<void *>(GetProcAddress(dnsapi(), "DnsFlushResolverCache"))); return f && f(); }
    const auto f = reinterpret_cast<BOOL(WINAPI *)(PCWSTR)>(reinterpret_cast<void *>(GetProcAddress(dnsapi(), "DnsFlushResolverCacheEntry_W"))); return f && f(reinterpret_cast<const wchar_t *>(name.utf16()));
}
std::vector<std::pair<Ip, QString>> dnsCache()
{
    // DnsGetCacheDataTable ist nicht dokumentiert; fehlt sie, gibt es eben keine Vorbelegung.
    struct Entry { Entry *next; PWSTR name; WORD type, len; ULONG flags; };
    std::vector<std::pair<Ip, QString>> r;
    const auto get = reinterpret_cast<BOOL(WINAPI *)(Entry **)>(GetProcAddress(LoadLibraryExW(L"dnsapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32), "DnsGetCacheDataTable"));
    Entry *list = nullptr; if (!get || !get(&list)) return r;
    for (Entry *e = list; e;) {
        if (e->name && (e->type == DNS_TYPE_A || e->type == DNS_TYPE_AAAA)) {
            PDNS_RECORD rec = nullptr;
            if (DnsQuery_W(e->name, e->type, DNS_QUERY_NO_WIRE_QUERY, nullptr, &rec, nullptr) == 0) {
                for (auto *q = rec; q; q = q->pNext) {
                    if (q->wType == DNS_TYPE_A) r.emplace_back(ip4(q->Data.A.IpAddress), QString::fromWCharArray(e->name).toLower());
                    if (q->wType == DNS_TYPE_AAAA) r.emplace_back(Ip::v6From(reinterpret_cast<const quint8 *>(&q->Data.AAAA.Ip6Address)), QString::fromWCharArray(e->name).toLower());
                }
                DnsRecordListFree(rec, DnsFreeRecordList);
            }
        }
        Entry *n = e->next; if (e->name) DnsFree(e->name, DnsFreeFlat); DnsFree(e, DnsFreeFlat); e = n;
    }
    return r;
}

QHash<int, Counters> interfaceCounters()
{
    QHash<int, Counters> r; MIB_IF_TABLE2 *t = nullptr; if (GetIfTable2(&t) != NO_ERROR) return r;
    for (ULONG i = 0; i < t->NumEntries; ++i) { const auto &e = t->Table[i]; if (!e.InterfaceAndOperStatusFlags.FilterInterface) r[int(e.InterfaceIndex)] = {e.InOctets, e.OutOctets, e.OperStatus == IfOperStatusUp}; }
    FreeMibTable(t); return r;
}
bool fileAbsent(const QString &p) { if (GetFileAttributesW(w(p)) != INVALID_FILE_ATTRIBUTES) return false; const DWORD e = GetLastError(); return e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND || e == ERROR_NOT_READY || e == ERROR_BAD_NETPATH || e == ERROR_BAD_NET_NAME; }
bool fileGone(const QString &path)
{
    const QString p = QDir::toNativeSeparators(path); if (p.size() < 4 || !p[0].isLetter() || p[1] != ':' || p[2] != '\\') return false; const QString root = p.left(3); // USB-Sticks und Netzlaufwerke können wiederkommen
    if (GetDriveTypeW(w(root)) != DRIVE_FIXED || GetFileAttributesW(w(root)) == INVALID_FILE_ATTRIBUTES || GetFileAttributesW(w(p)) != INVALID_FILE_ATTRIBUTES) return false; const DWORD e = GetLastError(); return e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND;
}
bool driverRunning(const QString &n)
{
    const SC_HANDLE m = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT); if (!m) return false; const SC_HANDLE s = OpenServiceW(m, reinterpret_cast<LPCWSTR>(n.utf16()), SERVICE_QUERY_STATUS); SERVICE_STATUS st{}; const bool r = s && QueryServiceStatus(s, &st) && st.dwCurrentState == SERVICE_RUNNING; if (s) CloseServiceHandle(s); CloseServiceHandle(m); return r;
}
bool isAdmin()
{
    Handle t{nullptr}; TOKEN_ELEVATION e{}; DWORD n = 0;
    return OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t.h) && GetTokenInformation(t, TokenElevation, &e, sizeof e, &n) && e.TokenIsElevated;
}

QString protect(const QString &s)
{
    if (s.isEmpty()) return {};
    QByteArray u = s.toUtf8(); DATA_BLOB in{DWORD(u.size()), reinterpret_cast<BYTE *>(u.data())}, out{};
    if (!CryptProtectData(&in, L"NetMonitor", nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) return {};
    const QString r = QString::fromLatin1(QByteArray(reinterpret_cast<char *>(out.pbData), out.cbData).toBase64()); LocalFree(out.pbData); return r;
}
QString unprotect(const QString &s)
{
    if (s.isEmpty()) return {};
    QByteArray b = QByteArray::fromBase64(s.toLatin1()); DATA_BLOB in{DWORD(b.size()), reinterpret_cast<BYTE *>(b.data())}, out{};
    if (!CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) return {};
    const QString r = QString::fromUtf8(reinterpret_cast<char *>(out.pbData), out.cbData); LocalFree(out.pbData); return r;
}

QJsonObject systemProxy()
{
    INTERNET_PER_CONN_OPTIONW o[4]{}; o[0].dwOption = INTERNET_PER_CONN_FLAGS; o[1].dwOption = INTERNET_PER_CONN_PROXY_SERVER; o[2].dwOption = INTERNET_PER_CONN_PROXY_BYPASS; o[3].dwOption = INTERNET_PER_CONN_AUTOCONFIG_URL;
    INTERNET_PER_CONN_OPTION_LISTW l{sizeof l, nullptr, 4, 0, o}; DWORD n = sizeof l;
    if (!InternetQueryOptionW(nullptr, INTERNET_OPTION_PER_CONNECTION_OPTION, &l, &n)) return {};
    const auto take = [](LPWSTR s) { const QString q = s ? QString::fromWCharArray(s) : QString(); if (s) GlobalFree(s); return q; };
    return {{"flags", int(o[0].Value.dwValue)}, {"server", take(o[1].Value.pszValue)}, {"bypass", take(o[2].Value.pszValue)}, {"pac", take(o[3].Value.pszValue)}};
}
bool setSystemProxy(const QJsonObject &j)
{
    if (!j.contains("flags")) return false;
    std::wstring s[3] = {j["server"].toString().toStdWString(), j["bypass"].toString().toStdWString(), j["pac"].toString().toStdWString()};
    INTERNET_PER_CONN_OPTIONW o[4]{}; o[0].dwOption = INTERNET_PER_CONN_FLAGS; o[0].Value.dwValue = DWORD(j["flags"].toInt());
    const DWORD ids[] = {INTERNET_PER_CONN_PROXY_SERVER, INTERNET_PER_CONN_PROXY_BYPASS, INTERNET_PER_CONN_AUTOCONFIG_URL};
    for (int i = 0; i < 3; ++i) { o[i + 1].dwOption = ids[i]; o[i + 1].Value.pszValue = s[i].data(); }
    INTERNET_PER_CONN_OPTION_LISTW l{sizeof l, nullptr, 4, 0, o};
    const bool ok = InternetSetOptionW(nullptr, INTERNET_OPTION_PER_CONNECTION_OPTION, &l, sizeof l);
    InternetSetOptionW(nullptr, INTERNET_OPTION_SETTINGS_CHANGED, nullptr, 0); InternetSetOptionW(nullptr, INTERNET_OPTION_REFRESH, nullptr, 0);
    return ok;
}
bool usePac(const QString &url)
{
    QJsonObject o = systemProxy(); o["flags"] = int(PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL); o["pac"] = url; return setSystemProxy(o);
}

// Programme mit Adminrechten startet Windows nicht aus dem normalen Autostart, daher die Aufgabenplanung.
static int schtasks(const QStringList &a, QString *err = nullptr)
{
    QProcess p; p.setProcessChannelMode(QProcess::MergedChannels);
    p.start(QString::fromWCharArray(_wgetenv(L"SystemRoot")) + "\\System32\\schtasks.exe", a);
    if (!p.waitForFinished(10000)) { if (err) *err = p.errorString(); return -1; }
    if (err) *err = QString::fromLocal8Bit(p.readAll()).trimmed();
    return p.exitCode();
}
bool autostart() { return schtasks({"/query", "/tn", "NetMonitor"}) == 0; }
QString taskXml(const QString &user, const QString &exe)
{
    return QStringLiteral(R"(<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<Triggers><LogonTrigger><Enabled>true</Enabled><UserId>%1</UserId></LogonTrigger></Triggers>
<Principals><Principal id="Author"><UserId>%1</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>5</Priority></Settings>
<Actions Context="Author"><Exec><Command>%2</Command><Arguments>--autostart</Arguments></Exec></Actions></Task>)").arg(user.toHtmlEscaped(), QDir::toNativeSeparators(exe).toHtmlEscaped());
}
bool setAutostart(bool on, QString *error)
{
    if (!on) return schtasks({"/delete", "/tn", "NetMonitor", "/f"}, error) == 0;
    // QTemporaryFile hielte die Datei offen, dann kann schtasks sie nicht lesen.
    QTemporaryDir dir; QFile f(dir.filePath("task.xml")); if (!f.open(QIODevice::WriteOnly)) { if (error) *error = f.errorString(); return false; }
    const QString xml = QChar(0xFEFF) + taskXml(qEnvironmentVariable("USERDOMAIN") + '\\' + qEnvironmentVariable("USERNAME"), QCoreApplication::applicationFilePath());
    f.write(reinterpret_cast<const char *>(xml.utf16()), xml.size() * 2); f.close();
    return schtasks({"/create", "/tn", "NetMonitor", "/xml", QDir::toNativeSeparators(f.fileName()), "/f"}, error) == 0;
}
}
