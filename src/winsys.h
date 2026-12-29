#pragma once
#include "flows.h"
#include <QJsonObject>

/** Dünne Schicht über die Windows-API. */
namespace winsys {
std::vector<ConnRow> connections();
ProcInfo process(quint32 pid);               // mit kleinem Zwischenspeicher
void forgetProcesses();                      // PIDs werden wiederverwendet
struct FileDetails { QString description, company; };
FileDetails fileDetails(const QString &path);
QString startTime(quint32 pid);
std::vector<std::pair<Ip, QString>> dnsCache(); // bereits von Windows aufgelöste Namen
struct DnsEntry { QString name, type, data; qint64 ttl = -1; }; // ttl -1: zu dieser Art gibt es keinen Eintrag, -2: den Namen gibt es nicht
std::vector<DnsEntry> dnsTable(); bool flushDns(const QString &name = {}); // leer: alles
bool isAdmin();
bool driverRunning(const QString &name);
struct Counters { quint64 in = 0, out = 0; bool up = false; };
QHash<int, Counters> interfaceCounters();

QString protect(const QString &s);           // Passwörter: an das Windows-Konto gebunden (DPAPI)
QString unprotect(const QString &s);

QJsonObject systemProxy();
bool setSystemProxy(const QJsonObject &o);
bool usePac(const QString &url);

bool autostart();
bool setAutostart(bool on, QString *error);
QString taskXml(const QString &user, const QString &exe);
}
