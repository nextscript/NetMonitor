#include "modes.h"
#include <QDir>
#include <QSettings>

namespace modes {
static QString norm(const QString &p) { return QDir::toNativeSeparators(p).toLower(); }
QSet<QString> knownGames()
{
    QSet<QString> r; QSettings s("HKEY_CURRENT_USER\\System\\GameConfigStore\\Children", QSettings::NativeFormat);
    for (const QString &g : s.childGroups()) if (const QString p = s.value(g + "/MatchedExeFullPath").toString(); !p.isEmpty()) r.insert(norm(p)); return r;
}
Kind kindOf(const QString &path, const QSet<QString> &known)
{
    static const QSet<QString> stream{"obs64.exe", "obs32.exe", "obs.exe", "streamlabs obs.exe", "streamlabs desktop.exe", "streamlabs.exe", "xsplit.core.exe", "xsplit.xbc.exe", "xsplitbroadcaster.exe", "vmix64.exe", "vmix.exe", "twitchstudio.exe", "prismlivestudio.exe", "tiktok live studio.exe", "meldstudio.exe", "wirecast.exe"};
    static const QSet<QString> bulk{"steam.exe", "steamwebhelper.exe", "epicgameslauncher.exe", "epicwebhelper.exe", "battle.net.exe", "agent.exe", "eadesktop.exe", "eabackgroundservice.exe", "origin.exe", "upc.exe", "ubisoftconnect.exe", "galaxyclient.exe", "riotclientservices.exe", "onedrive.exe", "dropbox.exe", "googledrivefs.exe", "nextcloud.exe", "qbittorrent.exe", "utorrent.exe", "bittorrent.exe", "transmission-qt.exe", "deluge.exe", "jdownloader2.exe"};
    static const QSet<QString> never{"chrome.exe", "msedge.exe", "firefox.exe", "opera.exe", "brave.exe", "vivaldi.exe", "discord.exe", "explorer.exe", "vlc.exe", "wallpaper32.exe", "wallpaper64.exe", "crashpad_handler.exe", "unitycrashhandler64.exe", "crashreportclient.exe", "easyanticheat_eos.exe", "easyanticheat.exe", "beservice.exe"};
    const QString p = norm(path), exe = p.section('\\', -1); if (exe.isEmpty()) return None; if (stream.contains(exe)) return Stream; if (bulk.contains(exe)) return Bulk; if (never.contains(exe)) return None; if (known.contains(p)) return Game;
    for (const char *no : {"\\steamworks shared\\", "\\epic games\\launcher\\", "\\riot games\\riot client\\", "\\epic games\\epic online services\\", "\\redist\\", "\\_commonredist\\"}) if (p.contains(QLatin1String(no))) return None;
    for (const char *in : {"\\steamapps\\common\\", "\\epic games\\", "\\gog galaxy\\games\\", "\\gog games\\", "\\riot games\\", "\\xboxgames\\", "\\ubisoft game launcher\\games\\", "\\ea games\\", "\\origin games\\", "\\world of warcraft\\", "\\overwatch\\", "\\diablo iv\\"}) if (p.contains(QLatin1String(in))) return Game;
    return None;
}
shape::Settings settings(shape::Settings s, const Active &a) { if (!a.games.isEmpty()) { s.lowLatency = true; s.mode = shape::Cake; } return s; } // FQ-CoDel kennt keine Prioritäten
QMap<QString, shape::Band> bands(QMap<QString, shape::Band> own, const Active &a, double reserve, double capacity)
{
    double taken = 0; for (auto i = own.begin(); i != own.end(); ++i) if (!a.streams.contains(i.key())) taken += i->least[1];
    if (!a.games.isEmpty()) { for (const auto &k : a.games) if (auto &b = own[k]; b.prio == 1) b.prio = 2; for (const auto &k : a.bulk) if (auto &b = own[k]; b.prio == 1) b.prio = 0; }
    if (!a.streams.isEmpty()) if (const double each = std::min(reserve, std::max(0., capacity * .85 - taken)) / double(a.streams.size()); each > 0) for (const auto &k : a.streams) { auto &b = own[k]; b.least[1] = std::max(b.least[1], b.limit[1] > 0 ? std::min(each, b.limit[1]) : each); }
    return own;
}
}
