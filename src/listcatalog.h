#pragma once
#include <QJsonArray>
#include <QJsonObject>
#include <QUrl>

/** Filterlisten zum Ankreuzen: die mitgelieferten (wie builtinLists in dns/lists.go) und die aus dem Verzeichnis von AdGuard Home
 *  (github.com/AdguardTeam/HostlistsRegistry, Stand 2026-12-30). Doppelte stehen nur einmal da. */
namespace listcatalog {
enum Group { General = 1, Other, Regional, Security, AntiAdblock }; // die ersten vier wie bei AdGuard Home
struct Item { const char *id, *name, *category, *url; int group; bool classify, allow; const char *other; }; // other: dieselbe Liste unter einer anderen Adresse
inline constexpr Item all[] = {
    {"hagezi-light", "HaGeZi Multi Light", "other", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt", 1, false, false, ""},
    {"hagezi-normal", "HaGeZi Multi Normal", "other", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/multi.txt", 1, false, false, "https://adguardteam.github.io/HostlistsRegistry/assets/filter_34.txt"},
    {"hagezi-pro", "HaGeZi Multi Pro", "other", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt", 1, false, false, "https://adguardteam.github.io/HostlistsRegistry/assets/filter_48.txt"},
    {"hagezi-tif", "HaGeZi Threat Intelligence Feeds", "malware", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.txt", 4, false, false, "https://adguardteam.github.io/HostlistsRegistry/assets/filter_44.txt"},
    {"hagezi-tif-medium", "HaGeZi Threat Intelligence Feeds Medium", "malware", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.medium.txt", 4, false, false, ""},
    {"hagezi-windows", "HaGeZi Windows/Office Tracker", "telemetry", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.winoffice.txt", 2, false, false, "https://adguardteam.github.io/HostlistsRegistry/assets/filter_63.txt"},
    {"oisd-small", "OISD Small", "ads", "https://small.oisd.nl/", 1, false, false, "https://adguardteam.github.io/HostlistsRegistry/assets/filter_5.txt"},
    {"oisd-big", "OISD Big", "other", "https://big.oisd.nl/", 1, false, false, "https://adguardteam.github.io/HostlistsRegistry/assets/filter_27.txt"},
    {"stevenblack", "StevenBlack Hosts", "other", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", 1, false, false, "https://adguardteam.github.io/HostlistsRegistry/assets/filter_33.txt"},
    {"adguard", "AdGuard DNS Filter", "other", "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt", 1, false, false, "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt"},
    {"admiral", "GetAdmiral (Anti-Adblock)", "ads", "https://raw.githubusercontent.com/LanikSJ/ubo-filters/main/filters/getadmiral-domains.txt", 5, false, false, ""},
    {"kind-ads", "AdGuard Ads (Firebog)", "ads", "https://v.firebog.net/hosts/AdguardDNS.txt", 2, true, false, ""},
    {"kind-tracking", "EasyPrivacy (Firebog)", "tracking", "https://v.firebog.net/hosts/Easyprivacy.txt", 2, true, false, ""},
    {"agh-24", "1Hosts (Lite)", "other", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_24.txt", 1, false, false, "https://cdn.jsdelivr.net/gh/badmojr/1Hosts@master/Lite/adblock.txt"},
    {"agh-70", "1Hosts (Xtra)", "other", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_70.txt", 1, false, false, "https://cdn.jsdelivr.net/gh/badmojr/1Hosts@master/Xtra/adblock.txt"},
    {"agh-59", "AdGuard DNS Popup Hosts filter", "other", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_59.txt", 1, false, false, "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/adguard_popup_filter.txt"},
    {"agh-53", "AWAvenue Ads Rule", "other", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_53.txt", 1, false, false, "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/AWAvenue-Ads-Rule.txt"},
    {"agh-29", "CHN: AdRules DNS List", "ads", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_29.txt", 3, false, false, "https://raw.githubusercontent.com/Cats-Team/AdRules/main/dns.txt"},
    {"agh-21", "CHN: anti-AD", "ads", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_21.txt", 3, false, false, "https://anti-ad.net/adguard.txt"},
    {"agh-4", "Dan Pollock's List", "other", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_4.txt", 1, false, false, "https://someonewhocares.org/hosts/zero/hosts"},
    {"agh-39", "Dandelion Sprout's Anti Push Notifications", "other", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_39.txt", 2, false, false, "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/AdGuard%20Home%20Compilation%20List/AdGuardHomeCompilationList-Notifications.txt"},
    {"agh-12", "Dandelion Sprout's Anti-Malware List", "malware", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_12.txt", 4, false, false, "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/Alternate%20versions%20Anti-Malware%20List/AntiMalwareAdGuardHome.txt"},
    {"agh-6", "Dandelion Sprout's Game Console Adblock List", "other", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_6.txt", 2, false, false, "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/GameConsoleAdblockList.txt"},
    {"agh-45", "HaGeZi's Allowlist Referral", "other", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_45.txt", 2, false, true, "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/whitelist-referral.txt"},
    {"agh-46", "HaGeZi's Anti-Piracy Blocklist", "other", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_46.txt", 2, false, false, "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/anti.piracy.txt"},
    {"agh-67", "HaGeZi's Apple Tracker Blocklist", "telemetry", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_67.txt", 2, false, false, "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.apple.txt"},
    {"agh-55", "HaGeZi's Badware Hoster Blocklist", "malware", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_55.txt", 4, false, false, "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/hoster.txt"},
    {"agh-71", "HaGeZi's DNS Rebind Protection", "other", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_71.txt", 4, false, false, "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adguard/dns-rebind-protection.txt"},
    {"agh-54", "HaGeZi's DynDNS Blocklist", "other", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_54.txt", 4, false, false, "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/dyndns.txt"},
    {"agh-52", "HaGeZi's Encrypted DNS/VPN/TOR/Proxy Bypass", "other", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_52.txt", 4, false, false, "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/doh-vpn-proxy-bypass.txt"},
    {"agh-47", "HaGeZi's Gambling Blocklist", "other", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_47.txt", 2, false, false, "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/gambling.txt"},
    {"agh-73", "HaGeZi's Huawei Tracker Blocklist", "telemetry", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_73.txt", 2, false, false, "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.huawei.txt"},
    {"agh-72", "HaGeZi's LG webOS Tracker Blocklist", "telemetry", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_72.txt", 2, false, false, "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.lgwebos.txt"},
    {"agh-66", "HaGeZi's OPPO & Realme Tracker Blocklist", "telemetry", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_66.txt", 2, false, false, "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.oppo-realme.txt"},
    {"agh-51", "HaGeZi's Pro++ Blocklist", "other", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_51.txt", 1, false, false, "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.plus.txt"},
    {"agh-61", "HaGeZi's Samsung Tracker Blocklist", "telemetry", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_61.txt", 2, false, false, "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.samsung.txt"},
    {"agh-56", "HaGeZi's The World's Most Abused TLDs", "malware", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_56.txt", 4, false, false, "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/spam-tlds.txt"},
    {"agh-49", "HaGeZi's Ultimate Blocklist", "other", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_49.txt", 1, false, false, "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/ultimate.txt"},
    {"agh-68", "HaGeZi's URL Shortener Blocklist", "other", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_68.txt", 4, false, false, "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/urlshortener.txt"},
    {"agh-65", "HaGeZi's Vivo Tracker Blocklist", "telemetry", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_65.txt", 2, false, false, "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.vivo.txt"},
    {"agh-60", "HaGeZi's Xiaomi Tracker Blocklist", "telemetry", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_60.txt", 2, false, false, "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.xiaomi.txt"},
    {"agh-35", "HUN: Hufilter", "ads", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_35.txt", 3, false, false, "https://cdn.jsdelivr.net/gh/hufilter/hufilter@gh-pages/hufilter-dns.txt"},
    {"agh-22", "IDN: ABPindo", "ads", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_22.txt", 3, false, false, "https://raw.githubusercontent.com/ABPindo/indonesianadblockrules/master/subscriptions/aghome.txt"},
    {"agh-19", "IRN: PersianBlocker list", "ads", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_19.txt", 3, false, false, "https://raw.githubusercontent.com/PersianBlocker/PersianBlocker/main/PersianBlockerHosts.txt"},
    {"agh-43", "ISR: EasyList Hebrew", "ads", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_43.txt", 3, false, false, "https://raw.githubusercontent.com/easylist/EasyListHebrew/master/hosts.txt"},
    {"agh-25", "KOR: filterslists-KO", "ads", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_25.txt", 3, false, false, "https://github.com/FilteringDev/filterslists-KO"},
    {"agh-15", "KOR: YousList", "ads", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_15.txt", 3, false, false, "https://raw.githubusercontent.com/yous/YousList/master/hosts.txt"},
    {"agh-36", "LIT: EasyList Lithuania", "ads", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_36.txt", 3, false, false, "https://raw.githubusercontent.com/EasyList-Lithuania/easylist_lithuania/master/EasyListLithuaniaHosts.txt"},
    {"agh-11", "Malicious URL Blocklist (URLHaus)", "malware", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_11.txt", 4, false, false, "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-agh.txt"},
    {"agh-20", "MKD: Macedonian Pi-hole Blocklist", "ads", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_20.txt", 3, false, false, "https://raw.githubusercontent.com/cchevy/macedonian-pi-hole-blocklist/master/hosts.txt"},
    {"agh-37", "No Google", "other", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_37.txt", 2, false, false, "https://raw.githubusercontent.com/nickspaargaren/no-google/master/pihole-google-adguard.txt"},
    {"agh-8", "NoCoin Filter List", "malware", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_8.txt", 4, false, false, "https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/hosts.txt"},
    {"agh-13", "NOR: Dandelion Sprouts nordiske filtre", "ads", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_13.txt", 3, false, false, "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/NorwegianExperimentalList%20alternate%20versions/NordicFiltersAdGuardHome.txt"},
    {"agh-7", "Perflyst and Dandelion Sprout's Smart-TV Blocklist", "telemetry", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_7.txt", 2, false, false, "https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/SmartTV-AGH.txt"},
    {"agh-3", "Peter Lowe's Blocklist", "other", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_3.txt", 1, false, false, "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&showintro=1&mimetype=plaintext"},
    {"agh-18", "Phishing Army", "malware", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_18.txt", 4, false, false, "https://phishing.army/download/phishing_army_blocklist_extended.txt"},
    {"agh-30", "Phishing URL Blocklist (PhishTank and OpenPhish)", "malware", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_30.txt", 4, false, false, "https://malware-filter.gitlab.io/malware-filter/phishing-filter-agh.txt"},
    {"agh-41", "POL: CERT Polska List of malicious domains", "ads", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_41.txt", 3, false, false, "https://hole.cert.pl/domains/v2/domains_adblock.txt"},
    {"agh-14", "POL: Polish filters for Pi-hole", "ads", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_14.txt", 3, false, false, "https://raw.githubusercontent.com/MajkiIT/polish-ads-filter/master/polish-pihole-filters/hostfile.txt"},
    {"agh-10", "Scam Blocklist by DurableNapkin", "malware", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_10.txt", 4, false, false, "https://raw.githubusercontent.com/durablenapkin/scamblocklist/master/adguard.txt"},
    {"agh-69", "ShadowWhisperer Tracking List", "tracking", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_69.txt", 1, false, false, "https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Tracking"},
    {"agh-57", "ShadowWhisperer's Dating List", "other", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_57.txt", 2, false, false, "https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Dating"},
    {"agh-42", "ShadowWhisperer's Malware List", "malware", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_42.txt", 4, false, false, "https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Malware"},
    {"agh-31", "Stalkerware Indicators List", "malware", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_31.txt", 4, false, false, "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/generated/hosts"},
    {"agh-17", "SWE: Frellwit's Swedish Hosts File", "ads", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_17.txt", 3, false, false, "https://raw.githubusercontent.com/lassekongo83/Frellwits-filter-lists/master/Frellwits-Swedish-Hosts-File.txt"},
    {"agh-9", "The Big List of Hacked Malware Web Sites", "malware", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_9.txt", 4, false, false, "https://raw.githubusercontent.com/mitchellkrogza/The-Big-List-of-Hacked-Malware-Web-Sites/master/hosts"},
    {"agh-26", "TUR: turk-adlist", "ads", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_26.txt", 3, false, false, "https://raw.githubusercontent.com/bkrucarci/turk-adlist/master/hosts"},
    {"agh-40", "TUR: Turkish Ad Hosts", "ads", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_40.txt", 3, false, false, "https://raw.githubusercontent.com/symbuzzer/Turkish-Ad-Hosts/main/adguard/filter.txt"},
    {"agh-50", "uBlock₀ filters – Badware risks", "malware", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_50.txt", 4, false, false, "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/badware.txt"},
    {"agh-62", "Ukrainian Security Filter", "ads", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_62.txt", 3, false, false, "https://raw.githubusercontent.com/braveinnovators/ukrainian-security-filter/main/lists/domains.txt"},
    {"agh-16", "VNM: ABPVN List", "ads", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_16.txt", 3, false, false, "https://abpvn.com/android/abpvn.txt"},
    // Für die Whitelist; das Verzeichnis von AdGuard Home kennt nur agh-45
    {"allow-adguard", "AdGuard DNS Filter – Exceptions", "other", "https://raw.githubusercontent.com/AdguardTeam/AdGuardSDNSFilter/master/Filters/exceptions.txt", 1, false, true, ""},
    {"allow-anudeep", "anudeepND Whitelist", "other", "https://raw.githubusercontent.com/anudeepND/whitelist/master/domains/whitelist.txt", 1, false, true, ""},
    {"allow-anudeep-referral", "anudeepND Whitelist – Referral Sites", "other", "https://raw.githubusercontent.com/anudeepND/whitelist/master/domains/referral-sites.txt", 2, false, true, ""},
    {"allow-hagezi-short", "HaGeZi's Allowlist URL Shortener", "other", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/whitelist-urlshortener.txt", 2, false, true, ""},
};
/** Eine Adresse so, dass verschiedene Schreibweisen derselben Liste gleich aussehen: ohne http(s), www. und Schrägstrich am Ende,
 *  GitHub-Dateien ohne Weg und Zweig. Wie listKey in dns/lists.go. */
inline QString key(const QString &url)
{
    const QUrl u(url.trimmed()); QString h = u.host().toLower(), p = u.path(QUrl::FullyDecoded), q = u.query(); if (h.isEmpty()) return {}; if (h.startsWith("www.")) h.remove(0, 4); while (p.endsWith('/')) p.chop(1); auto x = p.split('/', Qt::SkipEmptyParts);
    const auto git = [&](int from) { if (x.size() <= from) return QString(); return "github:" + (x[0] + '/' + x[1]).toLower() + '/' + x.mid(from).join('/'); }; QString g;
    if (h == "raw.githubusercontent.com") g = git(x.value(2) == "refs" ? 5 : 3); else if (h == "github.com" && (x.value(2) == "raw" || x.value(2) == "blob")) g = git(x.value(3) == "refs" ? 6 : 4); else if (h == "cdn.jsdelivr.net" && x.value(0) == "gh" && x.size() > 3) { x.removeFirst(); x[1] = x[1].section('@', 0, 0); g = git(2); }
    return !g.isEmpty() ? g : h + (u.port() > 0 && u.port() != 443 && u.port() != 80 ? ':' + QString::number(u.port()) : QString()) + p + (q.isEmpty() ? QString() : '?' + q);
}
inline const Item *find(const QString &url) { const QString k = key(url); if (!k.isEmpty()) for (const auto &x : all) if (k == key(x.url) || k == key(x.other)) return &x; return nullptr; }
inline bool same(const QString &a, const QString &b) { const QString k = key(a); if (k.isEmpty()) return false; if (k == key(b)) return true; const auto *x = find(a); return x && x == find(b); }
/** Die schon eingetragene Liste mit dieser Adresse, auf Blacklist oder Whitelist; sonst leer. */
inline QJsonObject entered(const QJsonArray &lists, const QString &url, const QString &id = {}, const QString &but = {}) { for (const auto &x : lists) if (const auto o = x.toObject(); (but.isEmpty() || o["id"] != but) && (!id.isEmpty() && o["id"] == id || same(o["url"].toString(), url))) return o; return {}; }
}
