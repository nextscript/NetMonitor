# NetMonitor

[Deutsch](docs/SHOWCASE.de.md) · **English** · [Español](docs/SHOWCASE.es.md) · [Polski](docs/SHOWCASE.pl.md) · [Ελληνικά](docs/SHOWCASE.el.md) · [Français](docs/SHOWCASE.fr.md) · [Italiano](docs/SHOWCASE.it.md) · [Português](docs/SHOWCASE.pt.md) · [Nederlands](docs/SHOWCASE.nl.md) · [Türkçe](docs/SHOWCASE.tr.md) · [Čeština](docs/SHOWCASE.cs.md) · [Română](docs/SHOWCASE.ro.md) · [Русский](docs/SHOWCASE.ru.md)

NetMonitor shows which programs on your Windows PC are talking to whom, and lets you step in: block, reroute, throttle, measure. It is a native desktop app (C++ and Qt 6) for Windows 10 and 11, version 1.1.7. The user interface is available in 13 languages.

![Network view: the PC in the center, surrounded by programs and their remote hosts](docs/img/en/netz.png)
*The network view. The moving dots follow measured traffic. The connections and values in the picture are examples.*

## Who is it for?

**A good fit for**

- **Curious and cautious users** who want to know which program connects where, and want new programs to ask before going online.
- **Gamers and frequent callers** whose ping jumps whenever a download is running.
- **Anyone with an unreliable connection** who wants to know whether the cable, the router or the provider is to blame.
- **Technically minded users** who want adapter, DNS, MTU and TCP settings in one place.

**Less suited to**

- **Companies with many PCs:** there is no central management.
- **Controlling the whole home network:** NetMonitor shows the devices in the home network, but only measures and limits the PC it runs on.
- **Replacing antivirus software:** it does not detect malware.
- **PCs without admin rights:** the program requires them at startup.

## What it can do

### Network: see what is going on

- All connections by program, as an animated graph and as a table
- For each connection: remote host, service, approximate location, operator and data volume
- Filters for internet, home network, incoming and currently active connections, plus a search
- A separate view for individual packets
- Connection path on click: Windows route and intermediate stations up to the remote end, measured with a few ICMP packets. Blocked targets and the target behind a proxy are never probed.
- Right-click in the list or the graph to pause (also for 5, 15 or 60 minutes), block, disconnect or reroute

Locations come from a bundled database. No online lookup is needed.

### Firewall: new programs have to ask

<img src="docs/img/en/nachfrage.png" width="430" alt="Prompt: curl.exe wants to access the internet">

- Unknown programs stay blocked until you answer: *Allow*, *Just this once* or *Block*
- If an allowed program moves, for example when reinstalled on another drive, the permission still applies. It is recognized by its content, or by its name and the publisher’s valid signature
- Custom rules for programs, addresses and ports, with an optional expiry time
- Open ports, optionally for the home network only
- Block incoming TCP connections with one checkbox
- *Block everything* cuts the PC off the network immediately
- Block whole countries and network operators, with exceptions for programs and addresses
- *Privacy* overview: which program talks to which service and how regularly, with known advertising and statistics services marked
- *Threat protection*: log or block connections to address ranges from public block lists, with exceptions; switched off by default
- Export and import rules or go back to earlier versions

On first start, programs that are online during the first minute count as allowed. Core Windows services and connections to the home network go out without a prompt.

### DNS & ad blocker: block ads for the whole PC

![DNS protection dashboard with queries, blocks and active resolvers](docs/img/en/dns.png)
*The DNS protection dashboard, shown with sample values.*

- A separate Windows service answers the DNS queries of the whole PC and blocks ads, tracking and dangerous domains using filter lists (HaGeZi, OISD, AdGuard, StevenBlack or your own)
- DNS resolvers from a catalog or entered by hand, also encrypted via DoH, DoT, DoQ and DNSCrypt, with speed measurement and automatic failover
- **Adaptive – low latency**, recommended for normal connections: prefers fast, stable resolvers and asks a second one only when the first is unusually slow
- **Adaptive Plus – unsteady connections**, recommended for frequent dropouts or packet loss: up to three resolvers help, and delays and time limits adapt. On a stable connection it brings no measurable benefit.
- Your own rules as text in AdGuard syntax, block and allow lists, fixed DNS answers for individual names, and a tester that shows which rule applies and why
- Query log and overview per program, as far as Windows reveals the program. Stored only on your PC, can be turned off.
- Can be enforced for all programs and browsers: known third-party DNS servers are then blocked while NetMonitor is running
- Bypasses the ad block detection of many sites: servers that only look for an ad blocker stay reachable, so that bild.de, for example, no longer redirects. Can be turned off or made stronger
- Cache with prefetching, SafeSearch, and sharing with other devices on the home network
- Adjustable block mode (default, null IP, NXDOMAIN, REFUSED or custom IP), TTL limits, optimistic caching, upstream timeout, bootstrap DNS servers and rate limit
- Settings, block lists, allow lists and your own rules can be exported as a readable `adblock.json`, edited and imported again
- API for dashboards such as [Homarr](https://homarr.dev/docs/integrations/adguard-home/): add it there as an “AdGuard Home” integration to see the ad blocker's figures and pause it. Off by default; you choose the user name and password in the DNS settings
- Off by default. When you turn it off, Windows gets its previous DNS server back.

**Limits:** A DNS filter can only block whole domains. Ads inside YouTube videos come from the same servers as the videos and stay. The number of blocks counts DNS queries, not individual ads. A DNS provider set in the browser has to be turned off there.

![Custom rules tab with a text field and color-coded rules](docs/img/en/dns-regeln.png)
*Your own rules, one per line.*

### Line: share the bandwidth

![Bandwidth control with download and upload](docs/img/en/bandbreite.png)
*Bandwidth control, shown with sample values.*

- Shares the line fairly between programs and keeps queues short (based on the CAKE and FQ-CoDel methods)
- Per program: maximum speed, guaranteed minimum and priority
- Optional and automatic: priority for running games and reserved upload for OBS and other streaming programs
- Measures the capacity of your line at the push of a button
- Lowers the speed automatically when response times rise under load
- Leaves home network traffic alone

### Line: monitor and test

![Line monitoring with ping, jitter and packet loss](docs/img/en/leitung.png)
*Continuous measurement to the router and to the internet, shown with sample values.*

- Ping, jitter and packet loss every second, separately for router and internet
- Bufferbloat test with a grade from A+ to F: how sluggish does the line get under full load? Also points out short spikes (P95).
- History of up to 12 months, including the programs that use the most data
- Detects voice and video calls (Discord, Teams, Zoom, TeamSpeak …) and their packet loss
- Finds the right packet size (MTU) and adjusts TCP settings. The original TCP values can be restored.
- Weekly overview of the times of day when the connection is bad
- Data limits per program for the day, week and month, with a message and an optional block
- FritzBOX dashboard with the live throughput of the whole connection, internet status, connection test and a history of the public IP address

### Line: stability test

![Stability test with the router and two targets on the internet](docs/img/en/stabilitaet.png)
*Response times of router and internet side by side, shown with sample values. Every dot on the line is a real request.*

- Measures several targets at once, for 1 to 60 minutes or until you stop it, every 0.25 to 5 seconds
- Shows median, P95, variation and timeouts, and tells whether an outage lies at the router or beyond it
- Optional load test: how much do response times rise during a full download and upload?
- Optional advanced metrics: P99, distribution, success rate, time between outages, worst minute, trend and recovery after load. Also as CSV or `.cbor.zst`.
- Can also measure the HTTPS response time of your own server. An address that answers with status 204 is enough.
- Export as CSV and `.cbor.zst`, anonymized if you like

### Diagnostics: find the fault

![Wi-Fi view with signal strength and channel load](docs/img/en/wlan.png)
*Wi-Fi view, shown with sample values.*

| Tool | Answers the question |
|---|---|
| Speed test | How fast is the line, and how was it before? |
| DNS | Which DNS server answers fastest? |
| DNS test | Which DNS servers does the internet see, and do they detect forged answers? |
| Route (traceroute, MTR) | At which hop are packets lost? CSV export. |
| Wi-Fi | How good is the signal, and which channel is free? |
| Check adapter | Is something wrong with the connection, DNS, packet size or cable? |
| Outages | When was the line down, and was it the router or the provider? |
| Sockets | Which program keeps which connection open, and in which TCP state? |
| Load spikes | Are there spikes of a few milliseconds that no per-second display shows? A fine measurement also finds latency spikes and possible brief interruptions. |

### Diagnostics: DNS test

![DNS test with observed resolvers and DNSSEC check](docs/img/en/dnstest.png)
*The DNS test, shown with sample values.*

- Shows the DNS servers configured on each adapter and the resolvers that a test server on the internet actually sees
- Compares them with the providers you expect, if you like. That reveals when DNS bypasses the VPN.
- Uses valid and deliberately faulty answers to check whether DNSSEC works
- *Local* mode only checks whether the DNS servers in your home network respond and sends nothing to the internet. Exports can be masked.

### Rerouting: proxies per program or domain

- Sends individual programs or domains through SOCKS5 or HTTP proxies, for example a running Tor service
- Works for programs that respect the Windows proxy and, if you like, also for those that ignore it
- **Does not cover games or UDP traffic.** These still connect directly.
- Restores the previous Windows proxy when switched off

### Adapters: settings with a way back

- IP address, gateway, DNS, MTU, metric, driver options and protocols in one place
- Shows what will change before applying it
- Then asks whether the connection still works. Without an answer, it restores the old values after 30 seconds.
- Double-clicking an adapter shows the devices on the network as a mesh or list, with IP, MAC, manufacturer and your own names
- A device type only appears if the device or the FRITZ!Box states it or it is unambiguous. Otherwise you set it yourself.

### On the side

<img src="docs/img/en/widget.png" width="264" alt="Desktop widget showing download and upload"> <img src="docs/img/en/widget-dns.png" width="320" alt="DNS widget with four tiles: DNS queries, blocked, filter rules and response time">

A small desktop widget shows download and upload. There is also a tray icon, autostart, and notifications for new programs or outages. A second, optional widget shows the DNS protection figures in four tiles.

NetMonitor keeps itself up to date: it downloads new versions from GitHub, checks their signature and installs them in a quiet moment. This can be switched off.

### Languages

- German, English, Spanish, Polish, Greek, French, Italian, Portuguese, Dutch, Turkish, Czech, Romanian and Russian
- Chosen under *Settings*; otherwise NetMonitor follows Windows
- Your own language packs: put a file into the `lang` folder, the instructions are in its `README.txt`
- The installer is in German. Messages that come from Windows or drivers are not translated.

## System requirements

| | Minimum | Recommended |
|---|---|---|
| **Operating system** | Windows 10 version 1809 or later, 64-bit | Windows 11 or an up-to-date Windows 10, 64-bit |
| **Processor** | 2 cores, x64 | 4 cores or more, especially for bandwidth control on fast lines |
| **Memory** | 4 GB | 8 GB or more |
| **Free disk space** | 300 MB | 500 MB |
| **Display** | 1280 × 720 (window at least about 1230 × 700) | 1920 × 1080 |
| **Rights** | Administrator | Administrator |
| **Also needed** | [Npcap](https://npcap.com) | Npcap |

**Where these values come from:** Windows version, 64-bit, window size, admin rights and Npcap follow from the program itself and from Qt 6.10. The installed program takes up about 200 MB. Processor and memory are estimates; low-end PCs have not been tested.

**For reference:** on a Ryzen 7 5800X3D with little traffic, NetMonitor used about 60 MB of memory and less than 2% of one processor thread. With the window open, it used about 230 MB.

## Installation

1. Run `NetMonitor-Setup.exe`.
2. If Npcap is missing or outdated, the installer downloads the current version from npcap.com, checks its signature and starts the Npcap installer. You click through that one yourself; the free edition cannot be installed silently. Without Npcap there are no captured packets, and therefore no data volumes.
3. Start NetMonitor and confirm the admin prompt.

## Good to know

- **Blocking, rerouting and bandwidth control only work while NetMonitor is running.** The Windows firewall stays active independently. DNS protection is a separate service and can keep filtering without NetMonitor if you want.
- **Data usage:** the speed test, bufferbloat test and calibration use up to 1 GB each, depending on your speed; the load test in the stability test uses several GB on fast lines. The tests are spread over servers of Hetzner, Cloudflare, FS IT-Systeme, Clouvider and CESNET.
- **Line monitoring:** it sends one small test packet per second to your router and to 1.1.1.1 (Cloudflare), 8.8.8.8 (Google) and 9.9.9.9 (Quad9), and can be switched off.
- **DNS test:** with the external test, the service dnscheck.tools sees the addresses of your DNS resolvers, and ipify.org sees your public IP. It only starts at the push of a button.
- **Stored data:** settings and history are kept on your PC in `%APPDATA%\NetMonitor`. Stability test measurements are deleted after 30 days; DNS test results are not stored at all. Proxy passwords are stored encrypted.
- **Home network:** When you open the device view, NetMonitor queries the devices in your own network (ARP, Bonjour, UPnP, NetBIOS). Logging in to the FRITZ!Box is optional and the password is stored encrypted on the PC. If the router does not tell the public IP, NetMonitor asks Cloudflare only with your consent.
- **DNS protection:** The DNS resolver you choose sees the names your PC looks up. By default the service downloads filter lists from their providers once a day; they see your IP address when it does.
- **Updates and contacts:** Once a day NetMonitor asks GitHub for a new version. The list under *Privacy* stays on your PC, is deleted after 90 days and can be switched off. When *Threat protection* is on, NetMonitor downloads two public block lists about once a day; their provider sees your IP address when it does.
- **Antivirus software:** bandwidth control and rerouting of programs that ignore the Windows proxy use the WinDivert driver, which some security programs block.

## Components used

Qt 6, [Npcap](https://npcap.com), WinDivert (LGPL v3 or GPL v2), [IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0) and AS data from [Route Views](https://www.routeviews.org) (CC BY 4.0). The DNS service is written in Go and uses [dnsproxy](https://github.com/AdguardTeam/dnsproxy) by AdGuard (Apache 2.0). The filter lists belong to their providers and are only downloaded once you turn it on.

The manufacturer list comes from the IEEE, the logos from [Simple Icons](https://simpleicons.org) (CC0). All trademarks belong to their owners.
