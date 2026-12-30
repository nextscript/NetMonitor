# NetMonitor

**Deutsch** · [English](SHOWCASE.en.md) · [Español](SHOWCASE.es.md) · [Polski](SHOWCASE.pl.md) · [Ελληνικά](SHOWCASE.el.md) · [Français](SHOWCASE.fr.md) · [Italiano](SHOWCASE.it.md) · [Português](SHOWCASE.pt.md) · [Nederlands](SHOWCASE.nl.md) · [Türkçe](SHOWCASE.tr.md) · [Čeština](SHOWCASE.cs.md) · [Română](SHOWCASE.ro.md) · [Русский](SHOWCASE.ru.md)

NetMonitor zeigt, welche Programme auf deinem Windows-PC gerade mit wem verbunden sind, und lässt dich eingreifen: sperren, umleiten, bremsen, messen. Ein natives Desktop-Programm (C++ und Qt 6) für Windows 10 und 11, Version 1.0. Die Oberfläche gibt es in 13 Sprachen.

![Netzansicht: der PC in der Mitte, darum die Programme und ihre Gegenstellen](img/de/netz.png)
*Die Netzansicht. Die bewegten Punkte folgen dem gemessenen Verkehr. Verbindungen und Werte im Bild sind Beispiele.*

## Für wen ist es geeignet?

**Gut geeignet für**

- **Neugierige und Vorsichtige**, die wissen wollen, welches Programm wohin funkt, und neue Programme erst nach Rückfrage ins Internet lassen möchten.
- **Spieler und Vieltelefonierer**, bei denen ein Download den Ping hochtreibt.
- **Alle mit einer wackeligen Leitung**, die herausfinden wollen, ob es am Kabel, am Router oder am Anbieter liegt.
- **Technisch Interessierte**, die Adapter, DNS, MTU und TCP-Werte an einer Stelle einstellen wollen.

**Weniger geeignet für**

- **Firmen mit vielen PCs:** Es gibt keine zentrale Verwaltung.
- **Die Steuerung des ganzen Heimnetzes:** NetMonitor zeigt die Geräte im Heimnetz, misst und bremst aber nur den PC, auf dem es läuft.
- **Ersatz für einen Virenschutz:** Es erkennt keine Schadsoftware.
- **PCs ohne Adminrechte:** Das Programm verlangt sie beim Start.

## Was es kann

### Netz: sehen, was läuft

- Alle Verbindungen nach Programm, als bewegte Grafik und als Tabelle
- Zu jeder Verbindung: Gegenstelle, Dienst, ungefährer Ort, Betreiber und Datenmenge
- Filter für Internet, Heimnetz, eingehende und gerade aktive Verbindungen, dazu eine Suche
- Eigene Ansicht für einzelne Pakete
- Verbindungspfad auf Klick: Windows-Route und Zwischenstationen bis zur Gegenstelle, gemessen mit wenigen ICMP-Paketen. Gesperrte Ziele und das Ziel hinter einem Proxy werden nie angefragt.
- Per Rechtsklick in Liste und Grafik: pausieren (auch für 5, 15 oder 60 Minuten), sperren, trennen oder umleiten

Die Orte stammen aus einer mitgelieferten Datenbank. Dafür wird nichts im Internet abgefragt.

### Firewall: neue Programme fragen erst

<img src="img/de/nachfrage.png" width="430" alt="Nachfrage: curl.exe möchte ins Internet">

- Unbekannte Programme bleiben gesperrt, bis du antwortest: *Erlauben*, *Nur dieses Mal* oder *Sperren*
- Zieht ein erlaubtes Programm um, etwa bei einer Neuinstallation auf einem anderen Laufwerk, gilt die Erlaubnis weiter. Erkannt wird es am Inhalt oder an Name und gültiger Signatur des Herstellers
- Eigene Regeln für Programme, Adressen und Ports, auf Wunsch mit Ablaufzeit
- Ports freigeben, auf Wunsch nur für das Heimnetz
- Eingehende TCP-Verbindungen mit einem Haken sperren
- *Alles sperren* trennt den PC sofort vom Netz
- Ganze Länder und Netzbetreiber sperren, mit Ausnahmen für Programme und Adressen
- Übersicht *Privatsphäre*: welches Programm wie regelmäßig mit welchem Dienst spricht, bekannte Werbe- und Statistikdienste sind markiert
- *Bedrohungsschutz*: Verbindungen zu Adressbereichen aus öffentlichen Sperrlisten protokollieren oder blockieren, mit Ausnahmen; ab Werk ausgeschaltet
- Regeln exportieren, importieren und auf frühere Stände zurücksetzen

Beim ersten Start gelten Programme, die in der ersten Minute online sind, als erlaubt. Windows-Kerndienste und Verbindungen ins Heimnetz gehen ohne Rückfrage hinaus.

### DNS & Adblocker: Werbung für den ganzen PC sperren

![Dashboard des DNS-Schutzes mit Anfragen, Sperrungen und aktiven Resolvern](img/de/dns.png)
*Das Dashboard des DNS-Schutzes, hier mit Beispielwerten.*

- Ein eigener Windows-Dienst beantwortet die DNS-Anfragen des ganzen PCs und sperrt Werbung, Tracking und gefährliche Domains nach Filterlisten (HaGeZi, OISD, AdGuard, StevenBlack oder eigene)
- DNS-Resolver aus einem Katalog oder von Hand, auch verschlüsselt über DoH, DoT, DoQ und DNSCrypt, mit Geschwindigkeitsmessung und automatischem Wechsel bei Ausfall
- **Adaptiv – Niedrige Latenz**, empfohlen für normale Leitungen: bevorzugt schnelle, stabile Resolver und fragt einen zweiten nur, wenn der erste ungewöhnlich langsam ist
- **Adaptiv Plus – Wechselhafte Leitungen**, empfohlen bei häufigen Aussetzern oder Paketverlust: bis zu drei Resolver helfen, Wartezeiten und Fristen passen sich an. Auf einer stabilen Leitung bringt es keinen messbaren Vorteil.
- Eigene Regeln als Text in AdGuard-Schreibweise, Sperr- und Erlaubnislisten, feste DNS-Antworten für einzelne Namen und ein Tester, der zeigt, welche Regel gilt und warum
- Abfrageverlauf und Übersicht je Programm, soweit Windows das Programm verrät. Gespeichert wird nur auf deinem PC, abschaltbar.
- Auf Wunsch für alle Programme und Browser erzwungen: Bekannte fremde DNS-Server werden dann gesperrt, solange NetMonitor läuft
- Umgeht die Adblock-Erkennung vieler Seiten: Server, die nur nach einem Werbeblocker suchen, bleiben erreichbar, damit etwa bild.de nicht mehr umleitet. Abschaltbar, bei Bedarf auch stärker
- Cache mit Vorabruf, SafeSearch und Freigabe für andere Geräte im Heimnetz
- Einstellbar sind Sperrmodus (Standard, Null-IP, NXDOMAIN, REFUSED oder eigene IP), TTL-Grenzen, optimistischer Cache, Upstream-Timeout, Bootstrap-DNS-Server und Ratenlimit
- Einstellungen, Sperrlisten, Erlaubnislisten und eigene Regeln lassen sich als lesbare `adblock.json` exportieren, bearbeiten und wieder importieren
- API für Dashboards wie [Homarr](https://homarr.dev/docs/integrations/adguard-home/): Dort als Integration „AdGuard Home“ eintragen, dann zeigt es die Zahlen des Werbeblockers und kann ihn pausieren. Ab Werk aus, Benutzername und Passwort legst du unter *DNS & Adblocker → Einstellungen* fest
- Ab Werk ausgeschaltet. Beim Ausschalten bekommt Windows seinen alten DNS-Server zurück.

**Grenzen:** Ein DNS-Filter sperrt nur ganze Domains. Werbung in YouTube-Videos kommt von denselben Servern wie die Videos und bleibt. Die Zahl der Sperrungen zählt DNS-Anfragen, nicht einzelne Anzeigen. Ein im Browser fest eingestellter DNS-Anbieter muss dort abgeschaltet werden.

![Reiter Eigene Regeln mit Textfeld und farbig markierten Regeln](img/de/dns-regeln.png)
*Eigene Regeln, eine pro Zeile.*

### Leitung: Bandbreite verteilen

![Bandbreitensteuerung mit Download und Upload](img/de/bandbreite.png)
*Bandbreitensteuerung, hier mit Beispielwerten.*

- Verteilt die Leitung gerecht zwischen Programmen und hält Warteschlangen kurz (nach den Verfahren CAKE und FQ-CoDel)
- Je Programm: Höchsttempo, Mindestbandbreite und Priorität
- Auf Wunsch automatisch: Vorrang für gestartete Spiele und reservierter Upload für OBS und andere Streamingprogramme
- Misst die Kapazität der Leitung auf Knopfdruck
- Senkt das Tempo von selbst, wenn die Antwortzeiten unter Last steigen
- Lässt Verkehr im Heimnetz unberührt

### Leitung: überwachen und testen

![Leitungsüberwachung mit Ping, Jitter und Paketverlust](img/de/leitung.png)
*Laufende Messung zum Router und ins Internet, hier mit Beispielwerten.*

- Ping, Jitter und Paketverlust im Sekundentakt, getrennt für Router und Internet
- Bufferbloat-Test mit Note von A+ bis F: Wie träge wird die Leitung unter Volllast? Weist auch auf kurze Spitzen hin (P95).
- Verlauf über bis zu 12 Monate, mit den Programmen, die am meisten verbrauchen
- Erkennt Sprach- und Videoanrufe (Discord, Teams, Zoom, TeamSpeak …) und deren Paketverlust
- Findet die passende Paketgröße (MTU) und stellt TCP-Werte ein. Die ursprünglichen TCP-Werte lassen sich wiederherstellen.
- Wochenübersicht, zu welchen Tageszeiten die Verbindung schlecht ist
- Datenlimits je Programm pro Tag, Woche und Monat, mit Meldung und auf Wunsch Sperre
- FritzBOX-Dashboard mit Live-Durchsatz des ganzen Anschlusses, Internetstatus, Verbindungstest und Verlauf der öffentlichen IP-Adresse

### Leitung: Stabilitätstest

![Stabilitätstest mit Router und zwei Zielen im Internet](img/de/stabilitaet.png)
*Antwortzeiten von Router und Internet im Vergleich, hier mit Beispielwerten. Jeder Punkt auf der Linie ist eine echte Anfrage.*

- Misst mehrere Ziele gleichzeitig, über 1 bis 60 Minuten oder bis zum Stopp, alle 0,25 bis 5 Sekunden
- Zeigt Median, P95, Schwankung und Timeouts und erkennt, ob ein Ausfall am Router oder dahinter liegt
- Lasttest auf Wunsch: Wie stark steigen die Antwortzeiten bei vollem Download und Upload?
- Erweiterte Messwerte auf Wunsch: P99, Verteilung, Erfolgsquote, Zeit zwischen Ausfällen, schlechteste Minute, Trend und Erholung nach Last. Auch als CSV oder `.cbor.zst`.
- Kann auch die HTTPS-Antwortzeit eines eigenen Servers messen. Dafür genügt eine Adresse, die mit Status 204 antwortet.
- Export als CSV und `.cbor.zst`, auf Wunsch anonymisiert

### Diagnose: den Fehler finden

![WLAN-Ansicht mit Signalstärke und Kanalbelastung](img/de/wlan.png)
*WLAN-Ansicht, hier mit Beispielwerten.*

| Werkzeug | Beantwortet die Frage |
|---|---|
| Speedtest | Wie schnell ist die Leitung, und wie war es früher? |
| DNS | Welcher DNS-Server antwortet am schnellsten? |
| DNS-Test | Welche DNS-Server sieht das Internet, und erkennen sie gefälschte Antworten? |
| Route (Traceroute, MTR) | Auf welcher Station gehen Pakete verloren? Export als CSV. |
| WLAN | Wie gut ist der Empfang, welcher Kanal ist frei? |
| Adapter prüfen | Stimmt etwas mit Verbindung, DNS, Paketgröße oder Kabel nicht? |
| Abbrüche | Wann war die Leitung weg, und lag es am Router oder am Anbieter? |
| Sockets | Welches Programm hält welche Verbindung offen, und in welchem TCP-Zustand? |
| Lastspitzen | Gibt es Spitzen von wenigen Millisekunden, die keine Sekundenanzeige zeigt? Eine Feinmessung findet auch Latenzspitzen und mögliche Kurzunterbrechungen. |

### Diagnose: DNS-Test

![DNS-Test mit beobachteten Resolvern und DNSSEC-Prüfung](img/de/dnstest.png)
*Der DNS-Test, hier mit Beispielwerten.*

- Zeigt die eingerichteten DNS-Server je Adapter und die Resolver, die ein Testserver im Internet wirklich sieht
- Vergleicht sie auf Wunsch mit den Anbietern, die du erwartest. So fällt auf, wenn DNS am VPN vorbeiläuft.
- Prüft mit gültigen und absichtlich fehlerhaften Antworten, ob DNSSEC wirkt
- Der Modus *Lokal* prüft nur, ob die DNS-Server in deinem Heimnetz antworten, und schickt nichts ins Internet. Exporte lassen sich maskieren.

### Umleitung: Proxys je Programm oder Domain

- Schickt einzelne Programme oder Domains über SOCKS5- oder HTTP-Proxys, zum Beispiel über einen laufenden Tor-Dienst
- Wirkt bei Programmen, die den Windows-Proxy beachten, und auf Wunsch auch bei denen, die ihn ignorieren
- **Gilt nicht für Spiele und UDP-Verkehr.** Diese gehen weiter direkt ins Netz.
- Stellt den vorherigen Windows-Proxy beim Ausschalten wieder her

### Adapter: Einstellungen mit Rückweg

- IP-Adresse, Gateway, DNS, MTU, Metrik, Treiberoptionen und Protokolle an einer Stelle
- Zeigt vor dem Übernehmen, was sich ändert
- Fragt danach, ob die Verbindung noch geht. Ohne Antwort stellt es nach 30 Sekunden die alten Werte wieder her.
- Doppelklick auf einen Adapter zeigt die Geräte im Netz als Mesh oder Liste, mit IP, MAC, Hersteller und eigenen Namen
- Ein Gerätetyp erscheint nur, wenn das Gerät oder die FRITZ!Box ihn nennt oder er eindeutig ist. Sonst legst du ihn selbst fest.

### Nebenbei

<img src="img/de/widget.png" width="264" alt="Desktop-Widget mit Download und Upload"> <img src="img/de/widget-dns.png" width="320" alt="DNS-Widget mit vier Kacheln: DNS-Anfragen, Blockiert, Filterregeln und Antwortzeit">

Ein kleines Widget auf dem Desktop zeigt Download und Upload. Dazu kommen ein Symbol neben der Uhr, Autostart und Meldungen bei neuen Programmen oder Abbrüchen. Ein zweites Widget zeigt auf Wunsch die Zahlen des DNS-Schutzes in vier Kacheln.

NetMonitor hält sich selbst aktuell: Es lädt neue Versionen von GitHub, prüft ihre Unterschrift und installiert sie in einem ruhigen Moment. Das lässt sich abschalten.

### Sprachen

- Deutsch, Englisch, Spanisch, Polnisch, Griechisch, Französisch, Italienisch, Portugiesisch, Niederländisch, Türkisch, Tschechisch, Rumänisch und Russisch
- Wählbar unter *Einstellungen*, sonst richtet sich NetMonitor nach Windows
- Eigene Sprachpakete: eine Datei in den Ordner `lang` legen, die Anleitung steht dort in `README.txt`
- Der Installer ist deutsch. Meldungen, die von Windows oder Treibern kommen, werden nicht übersetzt.

## Systemvoraussetzungen

| | Minimum | Empfohlen |
|---|---|---|
| **Betriebssystem** | Windows 10 ab Version 1809, 64 Bit | Windows 11 oder aktuelles Windows 10, 64 Bit |
| **Prozessor** | 2 Kerne, x64 | 4 Kerne oder mehr, vor allem für die Bandbreitensteuerung auf schnellen Leitungen |
| **Arbeitsspeicher** | 4 GB | 8 GB oder mehr |
| **Freier Speicherplatz** | 300 MB | 500 MB |
| **Bildschirm** | 1280 × 720 (Fenster mindestens etwa 1230 × 700) | 1920 × 1080 |
| **Rechte** | Administrator | Administrator |
| **Zusätzlich** | [Npcap](https://npcap.com) | Npcap |

**Woher die Werte kommen:** Windows-Version, 64 Bit, Fenstergröße, Adminrechte und Npcap ergeben sich aus dem Programm und aus Qt 6.10. Das installierte Programm belegt rund 200 MB. Prozessor und Arbeitsspeicher sind Schätzungen, auf schwachen PCs wurde nicht getestet.

**Zur Einordnung:** Auf einem Ryzen 7 5800X3D brauchte NetMonitor bei wenig Verkehr etwa 60 MB Arbeitsspeicher und unter 2 % eines Prozessor-Threads. Mit geöffnetem Fenster waren es rund 230 MB.

## Installation

1. `NetMonitor-Setup.exe` starten.
2. Fehlt Npcap oder ist es veraltet, lädt das Setup die aktuelle Version von npcap.com, prüft ihre Signatur und startet den Installer von Npcap. Dort klickst du dich kurz durch; still installieren lässt sich die kostenlose Ausgabe nicht. Ohne Npcap fehlen die mitgelesenen Pakete und damit die Datenmengen.
3. NetMonitor starten und die Adminabfrage bestätigen.

## Gut zu wissen

- **Sperren, Umleitung und Bandbreitensteuerung wirken nur, solange NetMonitor läuft.** Die Windows-Firewall bleibt unabhängig davon aktiv. Der DNS-Schutz ist ein eigener Dienst und filtert auf Wunsch auch ohne NetMonitor weiter.
- **Datenverbrauch:** Speedtest, Bufferbloat-Test und Kalibrierung verbrauchen je nach Tempo bis zu 1 GB, der Lasttest im Stabilitätstest auf schnellen Leitungen mehrere GB. Die Tests verteilen sich auf Server von Hetzner, Cloudflare, FS IT-Systeme, Clouvider und CESNET.
- **Leitungsüberwachung:** Sie schickt jede Sekunde ein kleines Testpaket an deinen Router und an 1.1.1.1 (Cloudflare), 8.8.8.8 (Google) und 9.9.9.9 (Quad9) und lässt sich abschalten.
- **DNS-Test:** Mit externem Test sieht der Dienst dnscheck.tools die Adressen deiner DNS-Resolver, und ipify.org sieht deine öffentliche IP. Er startet nur auf Knopfdruck.
- **Gespeicherte Daten:** Einstellungen und Verlauf liegen auf deinem PC unter `%APPDATA%\NetMonitor`. Messungen des Stabilitätstests werden nach 30 Tagen gelöscht, Ergebnisse des DNS-Tests gar nicht gespeichert. Proxy-Passwörter werden verschlüsselt gespeichert.
- **Heimnetz:** Beim Öffnen der Geräteansicht fragt NetMonitor die Geräte im eigenen Netz ab (ARP, Bonjour, UPnP, NetBIOS). Die Anmeldung an der FRITZ!Box ist freiwillig, das Kennwort liegt verschlüsselt auf dem PC. Nennt der Router die öffentliche IP nicht, fragt NetMonitor nur mit deiner Zustimmung bei Cloudflare nach.
- **DNS-Schutz:** Der gewählte DNS-Resolver sieht die Namen, die dein PC abfragt. Filterlisten lädt der Dienst standardmäßig einmal am Tag von ihren Anbietern, diese sehen dabei deine IP-Adresse.
- **Updates und Kontakte:** Einmal am Tag fragt NetMonitor bei GitHub nach einer neuen Version. Die Liste unter *Privatsphäre* bleibt auf deinem PC, wird nach 90 Tagen gelöscht und lässt sich abschalten. Ist der *Bedrohungsschutz* eingeschaltet, lädt NetMonitor etwa einmal am Tag zwei öffentliche Sperrlisten; deren Anbieter sieht dabei deine IP-Adresse.
- **Virenschutz:** Die Bandbreitensteuerung und die Umleitung von Programmen, die den Windows-Proxy ignorieren, nutzen den Treiber WinDivert. Manche Schutzprogramme blockieren ihn.

## Verwendete Komponenten

Qt 6, [Npcap](https://npcap.com), WinDivert (LGPL v3 oder GPL v2), [IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0) und AS-Daten von [Route Views](https://www.routeviews.org) (CC BY 4.0). Der DNS-Dienst ist in Go geschrieben und nutzt [dnsproxy](https://github.com/AdguardTeam/dnsproxy) von AdGuard (Apache 2.0). Die Filterlisten gehören ihren Anbietern und werden erst beim Einschalten geladen.

Die Herstellerliste stammt von der IEEE, die Logos von [Simple Icons](https://simpleicons.org) (CC0). Alle Marken gehören ihren Inhabern.
