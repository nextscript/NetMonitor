# NetMonitor

[Deutsch](SHOWCASE.de.md) · [English](SHOWCASE.en.md) · [Español](SHOWCASE.es.md) · [Polski](SHOWCASE.pl.md) · [Ελληνικά](SHOWCASE.el.md) · [Français](SHOWCASE.fr.md) · [Italiano](SHOWCASE.it.md) · [Português](SHOWCASE.pt.md) · **Nederlands** · [Türkçe](SHOWCASE.tr.md) · [Čeština](SHOWCASE.cs.md) · [Română](SHOWCASE.ro.md) · [Русский](SHOWCASE.ru.md)

NetMonitor laat zien welke programma's op je Windows-pc nu met wie verbonden zijn, en laat je ingrijpen: blokkeren, omleiden, afremmen, meten. Het is een echt bureaubladprogramma (C++ en Qt 6) voor Windows 10 en 11, versie 1.0. De interface is er in 13 talen.

![Netwerkweergave: de pc in het midden, daaromheen de programma's en hun verbindingen](img/nl/netz.png)
*De netwerkweergave. De bewegende stippen volgen het gemeten verkeer. Verbindingen en waarden in de afbeelding zijn voorbeelden.*

## Voor wie is het geschikt?

**Goed geschikt voor**

- **Nieuwsgierige en voorzichtige mensen** die willen weten waar elk programma heen verbindt, en nieuwe programma's pas na navraag op internet willen laten.
- **Gamers en veelbellers** bij wie een download de ping opjaagt.
- **Iedereen met een wankele lijn** die wil weten of het aan de kabel, de router of de provider ligt.
- **Technisch geïnteresseerden** die adapters, DNS, MTU en TCP-waarden op één plek willen instellen.

**Minder geschikt voor**

- **Bedrijven met veel pc's:** er is geen centraal beheer.
- **Het hele thuisnetwerk regelen:** NetMonitor toont de apparaten in het thuisnetwerk, maar meet en begrenst alleen de pc waarop het draait.
- **Vervanging van een virusscanner:** het herkent geen schadelijke software.
- **Pc's zonder beheerdersrechten:** het programma vraagt die bij het starten.

## Wat het kan

### Netwerk: zien wat er gebeurt

- Alle verbindingen per programma, als bewegende grafiek en als tabel
- Bij elke verbinding: tegenpartij, dienst, plaats bij benadering, aanbieder en hoeveelheid data
- Filters voor internet, thuisnetwerk, inkomende en nu actieve verbindingen, plus een zoekveld
- Eigen weergave voor losse pakketten
- Verbindingspad met één klik: Windows-route en tussenstations tot de andere kant, gemeten met enkele ICMP-pakketten. Geblokkeerde doelen en het doel achter een proxy worden nooit bevraagd.
- Met rechtsklik in lijst of grafiek: pauzeren (ook 5, 15 of 60 minuten), blokkeren, verbreken of omleiden

De plaatsen komen uit een meegeleverde database. Daarvoor wordt niets op internet opgevraagd.

### Firewall: nieuwe programma's vragen het eerst

<img src="img/nl/nachfrage.png" width="430" alt="Vraag: curl.exe wil het internet op">

- Onbekende programma's blijven geblokkeerd tot je antwoordt: *Toestaan*, *Alleen deze keer* of *Blokkeren*
- Verhuist een toegestaan programma, bijvoorbeeld bij herinstallatie op een ander station, dan blijft de toestemming gelden. Het wordt herkend aan de inhoud of aan de naam en de geldige handtekening van de maker
- Eigen regels voor programma's, adressen en poorten, desgewenst met einddatum
- Poorten openen, desgewenst alleen voor het thuisnetwerk
- Inkomende TCP-verbindingen blokkeren met één vinkje
- *Alles blokkeren* haalt de pc meteen van het netwerk
- Hele landen en netwerkaanbieders blokkeren, met uitzonderingen voor programma's en adressen
- Overzicht *Privacy*: welk programma hoe regelmatig met welke dienst praat; bekende reclame- en statistiekdiensten zijn gemarkeerd
- *Dreigingsbescherming*: verbindingen met adresbereiken uit openbare blokkeerlijsten vastleggen of blokkeren, met uitzonderingen; standaard uitgeschakeld
- Regels exporteren, importeren en terugzetten naar eerdere versies

Bij de eerste start gelden programma's die in de eerste minuut online zijn als toegestaan. Windows-kerndiensten en verbindingen met het thuisnetwerk gaan zonder vraag naar buiten.

### DNS & adblocker: reclame blokkeren voor de hele pc

![Dashboard van de DNS-bescherming met vragen, blokkeringen en actieve resolvers](img/nl/dns.png)
*Het dashboard van de DNS-bescherming, hier met voorbeeldwaarden.*

- Een aparte Windows-service beantwoordt de DNS-vragen van de hele pc en blokkeert reclame, tracking en gevaarlijke domeinen met filterlijsten (HaGeZi, OISD, AdGuard, StevenBlack of eigen lijsten)
- DNS-resolvers uit een catalogus of handmatig ingevoerd, ook versleuteld via DoH, DoT, DoQ en DNSCrypt, met snelheidsmeting en automatisch overschakelen bij uitval
- **Adaptief – lage latentie**, aanbevolen voor normale verbindingen: geeft de voorkeur aan snelle, stabiele resolvers en vraagt een tweede alleen als de eerste ongewoon traag is
- **Adaptief Plus – wisselvallige verbindingen**, aanbevolen bij veel onderbrekingen of pakketverlies: tot drie resolvers helpen en wachttijden en limieten passen zich aan. Op een stabiele verbinding levert het geen meetbaar voordeel op.
- Eigen regels als tekst in AdGuard-schrijfwijze, blokkeer- en toestaanlijsten, vaste DNS-antwoorden voor losse namen en een tester die toont welke regel geldt en waarom
- Vraaggeschiedenis en overzicht per programma, voor zover Windows het programma prijsgeeft. Alleen op je pc opgeslagen, uit te schakelen.
- Op verzoek afgedwongen voor alle programma's en browsers: bekende andere DNS-servers worden dan geblokkeerd zolang NetMonitor draait
- Omzeilt de adblockdetectie van veel sites: servers die alleen naar een adblocker zoeken blijven bereikbaar, zodat bijvoorbeeld bild.de niet meer doorstuurt. Uit te schakelen of te versterken
- Cache met prefetch, SafeSearch en delen met andere apparaten in het thuisnetwerk
- Instelbaar zijn blokkeermodus (standaard, null-IP, NXDOMAIN, REFUSED of eigen IP), TTL-grenzen, optimistische cache, time-out, bootstrap-DNS-servers en vraaglimiet
- Instellingen, blokkeerlijsten, toestaanlijsten en eigen regels zijn als leesbare `adblock.json` te exporteren, te bewerken en weer te importeren
- API voor dashboards zoals [Homarr](https://homarr.dev/docs/integrations/adguard-home/): voeg hem daar toe als integratie ‘AdGuard Home’ om de cijfers van de advertentieblokker te zien en hem te pauzeren. Standaard uit; gebruikersnaam en wachtwoord kies je in de DNS-instellingen
- Standaard uitgeschakeld. Bij uitschakelen krijgt Windows de oude DNS-server terug.

**Grenzen:** een DNS-filter blokkeert alleen hele domeinen. Reclame in YouTube-video's komt van dezelfde servers als de video's en blijft. Het aantal blokkeringen telt DNS-vragen, geen losse advertenties. Een in de browser vast ingestelde DNS-aanbieder moet je daar uitschakelen.

![Tabblad met eigen regels, een tekstveld en gekleurde regels](img/nl/dns-regeln.png)
*Eigen regels, één per regel.*

### Lijn: bandbreedte verdelen

![Bandbreedteregeling met download en upload](img/nl/bandbreite.png)
*Bandbreedteregeling, hier met voorbeeldwaarden.*

- Verdeelt de lijn eerlijk tussen programma's en houdt wachtrijen kort (volgens de methoden CAKE en FQ-CoDel)
- Per programma: maximale snelheid, gegarandeerd minimum en prioriteit
- Desgewenst automatisch: voorrang voor gestarte games en gereserveerde upload voor OBS en andere streamingprogramma's
- Meet de capaciteit van de lijn met één knop
- Verlaagt vanzelf de snelheid als de reactietijden onder belasting stijgen
- Laat verkeer in het thuisnetwerk met rust

### Lijn: bewaken en testen

![Lijnbewaking met ping, jitter en pakketverlies](img/nl/leitung.png)
*Doorlopende meting naar de router en het internet, hier met voorbeeldwaarden.*

- Ping, jitter en pakketverlies elke seconde, apart voor router en internet
- Bufferbloat-test met een cijfer van A+ tot F: hoe traag wordt de lijn bij volle belasting? Wijst ook op korte pieken (P95).
- Geschiedenis tot 12 maanden, met de programma's die het meest verbruiken
- Herkent spraak- en videogesprekken (Discord, Teams, Zoom, TeamSpeak …) en hun pakketverlies
- Vindt de juiste pakketgrootte (MTU) en stelt TCP-waarden in. De oorspronkelijke TCP-waarden zijn terug te zetten.
- Weekoverzicht van de tijden waarop de verbinding slecht is
- Datalimieten per programma per dag, week en maand, met melding en desgewenst blokkade
- FritzBOX-dashboard met de live doorvoer van de hele aansluiting, internetstatus, verbindingstest en een geschiedenis van het openbare IP-adres

### Lijn: stabiliteitstest

![Stabiliteitstest met de router en twee doelen op internet](img/nl/stabilitaet.png)
*Reactietijden van router en internet vergeleken, hier met voorbeeldwaarden. Elke stip op de lijn is een echt verzoek.*

- Meet meerdere doelen tegelijk, 1 tot 60 minuten of tot je stopt, elke 0,25 tot 5 seconden
- Toont mediaan, P95, schommeling en time-outs, en herkent of een storing bij de router of daarachter zit
- Belastingstest naar keuze: hoe sterk stijgen de reactietijden bij volle download en upload?
- Desgewenst uitgebreide meetwaarden: P99, verdeling, slagingspercentage, tijd tussen uitval, slechtste minuut, trend en herstel na belasting. Ook als CSV of `.cbor.zst`.
- Kan ook de HTTPS-reactietijd van een eigen server meten. Een adres dat met status 204 antwoordt is genoeg.
- Export als CSV en `.cbor.zst`, desgewenst geanonimiseerd

### Diagnose: de fout vinden

![Wifi-weergave met signaalsterkte en kanaalbelasting](img/nl/wlan.png)
*Wifi-weergave, hier met voorbeeldwaarden.*

| Hulpmiddel | Beantwoordt de vraag |
|---|---|
| Snelheidstest | Hoe snel is de lijn, en hoe was het eerder? |
| DNS | Welke DNS-server antwoordt het snelst? |
| DNS-test | Welke DNS-servers ziet het internet, en herkennen ze vervalste antwoorden? |
| Route (traceroute, MTR) | Bij welk station gaan pakketten verloren? Export als CSV. |
| Wifi | Hoe goed is de ontvangst, welk kanaal is vrij? |
| Adapter controleren | Klopt er iets niet met verbinding, DNS, pakketgrootte of kabel? |
| Uitval | Wanneer was de lijn weg, en lag het aan de router of de provider? |
| Sockets | Welk programma houdt welke verbinding open, en in welke TCP-toestand? |
| Belastingpieken | Zijn er pieken van enkele milliseconden die geen secondeweergave laat zien? Een fijne meting vindt ook latentiepieken en mogelijke korte onderbrekingen. |

### Diagnose: DNS-test

![DNS-test met waargenomen resolvers en DNSSEC-controle](img/nl/dnstest.png)
*De DNS-test, hier met voorbeeldwaarden.*

- Toont de ingestelde DNS-servers per adapter en de resolvers die een testserver op internet echt ziet
- Vergelijkt ze desgewenst met de aanbieders die je verwacht. Zo valt op wanneer DNS buiten de VPN om loopt.
- Controleert met geldige en opzettelijk foutieve antwoorden of DNSSEC werkt
- De modus *Lokaal* controleert alleen of de DNS-servers in je thuisnetwerk antwoorden en stuurt niets naar internet. Exports zijn te maskeren.

### Omleiding: proxy's per programma of domein

- Stuurt losse programma's of domeinen via SOCKS5- of HTTP-proxy's, bijvoorbeeld via een draaiende Tor-dienst
- Werkt bij programma's die de Windows-proxy volgen en desgewenst ook bij programma's die hem negeren
- **Geldt niet voor games en UDP-verkeer.** Die gaan nog steeds rechtstreeks het net op.
- Zet bij het uitschakelen de vorige Windows-proxy terug

### Adapters: instellingen met een weg terug

- IP-adres, gateway, DNS, MTU, metriek, stuurprogramma-opties en protocollen op één plek
- Toont vóór het toepassen wat er verandert
- Vraagt daarna of de verbinding nog werkt. Zonder antwoord zet het na 30 seconden de oude waarden terug.
- Dubbelklikken op een adapter toont de apparaten in het netwerk als mesh of lijst, met IP, MAC, fabrikant en eigen namen
- Een apparaattype verschijnt alleen als het apparaat of de FRITZ!Box het noemt of als het eenduidig is. Anders stel je het zelf in.

### Verder nog

<img src="img/nl/widget.png" width="264" alt="Bureaubladwidget met download en upload"> <img src="img/nl/widget-dns.png" width="320" alt="DNS-widget met vier tegels: DNS-vragen, geblokkeerd, filterregels en antwoordtijd">

Een kleine widget op het bureaublad toont download en upload. Daarnaast zijn er een pictogram naast de klok, automatisch starten en meldingen bij nieuwe programma's of uitval. Een tweede widget toont op verzoek de cijfers van de DNS-bescherming in vier tegels.

NetMonitor houdt zichzelf actueel: het downloadt nieuwe versies van GitHub, controleert hun handtekening en installeert ze op een rustig moment. Dit kan worden uitgeschakeld.

### Talen

- Duits, Engels, Spaans, Pools, Grieks, Frans, Italiaans, Portugees, Nederlands, Turks, Tsjechisch, Roemeens en Russisch
- Te kiezen bij *Instellingen*, anders volgt NetMonitor Windows
- Eigen taalpakketten: zet een bestand in de map `lang`, de uitleg staat daar in `README.txt`
- Het installatieprogramma is Duits. Meldingen van Windows of stuurprogramma's worden niet vertaald.

## Systeemeisen

| | Minimum | Aanbevolen |
|---|---|---|
| **Besturingssysteem** | Windows 10 vanaf versie 1809, 64-bits | Windows 11 of een bijgewerkte Windows 10, 64-bits |
| **Processor** | 2 kernen, x64 | 4 kernen of meer, vooral voor de bandbreedteregeling op snelle lijnen |
| **Werkgeheugen** | 4 GB | 8 GB of meer |
| **Vrije schijfruimte** | 300 MB | 500 MB |
| **Beeldscherm** | 1280 × 720 (venster minstens ongeveer 1230 × 700) | 1920 × 1080 |
| **Rechten** | Beheerder | Beheerder |
| **Ook nodig** | [Npcap](https://npcap.com) | Npcap |

**Waar de waarden vandaan komen:** Windows-versie, 64-bits, venstergrootte, beheerdersrechten en Npcap volgen uit het programma en uit Qt 6.10. Het geïnstalleerde programma neemt ongeveer 200 MB in. Processor en werkgeheugen zijn schattingen; op zwakke pc's is niet getest.

**Ter vergelijking:** op een Ryzen 7 5800X3D met weinig verkeer gebruikte NetMonitor ongeveer 60 MB geheugen en minder dan 2 % van één processorthread. Met geopend venster was het ongeveer 230 MB.

## Installatie

1. Start `NetMonitor-Setup.exe`.
2. Ontbreekt Npcap of is het verouderd, dan downloadt het installatieprogramma de huidige versie van npcap.com, controleert de handtekening en start de installatie van Npcap. Daar klik je zelf even doorheen; de gratis uitgave kan niet stil worden geïnstalleerd. Zonder Npcap ontbreken de opgevangen pakketten en dus de hoeveelheden data.
3. Start NetMonitor en bevestig de vraag om beheerdersrechten.

## Goed om te weten

- **Blokkeren, omleiden en bandbreedteregeling werken alleen zolang NetMonitor draait.** De Windows-firewall blijft los daarvan actief. De DNS-bescherming is een aparte service en filtert op verzoek ook zonder NetMonitor door.
- **Dataverbruik:** snelheidstest, bufferbloat-test en kalibratie verbruiken afhankelijk van de snelheid tot 1 GB, de belastingstest in de stabiliteitstest op snelle lijnen meerdere GB. De tests worden verdeeld over servers van Hetzner, Cloudflare, FS IT-Systeme, Clouvider en CESNET.
- **Lijnbewaking:** die stuurt elke seconde een klein testpakket naar je router en naar 1.1.1.1 (Cloudflare), 8.8.8.8 (Google) en 9.9.9.9 (Quad9) en kan worden uitgezet.
- **DNS-test:** bij de externe test ziet de dienst dnscheck.tools de adressen van je DNS-resolvers, en ipify.org ziet je openbare IP. Hij start alleen met een druk op de knop.
- **Opgeslagen gegevens:** instellingen en geschiedenis staan op je pc in `%APPDATA%\NetMonitor`. Metingen van de stabiliteitstest worden na 30 dagen gewist, resultaten van de DNS-test worden helemaal niet opgeslagen. Proxywachtwoorden worden versleuteld opgeslagen.
- **Thuisnetwerk:** Bij het openen van de apparaatweergave bevraagt NetMonitor de apparaten in het eigen netwerk (ARP, Bonjour, UPnP, NetBIOS). Aanmelden bij de FRITZ!Box is vrijwillig, het wachtwoord staat versleuteld op de pc. Noemt de router het openbare IP niet, dan vraagt NetMonitor alleen met jouw toestemming bij Cloudflare na.
- **DNS-bescherming:** de gekozen DNS-resolver ziet de namen die je pc opvraagt. Standaard haalt de service de filterlijsten één keer per dag op bij hun aanbieders; die zien dan je IP-adres.
- **Updates en contacten:** Eenmaal per dag vraagt NetMonitor bij GitHub naar een nieuwe versie. De lijst onder *Privacy* blijft op je pc, wordt na 90 dagen verwijderd en kan worden uitgeschakeld. Staat de *Dreigingsbescherming* aan, dan haalt NetMonitor ongeveer één keer per dag twee openbare blokkeerlijsten op; de aanbieder ziet daarbij je IP-adres.
- **Virusscanner:** de bandbreedteregeling en het omleiden van programma's die de Windows-proxy negeren gebruiken het stuurprogramma WinDivert. Sommige beveiligingsprogramma's blokkeren het.

## Gebruikte onderdelen

Qt 6, [Npcap](https://npcap.com), WinDivert (LGPL v3 of GPL v2), [IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0) en AS-gegevens van [Route Views](https://www.routeviews.org) (CC BY 4.0). De DNS-service is geschreven in Go en gebruikt [dnsproxy](https://github.com/AdguardTeam/dnsproxy) van AdGuard (Apache 2.0). De filterlijsten zijn van hun aanbieders en worden pas bij het inschakelen geladen.

De fabrikantenlijst komt van de IEEE, de logo's van [Simple Icons](https://simpleicons.org) (CC0). Alle merken zijn van hun eigenaren.
