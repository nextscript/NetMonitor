# NetMonitor

[Deutsch](SHOWCASE.de.md) · [English](SHOWCASE.en.md) · [Español](SHOWCASE.es.md) · [Polski](SHOWCASE.pl.md) · [Ελληνικά](SHOWCASE.el.md) · [Français](SHOWCASE.fr.md) · [Italiano](SHOWCASE.it.md) · [Português](SHOWCASE.pt.md) · [Nederlands](SHOWCASE.nl.md) · [Türkçe](SHOWCASE.tr.md) · **Čeština** · [Română](SHOWCASE.ro.md) · [Русский](SHOWCASE.ru.md)

NetMonitor ukazuje, které programy na vašem počítači s Windows právě s kým komunikují, a umožní vám zasáhnout: blokovat, přesměrovat, zpomalit, měřit. Je to nativní program pro plochu (C++ a Qt 6) pro Windows 10 a 11, verze 1.0. Rozhraní je k dispozici ve 13 jazycích.

![Zobrazení sítě: uprostřed počítač, kolem programy a jejich protějšky](img/cs/netz.png)
*Zobrazení sítě. Pohyblivé body sledují naměřený provoz. Připojení a hodnoty na obrázku jsou příklady.*

## Pro koho se hodí?

**Dobře se hodí pro**

- **Zvědavé a opatrné**, kteří chtějí vědět, kam se který program připojuje, a nové programy pouštět na internet až po dotazu.
- **Hráče a lidi, kteří hodně volají**, když jim stahování zvedá ping.
- **Každého s nestabilní linkou**, kdo chce zjistit, zda je chyba v kabelu, routeru nebo u poskytovatele.
- **Technicky zaměřené**, kteří chtějí nastavit adaptéry, DNS, MTU a hodnoty TCP na jednom místě.

**Méně se hodí pro**

- **Firmy s mnoha počítači:** chybí centrální správa.
- **Řízení celé domácí sítě:** NetMonitor ukazuje zařízení v domácí síti, měří a omezuje ale jen PC, na kterém běží.
- **Náhradu antiviru:** nerozpozná škodlivý software.
- **Počítače bez práv správce:** program je při spuštění vyžaduje.

## Co umí

### Síť: vidět, co se děje

- Všechna připojení podle programů, jako pohyblivá grafika i jako tabulka
- U každého připojení: protějšek, služba, přibližné místo, provozovatel a množství dat
- Filtry pro internet, domácí síť, příchozí a právě aktivní připojení a k tomu hledání
- Vlastní zobrazení jednotlivých paketů
- Cesta spojení na kliknutí: trasa Windows a mezistanice až k protistraně, změřené několika pakety ICMP. Blokované cíle ani cíl za proxy se nikdy nedotazují.
- Pravým tlačítkem v seznamu nebo grafice: pozastavit (i na 5, 15 nebo 60 minut), blokovat, odpojit nebo přesměrovat

Místa pocházejí z přiložené databáze. Nic se kvůli tomu nezjišťuje na internetu.

### Firewall: nové programy se nejdřív zeptají

<img src="img/cs/nachfrage.png" width="430" alt="Dotaz: curl.exe chce na internet">

- Neznámé programy zůstávají blokované, dokud neodpovíte: *Povolit*, *Jen tentokrát* nebo *Blokovat*
- Když se povolený program přesune, například při nové instalaci na jiný disk, povolení platí dál. Pozná se podle obsahu nebo podle názvu a platného podpisu výrobce
- Vlastní pravidla pro programy, adresy a porty, na přání s časovým omezením
- Otevření portů, na přání jen pro domácí síť
- Blokování příchozích připojení TCP jedním zaškrtnutím
- *Blokovat vše* okamžitě odpojí počítač od sítě
- Blokování celých zemí a síťových operátorů s výjimkami pro programy a adresy
- Přehled *Soukromí*: který program jak pravidelně mluví s kterou službou; známé reklamní a statistické služby jsou označené
- *Ochrana před hrozbami*: zaznamenávání nebo blokování spojení s rozsahy adres z veřejných seznamů blokovaných adres, s výjimkami; z výroby vypnutá
- Export a import pravidel a návrat k dřívějším verzím

Při prvním spuštění se programy, které jsou online v první minutě, považují za povolené. Základní služby Windows a připojení do domácí sítě odcházejí bez dotazu.

### DNS a adblocker: blokování reklam v celém počítači

![Přehled ochrany DNS s dotazy, blokováním a aktivními servery](img/cs/dns.png)
*Přehled ochrany DNS, zde s ukázkovými hodnotami.*

- Samostatná služba Windows odpovídá na dotazy DNS celého počítače a blokuje reklamy, sledování a nebezpečné domény podle seznamů filtrů (HaGeZi, OISD, AdGuard, StevenBlack nebo vlastních)
- DNS servery z katalogu nebo zadané ručně, i šifrovaně přes DoH, DoT, DoQ a DNSCrypt, s měřením rychlosti a automatickým přepnutím při výpadku
- **Adaptivně – nízká latence**, doporučeno pro běžná připojení: upřednostňuje rychlé a stabilní DNS servery a druhého se ptá, jen když je první neobvykle pomalý
- **Adaptivně plus – nestálá připojení**, doporučeno při častých výpadcích nebo ztrátě paketů: pomáhají až tři DNS servery a čekací doby i limity se přizpůsobují. Na stabilním připojení nepřináší měřitelnou výhodu.
- Vlastní pravidla jako text v syntaxi AdGuard, seznamy blokování a povolených, pevné odpovědi DNS pro jednotlivé názvy a tester, který ukáže, které pravidlo platí a proč
- Historie dotazů a přehled podle programů, pokud Windows program prozradí. Ukládá se jen na vašem počítači a lze ji vypnout.
- Na přání vynuceno pro všechny programy a prohlížeče: známé cizí DNS servery jsou pak blokované, dokud běží NetMonitor
- Obchází detekci adblocku na mnoha stránkách: servery, které jen hledají blokování reklam, zůstávají dostupné, takže například bild.de už nepřesměruje. Lze vypnout i zesílit
- Mezipaměť s předběžným načítáním, SafeSearch a sdílení s dalšími zařízeními v domácí síti
- Nastavit lze režim blokování (výchozí, nulová IP, NXDOMAIN, REFUSED nebo vlastní IP), limity TTL, optimistickou mezipaměť, časový limit, bootstrap DNS servery a limit dotazů
- Nastavení, seznamy blokování a povolených a vlastní pravidla lze exportovat do čitelného souboru `adblock.json`, upravit a znovu importovat
- API pro nástěnky jako [Homarr](https://homarr.dev/docs/integrations/adguard-home/): přidej ho tam jako integraci „AdGuard Home“, uvidíš čísla blokování reklam a můžeš ho pozastavit. Ve výchozím stavu vypnuté; jméno a heslo zvolíš v nastavení DNS
- Ve výchozím stavu vypnuto. Při vypnutí dostanou Windows zpět starý DNS server.

**Omezení:** filtr DNS blokuje jen celé domény. Reklamy ve videích na YouTube přicházejí ze stejných serverů jako videa a zůstanou. Počet blokování znamená dotazy DNS, ne jednotlivé reklamy. Poskytovatele DNS pevně nastaveného v prohlížeči je nutné vypnout tam.

![Karta vlastních pravidel s textovým polem a barevně odlišenými pravidly](img/cs/dns-regeln.png)
*Vlastní pravidla, jedno na řádek.*

### Linka: rozdělení šířky pásma

![Řízení šířky pásma se stahováním a odesíláním](img/cs/bandbreite.png)
*Řízení šířky pásma, zde s ukázkovými hodnotami.*

- Dělí linku spravedlivě mezi programy a drží krátké fronty (podle metod CAKE a FQ-CoDel)
- Pro každý program: nejvyšší rychlost, zaručené minimum a priorita
- Volitelně automaticky: přednost pro spuštěné hry a rezervované odesílání pro OBS a další streamovací programy
- Změří kapacitu linky jedním tlačítkem
- Sám sníží rychlost, když při zátěži rostou doby odezvy
- Provozu v domácí síti se nedotýká

### Linka: sledování a testy

![Sledování linky s pingem, jitterem a ztrátou paketů](img/cs/leitung.png)
*Průběžné měření k routeru a do internetu, zde s ukázkovými hodnotami.*

- Ping, jitter a ztráta paketů každou sekundu, zvlášť pro router a internet
- Test bufferbloatu se známkou od A+ do F: jak moc linka zpomalí při plné zátěži? Upozorní i na krátké špičky (P95).
- Historie až 12 měsíců s programy, které spotřebují nejvíc
- Rozpozná hlasové a video hovory (Discord, Teams, Zoom, TeamSpeak …) a jejich ztrátu paketů
- Najde vhodnou velikost paketů (MTU) a nastaví hodnoty TCP. Původní hodnoty TCP lze obnovit.
- Týdenní přehled hodin, kdy je připojení špatné
- Datové limity pro programy na den, týden a měsíc, s hlášením a volitelným blokováním
- Přehled FritzBOX s aktuální propustností celého připojení, stavem internetu, testem spojení a historií veřejné IP adresy

### Linka: test stability

![Test stability s routerem a dvěma cíli na internetu](img/cs/stabilitaet.png)
*Porovnání dob odezvy routeru a internetu, zde s ukázkovými hodnotami. Každý bod na lince je skutečný požadavek.*

- Měří více cílů najednou, 1 až 60 minut nebo do zastavení, každých 0,25 až 5 sekund
- Ukazuje medián, P95, kolísání a vypršení času a pozná, zda je výpadek u routeru, nebo až za ním
- Volitelný test zátěže: o kolik vzrostou doby odezvy při plném stahování a odesílání?
- Na přání rozšířené hodnoty: P99, rozložení, úspěšnost, doba mezi výpadky, nejhorší minuta, trend a zotavení po zátěži. Také jako CSV nebo `.cbor.zst`.
- Umí měřit i dobu odezvy HTTPS vlastního serveru. Stačí adresa, která odpoví stavem 204.
- Export do CSV a `.cbor.zst`, na přání anonymně

### Diagnostika: najít chybu

![Zobrazení Wi-Fi se silou signálu a vytížením kanálů](img/cs/wlan.png)
*Zobrazení Wi-Fi, zde s ukázkovými hodnotami.*

| Nástroj | Odpovídá na otázku |
|---|---|
| Test rychlosti | Jak rychlá je linka a jaká byla dřív? |
| DNS | Který server DNS odpovídá nejrychleji? |
| Test DNS | Které servery DNS vidí internet a poznají podvržené odpovědi? |
| Trasa (traceroute, MTR) | Na které zastávce se ztrácejí pakety? Export do CSV. |
| Wi-Fi | Jak dobrý je příjem a který kanál je volný? |
| Kontrola adaptéru | Je něco v nepořádku s připojením, DNS, velikostí paketů nebo kabelem? |
| Výpadky | Kdy linka vypadla a mohl za to router, nebo poskytovatel? |
| Sokety | Který program drží které spojení otevřené a v jakém stavu TCP? |
| Špičky zatížení | Vyskytují se špičky dlouhé pár milisekund, které sekundový ukazatel neukáže? Jemné měření najde i špičky odezvy a možná krátká přerušení. |

### Diagnostika: test DNS

![Test DNS s pozorovanými resolvery a kontrolou DNSSEC](img/cs/dnstest.png)
*Test DNS, zde s ukázkovými hodnotami.*

- Ukazuje servery DNS nastavené na každém adaptéru a resolvery, které testovací server na internetu skutečně vidí
- Na přání je porovná s poskytovateli, které očekáváte. Tak se pozná, když DNS obchází VPN.
- Platnými a záměrně vadnými odpověďmi ověří, zda funguje DNSSEC
- Režim *Místní* jen ověří, zda servery DNS ve vaší domácí síti odpovídají, a nic neposílá do internetu. Exporty lze maskovat.

### Přesměrování: proxy podle programu nebo domény

- Posílá jednotlivé programy nebo domény přes proxy SOCKS5 nebo HTTP, například přes běžící službu Tor
- Funguje u programů, které respektují proxy Windows, a volitelně i u těch, které ji ignorují
- **Neplatí pro hry a provoz UDP.** Ty jdou dál přímo do sítě.
- Při vypnutí obnoví předchozí proxy Windows

### Adaptéry: nastavení s cestou zpět

- Adresa IP, brána, DNS, MTU, metrika, volby ovladače a protokoly na jednom místě
- Před použitím ukáže, co se změní
- Potom se zeptá, zda připojení ještě funguje. Bez odpovědi po 30 sekundách vrátí staré hodnoty.
- Dvojklik na adaptér ukáže zařízení v síti jako mesh nebo seznam, s IP, MAC, výrobcem a vlastními názvy
- Typ zařízení se zobrazí, jen když ho uvede zařízení nebo FRITZ!Box, nebo když je jednoznačný. Jinak ho nastavíte sami.

### A navíc

<img src="img/cs/widget.png" width="264" alt="Widget na ploše se stahováním a odesíláním"> <img src="img/cs/widget-dns.png" width="320" alt="Widget DNS se čtyřmi dlaždicemi: dotazy DNS, blokováno, pravidla filtrů a doba odezvy">

Malý widget na ploše ukazuje stahování a odesílání. K tomu ikona vedle hodin, automatické spouštění a upozornění na nové programy nebo výpadky. Druhý, volitelný widget ukazuje čísla ochrany DNS ve čtyřech dlaždicích.

NetMonitor se sám udržuje aktuální: stahuje nové verze z GitHubu, kontroluje jejich podpis a instaluje je v klidné chvíli. Lze to vypnout.

### Jazyky

- Němčina, angličtina, španělština, polština, řečtina, francouzština, italština, portugalština, nizozemština, turečtina, čeština, rumunština a ruština
- Volí se v části *Nastavení*, jinak se NetMonitor řídí podle Windows
- Vlastní jazykové balíčky: vložte soubor do složky `lang`, návod je tam v `README.txt`
- Instalátor je v němčině. Hlášení z Windows nebo ovladačů se nepřekládají.

## Systémové požadavky

| | Minimum | Doporučeno |
|---|---|---|
| **Operační systém** | Windows 10 od verze 1809, 64 bitů | Windows 11 nebo aktuální Windows 10, 64 bitů |
| **Procesor** | 2 jádra, x64 | 4 jádra nebo více, hlavně pro řízení šířky pásma na rychlých linkách |
| **Paměť** | 4 GB | 8 GB nebo více |
| **Volné místo na disku** | 300 MB | 500 MB |
| **Obrazovka** | 1280 × 720 (okno alespoň asi 1230 × 700) | 1920 × 1080 |
| **Oprávnění** | Správce | Správce |
| **Navíc** | [Npcap](https://npcap.com) | Npcap |

**Odkud hodnoty pocházejí:** verze Windows, 64 bitů, velikost okna, práva správce a Npcap vyplývají z programu a z Qt 6.10. Nainstalovaný program zabírá asi 200 MB. Procesor a paměť jsou odhady, na slabých počítačích se netestovalo.

**Pro představu:** na Ryzen 7 5800X3D při malém provozu potřeboval NetMonitor asi 60 MB paměti a méně než 2 % jednoho vlákna procesoru. S otevřeným oknem to bylo asi 230 MB.

## Instalace

1. Spusťte `NetMonitor-Setup.exe`.
2. Pokud Npcap chybí nebo je zastaralý, instalátor stáhne aktuální verzi z npcap.com, ověří její podpis a spustí instalátor Npcap. Tím krátce proklikáte sami; bezplatné vydání nelze instalovat potichu. Bez Npcap chybí zachycené pakety, a tedy i množství dat.
3. Spusťte NetMonitor a potvrďte dotaz na práva správce.

## Dobré vědět

- **Blokování, přesměrování a řízení šířky pásma působí jen tehdy, když NetMonitor běží.** Firewall Windows zůstává nezávisle aktivní. Ochrana DNS je samostatná služba a na přání filtruje dál i bez NetMonitoru.
- **Spotřeba dat:** test rychlosti, test bufferbloatu a kalibrace spotřebují podle rychlosti až 1 GB, test zátěže v testu stability na rychlých linkách několik GB. Testy se rozdělují na servery Hetzner, Cloudflare, FS IT-Systeme, Clouvider a CESNET.
- **Sledování linky:** každou sekundu posílá malý testovací paket na váš router a na 1.1.1.1 (Cloudflare), 8.8.8.8 (Google) a 9.9.9.9 (Quad9) a lze je vypnout.
- **Test DNS:** při externím testu vidí služba dnscheck.tools adresy vašich resolverů DNS a ipify.org vaši veřejnou IP. Spustí se jen stiskem tlačítka.
- **Uložená data:** nastavení a historie jsou ve vašem počítači v `%APPDATA%\NetMonitor`. Měření testu stability se po 30 dnech mažou, výsledky testu DNS se vůbec neukládají. Hesla k proxy se ukládají šifrovaně.
- **Domácí síť:** Při otevření přehledu zařízení se NetMonitor dotazuje zařízení ve vlastní síti (ARP, Bonjour, UPnP, NetBIOS). Přihlášení k FRITZ!Boxu je dobrovolné a heslo je v PC uloženo šifrovaně. Pokud router veřejnou IP nesdělí, ptá se NetMonitor služby Cloudflare jen s vaším souhlasem.
- **Ochrana DNS:** vybraný DNS server vidí názvy, na které se váš počítač ptá. Služba ve výchozím stavu stahuje seznamy filtrů od jejich poskytovatelů jednou denně; ti přitom vidí vaši IP adresu.
- **Aktualizace a kontakty:** Jednou denně se NetMonitor ptá GitHubu na novou verzi. Seznam v části *Soukromí* zůstává ve vašem PC, po 90 dnech se smaže a lze ho vypnout. Je-li *Ochrana před hrozbami* zapnutá, stahuje NetMonitor zhruba jednou denně dva veřejné seznamy blokovaných adres; jejich poskytovatel přitom vidí tvou IP adresu.
- **Antivirus:** řízení šířky pásma a přesměrování programů, které ignorují proxy Windows, používají ovladač WinDivert. Některé ochranné programy ho blokují.

## Použité součásti

Qt 6, [Npcap](https://npcap.com), WinDivert (LGPL v3 nebo GPL v2), [IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0) a data AS z [Route Views](https://www.routeviews.org) (CC BY 4.0). Služba DNS je napsaná v Go a používá [dnsproxy](https://github.com/AdguardTeam/dnsproxy) od AdGuard (Apache 2.0). Seznamy filtrů patří svým poskytovatelům a stahují se až po zapnutí.

Seznam výrobců pochází od IEEE, loga ze [Simple Icons](https://simpleicons.org) (CC0). Všechny ochranné známky patří jejich vlastníkům.
