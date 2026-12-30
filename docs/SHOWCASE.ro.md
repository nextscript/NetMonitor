# NetMonitor

[Deutsch](SHOWCASE.de.md) · [English](SHOWCASE.en.md) · [Español](SHOWCASE.es.md) · [Polski](SHOWCASE.pl.md) · [Ελληνικά](SHOWCASE.el.md) · [Français](SHOWCASE.fr.md) · [Italiano](SHOWCASE.it.md) · [Português](SHOWCASE.pt.md) · [Nederlands](SHOWCASE.nl.md) · [Türkçe](SHOWCASE.tr.md) · [Čeština](SHOWCASE.cs.md) · **Română** · [Русский](SHOWCASE.ru.md)

NetMonitor arată ce programe de pe PC-ul tău cu Windows comunică acum și cu cine, și te lasă să intervii: blochezi, redirecționezi, încetinești, măsori. Este un program nativ de desktop (C++ și Qt 6) pentru Windows 10 și 11, versiunea 1.0. Interfața este disponibilă în 13 limbi.

![Vederea rețelei: PC-ul în centru, în jur programele și destinațiile lor](img/ro/netz.png)
*Vederea rețelei. Punctele în mișcare urmează traficul măsurat. Conexiunile și valorile din imagine sunt exemple.*

## Pentru cine este?

**Potrivit pentru**

- **Cei curioși și precauți**, care vor să știe unde se conectează fiecare program și ca cele noi să întrebe înainte de a ieși pe internet.
- **Jucători și cei care sună mult**, când o descărcare crește pingul.
- **Oricine are o linie instabilă** și vrea să afle dacă de vină e cablul, routerul sau furnizorul.
- **Cei pasionați de tehnică**, care vor să regleze adaptoare, DNS, MTU și valori TCP într-un singur loc.

**Mai puțin potrivit pentru**

- **Firme cu multe PC-uri:** nu există administrare centrală.
- **Controlul întregii rețele de acasă:** NetMonitor arată dispozitivele din rețea, dar măsoară și limitează doar PC-ul pe care rulează.
- **Înlocuirea unui antivirus:** nu recunoaște programe dăunătoare.
- **PC-uri fără drepturi de administrator:** programul le cere la pornire.

## Ce poate face

### Rețea: vezi ce se întâmplă

- Toate conexiunile pe programe, ca grafic animat și ca tabel
- Pentru fiecare conexiune: destinație, serviciu, loc aproximativ, operator și volum de date
- Filtre pentru internet, rețeaua de acasă, conexiuni de intrare și active, plus o căutare
- Vedere separată pentru pachete individuale
- Calea conexiunii la un clic: ruta Windows și stațiile intermediare până la celălalt capăt, măsurate cu câteva pachete ICMP. Țintele blocate și ținta din spatele unui proxy nu sunt niciodată interogate.
- Cu clic dreapta în listă sau în grafic: pauză (și pentru 5, 15 sau 60 de minute), blocare, deconectare sau redirecționare

Locurile provin dintr-o bază de date inclusă. Nu se caută nimic pe internet pentru asta.

### Firewall: programele noi întreabă întâi

<img src="img/ro/nachfrage.png" width="430" alt="Întrebare: curl.exe vrea acces la internet">

- Programele necunoscute rămân blocate până răspunzi: *Permite*, *Doar de data asta* sau *Blochează*
- Dacă un program permis se mută, de exemplu la reinstalarea pe altă unitate, permisiunea rămâne valabilă. Este recunoscut după conținut sau după nume și semnătura validă a producătorului
- Reguli proprii pentru programe, adrese și porturi, la dorință cu termen
- Deschiderea porturilor, la dorință doar pentru rețeaua de acasă
- Blocarea conexiunilor TCP de intrare cu o singură bifă
- *Blochează tot* deconectează imediat PC-ul de la rețea
- Blocarea unor țări întregi și a operatorilor de rețea, cu excepții pentru programe și adrese
- Vedere *Confidențialitate*: ce program vorbește cu ce serviciu și cât de regulat; serviciile cunoscute de publicitate și statistică sunt marcate
- *Protecție împotriva amenințărilor*: înregistrează sau blochează conexiunile către intervale de adrese din liste publice de blocare, cu excepții; oprită din start
- Export și import de reguli și revenire la versiuni anterioare

La prima pornire, programele care sunt online în primul minut sunt considerate permise. Serviciile de bază Windows și conexiunile către rețeaua de acasă ies fără întrebare.

### DNS și adblocker: blochează reclamele pe tot PC-ul

![Panoul protecției DNS cu interogări, blocări și servere active](img/ro/dns.png)
*Panoul protecției DNS, aici cu valori de exemplu.*

- Un serviciu Windows separat răspunde la interogările DNS ale întregului PC și blochează reclame, urmărire și domenii periculoase după liste de filtre (HaGeZi, OISD, AdGuard, StevenBlack sau proprii)
- Servere DNS dintr-un catalog sau introduse manual, și criptate prin DoH, DoT, DoQ și DNSCrypt, cu măsurarea vitezei și comutare automată la defecțiune
- **Adaptiv – latență redusă**, recomandat pentru conexiuni normale: preferă servere DNS rapide și stabile și întreabă un al doilea doar când primul este neobișnuit de lent
- **Adaptiv Plus – conexiuni instabile**, recomandat la întreruperi frecvente sau pierderi de pachete: ajută până la trei servere DNS, iar timpii de așteptare și limitele se adaptează. Pe o conexiune stabilă nu aduce un avantaj măsurabil.
- Reguli proprii ca text în sintaxa AdGuard, liste de blocare și liste permise, răspunsuri DNS fixe pentru anumite nume și un tester care arată ce regulă se aplică și de ce
- Istoricul interogărilor și o privire pe programe, în măsura în care Windows dezvăluie programul. Se salvează doar pe PC-ul tău și poate fi oprit.
- La cerere, impusă tuturor programelor și browserelor: serverele DNS străine cunoscute sunt atunci blocate cât timp rulează NetMonitor
- Ocolește detectarea adblock a multor pagini: serverele care caută doar un blocator rămân accesibile, astfel încât bild.de, de exemplu, nu mai redirecționează. Se poate opri sau întări
- Cache cu preîncărcare, SafeSearch și partajare cu alte dispozitive din rețeaua de acasă
- Se pot regla modul de blocare (standard, IP nul, NXDOMAIN, REFUSED sau IP propriu), limitele TTL, cache-ul optimist, timpul de așteptare, serverele DNS bootstrap și limita de interogări
- Setările, listele de blocare, listele permise și regulile proprii pot fi exportate într-un `adblock.json` lizibil, editate și importate din nou
- API pentru panouri precum [Homarr](https://homarr.dev/docs/integrations/adguard-home/): adaugă-l acolo ca integrare „AdGuard Home” pentru a vedea cifrele blocării reclamelor și a o pune în pauză. Dezactivat implicit; numele de utilizator și parola le alegi în setările DNS
- Oprită din fabrică. La oprire, Windows își recapătă vechiul server DNS.

**Limite:** un filtru DNS blochează doar domenii întregi. Reclamele din videoclipurile YouTube vin de pe aceleași servere ca videoclipurile și rămân. Numărul de blocări înseamnă interogări DNS, nu reclame. Un furnizor DNS fixat în browser trebuie oprit acolo.

![Fila regulilor proprii cu un câmp de text și reguli colorate](img/ro/dns-regeln.png)
*Reguli proprii, una pe rând.*

### Linie: împărțirea lățimii de bandă

![Controlul lățimii de bandă cu descărcare și încărcare](img/ro/bandbreite.png)
*Controlul lățimii de bandă, aici cu valori de exemplu.*

- Împarte linia corect între programe și ține cozile scurte (după metodele CAKE și FQ-CoDel)
- Pe program: viteză maximă, minim garantat și prioritate
- Opțional și automat: prioritate pentru jocurile pornite și încărcare rezervată pentru OBS și alte programe de streaming
- Măsoară capacitatea liniei cu un singur buton
- Scade singur viteza când timpii de răspuns cresc sub sarcină
- Nu atinge traficul din rețeaua de acasă

### Linie: monitorizare și teste

![Monitorizarea liniei cu ping, jitter și pierdere de pachete](img/ro/leitung.png)
*Măsurare continuă către router și internet, aici cu valori de exemplu.*

- Ping, jitter și pierdere de pachete în fiecare secundă, separat pentru router și internet
- Test bufferbloat cu notă de la A+ la F: cât de greoaie devine linia la sarcină maximă? Semnalează și vârfurile scurte (P95).
- Istoric de până la 12 luni, cu programele care consumă cel mai mult
- Recunoaște apelurile vocale și video (Discord, Teams, Zoom, TeamSpeak …) și pierderea lor de pachete
- Găsește dimensiunea potrivită a pachetelor (MTU) și reglează valorile TCP. Valorile TCP inițiale pot fi restabilite.
- Privire săptămânală asupra orelor la care conexiunea este proastă
- Limite de date pe program pentru zi, săptămână și lună, cu mesaj și blocare opțională
- Panou FritzBOX cu debitul în timp real al întregii conexiuni, starea internetului, test de conexiune și istoricul adresei IP publice

### Linie: test de stabilitate

![Test de stabilitate cu routerul și două ținte pe internet](img/ro/stabilitaet.png)
*Timpii de răspuns ai routerului și internetului comparați, aici cu valori de exemplu. Fiecare punct de pe linie este o cerere reală.*

- Măsoară mai multe ținte simultan, timp de 1 până la 60 de minute sau până la oprire, la fiecare 0,25 până la 5 secunde
- Arată mediana, P95, variația și lipsa răspunsului și recunoaște dacă o întrerupere este la router sau dincolo de el
- Test de sarcină la alegere: cât cresc timpii de răspuns la descărcare și încărcare maximă?
- Opțional, măsurători avansate: P99, distribuție, rata de succes, timp între căderi, cel mai slab minut, tendință și revenire după sarcină. Și ca CSV sau `.cbor.zst`.
- Poate măsura și timpul de răspuns HTTPS al unui server propriu. Ajunge o adresă care răspunde cu starea 204.
- Export în CSV și `.cbor.zst`, la dorință anonim

### Diagnostic: găsește defectul

![Vedere Wi-Fi cu puterea semnalului și încărcarea canalelor](img/ro/wlan.png)
*Vedere Wi-Fi, aici cu valori de exemplu.*

| Instrument | Răspunde la întrebarea |
|---|---|
| Test de viteză | Cât de rapidă este linia și cum era înainte? |
| DNS | Ce server DNS răspunde cel mai repede? |
| Test DNS | Ce servere DNS vede internetul și recunosc ele răspunsurile falsificate? |
| Rută (traceroute, MTR) | La ce stație se pierd pachete? Export în CSV. |
| Wi-Fi | Cât de bun este semnalul și ce canal este liber? |
| Verifică adaptorul | Este ceva în neregulă cu conexiunea, DNS, dimensiunea pachetelor sau cablul? |
| Căderi | Când a căzut linia și a fost routerul sau furnizorul? |
| Socketuri | Ce program ține deschisă ce conexiune și în ce stare TCP? |
| Vârfuri de sarcină | Există vârfuri de câteva milisecunde pe care niciun afișaj pe secundă nu le arată? O măsurare fină găsește și vârfuri de latență și posibile întreruperi scurte. |

### Diagnostic: test DNS

![Test DNS cu resolverele observate și verificarea DNSSEC](img/ro/dnstest.png)
*Testul DNS, aici cu valori de exemplu.*

- Arată serverele DNS setate pe fiecare adaptor și resolverele pe care un server de test de pe internet le vede cu adevărat
- La dorință le compară cu furnizorii pe care îi aștepți. Așa se observă când DNS ocolește VPN-ul.
- Verifică prin răspunsuri valide și intenționat greșite dacă DNSSEC funcționează
- Modul *Local* verifică doar dacă serverele DNS din rețeaua ta de acasă răspund și nu trimite nimic pe internet. Exporturile pot fi mascate.

### Redirecționare: proxy pe program sau domeniu

- Trimite programe sau domenii prin proxy SOCKS5 sau HTTP, de exemplu printr-un serviciu Tor pornit
- Funcționează cu programele care respectă proxy-ul Windows și, la cerere, și cu cele care îl ignoră
- **Nu se aplică jocurilor și traficului UDP.** Acestea ies în continuare direct.
- La oprire restabilește proxy-ul Windows anterior

### Adaptoare: setări cu cale de întoarcere

- Adresă IP, gateway, DNS, MTU, metrică, opțiuni de driver și protocoale într-un singur loc
- Arată ce se va schimba înainte de aplicare
- Apoi întreabă dacă mai merge conexiunea. Fără răspuns, după 30 de secunde restabilește valorile vechi.
- Dublu clic pe un adaptor arată dispozitivele din rețea ca mesh sau listă, cu IP, MAC, producător și nume proprii
- Tipul dispozitivului apare doar dacă îl spune dispozitivul sau FRITZ!Box ori dacă este fără echivoc. Altfel îl stabilești tu.

### În plus

<img src="img/ro/widget.png" width="264" alt="Widget de desktop cu descărcare și încărcare"> <img src="img/ro/widget-dns.png" width="320" alt="Widget DNS cu patru plăci: interogări DNS, blocate, reguli de filtrare și timp de răspuns">

Un mic widget pe desktop arată descărcarea și încărcarea. Mai există o pictogramă lângă ceas, pornire automată și notificări pentru programe noi sau căderi. Un al doilea widget, opțional, arată cifrele protecției DNS în patru plăci.

NetMonitor se ține singur la zi: descarcă versiunile noi de pe GitHub, le verifică semnătura și le instalează într-un moment liniștit. Se poate dezactiva.

### Limbi

- Germană, engleză, spaniolă, poloneză, greacă, franceză, italiană, portugheză, neerlandeză, turcă, cehă, română și rusă
- Se alege în *Setări*, altfel NetMonitor urmează Windows
- Pachete de limbă proprii: pune un fișier în dosarul `lang`, instrucțiunile sunt acolo în `README.txt`
- Programul de instalare este în germană. Mesajele venite de la Windows sau de la drivere nu sunt traduse.

## Cerințe de sistem

| | Minim | Recomandat |
|---|---|---|
| **Sistem de operare** | Windows 10 de la versiunea 1809, 64 de biți | Windows 11 sau un Windows 10 actualizat, 64 de biți |
| **Procesor** | 2 nuclee, x64 | 4 nuclee sau mai multe, mai ales pentru controlul lățimii de bandă pe linii rapide |
| **Memorie** | 4 GB | 8 GB sau mai mult |
| **Spațiu liber pe disc** | 300 MB | 500 MB |
| **Ecran** | 1280 × 720 (fereastră de cel puțin circa 1230 × 700) | 1920 × 1080 |
| **Drepturi** | Administrator | Administrator |
| **Suplimentar** | [Npcap](https://npcap.com) | Npcap |

**De unde vin valorile:** versiunea Windows, cei 64 de biți, dimensiunea ferestrei, drepturile de administrator și Npcap rezultă din program și din Qt 6.10. Programul instalat ocupă circa 200 MB. Procesorul și memoria sunt estimări; nu s-a testat pe PC-uri slabe.

**Pentru orientare:** pe un Ryzen 7 5800X3D cu trafic redus, NetMonitor a folosit circa 60 MB de memorie și sub 2 % dintr-un fir de procesor. Cu fereastra deschisă au fost circa 230 MB.

## Instalare

1. Pornește `NetMonitor-Setup.exe`.
2. Dacă Npcap lipsește sau este vechi, programul de instalare descarcă versiunea curentă de pe npcap.com, îi verifică semnătura și pornește instalarea Npcap. Acolo dai tu câteva clicuri; ediția gratuită nu se poate instala silențios. Fără Npcap lipsesc pachetele capturate și deci volumele de date.
3. Pornește NetMonitor și confirmă cererea de administrator.

## Bine de știut

- **Blocarea, redirecționarea și controlul lățimii de bandă acționează doar cât timp rulează NetMonitor.** Firewallul Windows rămâne activ independent. Protecția DNS este un serviciu separat și, la cerere, filtrează în continuare și fără NetMonitor.
- **Consum de date:** testul de viteză, testul bufferbloat și calibrarea consumă în funcție de viteză până la 1 GB, iar testul de sarcină din testul de stabilitate mai mulți GB pe linii rapide. Testele se împart pe servere Hetzner, Cloudflare, FS IT-Systeme, Clouvider și CESNET.
- **Monitorizarea liniei:** trimite în fiecare secundă un mic pachet de test către routerul tău și către 1.1.1.1 (Cloudflare), 8.8.8.8 (Google) și 9.9.9.9 (Quad9) și poate fi oprită.
- **Test DNS:** la testul extern, serviciul dnscheck.tools vede adresele resolverelor tale DNS, iar ipify.org vede IP-ul tău public. Pornește doar la apăsarea butonului.
- **Date salvate:** setările și istoricul se află pe PC-ul tău în `%APPDATA%\NetMonitor`. Măsurătorile testului de stabilitate se șterg după 30 de zile, iar rezultatele testului DNS nu se salvează deloc. Parolele de proxy se salvează criptat.
- **Rețeaua de acasă:** La deschiderea vederii cu dispozitive, NetMonitor le interoghează pe cele din rețeaua proprie (ARP, Bonjour, UPnP, NetBIOS). Autentificarea la FRITZ!Box este opțională, iar parola este salvată criptat pe PC. Dacă routerul nu spune IP-ul public, NetMonitor întreabă Cloudflare doar cu acordul tău.
- **Protecție DNS:** serverul DNS ales vede numele pe care le caută PC-ul tău. Implicit, serviciul descarcă listele de filtre de la furnizorii lor o dată pe zi; aceștia îți văd atunci adresa IP.
- **Actualizări și contacte:** O dată pe zi NetMonitor întreabă GitHub de o versiune nouă. Lista din *Confidențialitate* rămâne pe PC-ul tău, se șterge după 90 de zile și se poate dezactiva. Cu *Protecția împotriva amenințărilor* pornită, NetMonitor descarcă aproximativ o dată pe zi două liste publice de blocare; furnizorul lor vede atunci adresa ta IP.
- **Antivirus:** controlul lățimii de bandă și redirecționarea programelor care ignoră proxy-ul Windows folosesc driverul WinDivert. Unele programe de protecție îl blochează.

## Componente folosite

Qt 6, [Npcap](https://npcap.com), WinDivert (LGPL v3 sau GPL v2), [IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0) și date AS de la [Route Views](https://www.routeviews.org) (CC BY 4.0). Serviciul DNS este scris în Go și folosește [dnsproxy](https://github.com/AdguardTeam/dnsproxy) de la AdGuard (Apache 2.0). Listele de filtre aparțin furnizorilor lor și se descarcă abia la pornire.

Lista producătorilor provine de la IEEE, siglele de la [Simple Icons](https://simpleicons.org) (CC0). Toate mărcile aparțin proprietarilor lor.
