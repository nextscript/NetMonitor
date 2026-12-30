# NetMonitor

[Deutsch](SHOWCASE.de.md) · [English](SHOWCASE.en.md) · [Español](SHOWCASE.es.md) · [Polski](SHOWCASE.pl.md) · [Ελληνικά](SHOWCASE.el.md) · [Français](SHOWCASE.fr.md) · **Italiano** · [Português](SHOWCASE.pt.md) · [Nederlands](SHOWCASE.nl.md) · [Türkçe](SHOWCASE.tr.md) · [Čeština](SHOWCASE.cs.md) · [Română](SHOWCASE.ro.md) · [Русский](SHOWCASE.ru.md)

NetMonitor mostra quali programmi del tuo PC Windows stanno comunicando e con chi, e ti lascia intervenire: bloccare, reindirizzare, rallentare, misurare. È un programma desktop nativo (C++ e Qt 6) per Windows 10 e 11, versione 1.0. L'interfaccia è disponibile in 13 lingue.

![Vista rete: il PC al centro, intorno i programmi e le loro destinazioni](img/it/netz.png)
*La vista rete. I punti in movimento seguono il traffico misurato. Le connessioni e i valori nell'immagine sono esempi.*

## Per chi è adatto?

**Adatto a**

- **Curiosi e prudenti** che vogliono sapere dove si collega ogni programma e che i nuovi chiedano prima di andare su Internet.
- **Chi gioca e chi chiama molto**, quando un download fa salire il ping.
- **Chiunque abbia una linea instabile** e voglia capire se dipende dal cavo, dal router o dal provider.
- **Appassionati di tecnica** che vogliono regolare schede, DNS, MTU e valori TCP in un unico posto.

**Meno adatto a**

- **Aziende con molti PC:** non c'è una gestione centrale.
- **Controllare tutta la rete domestica:** NetMonitor mostra i dispositivi della rete, ma misura e limita solo il PC su cui gira.
- **Sostituire un antivirus:** non riconosce software dannoso.
- **PC senza diritti di amministratore:** il programma li chiede all'avvio.

## Cosa sa fare

### Rete: vedere cosa succede

- Tutte le connessioni per programma, come grafico animato e come tabella
- Per ogni connessione: destinazione, servizio, luogo approssimativo, operatore e quantità di dati
- Filtri per Internet, rete di casa, connessioni in entrata e attive, più una ricerca
- Vista separata per i singoli pacchetti
- Percorso della connessione con un clic: rotta di Windows e stazioni intermedie fino alla controparte, misurate con pochi pacchetti ICMP. Le destinazioni bloccate e quella dietro un proxy non vengono mai interrogate.
- Con il clic destro nell'elenco o nel grafico: mettere in pausa (anche per 5, 15 o 60 minuti), bloccare, scollegare o reindirizzare

I luoghi provengono da un database incluso. Non viene cercato nulla su Internet.

### Firewall: i nuovi programmi chiedono prima

<img src="img/it/nachfrage.png" width="430" alt="Richiesta: curl.exe vuole accedere a Internet">

- I programmi sconosciuti restano bloccati finché non rispondi: *Consenti*, *Solo questa volta* o *Blocca*
- Se un programma consentito si sposta, ad esempio reinstallandolo su un’altra unità, il permesso resta valido. Viene riconosciuto dal contenuto oppure dal nome e dalla firma valida del produttore
- Regole personali per programmi, indirizzi e porte, volendo con scadenza
- Apertura di porte, volendo solo per la rete di casa
- Blocco delle connessioni TCP in entrata con una casella
- *Blocca tutto* scollega subito il PC dalla rete
- Bloccare interi paesi e operatori di rete, con eccezioni per programmi e indirizzi
- Vista *Privacy*: quale programma parla con quale servizio e con che regolarità; i servizi noti di pubblicità e statistiche sono evidenziati
- *Protezione dalle minacce*: registrare o bloccare le connessioni verso intervalli di indirizzi di elenchi di blocco pubblici, con eccezioni; disattivata all'inizio
- Esportare e importare le regole o tornare a versioni precedenti

Al primo avvio i programmi online nel primo minuto sono considerati consentiti. I servizi di base di Windows e le connessioni alla rete di casa escono senza chiedere.

### DNS e adblocker: bloccare la pubblicità su tutto il PC

![Dashboard della protezione DNS con richieste, blocchi e resolver attivi](img/it/dns.png)
*La dashboard della protezione DNS, qui con valori di esempio.*

- Un servizio Windows separato risponde alle richieste DNS di tutto il PC e blocca pubblicità, tracciamento e domini pericolosi in base a liste di filtri (HaGeZi, OISD, AdGuard, StevenBlack o tue)
- Resolver DNS da un catalogo o inseriti a mano, anche cifrati con DoH, DoT, DoQ e DNSCrypt, con misura della velocità e passaggio automatico in caso di guasto
- **Adattivo – bassa latenza**, consigliato per connessioni normali: preferisce resolver veloci e stabili e ne interroga un secondo solo quando il primo è insolitamente lento
- **Adattivo Plus – connessioni instabili**, consigliato in caso di interruzioni frequenti o perdita di pacchetti: aiutano fino a tre resolver e i tempi di attesa si adattano. Su una connessione stabile non porta vantaggi misurabili.
- Regole personali come testo con la sintassi AdGuard, liste di blocco e liste consentite, risposte DNS fisse per singoli nomi e una prova che mostra quale regola vale e perché
- Cronologia delle richieste e panoramica per programma, per quanto Windows riveli il programma. Salvata solo sul tuo PC, disattivabile.
- Su richiesta imposta a tutti i programmi e browser: i server DNS estranei noti vengono allora bloccati finché NetMonitor è in esecuzione
- Aggira il rilevamento dell’adblock di molti siti: i server che cercano solo un blocco pubblicità restano raggiungibili, così bild.de, ad esempio, non reindirizza più. Disattivabile o potenziabile
- Cache con precaricamento, SafeSearch e condivisione con altri dispositivi della rete domestica
- Regolabili: modalità di blocco (standard, IP nullo, NXDOMAIN, REFUSED o IP personalizzato), limiti TTL, cache ottimistica, timeout, server DNS di bootstrap e limite di richieste
- Impostazioni, liste di blocco, liste consentite e regole personali si possono esportare in un `adblock.json` leggibile, modificare e importare di nuovo
- API per dashboard come [Homarr](https://homarr.dev/docs/integrations/adguard-home/): aggiungila lì come integrazione «AdGuard Home» per vedere i numeri del blocco pubblicità e metterlo in pausa. Disattivata di base; nome utente e password si scelgono nelle impostazioni DNS
- Disattivata in origine. Disattivandola, Windows riottiene il suo vecchio server DNS.

**Limiti:** un filtro DNS blocca solo domini interi. La pubblicità nei video di YouTube arriva dagli stessi server dei video e resta. Il numero di blocchi conta richieste DNS, non singoli annunci. Un provider DNS fissato nel browser va disattivato lì.

![Scheda delle regole personali con un campo di testo e regole colorate](img/it/dns-regeln.png)
*Regole personali, una per riga.*

### Linea: distribuire la banda

![Controllo della banda con download e upload](img/it/bandbreite.png)
*Controllo della banda, qui con valori di esempio.*

- Divide la linea in modo equo tra i programmi e tiene corte le code (secondo i metodi CAKE e FQ-CoDel)
- Per programma: velocità massima, minimo garantito e priorità
- A scelta e in automatico: precedenza ai giochi avviati e upload riservato a OBS e ad altri programmi di streaming
- Misura la capacità della linea con un pulsante
- Abbassa da solo la velocità quando sotto carico i tempi di risposta aumentano
- Non tocca il traffico della rete di casa

### Linea: monitorare e provare

![Monitoraggio della linea con ping, jitter e perdita di pacchetti](img/it/leitung.png)
*Misura continua verso il router e Internet, qui con valori di esempio.*

- Ping, jitter e perdita di pacchetti ogni secondo, separati per router e Internet
- Test bufferbloat con voto da A+ a F: quanto diventa lenta la linea a pieno carico? Segnala anche i picchi brevi (P95).
- Cronologia fino a 12 mesi, con i programmi che consumano di più
- Riconosce le chiamate vocali e video (Discord, Teams, Zoom, TeamSpeak …) e la loro perdita di pacchetti
- Trova la dimensione giusta dei pacchetti (MTU) e regola i valori TCP. I valori TCP originali si possono ripristinare.
- Panoramica settimanale degli orari in cui la connessione è cattiva
- Limiti di dati per programma al giorno, alla settimana e al mese, con avviso e blocco facoltativo
- Dashboard FritzBOX con la velocità in tempo reale dell'intera connessione, stato di Internet, prova di connessione e cronologia dell'indirizzo IP pubblico

### Linea: test di stabilità

![Test di stabilità con il router e due destinazioni su Internet](img/it/stabilitaet.png)
*Tempi di risposta di router e Internet a confronto, qui con valori di esempio. Ogni punto sulla linea è una richiesta reale.*

- Misura più destinazioni insieme, per 1-60 minuti o fino allo stop, ogni 0,25-5 secondi
- Mostra mediana, P95, variazione e mancate risposte e riconosce se un'interruzione è nel router o oltre
- Test di carico a scelta: di quanto salgono i tempi di risposta con download e upload al massimo?
- Misure avanzate a richiesta: P99, distribuzione, percentuale di successo, tempo tra le interruzioni, minuto peggiore, tendenza e recupero dopo il carico. Anche come CSV o `.cbor.zst`.
- Può misurare anche il tempo di risposta HTTPS di un tuo server. Basta un indirizzo che risponda con stato 204.
- Esportazione in CSV e `.cbor.zst`, volendo anonima

### Diagnosi: trovare il guasto

![Vista Wi-Fi con intensità del segnale e occupazione dei canali](img/it/wlan.png)
*Vista Wi-Fi, qui con valori di esempio.*

| Strumento | Risponde alla domanda |
|---|---|
| Test di velocità | Quanto è veloce la linea, e com'era prima? |
| DNS | Quale server DNS risponde più in fretta? |
| Test DNS | Quali server DNS vede Internet, e riconoscono le risposte falsificate? |
| Percorso (traceroute, MTR) | In quale tappa si perdono i pacchetti? Esportazione in CSV. |
| Wi-Fi | Com'è la ricezione e quale canale è libero? |
| Controlla scheda | C'è un problema con connessione, DNS, dimensione dei pacchetti o cavo? |
| Interruzioni | Quando è mancata la linea, ed era colpa del router o del provider? |
| Socket | Quale programma tiene aperta quale connessione, e in quale stato TCP? |
| Picchi di carico | Ci sono picchi di pochi millisecondi che nessun indicatore al secondo mostra? Una misura fine trova anche picchi di latenza e possibili microinterruzioni. |

### Diagnosi: test DNS

![Test DNS con i resolver osservati e la verifica DNSSEC](img/it/dnstest.png)
*Il test DNS, qui con valori di esempio.*

- Mostra i server DNS impostati su ogni scheda e i resolver che un server di prova su Internet vede davvero
- Volendo li confronta con i provider che ti aspetti. Così si nota quando il DNS aggira la VPN.
- Verifica con risposte valide e volutamente errate se DNSSEC funziona
- La modalità *Locale* controlla solo se i server DNS nella tua rete di casa rispondono e non invia nulla a Internet. Le esportazioni si possono mascherare.

### Reindirizzamento: proxy per programma o dominio

- Invia singoli programmi o domini tramite proxy SOCKS5 o HTTP, per esempio tramite un servizio Tor in esecuzione
- Funziona con i programmi che rispettano il proxy di Windows e, se vuoi, anche con quelli che lo ignorano
- **Non vale per i giochi e il traffico UDP.** Questi continuano ad andare direttamente in rete.
- Alla disattivazione ripristina il proxy di Windows precedente

### Schede: impostazioni con ritorno

- Indirizzo IP, gateway, DNS, MTU, metrica, opzioni del driver e protocolli in un unico posto
- Mostra cosa cambierà prima di applicarlo
- Poi chiede se la connessione funziona ancora. Senza risposta ripristina i vecchi valori dopo 30 secondi.
- Un doppio clic su una scheda mostra i dispositivi in rete come mesh o elenco, con IP, MAC, produttore e nomi personalizzati
- Il tipo di dispositivo appare solo se lo indica il dispositivo o il FRITZ!Box o se è inequivocabile. Altrimenti lo imposti tu.

### Inoltre

<img src="img/it/widget.png" width="264" alt="Widget del desktop con download e upload"> <img src="img/it/widget-dns.png" width="320" alt="Widget DNS con quattro riquadri: richieste DNS, bloccate, regole di filtro e tempo di risposta">

Un piccolo widget sul desktop mostra download e upload. Ci sono anche un'icona accanto all'orologio, l'avvio automatico e avvisi per nuovi programmi o interruzioni. Un secondo widget facoltativo mostra i numeri della protezione DNS in quattro riquadri.

NetMonitor si tiene aggiornato da solo: scarica le nuove versioni da GitHub, ne controlla la firma e le installa in un momento tranquillo. Si può disattivare.

### Lingue

- Tedesco, inglese, spagnolo, polacco, greco, francese, italiano, portoghese, olandese, turco, ceco, rumeno e russo
- Si sceglie in *Impostazioni*, altrimenti NetMonitor segue Windows
- Pacchetti di lingua personali: metti un file nella cartella `lang`, le istruzioni sono lì in `README.txt`
- Il programma di installazione è in tedesco. I messaggi di Windows o dei driver non vengono tradotti.

## Requisiti di sistema

| | Minimo | Consigliato |
|---|---|---|
| **Sistema operativo** | Windows 10 dalla versione 1809, 64 bit | Windows 11 o Windows 10 aggiornato, 64 bit |
| **Processore** | 2 core, x64 | 4 core o più, soprattutto per il controllo della banda su linee veloci |
| **Memoria** | 4 GB | 8 GB o più |
| **Spazio libero su disco** | 300 MB | 500 MB |
| **Schermo** | 1280 × 720 (finestra di almeno circa 1230 × 700) | 1920 × 1080 |
| **Diritti** | Amministratore | Amministratore |
| **Inoltre** | [Npcap](https://npcap.com) | Npcap |

**Da dove vengono i valori:** versione di Windows, 64 bit, dimensione della finestra, diritti di amministratore e Npcap derivano dal programma e da Qt 6.10. Il programma installato occupa circa 200 MB. Processore e memoria sono stime; non è stato provato su PC poco potenti.

**Per orientarsi:** su un Ryzen 7 5800X3D con poco traffico NetMonitor usava circa 60 MB di memoria e meno del 2 % di un thread del processore. Con la finestra aperta erano circa 230 MB.

## Installazione

1. Avvia `NetMonitor-Setup.exe`.
2. Se Npcap manca o è vecchio, il programma di installazione scarica la versione attuale da npcap.com, ne verifica la firma e avvia l'installer di Npcap. Lì bastano pochi clic; l'edizione gratuita non si può installare in modo silenzioso. Senza Npcap mancano i pacchetti catturati e quindi le quantità di dati.
3. Avvia NetMonitor e conferma la richiesta di amministratore.

## Buono a sapersi

- **Blocco, reindirizzamento e controllo della banda funzionano solo mentre NetMonitor è in esecuzione.** Il firewall di Windows resta attivo in modo indipendente. La protezione DNS è un servizio separato e, se vuoi, continua a filtrare anche senza NetMonitor.
- **Consumo di dati:** test di velocità, test bufferbloat e calibrazione consumano fino a 1 GB secondo la velocità, il test di carico del test di stabilità diversi GB sulle linee veloci. I test si distribuiscono sui server di Hetzner, Cloudflare, FS IT-Systeme, Clouvider e CESNET.
- **Monitoraggio della linea:** invia ogni secondo un piccolo pacchetto di prova al router e a 1.1.1.1 (Cloudflare), 8.8.8.8 (Google) e 9.9.9.9 (Quad9) e si può disattivare.
- **Test DNS:** con il test esterno il servizio dnscheck.tools vede gli indirizzi dei tuoi resolver DNS e ipify.org vede il tuo IP pubblico. Parte solo premendo il pulsante.
- **Dati salvati:** impostazioni e cronologia si trovano sul tuo PC in `%APPDATA%\NetMonitor`. Le misure del test di stabilità vengono cancellate dopo 30 giorni, i risultati del test DNS non vengono salvati affatto. Le password dei proxy sono salvate cifrate.
- **Rete domestica:** Aprendo la vista dei dispositivi, NetMonitor interroga quelli della propria rete (ARP, Bonjour, UPnP, NetBIOS). L'accesso al FRITZ!Box è facoltativo e la password è salvata cifrata sul PC. Se il router non indica l'IP pubblico, NetMonitor chiede a Cloudflare solo con il tuo consenso.
- **Protezione DNS:** il resolver DNS scelto vede i nomi che il tuo PC richiede. Per impostazione predefinita il servizio scarica le liste di filtri dai loro fornitori una volta al giorno; questi vedono allora il tuo indirizzo IP.
- **Aggiornamenti e contatti:** Una volta al giorno NetMonitor chiede a GitHub se c'è una nuova versione. L'elenco in *Privacy* resta sul tuo PC, viene eliminato dopo 90 giorni e si può disattivare. Con la *Protezione dalle minacce* attiva, NetMonitor scarica circa una volta al giorno due elenchi di blocco pubblici; il loro fornitore vede allora il tuo indirizzo IP.
- **Antivirus:** il controllo della banda e il reindirizzamento dei programmi che ignorano il proxy di Windows usano il driver WinDivert. Alcuni programmi di protezione lo bloccano.

## Componenti usati

Qt 6, [Npcap](https://npcap.com), WinDivert (LGPL v3 o GPL v2), [IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0) e dati AS di [Route Views](https://www.routeviews.org) (CC BY 4.0). Il servizio DNS è scritto in Go e usa [dnsproxy](https://github.com/AdguardTeam/dnsproxy) di AdGuard (Apache 2.0). Le liste di filtri appartengono ai loro fornitori e vengono scaricate solo all'attivazione.

L'elenco dei produttori proviene dall'IEEE, i loghi da [Simple Icons](https://simpleicons.org) (CC0). Tutti i marchi appartengono ai rispettivi proprietari.
