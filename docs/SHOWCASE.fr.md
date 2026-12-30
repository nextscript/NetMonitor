# NetMonitor

[Deutsch](SHOWCASE.de.md) · [English](SHOWCASE.en.md) · [Español](SHOWCASE.es.md) · [Polski](SHOWCASE.pl.md) · [Ελληνικά](SHOWCASE.el.md) · **Français** · [Italiano](SHOWCASE.it.md) · [Português](SHOWCASE.pt.md) · [Nederlands](SHOWCASE.nl.md) · [Türkçe](SHOWCASE.tr.md) · [Čeština](SHOWCASE.cs.md) · [Română](SHOWCASE.ro.md) · [Русский](SHOWCASE.ru.md)

NetMonitor montre quels programmes de ton PC Windows communiquent avec qui et te laisse intervenir : bloquer, rediriger, freiner, mesurer. C'est un programme de bureau natif (C++ et Qt 6) pour Windows 10 et 11, version 1.0. L'interface existe en 13 langues.

![Vue réseau : le PC au centre, entouré des programmes et de leurs correspondants](img/fr/netz.png)
*La vue réseau. Les points mobiles suivent le trafic mesuré. Les connexions et valeurs de l'image sont des exemples.*

## Pour qui ?

**Bien adapté**

- **Aux curieux et aux prudents** qui veulent savoir où chaque programme se connecte et que les nouveaux demandent avant d'aller sur Internet.
- **Aux joueurs et à ceux qui appellent beaucoup**, dont le ping grimpe à chaque téléchargement.
- **À tous ceux dont la ligne est instable** et qui veulent savoir si la faute vient du câble, du routeur ou du fournisseur.
- **Aux passionnés de technique** qui veulent régler adaptateurs, DNS, MTU et TCP au même endroit.

**Moins adapté**

- **Aux entreprises avec beaucoup de PC :** il n'y a pas de gestion centralisée.
- **Piloter tout le réseau domestique :** NetMonitor montre les appareils du réseau, mais ne mesure et ne limite que le PC sur lequel il tourne.
- **Au remplacement d'un antivirus :** il ne détecte pas les logiciels malveillants.
- **Aux PC sans droits d'administrateur :** le programme les demande au démarrage.

## Ce qu'il sait faire

### Réseau : voir ce qui se passe

- Toutes les connexions par programme, en graphique animé et en tableau
- Pour chaque connexion : correspondant, service, lieu approximatif, opérateur et volume de données
- Filtres pour Internet, le réseau domestique, les connexions entrantes et actives, plus une recherche
- Une vue séparée pour les paquets individuels
- Chemin de connexion en un clic : route Windows et stations intermédiaires jusqu'au correspondant, mesurées avec quelques paquets ICMP. Les cibles bloquées et la cible derrière un proxy ne sont jamais interrogées.
- Clic droit dans la liste ou le graphique : suspendre (aussi pour 5, 15 ou 60 minutes), bloquer, couper ou rediriger

Les lieux viennent d'une base de données fournie. Rien n'est demandé sur Internet pour cela.

### Pare-feu : les nouveaux programmes demandent d'abord

<img src="img/fr/nachfrage.png" width="430" alt="Question : curl.exe veut accéder à Internet">

- Les programmes inconnus restent bloqués jusqu'à ta réponse : *Autoriser*, *Cette fois seulement* ou *Bloquer*
- Si un programme autorisé change d’emplacement, par exemple lors d’une réinstallation sur un autre lecteur, l’autorisation reste valable. Il est reconnu à son contenu ou à son nom et à la signature valide de l’éditeur
- Règles personnelles pour programmes, adresses et ports, avec échéance si tu veux
- Ouverture de ports, au choix pour le réseau domestique seulement
- Blocage des connexions TCP entrantes en une case à cocher
- *Tout bloquer* coupe aussitôt le PC du réseau
- Bloquer des pays entiers et des opérateurs réseau, avec des exceptions pour programmes et adresses
- Vue *Vie privée* : quel programme parle à quel service et à quelle fréquence ; les services connus de publicité et de statistiques sont signalés
- *Protection contre les menaces* : journaliser ou bloquer les connexions vers les plages d'adresses de listes de blocage publiques, avec exceptions ; désactivée par défaut
- Exporter et importer les règles ou revenir à des versions précédentes

Au premier démarrage, les programmes en ligne pendant la première minute sont considérés comme autorisés. Les services essentiels de Windows et les connexions au réseau domestique sortent sans question.

### DNS et bloqueur : bloquer la publicité sur tout le PC

![Tableau de bord de la protection DNS avec requêtes, blocages et résolveurs actifs](img/fr/dns.png)
*Le tableau de bord de la protection DNS, ici avec des valeurs d'exemple.*

- Un service Windows séparé répond aux requêtes DNS de tout le PC et bloque publicité, pistage et domaines dangereux selon des listes de filtres (HaGeZi, OISD, AdGuard, StevenBlack ou les tiennes)
- Résolveurs DNS d'un catalogue ou saisis à la main, aussi chiffrés par DoH, DoT, DoQ et DNSCrypt, avec mesure de vitesse et basculement automatique en cas de panne
- **Adaptatif – faible latence**, recommandé pour les connexions normales : préfère les résolveurs rapides et stables et n'en interroge un second que si le premier est anormalement lent
- **Adaptatif Plus – connexions instables**, recommandé en cas de coupures fréquentes ou de perte de paquets : jusqu'à trois résolveurs aident et les délais s'adaptent. Sur une connexion stable, il n'apporte aucun avantage mesurable.
- Tes propres règles en texte avec la syntaxe AdGuard, listes de blocage et d'autorisation, réponses DNS fixes pour certains noms et un testeur qui montre quelle règle s'applique et pourquoi
- Historique des requêtes et aperçu par programme, dans la mesure où Windows révèle le programme. Enregistré uniquement sur ton PC, désactivable.
- Peut être imposé à tous les programmes et navigateurs : les serveurs DNS tiers connus sont alors bloqués tant que NetMonitor tourne
- Contourne la détection des bloqueurs de nombreux sites : les serveurs qui cherchent seulement un bloqueur restent accessibles, et bild.de, par exemple, ne redirige plus. Désactivable ou renforçable
- Cache avec préchargement, SafeSearch et partage avec d'autres appareils du réseau domestique
- Réglages : mode de blocage (standard, IP nulle, NXDOMAIN, REFUSED ou IP personnalisée), limites de TTL, cache optimiste, délai d'attente, serveurs DNS d'amorçage et limite de requêtes
- Paramètres, listes de blocage et d'autorisation et règles personnelles s'exportent dans un `adblock.json` lisible, à modifier puis réimporter
- API pour des tableaux de bord comme [Homarr](https://homarr.dev/docs/integrations/adguard-home/) : ajoute-la comme intégration « AdGuard Home » pour voir les chiffres du bloqueur et le mettre en pause. Désactivée par défaut ; tu choisis le nom d'utilisateur et le mot de passe dans les réglages DNS
- Désactivé par défaut. À la désactivation, Windows retrouve son ancien serveur DNS.

**Limites :** un filtre DNS ne bloque que des domaines entiers. Les publicités dans les vidéos YouTube viennent des mêmes serveurs que les vidéos et restent. Le nombre de blocages compte des requêtes DNS, pas des publicités. Un fournisseur DNS fixé dans le navigateur doit être désactivé là-bas.

![Onglet des règles personnelles avec un champ de texte et des règles en couleur](img/fr/dns-regeln.png)
*Tes propres règles, une par ligne.*

### Ligne : répartir la bande passante

![Contrôle de la bande passante avec réception et envoi](img/fr/bandbreite.png)
*Contrôle de la bande passante, ici avec des valeurs d'exemple.*

- Partage la ligne équitablement entre les programmes et garde les files d'attente courtes (d'après les méthodes CAKE et FQ-CoDel)
- Par programme : débit maximal, minimum garanti et priorité
- En option et automatiquement : priorité aux jeux lancés et envoi réservé à OBS et aux autres programmes de streaming
- Mesure la capacité de la ligne en un clic
- Réduit le débit de lui-même quand les temps de réponse montent sous charge
- Ne touche pas au trafic du réseau domestique

### Ligne : surveiller et tester

![Surveillance de la ligne avec ping, gigue et perte de paquets](img/fr/leitung.png)
*Mesure continue vers le routeur et Internet, ici avec des valeurs d'exemple.*

- Ping, gigue et perte de paquets chaque seconde, séparément pour le routeur et Internet
- Test bufferbloat noté de A+ à F : à quel point la ligne devient-elle lente à pleine charge ? Signale aussi les pointes brèves (P95).
- Historique jusqu'à 12 mois, avec les programmes qui consomment le plus
- Reconnaît les appels audio et vidéo (Discord, Teams, Zoom, TeamSpeak …) et leur perte de paquets
- Trouve la bonne taille de paquet (MTU) et règle les valeurs TCP. Les valeurs TCP d'origine peuvent être rétablies.
- Vue hebdomadaire des heures où la connexion est mauvaise
- Limites de données par programme, par jour, semaine et mois, avec message et blocage facultatif
- Tableau de bord FritzBOX avec le débit en direct de toute la connexion, l'état d'Internet, un test de connexion et l'historique de l'adresse IP publique

### Ligne : test de stabilité

![Test de stabilité avec le routeur et deux cibles sur Internet](img/fr/stabilitaet.png)
*Temps de réponse du routeur et d'Internet comparés, ici avec des valeurs d'exemple. Chaque point sur la ligne est une vraie requête.*

- Mesure plusieurs cibles à la fois, pendant 1 à 60 minutes ou jusqu'à l'arrêt, toutes les 0,25 à 5 secondes
- Affiche médiane, P95, variation et absences de réponse, et reconnaît si une coupure vient du routeur ou d'au-delà
- Test de charge au choix : de combien montent les temps de réponse à pleine réception et plein envoi ?
- Mesures avancées en option : P99, répartition, taux de réussite, temps entre coupures, pire minute, tendance et récupération après charge. Aussi en CSV ou `.cbor.zst`.
- Peut aussi mesurer le temps de réponse HTTPS de ton propre serveur. Il suffit d'une adresse qui répond avec le statut 204.
- Export en CSV et `.cbor.zst`, anonymisé si tu veux

### Diagnostic : trouver la panne

![Vue Wi-Fi avec force du signal et occupation des canaux](img/fr/wlan.png)
*Vue Wi-Fi, ici avec des valeurs d'exemple.*

| Outil | Répond à la question |
|---|---|
| Test de débit | Quelle est la vitesse de la ligne, et comment était-elle avant ? |
| DNS | Quel serveur DNS répond le plus vite ? |
| Test DNS | Quels serveurs DNS Internet voit-il, et détectent-ils les réponses falsifiées ? |
| Route (traceroute, MTR) | À quelle étape des paquets se perdent-ils ? Export en CSV. |
| Wi-Fi | La réception est-elle bonne, quel canal est libre ? |
| Vérifier l'adaptateur | Y a-t-il un problème de connexion, de DNS, de taille de paquet ou de câble ? |
| Coupures | Quand la ligne est-elle tombée, et était-ce le routeur ou le fournisseur ? |
| Sockets | Quel programme garde quelle connexion ouverte, et dans quel état TCP ? |
| Pics de charge | Y a-t-il des pics de quelques millisecondes qu’aucun affichage à la seconde ne montre ? Une mesure fine trouve aussi les pics de latence et les microcoupures possibles. |

### Diagnostic : test DNS

![Test DNS avec les résolveurs observés et le contrôle DNSSEC](img/fr/dnstest.png)
*Le test DNS, ici avec des valeurs d'exemple.*

- Montre les serveurs DNS réglés sur chaque adaptateur et les résolveurs qu'un serveur de test sur Internet voit vraiment
- Les compare, si tu veux, aux fournisseurs que tu attends. On voit ainsi quand le DNS contourne le VPN.
- Vérifie avec des réponses valides et volontairement erronées si DNSSEC fonctionne
- Le mode *Local* vérifie seulement si les serveurs DNS de ton réseau domestique répondent et n'envoie rien sur Internet. Les exports peuvent être masqués.

### Redirection : proxys par programme ou domaine

- Envoie certains programmes ou domaines par des proxys SOCKS5 ou HTTP, par exemple par un service Tor en marche
- Agit sur les programmes qui respectent le proxy de Windows et, si tu veux, aussi sur ceux qui l'ignorent
- **Ne vaut pas pour les jeux ni le trafic UDP.** Ceux-ci continuent de passer directement.
- Rétablit l'ancien proxy de Windows à la désactivation

### Adaptateurs : des réglages avec retour possible

- Adresse IP, passerelle, DNS, MTU, métrique, options du pilote et protocoles au même endroit
- Montre ce qui va changer avant de l'appliquer
- Demande ensuite si la connexion fonctionne encore. Sans réponse, il rétablit les anciennes valeurs après 30 secondes.
- Un double-clic sur une carte réseau montre les appareils du réseau en maillage ou en liste, avec IP, MAC, fabricant et noms personnalisés
- Un type d'appareil n'apparaît que si l'appareil ou la FRITZ!Box l'indique ou s'il est sans équivoque. Sinon, tu le définis toi-même.

### En plus

<img src="img/fr/widget.png" width="264" alt="Widget de bureau avec réception et envoi"> <img src="img/fr/widget-dns.png" width="320" alt="Widget DNS avec quatre tuiles : requêtes DNS, bloquées, règles de filtrage et temps de réponse">

Un petit widget sur le bureau affiche réception et envoi. S'y ajoutent une icône près de l'horloge, le démarrage automatique et des avis pour les nouveaux programmes ou les coupures. Un second widget, facultatif, montre les chiffres de la protection DNS en quatre tuiles.

NetMonitor se tient à jour tout seul : il télécharge les nouvelles versions depuis GitHub, vérifie leur signature et les installe dans un moment calme. Cela peut être désactivé.

### Langues

- Allemand, anglais, espagnol, polonais, grec, français, italien, portugais, néerlandais, turc, tchèque, roumain et russe
- Au choix dans *Paramètres* ; sinon NetMonitor suit Windows
- Tes propres paquets de langue : place un fichier dans le dossier `lang`, le mode d'emploi s'y trouve dans `README.txt`
- L'installateur est en allemand. Les messages venant de Windows ou des pilotes ne sont pas traduits.

## Configuration requise

| | Minimum | Recommandé |
|---|---|---|
| **Système d'exploitation** | Windows 10 à partir de la version 1809, 64 bits | Windows 11 ou un Windows 10 à jour, 64 bits |
| **Processeur** | 2 cœurs, x64 | 4 cœurs ou plus, surtout pour le contrôle de la bande passante sur les lignes rapides |
| **Mémoire** | 4 GB | 8 Go ou plus |
| **Espace disque libre** | 300 MB | 500 MB |
| **Écran** | 1280 × 720 (fenêtre d'au moins 1230 × 700 environ) | 1920 × 1080 |
| **Droits** | Administrateur | Administrateur |
| **En plus** | [Npcap](https://npcap.com) | Npcap |

**D'où viennent ces valeurs :** la version de Windows, les 64 bits, la taille de fenêtre, les droits d'administrateur et Npcap découlent du programme et de Qt 6.10. Le programme installé occupe environ 200 Mo. Processeur et mémoire sont des estimations ; aucun test n'a été fait sur des PC modestes.

**À titre indicatif :** sur un Ryzen 7 5800X3D avec peu de trafic, NetMonitor utilisait environ 60 Mo de mémoire et moins de 2 % d'un fil du processeur. Avec la fenêtre ouverte, environ 230 Mo.

## Installation

1. Lance `NetMonitor-Setup.exe`.
2. Si Npcap manque ou est trop ancien, l'installateur télécharge la version actuelle depuis npcap.com, vérifie sa signature et lance l'installateur de Npcap. Quelques clics suffisent ; l'édition gratuite ne permet pas d'installation silencieuse. Sans Npcap, il n'y a pas de paquets capturés, donc pas de volumes de données.
3. Démarre NetMonitor et confirme la demande d'administrateur.

## Bon à savoir

- **Le blocage, la redirection et le contrôle de la bande passante n'agissent que pendant que NetMonitor tourne.** Le pare-feu Windows reste actif indépendamment. La protection DNS est un service séparé et peut continuer à filtrer sans NetMonitor.
- **Consommation de données :** le test de débit, le test bufferbloat et l'étalonnage consomment jusqu'à 1 Go selon la vitesse, le test de charge du test de stabilité plusieurs Go sur les lignes rapides. Les tests se répartissent sur des serveurs de Hetzner, Cloudflare, FS IT-Systeme, Clouvider et CESNET.
- **Surveillance de la ligne :** elle envoie chaque seconde un petit paquet de test à ton routeur et à 1.1.1.1 (Cloudflare), 8.8.8.8 (Google) et 9.9.9.9 (Quad9) et peut être désactivée.
- **Test DNS :** avec le test externe, le service dnscheck.tools voit les adresses de tes résolveurs DNS, et ipify.org voit ton IP publique. Il ne démarre que quand tu cliques.
- **Données enregistrées :** réglages et historique se trouvent sur ton PC dans `%APPDATA%\NetMonitor`. Les mesures du test de stabilité sont supprimées après 30 jours ; les résultats du test DNS ne sont pas enregistrés du tout. Les mots de passe des proxys sont enregistrés chiffrés.
- **Réseau domestique :** À l'ouverture de la vue des appareils, NetMonitor interroge ceux du réseau local (ARP, Bonjour, UPnP, NetBIOS). La connexion à la FRITZ!Box est facultative et le mot de passe est stocké chiffré sur le PC. Si le routeur n'indique pas l'IP publique, NetMonitor n'interroge Cloudflare qu'avec ton accord.
- **Protection DNS :** le résolveur DNS choisi voit les noms que ton PC demande. Par défaut, le service télécharge les listes de filtres une fois par jour chez leurs fournisseurs, qui voient alors ton adresse IP.
- **Mises à jour et contacts :** Une fois par jour, NetMonitor demande à GitHub s'il existe une nouvelle version. La liste sous *Vie privée* reste sur ton PC, est supprimée après 90 jours et peut être désactivée. Quand la *Protection contre les menaces* est active, NetMonitor télécharge environ une fois par jour deux listes de blocage publiques ; leur fournisseur voit alors ton adresse IP.
- **Antivirus :** le contrôle de la bande passante et la redirection des programmes qui ignorent le proxy de Windows utilisent le pilote WinDivert. Certains logiciels de protection le bloquent.

## Composants utilisés

Qt 6, [Npcap](https://npcap.com), WinDivert (LGPL v3 ou GPL v2), [IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0) et données AS de [Route Views](https://www.routeviews.org) (CC BY 4.0). Le service DNS est écrit en Go et utilise [dnsproxy](https://github.com/AdguardTeam/dnsproxy) d'AdGuard (Apache 2.0). Les listes de filtres appartiennent à leurs fournisseurs et ne sont téléchargées qu'à l'activation.

La liste des fabricants vient de l'IEEE, les logos de [Simple Icons](https://simpleicons.org) (CC0). Toutes les marques appartiennent à leurs propriétaires.
