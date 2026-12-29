# NetMonitor

[Deutsch](SHOWCASE.de.md) · [English](SHOWCASE.en.md) · [Español](SHOWCASE.es.md) · **Polski** · [Ελληνικά](SHOWCASE.el.md) · [Français](SHOWCASE.fr.md) · [Italiano](SHOWCASE.it.md) · [Português](SHOWCASE.pt.md) · [Nederlands](SHOWCASE.nl.md) · [Türkçe](SHOWCASE.tr.md) · [Čeština](SHOWCASE.cs.md) · [Română](SHOWCASE.ro.md) · [Русский](SHOWCASE.ru.md)

NetMonitor pokazuje, które programy na twoim komputerze z Windows właśnie z kim się łączą, i pozwala reagować: blokować, przekierowywać, spowalniać, mierzyć. To natywny program na pulpit (C++ i Qt 6) dla Windows 10 i 11, wersja 1.0. Interfejs jest dostępny w 13 językach.

![Widok sieci: komputer w środku, wokół programy i ich połączenia](img/pl/netz.png)
*Widok sieci. Ruchome punkty odpowiadają zmierzonemu ruchowi. Połączenia i wartości na obrazku są przykładowe.*

## Dla kogo?

**Dobry wybór dla**

- **Ciekawych i ostrożnych**, którzy chcą wiedzieć, dokąd łączy się każdy program, i wpuszczać nowe do internetu dopiero po pytaniu.
- **Graczy i osób często rozmawiających**, którym pobieranie podbija ping.
- **Każdego z niestabilnym łączem**, kto chce sprawdzić, czy winny jest kabel, router czy dostawca.
- **Zainteresowanych techniką**, którzy chcą ustawiać karty, DNS, MTU i TCP w jednym miejscu.

**Mniej odpowiedni dla**

- **Firm z wieloma komputerami:** nie ma centralnego zarządzania.
- **Sterowania całą siecią domową:** NetMonitor widzi i spowalnia tylko komputer, na którym działa.
- **Zastąpienia antywirusa:** nie wykrywa złośliwego oprogramowania.
- **Komputerów bez praw administratora:** program wymaga ich przy uruchomieniu.

## Co potrafi

### Sieć: zobacz, co się dzieje

- Wszystkie połączenia według programów, jako ruchoma grafika i jako tabela
- Dla każdego połączenia: druga strona, usługa, przybliżone miejsce, operator i ilość danych
- Filtry dla internetu, sieci domowej, połączeń przychodzących i właśnie aktywnych oraz wyszukiwarka
- Osobny widok pojedynczych pakietów
- Prawym przyciskiem na liście lub grafice: wstrzymanie (także na 5, 15 lub 60 minut), blokada, rozłączenie lub przekierowanie

Miejsca pochodzą z dołączonej bazy danych. Nic nie jest w tym celu sprawdzane w internecie.

### Zapora: nowe programy najpierw pytają

<img src="img/pl/nachfrage.png" width="430" alt="Pytanie: curl.exe chce połączyć się z internetem">

- Nieznane programy są zablokowane, dopóki nie odpowiesz: *Zezwól*, *Tylko tym razem* lub *Zablokuj*
- Własne reguły dla programów, adresów i portów, w razie potrzeby z terminem ważności
- Otwieranie portów, na życzenie tylko dla sieci domowej
- Blokada przychodzących połączeń TCP jednym zaznaczeniem
- *Zablokuj wszystko* natychmiast odcina komputer od sieci

Przy pierwszym uruchomieniu programy będące online w pierwszej minucie uznawane są za dozwolone. Podstawowe usługi Windows i połączenia z siecią domową wychodzą bez pytania.

### Łącze: podział pasma

![Sterowanie pasmem z pobieraniem i wysyłaniem](img/pl/bandbreite.png)
*Sterowanie pasmem, tu z przykładowymi wartościami.*

- Dzieli łącze sprawiedliwie między programy i utrzymuje krótkie kolejki (według metod CAKE i FQ-CoDel)
- Dla każdego programu: prędkość maksymalna, gwarantowane minimum i priorytet
- Mierzy przepustowość łącza jednym przyciskiem
- Sam obniża prędkość, gdy pod obciążeniem rosną czasy odpowiedzi
- Nie rusza ruchu w sieci domowej

### Łącze: monitorowanie i testy

![Monitorowanie łącza: ping, jitter i utrata pakietów](img/pl/leitung.png)
*Ciągły pomiar do routera i do internetu, tu z przykładowymi wartościami.*

- Ping, jitter i utrata pakietów co sekundę, osobno dla routera i internetu
- Test bufferbloat z oceną od A+ do F: jak bardzo łącze zwalnia pod pełnym obciążeniem?
- Historia do 12 miesięcy, z programami zużywającymi najwięcej danych
- Rozpoznaje rozmowy głosowe i wideo (Discord, Teams, Zoom, TeamSpeak …) oraz ich utratę pakietów
- Znajduje właściwy rozmiar pakietu (MTU) i ustawia wartości TCP. Pierwotne wartości TCP można przywrócić.

### Łącze: test stabilności

![Test stabilności z routerem i dwoma celami w internecie](img/pl/stabilitaet.png)
*Porównanie czasów odpowiedzi routera i internetu, tu z przykładowymi wartościami. Każdy punkt na linii to prawdziwe zapytanie.*

- Mierzy kilka celów naraz, przez 1 do 60 minut lub do zatrzymania, co 0,25 do 5 sekund
- Pokazuje medianę, P95, wahania i brak odpowiedzi oraz rozpoznaje, czy awaria jest przy routerze, czy dalej
- Test obciążenia na życzenie: jak bardzo rosną czasy odpowiedzi przy pełnym pobieraniu i wysyłaniu?
- Może też mierzyć czas odpowiedzi HTTPS własnego serwera. Wystarczy adres odpowiadający statusem 204.
- Eksport do CSV i JSON, na życzenie zanonimizowany

### Diagnostyka: znajdź usterkę

![Widok Wi-Fi z siłą sygnału i obciążeniem kanałów](img/pl/wlan.png)
*Widok Wi-Fi, tu z przykładowymi wartościami.*

| Narzędzie | Odpowiada na pytanie |
|---|---|
| Test prędkości | Jak szybkie jest łącze i jak było wcześniej? |
| DNS | Który serwer DNS odpowiada najszybciej? |
| Test DNS | Które serwery DNS widzi internet i czy wykrywają sfałszowane odpowiedzi? |
| Trasa (traceroute, MTR) | Na którym węźle giną pakiety? Eksport do CSV. |
| Wi-Fi | Jak dobry jest zasięg i który kanał jest wolny? |
| Sprawdź kartę | Czy coś jest nie tak z połączeniem, DNS, rozmiarem pakietu lub kablem? |
| Przerwy | Kiedy nie było łącza i czy zawinił router, czy dostawca? |

### Diagnostyka: test DNS

![Test DNS z zaobserwowanymi resolverami i kontrolą DNSSEC](img/pl/dnstest.png)
*Test DNS, tu z przykładowymi wartościami.*

- Pokazuje serwery DNS ustawione na każdej karcie i resolvery, które naprawdę widzi serwer testowy w internecie
- Na życzenie porównuje je z oczekiwanymi dostawcami. Dzięki temu widać, gdy DNS omija VPN.
- Sprawdza prawidłowymi i celowo wadliwymi odpowiedziami, czy DNSSEC działa
- Tryb *Lokalnie* sprawdza tylko, czy serwery DNS w twojej sieci domowej odpowiadają, i nic nie wysyła do internetu. Eksport można zamaskować.

### Przekierowanie: serwery proxy dla programu lub domeny

- Kieruje wybrane programy lub domeny przez proxy SOCKS5 lub HTTP, na przykład przez działającą usługę Tor
- Działa z programami, które respektują proxy Windows, czyli z przeglądarkami i wieloma aplikacjami
- **Nie dotyczy gier ani ruchu UDP.** Te nadal łączą się bezpośrednio.
- Po wyłączeniu przywraca poprzednie proxy Windows

### Karty: ustawienia z drogą powrotną

- Adres IP, brama, DNS, MTU, metryka, opcje sterownika i protokoły w jednym miejscu
- Przed zastosowaniem pokazuje, co się zmieni
- Potem pyta, czy połączenie nadal działa. Bez odpowiedzi po 30 sekundach przywraca stare wartości.

### Poza tym

<img src="img/pl/widget.png" width="264" alt="Widżet na pulpicie z pobieraniem i wysyłaniem">

Mały widżet na pulpicie pokazuje pobieranie i wysyłanie. Do tego ikona obok zegara, autostart i powiadomienia o nowych programach lub przerwach.

### Języki

- Niemiecki, angielski, hiszpański, polski, grecki, francuski, włoski, portugalski, niderlandzki, turecki, czeski, rumuński i rosyjski
- Wybór w *Ustawieniach*; w przeciwnym razie NetMonitor dopasowuje się do Windows
- Własne pakiety językowe: umieść plik w folderze `lang`, instrukcja jest tam w `README.txt`
- Instalator jest po niemiecku. Komunikaty Windows i sterowników nie są tłumaczone.

## Wymagania systemowe

| | Minimum | Zalecane |
|---|---|---|
| **System operacyjny** | Windows 10 od wersji 1809, 64 bity | Windows 11 lub aktualny Windows 10, 64 bity |
| **Procesor** | 2 rdzenie, x64 | 4 rdzenie lub więcej, zwłaszcza do sterowania pasmem na szybkich łączach |
| **Pamięć RAM** | 4 GB | 8 GB lub więcej |
| **Wolne miejsce na dysku** | 300 MB | 500 MB |
| **Ekran** | 1280 × 720 (okno co najmniej ok. 1230 × 700) | 1920 × 1080 |
| **Uprawnienia** | Administrator | Administrator |
| **Dodatkowo** | [Npcap](https://npcap.com) | Npcap |

**Skąd te wartości:** wersja Windows, 64 bity, rozmiar okna, prawa administratora i Npcap wynikają z programu i z Qt 6.10. Zainstalowany program zajmuje około 200 MB. Procesor i pamięć to szacunki, na słabych komputerach nie testowano.

**Dla orientacji:** na Ryzen 7 5800X3D przy małym ruchu NetMonitor używał około 60 MB pamięci i poniżej 2 % jednego wątku procesora. Z otwartym oknem było to około 230 MB.

## Instalacja

1. Uruchom `NetMonitor-Setup.exe`.
2. Jeśli brakuje Npcap lub jest nieaktualny, instalator pobiera bieżącą wersję z npcap.com, sprawdza jej podpis i uruchamia instalator Npcap. Ten trzeba krótko przeklikać; darmowej wersji nie da się zainstalować po cichu. Bez Npcap brakuje przechwyconych pakietów, a więc i ilości danych.
3. Uruchom NetMonitor i potwierdź pytanie o prawa administratora.

## Warto wiedzieć

- **Blokady, przekierowanie i sterowanie pasmem działają tylko, gdy NetMonitor jest uruchomiony.** Zapora Windows pozostaje niezależnie aktywna.
- **Zużycie danych:** test prędkości, test bufferbloat i kalibracja zużywają zależnie od prędkości do 1 GB, a test obciążenia w teście stabilności na szybkich łączach kilka GB. Testy rozkładają się na serwery Hetzner, Cloudflare, FS IT-Systeme, Clouvider i CESNET.
- **Monitorowanie łącza:** co sekundę wysyła mały pakiet testowy do routera i do 1.1.1.1 (Cloudflare); można je wyłączyć.
- **Test DNS:** przy teście zewnętrznym usługa dnscheck.tools widzi adresy twoich resolverów DNS, a ipify.org twój publiczny adres IP. Rusza dopiero po naciśnięciu przycisku.
- **Zapisane dane:** ustawienia i historia leżą na twoim komputerze w `%APPDATA%\NetMonitor`. Pomiary testu stabilności są usuwane po 30 dniach, a wyniki testu DNS w ogóle nie są zapisywane. Hasła proxy są zapisywane w postaci zaszyfrowanej.
- **Antywirus:** sterowanie pasmem używa sterownika WinDivert. Niektóre programy ochronne go blokują.

## Użyte składniki

Qt 6, [Npcap](https://npcap.com), WinDivert (LGPL v3 lub GPL v2), [IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0) i dane AS z [Route Views](https://www.routeviews.org) (CC BY 4.0).
