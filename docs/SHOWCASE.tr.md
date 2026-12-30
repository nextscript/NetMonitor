# NetMonitor

[Deutsch](SHOWCASE.de.md) · [English](SHOWCASE.en.md) · [Español](SHOWCASE.es.md) · [Polski](SHOWCASE.pl.md) · [Ελληνικά](SHOWCASE.el.md) · [Français](SHOWCASE.fr.md) · [Italiano](SHOWCASE.it.md) · [Português](SHOWCASE.pt.md) · [Nederlands](SHOWCASE.nl.md) · **Türkçe** · [Čeština](SHOWCASE.cs.md) · [Română](SHOWCASE.ro.md) · [Русский](SHOWCASE.ru.md)

NetMonitor, Windows bilgisayarındaki hangi programların şu anda kiminle bağlantıda olduğunu gösterir ve müdahale etmeni sağlar: engelle, yönlendir, yavaşlat, ölç. Windows 10 ve 11 için yerel bir masaüstü programıdır (C++ ve Qt 6), sürüm 1.0. Arayüz 13 dilde sunulur.

![Ağ görünümü: ortada bilgisayar, çevresinde programlar ve bağlandıkları yerler](img/tr/netz.png)
*Ağ görünümü. Hareketli noktalar ölçülen trafiği izler. Resimdeki bağlantılar ve değerler örnektir.*

## Kimler için uygun?

**Uygun olduğu kişiler**

- **Meraklı ve tedbirli olanlar:** hangi programın nereye bağlandığını bilmek ve yeni programların internete çıkmadan önce sormasını isteyenler.
- **Oyuncular ve çok görüşme yapanlar:** bir indirme pingi yükselttiğinde rahatsız olanlar.
- **Hattı kararsız olan herkes:** sorunun kabloda mı, yönlendiricide mi yoksa sağlayıcıda mı olduğunu bulmak isteyenler.
- **Teknik meraklılar:** bağdaştırıcı, DNS, MTU ve TCP değerlerini tek yerde ayarlamak isteyenler.

**Daha az uygun olduğu durumlar**

- **Çok bilgisayarlı şirketler:** merkezi yönetim yoktur.
- **Tüm ev ağının yönetimi:** NetMonitor ev ağındaki cihazları gösterir, ama yalnızca üzerinde çalıştığı bilgisayarı ölçer ve sınırlar.
- **Virüsten koruma yerine kullanmak:** zararlı yazılımları tanımaz.
- **Yönetici hakkı olmayan bilgisayarlar:** program başlarken bu hakkı ister.

## Neler yapabilir

### Ağ: neler olduğunu gör

- Tüm bağlantılar programa göre, hareketli grafik ve tablo olarak
- Her bağlantı için: karşı taraf, hizmet, yaklaşık yer, işletmeci ve veri miktarı
- İnternet, ev ağı, gelen ve şu anda etkin bağlantılar için filtreler, ayrıca arama
- Tek tek paketler için ayrı görünüm
- Tek tıkla bağlantı yolu: karşı uca kadar Windows rotası ve ara istasyonlar, birkaç ICMP paketiyle ölçülür. Engellenen hedefler ve proxy arkasındaki hedef asla sorgulanmaz.
- Listede veya grafikte sağ tıkla: duraklat (5, 15 veya 60 dakika da olur), engelle, bağlantıyı kes veya yönlendir

Yerler birlikte gelen bir veritabanından alınır. Bunun için internette hiçbir şey sorgulanmaz.

### Güvenlik duvarı: yeni programlar önce sorar

<img src="img/tr/nachfrage.png" width="430" alt="Soru: curl.exe internete çıkmak istiyor">

- Bilinmeyen programlar sen yanıtlayana kadar engelli kalır: *İzin ver*, *Yalnızca bu kez* veya *Engelle*
- İzinli bir program taşınırsa, örneğin başka bir sürücüye yeniden kurulursa, izin geçerli kalır. Program içeriğinden ya da adından ve üreticinin geçerli imzasından tanınır
- Programlar, adresler ve bağlantı noktaları için kendi kuralların, istenirse süreli
- Bağlantı noktası açma, istenirse yalnızca ev ağı için
- Gelen TCP bağlantılarını tek kutuyla engelleme
- *Tümünü engelle* bilgisayarı ağdan hemen ayırır
- Ülkeleri ve ağ işletmecilerini tümüyle engelleme, programlar ve adresler için istisnalarla
- *Gizlilik* görünümü: hangi program hangi hizmetle ne kadar düzenli konuşuyor; bilinen reklam ve istatistik hizmetleri işaretlidir
- *Tehdit koruması*: herkese açık engelleme listelerindeki adres aralıklarına bağlantıları kaydetme veya engelleme, istisnalarla; başlangıçta kapalı
- Kuralları dışa ve içe aktarma, önceki sürümlere dönme

İlk açılışta, ilk dakikada çevrimiçi olan programlar izinli sayılır. Windows çekirdek hizmetleri ve ev ağına giden bağlantılar sorulmadan çıkar.

### DNS ve reklam engelleyici: tüm bilgisayarda reklamları engelle

![Sorgular, engellemeler ve etkin sunucularla DNS koruması panosu](img/tr/dns.png)
*DNS koruması panosu, burada örnek değerlerle.*

- Ayrı bir Windows hizmeti tüm bilgisayarın DNS sorgularını yanıtlar ve reklamları, izlemeyi ve tehlikeli alan adlarını filtre listelerine göre engeller (HaGeZi, OISD, AdGuard, StevenBlack veya kendi listelerin)
- Katalogdan veya elle girilen DNS sunucuları, DoH, DoT, DoQ ve DNSCrypt ile şifreli de olabilir; hız ölçümü ve arızada otomatik geçiş
- **Uyarlanabilir – düşük gecikme**, normal bağlantılar için önerilir: hızlı ve kararlı DNS sunucularını tercih eder, ikincisine yalnızca ilki alışılmadık derecede yavaşsa sorar
- **Uyarlanabilir Plus – dengesiz bağlantılar**, sık kesinti veya paket kaybında önerilir: en fazla üç DNS sunucusu yardımcı olur, bekleme süreleri ve sınırlar uyum sağlar. Kararlı bir bağlantıda ölçülebilir bir yararı yoktur.
- AdGuard yazımıyla metin olarak kendi kuralların, engelleme ve izin listeleri, belirli adlar için sabit DNS yanıtları ve hangi kuralın neden geçerli olduğunu gösteren bir deneme aracı
- Windows programı bildirdiği ölçüde sorgu geçmişi ve program özeti. Yalnızca bilgisayarında saklanır, kapatılabilir.
- İstersen tüm programlar ve tarayıcılar için zorunlu: bilinen yabancı DNS sunucuları NetMonitor çalıştığı sürece engellenir
- Birçok sitenin adblock algılamasını atlatır: yalnızca reklam engelleyici arayan sunucular erişilebilir kalır, böylece örneğin bild.de artık yönlendirmez. Kapatılabilir veya güçlendirilebilir
- Ön yüklemeli önbellek, SafeSearch ve ev ağındaki diğer cihazlarla paylaşım
- Engelleme kipi (standart, boş IP, NXDOMAIN, REFUSED veya özel IP), TTL sınırları, iyimser önbellek, zaman aşımı, önyükleme DNS sunucuları ve sorgu sınırı ayarlanabilir
- Ayarlar, engelleme listeleri, izin listeleri ve kendi kuralların okunabilir bir `adblock.json` olarak dışa aktarılabilir, düzenlenip yeniden içe aktarılabilir
- [Homarr](https://homarr.dev/docs/integrations/adguard-home/) gibi panolar için API: orada “AdGuard Home” entegrasyonu olarak ekle, reklam engelleyicinin sayılarını gör ve onu duraklat. Varsayılan olarak kapalı; kullanıcı adını ve parolayı DNS ayarlarında belirlersin
- Varsayılan olarak kapalı. Kapatınca Windows eski DNS sunucusunu geri alır.

**Sınırlar:** DNS filtresi yalnızca tüm alan adlarını engeller. YouTube videolarındaki reklamlar videolarla aynı sunuculardan gelir ve kalır. Engelleme sayısı DNS sorgularını sayar, tek tek reklamları değil. Tarayıcıda sabit ayarlı bir DNS sağlayıcısı orada kapatılmalıdır.

![Metin alanı ve renkli kurallarla kendi kuralların sekmesi](img/tr/dns-regeln.png)
*Kendi kuralların, her satırda bir tane.*

### Hat: bant genişliğini paylaştır

![İndirme ve yükleme ile bant genişliği denetimi](img/tr/bandbreite.png)
*Bant genişliği denetimi, burada örnek değerlerle.*

- Hattı programlar arasında adil paylaştırır ve kuyrukları kısa tutar (CAKE ve FQ-CoDel yöntemlerine göre)
- Program başına: en yüksek hız, güvenceli en düşük hız ve öncelik
- İsteğe bağlı ve otomatik: çalışan oyunlara öncelik, OBS ve diğer yayın programlarına ayrılmış yükleme
- Hattın kapasitesini tek düğmeyle ölçer
- Yük altında yanıt süreleri artınca hızı kendiliğinden düşürür
- Ev ağındaki trafiğe dokunmaz

### Hat: izle ve test et

![Ping, jitter ve paket kaybıyla hat izleme](img/tr/leitung.png)
*Yönlendiriciye ve internete sürekli ölçüm, burada örnek değerlerle.*

- Her saniye ping, jitter ve paket kaybı, yönlendirici ve internet için ayrı ayrı
- A+ ile F arası notla bufferbloat testi: hat tam yük altında ne kadar ağırlaşıyor? Kısa sıçramaları da gösterir (P95).
- En çok tüketen programlarla birlikte 12 aya kadar geçmiş
- Sesli ve görüntülü aramaları (Discord, Teams, Zoom, TeamSpeak …) ve paket kayıplarını tanır
- Uygun paket boyutunu (MTU) bulur ve TCP değerlerini ayarlar. İlk TCP değerleri geri yüklenebilir.
- Bağlantının hangi saatlerde kötü olduğunu gösteren haftalık görünüm
- Program başına günlük, haftalık ve aylık veri sınırları, bildirim ve isteğe bağlı engelleme
- Tüm bağlantının canlı hızı, internet durumu, bağlantı testi ve genel IP adresi geçmişiyle FritzBOX panosu

### Hat: kararlılık testi

![Yönlendirici ve internetteki iki hedefle kararlılık testi](img/tr/stabilitaet.png)
*Yönlendirici ve internetin yanıt süreleri yan yana, burada örnek değerlerle. Çizgideki her nokta gerçek bir istektir.*

- Birden çok hedefi aynı anda ölçer; 1 ila 60 dakika boyunca veya durdurana kadar, 0,25 ila 5 saniyede bir
- Medyan, P95, dalgalanma ve zaman aşımlarını gösterir; kesintinin yönlendiricide mi yoksa ötesinde mi olduğunu anlar
- İsteğe bağlı yük testi: tam indirme ve yüklemede yanıt süreleri ne kadar artıyor?
- İsteğe bağlı gelişmiş ölçümler: P99, dağılım, başarı oranı, kesintiler arası süre, en kötü dakika, eğilim ve yük sonrası toparlanma. CSV veya `.cbor.zst` olarak da.
- Kendi sunucunun HTTPS yanıt süresini de ölçebilir. 204 durumuyla yanıt veren bir adres yeterlidir.
- CSV ve `.cbor.zst` olarak dışa aktarma, istenirse anonim

### Tanılama: arızayı bul

![Sinyal gücü ve kanal yüküyle Wi-Fi görünümü](img/tr/wlan.png)
*Wi-Fi görünümü, burada örnek değerlerle.*

| Araç | Yanıtladığı soru |
|---|---|
| Hız testi | Hat ne kadar hızlı, önceden nasıldı? |
| DNS | Hangi DNS sunucusu en hızlı yanıt veriyor? |
| DNS testi | İnternet hangi DNS sunucularını görüyor, bunlar sahte yanıtları tanıyor mu? |
| Rota (traceroute, MTR) | Paketler hangi durakta kayboluyor? CSV olarak dışa aktarma. |
| Wi-Fi | Çekim ne kadar iyi, hangi kanal boş? |
| Bağdaştırıcıyı denetle | Bağlantı, DNS, paket boyutu veya kabloda bir sorun mu var? |
| Kesintiler | Hat ne zaman gitti, sorun yönlendiricide miydi yoksa sağlayıcıda mı? |
| Soketler | Hangi program hangi bağlantıyı açık tutuyor ve hangi TCP durumunda? |
| Yük sıçramaları | Saniyelik göstergede görünmeyen, birkaç milisaniyelik sıçramalar var mı? Hassas ölçüm, gecikme sıçramalarını ve olası kısa kesintileri de bulur. |

### Tanılama: DNS testi

![Gözlenen çözümleyiciler ve DNSSEC denetimiyle DNS testi](img/tr/dnstest.png)
*DNS testi, burada örnek değerlerle.*

- Her bağdaştırıcıda ayarlı DNS sunucularını ve internetteki bir test sunucusunun gerçekten gördüğü çözümleyicileri gösterir
- İstersen bunları beklediğin sağlayıcılarla karşılaştırır. Böylece DNS'in VPN dışından gittiği fark edilir.
- Geçerli ve bilerek bozulmuş yanıtlarla DNSSEC'in çalışıp çalışmadığını denetler
- *Yerel* kipi yalnızca ev ağındaki DNS sunucularının yanıt verip vermediğini denetler ve internete hiçbir şey göndermez. Dışa aktarılanlar maskelenebilir.

### Yönlendirme: program veya alan adı başına proxy

- Tek tek programları veya alan adlarını SOCKS5 ya da HTTP proxy üzerinden gönderir, örneğin çalışan bir Tor hizmetinden
- Windows proxy ayarına uyan programlarda, istersen uymayanlarda da çalışır
- **Oyunlar ve UDP trafiği için geçerli değildir.** Bunlar doğrudan bağlanmaya devam eder.
- Kapatıldığında önceki Windows proxy ayarını geri yükler

### Bağdaştırıcılar: geri dönüşü olan ayarlar

- IP adresi, ağ geçidi, DNS, MTU, metrik, sürücü seçenekleri ve protokoller tek yerde
- Uygulamadan önce neyin değişeceğini gösterir
- Ardından bağlantının hâlâ çalışıp çalışmadığını sorar. Yanıt gelmezse 30 saniye sonra eski değerleri geri yükler.
- Bir bağdaştırıcıya çift tıklamak ağdaki cihazları harita veya liste olarak gösterir: IP, MAC, üretici ve kendi verdiğin adlar
- Cihaz türü yalnızca cihaz veya FRITZ!Box bildirirse ya da kesin ise görünür. Aksi halde türü sen belirlersin.

### Ayrıca

<img src="img/tr/widget.png" width="264" alt="İndirme ve yüklemeyi gösteren masaüstü widget'ı"> <img src="img/tr/widget-dns.png" width="320" alt="Dört kutucuklu DNS widget'ı: DNS sorguları, engellenen, filtre kuralları ve yanıt süresi">

Masaüstündeki küçük bir widget indirme ve yüklemeyi gösterir. Ayrıca saatin yanında bir simge, otomatik başlatma ve yeni programlar ya da kesintiler için bildirimler vardır. İsteğe bağlı ikinci bir widget DNS korumasının sayılarını dört kutucukta gösterir.

NetMonitor kendini güncel tutar: yeni sürümleri GitHub'dan indirir, imzalarını denetler ve sakin bir anda kurar. Bu özellik kapatılabilir.

### Diller

- Almanca, İngilizce, İspanyolca, Lehçe, Yunanca, Fransızca, İtalyanca, Portekizce, Felemenkçe, Türkçe, Çekçe, Rumence ve Rusça
- *Ayarlar* bölümünden seçilir, aksi halde NetMonitor Windows'a uyar
- Kendi dil paketlerin: `lang` klasörüne bir dosya koy, açıklama oradaki `README.txt` içinde
- Kurulum programı Almancadır. Windows'tan veya sürücülerden gelen iletiler çevrilmez.

## Sistem gereksinimleri

| | En az | Önerilen |
|---|---|---|
| **İşletim sistemi** | Windows 10 sürüm 1809 ve üzeri, 64 bit | Windows 11 veya güncel Windows 10, 64 bit |
| **İşlemci** | 2 çekirdek, x64 | 4 çekirdek veya daha fazlası, özellikle hızlı hatlarda bant genişliği denetimi için |
| **Bellek** | 4 GB | 8 GB veya daha fazla |
| **Boş disk alanı** | 300 MB | 500 MB |
| **Ekran** | 1280 × 720 (pencere en az yaklaşık 1230 × 700) | 1920 × 1080 |
| **Haklar** | Yönetici | Yönetici |
| **Ayrıca gerekli** | [Npcap](https://npcap.com) | Npcap |

**Değerler nereden geliyor:** Windows sürümü, 64 bit, pencere boyutu, yönetici hakları ve Npcap programın kendisinden ve Qt 6.10'dan kaynaklanır. Kurulu program yaklaşık 200 MB yer kaplar. İşlemci ve bellek tahmindir; zayıf bilgisayarlarda denenmedi.

**Karşılaştırma için:** Ryzen 7 5800X3D üzerinde az trafikle NetMonitor yaklaşık 60 MB bellek ve tek bir işlemci iş parçacığının %2'sinden azını kullandı. Pencere açıkken yaklaşık 230 MB idi.

## Kurulum

1. `NetMonitor-Setup.exe` dosyasını başlat.
2. Npcap yoksa veya eskiyse kurulum güncel sürümü npcap.com adresinden indirir, imzasını denetler ve Npcap kurulumunu başlatır. Orada birkaç tıklama sana kalır; ücretsiz sürüm sessiz kurulamaz. Npcap olmadan yakalanan paketler ve dolayısıyla veri miktarları eksik kalır.
3. NetMonitor'u başlat ve yönetici sorusunu onayla.

## Bilmekte fayda var

- **Engelleme, yönlendirme ve bant genişliği denetimi yalnızca NetMonitor çalışırken etkilidir.** Windows güvenlik duvarı bundan bağımsız olarak etkin kalır. DNS koruması ayrı bir hizmettir ve istersen NetMonitor olmadan da filtrelemeye devam eder.
- **Veri tüketimi:** Hız testi, bufferbloat testi ve kalibrasyon hıza göre 1 GB'a kadar, kararlılık testindeki yük testi ise hızlı hatlarda birkaç GB tüketir. Testler Hetzner, Cloudflare, FS IT-Systeme, Clouvider ve CESNET sunucularına dağıtılır.
- **Hat izleme:** Her saniye yönlendiricine ve 1.1.1.1 (Cloudflare), 8.8.8.8 (Google) ve 9.9.9.9 (Quad9) adreslerine küçük bir test paketi gönderir ve kapatılabilir.
- **DNS testi:** Harici testte dnscheck.tools hizmeti DNS çözümleyicilerinin adreslerini, ipify.org ise genel IP'ni görür. Yalnızca düğmeye basınca başlar.
- **Saklanan veriler:** Ayarlar ve geçmiş bilgisayarında `%APPDATA%\NetMonitor` altında durur. Kararlılık testi ölçümleri 30 gün sonra silinir, DNS testi sonuçları hiç saklanmaz. Proxy parolaları şifreli saklanır.
- **Ev ağı:** Cihaz görünümü açılınca NetMonitor kendi ağındaki cihazları sorgular (ARP, Bonjour, UPnP, NetBIOS). FRITZ!Box'ta oturum açmak isteğe bağlıdır, parola bilgisayarda şifreli saklanır. Yönlendirici genel IP'yi söylemezse NetMonitor yalnızca onayınla Cloudflare'a sorar.
- **DNS koruması:** Seçtiğin DNS sunucusu, bilgisayarının sorduğu adları görür. Hizmet varsayılan olarak filtre listelerini günde bir kez sağlayıcılarından indirir; onlar bu sırada IP adresini görür.
- **Güncellemeler ve temaslar:** NetMonitor günde bir kez GitHub'a yeni sürüm sorar. *Gizlilik* altındaki liste bilgisayarında kalır, 90 gün sonra silinir ve kapatılabilir. *Tehdit koruması* açıkken NetMonitor günde yaklaşık bir kez herkese açık iki engelleme listesi indirir; sağlayıcı bu sırada IP adresini görür.
- **Virüsten koruma:** Bant genişliği denetimi ve Windows proxy ayarını yok sayan programların yönlendirilmesi WinDivert sürücüsünü kullanır. Bazı koruma programları bunu engeller.

## Kullanılan bileşenler

Qt 6, [Npcap](https://npcap.com), WinDivert (LGPL v3 veya GPL v2), [IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0) ve [Route Views](https://www.routeviews.org) AS verileri (CC BY 4.0). DNS hizmeti Go ile yazılmıştır ve AdGuard'ın [dnsproxy](https://github.com/AdguardTeam/dnsproxy) yazılımını kullanır (Apache 2.0). Filtre listeleri sağlayıcılarına aittir ve ancak açınca indirilir.

Üretici listesi IEEE'den, logolar [Simple Icons](https://simpleicons.org)'dan (CC0) gelir. Tüm markalar sahiplerine aittir.
