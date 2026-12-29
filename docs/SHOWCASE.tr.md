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
- **Tüm ev ağını denetlemek:** NetMonitor yalnızca çalıştığı bilgisayarı görür ve yavaşlatır.
- **Virüsten koruma yerine kullanmak:** zararlı yazılımları tanımaz.
- **Yönetici hakkı olmayan bilgisayarlar:** program başlarken bu hakkı ister.

## Neler yapabilir

### Ağ: neler olduğunu gör

- Tüm bağlantılar programa göre, hareketli grafik ve tablo olarak
- Her bağlantı için: karşı taraf, hizmet, yaklaşık yer, işletmeci ve veri miktarı
- İnternet, ev ağı, gelen ve şu anda etkin bağlantılar için filtreler, ayrıca arama
- Tek tek paketler için ayrı görünüm
- Listede veya grafikte sağ tıkla: duraklat (5, 15 veya 60 dakika da olur), engelle, bağlantıyı kes veya yönlendir

Yerler birlikte gelen bir veritabanından alınır. Bunun için internette hiçbir şey sorgulanmaz.

### Güvenlik duvarı: yeni programlar önce sorar

<img src="img/tr/nachfrage.png" width="430" alt="Soru: curl.exe internete çıkmak istiyor">

- Bilinmeyen programlar sen yanıtlayana kadar engelli kalır: *İzin ver*, *Yalnızca bu kez* veya *Engelle*
- Programlar, adresler ve bağlantı noktaları için kendi kuralların, istenirse süreli
- Bağlantı noktası açma, istenirse yalnızca ev ağı için
- Gelen TCP bağlantılarını tek kutuyla engelleme
- *Tümünü engelle* bilgisayarı ağdan hemen ayırır

İlk açılışta, ilk dakikada çevrimiçi olan programlar izinli sayılır. Windows çekirdek hizmetleri ve ev ağına giden bağlantılar sorulmadan çıkar.

### Hat: bant genişliğini paylaştır

![İndirme ve yükleme ile bant genişliği denetimi](img/tr/bandbreite.png)
*Bant genişliği denetimi, burada örnek değerlerle.*

- Hattı programlar arasında adil paylaştırır ve kuyrukları kısa tutar (CAKE ve FQ-CoDel yöntemlerine göre)
- Program başına: en yüksek hız, güvenceli en düşük hız ve öncelik
- Hattın kapasitesini tek düğmeyle ölçer
- Yük altında yanıt süreleri artınca hızı kendiliğinden düşürür
- Ev ağındaki trafiğe dokunmaz

### Hat: izle ve test et

![Ping, jitter ve paket kaybıyla hat izleme](img/tr/leitung.png)
*Yönlendiriciye ve internete sürekli ölçüm, burada örnek değerlerle.*

- Her saniye ping, jitter ve paket kaybı, yönlendirici ve internet için ayrı ayrı
- A+ ile F arası notla bufferbloat testi: hat tam yük altında ne kadar ağırlaşıyor?
- En çok tüketen programlarla birlikte 12 aya kadar geçmiş
- Sesli ve görüntülü aramaları (Discord, Teams, Zoom, TeamSpeak …) ve paket kayıplarını tanır
- Uygun paket boyutunu (MTU) bulur ve TCP değerlerini ayarlar. İlk TCP değerleri geri yüklenebilir.

### Hat: kararlılık testi

![Yönlendirici ve internetteki iki hedefle kararlılık testi](img/tr/stabilitaet.png)
*Yönlendirici ve internetin yanıt süreleri yan yana, burada örnek değerlerle. Çizgideki her nokta gerçek bir istektir.*

- Birden çok hedefi aynı anda ölçer; 1 ila 60 dakika boyunca veya durdurana kadar, 0,25 ila 5 saniyede bir
- Medyan, P95, dalgalanma ve zaman aşımlarını gösterir; kesintinin yönlendiricide mi yoksa ötesinde mi olduğunu anlar
- İsteğe bağlı yük testi: tam indirme ve yüklemede yanıt süreleri ne kadar artıyor?
- Kendi sunucunun HTTPS yanıt süresini de ölçebilir. 204 durumuyla yanıt veren bir adres yeterlidir.
- CSV ve JSON olarak dışa aktarma, istenirse anonim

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

### Tanılama: DNS testi

![Gözlenen çözümleyiciler ve DNSSEC denetimiyle DNS testi](img/tr/dnstest.png)
*DNS testi, burada örnek değerlerle.*

- Her bağdaştırıcıda ayarlı DNS sunucularını ve internetteki bir test sunucusunun gerçekten gördüğü çözümleyicileri gösterir
- İstersen bunları beklediğin sağlayıcılarla karşılaştırır. Böylece DNS'in VPN dışından gittiği fark edilir.
- Geçerli ve bilerek bozulmuş yanıtlarla DNSSEC'in çalışıp çalışmadığını denetler
- *Yerel* kipi yalnızca ev ağındaki DNS sunucularının yanıt verip vermediğini denetler ve internete hiçbir şey göndermez. Dışa aktarılanlar maskelenebilir.

### Yönlendirme: program veya alan adı başına proxy

- Tek tek programları veya alan adlarını SOCKS5 ya da HTTP proxy üzerinden gönderir, örneğin çalışan bir Tor hizmetinden
- Windows proxy ayarına uyan programlarda çalışır; yani tarayıcılarda ve birçok uygulamada
- **Oyunlar ve UDP trafiği için geçerli değildir.** Bunlar doğrudan bağlanmaya devam eder.
- Kapatıldığında önceki Windows proxy ayarını geri yükler

### Bağdaştırıcılar: geri dönüşü olan ayarlar

- IP adresi, ağ geçidi, DNS, MTU, metrik, sürücü seçenekleri ve protokoller tek yerde
- Uygulamadan önce neyin değişeceğini gösterir
- Ardından bağlantının hâlâ çalışıp çalışmadığını sorar. Yanıt gelmezse 30 saniye sonra eski değerleri geri yükler.

### Ayrıca

<img src="img/tr/widget.png" width="264" alt="İndirme ve yüklemeyi gösteren masaüstü widget'ı">

Masaüstündeki küçük bir widget indirme ve yüklemeyi gösterir. Ayrıca saatin yanında bir simge, otomatik başlatma ve yeni programlar ya da kesintiler için bildirimler vardır.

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

- **Engelleme, yönlendirme ve bant genişliği denetimi yalnızca NetMonitor çalışırken etkilidir.** Windows güvenlik duvarı bundan bağımsız olarak etkin kalır.
- **Veri tüketimi:** Hız testi, bufferbloat testi ve kalibrasyon hıza göre 1 GB'a kadar, kararlılık testindeki yük testi ise hızlı hatlarda birkaç GB tüketir. Testler Hetzner, Cloudflare, FS IT-Systeme, Clouvider ve CESNET sunucularına dağıtılır.
- **Hat izleme:** Her saniye yönlendiricine ve 1.1.1.1 adresine (Cloudflare) küçük bir test paketi gönderir ve kapatılabilir.
- **DNS testi:** Harici testte dnscheck.tools hizmeti DNS çözümleyicilerinin adreslerini, ipify.org ise genel IP'ni görür. Yalnızca düğmeye basınca başlar.
- **Saklanan veriler:** Ayarlar ve geçmiş bilgisayarında `%APPDATA%\NetMonitor` altında durur. Kararlılık testi ölçümleri 30 gün sonra silinir, DNS testi sonuçları hiç saklanmaz. Proxy parolaları şifreli saklanır.
- **Virüsten koruma:** Bant genişliği denetimi WinDivert sürücüsünü kullanır. Bazı koruma programları bunu engeller.

## Kullanılan bileşenler

Qt 6, [Npcap](https://npcap.com), WinDivert (LGPL v3 veya GPL v2), [IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0) ve [Route Views](https://www.routeviews.org) AS verileri (CC BY 4.0).
