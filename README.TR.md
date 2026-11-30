# StaticGuard

**StaticGuard**, şüpheli dosyaları veya arşivleri **hiç çalıştırmadan** statik olarak inceleyen, elde ettiği teknik bulguları ve risk skorunu yapılandırılmış bir karar destek raporu halinde sunan masaüstü analiz aracıdır. Türkçe (`TR`) ve İngilizce (`EN`) arayüz desteği sunar; tekil dosyaları, hem şifresiz hem şifreli `.zip` arşivlerini ve Windows PE (`MZ` / `PE\x00\x00`) yapılarını analiz ederek kullanıcıya ön değerlendirme sağlar.

---

## 1. Uygulamanın Amacı ve Ne İçin Kullanılır?

StaticGuard'ın temel amacı, kaynağı bilinmeyen veya güvenilirliği şüpheli olan bir dosyayı doğrudan çalıştırarak sisteme risk sokmadan önce **statik izlerini, başlık yapısını, olası davranış/kalıcılık kalıplarını ve hash itibarını** incelemektir.

Kullanıcılar StaticGuard'ı şu amaçlarla kullanabilir:
* **Ön triyaj ve karar desteği:** İndirilen bir ikili dosyanın, betiğin veya arşivin ilk bakışta hangi yüksek riskli teknik özellikleri barındırdığını görmek.
* **Arşiv içi görünürlük:** Şifresiz veya şifreli `.zip` paketlerinin içindeki dosyaları geçici alanda tarayarak gizlenmiş veya şüpheli içerikleri ortaya çıkarmak.
* **Uzantı ve başlık doğrulaması:** Dosya uzantısı ile gerçek dosya başlığı (`magic bytes`) arasındaki uyuşmazlıkları yakalamak.
* **PE ve kod/metin incelemesi:** Windows yürütülebilir dosyalarındaki bölüm yapısını, `RWX` izinlerini, entropiyi, şüpheli API importlarını ve metin/komut kalıplarını tek ekranda toplamak.
* **Raporlama ve paylaşım:** Analiz sonuçlarını uygulama içi sekmelerde incelemek ve `HTML` veya `JSON` formatında dışa aktarmak.

---

## 2. Uygulamanın Sınırları (Neyi Yapmaz, Neyi Garanti Etmez?)

Güvenilir ve gerçekçi bir güvenlik aracı olmanın gereği olarak StaticGuard'ın sınırları açıktır:

* **Kesin antivirüs veya EDR değildir:** StaticGuard "bu dosya %100 temizdir" veya "bu dosya kesin zararlıdır" şeklinde mutlak hüküm vermez. Statik bulgular ve skorlar **karar destek** niteliğindedir.
* **Dinamik (çalışma zamanı) analiz yapmaz:** Dosya çalıştırılmadığı için çalışma anında çözülen bellek payload'ları, dinamik olarak kurulan ağ bağlantıları veya tetikleyiciye bağlı davranışlar doğrudan gözlemlenmez.
* **Ağır obfuscation ve packer'lar sinyali zayıflatabilir:** Güçlü paketleme, şifreleme veya gizleme teknikleri kullanan örneklerde düz metin kalıpları veya standart import tabloları kısmen gizlenebilir; bu durumlarda entropi, bölüm özellikleri ve VirusTotal verisi kritik hale gelir.
* **Meşru araçlarda yüksek puan üretebilir:** Yönetici araçları, sistem yardımcı programları, geliştirici araçları veya güvenlik/otomasyon betikleri de `CreateProcess`, ağ erişimi, kayıt defteri veya komut satırı kalıpları içerebildiğinden bazen orta veya yüksek puan alabilir (**yanlış pozitif** ihtimali).
* **Yeni/bilinmeyen örneklerde düşük puan verebilir:** Hiç görülmemiş veya izleri minimumda tutulmuş örneklerde statik kurallar tetiklenmeyebilir (**yanlış negatif** ihtimali).

---

## 3. Özellikler ve Nasıl Çalışırlar?

### A. Dosya ve Arşiv Analizi (Tekil Dosya & Şifreli/Şifresiz ZIP)
* **Ne işe yarar:** Seçilen dosyayı statik olarak okur; `.zip` arşivlerinde içindeki dosyaları da tarayarak arşiv altına gizlenmiş bulguları görünür kılar.
* **Nasıl çalışır:** Tekil dosyalarda başlık, entropi, yapı ve kural analizini çalıştırır. `.zip` dosyalarında hem şifresiz hem de parola gerektiren arşivler için iç bileşenleri güvenli geçici alanda ele alır, her bir dosyayı statik kurallardan geçirir ve bulguları rapor içinde ilişkilendirir.

### B. Dosya Uzantısı / İçerik Uyuşmazlığı (`Magic Bytes`)
* **Ne işe yarar:** Dosya uzantısının (örneğin `.txt`, `.jpg`, `.pdf` veya yürütülebilir olmayan/farklı bir uzantı) arkasında gerçekte başka bir dosya türü gizlenip gizlenmediğini tespit eder.
* **Nasıl çalışır:** Dosyanın ilk baytlarını (`MZ`, `PK\x03\x04`, `\x7fELF` vb.) okuyarak dosya uzantısının beklenen yapıyla çelişip çelişmediğini kontrol eder; örneğin yürütülebilir olmayan bir uzantının `MZ` başlığı taşıması durumunda uyuşmazlık bulgusu üretir.

### C. Windows PE Yapısı, Bölüm Entropisi ve `RWX` Analizi
* **Ne işe yarar:** Windows yürütülebilir dosyalarının (`PE`) iç yapısındaki olası manipülasyon, paketleme veya tehlikeli bellek izinlerini ortaya çıkarır.
* **Nasıl çalışır:** `MZ` ve `PE\x00\x00` başlıklarını ayrıştırarak mimari ve derleme zamanı gibi temel bilgileri çıkarır; bölümlerin boyutunu ve **Shannon entropisini** hesaplar (yüksek entropi sıkıştırılmış/şifrelenmiş/paketlenmiş alana işaret edebilir) ve hem yazılabilir hem çalıştırılabilir (**`RWX`**) bölümleri işaretler.

### D. Şüpheli Davranış, Komut ve Kalıp Tespiti (`SUSPICIOUS_RULES`)
* **Ne işe yarar:** Zararlı yazılımlarda sıkça görülen kalıcılık, gizlenme, uzaktan indirme, bellek/işlem erişimi ve kodlama tekniklerine dair ipuçlarını tarar.
* **Nasıl çalışır:** Dosya içeriğinde ve ayrıştırılabilir metin/import verilerinde zamanlanmış görev (`schtasks`), başlangıç/kayıt defteri kalıcılığı (`CurrentVersion\Run`, `reg add`), gizli/kodlanmış komut satırı (`powershell -enc`, `-w hidden`), kabuk komutları, bellek/enjeksiyon API'leri (`VirtualAlloc`, `WriteProcessMemory`, `CreateRemoteThread`), ağ/indirme çağrıları, dinamik yükleme (`LoadLibraryA`, `GetProcAddress`), Base64/kodlanmış bloklar ve doğrudan IP ya da `%TEMP%` / `%APPDATA%` gibi hedef yol kalıplarını arar.

### E. Hash Hesaplama ve VirusTotal Entegrasyonu
* **Ne işe yarar:** Dosyanın kriptografik parmak izini üretir ve varsa topluluk/motor tespit geçmişini tek ekrana getirir.
* **Nasıl çalışır:** Dosya için `SHA-256` özeti hesaplar; kullanıcı tarafından VirusTotal API anahtarı sağlanmışsa bu hash üzerinden sorgu yaparak tespit sayılarını ve ilgili özet bilgileri rapora ekler.

### F. İki Dilli Arayüz (`TR` / `EN`) ve Rapor Sekmeleri
* **Ne işe yarar:** Arayüz metinlerini ve rapor etiketlerini Türkçe ve İngilizce arasında anında değiştirmenize, bulguları katmanlara ayrılmış şekilde incelemenize ve dışa aktarmanıza olanak tanır.
* **Nasıl çalışır:** Merkezi `I18N` katmanı üzerinden arayüz ve rapor başlıklarını günceller; sonuçları **Şüpheli Kod & Kayıtlı Görevler**, **PE / Arşiv Detayları**, **Özet & VirusTotal** ve **Ham JSON Rapor** sekmelerinde sunar, ayrıca `HTML` ve `JSON` çıktısı üretir.

---

## 4. Puanlama Sistemi Nasıl Okunmalı?

StaticGuard, tespit edilen bulguların şiddetine, sayısına, yapısal/entropi sinyallerine ve (varsa) ek bağlama göre bir **risk skoru** hesaplar. Bu puanı tek başına "kesin zararlılık yüzdesi" gibi değil, **inceleme önceliği ve sinyal yoğunluğu göstergesi** olarak okumalısın:

* **Düşük Skor / Düşük Risk:** Belirgin yüksek riskli kalıp, `RWX` bölüm veya kritik uyuşmazlık tespit edilmediğini gösterir. Yine de dosyanın kaynağını doğrulamak ve şüpheli durumlarda VirusTotal / izole kontrol yapmak gerekir.
* **Orta Skor / Orta Risk:** Dikkat gerektiren bazı kalıpların, entropi artışının, şifreli/iç içe arşivin veya tekil şüpheli sinyallerin bir arada görüldüğünü gösterir. Dosyanın ne işe yaradığı, kimin ürettiği ve hangi bağlamda geldiği mutlaka incelenmelidir.
* **Yüksek Skor / Yüksek Risk:** Birden fazla kritik sinyalin (örneğin uzantı-başlık uyuşmazlığı, `RWX` bölüm, yüksek entropi, riskli API importları, kalıcılık/gizli komut kalıpları veya VirusTotal tespitleri) biriktiğini gösterir. Bu dosyalar **doğrudan çalıştırılmamalı**, izole bir ortamda detaylı olarak değerlendirilmelidir.

**Okuma kuralı:** Puanı her zaman **hangi bulgunun puanı artırdığı** ile birlikte oku. Örneğin 1 adet meşru yönetim komutuyla yükselen puan ile `MZ` uyuşmazlığı + `RWX` bölüm + enjeksiyon/indirme kalıplarının birleştiği puan aynı ağırlıkta değerlendirilmemelidir.

---

## 5. Kurulum ve Kullanım

### Kaynak Koddan Çalıştırma
```bash
git clone <REPO_URL>
cd <PROJE_KLASORU>
python static_guard.py

.exe Olarak Derleme (PyInstaller)
Güncel koddan bağımsız çalıştırılabilir dosya almak için proje dizininde:
python -m py_compile static_guard.py
pyinstaller --clean --noconfirm --onefile --windowed --name StaticGuard static_guard.py
```
Temel Kullanım Akışı
Uygulamayı aç ve üst menüden dili TR veya EN olarak seç.

İstersen VirusTotal API anahtarını gir.

Dosya Seç ile analiz etmek istediğin dosyayı veya .zip arşivini seç.

Çalıştırmadan Analiz Et butonuna bas.

Sekmelerdeki bulguları incele ve gerekirse raporu HTML veya JSON olarak kaydet.

6. Windows Defender / SmartScreen Uyarısı Nasıl Çözülür?
Kendi derlediğin .exe dosyaları veya yeni yayınlanan bağımsız yürütülebilir araçlar, ticari kod imzalama sertifikasına sahip olmadıkları ve henüz yaygın bilinirlik kazanmadıkları için Windows Defender veya Microsoft Defender SmartScreen tarafından "Windows PC'nizi korudu" ya da potansiyel istenmeyen/bilinmeyen dosya uyarısıyla engellenebilir veya karantinaya alınabilir.

Kendi derlediğin veya güvendiğin release dosyasını kullanırken şu adımları izleyebilirsin:

SmartScreen uyarısında devam etme (yalnızca kendi güvendiğin derlemen için):

"Windows PC'nizi korudu" penceresi açılırsa Ek bilgi (More info) bağlantısına tıkla.

Dosyanın kaynağından eminsen Yine de çalıştır (Run anyway) seçeneğini kullan.

Karantinaya alınan dosyayı geri yükleme ve dışlama ekleme:

Windows Güvenliği → Virüs ve tehdit koruması → Koruma geçmişi bölümüne gir.

Engellenen veya karantinaya alınan StaticGuard.exe kaydını seçip Eylemler → Geri yükle (Restore) veya İzin ver (Allow) de.

Geliştirme/test klasörünü (örneğin proje veya dist dizinini) Virüs ve tehdit koruması ayarları → Dışlamalar → Dışlama ekle → Klasör üzerinden çalışma dizini olarak ekleyebilirsin (geniş ve genel klasörlere gereksiz dışlama vermekten kaçın).

Engeli kaldırma (Unblock):

İnternetten veya başka bir kaynaktan inen .exe / .zip dosyalarında Windows "Bu dosya başka bir bilgisayardan geldi..." işareti koyabilir. Dosyaya sağ tıkla → Özellikler → alt kısımda Engeli Kaldır (Unblock) kutusunu işaretleyip Uygula de.

Güvenlik notu: Bu adımları yalnızca kendi derlediğin veya kaynağını kesin olarak doğruladığın StaticGuard sürümü için uygula; analiz ettiğin şüpheli dosyalar için Defender dışlaması açma ve onları asla ana sisteminde çalıştırma.

7. Güvenli Test ve Katkı Notu
Şüpheli örneklerle veya zararlı analiz senaryolarıyla çalışırken işlemleri her zaman izole bir sanal makinede (VM) ve dosyaları çalıştırmadan gerçekleştir.

Hata bildirimleri, yeni tespit kuralları veya iyileştirme önerileri için issue açabilir ya da pull request gönderebilirsin.
