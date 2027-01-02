<div align="center">

<a href="https://buymeacoffee.com/abdullaherturk" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" style="height: 60px !important;width: 217px !important;" ></a>

# 🔍 NetScan v3 — Network Inventory Scanner 

**Windows için Hızlı Paralel Ağ Envanteri, Güvenlik, Yazıcı Toner ve Sistem Yöneticisi Aracı**

**Fast Parallel Network Inventory, Security, Printer Toner & Sysadmin Scanner for Windows**

![Platform](https://img.shields.io/badge/Platform-Windows-0078D6?style=for-the-badge)
![Tech](https://img.shields.io/badge/Tech-Batch_·_PowerShell_·_C%23-6366f1?style=for-the-badge)
![Languages](https://img.shields.io/badge/Languages-9_(EN_·_TR_·_DE_·_ES_·_FR_·_IT_·_NL_·_RU_·_UK)-0284c7?style=for-the-badge)
[![Release](https://img.shields.io/badge/Release-v3.0-16a34a?style=for-the-badge&logo=github)](https://github.com/abdullah-erturk/Network-Inventory-Scanner/releases)
[![Changelog](https://img.shields.io/badge/Changelog-v3.0-475569?style=for-the-badge)](CHANGELOG.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-eab308?style=for-the-badge)](LICENSE)

<p>
  <a href="https://github.com/abdullah-erturk/Network-Inventory-Scanner/archive/refs/heads/main.zip"><strong>⬇️ İndir / Download</strong></a> &nbsp;·&nbsp;
  <a href="CHANGELOG.md"><strong>📋 Sürüm Geçmişi / Changelog (CHANGELOG.md)</strong></a> &nbsp;·&nbsp;
  <a href="PRIVACY.md"><strong>🔒 Gizlilik Politikası / Privacy Policy (PRIVACY.md)</strong></a>
</p>

<img src="images/tr_main.png" alt="NetScan v3 Ana Pencere" width="880">

</div>

---

<details>
<summary><strong>🇹🇷 Türkçe Dokümantasyon</strong></summary>

### 📌 NetScan Nedir ve Ne İşe Yarar?

**NetScan**, Windows ortamında hiçbir kurulum, ek sürücü veya harici araç (`nmap`, `snmpwalk` vb.) gerektirmeden tek bir **`NetScan.cmd`** dosyasıyla çalışan modern bir **ağ envanteri, cihaz keşfi, güvenlik denetimi ve sistem yöneticisi** uygulamasıdır.

Hibrit **Batch + PowerShell + bellek içi derlenen C# WinForms** (`NetScan.cmd`) veya saf **C# .NET 4.8** (`NetScan.exe`) olarak çalışır. Modern buzlu cam **Karanlık / Aydınlık** arayüz tasarımını ve **9 dilde** anlık dil geçişini (**Türkçe, İngilizce, Almanca, İspanyolca, Fransızca, İtalyanca, Felemenkçe, Rusça, Ukraynaca**) sunar.

**Kimler için tasarlandı?**
- **Sistem Yöneticileri & BT Ekipleri:** Kurumsal ağdaki tüm bilgisayar, sunucu, yazıcı, NAS, switch, IP kamera ve yetkisiz cihazları saniyeler içinde envantere alma; MAC tabanlı kalıcı etiketleme ve periyodik izleme.
- **Bilgi Güvenliği Uzmanları:** Açık Telnet/FTP/VNC/Redis/veritabanı portlarını, süresi dolmuş veya yaklaşan HTTPS/TLS sertifikalarını ve ağ topolojisindeki beklenmedik değişiklikleri hızlıca tespit etme.
- **Yardım Masası & Ofis Destek:** Ağdaki tüm yazıcıların **toner / drum seviyelerini** ve **toplam sayfa sayaçlarını** tek ekranda görme; düşük tonerli yazıcıları önceden fark etme; sağ tıkla RDP/SSH/SMB/Ping/Traceroute ve Wake-on-LAN başlatma.
- **Ağ Mühendisleri & Ev / Lab Kullanıcıları:** Güvenlik duvarı nedeniyle ping'e yanıt vermeyen cihazları bile Layer-2 ARP + TCP + mDNS/SSDP ile yakalama; sonuçları interaktif HTML, Excel uyumlu CSV, JSON veya TXT olarak arşivleme.

---

### 🖼️ Ekran Görüntüleri (Türkçe)

#### Ana Pencere — Karanlık ve Aydınlık Tema
| Karanlık Tema | Aydınlık Tema |
| :---: | :---: |
| ![NetScan Türkçe Karanlık](images/tr_main.png) | ![NetScan Türkçe Aydınlık](images/tr_main_light.png) |

#### Cihaz Ayrıntıları (SNMP CMYK Toner Çubukları & Sayfa Sayacı) ve Gelişmiş Ayarlar
| Cihaz Ayrıntıları & Toner Durumu | Gelişmiş Ayarlar |
| :---: | :---: |
| ![Cihaz Ayrıntıları ve Toner](images/tr_details.png) | ![Gelişmiş Ayarlar](images/tr_settings.png) |

#### Yerel Web Arayüzü (Tarayıcı Üzerinden Tam Kontrollü Panel)
| Karanlık Web Arayüzü | Aydınlık Web Arayüzü |
| :---: | :---: |
| ![Türkçe Karanlık Web Arayüzü](images/tr_web_ui.png) | ![Türkçe Aydınlık Web Arayüzü](images/tr_web_ui_light.png) |

#### İnteraktif HTML Web Raporu (SVG Grafikler, CMYK Toner Barları, TLS & Diff Uyarıları)
| Karanlık Web Raporu | Aydınlık Web Raporu |
| :---: | :---: |
| ![Türkçe Karanlık HTML Raporu](images/tr_web_report.png) | ![Türkçe Aydınlık HTML Raporu](images/tr_web_report_light.png) |

---

### ✨ Tüm Özellikler

#### 1. Akıllı Keşif ve Parmak İzi
- **Gerçek Alt Ağ (CIDR) & Aralık Desteği:** Sistemdeki aktif ağ bağdaştırıcılarını listeler, fiziksel adaptörleri (Ethernet / Wi-Fi) sanal adaptörlerin (WSL / VMware / Hyper-V) önünde sunar ve adaptörün gerçek `PrefixLength` değerini (`/24`, `/23`, `/25` vb.) otomatik doldurur. Tek IP (`192.168.1.10`), CIDR (`10.0.0.0/24`) veya IP aralığı (`192.168.1.1-100`) destekler; ağ (`.0`) ve broadcast (`.255`) adreslerini otomatik atlar.
- **ICMP (Ping) Kapalı Cihaz Keşfi:** Windows Güvenlik Duvarı arkasındaki PC'leri, telefonları, Akıllı TV'leri ve IoT cihazlarını **Layer-2 `SendARP`** ve **TCP fallback** ile tespit eder.
- **mDNS / Bonjour & SSDP Keşfi:** Hedef alt ağa ait adaptöre bağlanarak paralel çoklu yayın sorgusu yapar; Apple cihazları, yazıcılar, NAS, Akıllı TV ve IoT cihazlarının dostça servis/model adlarını ek süre harcamadan toplar.
- **Paralel Port Tarama & HTTP `<title>` / Banner Okuma:** `RunspacePool` tabanlı paralel tarama; Hızlı (`100 ms`), Dengeli (`180 ms`) ve Derin (`350 ms`) zaman aşımı profilleri. FTP, SSH ve HTTP (`80/8080`) servislerinden banner ve web sayfası `<title>` + `Server:` bilgisini UTF-8 olarak çeker.
- **Genişletilmiş OUI Üretici & OS Tahmini:** Tek geçişli toplu ARP/Komşu tablosu (`Get-NetNeighbor` + `arp -a` yedeği), **447 yerleşik OUI** üretici kaydı ve TTL + port + üretici + mDNS/SNMP birleşik cihaz/OS sınıflandırması.

#### 2. Yazıcı Toner Seviyeleri ve Sayfa Sayacı (RFC 3805 Printer-MIB)
- Harici araç gerektirmeyen saf .NET **SNMPv1/v2c BER istemcisi** (`reqId` doğrulamalı) üzerinden ağ yazıcılarının **CMYK toner, drum ve atık kutusu** seviyelerini ve **toplam sayfa sayacını** (`prtMarkerLifeCount`) okur.
- Ana tabloda `Toner: K:78% C:54% M:12% Y:89%` özeti, **Cihaz Ayrıntıları** ve **HTML raporunda** renkli seviye çubukları, ≤ %15 düşük toner kırmızı vurgusu (atık kutusu hariç) ve tek tıkla **`Yazıcılar`** filtresi sunar.

#### 3. Güvenlik Denetimi ve Risk Puanlaması
- **HTTPS (443/8443) SSL/TLS Sertifika Denetimi:** İşletim sistemi varsayılanıyla (Windows 10/11'de TLS 1.3 + 1.2) ve eski sistemler için taze sokette TLS 1.2/1.1/1.0 yedeğiyle sertifika `CN`, veren kurum ve bitiş tarihini okur; süresi dolmuş veya ≤ 30 gün kalmış sertifikaları raporlar.
- **Risk Puanlama Tablosu:**

| Risk Seviyesi | Puan | Tetikleyen Etkenler |
| :--- | :---: | :--- |
| 🔴 **Yüksek** | `≥ 3` | Mevcut hesapla erişilebilir SMB `C$` (`+3`) veya birden fazla riskin birleşimi (örn. Telnet + FTP) |
| 🟡 **Orta** | `1–2` | Telnet `23` (`+2`), VNC `5900` (`+2`), Redis `6379` (`+2`), FTP `21` (`+1`), RDP `3389` (`+1`), MSSQL/MySQL/PostgreSQL (`+1`), Süresi Dolmuş TLS (`+1`) |
| 🟢 **Düşük** | `0` | Güvensiz eski servis veya süresi dolmuş sertifika tespit edilmedi |

> [!WARNING]
> **SMB `C$` Denetimi Hakkında:** Bu seçenek varsayılan olarak **kapalıdır**. Açıldığında taramayı çalıştıran Windows hesabının kimlik doğrulamasını 445 portu açık hedeflere gönderir; bu nedenle Domain Admin hesabıyla veya güvenilmeyen ağlarda açılmaması önerilir (NTLM özeti riski ve Event ID 4625 logları).

#### 4. Sistem Yöneticisi (Sysadmin) Araçları
- **Sağ Tık Menüsü:** `Cihaz Ayrıntıları`, `Etiketle / Bilinen Cihaz İşaretle`, `HTTP / HTTPS`, **özel port destekli `RDP (mstsc)` (varsayılan `3389`)**, `SSH`, `SMB Paylaşımı (\\IP)`, **Canlı Sürekli Ping / Traceroute**, tek cihaz **Detaylı Port Tarayıcı (`1–1024` / özel aralık — asenkron C# motoru)**, **Wake-on-LAN** ve tek tıkla IP/MAC/Ad/Satır kopyalama.
- **Cihaz Envanteri & Yetkisiz Cihaz Tespiti:** MAC adresine göre kalıcı özel ad, konum, not ve `Bilinen / Güvenilir` işareti (`%LOCALAPPDATA%\NetScan\inventory.json`). Güvenilir cihazlar tabloda yeşil **`Güvenilir`** etiketiyle görünür; en az bir cihaz güvenilir işaretlendiğinde listede olmayan tüm MAC'ler **`!Bilinm.`** etiketiyle öne çıkarılır ve **`Bilinmeyen`** sekmesiyle filtrelenir. Envanter penceresinde **`Taranan Cihazları Ekle (Güvenilir)`**, **`Düzenle`** ve **`Shift + Tık` / `Ctrl + A` / `Delete`** ile toplu kaldırma desteklenir; bozuk JSON otomatik `.bad` olarak yedeklenir.
- **Gelişmiş Ayarlar (`Araçlar → Gelişmiş Ayarlar`):** `Standart (14)` / `Geniş (+DB/VNC/Redis/WinRM)` / `Özel` TCP port profili, özel **SNMP community** adı, DNS/NetBIOS, mDNS/SSDP ve TLS denetim anahtarları.
- **İzleme Modu (`Araçlar → İzleme Modu`):** 1, 5, 15 veya 30 dakikalık aralıklarla otomatik yeniden tarama; yeni cihaz, çevrimdışı cihaz, yetkisiz cihaz veya düşük toner tespitinde sesli uyarı ve günlük kaydı.
- **Wake-on-LAN (`Araçlar → Wake-on-LAN`):** Bilinen veya taranmış cihazlardan seçerek ya da elle MAC + alt ağ broadcast IP girerek Magic Packet gönderme.
- **Yerel Web Arayüzü (`NetScan.cmd --web [hedef]` veya üst çubuktaki `Web Arayüzü` düğmesi):** Harici sunucu veya yönetici izni gerektirmeden yalnızca `127.0.0.1` üzerinde, porta özel **`sessionStorage` oturum tokenı** (çerezsiz, portlar arası sızıntısız) ve `X-NetScan-Token` + Origin korumalı yerel HTTP sunucusu açar. Masaüstü ile birebir aynı özelliklere sahiptir: masaüstünde taranan cihazların otomatik aktarımı, canlı tarama, SVG grafikler, CMYK toner barları, özel portlu RDP/SSH/SMB, canlı Ping/Traceroute, derin port tarama, WoL, çoklu seçimli Envanter, sesli İzleme Modu, Tarama Karşılaştırma, Günlük (Temizle/Kaydet), Geçmiş temizleme, Hakkında ve HTML/CSV/JSON/TXT indirme. F5 yenilemede devam eden taramaya yeniden bağlanır; tarayıcı kapandığında sunucu otomatik sonlanır.

#### 5. Değişim Tespiti (Diff), Dışa Aktarma ve Karşılaştırma
- **Alt Ağ Bazlı Diff Geçmişi:** Her hedef alt ağın son başarılı taraması `%LOCALAPPDATA%\NetScan\history\` altında ayrı tutulur (hatalı/iptal edilen taramalar geçmişi bozmaz).
- **4 Rapor Formatı:**
  - **HTML (`.html`):** Tamamen çevrimdışı çalışan **Türkçe / İngilizce** anlık dil değiştirici (`src\web_lang\`), **Koyu / Açık** tema, gömülü SVG favicon, saf **SVG/CSS grafikleri** (Risk Donut, OS & Üretici barları), Düşük Toner ve TLS uyarı kutuları, CMYK toner çubukları, yeşil `Güvenilir` rozeti, canlı arama, filtre hapları, sütun sıralama ve **yatay A4 (Landscape) taşmasız Yazdır / PDF** (XSS korumalı).
  - **CSV (`.csv`):** Excel uyumlu UTF-8 BOM + formül enjeksiyonu korumalı (`=`, `+`, `-`, `@`).
  - **JSON (`.json`):** Tüm cihaz, toner, TLS, keşif ve envanter verilerini içeren yapılandırılmış anlık görüntü.
  - **TXT (`.txt`):** Düz metin tablo raporu.
- **İki Taramayı Karşılaştır (`Araçlar → İki Tarama Kaydını Karşılaştır`):** Kaydedilmiş iki `.json` veya `.csv` taramasını (ya da mevcut taramayı) yan yana karşılaştırıp eklenen, ayrılan ve port/risk/toner/MAC/ad bilgisi değişen cihazları listeler.

---

### 🚀 Kullanım ve Gereksinimler

```batch
# Grafik arayüzle başlatmak için çift tıklayın (taşınabilir script veya saf C# .exe):
NetScan.cmd
NetScan.exe

# Veya hedefi doğrudan komut satırı argümanı olarak verin:
NetScan.cmd 192.168.1.0/24
NetScan.exe 10.0.0.1-50

# Veya doğrudan tarayıcıda yerel Web arayüzünü başlatın (isteğe bağlı otomatik hedefle):
NetScan.cmd --web
NetScan.exe --web 192.168.1.0/24
```

**Gereksinimler:** Windows 7 SP1 / 8 / 10 / 11 · PowerShell 5.1+ · **.NET Framework 4.5+** *(Windows 7'de yalnızca .NET 4.0 yüklüyse async C# bileşenleri derlenmez)*

---

### 🛠️ Kaynak Kod Yapısı (`src\`) ve Derleme

`NetScan.cmd` dosyası `src\` klasöründeki modüler kaynak dosyalardan üretilir ve SHA-256 öz-bütünlük kontrolü içerir:

```text
src\
├── launcher.bat              # Hibrit Batch/PowerShell başlatıcı ve SHA-256 öz-kontrolü
├── app.ps1                   # NetScan.cmd tarama motoru, arayüz mantığı, araçlar, envanter, izleme ve raporlama
├── ui.cs                     # Ortak C# WinForms tema (NetScanUI), SNMP Printer-MIB, ARP/WoL/TLS/mDNS/SSDP, AsyncPortScanner, LiveProc, MiniHttpServer
├── cs\                       # Saf C# (.NET 4.8) derleme kaynakları (NetScan.exe & dist\NetScan.msix)
│   ├── AssemblyInfo.cs       # Win32 sürüm ve geliştirici kaynak bilgileri (NetScan v3 / Abdullah ERTÜRK)
│   ├── Models.cs             # Ayarlar, dil kaynak okuyucu, IP aralığı, envanter ve diff geçmişi
│   ├── OuiTable.cs           # 447 yerleşik OUI üretici tablosu
│   ├── Scanner.cs            # Paralel async tarama motoru (Ping, ARP, TCP, mDNS/SSDP, SNMP, TLS)
│   ├── Reports.cs            # HTML, CSV, JSON, TXT rapor üretici ve anlık görüntü okuyucu
│   ├── Dialogs.cs            # Tüm sistem yöneticisi pencereleri (Ayrıntılar, RDP, Ayarlar, Envanter, WoL, Ping, Port, İzleme, Karşılaştır, Hakkında)
│   ├── WebServer.cs          # Yerel Web UI HTTP sunucusu (sessionStorage token, tam özellik eşitliği)
│   ├── MainForm.cs           # Ana masaüstü WinForms arayüzü
│   └── Program.cs            # Giriş noktası (--web ve otomatik hedef desteği)
├── msix\
│   └── AppxManifest.xml      # Microsoft Store MSIX paket bildirimi (runFullTrust + yerel ağ yetkileri)
├── web_ui.html               # Ortak yerel Web arayüzü ön yüzü (--web modu, lang + web_lang birleşik çoklu dil)
├── lang\
│   ├── en.ini                # Uygulama İngilizce metinleri (temel dil)
│   └── tr, de, es, fr, it, nl, ru, uk .ini  # 8 ek uygulama dili (toplam 9 dil)
├── web_lang\
│   ├── en.ini                # HTML web raporu İngilizce metinleri (temel dil)
│   └── tr, de, es, fr, it, nl, ru, uk .ini  # 8 ek web/rapor dili (toplam 9 dil)
├── build.ps1                 # Çok hedefli derleyici (NetScan.cmd, NetScan.exe, dist\NetScan.msix)
└── drag-drop_build.ps1.bat   # Etkileşimli menülü çift tıkla derleyici (1: cmd, 2: exe+msix, 3: hepsi, 4: exe)
```

Derlemek için `src\drag-drop_build.ps1.bat` dosyasına çift tıklayıp menüden hedefi seçin veya komut satırından çalıştırın:

```powershell
# Sadece taşınabilir NetScan.cmd (varsayılan):
powershell -ExecutionPolicy Bypass -File src\build.ps1 -Mode cmd

# Microsoft Store için saf C# NetScan.exe + dist\NetScan.msix (kurulumsuz MakeAppx):
powershell -ExecutionPolicy Bypass -File src\build.ps1 -Mode msix

# Hepsi (NetScan.cmd + NetScan.exe + dist\NetScan.msix):
powershell -ExecutionPolicy Bypass -File src\build.ps1 -Mode all
```

Yeni dil eklemek için `src\lang\en.ini` ve `src\web_lang\en.ini` dosyalarını `<dilkodu>.ini` olarak kopyalayıp değerleri çevirin ve `src\build.ps1` betiğini çalıştırın.

📋 Tüm sürüm değişiklikleri ve yenilikler için [CHANGELOG.md](CHANGELOG.md) dosyasını inceleyin.

</details>

<details>
<summary><strong>🇬🇧 English Documentation</strong></summary>

### 📌 What Is NetScan and What Does It Do?

**NetScan** is a zero-install, single-file (**`NetScan.cmd`**) **network inventory, device discovery, security auditing, printer toner monitoring, and sysadmin toolkit** for Windows — requiring no external dependencies (`nmap`, `snmpwalk`, etc.).

Built with a hybrid **Batch + PowerShell + in-memory compiled C# WinForms** (`NetScan.cmd`) or standalone pure **C# .NET 4.8** (`NetScan.exe`), it features a modern frosted **Dark / Light** UI design, live switching across **9 languages** (**English, Turkish, German, Spanish, French, Italian, Dutch, Russian, Ukrainian**), and built-in SHA-256 integrity verification.

**Who is it built for?**
- **System Administrators & IT Teams:** Inventory all PCs, servers, printers, NAS units, switches, IP cameras, and unauthorized devices across a LAN in seconds, with persistent MAC-based labeling and periodic Watch Mode.
- **Security Analysts:** Quickly spot exposed Telnet/FTP/VNC/Redis/database services, expired or expiring HTTPS/TLS certificates, and unexpected network topology changes.
- **Helpdesk & Office Support:** Monitor **toner / drum levels** and **lifetime page counts** for SNMP-enabled network printers, catch low-toner devices early, and launch RDP, SSH, SMB, Live Ping/Traceroute, or Wake-on-LAN in one click.
- **Network Engineers & Home Lab Users:** Discover firewalled hosts that block ICMP ping via Layer-2 ARP + TCP + mDNS/SSDP, and export standalone interactive HTML, Excel-safe CSV, JSON, or TXT reports.

---

### 🖼️ Screenshots (English)

#### Main Window — Dark and Light Theme
| Dark Theme | Light Theme |
| :---: | :---: |
| ![NetScan English Dark](images/en_main.png) | ![NetScan English Light](images/en_main_light.png) |

#### Device Details (SNMP CMYK Toner Bars & Page Counter) and Advanced Settings
| Device Details & Toner Levels | Advanced Settings |
| :---: | :---: |
| ![Device Details and Toner](images/en_details.png) | ![Advanced Settings](images/en_settings.png) |

#### Localhost Web Interface (Full Browser Control Dashboard)
| Dark Web UI | Light Web UI |
| :---: | :---: |
| ![English Dark Web UI](images/en_web_ui.png) | ![English Light Web UI](images/en_web_ui_light.png) |

#### Interactive HTML Web Report (SVG Charts, CMYK Toner Bars, TLS & Diff Alerts)
| Dark Web Report | Light Web Report |
| :---: | :---: |
| ![English Dark HTML Report](images/en_web_report.png) | ![English Light HTML Report](images/en_web_report_light.png) |

---

### ✨ Complete Feature Breakdown

#### 1. Smart Discovery & Fingerprinting
- **True CIDR & Range Support:** Lists active network adapters, prioritizes physical NICs (Ethernet / Wi-Fi) ahead of virtual ones (WSL / VMware / Hyper-V), and automatically fills each adapter's actual `PrefixLength` (`/24`, `/23`, `/25`, etc.). Supports single IP (`192.168.1.10`), CIDR (`10.0.0.0/24`), or IP ranges (`192.168.1.1-100`), automatically skipping network and broadcast addresses.
- **ICMP-Blocked Host Discovery:** Detects firewalled Windows PCs, smartphones, Smart TVs, and IoT devices using **Layer-2 `SendARP`** and **TCP fallback**.
- **mDNS / Bonjour & SSDP Discovery:** Binds multicast sockets to the adapter matching the target subnet and runs in parallel with the host scan at zero extra latency to capture friendly service/model names.
- **Parallel Port Scanning & HTTP `<title>` / Banner Grabbing:** Powered by `RunspacePool` with Fast (`100 ms`), Balanced (`180 ms`), and Deep (`350 ms`) timeout profiles. Extracts FTP, SSH, and HTTP (`80/8080`) banners plus UTF-8 web page `<title>` and `Server:` headers via multi-packet loop reads.
- **Expanded OUI Vendor & OS Detection:** Single-pass bulk ARP/Neighbor lookup (`Get-NetNeighbor` with `arp -a` fallback), **447 built-in OUI** vendor entries, and combined TTL + port + vendor + mDNS/SNMP OS/device classification.

#### 2. Printer Toner Levels & Page Counter (RFC 3805 Printer-MIB)
- Pure-.NET **SNMPv1/v2c BER client** (with `reqId` matching and fast error termination) reads **CMYK toner, drum, and waste container** levels plus **lifetime page count** (`prtMarkerLifeCount`) automatically.
- Shows a compact summary (`Toner: K:78% C:54% M:12% Y:89%`) in the main grid, color-coded level bars in **Device Details** and **HTML reports**, ≤ 15% low-toner red highlighting (excluding waste toner containers), and a one-click **`Printers`** filter.

#### 3. Security Auditing & Risk Scoring
- **HTTPS (443/8443) SSL/TLS Certificate Audit:** Uses OS default protocols first (native **TLS 1.3 + 1.2** on Windows 10/11) with a fresh-socket fallback to explicit TLS 1.2/1.1/1.0 for legacy Windows 7/.NET 4.5 systems; reads `CN`, issuer, and expiry date, flagging expired or ≤ 30d certificates.
- **Risk Scoring Table:**

| Risk Level | Score | Contributing Factors |
| :--- | :---: | :--- |
| 🔴 **High** | `≥ 3` | SMB `C$` accessible with current account (`+3`), or combined exposures (e.g. Telnet + FTP) |
| 🟡 **Medium** | `1–2` | Telnet `23` (`+2`), VNC `5900` (`+2`), Redis `6379` (`+2`), FTP `21` (`+1`), RDP `3389` (`+1`), MSSQL/MySQL/PostgreSQL (`+1`), Expired TLS (`+1`) |
| 🟢 **Low** | `0` | No insecure legacy services or expired TLS certificates detected |

> [!WARNING]
> **About SMB `C$` Auditing:** This toggle is **OFF by default**. When enabled, Windows authenticates using your current account against every host with port 445 open; avoid enabling it as a Domain Admin or on untrusted networks (NTLM hash capture risk and Event ID 4625 logs).

#### 4. Sysadmin Tools
- **Right-Click Context Menu:** `Device Details`, `Label / Mark Known`, `HTTP / HTTPS`, **custom-port `RDP (mstsc)` (default `3389`)**, `SSH`, `SMB Share (\\IP)`, **Live Continuous Ping / Traceroute** (thread-safe C# `LiveProc`), single-host **Deep Port Scanner (`1–1024` / custom range — async C# `AsyncPortScanner`)**, **Wake-on-LAN**, and one-click IP/MAC/Host/Row copy.
- **MAC-Based Device Inventory & Unauthorized Device Detection:** Store custom aliases, locations, notes, and trusted MACs (`%LOCALAPPDATA%\NetScan\inventory.json`). Trusted devices display a green **`Trusted`** status badge; once at least one device is marked Known, any unlisted MAC is highlighted as **`!Unk`** and filterable via **`Unknown`**. The Inventory Manager supports **`Add Scanned Devices (Trusted)`**, **`Edit`**, and multi-select bulk removal via **`Shift+Click` / `Ctrl+A` / `Delete`**; corrupt JSON is automatically backed up to `.bad` with a log warning.
- **Advanced Settings (`Tools → Advanced Settings`):** Switch between `Standard (14)`, `Extended (+DB/VNC/Redis/WinRM)`, and `Custom` TCP port profiles; configure custom **SNMP community**, DNS/NetBIOS, mDNS/SSDP, and TLS inspection toggles.
- **Watch Mode (`Tools → Watch Mode`):** Automatic periodic re-scanning every 1, 5, 15, or 30 minutes with sound & log alerts when new, offline, unauthorized devices, or low-toner printers are detected.
- **Wake-on-LAN (`Tools → Wake-on-LAN`):** Pick a known/scanned host or enter a MAC address + optional subnet broadcast IP to send a Magic Packet.
- **Localhost Web Interface (`NetScan.cmd --web [target]` or the `Web UI` header button):** Starts a zero-admin, loopback-only (`127.0.0.1`) HTTP server secured with port-scoped **`sessionStorage` tokens** (cookie-free, zero cross-port leakage) and strict `X-NetScan-Token` + Origin checks. Offers full feature parity with Desktop: automatic handoff of desktop scan results, live scans, SVG charts & CMYK toner bars, custom-port RDP/SSH/SMB, Live Ping/Traceroute, Deep Port Scanner, WoL, multi-select Inventory, Web Audio Watch Mode, Snapshot Compare, Scan Log (Clear/Save), History clear, About/Help, and report downloads. Survives F5 refresh mid-scan and auto-exits cleanly when closed.

#### 5. Per-Subnet Diff, Exports & Snapshot Compare
- **Per-Subnet Diff History:** Baselines are stored per target subnet under `%LOCALAPPDATA%\NetScan\history\` (failed or cancelled scans never overwrite history).
- **4 Export Formats:**
  - **HTML (`.html`):** Standalone offline report with live **English / Turkish** switcher (`src\web_lang\`), **Dark / Light** theme, embedded SVG favicon, pure **SVG/CSS charts** (Risk Donut, OS & Vendor bars), Low Toner & TLS warning cards, CMYK toner bars, green `Trusted` status badges, live search, filter pills, column sorting, and **landscape A4 overflow-free Print / PDF** (HTML-encoded against XSS).
  - **CSV (`.csv`):** Excel-ready UTF-8 BOM with formula-injection protection (`=`, `+`, `-`, `@`).
  - **JSON (`.json`):** Full structured snapshot (hosts, toner supplies, page count, TLS cert, discovery, inventory metadata).
  - **TXT (`.txt`):** Clean formatted plain-text table report.
- **Compare Two Scan Snapshots (`Tools → Compare Two Scan Snapshots`):** Compare any two saved `.json` or `.csv` scans (or the current live scan) to list added, removed, and changed hosts (ports, risk, toner, MAC, hostname).

---

### 🚀 Usage & Requirements

```batch
# Double-click to launch the GUI (portable script or pure C# .exe):
NetScan.cmd
NetScan.exe

# Or pass a target directly as a command-line argument:
NetScan.cmd 192.168.1.0/24
NetScan.exe 10.0.0.1-50

# Or launch the interactive Localhost Web UI directly in your browser (optionally with an auto-scan target):
NetScan.cmd --web
NetScan.exe --web 192.168.1.0/24
```

**Requirements:** Windows 7 SP1 / 8 / 10 / 11 · PowerShell 5.1+ · **.NET Framework 4.5+** *(Windows 7 with .NET 4.0 only cannot compile the async C# components)*

---

### 🛠️ Source Structure (`src\`) & Building

`NetScan.cmd` is generated from the modular files inside `src\` and includes a SHA-256 self-integrity check:

```text
src\
├── launcher.bat              # Hybrid Batch/PowerShell launcher & SHA-256 self-check
├── app.ps1                   # NetScan.cmd scanner engine, UI logic, tools, inventory, watch mode & exports
├── ui.cs                     # Shared C# WinForms theme (NetScanUI), SNMP Printer-MIB, ARP/WoL/TLS/mDNS/SSDP, AsyncPortScanner, LiveProc, MiniHttpServer
├── cs\                       # Pure C# (.NET 4.8) sources for NetScan.exe & dist\NetScan.msix
│   ├── AssemblyInfo.cs       # Win32 version & publisher metadata (NetScan v3 / Abdullah ERTÜRK)
│   ├── Models.cs             # Settings, embedded i18n loader, IP range parser, inventory & diff history
│   ├── OuiTable.cs           # 447 built-in OUI vendor mappings
│   ├── Scanner.cs            # Parallel async scanner engine (Ping, ARP, TCP, mDNS/SSDP, SNMP, TLS)
│   ├── Reports.cs            # HTML, CSV, JSON, TXT exporters & snapshot reader
│   ├── Dialogs.cs            # All sysadmin dialogs (Details, RDP, Settings, Inventory, WoL, Ping, Deep Ports, Watch, Compare, About)
│   ├── WebServer.cs          # Localhost Web UI HTTP server (port-scoped sessionStorage token, full parity)
│   ├── MainForm.cs           # Desktop WinForms UI
│   └── Program.cs            # Entry point (--web & auto-target support)
├── msix\
│   └── AppxManifest.xml      # Microsoft Store MSIX package manifest (runFullTrust + local network capabilities)
├── web_ui.html               # Shared Localhost Web UI SPA (--web mode, merged lang + web_lang i18n)
├── lang\
│   ├── en.ini                # App English texts (base language)
│   └── tr, de, es, fr, it, nl, ru, uk .ini  # 8 additional app languages (9 total)
├── web_lang\
│   ├── en.ini                # HTML web report English texts (base language)
│   └── tr, de, es, fr, it, nl, ru, uk .ini  # 8 additional web/report languages (9 total)
├── build.ps1                 # Multi-target builder (NetScan.cmd, NetScan.exe, dist\NetScan.msix)
└── drag-drop_build.ps1.bat   # Interactive menu double-click builder (1: cmd, 2: exe+msix, 3: all, 4: exe)
```

Double-click `src\drag-drop_build.ps1.bat` to choose the build target interactively, or run:

```powershell
# Standalone portable NetScan.cmd (default):
powershell -ExecutionPolicy Bypass -File src\build.ps1 -Mode cmd

# Pure C# NetScan.exe + Microsoft Store dist\NetScan.msix (zero-install MakeAppx):
powershell -ExecutionPolicy Bypass -File src\build.ps1 -Mode msix

# Build everything (NetScan.cmd + NetScan.exe + dist\NetScan.msix):
powershell -ExecutionPolicy Bypass -File src\build.ps1 -Mode all
```

To add another language, copy `src\lang\en.ini` and `src\web_lang\en.ini` to `<code>.ini`, translate the values, and run `src\build.ps1`.

📋 See [CHANGELOG.md](CHANGELOG.md) for the full release history and detailed changes.

</details>

---

<div align="center">

Made with ❤️ by [Abdullah ERTÜRK](https://github.com/abdullah-erturk)

[🌐 erturk-dev.netlify.app](https://erturk-dev.netlify.app)

</div>
