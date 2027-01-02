# Değişiklikler / Changelog

<details>
<summary><b>🇹🇷 Türkçe</b></summary>

## Sürüm geçmişi

### v3.0

#### Yeni özellikler

- **ICMP (Ping) kapalı cihaz keşfi:** Güvenlik duvarı arkasındaki Windows bilgisayarlar, akıllı telefonlar, Akıllı TV'ler ve IoT cihazları artık **Katman-2 `SendARP`** (`iphlpapi.dll`) ve **TCP fallback** (`80, 443, 445, 135, 22, 3389`) ile yakalanır (`Tarama seçenekleri` içinden açılıp kapatılabilir).
- **mDNS / Bonjour ve SSDP keşfi:** Tarama ile paralel çalışan çoklu yayın sorguları sayesinde ek gecikme olmadan Apple cihazları, yazıcılar, NAS, Akıllı TV ve IoT cihazlarının dostça adları ve servis bilgileri toplanır; soketler hedef alt ağa karşılık gelen yerel adaptöre bağlanır.
- **Yazıcı toner seviyeleri ve sayfa sayacı (RFC 3805 Printer-MIB):** Harici araç gerektirmeyen saf .NET SNMPv1/v2c BER istemcisi (`SnmpProbe`) ile ağ yazıcılarının CMYK toner, drum ve atık kutusu seviyeleri ile toplam sayfa sayacı (`prtMarkerLifeCount`) okunur.
  - Ana tabloda kısa toner özeti (`Toner: K:78% C:54% M:12% Y:89%`) ve tek tıkla **`Yazıcılar`** filtresi eklendi.
  - **Cihaz Ayrıntıları** penceresine özel renkli **`TonerBar`** çubukları, **HTML Web Raporuna** ise renkli CMYK seviye çubukları ve ≤ %15 düşük toner uyarı kutusu (atık kutusu hariç) eklendi.
- **HTTPS (443 / 8443) SSL/TLS sertifika denetimi:** Sunucu ve ağ cihazlarının sertifika `CN`, veren kurum ve son kullanma tarihini okur; süresi dolmuş sertifikaları risk puanına (`+1`) ekler, ≤ 30 gün kalanları işaretler. İlk denemede işletim sistemi varsayılanı (Windows 10/11'de TLS 1.3 + 1.2), başarısız olursa taze sokette açık TLS 1.2/1.1/1.0 yedeği kullanılır.
- **HTTP `<title>` başlığı okuma:** Port `80` ve `8080` üzerinde çok paketli döngülü okuma (4 KB / `</title>` sınırına kadar) ile web sayfalarının `<title>` ve `Server:` başlıkları UTF-8 olarak çekilir.
- **Sağ tık sistem yöneticisi araçları:**
  - **Hızlı bağlantılar:** Tek tıkla **özel port destekli `RDP (mstsc)` (varsayılan `3389`, `1–65535`)**, `SSH`, `SMB (\\IP)`, `HTTP` ve `HTTPS`.
  - **Canlı Ağ Tanılama (`LiveProc`):** İş parçacığı güvenli saf C# süreç yöneticisiyle durdurulabilir **Sürekli Ping (`ping -t`)** ve **Traceroute (`tracert -d`)** penceresi.
  - **Detaylı Port Tarayıcı (`AsyncPortScanner`):** Tek bir cihaz üzerinde `SemaphoreSlim` + `TcpClient.ConnectAsync` tabanlı hafif asenkron C# port aralığı tarayıcısı (`1–1024` veya özel aralık) ve servis adı eşleştirme.
  - **Wake-on-LAN (WoL):** Sağ tık menüsünden veya `Araçlar → Wake-on-LAN` penceresinden (bilinen/taranmış cihaz listesi + alt ağ broadcast desteğiyle) Magic Packet gönderme.
- **MAC tabanlı cihaz envanteri ve yetkisiz cihaz tespiti:** Cihazlara kalıcı özel etiket, konum, not ve `Bilinen / Güvenilir` işareti eklenebilir (`%LOCALAPPDATA%\NetScan\inventory.json`); güvenilir cihazlar tabloda yeşil **`Güvenilir`** etiketiyle gösterilir, güvenilir liste oluşturulduğunda listede olmayan MAC'ler **`!Bilinm.`** olarak işaretlenir ve **`Bilinmeyen`** sekmesiyle filtrelenir. `Cihaz Envanteri` penceresinde **`Taranan Cihazları Ekle (Güvenilir)`**, **`Düzenle`** düğmesi ve **`Shift + Tık` / `Ctrl + A` / `Delete`** ile çoklu seçim + toplu kaldırma desteği eklendi.
- **Gelişmiş Ayarlar (`Araçlar → Gelişmiş Ayarlar`):** `Standart (14)`, `Geniş (+DB/VNC/Redis/WinRM: 1433, 1883, 3306, 5432, 5900, 5985, 6379, 8443)` ve `Özel` TCP port profilleri, özel **SNMP community** adı, DNS/NetBIOS, mDNS/SSDP ve TLS denetim anahtarları.
- **İzleme Modu (`Araçlar → İzleme Modu`):** 1, 5, 15 veya 30 dakikalık aralıklarla otomatik yeniden tarama; yeni cihaz, çevrimdışı cihaz, yetkisiz cihaz veya düşük toner tespitinde sesli uyarı ve günlük kaydı.
- **Çok dilli HTML Web Raporu (`src\web_lang\`) ve SVG grafikleri:**
  - `src\web_lang\tr.ini` ve `src\web_lang\en.ini` dil dosyaları derlemeye dahil edildi; oluşturulan HTML raporunun içinde anlık **Türkçe / İngilizce** dil değiştirici, simge tabanlı **Koyu / Açık** tema geçişi, gömülü görev çubuğu SVG favicon'u, **Buy me a coffee** düğmesi ve **yatay A4 (Landscape) taşmasız Yazdır / PDF** desteği bulunur.
  - Tamamen çevrimdışı çalışan saf **SVG/CSS grafikleri** (Risk Dağılımı Donut, İşletim Sistemleri ve Başlıca Üreticiler çubuk grafikleri), yeşil **`Güvenilir`** rozeti ve Düşük Toner / TLS Sertifika Uyarı kutuları eklendi.
- **JSON anlık görüntü dışa aktarma ve Tarama Karşılaştırma:** `Dışa aktar → JSON Anlık Görüntüsü (*.json)` ve `Araçlar → İki Tarama Kaydını Karşılaştır` ile iki `.json`/`.csv` kaydı (veya mevcut tarama) arasında eklenen, ayrılan ve değişen (port, risk, toner, MAC, ad) cihazları listeleme.
- **Yerel Web Arayüzü (`NetScan.cmd --web [hedef]` ve üst çubuktaki `Web Arayüzü` düğmesi):** Harici sunucu veya yönetici izni gerektirmeyen, yalnızca `127.0.0.1` üzerinde çalışan C# `MiniHttpServer` ve `src\web_ui.html` ön yüzü eklendi; masaüstü ile tam özellik eşitliği sunar:
  - `src\lang\` + `src\web_lang\` dil dosyalarını tekrarsız birleştirir; gömülü SVG favicon ve **Buy me a coffee** bağlantısı içerir.
  - Masaüstünden açıldığında mevcut tarama sonuçlarını (`handoff.json`) otomatik aktarır, `inventory.json` dosyasını canlı senkronize eder ve `NetScan.cmd --web <hedef>` komut satırı hedefini destekler.
  - Canlı tarama, SVG grafikler, CMYK toner barları, yeşil `Güvenilir` rozeti, özel portlu RDP/SSH/SMB, canlı Ping/Traceroute, derin port tarama, WoL, çoklu seçimli Envanter, Web Audio sesli İzleme Modu, Tarama Karşılaştırma, Günlük (Temizle / `.log` Kaydet), Geçmiş temizleme, Hakkında / Hızlı Rehber, tek tık kopyalama ve HTML/CSV/JSON/TXT indirme sunar.
  - Güvenlik ve kararlılık: Masaüstünden `launcher.bat` üzerinden SHA-256 doğrulamasıyla başlatılır; çerez yerine porta/origin'e özel **`sessionStorage`** oturum tokenı (`X-NetScan-Token` + Origin koruması) kullanır; F5 yenilemede devam eden taramaya otomatik bağlanır; tarama bitirme ana döngüde yürütülür; arka plan sekme yavaşlatmasına karşı 180 sn nabız zaman aşımı ve hiç bağlanılmayan istemci için 120 sn otomatik çıkış içerir.

- **9 dil desteği (`src\lang\`, `src\web_lang\`):** Masaüstü uygulaması, yerel Web Arayüzü ve dışa aktarılan HTML raporları artık **İngilizce, Türkçe, Almanca (`de`), İspanyolca (`es`), Fransızca (`fr`), İtalyanca (`it`), Felemenkçe (`nl`), Rusça (`ru`) ve Ukraynaca (`uk`)** dillerinde anlık dil değişimi ve otomatik Windows dili algılama destekler.
- **Saf C# `.exe` derlemesi ve Microsoft Store `MSIX` paketleme (`src\cs\`, `src\msix\`):** Harici çalışma zamanı veya PowerShell gerektirmeden çalışan yerel **`.NET Framework 4.8` WinForms `NetScan.exe`** ve Microsoft Store uyumlu **`dist\NetScan.msix`** paketleme desteği eklendi (`src\build.ps1 -Mode cmd|exe|msix|all` ve İngilizce menülü `src\drag-drop_build.ps1.bat`); Windows SDK yüklü olmayan makinelerde resmi NuGet paketinden kurulumsuz taşınabilir `MakeAppx` otomatik indirilir. Repo köküne **MIT Lisansı (`LICENSE`)**, çok dilli **Gizlilik Politikası (`PRIVACY.md`)**, `.gitignore` ve `.gitattributes` eklendi.

#### İyileştirmeler

- **Tek dosya `.cmd` çıktı formatı:** Üretilen çalıştırılabilir dosya `NetScan.bat` yerine modern Windows NT komut dosyası uzantısı **`NetScan.cmd`** olarak derlenir.
- **Konsolsuz başlatma (`src\launcher.bat`):** SHA-256 doğrulamasından sonra arayüz süreci `CreateNoWindow = $true` (`-STA`) ile tamamen bağımsız başlatılır; çift tıklandığında arkada siyah `cmd.exe` / Windows Terminal penceresi açık kalmaz.
- **Genişletilmiş OUI veritabanı:** Yerleşik MAC üretici tablosu **447 OUI** kaydına çıkarıldı (Gigabyte, MSI, ASRock, Acer, Supermicro, Aruba/HPE, Juniper, Fortinet, Zyxel, Linksys, DrayTek, Tenda, Hikvision, Dahua, Axis, Xerox, Ricoh, Lexmark, Zebra, Google/Nest, Amazon, Sonos, Roku, Shelly, Nintendo vb.).
- **CSV formül enjeksiyonu koruması (`Protect-Csv`):** `=`, `+`, `-`, `@`, `\t`, `\r` ile başlayan ağ kaynaklı metinler dışa aktarılan ve geçmiş CSV dosyalarında etkisizleştirilir.
- **Bozuk envanter yedeği:** `inventory.json` bozulursa sessizce ezilmez; otomatik olarak `inventory.json.bad` yedeği alınır ve günlük penceresine uyarı yazılır.
- **Açık `C$` / NTLM uyarısı:** SMB `C$` paylaşım denetimi varsayılan olarak kapalıdır; seçenek ve risk metinleri mevcut hesapla erişilebilirliği ve Domain Admin / NTLM riskini açıkça belirtir.
- `images\` klasöründe sentetik verilerle Türkçe ve İngilizce Karanlık/Aydınlık masaüstü ve HTML web raporu ekran görüntüleri oluşturuldu; `README.md` açılır-kapanır Türkçe ve İngilizce bölümlerle kapsamlı biçimde yenilendi.

#### Düzeltmeler

- **Canlı Ping / Traceroute çökmesi:** Arka plan .NET ThreadPool iş parçacığında PowerShell ScriptBlock çağrılmasından kaynaklanan çökme, saf C# `LiveProc` sınıfına geçilerek tamamen giderildi.
- **Hatalı/iptal edilen taramada geçmiş bozulması:** `Apply-DiffHistory` artık yalnızca başarılı (`ok`) taramalarda geçmiş CSV'sini günceller; hata veya iptalde eski kayıt korunur ve taranmayan cihazlar yanlışlıkla "ayrıldı" sayılmaz.
- **SNMP `reqId` doğrulaması ve hızlı hata dönüşü:** Geciken/uyuşmayan SNMP paketleri atılır; eşleşen `reqId`'li hata veya `endOfMibView` yanıtlarında zaman aşımı beklenmeden hemen dönülür. `WalkSubtree` sınırı büyük yazıcılar için 16'dan 48'e çıkarıldı.
- **HTML grafik, toner çubuğu ve yazdırma görünümü:** `.hb-fl` ve `.t-fill` öğelerine `display: block` eklenerek yatay grafik ve CMYK toner çubuklarının tüm tarayıcılarda doğru dolması sağlandı; `@page { size: A4 landscape }` ve sabit orantılı 13 sütunlu `@media print` kurallarıyla PDF/yazdırma çıktılarındaki sütun taşması tamamen giderildi.
- **Web UI RDP başlatma, `Sunucuyu Durdur` durumu ve OUI `480FCF`:** Gizli sunucu sürecinden başlatılan `mstsc.exe` / `cmd.exe` / `explorer.exe` uygulamalarının `SW_HIDE` devralmasını önlemek için `Start-ExternalApp` (`UseShellExecute = $true; WindowStyle = Normal`) eklendi; `Sunucuyu Durdur` sonrası menü/alt bilgi/durum metinleri güncelleniyor; `48:0F:CF` OUI kaydı `Apple` yerine `HP` olarak düzeltildi.
- **Atık toner uyarısı ve kontrol karakterleri:** `TonerBar` artık atık toner kutusunu (`SupplyType == 4`) %15 altında kırmızı işaretlemiyor; mDNS, SSDP, TLS ve HTTP `<title>` metinlerindeki kontrol karakterleri temizleniyor.

---

### v2.0

#### Yeni özellikler

- **Modern masaüstü arayüzü (C# WinForms):** Konsol uygulamasından karanlık/aydınlık temalı, DPI ölçeklenebilir, buzlu cam kartlı grafik arayüze geçildi (`NetScanUI`).
- **Modüler kaynak yapısı (`src\`) ve derleyici:** `launcher.bat`, `app.ps1`, `ui.cs`, `lang\*.ini`, `build.ps1` ve `drag-drop_build.ps1.bat` ile tek dosya `NetScan.bat` üretimi ve otomatik SHA-256 öz-bütünlük kontrolü eklendi.
- **Türkçe ve İngilizce dil desteği:** Windows dilini otomatik algılayan ve yeniden başlatmadan anlık geçiş sunan `src\lang\tr.ini` ve `src\lang\en.ini` dil altyapısı eklendi.
- **Gerçek CIDR ve IP aralığı desteği:** Sabit `/24` yerine adaptörün gerçek `PrefixLength` değeri okunur, fiziksel adaptörler önceliklendirilir, ağ/broadcast adresleri atlanır, IP aralığı (`192.168.1.1-50`) desteklenir ve geçersiz IP girişleri sıkı doğrulanır.
- **Alt ağ bazlı diff geçmişi ve CSV dışa aktarma:** Geçmiş kayıtları `%LOCALAPPDATA%\NetScan\history\` altında alt ağa göre ayrıldı; HTML ve TXT yanına Excel uyumlu UTF-8 BOM CSV dışa aktarma eklendi.

#### Düzeltmeler

- Tek cihaz bulunduğunda `Sort-Object` dizinleme hatası, ölü OS tahmin kodları, TCP yerine gerçek UDP 161 SNMP taraması, FTP/SSH banner bekleme süresi, toplu ARP (`Get-NetNeighbor` / `.NET NetworkInterface` yedeği), `525400` QEMU/KVM OUI etiketi, HTML `<meta charset="UTF-8">` + XSS koruması ve Türkçe `I`/`ı` kültür düzeltmesi uygulandı.

---

### v1.0

- İlk sürüm: Hibrit `.bat` + PowerShell konsol tabanlı paralel ağ envanter tarayıcısı (`RunspacePool` ping, 15 port tarama, temel banner/OS/OUI tespiti, `%TEMP%\netscan_last.csv` diff ve temel HTML/TXT raporlama).

</details>

<details>
<summary><b>🇬🇧 English</b></summary>

## Version history

### v3.0

#### New features

- **ICMP-blocked host discovery:** Firewalled Windows PCs, smartphones, Smart TVs, and IoT devices are now discovered via **Layer-2 `SendARP`** (`iphlpapi.dll`) and **TCP fallback** (`80, 443, 445, 135, 22, 3389`), configurable in Scan Options.
- **mDNS / Bonjour & SSDP discovery:** Runs multicast discovery in parallel with the host scan (zero extra latency) to gather friendly names and service info for Apple devices, printers, NAS units, Smart TVs, and IoT hardware; sockets bind to the local adapter matching the target subnet.
- **Printer toner levels & page counter (RFC 3805 Printer-MIB):** Pure-.NET SNMPv1/v2c BER client (`SnmpProbe`) reads CMYK toner, drum, and waste container levels plus lifetime page count (`prtMarkerLifeCount`) without external tools.
  - Added compact toner summary (`Toner: K:78% C:54% M:12% Y:89%`) in the main grid and a one-click **`Printers`** filter.
  - Added custom color-coded **`TonerBar`** controls in **Device Details** and CMYK bars + ≤ 15% low-toner alert banner (excluding waste containers) in the **HTML Web Report**.
- **HTTPS (443 / 8443) SSL/TLS certificate audit:** Inspects certificate `CN`, issuer, and expiry date; adds `+1` risk for expired certs and flags certs expiring within 30 days. Uses OS default protocols first (native TLS 1.3 + 1.2 on Windows 10/11) and falls back on a fresh socket to explicit TLS 1.2/1.1/1.0 for legacy Windows 7/.NET 4.5 hosts.
- **HTTP `<title>` grabbing:** Multi-packet loop read (up to 4 KB / `</title>`) on ports `80` and `8080` captures UTF-8 web page `<title>` and `Server:` headers.
- **Right-click sysadmin tools:**
  - **Quick connect:** One-click **custom-port `RDP (mstsc)` (default `3389`, `1–65535`)**, `SSH`, `SMB (\\IP)`, `HTTP`, and `HTTPS`.
  - **Live Network Diagnostics (`LiveProc`):** Thread-safe pure C# runner for stoppable **Continuous Ping (`ping -t`)** and **Traceroute (`tracert -d`)**.
  - **Deep Port Scanner (`AsyncPortScanner`):** Lightweight async C# single-host TCP port range scanner (`SemaphoreSlim` + `TcpClient.ConnectAsync`) for `1–1024` or custom ranges with service name mapping.
  - **Wake-on-LAN (WoL):** Send Magic Packets from the right-click menu or `Tools → Wake-on-LAN` (known/scanned device picker + optional subnet broadcast IP).
- **MAC-based device inventory & unauthorized device detection:** Save persistent aliases, locations, notes, and `Known / Trusted` flags (`%LOCALAPPDATA%\NetScan\inventory.json`); trusted devices display a green **`Trusted`** status badge, and once any device is marked Known, unlisted MACs are highlighted as **`!Unk`** and filterable via **`Unknown`**. Added **`Add Scanned Devices (Trusted)`**, dedicated **`Edit`** button, and multi-select bulk removal (**`Shift+Click` / `Ctrl+A` / `Delete`**) in the Inventory Manager.
- **Advanced Settings (`Tools → Advanced Settings`):** `Standard (14)`, `Extended (+DB/VNC/Redis/WinRM: 1433, 1883, 3306, 5432, 5900, 5985, 6379, 8443)`, and `Custom` TCP port profiles, custom **SNMP community**, DNS/NetBIOS, mDNS/SSDP, and TLS toggles.
- **Watch Mode (`Tools → Watch Mode`):** Automatic periodic re-scanning every 1, 5, 15, or 30 minutes with sound and log alerts for new, offline, unauthorized devices, or low toner.
- **Multilingual HTML Web Report (`src\web_lang\`) & SVG charts:**
  - Embedded `src\web_lang\en.ini` and `src\web_lang\tr.ini` in the build; exported HTML reports include a live **English / Turkish** switcher, icon-only **Dark / Light** theme toggle, embedded taskbar SVG favicon, offline **Buy me a coffee** button, and **landscape A4 overflow-free Print / PDF**.
  - Added pure offline **SVG/CSS charts** (Risk Donut, OS & Top Vendors bar charts), green **`Trusted`** status badges, plus Low Toner and TLS Certificate warning cards.
- **JSON Snapshot export & Snapshot Compare:** Export full `.json` snapshots (`Export → JSON Snapshot`) and compare any two `.json`/`.csv` files (or the current scan) via `Tools → Compare Two Scan Snapshots` to see added, removed, and changed hosts.
- **Localhost Web Interface (`NetScan.cmd --web [target]` & header `Web UI` button):** Added a zero-admin, loopback-only (`127.0.0.1`) C# `MiniHttpServer` and modular `src\web_ui.html` frontend with full Desktop feature parity:
  - Merges `src\lang\` + `src\web_lang\` with zero duplication, plus embedded taskbar SVG favicon and **Buy me a coffee** link.
  - Automatically hands off existing desktop scan results (`handoff.json`), live-syncs `inventory.json`, and supports CLI auto-scan targets (`NetScan.cmd --web 192.168.1.0/24`).
  - Supports live scans, SVG charts, CMYK toner bars, green `Trusted` badges, custom-port RDP/SSH/SMB, Live Ping/Traceroute, Deep Port Scanner, WoL, multi-select Inventory, Web Audio Watch Mode, Snapshot Compare, Scan Log (Clear / `.log` Save), History clear, About/Help, quick Copy actions, and report downloads.
  - Security & resilience: launched from Desktop through `launcher.bat` so SHA-256 verification always runs; uses port-scoped **`sessionStorage`** tokens (no cookies, zero cross-port token leakage) with strict `X-NetScan-Token` + Origin checks; finalizes scans in the main server loop; re-attaches polling on F5 refresh; tolerates background-tab throttling (180s heartbeat timeout) and auto-exits after 120s if no browser ever connects.

- **9-language localization (`src\lang\`, `src\web_lang\`):** Desktop UI, Localhost Web UI, and exported HTML reports now support live language switching and automatic Windows culture detection across **English, Turkish, German (`de`), Spanish (`es`), French (`fr`), Italian (`it`), Dutch (`nl`), Russian (`ru`), and Ukrainian (`uk`)**.
- **Pure C# `.exe` build & Microsoft Store `MSIX` packaging (`src\cs\`, `src\msix\`):** Added native **`.NET Framework 4.8` WinForms `NetScan.exe`** (zero PowerShell/external runtime) and Microsoft Store-ready **`dist\NetScan.msix`** packaging (`src\build.ps1 -Mode cmd|exe|msix|all` and English interactive menu in `src\drag-drop_build.ps1.bat`), with automatic zero-install portable `MakeAppx` download from NuGet when Windows SDK is absent. Added **MIT License (`LICENSE`)**, bilingual **Privacy Policy (`PRIVACY.md`)**, `.gitignore`, and `.gitattributes`.

#### Improvements

- **Single-file `.cmd` output format:** The generated executable now builds as **`NetScan.cmd`** (modern Windows NT command script extension) instead of `.bat`.
- **Console-free launch (`src\launcher.bat`):** After SHA-256 verification, the GUI launches detached with `CreateNoWindow = $true` (`-STA`) so `cmd.exe` / Windows Terminal closes immediately with no black console window left behind.
- **Expanded OUI database:** Built-in MAC vendor table grown to **447 OUI** entries (Gigabyte, MSI, ASRock, Acer, Supermicro, Aruba/HPE, Juniper, Fortinet, Zyxel, Linksys, DrayTek, Tenda, Hikvision, Dahua, Axis, Xerox, Ricoh, Lexmark, Zebra, Google/Nest, Amazon, Sonos, Roku, Shelly, Nintendo, etc.).
- **CSV formula-injection protection (`Protect-Csv`):** Network-sourced values starting with `=`, `+`, `-`, `@`, `\t`, or `\r` are safely neutralized in exported and history CSV files.
- **Corrupt inventory backup:** If `inventory.json` is malformed, it is backed up to `inventory.json.bad` with a warning logged rather than silently overwritten.
- **Clear `C$` / NTLM warning:** SMB `C$` auditing stays OFF by default; labels and risk descriptions clearly state it checks access with the current account and warn against enabling as Domain Admin.
- Added synthetic TR & EN Dark/Light desktop and HTML web report screenshots under `images\` and rewrote `README.md` with collapsible Turkish and English documentation.

#### Fixes

- **Live Ping / Traceroute crash:** Fixed unhandled crash caused by invoking PowerShell ScriptBlocks on .NET ThreadPool threads by moving process streaming into C# `LiveProc`.
- **History corruption on error/cancel:** `Apply-DiffHistory` now updates saved history only on successful (`ok`) scans, preserving baselines and avoiding false "gone" alerts on failures or cancellations.
- **SNMP `reqId` matching & fast error return:** Discards delayed/mismatched SNMP replies and returns immediately on matching-`reqId` SNMP errors or `endOfMibView`. Raised `WalkSubtree` limit from 16 to 48 for large MFPs.
- **HTML bar chart, toner fill & print layout:** Added `display: block` to `.hb-fl` and `.t-fill` spans so bar fills render properly across browsers; added `@page { size: A4 landscape }` and proportional fixed 13-column `@media print` layout eliminating print/PDF column clipping.
- **Web UI RDP launch, `Stop Server` state & `480FCF` OUI:** Added `Start-ExternalApp` (`UseShellExecute = $true; WindowStyle = Normal`) so `mstsc.exe`, `cmd.exe`, and `explorer.exe` never inherit `SW_HIDE` from the hidden Web UI process; updated menu/footer/status labels on `Stop Server`; corrected OUI `48:0F:CF` from `Apple` to `HP`.
- **Waste toner coloring & control characters:** `TonerBar` no longer flags waste toner (`SupplyType == 4`) red at ≤ 15%; stripped control characters from mDNS, SSDP, TLS, and decoded HTTP `<title>` values.

---

### v2.0

#### New features

- **Modern desktop GUI (C# WinForms):** Replaced the console interface with a DPI-scaled frosted Dark/Light WinForms UI (`NetScanUI`).
- **Modular `src\` source layout & builder:** Added `launcher.bat`, `app.ps1`, `ui.cs`, `lang\*.ini`, `build.ps1`, and `drag-drop_build.ps1.bat` generating single-file `NetScan.bat` with SHA-256 self-integrity verification.
- **English & Turkish localization:** Added `src\lang\en.ini` and `src\lang\tr.ini` with automatic Windows UI culture detection and instant runtime switching.
- **True CIDR & IP range support:** Reads real adapter `PrefixLength`, prioritizes physical NICs, skips network/broadcast addresses, supports IP ranges (`192.168.1.1-50`), and strictly validates IPv4 inputs.
- **Per-subnet diff history & CSV export:** Separated diff baselines per subnet under `%LOCALAPPDATA%\NetScan\history\` and added Excel-ready UTF-8 BOM CSV export.

#### Fixes

- Fixed single-host `Sort-Object` indexing, unreachable OS guess branches, true UDP 161 SNMP probing, FTP/SSH banner wait timing, bulk ARP (`Get-NetNeighbor` + `.NET NetworkInterface` fallback), `525400` QEMU/KVM OUI label, HTML `<meta charset="UTF-8">` + XSS escaping, and Turkish `I`/`ı` culture casing.

---

### v1.0

- Initial release: Hybrid `.bat` + PowerShell console parallel network scanner (`RunspacePool` ping, 15-port scan, basic banner/OS/OUI lookup, `%TEMP%\netscan_last.csv` diff, and basic HTML/TXT export).

</details>
