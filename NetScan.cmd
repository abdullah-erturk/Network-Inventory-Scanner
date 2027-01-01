<# : hybrid batch + powershell script
@set "NS_SCRIPT=%~f0"&set "NS_ARGS=%*"
@powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "$t=[IO.File]::ReadAllText($env:NS_SCRIPT,[Text.Encoding]::UTF8);$i=$t.IndexOf('#'+'>');$ok=$false;if($i -ge 0){$b=$t.Substring($i+2).Replace([string][char]13+[char]10,[string][char]10).Replace([string][char]13,[string][char]10);$h=[BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($b))).Replace('-','').ToLowerInvariant();$ok=($h -eq 'a5347c9e045591ea78004c6510e2d04ff259e558c258070b40d75c78e6b4d787')};if(-not $ok){$ms=@{'en'='NetScan.cmd has been modified or corrupted (SHA-256 verification failed).\n\nDownload a fresh copy from the official GitHub repository:';'tr'='NetScan.cmd dosyas\u0131 de\u011fi\u015ftirilmi\u015f veya bozulmu\u015f (SHA-256 do\u011frulamas\u0131 ba\u015far\u0131s\u0131z).\n\nResmi GitHub deposundan temiz bir kopya indirin:'};$sl=[string](Get-ItemProperty 'HKCU:\Software\abdullah-erturk\NetScan' -Name Language -EA 0).Language;$u=Get-UICulture;$m=$null;foreach($c in $sl.ToLowerInvariant(),$u.Name.ToLowerInvariant(),$u.TwoLetterISOLanguageName.ToLowerInvariant()){if($c -and $ms.ContainsKey($c)){$m=$ms[$c];break}};if(-not $m){$m=$ms['en']};Add-Type -AssemblyName System.Windows.Forms,System.Drawing;[Windows.Forms.Application]::EnableVisualStyles();$url='https://github.com/abdullah-erturk/Network-Inventory-Scanner';$f=New-Object Windows.Forms.Form -Property @{Text='NetScan';StartPosition='CenterScreen';FormBorderStyle='FixedDialog';MaximizeBox=$false;MinimizeBox=$false;ShowIcon=$false;TopMost=$true;Font=(New-Object Drawing.Font('Segoe UI',9.5))};$pb=New-Object Windows.Forms.PictureBox -Property @{Image=[Drawing.SystemIcons]::Error.ToBitmap();Location='20,22';Size='36,36';SizeMode='Zoom'};$lb=New-Object Windows.Forms.Label -Property @{Text=[regex]::Unescape($m);Location='70,20';AutoSize=$true;MaximumSize='390,0'};$f.Controls.AddRange(@($pb,$lb));$y=[Math]::Max(68,$lb.Bottom+12);$lk=New-Object Windows.Forms.LinkLabel -Property @{Text=$url;Location=('70,'+$y);AutoSize=$true};$lk.Add_LinkClicked({Start-Process $url});$by=$y+34;$bt=New-Object Windows.Forms.Button -Property @{Text='OK';DialogResult='OK';Location=('372,'+$by);Size='88,28'};$f.ClientSize=('480,'+($by+44));$f.AcceptButton=$bt;$f.CancelButton=$bt;$f.Controls.AddRange(@($lk,$bt));[void]$f.ShowDialog();exit 1};$psi=New-Object Diagnostics.ProcessStartInfo 'powershell.exe','-STA -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command \"$t=[IO.File]::ReadAllText($env:NS_SCRIPT,[Text.Encoding]::UTF8);iex $t\"';$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;[void][Diagnostics.Process]::Start($psi)"&exit /b

#   NetScan - Network Inventory Scanner for Windows (multilingual)
#   https://github.com/abdullah-erturk/Network-Inventory-Scanner
#   https://erturk-dev.netlify.app
#>

#   NetScan - Network Inventory Scanner for Windows (multilingual)
#   https://github.com/abdullah-erturk/Network-Inventory-Scanner
#   https://erturk-dev.netlify.app
#   NOTE: NetScan.cmd is a GENERATED file. Edit the parts in src\ and run src\build.ps1
#         (src\launcher.bat, src\app.ps1, src\ui.cs, src\web_ui.html, src\lang\*.ini, src\web_lang\*.ini). It is UTF-8.

$AppName    = 'NetScan'
$AppVersion = '3.0'
$AppVerText = 'v' + ($AppVersion -replace '\.0$', '')

Add-Type -AssemblyName System.Windows.Forms, System.Drawing

# Turkish and Azerbaijani casing (I <-> ı, İ <-> i) breaks case-insensitive -match / -like with ASCII patterns.
# Keep the user's number and date formats while using invariant casing rules.
try {
    $uc = [Threading.Thread]::CurrentThread.CurrentCulture
    if ($uc.TextInfo.ToLower('I') -ne 'i') {
        $ic = [Globalization.CultureInfo]::InvariantCulture.Clone()
        $ic.NumberFormat = $uc.NumberFormat.Clone()
        try { $ic.DateTimeFormat = $uc.DateTimeFormat.Clone() } catch {}
        [Threading.Thread]::CurrentThread.CurrentCulture = $ic
        [Globalization.CultureInfo]::DefaultThreadCurrentCulture = $ic
    }
} catch {}
try { [System.Windows.Forms.Application]::EnableVisualStyles() } catch {}
try { [System.Windows.Forms.Application]::SetCompatibleTextRenderingDefault($false) } catch {}

#region ---------------------------------------------------------------- Language & Settings
$Lang = @{}
$Lang['en'] = @{
    langName = 'English'
    subtitle = 'Fast parallel network inventory, vendor, OS & risk scanner'
    btnWebUi = 'Web UI'
    ttWebUi = 'Launch web interface in browser (localhost)'
    btnAbout = 'About'
    btnLog = 'Log'
    btnExport = 'Export'
    btnTools = 'Tools'
    btnHistory = 'History'
    btnClose = 'Close'
    btnScan = 'SCAN'
    btnStop = 'STOP'
    btnOK = 'OK'
    btnYes = 'Yes'
    btnNo = 'No'
    btnCancelDlg = 'Cancel'
    btnCloseDlg = 'Close'
    btnClear = 'Clear'
    btnSave = 'Save...'
    cardTarget = 'Target and network'
    lblAdapter = 'Network adapter'
    adpNone = 'No active network adapters found'
    ttRefresh = 'Refresh network adapters'
    lblTarget = 'Target IP / CIDR / Range'
    phTarget = 'e.g. 192.168.1.0/24 or 10.0.0.1-50'
    targetInfo = '{0} host(s)  |  Adapter: {1}  |  MAC: {2}'
    targetInfoMan = '{0} host(s) to scan (manual target)'
    targetTrunc = '{0} host(s) (capped at {1} max hosts)'
    targetInvalid = 'Enter a valid IPv4 address, CIDR (e.g. 192.168.1.0/24), or range (e.g. 192.168.1.1-50).'
    cardOptions = 'Scan options'
    lblProfile = 'Scan speed / timeout'
    profFast = 'Fast'
    profBalanced = 'Balanced'
    profDeep = 'Deep'
    hintFast = 'Ping 150 ms · Port 100 ms · Quick discovery'
    hintBalanced = 'Ping 250 ms · Port 180 ms · Recommended for most networks'
    hintDeep = 'Ping 500 ms · Port 350 ms · Best for Wi-Fi / slow devices'
    tgPorts = 'Port scan, SNMP (161), printer toner & banners'
    tgStealth = 'Discover ICMP-blocked hosts (ARP / TCP) & mDNS/SSDP'
    tgShares = 'Check SMB C$ with current account (avoid as Domain Admin / NTLM risk)'
    cardResults = 'Discovered devices'
    phSearch = 'Filter IP, hostname, MAC, vendor, OS, port...'
    fltAll = 'All'
    fltHigh = 'High'
    fltMed = 'Medium'
    fltNew = 'New'
    fltPrinters = 'Printers'
    fltUnknown = 'Unknown'
    summaryBadge = 'Found: {0}  ·  High: {1}  ·  Med: {2}'
    summaryDiff = 'Found: {0}  ·  +{1} new  ·  -{2} gone'
    colNo = '#'
    colIP = 'IP Address'
    colHost = 'Hostname'
    colMAC = 'MAC Address'
    colVendor = 'Vendor'
    colOS = 'OS / Device'
    colPorts = 'Open Ports'
    colRisk = 'Risk'
    colBanner = 'Banner'
    colDiff = 'Diff'
    riskLow = 'Low'
    riskMed = 'Medium'
    riskHigh = 'High'
    diffNew = '+New'
    diffUnknown = '!Unk'
    diffTrusted = 'Trusted'
    diffSame = '-'
    none = 'None'
    ready = 'Ready'
    adpFound = '{0} active network adapter(s) found'
    stInit = 'Preparing scan targets ({0} hosts)...'
    stScanning = 'Scanning {0} ({1}/{2} hosts · {3} alive)...'
    stArp = 'Collecting ARP / MAC table...'
    stStopping = 'Stopping scan...'
    stDone = 'Scan complete: {0} active host(s) found in {1}s'
    stDoneNone = 'Scan complete: no active hosts found ({0}s)'
    stCancelled = 'Scan cancelled ({0} host(s) found so far)'
    stFailed = 'Scan failed'
    dtDiff = 'Diff vs previous scan: +{0} new ({1}) | -{2} gone ({3})'
    dtDiffAdded = 'New devices since last scan: {0}'
    dtDiffRemoved = 'Gone since last scan: {0}'
    dtDiffSame = 'No topology changes since last scan of this target.'
    dtDiffFirst = 'Baseline saved for future change detection on this target.'
    dtTruncWarn = 'Target range exceeded {0} hosts and was capped to prevent excessive load.'
    mnuExpHtml = 'HTML Report (*.html)'
    mnuExpCsv = 'CSV Spreadsheet (*.csv)'
    mnuExpJson = 'JSON Snapshot (*.json)'
    mnuExpTxt = 'Plain Text Report (*.txt)'
    mnuCopyIP = 'Copy IP Address'
    mnuCopyMAC = 'Copy MAC Address'
    mnuCopyHost = 'Copy Hostname'
    mnuCopyRow = 'Copy Full Row'
    mnuOpenHttp = 'Open HTTP in Browser'
    mnuOpenHttps = 'Open HTTPS in Browser'
    mnuOpenRdp = 'Connect via RDP (mstsc)...'
    dlgRdp = 'Remote Desktop (RDP)'
    rdpSub = 'RDP connection settings for {0}'
    rdpPortLbl = 'RDP Port (default: 3389)'
    rdpConnect = 'Connect'
    rdpBadPort = 'Enter a valid port number between 1 and 65535 (default: 3389).'
    mnuOpenSsh = 'Connect via SSH'
    mnuOpenSmb = 'Open SMB Share (\\IP)'
    mnuDiagPing = 'Live Ping / Traceroute...'
    mnuDeepPorts = 'Deep Port Scan (1-1024)...'
    mnuWol = 'Wake-on-LAN (Magic Packet)'
    mnuEditInv = 'Label / Mark Known Device...'
    mnuDetails = 'Device Details...'
    mnuClearHist = 'Clear diff history for this target'
    mnuClearAll = 'Clear all saved diff history'
    mnuToolSettings = 'Advanced Settings (Ports, SNMP, TLS)...'
    mnuToolInv = 'Device Inventory & Known Devices...'
    mnuToolWol = 'Wake-on-LAN Tool...'
    mnuToolWatch = 'Watch Mode (Periodic Monitoring)...'
    mnuToolCompare = 'Compare Two Scan Snapshots...'
    dlgDetails = 'Device Details'
    detSub = 'Detailed scan telemetry for {0}'
    detRiskWhy = 'Risk factors'
    detRiskNone = 'No insecure legacy services detected.'
    detRiskTelnet = 'Telnet (TCP/23) open — unencrypted remote shell (+2)'
    detRiskFtp = 'FTP (TCP/21) open — plaintext credentials/transfer (+1)'
    detRiskRdp = 'RDP (TCP/3389) exposed (+1)'
    detRiskSmbC = 'SMB C$ accessible by your current account (+3 — avoid running as Domain Admin)'
    detRiskVnc = 'VNC (TCP/5900) remote desktop exposed (+2)'
    detRiskRedis = 'Redis (TCP/6379) exposed without firewall (+2)'
    detRiskDb = 'Database port (MSSQL/MySQL/PostgreSQL) exposed (+1)'
    detRiskTlsExp = 'HTTPS TLS certificate is EXPIRED (+1)'
    detPing = 'Ping TTL / Latency'
    detTtlMs = 'TTL {0}  ·  {1} ms'
    detPingBlocked = 'ICMP blocked (discovered via ARP / TCP)'
    detDiscovery = 'mDNS / SSDP info'
    detTlsCert = 'HTTPS Certificate'
    detTlsVal = 'CN={0} · Issuer={1} · Expires {2} ({3}d)'
    detTlsExp = 'EXPIRED ({0})'
    detTlsSoon = 'EXPIRING IN {0}d'
    detInventory = 'Inventory / Note'
    detTrusted = 'Known / Trusted'
    detUnauthorized = 'Unknown (not in known inventory)'
    detToner = 'Printer toner / supplies (SNMP)'
    detPages = 'Total page count'
    detTonerOk = 'OK'
    detTonerUnk = 'Unknown'
    detTonerLow = 'LOW'
    dlgSettings = 'Advanced Settings'
    setSub = 'Port profiles, SNMP community, TLS & discovery'
    setPortPreset = 'Port scan profile'
    setPresStd = 'Standard (14)'
    setPresExt = 'Extended (+DB/VNC)'
    setPresCustom = 'Custom'
    setCustomLbl = 'Custom TCP ports (comma-separated)'
    setSnmpLbl = 'SNMP community string (default: public)'
    setTgResolve = 'Resolve hostnames (DNS & NetBIOS fallback)'
    setTgMdns = 'Enable mDNS / Bonjour & SSDP multicast discovery'
    setTgTls = 'Inspect HTTPS (443/8443) SSL/TLS certificates'
    setSaved = 'Settings saved.'
    dlgInv = 'Device Inventory'
    invSub = 'MAC-based labels, notes & unauthorized device tracking'
    invHint = 'When at least one device is marked Known, any unlisted MAC found in scans is flagged as Unknown (!Unk).'
    invAlias = 'Custom label / alias'
    invLocation = 'Location'
    invNote = 'Note'
    invTrusted = 'Mark as Known / Trusted device'
    invColAlias = 'Label / Alias'
    invColLoc = 'Location'
    invColTrust = 'Known'
    invColNote = 'Note'
    invTrustAll = 'Add Scanned Devices (Trusted)'
    invEdit = 'Edit'
    invRemove = 'Remove'
    invNone = 'No saved devices yet. Click "Add Scanned Devices (Trusted)" below or label any scanned device individually.'
    invSaved = 'Device inventory updated ({0} known device(s)).'
    invNoMac = 'Cannot save inventory entry: this host has no MAC address.'
    dlgWol = 'Wake-on-LAN'
    wolSub = 'Send Magic Packet to wake a PC over LAN'
    wolPick = 'Select a known or recently scanned device'
    wolMac = 'Target MAC address (e.g. AA:BB:CC:DD:EE:FF)'
    wolBcast = 'Subnet broadcast IP (optional, e.g. 192.168.1.255)'
    wolSend = 'Send Packet'
    wolSent = 'Magic Packet sent to {0}.'
    wolBadMac = 'Please enter a valid 6-byte MAC address (e.g. AA:BB:CC:DD:EE:FF).'
    dlgDiag = 'Live Network Diagnostics'
    diagSub = 'Continuous Ping and Traceroute for {0}'
    diagPing = 'Continuous Ping'
    diagTrace = 'Traceroute'
    diagStart = 'Start'
    diagStop = 'Stop'
    diagCopy = 'Copy Output'
    dlgDeep = 'Deep Port Scanner'
    deepSub = 'Fast parallel TCP port scan for {0}'
    deepRange = 'Port range (e.g. 1-1024 or 1-5000)'
    deepStart = 'Scan Ports'
    deepScanning = 'Scanning ports {0}-{1} ({2}/{3})...'
    deepDone = 'Scan complete: {0} open port(s) found in {1}s'
    deepNone = 'No open TCP ports found in the selected range.'
    deepBadRange = 'Enter a valid port range between 1 and 65535 (e.g. 1-1024).'
    dlgWatch = 'Watch Mode (Periodic Monitoring)'
    watchSub = 'Automatically re-scan and alert on network changes'
    watchInt = 'Scan interval (minutes)'
    watchSound = 'Play alert sound on new/gone/unknown devices or low toner'
    watchStart = 'Start Watch'
    watchStop = 'Stop Watch'
    watchActive = 'Watch Mode active ({0}m) · Next scan in {1}'
    watchAlertNew = '[WATCH ALERT] New device(s): {0}'
    watchAlertGone = '[WATCH ALERT] Offline device(s): {0}'
    watchAlertUnk = '[WATCH ALERT] Unknown/Unauthorized device(s): {0}'
    watchAlertTon = '[WATCH ALERT] Low toner printer(s): {0}'
    dlgCompare = 'Compare Scan Snapshots'
    cmpSub = 'Compare two saved JSON or CSV scan reports'
    cmpFileA = 'Baseline snapshot (A)'
    cmpFileB = 'Comparison snapshot (B)'
    cmpUseCurrent = 'Use Current Scan'
    cmpBrowse = 'Browse...'
    cmpRun = 'Compare'
    cmpSummary = 'Added: {0}  ·  Removed: {1}  ·  Changed: {2}  ·  Unchanged: {3}'
    cmpNoDiff = 'No differences found between the two snapshots.'
    cmpNeedBoth = 'Please select both Snapshot A and Snapshot B.'
    cmpAddedHdr = '[+] ADDED DEVICES'
    cmpRemovedHdr = '[-] REMOVED DEVICES'
    cmpChangedHdr = '[~] CHANGED DEVICES'
    warnTitle = 'Warning'
    errTitle = 'Error'
    errTarget = 'Please enter a valid IPv4 address, CIDR subnet, or IP range.'
    errNoResults = 'No scan results available to export yet.'
    errExport = 'Failed to save report:

{0}'
    msgSaved = 'Report saved successfully:
{0}'
    msgHistCleared = 'Saved diff history has been cleared.'
    askCancel = 'A network scan is currently running. Stop it and close?'
    uiFail = 'Could not initialize the user interface.'
    errIntegrity = 'NetScan.cmd has been modified or corrupted (SHA-256 verification failed).

Download a fresh copy from the official GitHub repository:'
    logTitle = 'Scan Log'
    logStart = '{0} v{1} started (Windows {2}, PowerShell {3})'
    logScanStart = 'Starting scan on {0} ({1} hosts, profile={2}, ports={3}, resolve={4}, c$={5})'
    logScanDone = 'Scan finished: {0} alive / {1} scanned in {2}s'
    logExported = 'Exported {0} report to: {1}'
    logInvCorrupt = 'WARNING: inventory.json was corrupted and backed up to: {0}'
    aboutBy = 'Made by Abdullah ERTÜRK'
    credits = 'Built with hybrid Batch + PowerShell + C# WinForms.
Modern frosted dark/light UI with zero external dependencies.'
    helpText = 'QUICK GUIDE

1. Target selection
   • Pick any active network adapter to automatically fill its true CIDR subnet (e.g. /24, /23, /25). Physical adapters are prioritized over virtual ones.
   • Or enter a custom target: single IP (192.168.1.10), CIDR (10.0.0.0/24), or range (192.168.1.1-100).

2. Discovery & detection
   • Parallel RunspacePool discovers hosts via ICMP Ping plus optional Layer-2 ARP & TCP fallback (finds firewalled PCs, phones, Smart TVs & IoT devices).
   • Scans TCP ports (Standard 14, Extended +DB/VNC/Redis/WinRM, or Custom), reads HTTP page titles & FTP/SSH/HTTP banners, runs mDNS/SSDP discovery, inspects HTTPS (443/8443) TLS certificates, and reads printer toner levels & page counts via RFC 3805 SNMP Printer-MIB.
   • SMB C$ admin share auditing is OFF by default so it does not trigger failed-logon logs (Event 4625) unless enabled.

3. Sysadmin tools & inventory
   • Right-click any device for Details, Label/Mark Known, RDP, SSH, SMB, HTTP/HTTPS, Live Ping/Traceroute, Deep Port Scan (1-1024), or Wake-on-LAN.
   • Open the Tools menu for Advanced Settings (port presets, SNMP community), Device Inventory, Wake-on-LAN, Watch Mode (periodic alerts), and Snapshot Compare.

4. Risk scoring & reports
   • High (score ≥ 3): C$ open (+3) or combined exposures. Medium (1–2): Telnet (+2), VNC (+2), Redis (+2), FTP (+1), RDP (+1), DB (+1), Expired TLS (+1).
   • Export interactive bilingual HTML reports (with offline SVG charts, CMYK toner bars, TLS & low-toner alerts), CSV, JSON snapshots, or TXT.'
}
$Lang['tr'] = @{
    langName = 'Türkçe'
    subtitle = 'Hızlı paralel ağ envanteri, üretici, OS ve risk tarayıcısı'
    btnWebUi = 'Web Arayüzü'
    ttWebUi = 'Web arayüzünü tarayıcıda başlat (localhost)'
    btnAbout = 'Hakkında'
    btnLog = 'Günlük'
    btnExport = 'Dışa aktar'
    btnTools = 'Araçlar'
    btnHistory = 'Geçmiş'
    btnClose = 'Kapat'
    btnScan = 'TARA'
    btnStop = 'DURDUR'
    btnOK = 'Tamam'
    btnYes = 'Evet'
    btnNo = 'Hayır'
    btnCancelDlg = 'İptal'
    btnCloseDlg = 'Kapat'
    btnClear = 'Temizle'
    btnSave = 'Kaydet...'
    cardTarget = 'Hedef ve ağ'
    lblAdapter = 'Ağ bağdaştırıcısı'
    adpNone = 'Etkin ağ bağdaştırıcısı bulunamadı'
    ttRefresh = 'Ağ bağdaştırıcılarını yenile'
    lblTarget = 'Hedef IP / CIDR / Aralık'
    phTarget = 'örn. 192.168.1.0/24 veya 10.0.0.1-50'
    targetInfo = '{0} adres  |  Adaptör: {1}  |  MAC: {2}'
    targetInfoMan = 'Taranacak {0} adres (elle girilen hedef)'
    targetTrunc = '{0} adres (en fazla {1} adres ile sınırlandı)'
    targetInvalid = 'Geçerli bir IPv4 adresi, CIDR (örn. 192.168.1.0/24) veya aralık (örn. 192.168.1.1-50) girin.'
    cardOptions = 'Tarama seçenekleri'
    lblProfile = 'Tarama hızı / zaman aşımı'
    profFast = 'Hızlı'
    profBalanced = 'Dengeli'
    profDeep = 'Derin'
    hintFast = 'Ping 150 ms · Port 100 ms · Hızlı keşif'
    hintBalanced = 'Ping 250 ms · Port 180 ms · Çoğu ağ için önerilir'
    hintDeep = 'Ping 500 ms · Port 350 ms · Wi-Fi ve yavaş cihazlar için ideal'
    tgPorts = 'Port tarama, SNMP (161), yazıcı toneri ve bannerlar'
    tgStealth = 'ICMP kapalı cihazları keşfet (ARP / TCP) ve mDNS/SSDP'
    tgShares = 'Mevcut hesapla SMB C$ kontrolü (Domain Admin ile açmayın / NTLM riski)'
    cardResults = 'Bulunan cihazlar'
    phSearch = 'IP, ad, MAC, üretici, OS veya port filtrele...'
    fltAll = 'Tümü'
    fltHigh = 'Yüksek'
    fltMed = 'Orta'
    fltNew = 'Yeni'
    fltPrinters = 'Yazıcılar'
    fltUnknown = 'Bilinmeyen'
    summaryBadge = 'Bulunan: {0}  ·  Yüksek: {1}  ·  Orta: {2}'
    summaryDiff = 'Bulunan: {0}  ·  +{1} yeni  ·  -{2} ayrılan'
    colNo = '#'
    colIP = 'IP Adresi'
    colHost = 'Cihaz Adı'
    colMAC = 'MAC Adresi'
    colVendor = 'Üretici'
    colOS = 'OS / Cihaz'
    colPorts = 'Açık Portlar'
    colRisk = 'Risk'
    colBanner = 'Banner'
    colDiff = 'Fark'
    riskLow = 'Düşük'
    riskMed = 'Orta'
    riskHigh = 'Yüksek'
    diffNew = '+Yeni'
    diffUnknown = '!Bilinm.'
    diffTrusted = 'Güvenilir'
    diffSame = '-'
    none = 'Yok'
    ready = 'Hazır'
    adpFound = '{0} etkin ağ bağdaştırıcısı bulundu'
    stInit = 'Tarama hedefleri hazırlanıyor ({0} adres)...'
    stScanning = 'Taranıyor: {0} ({1}/{2} adres · {3} aktif)...'
    stArp = 'ARP / MAC tablosu toplanıyor...'
    stStopping = 'Tarama durduruluyor...'
    stDone = 'Tarama tamamlandı: {1} sn içinde {0} aktif cihaz bulundu'
    stDoneNone = 'Tarama tamamlandı: aktif cihaz bulunamadı ({0} sn)'
    stCancelled = 'Tarama iptal edildi (şu ana kadar {0} cihaz bulundu)'
    stFailed = 'Tarama başarısız oldu'
    dtDiff = 'Önceki taramaya göre fark: +{0} yeni ({1}) | -{2} ayrılan ({3})'
    dtDiffAdded = 'Son taramadan bu yana yeni cihazlar: {0}'
    dtDiffRemoved = 'Son taramadan bu yana ayrılanlar: {0}'
    dtDiffSame = 'Bu hedefte son taramaya göre topoloji değişikliği yok.'
    dtDiffFirst = 'Gelecekteki değişim tespiti için temel kayıt oluşturuldu.'
    dtTruncWarn = 'Hedef aralığı {0} adresi aştığı için aşırı yükü önlemek adına sınırlandı.'
    mnuExpHtml = 'HTML Raporu (*.html)'
    mnuExpCsv = 'CSV Tablosu (*.csv)'
    mnuExpJson = 'JSON Anlık Görüntüsü (*.json)'
    mnuExpTxt = 'Düz Metin Raporu (*.txt)'
    mnuCopyIP = 'IP Adresini Kopyala'
    mnuCopyMAC = 'MAC Adresini Kopyala'
    mnuCopyHost = 'Cihaz Adını Kopyala'
    mnuCopyRow = 'Tüm Satırı Kopyala'
    mnuOpenHttp = 'Tarayıcıda HTTP Aç'
    mnuOpenHttps = 'Tarayıcıda HTTPS Aç'
    mnuOpenRdp = 'RDP ile Bağlan (mstsc)...'
    dlgRdp = 'Uzak Masaüstü (RDP)'
    rdpSub = '{0} için RDP bağlantı ayarları'
    rdpPortLbl = 'RDP Portu (varsayılan: 3389)'
    rdpConnect = 'Bağlan'
    rdpBadPort = '1 ile 65535 arasında geçerli bir port numarası girin (varsayılan: 3389).'
    mnuOpenSsh = 'SSH ile Bağlan'
    mnuOpenSmb = 'SMB Paylaşımını Aç (\\IP)'
    mnuDiagPing = 'Canlı Ping / Traceroute...'
    mnuDeepPorts = 'Detaylı Port Tarama (1-1024)...'
    mnuWol = 'Wake-on-LAN (Magic Packet)'
    mnuEditInv = 'Etiketle / Bilinen Cihaz İşaretle...'
    mnuDetails = 'Cihaz Ayrıntıları...'
    mnuClearHist = 'Bu hedefin değişim geçmişini temizle'
    mnuClearAll = 'Tüm kayıtlı değişim geçmişini temizle'
    mnuToolSettings = 'Gelişmiş Ayarlar (Portlar, SNMP, TLS)...'
    mnuToolInv = 'Cihaz Envanteri ve Bilinen Cihazlar...'
    mnuToolWol = 'Wake-on-LAN Aracı...'
    mnuToolWatch = 'İzleme Modu (Periyodik Tarama)...'
    mnuToolCompare = 'İki Tarama Kaydını Karşılaştır...'
    dlgDetails = 'Cihaz Ayrıntıları'
    detSub = '{0} için ayrıntılı tarama verileri'
    detRiskWhy = 'Risk etkenleri'
    detRiskNone = 'Güvensiz eski servis tespit edilmedi.'
    detRiskTelnet = 'Telnet (TCP/23) açık — şifresiz uzak kabuk (+2)'
    detRiskFtp = 'FTP (TCP/21) açık — düz metin kimlik/veri aktarımı (+1)'
    detRiskRdp = 'RDP (TCP/3389) dışa açık (+1)'
    detRiskSmbC = 'SMB C$ mevcut hesabınızla erişilebilir (+3 — Domain Admin ile kullanmayın)'
    detRiskVnc = 'VNC (TCP/5900) uzak masaüstü dışa açık (+2)'
    detRiskRedis = 'Redis (TCP/6379) korumasız dışa açık (+2)'
    detRiskDb = 'Veritabanı portu (MSSQL/MySQL/PostgreSQL) açık (+1)'
    detRiskTlsExp = 'HTTPS TLS sertifikasının süresi DOLMUŞ (+1)'
    detPing = 'Ping TTL / Gecikme'
    detTtlMs = 'TTL {0}  ·  {1} ms'
    detPingBlocked = 'ICMP kapalı (ARP / TCP üzerinden keşfedildi)'
    detDiscovery = 'mDNS / SSDP bilgisi'
    detTlsCert = 'HTTPS Sertifikası'
    detTlsVal = 'CN={0} · Veren={1} · Bitiş {2} ({3}g)'
    detTlsExp = 'SÜRESİ DOLMUŞ ({0})'
    detTlsSoon = '{0} GÜN KALDI'
    detInventory = 'Envanter / Not'
    detTrusted = 'Bilinen / Güvenilir'
    detUnauthorized = 'Bilinmeyen (kayıtlı envanterde yok)'
    detToner = 'Yazıcı toner / sarf durumu (SNMP)'
    detPages = 'Toplam sayfa sayacı'
    detTonerOk = 'İyi'
    detTonerUnk = 'Bilinmiyor'
    detTonerLow = 'DÜŞÜK'
    dlgSettings = 'Gelişmiş Ayarlar'
    setSub = 'Port profilleri, SNMP community, TLS ve keşif'
    setPortPreset = 'Port tarama profili'
    setPresStd = 'Standart (14)'
    setPresExt = 'Geniş (+DB/VNC)'
    setPresCustom = 'Özel'
    setCustomLbl = 'Özel TCP portları (virgülle ayrılmış)'
    setSnmpLbl = 'SNMP community adı (varsayılan: public)'
    setTgResolve = 'Cihaz adı çözümleme (DNS ve NetBIOS yedeği)'
    setTgMdns = 'mDNS / Bonjour ve SSDP çoklu yayın keşfini etkinleştir'
    setTgTls = 'HTTPS (443/8443) SSL/TLS sertifikalarını denetle'
    setSaved = 'Ayarlar kaydedildi.'
    dlgInv = 'Cihaz Envanteri'
    invSub = 'MAC tabanlı etiketler, notlar ve yetkisiz cihaz takibi'
    invHint = 'En az bir cihaz Bilinen olarak işaretlendiğinde, listede olmayan diğer MAC adresleri Bilinmeyen (!Bilinm.) olarak işaretlenir.'
    invAlias = 'Özel etiket / takma ad'
    invLocation = 'Konum'
    invNote = 'Not'
    invTrusted = 'Bilinen / Güvenilir cihaz olarak işaretle'
    invColAlias = 'Etiket / Ad'
    invColLoc = 'Konum'
    invColTrust = 'Bilinen'
    invColNote = 'Not'
    invTrustAll = 'Taranan Cihazları Ekle (Güvenilir)'
    invEdit = 'Düzenle'
    invRemove = 'Kaldır'
    invNone = 'Henüz kayıtlı cihaz yok. "Taranan Cihazları Ekle (Güvenilir)" ile tümünü ekleyebilir veya taranan bir cihazdan tek tek etiketleyebilirsiniz.'
    invSaved = 'Cihaz envanteri güncellendi ({0} bilinen cihaz).'
    invNoMac = 'Envanter kaydı eklenemedi: bu cihazın MAC adresi bulunamadı.'
    dlgWol = 'Wake-on-LAN'
    wolSub = 'Yerel ağdaki bir bilgisayarı uyandırmak için Magic Packet gönder'
    wolPick = 'Bilinen veya son taranan bir cihaz seçin'
    wolMac = 'Hedef MAC adresi (örn. AA:BB:CC:DD:EE:FF)'
    wolBcast = 'Alt ağ broadcast IP (isteğe bağlı, örn. 192.168.1.255)'
    wolSend = 'Paket Gönder'
    wolSent = 'Magic Packet gönderildi: {0}'
    wolBadMac = 'Lütfen geçerli bir 6 baytlık MAC adresi girin (örn. AA:BB:CC:DD:EE:FF).'
    dlgDiag = 'Canlı Ağ Tanılama'
    diagSub = '{0} için Sürekli Ping ve Traceroute'
    diagPing = 'Sürekli Ping'
    diagTrace = 'Traceroute'
    diagStart = 'Başlat'
    diagStop = 'Durdur'
    diagCopy = 'Çıktıyı Kopyala'
    dlgDeep = 'Detaylı Port Tarayıcı'
    deepSub = '{0} için hızlı paralel TCP port taraması'
    deepRange = 'Port aralığı (örn. 1-1024 veya 1-5000)'
    deepStart = 'Portları Tara'
    deepScanning = 'Portlar taranıyor {0}-{1} ({2}/{3})...'
    deepDone = 'Tarama tamamlandı: {1} sn içinde {0} açık port bulundu'
    deepNone = 'Seçilen aralıkta açık TCP portu bulunamadı.'
    deepBadRange = '1 ile 65535 arasında geçerli bir port aralığı girin (örn. 1-1024).'
    dlgWatch = 'İzleme Modu (Periyodik İzleme)'
    watchSub = 'Ağı belirli aralıklarla yeniden tara ve değişikliklerde uyar'
    watchInt = 'Tarama aralığı (dakika)'
    watchSound = 'Yeni/ayrılan/bilinmeyen cihaz veya düşük tonerde sesli uyar'
    watchStart = 'İzlemeyi Başlat'
    watchStop = 'İzlemeyi Durdur'
    watchActive = 'İzleme Modu etkin ({0} dk) · Sonraki tarama: {1}'
    watchAlertNew = '[İZLEME UYARISI] Yeni cihaz(lar): {0}'
    watchAlertGone = '[İZLEME UYARISI] Çevrimdışı cihaz(lar): {0}'
    watchAlertUnk = '[İZLEME UYARISI] Bilinmeyen/Yetkisiz cihaz(lar): {0}'
    watchAlertTon = '[İZLEME UYARISI] Düşük tonerli yazıcı(lar): {0}'
    dlgCompare = 'Tarama Kayıtlarını Karşılaştır'
    cmpSub = 'Kaydedilmiş iki JSON veya CSV tarama raporunu karşılaştır'
    cmpFileA = 'Temel kayıt (A)'
    cmpFileB = 'Karşılaştırma kaydı (B)'
    cmpUseCurrent = 'Mevcut Taramayı Kullan'
    cmpBrowse = 'Gözat...'
    cmpRun = 'Karşılaştır'
    cmpSummary = 'Eklenen: {0}  ·  Ayrılan: {1}  ·  Değişen: {2}  ·  Aynı: {3}'
    cmpNoDiff = 'İki kayıt arasında fark bulunamadı.'
    cmpNeedBoth = 'Lütfen hem Kayıt A hem Kayıt B seçin.'
    cmpAddedHdr = '[+] EKLENEN CİHAZLAR'
    cmpRemovedHdr = '[-] AYRILAN CİHAZLAR'
    cmpChangedHdr = '[~] DEĞİŞEN CİHAZLAR'
    warnTitle = 'Uyarı'
    errTitle = 'Hata'
    errTarget = 'Lütfen geçerli bir IPv4 adresi, CIDR alt ağı veya IP aralığı girin.'
    errNoResults = 'Henüz dışa aktarılacak tarama sonucu yok.'
    errExport = 'Rapor kaydedilemedi:

{0}'
    msgSaved = 'Rapor başarıyla kaydedildi:
{0}'
    msgHistCleared = 'Kayıtlı değişim geçmişi temizlendi.'
    askCancel = 'Şu anda bir ağ taraması sürüyor. Durdurup kapatılsın mı?'
    uiFail = 'Kullanıcı arayüzü başlatılamadı.'
    errIntegrity = 'NetScan.cmd dosyası değiştirilmiş veya bozulmuş (SHA-256 doğrulaması başarısız).

Resmi GitHub deposundan temiz bir kopya indirin:'
    logTitle = 'Tarama Günlüğü'
    logStart = '{0} v{1} başlatıldı (Windows {2}, PowerShell {3})'
    logScanStart = 'Tarama başlıyor: {0} ({1} adres, profil={2}, portlar={3}, ad={4}, c$={5})'
    logScanDone = 'Tarama bitti: {1} adresten {0} aktif ({2} sn)'
    logExported = '{0} raporu kaydedildi: {1}'
    logInvCorrupt = 'UYARI: inventory.json bozuk olduğu için yedeklendi: {0}'
    aboutBy = 'Bu uygulama Abdullah ERTÜRK tarafından kodlanmıştır'
    credits = 'Hibrit Batch + PowerShell + C# WinForms ile geliştirildi.
Harici bağımlılık gerektirmeyen modern buzlu cam karanlık/aydınlık arayüz.'
    helpText = 'HIZLI KILAVUZ

1. Hedef seçimi
   • Etkin bir ağ bağdaştırıcısı seçtiğinizde gerçek CIDR alt ağı (/24, /23, /25 vb.) otomatik doldurulur; fiziksel adaptörler önceliklendirilir.
   • Dilerseniz özel hedef girebilirsiniz: tek IP (192.168.1.10), CIDR (10.0.0.0/24) veya aralık (192.168.1.1-100).

2. Keşif ve tespit
   • Paralel RunspacePool ile ICMP Ping + isteğe bağlı Katman-2 ARP ve TCP yedeği sayesinde güvenlik duvarlı PC, telefon, Akıllı TV ve IoT cihazları yakalanır.
   • TCP portları (Standart 14, Geniş +DB/VNC/Redis/WinRM veya Özel), HTTP sayfa başlıkları (<title>) ve FTP/SSH/HTTP bannerları, mDNS/SSDP keşfi, HTTPS (443/8443) TLS sertifikaları ve RFC 3805 SNMP Printer-MIB üzerinden yazıcı toner/sayfa sayaçları okunur.
   • SMB C$ yönetici paylaşımı denetimi, gereksiz başarısız oturum kaydı (Event 4625) üretmemek için varsayılan olarak KAPALIDIR.

3. Sistem yöneticisi araçları ve envanter
   • Herhangi bir cihaza sağ tıklayarak Ayrıntılar, Etiketle/Güvenilir İşaretle, RDP, SSH, SMB, HTTP/HTTPS, Canlı Ping/Traceroute, Detaylı Port Tarama (1-1024) veya Wake-on-LAN açabilirsiniz.
   • Araçlar menüsünden Gelişmiş Ayarlar (port profilleri, SNMP community), Cihaz Envanteri, Wake-on-LAN, İzleme Modu (periyodik uyarı) ve İki Taramayı Karşılaştır araçlarına ulaşabilirsiniz.

4. Risk puanlaması ve raporlar
   • Yüksek (puan ≥ 3): C$ açık (+3) veya birden fazla risk. Orta (1–2): Telnet (+2), VNC (+2), Redis (+2), FTP (+1), RDP (+1), DB (+1), Süresi Dolmuş TLS (+1).
   • Çok dilli interaktif HTML (SVG grafikler, CMYK toner çubukları, TLS/toner uyarıları), CSV, JSON anlık görüntü veya TXT olarak dışa aktarabilirsiniz.'
}
$WebLang = @{}
$WebLang['en'] = @{
    langName = 'English'
    docTitle = 'NetScan Report'
    subtitle = 'Network Inventory & Risk Report'
    metaDate = 'Generated'
    metaTarget = 'Target'
    metaHosts = 'Hosts'
    btnPrint = 'Print / PDF'
    btnThemeDark = 'Dark'
    btnThemeLight = 'Light'
    statTotal = 'Active Hosts'
    statHigh = 'High Risk'
    statMed = 'Medium Risk'
    statLow = 'Low Risk'
    statNew = 'New Devices'
    statPrinters = 'Printers'
    statUnknown = 'Unknown / Unlisted'
    chartRisk = 'Risk Distribution'
    chartOS = 'Operating Systems / Devices'
    chartVendors = 'Top Vendors'
    alertLowToner = 'Low Toner Printers (≤ 15%)'
    alertTlsCert = 'TLS Certificate Warnings (Expired / ≤ 30d)'
    tlsExpired = 'EXPIRED'
    tlsSoon = '{0}d left'
    diffTitle = 'Change Detection (Diff)'
    diffAdded = 'New devices'
    diffRemoved = 'Gone devices'
    diffSame = 'No topology changes since the previous scan of this target.'
    diffFirst = 'Initial baseline scan saved for this target.'
    phSearch = 'Filter IP, hostname, MAC, vendor, OS, port, banner...'
    fltAll = 'All'
    fltHigh = 'High'
    fltMed = 'Medium'
    fltLow = 'Low'
    fltNew = 'New'
    fltPrinters = 'Printers'
    fltUnknown = 'Unknown'
    showingCount = 'Showing {0} of {1} host(s)'
    noMatches = 'No devices match the current filter.'
    colNo = '#'
    colIP = 'IP Address'
    colHost = 'Hostname'
    colMAC = 'MAC Address'
    colVendor = 'Vendor'
    colOS = 'OS / Device'
    colLatency = 'TTL / Ping'
    colPorts = 'Open Ports'
    colRisk = 'Risk'
    colBanner = 'Banner'
    colToner = 'Toner / Supplies'
    colTls = 'HTTPS Cert'
    colDiff = 'Status'
    riskHigh = 'High'
    riskMed = 'Medium'
    riskLow = 'Low'
    diffTagNew = '+New'
    diffTagUnk = '!Unknown'
    diffTagTrusted = 'Trusted'
    tonerOk = 'OK'
    tonerUnk = 'Unknown'
    pagesLbl = '{0} pages'
    none = 'None'
    footerBy = 'Generated by NetScan {0}'
    webTitle = 'NetScan Web UI'
    webSub = 'Localhost interactive network scanner & sysadmin dashboard'
    webConnected = 'Connected (127.0.0.1)'
    webStopped = 'Server stopped'
    webStoppedHint = 'Launch the Web Interface from NetScan.cmd again to resume.'
    webShutdown = 'Stop Server'
    webActions = 'Actions'
    webQuickConn = 'Quick Connect & Diagnostics'
    webOpenBtn = 'Open'
    webEditBtn = 'Edit'
    webNoScanYet = 'Select an adapter or enter a target and click SCAN to begin.'
}
$WebLang['tr'] = @{
    langName = 'Türkçe'
    docTitle = 'NetScan Raporu'
    subtitle = 'Ağ Envanteri ve Risk Raporu'
    metaDate = 'Oluşturulma'
    metaTarget = 'Hedef'
    metaHosts = 'Cihaz'
    btnPrint = 'Yazdır / PDF'
    btnThemeDark = 'Koyu'
    btnThemeLight = 'Açık'
    statTotal = 'Aktif Cihaz'
    statHigh = 'Yüksek Risk'
    statMed = 'Orta Risk'
    statLow = 'Düşük Risk'
    statNew = 'Yeni Cihaz'
    statPrinters = 'Yazıcılar'
    statUnknown = 'Bilinmeyen / Kayıtsız'
    chartRisk = 'Risk Dağılımı'
    chartOS = 'İşletim Sistemleri / Cihazlar'
    chartVendors = 'Başlıca Üreticiler'
    alertLowToner = 'Düşük Tonerli Yazıcılar (≤ %15)'
    alertTlsCert = 'TLS Sertifika Uyarıları (Süresi Dolmuş / ≤ 30g)'
    tlsExpired = 'SÜRESİ DOLMUŞ'
    tlsSoon = '{0}g kaldı'
    diffTitle = 'Değişim Tespiti (Diff)'
    diffAdded = 'Yeni cihazlar'
    diffRemoved = 'Ayrılan cihazlar'
    diffSame = 'Bu hedefte önceki taramaya göre topoloji değişikliği yok.'
    diffFirst = 'Bu hedef için ilk temel tarama kaydı oluşturuldu.'
    phSearch = 'IP, cihaz adı, MAC, üretici, OS, port veya banner filtrele...'
    fltAll = 'Tümü'
    fltHigh = 'Yüksek'
    fltMed = 'Orta'
    fltLow = 'Düşük'
    fltNew = 'Yeni'
    fltPrinters = 'Yazıcılar'
    fltUnknown = 'Bilinmeyen'
    showingCount = '{1} cihazdan {0} tanesi gösteriliyor'
    noMatches = 'Mevcut filtreyle eşleşen cihaz bulunamadı.'
    colNo = '#'
    colIP = 'IP Adresi'
    colHost = 'Cihaz Adı'
    colMAC = 'MAC Adresi'
    colVendor = 'Üretici'
    colOS = 'OS / Cihaz'
    colLatency = 'TTL / Ping'
    colPorts = 'Açık Portlar'
    colRisk = 'Risk'
    colBanner = 'Banner'
    colToner = 'Toner / Sarf'
    colTls = 'HTTPS Sert.'
    colDiff = 'Durum'
    riskHigh = 'Yüksek'
    riskMed = 'Orta'
    riskLow = 'Düşük'
    diffTagNew = '+Yeni'
    diffTagUnk = '!Bilinm.'
    diffTagTrusted = 'Güvenilir'
    tonerOk = 'İyi'
    tonerUnk = 'Bilinmiyor'
    pagesLbl = '{0} sayfa'
    none = 'Yok'
    footerBy = 'NetScan {0} ile oluşturuldu'
    webTitle = 'NetScan Web Arayüzü'
    webSub = 'Yerel etkileşimli ağ tarayıcısı ve sistem yöneticisi paneli'
    webConnected = 'Bağlı (127.0.0.1)'
    webStopped = 'Sunucu durduruldu'
    webStoppedHint = 'Yeniden kullanmak için NetScan.cmd üzerinden Web Arayüzünü tekrar başlatın.'
    webShutdown = 'Sunucuyu Durdur'
    webActions = 'İşlemler'
    webQuickConn = 'Hızlı Bağlantı ve Tanılama'
    webOpenBtn = 'Aç'
    webEditBtn = 'Düzenle'
    webNoScanYet = 'Başlamak için bir adaptör seçin veya hedef girip TARA düğmesine tıklayın.'
}
$RegPath = 'HKCU:\Software\abdullah-erturk\NetScan'
function Get-Setting([string]$Name, $Default) {
    try {
        $v = (Get-ItemProperty -Path $RegPath -Name $Name -ErrorAction Stop).$Name
        if ($null -ne $v) { return $v }
    } catch {}
    return $Default
}
function Set-Setting([string]$Name, $Value) {
    try {
        if (!(Test-Path -LiteralPath $RegPath)) { New-Item -Path $RegPath -Force | Out-Null }
        Set-ItemProperty -Path $RegPath -Name $Name -Value $Value
    } catch {}
}

$defLang = 'en'
$uic = Get-UICulture
foreach ($c in $uic.Name.ToLowerInvariant(), $uic.TwoLetterISOLanguageName.ToLowerInvariant()) {
    if ($Lang.ContainsKey($c)) { $defLang = $c; break }
}
$savedLang = [string](Get-Setting 'Language' $defLang)
if (-not $Lang.ContainsKey($savedLang)) { $savedLang = $defLang }

$DataDir       = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'NetScan'
$HistoryDir    = Join-Path $DataDir 'history'
$InventoryFile = Join-Path $DataDir 'inventory.json'

$App = @{
    Lang        = $savedLang
    Busy        = $false
    Adapters    = @()
    Results     = @()
    Inventory   = @{}
    LastTarget  = ''
    LastNormKey = ''
    DiffAdded   = @()
    DiffRemoved = @()
    DiffHasPrev = $false
    Worker      = $null
    JobStart    = Get-Date
    CloseAfter  = $false
    LogShown    = $false
    SyncingAdp  = $false
    LastState   = 'ready'
    LastElapsed = ''
    WatchOn     = $false
    WatchMin    = 5
    WatchSound  = $true
    WatchNext   = Get-Date
    WebMode     = [bool]($env:NS_ARGS -match '(?i)(^|\s)(--web|-web|/web)(\s|$)')
    AutoTarget  = if ($env:NS_ARGS) { ($env:NS_ARGS -replace '(?i)(^|\s)(--web|-web|/web)(\s|$)', ' ').Trim() } else { '' }
}

function T([string]$Key) {
    $s = $Lang[$App.Lang][$Key]
    if ($null -eq $s) { $s = $Lang.en[$Key] }
    if ($null -eq $s) { $s = $Key }
    if ($args.Count) { return ($s -f $args) }
    return $s
}
#endregion

#region ---------------------------------------------------------------- User interface library (C#)
$UiSource = @'
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace NetScanUI
{
    // colours, fonts and the design-unit scale (everything is laid out in 96 dpi units and multiplied by F)
    public static class Theme
    {
        public static Color Bg = Color.FromArgb(16, 18, 26);
        public static Color CardLine = Color.FromArgb(58, 255, 255, 255);
        public static Color Field = Color.FromArgb(18, 20, 29);
        public static Color FieldLine = Color.FromArgb(64, 70, 92);
        public static Color Text = Color.FromArgb(236, 239, 247);
        public static Color Dim = Color.FromArgb(146, 154, 174);
        public static Color Accent = Color.FromArgb(99, 102, 241);
        public static Color AccentHi = Color.FromArgb(129, 140, 248);
        public static Color Accent2 = Color.FromArgb(56, 189, 248);
        public static Color Danger = Color.FromArgb(248, 113, 113);
        public static Color Warn = Color.FromArgb(251, 191, 36);
        public static Color Ok = Color.FromArgb(74, 222, 128);
        public static Color MenuBack = Color.FromArgb(30, 33, 46);
        public static Color Disabled = Color.FromArgb(100, 106, 124);
        // colours the controls paint themselves
        public static Color SubText, BtnFill, BtnHot, BtnDown, BtnOff, FieldOff, FieldHot, SegOff, SegOffText, ToggleOff,
            CardFill, CardSheenTop, CardSheenBottom, BackTop, BackBottom, GlowA, GlowB, MenuLine, MenuSel, PrimaryEnd,
            GridBg, GridAlt, GridHeader, GridLine, GridSel;
        public static bool Light;

        static Theme() { SetPalette(false); }

        // dark (default) or light colours; controls made afterwards use them, Switch recolours the ones already made
        public static void SetPalette(bool light)
        {
            Light = light;
            if (!light)
            {
                Bg = Color.FromArgb(16, 18, 26); CardLine = Color.FromArgb(58, 255, 255, 255);
                Field = Color.FromArgb(18, 20, 29); FieldLine = Color.FromArgb(64, 70, 92);
                Text = Color.FromArgb(236, 239, 247); Dim = Color.FromArgb(146, 154, 174);
                Accent = Color.FromArgb(99, 102, 241); AccentHi = Color.FromArgb(129, 140, 248); Accent2 = Color.FromArgb(56, 189, 248);
                Danger = Color.FromArgb(248, 113, 113); Warn = Color.FromArgb(251, 191, 36); Ok = Color.FromArgb(74, 222, 128);
                MenuBack = Color.FromArgb(30, 33, 46); Disabled = Color.FromArgb(100, 106, 124);
                SubText = Color.FromArgb(200, 206, 222);
                BtnFill = Color.FromArgb(34, 38, 53); BtnHot = Color.FromArgb(44, 49, 67); BtnDown = Color.FromArgb(52, 57, 76); BtnOff = Color.FromArgb(40, 44, 58);
                FieldOff = Color.FromArgb(28, 31, 42); FieldHot = Color.FromArgb(24, 27, 38);
                SegOff = Color.FromArgb(52, 56, 74); SegOffText = Color.FromArgb(170, 176, 194); ToggleOff = Color.FromArgb(70, 74, 96);
                CardFill = Color.FromArgb(150, 14, 16, 26); CardSheenTop = Color.FromArgb(40, 255, 255, 255); CardSheenBottom = Color.FromArgb(6, 255, 255, 255);
                BackTop = Color.FromArgb(26, 28, 58); BackBottom = Color.FromArgb(11, 13, 22);
                GlowA = Color.FromArgb(80, 99, 102, 241); GlowB = Color.FromArgb(60, 56, 189, 248);
                MenuLine = Color.FromArgb(70, 76, 98); MenuSel = Color.FromArgb(62, 68, 104); PrimaryEnd = Color.FromArgb(79, 140, 245);
                GridBg = Color.FromArgb(18, 20, 30); GridAlt = Color.FromArgb(24, 27, 40);
                GridHeader = Color.FromArgb(28, 32, 48); GridLine = Color.FromArgb(44, 49, 68);
                GridSel = Color.FromArgb(55, 62, 102);
            }
            else
            {
                Bg = Color.FromArgb(241, 243, 248); CardLine = Color.FromArgb(214, 219, 232);
                Field = Color.FromArgb(255, 255, 255); FieldLine = Color.FromArgb(200, 206, 222);
                Text = Color.FromArgb(24, 27, 38); Dim = Color.FromArgb(98, 106, 126);
                Accent = Color.FromArgb(99, 102, 241); AccentHi = Color.FromArgb(79, 70, 229); Accent2 = Color.FromArgb(2, 132, 199);
                Danger = Color.FromArgb(220, 38, 38); Warn = Color.FromArgb(180, 83, 9); Ok = Color.FromArgb(21, 128, 61);
                MenuBack = Color.FromArgb(255, 255, 255); Disabled = Color.FromArgb(160, 166, 182);
                SubText = Color.FromArgb(78, 86, 108);
                BtnFill = Color.FromArgb(255, 255, 255); BtnHot = Color.FromArgb(238, 240, 251); BtnDown = Color.FromArgb(224, 228, 246); BtnOff = Color.FromArgb(232, 234, 240);
                FieldOff = Color.FromArgb(238, 240, 245); FieldHot = Color.FromArgb(246, 247, 253);
                SegOff = Color.FromArgb(214, 218, 230); SegOffText = Color.FromArgb(108, 114, 134); ToggleOff = Color.FromArgb(188, 193, 210);
                CardFill = Color.FromArgb(190, 255, 255, 255); CardSheenTop = Color.FromArgb(70, 255, 255, 255); CardSheenBottom = Color.FromArgb(0, 255, 255, 255);
                BackTop = Color.FromArgb(232, 234, 252); BackBottom = Color.FromArgb(246, 247, 251);
                GlowA = Color.FromArgb(55, 99, 102, 241); GlowB = Color.FromArgb(45, 56, 189, 248);
                MenuLine = Color.FromArgb(210, 214, 226); MenuSel = Color.FromArgb(228, 231, 251); PrimaryEnd = Color.FromArgb(79, 140, 245);
                GridBg = Color.FromArgb(255, 255, 255); GridAlt = Color.FromArgb(246, 248, 253);
                GridHeader = Color.FromArgb(236, 239, 249); GridLine = Color.FromArgb(220, 224, 236);
                GridSel = Color.FromArgb(222, 226, 250);
            }
        }

        private static Color[] Named()
        {
            return new Color[] { Bg, CardLine, Field, FieldLine, Text, Dim, Accent, AccentHi, Accent2, Danger, Warn, Ok, MenuBack, Disabled, FieldOff };
        }

        // changes the palette and recolours the given forms / menus
        public static void Switch(bool light, Control[] roots)
        {
            Color[] before = Named();
            SetPalette(light);
            Color[] after = Named();
            Dictionary<int, Color> map = new Dictionary<int, Color>();
            for (int i = 0; i < before.Length; i++) if (!map.ContainsKey(before[i].ToArgb())) map[before[i].ToArgb()] = after[i];
            foreach (Control c in roots)
            {
                if (c == null) continue;
                Recolor(c, map);
                c.Invalidate(true);
                ToolStrip ts = c as ToolStrip;
                if (ts != null)
                {
                    ts.BackColor = MenuBack;
                    foreach (ToolStripItem it in ts.Items) it.ForeColor = Swap(it.ForeColor, map);
                }
                Form f = c as Form;
                if (f != null && f.IsHandleCreated) Glass.Refresh(f);
            }
        }

        private static Color Swap(Color c, Dictionary<int, Color> map)
        {
            if (c.A == 0) return c;
            Color n;
            return map.TryGetValue(c.ToArgb(), out n) ? n : c;
        }

        private static void Recolor(Control c, Dictionary<int, Color> map)
        {
            ThemedGrid g = c as ThemedGrid;
            if (g != null)
            {
                g.ApplyTheme();
                return;
            }
            c.BackColor = Swap(c.BackColor, map);
            c.ForeColor = Swap(c.ForeColor, map);
            LinkLabel ll = c as LinkLabel;
            if (ll != null) { ll.LinkColor = Swap(ll.LinkColor, map); ll.ActiveLinkColor = Swap(ll.ActiveLinkColor, map); ll.VisitedLinkColor = Swap(ll.VisitedLinkColor, map); }
            if (c is RichTextBox) Glass.Scroll(c);
            foreach (Control k in c.Controls) Recolor(k, map);
        }

        public const float K = 0.92f;
        public static float F = 1f;
        public static float KF = 1f;
        public static Font Body, Small, Bold, Head, Title, Sub, Icon, IconSmall, Mono;

        [DllImport("user32.dll")] private static extern bool SetProcessDPIAware();
        [DllImport("shell32.dll")] private static extern int SetCurrentProcessExplicitAppUserModelID([MarshalAs(UnmanagedType.LPWStr)] string id);

        public static void Init(int designW, int designH)
        {
            try { SetProcessDPIAware(); } catch { }
            try { SetCurrentProcessExplicitAppUserModelID("AbdullahErturk.NetScan"); } catch { }
            float dpi = 1f;
            try { using (Graphics g = Graphics.FromHwnd(IntPtr.Zero)) dpi = g.DpiX / 96f; } catch { }
            F = dpi * K;
            try
            {
                Rectangle wa = Screen.PrimaryScreen.WorkingArea;
                int chrome = SystemInformation.CaptionHeight + SystemInformation.FrameBorderSize.Height * 2 + 24;
                float fitH = (wa.Height - chrome) / (float)designH;
                float fitW = (wa.Width - 24) / (float)designW;
                if (fitH < F) F = fitH;
                if (fitW < F) F = fitW;
            }
            catch { }
            if (F < 0.6f) F = 0.6f;
            KF = F / dpi;
            Body = Make("Segoe UI", 9.5f * KF, FontStyle.Regular);
            Small = Make("Segoe UI", 8.75f * KF, FontStyle.Regular);
            Bold = Make("Segoe UI Semibold", 9.5f * KF, FontStyle.Regular);
            Head = Make("Segoe UI Semibold", 10.5f * KF, FontStyle.Regular);
            Title = Make("Segoe UI Semibold", 16f * KF, FontStyle.Regular);
            Sub = Make("Segoe UI", 10f * KF, FontStyle.Regular);
            Icon = Make("Segoe MDL2 Assets", 11f * KF, FontStyle.Regular);
            IconSmall = Make("Segoe MDL2 Assets", 7.5f * KF, FontStyle.Regular);
            Mono = Make("Consolas", 9f * KF, FontStyle.Regular);
        }

        public static int Px(double v) { return (int)Math.Round(v * F); }
        public static void Place(Control c, int x, int y, int w, int h) { c.SetBounds(Px(x), Px(y), Px(w), Px(h)); }

        private static Font Make(string name, float size, FontStyle st)
        {
            try { return new Font(name, size, st); }
            catch { return new Font(SystemFonts.DefaultFont.FontFamily, size, st); }
        }

        public static GraphicsPath Round(Rectangle r, int radius)
        {
            GraphicsPath p = new GraphicsPath();
            int d = radius * 2;
            if (d > r.Height) d = r.Height;
            if (d > r.Width) d = r.Width;
            if (d < 2) { p.AddRectangle(r); return p; }
            p.AddArc(r.X, r.Y, d, d, 180, 90);
            p.AddArc(r.Right - d, r.Y, d, d, 270, 90);
            p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            p.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
            p.CloseFigure();
            return p;
        }

        public const TextFormatFlags Center = TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix;
        public const TextFormatFlags LeftLine = TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix;
    }

    public static class Backdrop
    {
        public static void Draw(Graphics g, Rectangle r)
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            using (LinearGradientBrush b = new LinearGradientBrush(new Rectangle(r.X, r.Y, Math.Max(2, r.Width), Math.Max(2, r.Height)),
                Theme.BackTop, Theme.BackBottom, 65f))
                g.FillRectangle(b, r);
            Glow(g, new Point(r.Right - Theme.Px(40), r.Y + Theme.Px(30)), Theme.Px(360), Theme.GlowA);
            Glow(g, new Point(r.X + Theme.Px(30), r.Bottom - Theme.Px(20)), Theme.Px(320), Theme.GlowB);
        }

        private static void Glow(Graphics g, Point c, int radius, Color col)
        {
            using (GraphicsPath p = new GraphicsPath())
            {
                p.AddEllipse(c.X - radius, c.Y - radius, radius * 2, radius * 2);
                using (PathGradientBrush b = new PathGradientBrush(p))
                {
                    b.CenterColor = col;
                    b.SurroundColors = new Color[] { Color.FromArgb(0, col) };
                    g.FillPath(b, p);
                }
            }
        }
    }

    // dark title bar (Windows 10 2004+) and the system backdrop on Windows 11 22H2+
    public static class Glass
    {
        [DllImport("dwmapi.dll")] private static extern int DwmSetWindowAttribute(IntPtr h, int attr, ref int v, int size);
        [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)] private static extern int SetWindowTheme(IntPtr h, string app, string id);

        public static void DarkScroll(Control c)
        {
            c.HandleCreated += delegate { Scroll(c); };
            if (c.IsHandleCreated) Scroll(c);
        }
        public static void Scroll(Control c)
        {
            if (!c.IsHandleCreated) return;
            try { SetWindowTheme(c.Handle, Theme.Light ? "Explorer" : "DarkMode_Explorer", null); } catch { }
        }

        public static void Apply(IntPtr h)
        {
            try
            {
                Version v = Environment.OSVersion.Version;
                if (v.Major < 10) return;
                int dark = Theme.Light ? 0 : 1;
                if (DwmSetWindowAttribute(h, 20, ref dark, 4) != 0) DwmSetWindowAttribute(h, 19, ref dark, 4);
                if (v.Build >= 22621) { int t = 3; DwmSetWindowAttribute(h, 38, ref t, 4); }
            }
            catch { }
        }

        [DllImport("user32.dll")] private static extern IntPtr SendMessage(IntPtr h, int msg, IntPtr w, IntPtr l);
        [DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();

        public static void Refresh(Form f)
        {
            Apply(f.Handle);
            try
            {
                bool active = GetForegroundWindow() == f.Handle;
                SendMessage(f.Handle, 0x0086, new IntPtr(active ? 0 : 1), IntPtr.Zero);
                SendMessage(f.Handle, 0x0086, new IntPtr(active ? 1 : 0), IntPtr.Zero);
            }
            catch { }
        }
    }

    // window icon: gradient tile with a crisp network radar glyph
    public static class AppIcon
    {
        [DllImport("user32.dll")] private static extern IntPtr SendMessage(IntPtr h, int msg, IntPtr w, IntPtr l);
        private static IntPtr small = IntPtr.Zero, big = IntPtr.Zero;

        public static void DrawTile(Graphics g, Rectangle r)
        {
            GraphicsState st = g.Save();
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TranslateTransform(r.X, r.Y);
            g.ScaleTransform(r.Width / 28f, r.Height / 28f);
            Rectangle tile = new Rectangle(0, 0, 28, 28);
            using (GraphicsPath p = Theme.Round(tile, 8))
            using (LinearGradientBrush b = new LinearGradientBrush(tile, Theme.Accent, Theme.Accent2, 45f))
                g.FillPath(b, p);
            using (Pen pen = new Pen(Color.FromArgb(220, Color.White), 1.6f))
            {
                g.DrawEllipse(pen, 5f, 5f, 18f, 18f);
                g.DrawArc(pen, 9f, 9f, 10f, 10f, -60f, 240f);
                g.DrawLine(pen, 14f, 14f, 20.4f, 7.6f);
            }
            using (SolidBrush w = new SolidBrush(Color.White))
            {
                g.FillEllipse(w, 12.2f, 12.2f, 3.6f, 3.6f);
                g.FillEllipse(w, 19.2f, 6.4f, 2.8f, 2.8f);
            }
            g.Restore(st);
        }

        private static IntPtr Make(int px)
        {
            using (Bitmap bmp = new Bitmap(px, px, PixelFormat.Format32bppArgb))
            {
                using (Graphics g = Graphics.FromImage(bmp)) { g.Clear(Color.Transparent); DrawTile(g, new Rectangle(0, 0, px, px)); }
                return bmp.GetHicon();
            }
        }

        public static void Apply(Form f)
        {
            try
            {
                if (small == IntPtr.Zero) small = Make(Math.Max(16, SystemInformation.SmallIconSize.Width));
                if (big == IntPtr.Zero) big = Make(Math.Max(32, SystemInformation.IconSize.Width));
                f.Icon = Icon.FromHandle(big);
                SendMessage(f.Handle, 0x80, IntPtr.Zero, small);
                SendMessage(f.Handle, 0x80, new IntPtr(1), big);
            }
            catch { }
        }
    }

    public class DarkColors : ProfessionalColorTable
    {
        public override Color ToolStripDropDownBackground { get { return Theme.MenuBack; } }
        public override Color ImageMarginGradientBegin { get { return Theme.MenuBack; } }
        public override Color ImageMarginGradientMiddle { get { return Theme.MenuBack; } }
        public override Color ImageMarginGradientEnd { get { return Theme.MenuBack; } }
        public override Color MenuBorder { get { return Theme.MenuLine; } }
        public override Color MenuItemBorder { get { return Theme.AccentHi; } }
        public override Color MenuItemSelected { get { return Theme.MenuSel; } }
        public override Color MenuItemSelectedGradientBegin { get { return Theme.MenuSel; } }
        public override Color MenuItemSelectedGradientEnd { get { return Theme.MenuSel; } }
        public override Color CheckBackground { get { return Theme.Accent; } }
        public override Color CheckSelectedBackground { get { return Theme.Accent; } }
        public override Color CheckPressedBackground { get { return Theme.Accent; } }
        public override Color SeparatorDark { get { return Theme.MenuLine; } }
        public override Color SeparatorLight { get { return Theme.MenuBack; } }

        public static ContextMenuStrip NewMenu()
        {
            ContextMenuStrip m = new ContextMenuStrip();
            m.Renderer = new ToolStripProfessionalRenderer(new DarkColors());
            m.BackColor = Theme.MenuBack;
            m.ForeColor = Theme.Text;
            m.Font = Theme.Body;
            m.ShowImageMargin = false;
            m.ShowCheckMargin = true;
            return m;
        }
    }

    // window with the gradient backdrop and (optionally) the icon + title + subtitle header
    public class AppForm : Form
    {
        private string title = "", subtitle = "";
        public bool Header = true;
        public int SubtitleRight = 0;

        public AppForm()
        {
            Font = Theme.Body;
            ForeColor = Theme.Text;
            BackColor = Theme.Bg;
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            AutoScaleMode = AutoScaleMode.None;
            DoubleBuffered = true;
            KeyPreview = true;
            SetStyle(ControlStyles.ResizeRedraw, true);
        }

        public string Title { get { return title; } set { title = value ?? ""; Invalidate(); } }
        public string Subtitle { get { return subtitle; } set { subtitle = value ?? ""; Invalidate(); } }

        public void SetDesignSize(int w, int h) { ClientSize = new Size(Theme.Px(w), Theme.Px(h)); }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            Glass.Apply(Handle);
            AppIcon.Apply(this);
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            AppIcon.Apply(this);
            try { TopMost = true; TopMost = false; Activate(); } catch { }
        }

        protected override void OnPaintBackground(PaintEventArgs e) { Backdrop.Draw(e.Graphics, ClientRectangle); }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            if (!Header) return;
            Graphics g = e.Graphics;
            AppIcon.DrawTile(g, new Rectangle(Theme.Px(22), Theme.Px(22), Theme.Px(32), Theme.Px(32)));
            int right = SubtitleRight > 0 ? Theme.Px(SubtitleRight) : ClientSize.Width - Theme.Px(20);
            int x = Theme.Px(66);
            TextRenderer.DrawText(g, title, Theme.Title, new Rectangle(x, Theme.Px(12), Math.Max(10, right - x), Theme.Px(32)), Theme.Text, Theme.LeftLine);
            TextRenderer.DrawText(g, subtitle, Theme.Sub, new Rectangle(x + Theme.Px(2), Theme.Px(42), Math.Max(10, right - x), Theme.Px(22)), Theme.SubText, Theme.LeftLine);
        }
    }

    // frosted card with an optional title
    public class Card : Panel
    {
        private string title = "";
        public Card()
        {
            SetStyle(ControlStyles.SupportsTransparentBackColor | ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            BackColor = Color.Transparent;
            ForeColor = Theme.Text;
            Font = Theme.Body;
        }
        public string Title { get { return title; } set { title = value ?? ""; Invalidate(); } }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            Rectangle r = new Rectangle(0, 0, Width - 1, Height - 1);
            using (GraphicsPath p = Theme.Round(r, Theme.Px(14)))
            {
                using (SolidBrush b = new SolidBrush(Theme.CardFill)) g.FillPath(b, p);
                using (LinearGradientBrush b = new LinearGradientBrush(new Rectangle(0, 0, Math.Max(2, Width), Math.Max(2, Height)),
                    Theme.CardSheenTop, Theme.CardSheenBottom, 90f))
                    g.FillPath(b, p);
                using (Pen pen = new Pen(Theme.CardLine)) g.DrawPath(pen, p);
            }
            if (title.Length > 0)
            {
                Rectangle pill = new Rectangle(Theme.Px(18), Theme.Px(16), Math.Max(2, Theme.Px(4)), Theme.Px(16));
                using (GraphicsPath p = Theme.Round(pill, Math.Max(1, pill.Width / 2)))
                using (LinearGradientBrush b = new LinearGradientBrush(new Rectangle(pill.X, pill.Y, pill.Width, pill.Height + 1), Theme.Accent2, Theme.Accent, 90f))
                    g.FillPath(b, p);
                TextRenderer.DrawText(g, title, Theme.Head, new Rectangle(Theme.Px(30), Theme.Px(12), Width - Theme.Px(44), Theme.Px(24)), Theme.Text, Theme.LeftLine);
            }
        }
    }

    public class FlatButton : Control
    {
        private bool hot, down, primary, danger;
        public FlatButton()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.Selectable | ControlStyles.SupportsTransparentBackColor, true);
            BackColor = Color.Transparent;
            Font = Theme.Bold;
            Cursor = Cursors.Hand;
            TabStop = true;
        }
        public bool Primary { get { return primary; } set { primary = value; Invalidate(); } }
        public bool DangerStyle { get { return danger; } set { danger = value; Invalidate(); } }

        protected override void OnTextChanged(EventArgs e) { Invalidate(); base.OnTextChanged(e); }
        protected override void OnMouseEnter(EventArgs e) { hot = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { hot = false; down = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnMouseDown(MouseEventArgs e) { if (e.Button == MouseButtons.Left) { down = true; Focus(); Invalidate(); } base.OnMouseDown(e); }
        protected override void OnMouseUp(MouseEventArgs e) { down = false; Invalidate(); base.OnMouseUp(e); }
        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (e.KeyCode == Keys.Space || e.KeyCode == Keys.Enter) { OnClick(EventArgs.Empty); e.Handled = true; }
            base.OnKeyDown(e);
        }
        protected override void OnEnabledChanged(EventArgs e) { Invalidate(); base.OnEnabledChanged(e); }
        protected override void OnGotFocus(EventArgs e) { Invalidate(); base.OnGotFocus(e); }
        protected override void OnLostFocus(EventArgs e) { Invalidate(); base.OnLostFocus(e); }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            Rectangle r = new Rectangle(0, 0, Width - 1, Height - 1);
            Color fill, line, fore;
            if (!Enabled) { fill = Theme.BtnOff; line = fill; fore = Theme.Disabled; }
            else if (danger) { fill = down ? Color.FromArgb(185, 28, 28) : (hot ? Color.FromArgb(239, 68, 68) : Color.FromArgb(220, 38, 38)); line = Theme.Danger; fore = Color.White; }
            else if (primary) { fill = down ? Theme.Accent : (hot ? Theme.AccentHi : Theme.Accent); line = Theme.AccentHi; fore = Color.White; }
            else
            {
                fill = down ? Theme.BtnDown : (hot ? Theme.BtnHot : Theme.BtnFill);
                line = Theme.CardLine; fore = Theme.Text;
            }
            using (GraphicsPath p = Theme.Round(r, Theme.Px(9)))
            {
                if (primary && !danger && Enabled)
                {
                    using (LinearGradientBrush b = new LinearGradientBrush(new Rectangle(0, 0, Math.Max(2, Width), Math.Max(2, Height)),
                        down ? Theme.Accent : (hot ? Theme.AccentHi : Theme.Accent), Theme.PrimaryEnd, 0f))
                        g.FillPath(b, p);
                }
                else using (SolidBrush b = new SolidBrush(fill)) g.FillPath(b, p);
                using (Pen pen = new Pen(Focused ? Theme.Accent2 : line)) g.DrawPath(pen, p);
            }
            TextRenderer.DrawText(g, Text, Font, new Rectangle(0, 0, Width, Height), fore, Theme.Center);
        }
    }

    // text box inside a rounded frame with optional cue/placeholder
    public class Field : Control
    {
        public TextBox Box;
        private bool focus;
        private string placeholder = "";
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr SendMessage(IntPtr h, int msg, IntPtr w, string l);

        public Field()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.SupportsTransparentBackColor, true);
            BackColor = Color.Transparent;
            Box = new TextBox();
            Box.BorderStyle = BorderStyle.None;
            Box.BackColor = Theme.Field;
            Box.ForeColor = Theme.Text;
            Box.Font = Theme.Body;
            Box.GotFocus += delegate { focus = true; Invalidate(); };
            Box.LostFocus += delegate { focus = false; Invalidate(); };
            Box.HandleCreated += delegate { ApplyCue(); };
            Controls.Add(Box);
        }
        public override string Text { get { return Box.Text; } set { Box.Text = value; } }
        public string Placeholder { get { return placeholder; } set { placeholder = value ?? ""; ApplyCue(); } }
        public bool ReadOnly { get { return Box.ReadOnly; } set { Box.ReadOnly = value; Box.BackColor = Theme.Field; Box.ForeColor = Theme.Text; } }
        public int MaxLength { get { return Box.MaxLength; } set { Box.MaxLength = value; } }

        private void ApplyCue()
        {
            if (Box.IsHandleCreated && !string.IsNullOrEmpty(placeholder))
                try { SendMessage(Box.Handle, 0x1501, new IntPtr(1), placeholder); } catch { }
        }

        protected override void OnLayout(LayoutEventArgs e)
        {
            int h = Box.PreferredHeight;
            Box.SetBounds(Theme.Px(12), (Height - h) / 2, Math.Max(10, Width - Theme.Px(24)), h);
            base.OnLayout(e);
        }
        protected override void OnEnabledChanged(EventArgs e)
        {
            Box.Enabled = Enabled;
            Box.BackColor = Enabled ? Theme.Field : Theme.FieldOff;
            Invalidate(); base.OnEnabledChanged(e);
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            Rectangle r = new Rectangle(0, 0, Width - 1, Height - 1);
            using (GraphicsPath p = Theme.Round(r, Theme.Px(8)))
            {
                using (SolidBrush b = new SolidBrush(Enabled ? Theme.Field : Theme.FieldOff)) e.Graphics.FillPath(b, p);
                using (Pen pen = new Pen(focus ? Theme.AccentHi : Theme.FieldLine, focus ? 1.6f : 1f)) e.Graphics.DrawPath(pen, p);
            }
        }
    }

    // pill shaped "one of a few" choice
    public class Segmented : Control
    {
        private string[] opts = new string[0];
        private int sel;
        public event EventHandler Changed;

        public Segmented()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.SupportsTransparentBackColor | ControlStyles.Selectable, true);
            BackColor = Color.Transparent;
            Font = Theme.Body;
            Cursor = Cursors.Hand;
            TabStop = true;
        }

        public void SetOptions(string[] options) { opts = options ?? new string[0]; if (sel >= opts.Length) sel = 0; Invalidate(); }
        public int SelectedIndex { get { return sel; } set { sel = Math.Max(0, Math.Min(value, Math.Max(0, opts.Length - 1))); Invalidate(); } }

        private void Pick(int i)
        {
            if (i == sel) return;
            sel = i; Invalidate();
            if (Changed != null) Changed(this, EventArgs.Empty);
        }
        protected override void OnMouseDown(MouseEventArgs e)
        {
            if (!Enabled || opts.Length == 0) return;
            int i = e.X * opts.Length / Math.Max(1, Width);
            Focus();
            if (i >= 0 && i < opts.Length) Pick(i);
            base.OnMouseDown(e);
        }
        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (e.KeyCode == Keys.Right && sel < opts.Length - 1) { Pick(sel + 1); e.Handled = true; }
            if (e.KeyCode == Keys.Left && sel > 0) { Pick(sel - 1); e.Handled = true; }
            base.OnKeyDown(e);
        }
        protected override bool IsInputKey(Keys k) { return k == Keys.Left || k == Keys.Right || base.IsInputKey(k); }
        protected override void OnEnabledChanged(EventArgs e) { Invalidate(); base.OnEnabledChanged(e); }
        protected override void OnGotFocus(EventArgs e) { Invalidate(); base.OnGotFocus(e); }
        protected override void OnLostFocus(EventArgs e) { Invalidate(); base.OnLostFocus(e); }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            Rectangle r = new Rectangle(0, 0, Width - 1, Height - 1);
            using (GraphicsPath p = Theme.Round(r, r.Height / 2))
            {
                using (SolidBrush b = new SolidBrush(Theme.Field)) g.FillPath(b, p);
                using (Pen pen = new Pen(Focused ? Theme.Accent2 : Theme.FieldLine)) g.DrawPath(pen, p);
            }
            if (opts.Length == 0) return;
            int w = Width / opts.Length;
            for (int i = 0; i < opts.Length; i++)
            {
                Rectangle cell = new Rectangle(i * w + Theme.Px(3), Theme.Px(3), w - Theme.Px(6), Height - Theme.Px(7));
                if (i == sel)
                {
                    using (GraphicsPath p = Theme.Round(cell, cell.Height / 2))
                    {
                        if (Enabled)
                        {
                            using (LinearGradientBrush b = new LinearGradientBrush(new Rectangle(cell.X, cell.Y, Math.Max(2, cell.Width), Math.Max(2, cell.Height)), Theme.Accent, Theme.AccentHi, 0f))
                                g.FillPath(b, p);
                        }
                        else using (SolidBrush b = new SolidBrush(Theme.SegOff)) g.FillPath(b, p);
                    }
                }
                Color fore = !Enabled ? (i == sel ? Theme.SegOffText : Theme.Disabled) : (i == sel ? Color.White : Theme.Dim);
                TextRenderer.DrawText(g, opts[i], Font, cell, fore, Theme.Center);
            }
        }
    }

    // a drop-down list that looks like a field
    public class DropField : Control
    {
        private List<string> items = new List<string>();
        private int sel = -1;
        private bool hot, focus;
        public string Placeholder = "";
        public event EventHandler Changed;

        public DropField()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.SupportsTransparentBackColor | ControlStyles.Selectable, true);
            BackColor = Color.Transparent;
            Font = Theme.Body;
            Cursor = Cursors.Hand;
            TabStop = true;
        }

        public int Count { get { return items.Count; } }
        public int SelectedIndex { get { return sel; } set { sel = (value >= 0 && value < items.Count) ? value : -1; Invalidate(); } }
        public string SelectedText { get { return (sel >= 0 && sel < items.Count) ? items[sel] : ""; } }

        public void SetItems(string[] arr, int select)
        {
            items = new List<string>(arr ?? new string[0]);
            sel = items.Count == 0 ? -1 : Math.Max(0, Math.Min(select, items.Count - 1));
            Invalidate();
        }

        private void Pick(int i)
        {
            if (i == sel) return;
            sel = i; Invalidate();
            if (Changed != null) Changed(this, EventArgs.Empty);
        }

        private void ShowMenu()
        {
            if (items.Count == 0) return;
            ContextMenuStrip m = DarkColors.NewMenu();
            m.Font = Font;
            for (int i = 0; i < items.Count; i++)
            {
                ToolStripMenuItem it = new ToolStripMenuItem(items[i]);
                it.ForeColor = Theme.Text;
                it.Checked = i == sel;
                int idx = i;
                it.Click += delegate { Pick(idx); };
                m.Items.Add(it);
            }
            m.MinimumSize = new Size(Width, 0);
            m.Closed += delegate { try { BeginInvoke(new MethodInvoker(m.Dispose)); } catch { } };
            m.Show(this, new Point(0, Height + Theme.Px(2)));
        }

        protected override void OnMouseDown(MouseEventArgs e) { if (Enabled && e.Button == MouseButtons.Left) { Focus(); ShowMenu(); } base.OnMouseDown(e); }
        protected override void OnMouseEnter(EventArgs e) { hot = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { hot = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnGotFocus(EventArgs e) { focus = true; Invalidate(); base.OnGotFocus(e); }
        protected override void OnLostFocus(EventArgs e) { focus = false; Invalidate(); base.OnLostFocus(e); }
        protected override void OnEnabledChanged(EventArgs e) { Invalidate(); base.OnEnabledChanged(e); }
        protected override bool IsInputKey(Keys k) { return k == Keys.Up || k == Keys.Down || base.IsInputKey(k); }
        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (e.KeyCode == Keys.Down && sel < items.Count - 1) { Pick(sel + 1); e.Handled = true; }
            else if (e.KeyCode == Keys.Up && sel > 0) { Pick(sel - 1); e.Handled = true; }
            else if (e.KeyCode == Keys.Space || e.KeyCode == Keys.F4 || e.KeyCode == Keys.Enter) { ShowMenu(); e.Handled = true; }
            base.OnKeyDown(e);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            Rectangle r = new Rectangle(0, 0, Width - 1, Height - 1);
            using (GraphicsPath p = Theme.Round(r, Theme.Px(8)))
            {
                Color fill = !Enabled ? Theme.FieldOff : (hot ? Theme.FieldHot : Theme.Field);
                using (SolidBrush b = new SolidBrush(fill)) g.FillPath(b, p);
                using (Pen pen = new Pen(focus ? Theme.AccentHi : Theme.FieldLine, focus ? 1.6f : 1f)) g.DrawPath(pen, p);
            }
            string txt = sel >= 0 ? items[sel] : Placeholder;
            Color fore = !Enabled ? Theme.Disabled : (sel >= 0 ? Theme.Text : Theme.Dim);
            TextRenderer.DrawText(g, txt, Font, new Rectangle(Theme.Px(12), 0, Width - Theme.Px(40), Height), fore, Theme.LeftLine);
            TextRenderer.DrawText(g, "\uE70D", Theme.IconSmall, new Rectangle(Width - Theme.Px(30), 0, Theme.Px(22), Height), Enabled ? Theme.Dim : Theme.Disabled, Theme.Center);
        }
    }

    // on/off switch with a caption
    public class Toggle : Control
    {
        private bool on, hot;
        public event EventHandler CheckedChanged;

        public Toggle()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.SupportsTransparentBackColor | ControlStyles.Selectable, true);
            BackColor = Color.Transparent;
            Font = Theme.Body;
            Cursor = Cursors.Hand;
            TabStop = true;
        }

        public bool Checked
        {
            get { return on; }
            set { if (on == value) return; on = value; Invalidate(); if (CheckedChanged != null) CheckedChanged(this, EventArgs.Empty); }
        }

        protected override void OnClick(EventArgs e) { if (Enabled) { Focus(); Checked = !Checked; } base.OnClick(e); }
        protected override void OnKeyDown(KeyEventArgs e) { if (e.KeyCode == Keys.Space && Enabled) { Checked = !Checked; e.Handled = true; } base.OnKeyDown(e); }
        protected override void OnTextChanged(EventArgs e) { Invalidate(); base.OnTextChanged(e); }
        protected override void OnMouseEnter(EventArgs e) { hot = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { hot = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnEnabledChanged(EventArgs e) { Invalidate(); base.OnEnabledChanged(e); }
        protected override void OnGotFocus(EventArgs e) { Invalidate(); base.OnGotFocus(e); }
        protected override void OnLostFocus(EventArgs e) { Invalidate(); base.OnLostFocus(e); }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            int tw = Theme.Px(34), th = Theme.Px(18);
            Rectangle track = new Rectangle(0, (Height - th) / 2, tw, th);
            using (GraphicsPath p = Theme.Round(track, th / 2))
            {
                if (on && Enabled)
                {
                    using (LinearGradientBrush b = new LinearGradientBrush(new Rectangle(track.X, track.Y, Math.Max(2, track.Width), Math.Max(2, track.Height)), Theme.Accent, Theme.AccentHi, 0f))
                        g.FillPath(b, p);
                }
                else using (SolidBrush b = new SolidBrush(on ? Theme.ToggleOff : Theme.Field)) g.FillPath(b, p);
                using (Pen pen = new Pen(Focused ? Theme.Accent2 : (on ? Theme.AccentHi : (hot ? Theme.AccentHi : Theme.FieldLine)))) g.DrawPath(pen, p);
            }
            int k = th - Theme.Px(6);
            int kx = on ? track.Right - k - Theme.Px(3) : track.X + Theme.Px(3);
            using (SolidBrush b = new SolidBrush(!Enabled ? Theme.Disabled : (on ? Color.White : Theme.Dim)))
                g.FillEllipse(b, kx, track.Y + Theme.Px(3), k, k);
            TextRenderer.DrawText(g, Text, Font, new Rectangle(tw + Theme.Px(10), 0, Width - tw - Theme.Px(10), Height),
                Enabled ? Theme.Text : Theme.Disabled, Theme.LeftLine);
        }
    }

    // progress bar: gradient fill, indeterminate (marquee) mode, error colour
    public class GlowBar : Control
    {
        private double val;
        private bool marquee, error;
        private int offset;
        private System.Windows.Forms.Timer timer;

        public GlowBar()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.SupportsTransparentBackColor, true);
            BackColor = Color.Transparent;
            timer = new System.Windows.Forms.Timer();
            timer.Interval = 30;
            timer.Tick += delegate { offset += Math.Max(2, Width / 90); Invalidate(); };
        }

        public double Value { get { return val; } set { val = Math.Max(0, Math.Min(100, value)); Invalidate(); } }
        public bool Error { get { return error; } set { error = value; Invalidate(); } }
        public bool Marquee
        {
            get { return marquee; }
            set { if (marquee == value) return; marquee = value; if (value) timer.Start(); else timer.Stop(); Invalidate(); }
        }

        protected override void Dispose(bool disposing) { if (disposing && timer != null) { timer.Stop(); timer.Dispose(); timer = null; } base.Dispose(disposing); }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            Rectangle r = new Rectangle(0, 0, Width - 1, Height - 1);
            using (GraphicsPath p = Theme.Round(r, r.Height / 2))
                using (SolidBrush b = new SolidBrush(Theme.Field)) g.FillPath(b, p);
            Color c1 = error ? Theme.Danger : Theme.Accent, c2 = error ? Color.FromArgb(251, 146, 60) : Theme.Accent2;
            Rectangle f;
            if (marquee)
            {
                int w = Math.Max(r.Height, Width / 4);
                int x = (offset % (Width + w)) - w;
                f = new Rectangle(x, 0, w, r.Height);
            }
            else
            {
                int w = (int)((Width - 1) * val / 100.0);
                if (w > 0 && w < r.Height) w = r.Height;
                if (w <= 0) return;
                f = new Rectangle(0, 0, w, r.Height);
            }
            g.SetClip(r);
            using (GraphicsPath p = Theme.Round(f, f.Height / 2))
            using (LinearGradientBrush b = new LinearGradientBrush(new Rectangle(0, 0, Math.Max(2, Width), Math.Max(2, Height)), c1, c2, 0f))
                g.FillPath(b, p);
            g.ResetClip();
        }
    }

    // themed DataGridView for discovered network hosts
    public class ThemedGrid : DataGridView
    {
        public ThemedGrid()
        {
            DoubleBuffered = true;
            BorderStyle = BorderStyle.None;
            CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal;
            ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.Single;
            EnableHeadersVisualStyles = false;
            RowHeadersVisible = false;
            AllowUserToAddRows = false;
            AllowUserToDeleteRows = false;
            AllowUserToResizeRows = false;
            ReadOnly = true;
            SelectionMode = DataGridViewSelectionMode.FullRowSelect;
            MultiSelect = false;
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None;
            ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing;
            ColumnHeadersHeight = Theme.Px(30);
            RowTemplate.Height = Theme.Px(27);
            ApplyTheme();
            Glass.DarkScroll(this);
        }

        public void ApplyTheme()
        {
            BackgroundColor = Theme.GridBg;
            GridColor = Theme.GridLine;
            DefaultCellStyle.BackColor = Theme.GridBg;
            DefaultCellStyle.ForeColor = Theme.Text;
            DefaultCellStyle.SelectionBackColor = Theme.GridSel;
            DefaultCellStyle.SelectionForeColor = Theme.Text;
            DefaultCellStyle.Font = Theme.Small;
            DefaultCellStyle.Padding = new Padding(Theme.Px(4), 0, Theme.Px(4), 0);
            AlternatingRowsDefaultCellStyle.BackColor = Theme.GridAlt;
            AlternatingRowsDefaultCellStyle.ForeColor = Theme.Text;
            AlternatingRowsDefaultCellStyle.SelectionBackColor = Theme.GridSel;
            AlternatingRowsDefaultCellStyle.SelectionForeColor = Theme.Text;
            ColumnHeadersDefaultCellStyle.BackColor = Theme.GridHeader;
            ColumnHeadersDefaultCellStyle.ForeColor = Theme.Dim;
            ColumnHeadersDefaultCellStyle.SelectionBackColor = Theme.GridHeader;
            ColumnHeadersDefaultCellStyle.SelectionForeColor = Theme.Text;
            ColumnHeadersDefaultCellStyle.Font = Theme.Bold;
            ColumnHeadersDefaultCellStyle.Padding = new Padding(Theme.Px(4), 0, Theme.Px(4), 0);
            Glass.Scroll(this);
            Invalidate(true);
        }

        protected override void OnCellFormatting(DataGridViewCellFormattingEventArgs e)
        {
            base.OnCellFormatting(e);
            if (e.RowIndex < 0 || e.ColumnIndex < 0) return;
            string colName = Columns[e.ColumnIndex].Name;
            if (colName == "Risk")
            {
                string tag = Convert.ToString(Rows[e.RowIndex].Cells[e.ColumnIndex].Tag ?? e.Value);
                if (tag == "High") { e.CellStyle.ForeColor = Theme.Danger; e.CellStyle.SelectionForeColor = Theme.Danger; e.CellStyle.Font = Theme.Bold; }
                else if (tag == "Medium") { e.CellStyle.ForeColor = Theme.Warn; e.CellStyle.SelectionForeColor = Theme.Warn; e.CellStyle.Font = Theme.Bold; }
                else if (tag == "Low") { e.CellStyle.ForeColor = Theme.Ok; e.CellStyle.SelectionForeColor = Theme.Ok; }
            }
            else if (colName == "Diff")
            {
                string v = Convert.ToString(e.Value ?? "");
                if (v.StartsWith("+")) { e.CellStyle.ForeColor = Theme.Accent2; e.CellStyle.SelectionForeColor = Theme.Accent2; e.CellStyle.Font = Theme.Bold; }
            }
        }
    }

    // round badge with a symbol for the message dialog
    public class Badge : Control
    {
        public int Kind;
        public Badge()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.SupportsTransparentBackColor, true);
            BackColor = Color.Transparent;
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            Color c = Kind == 2 ? Theme.Danger : (Kind == 1 ? Theme.Warn : (Kind == 3 ? Theme.AccentHi : Theme.Accent2));
            string glyph = Kind == 2 ? "\uE711" : (Kind == 1 ? "\uE7BA" : (Kind == 3 ? "\uE9CE" : "\uE946"));
            Rectangle r = new Rectangle(0, 0, Width - 1, Height - 1);
            using (SolidBrush b = new SolidBrush(Color.FromArgb(48, c))) g.FillEllipse(b, r);
            using (Pen p = new Pen(c, 1.5f)) g.DrawEllipse(p, r);
            TextRenderer.DrawText(g, glyph, Theme.Icon, r, c, Theme.Center);
        }
    }

    public static class Dialogs
    {
        public static int Msg(IWin32Window owner, string title, string text, string[] buttons, int primary, int kind, int cancelIndex)
        {
            AppForm d = new AppForm();
            d.Header = false;
            d.Text = title;
            d.ShowInTaskbar = owner == null;
            d.MinimizeBox = false;
            d.StartPosition = owner == null ? FormStartPosition.CenterScreen : FormStartPosition.CenterParent;
            int W = 500;
            Size sz = TextRenderer.MeasureText(text, Theme.Body, new Size(Theme.Px(W - 104), 4000), TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix);
            int th = Math.Max(Theme.Px(44), sz.Height + Theme.Px(6));
            Badge bd = new Badge(); bd.Kind = kind;
            bd.SetBounds(Theme.Px(24), Theme.Px(24), Theme.Px(40), Theme.Px(40));
            d.Controls.Add(bd);
            Label l = new Label();
            l.UseMnemonic = false;
            l.BackColor = Color.Transparent; l.ForeColor = Theme.Text; l.Font = Theme.Body;
            l.Text = text;
            l.SetBounds(Theme.Px(80), Theme.Px(24), Theme.Px(W - 104), th);
            d.Controls.Add(l);
            int by = Theme.Px(24) + Math.Max(th, Theme.Px(40)) + Theme.Px(24);
            int result = cancelIndex;
            int bw = Theme.Px(128), gap = Theme.Px(8);
            int x = Theme.Px(W - 24);
            FlatButton first = null;
            for (int i = buttons.Length - 1; i >= 0; i--)
            {
                FlatButton b = new FlatButton();
                b.Text = buttons[i];
                b.Primary = i == primary;
                x -= bw;
                b.SetBounds(x, by, bw, Theme.Px(38));
                x -= gap;
                int idx = i;
                b.Click += delegate { result = idx; d.Close(); };
                d.Controls.Add(b);
                if (i == primary) first = b;
            }
            d.ClientSize = new Size(Theme.Px(W), by + Theme.Px(38) + Theme.Px(20));
            d.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.KeyCode == Keys.Escape) { result = cancelIndex; d.Close(); }
            };
            d.Shown += delegate { if (first != null) first.Focus(); };
            d.ShowDialog(owner);
            d.Dispose();
            return result;
        }
    }

    // visual toner / supply bar for the Device Details dialog
    public class TonerBar : Control
    {
        public string LabelText = "";
        public string ValueText = "";
        public int Percent = -1;       // 0..100, -3 = OK, -2 = unknown
        public string ColorKey = "other";
        public int SupplyType = 0;     // RFC 3805 type (4 = wasteToner)

        public TonerBar()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.SupportsTransparentBackColor, true);
            BackColor = Color.Transparent;
        }

        private Color BarColor()
        {
            switch (ColorKey)
            {
                case "black":   return Theme.Light ? Color.FromArgb(45, 50, 65) : Color.FromArgb(148, 163, 184);
                case "cyan":    return Color.FromArgb(6, 182, 212);
                case "magenta": return Color.FromArgb(236, 72, 153);
                case "yellow":  return Color.FromArgb(234, 179, 8);
                default:        return Theme.Accent;
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            int labelW = Theme.Px(190);
            int valW = Theme.Px(68);
            int barX = labelW + Theme.Px(8);
            int barW = Math.Max(Theme.Px(40), Width - barX - valW - Theme.Px(8));
            int barH = Theme.Px(10);
            int barY = (Height - barH) / 2;

            TextRenderer.DrawText(g, LabelText, Theme.Small, new Rectangle(0, 0, labelW, Height), Theme.Text, Theme.LeftLine);

            bool low = Percent >= 0 && Percent <= 15 && SupplyType != 4;
            Rectangle track = new Rectangle(barX, barY, barW, barH);
            using (GraphicsPath tp = Theme.Round(track, barH / 2))
            {
                using (SolidBrush tb = new SolidBrush(Theme.Field)) g.FillPath(tb, tp);
                using (Pen pen = new Pen(low ? Theme.Danger : Theme.FieldLine, low ? 1.3f : 1f)) g.DrawPath(pen, tp);
            }

            if (Percent > 0)
            {
                int fw = Math.Max(barH, (int)Math.Round(barW * Math.Min(100, Percent) / 100.0));
                Rectangle fill = new Rectangle(barX, barY, Math.Min(barW, fw), barH);
                using (GraphicsPath fp = Theme.Round(fill, barH / 2))
                using (SolidBrush fb = new SolidBrush(BarColor()))
                    g.FillPath(fb, fp);
            }
            else if (Percent == -3)
            {
                Rectangle fill = new Rectangle(barX, barY, barW, barH);
                using (GraphicsPath fp = Theme.Round(fill, barH / 2))
                using (SolidBrush fb = new SolidBrush(Color.FromArgb(140, Theme.Ok)))
                    g.FillPath(fb, fp);
            }

            Color vCol = low ? Theme.Danger : (Percent == -3 ? Theme.Ok : Theme.Dim);
            TextRenderer.DrawText(g, ValueText, Theme.Bold, new Rectangle(Width - valW, 0, valW, Height), vCol,
                TextFormatFlags.Right | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix);
        }
    }

    public class PrinterSupply
    {
        public string Name;
        public string ColorKey;   // black, cyan, magenta, yellow, other
        public string ShortCode;  // K, C, M, Y, or empty
        public int Percent;       // 0..100, -3 = OK (some remaining), -2 = unknown
        public int Level;
        public int MaxCapacity;
        public int SupplyType;
    }

    public class SnmpResult
    {
        public bool IsOpen;
        public string SysDescr = "";
        public bool IsPrinterMib;
        public long PageCount = -1;
        public List<PrinterSupply> Supplies = new List<PrinterSupply>();
        public string Summary = "";
        public bool HasLowToner;
    }

    // Lightweight pure-.NET SNMPv1/v2c BER client for sysDescr + RFC 3805 Printer-MIB (toner & page counter)
    public static class SnmpProbe
    {
        private static int reqSeq = 1000;

        private static byte[] EncodeLength(int len)
        {
            if (len < 128) return new byte[] { (byte)len };
            if (len < 256) return new byte[] { 0x81, (byte)len };
            return new byte[] { 0x82, (byte)(len >> 8), (byte)(len & 0xFF) };
        }

        private static byte[] WrapTlv(byte tag, byte[] content)
        {
            byte[] lb = EncodeLength(content.Length);
            byte[] res = new byte[1 + lb.Length + content.Length];
            res[0] = tag;
            Buffer.BlockCopy(lb, 0, res, 1, lb.Length);
            Buffer.BlockCopy(content, 0, res, 1 + lb.Length, content.Length);
            return res;
        }

        private static byte[] Concat(params byte[][] parts)
        {
            int total = 0;
            foreach (byte[] p in parts) total += p.Length;
            byte[] res = new byte[total];
            int pos = 0;
            foreach (byte[] p in parts) { Buffer.BlockCopy(p, 0, res, pos, p.Length); pos += p.Length; }
            return res;
        }

        private static byte[] EncodeInt(int val)
        {
            List<byte> b = new List<byte>();
            if (val == 0) b.Add(0);
            else
            {
                int v = val;
                while (v > 0) { b.Insert(0, (byte)(v & 0xFF)); v >>= 8; }
                if ((b[0] & 0x80) != 0) b.Insert(0, 0);
            }
            return WrapTlv(0x02, b.ToArray());
        }

        private static byte[] EncodeOid(string oid)
        {
            string[] segs = oid.Trim('.').Split('.');
            List<byte> b = new List<byte>();
            int a = int.Parse(segs[0]), c = int.Parse(segs[1]);
            b.Add((byte)(a * 40 + c));
            for (int i = 2; i < segs.Length; i++)
            {
                uint v = uint.Parse(segs[i]);
                if (v < 128) b.Add((byte)v);
                else
                {
                    List<byte> tmp = new List<byte>();
                    tmp.Add((byte)(v & 0x7F));
                    v >>= 7;
                    while (v > 0) { tmp.Insert(0, (byte)((v & 0x7F) | 0x80)); v >>= 7; }
                    b.AddRange(tmp);
                }
            }
            return WrapTlv(0x06, b.ToArray());
        }

        public static byte[] BuildRequest(byte pduTag, int version, string community, int reqId, string oid)
        {
            byte[] vb = WrapTlv(0x30, Concat(EncodeOid(oid), new byte[] { 0x05, 0x00 }));
            byte[] vbl = WrapTlv(0x30, vb);
            byte[] pdu = WrapTlv(pduTag, Concat(EncodeInt(reqId), EncodeInt(0), EncodeInt(0), vbl));
            byte[] comm = WrapTlv(0x04, Encoding.ASCII.GetBytes(string.IsNullOrEmpty(community) ? "public" : community));
            return WrapTlv(0x30, Concat(EncodeInt(version), comm, pdu));
        }

        private static bool ReadTlv(byte[] data, ref int pos, out byte tag, out int start, out int len)
        {
            tag = 0; start = 0; len = 0;
            if (pos >= data.Length) return false;
            tag = data[pos++];
            if (pos >= data.Length) return false;
            int first = data[pos++];
            if ((first & 0x80) == 0) len = first;
            else
            {
                int n = first & 0x7F;
                if (n == 0 || n > 4 || pos + n > data.Length) return false;
                for (int i = 0; i < n; i++) len = (len << 8) | data[pos++];
            }
            if (len < 0 || pos + len > data.Length) return false;
            start = pos;
            pos += len;
            return true;
        }

        private static string DecodeOid(byte[] data, int start, int len)
        {
            if (len <= 0) return "";
            StringBuilder sb = new StringBuilder();
            int first = data[start];
            sb.Append(first / 40).Append('.').Append(first % 40);
            uint val = 0;
            for (int i = 1; i < len; i++)
            {
                byte b = data[start + i];
                val = (val << 7) | (uint)(b & 0x7F);
                if ((b & 0x80) == 0) { sb.Append('.').Append(val); val = 0; }
            }
            return sb.ToString();
        }

        private static long DecodeInt(byte[] data, int start, int len, bool signed)
        {
            if (len <= 0) return 0;
            long v = (signed && (data[start] & 0x80) != 0) ? -1L : 0L;
            for (int i = 0; i < len; i++) v = (v << 8) | data[start + i];
            return v;
        }

        private static string CleanString(byte[] data, int start, int len)
        {
            if (len <= 0) return "";
            // Trim trailing NUL bytes often returned by HP/Canon/Brother printers
            while (len > 0 && data[start + len - 1] == 0) len--;
            if (len <= 0) return "";
            string s = Encoding.UTF8.GetString(data, start, len);
            StringBuilder sb = new StringBuilder(s.Length);
            bool prevSp = false;
            foreach (char ch in s)
            {
                if (ch < 32 || ch == 127)
                {
                    if (!prevSp) { sb.Append(' '); prevSp = true; }
                }
                else { sb.Append(ch); prevSp = (ch == ' '); }
            }
            return sb.ToString().Trim();
        }

        private class VarBind { public string Oid; public byte Tag; public string StrVal; public long IntVal; }

        public static bool TryParseFirstVarBind(byte[] resp, out string oid, out byte vTag, out string strVal, out long intVal)
        {
            int rid;
            return TryParseFirstVarBind(resp, out rid, out oid, out vTag, out strVal, out intVal);
        }

        public static bool TryParseFirstVarBind(byte[] resp, out int respReqId, out string oid, out byte vTag, out string strVal, out long intVal)
        {
            respReqId = -1; oid = ""; vTag = 0; strVal = ""; intVal = 0;
            int p = 0; byte tag; int s, l;
            if (!ReadTlv(resp, ref p, out tag, out s, out l) || tag != 0x30) return false;
            int mp = s;
            // version, community, PDU
            if (!ReadTlv(resp, ref mp, out tag, out s, out l)) return false;
            if (!ReadTlv(resp, ref mp, out tag, out s, out l)) return false;
            if (!ReadTlv(resp, ref mp, out tag, out s, out l) || tag != 0xA2) return false;
            int pp = s;
            // reqId, errorStatus, errorIndex, varBindList
            if (!ReadTlv(resp, ref pp, out tag, out s, out l) || tag != 0x02) return false;
            respReqId = (int)DecodeInt(resp, s, l, true);
            if (!ReadTlv(resp, ref pp, out tag, out s, out l)) return false;
            long errStatus = DecodeInt(resp, s, l, true);
            if (errStatus != 0) return false;
            if (!ReadTlv(resp, ref pp, out tag, out s, out l)) return false;
            if (!ReadTlv(resp, ref pp, out tag, out s, out l) || tag != 0x30) return false;
            int vp = s;
            if (!ReadTlv(resp, ref vp, out tag, out s, out l) || tag != 0x30) return false;
            int bp = s;
            if (!ReadTlv(resp, ref bp, out tag, out s, out l) || tag != 0x06) return false;
            oid = DecodeOid(resp, s, l);
            if (!ReadTlv(resp, ref bp, out vTag, out s, out l)) return false;
            // SNMPv2 exception tags (noSuchObject=0x80, noSuchInstance=0x81, endOfMibView=0x82)
            if (vTag == 0x80 || vTag == 0x81 || vTag == 0x82) return false;
            if (vTag == 0x02) intVal = DecodeInt(resp, s, l, true);
            else if (vTag == 0x41 || vTag == 0x42 || vTag == 0x43 || vTag == 0x46) intVal = DecodeInt(resp, s, l, false);
            else if (vTag == 0x04) strVal = CleanString(resp, s, l);
            return true;
        }

        private static VarBind Exchange(UdpClient udp, byte pduTag, int version, string community, string oid, int timeoutMs)
        {
            int id = System.Threading.Interlocked.Increment(ref reqSeq) & 0x7FFFFFFF;
            byte[] req = BuildRequest(pduTag, version, community, id, oid);
            udp.Send(req, req.Length);
            DateTime deadline = DateTime.UtcNow.AddMilliseconds(Math.Max(150, timeoutMs));
            while (DateTime.UtcNow < deadline)
            {
                int rem = (int)(deadline - DateTime.UtcNow).TotalMilliseconds;
                if (rem <= 0) break;
                udp.Client.ReceiveTimeout = Math.Max(40, rem);
                IPEndPoint ep = new IPEndPoint(IPAddress.Any, 0);
                byte[] resp = udp.Receive(ref ep);
                if (resp == null || resp.Length < 10) continue;
                int rid; string roid, sv; byte vt; long iv;
                bool ok = TryParseFirstVarBind(resp, out rid, out roid, out vt, out sv, out iv);
                if (rid != id) continue; // discard delayed/mismatched packet
                if (!ok) return null;    // matching reqId with SNMP error / endOfMibView: stop immediately
                return new VarBind { Oid = roid, Tag = vt, StrVal = sv, IntVal = iv };
            }
            return null;
        }

        private static Dictionary<string, VarBind> WalkSubtree(UdpClient udp, int version, string community, string baseOid, int maxItems, int timeoutMs)
        {
            Dictionary<string, VarBind> map = new Dictionary<string, VarBind>();
            string prefix = baseOid + ".";
            string cur = baseOid;
            for (int i = 0; i < maxItems; i++)
            {
                VarBind vb = null;
                try { vb = Exchange(udp, 0xA1, version, community, cur, timeoutMs); }
                catch { break; }
                if (vb == null || string.IsNullOrEmpty(vb.Oid) || !vb.Oid.StartsWith(prefix) || vb.Oid == cur) break;
                string suffix = vb.Oid.Substring(prefix.Length);
                map[suffix] = vb;
                cur = vb.Oid;
            }
            return map;
        }

        private static void DetectColor(string name, out string colorKey, out string shortCode)
        {
            string lo = (name ?? "").ToLowerInvariant();
            if (lo.Contains("cyan") || lo.Contains("mavi") || lo.Contains("turkuaz") || lo.Contains("camg")) { colorKey = "cyan"; shortCode = "C"; return; }
            if (lo.Contains("magenta") || lo.Contains("macenta") || lo.Contains("kirmizi") || lo.Contains("k\u0131rm\u0131z\u0131") || lo.Contains("red")) { colorKey = "magenta"; shortCode = "M"; return; }
            if (lo.Contains("yellow") || lo.Contains("sari") || lo.Contains("sar\u0131") || lo.Contains("gelb") || lo.Contains("jaune")) { colorKey = "yellow"; shortCode = "Y"; return; }
            if (lo.Contains("black") || lo.Contains("siyah") || lo.Contains("schwarz") || lo.Contains("noir") || lo.Contains(" bk") || lo.StartsWith("bk ") || lo.EndsWith(" k")) { colorKey = "black"; shortCode = "K"; return; }
            colorKey = "other"; shortCode = "";
        }

        public static SnmpResult Probe(string ip, int timeoutMs, string community)
        {
            SnmpResult res = new SnmpResult();
            int to = Math.Max(180, timeoutMs);
            using (UdpClient udp = new UdpClient())
            {
                try
                {
                    udp.Client.SendTimeout = to;
                    udp.Client.ReceiveTimeout = to;
                    udp.Connect(ip, 161);

                    // Try SNMPv1 first; fall back to SNMPv2c only if v1 fails cleanly
                    int ver = 0;
                    VarBind sys = null;
                    try { sys = Exchange(udp, 0xA0, 0, community, "1.3.6.1.2.1.1.1.0", to); } catch { }
                    if (sys == null)
                    {
                        try { sys = Exchange(udp, 0xA0, 1, community, "1.3.6.1.2.1.1.1.0", to); ver = 1; } catch { }
                    }
                    if (sys == null) return res;

                    res.IsOpen = true;
                    res.SysDescr = sys.StrVal ?? "";

                    // Single GetNext probe on Printer-MIB prtMarkerSuppliesDescription (1.3.6.1.2.1.43.11.1.1.6)
                    // Non-printers answer in ~1ms with a different OID so we stop immediately; cap at 48 for large MFPs.
                    Dictionary<string, VarBind> descs = WalkSubtree(udp, ver, community, "1.3.6.1.2.1.43.11.1.1.6", 48, to);
                    if (descs.Count > 0)
                    {
                        res.IsPrinterMib = true;
                        Dictionary<string, VarBind> maxes  = WalkSubtree(udp, ver, community, "1.3.6.1.2.1.43.11.1.1.8", 48, to);
                        Dictionary<string, VarBind> levels = WalkSubtree(udp, ver, community, "1.3.6.1.2.1.43.11.1.1.9", 48, to);
                        Dictionary<string, VarBind> types  = WalkSubtree(udp, ver, community, "1.3.6.1.2.1.43.11.1.1.5", 48, to);

                        // Total page count (prtMarkerLifeCount: 1.3.6.1.2.1.43.10.2.1.4)
                        try
                        {
                            VarBind pg = Exchange(udp, 0xA1, ver, community, "1.3.6.1.2.1.43.10.2.1.4", to);
                            if (pg != null && pg.Oid.StartsWith("1.3.6.1.2.1.43.10.2.1.4.") && pg.IntVal >= 0)
                                res.PageCount = pg.IntVal;
                        }
                        catch { }

                        List<string> sumParts = new List<string>();
                        foreach (KeyValuePair<string, VarBind> kv in descs)
                        {
                            string idx = kv.Key;
                            string name = kv.Value.StrVal;
                            if (string.IsNullOrEmpty(name)) continue;
                            int maxCap = maxes.ContainsKey(idx) ? (int)maxes[idx].IntVal : -2;
                            int lvl    = levels.ContainsKey(idx) ? (int)levels[idx].IntVal : -2;
                            int stype  = types.ContainsKey(idx) ? (int)types[idx].IntVal : 0;

                            int pct = -2;
                            if (maxCap > 0 && lvl >= 0) pct = Math.Max(0, Math.Min(100, (int)Math.Round(lvl * 100.0 / maxCap)));
                            else if (lvl == -3) pct = -3;
                            else if (lvl == 0) pct = 0;

                            // Skip completely unknown non-toner entries if we have no level info at all
                            string cKey, sCode;
                            DetectColor(name, out cKey, out sCode);
                            PrinterSupply sup = new PrinterSupply
                            {
                                Name = name,
                                ColorKey = cKey,
                                ShortCode = sCode,
                                Percent = pct,
                                Level = lvl,
                                MaxCapacity = maxCap,
                                SupplyType = stype
                            };
                            res.Supplies.Add(sup);

                            if (pct >= 0 && pct <= 15 && stype != 4) res.HasLowToner = true; // type 4 = wasteToner

                            // Compact summary prioritizes toner/ink cartridges (types 3,5,6,15,21 or named color)
                            if (pct >= 0 || pct == -3)
                            {
                                string tag = !string.IsNullOrEmpty(sCode) ? sCode : (name.Length > 10 ? name.Substring(0, 10).Trim() : name);
                                string val = pct == -3 ? "OK" : (pct + "%");
                                if (!string.IsNullOrEmpty(sCode) || sumParts.Count < 4)
                                    sumParts.Add(tag + ":" + val);
                            }
                        }
                        if (sumParts.Count > 0) res.Summary = string.Join(" ", sumParts.ToArray());
                    }
                }
                catch { }
            }
            return res;
        }
    }

    public class TlsCertInfo
    {
        public bool Valid;
        public string Subject = "";
        public string Issuer = "";
        public string ExpiryDate = "";
        public int DaysLeft = 9999;
        public bool IsExpired;
        public bool ExpiringSoon;
    }

    // Pure .NET network helpers: SendARP (ICMP-blocked LAN discovery), Wake-on-LAN, TLS cert inspection, SSDP & mDNS discovery
    public static class NetProbes
    {
        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern int SendARP(int destIp, int srcIp, byte[] macAddr, ref uint phyAddrLen);

        // Layer-2 ARP probe: detects LAN hosts even when ICMP ping and all TCP ports are firewalled
        public static string SendArp(string ipStr)
        {
            try
            {
                IPAddress ip;
                if (!IPAddress.TryParse(ipStr, out ip) || ip.AddressFamily != AddressFamily.InterNetwork) return "";
                int dest = BitConverter.ToInt32(ip.GetAddressBytes(), 0);
                byte[] mac = new byte[6];
                uint len = 6;
                int hr = SendARP(dest, 0, mac, ref len);
                if (hr == 0 && len == 6)
                {
                    bool allZero = true, allFF = true;
                    for (int i = 0; i < 6; i++) { if (mac[i] != 0) allZero = false; if (mac[i] != 0xFF) allFF = false; }
                    if (allZero || allFF) return "";
                    return string.Format("{0:X2}:{1:X2}:{2:X2}:{3:X2}:{4:X2}:{5:X2}", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
                }
            }
            catch { }
            return "";
        }

        // Sends a Wake-on-LAN Magic Packet (6x 0xFF + 16x MAC) to broadcast UDP ports 9 and 7
        public static bool SendWakeOnLan(string macStr, string broadcastIp)
        {
            if (string.IsNullOrEmpty(macStr)) return false;
            string hex = Regex.Replace(macStr, "[^0-9A-Fa-f]", "");
            if (hex.Length != 12) return false;
            byte[] mac = new byte[6];
            for (int i = 0; i < 6; i++) mac[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
            byte[] pkt = new byte[102];
            for (int i = 0; i < 6; i++) pkt[i] = 0xFF;
            for (int i = 1; i <= 16; i++) Buffer.BlockCopy(mac, 0, pkt, i * 6, 6);

            using (UdpClient udp = new UdpClient())
            {
                udp.EnableBroadcast = true;
                udp.Send(pkt, pkt.Length, new IPEndPoint(IPAddress.Broadcast, 9));
                udp.Send(pkt, pkt.Length, new IPEndPoint(IPAddress.Broadcast, 7));
                if (!string.IsNullOrEmpty(broadcastIp))
                {
                    IPAddress bip;
                    if (IPAddress.TryParse(broadcastIp, out bip))
                        udp.Send(pkt, pkt.Length, new IPEndPoint(bip, 9));
                }
            }
            return true;
        }

        private static string ExtractCN(string dn)
        {
            if (string.IsNullOrEmpty(dn)) return "";
            Match m = Regex.Match(dn, @"(?:^|,\s*)CN=([^,]+)", RegexOptions.IgnoreCase);
            return m.Success ? m.Groups[1].Value.Trim().Trim('"') : dn.Trim();
        }

        private static X509Certificate2 TryTlsHandshake(string ip, int port, int timeoutMs, SslProtocols protocols, bool useOsDefault)
        {
            using (TcpClient tcp = new TcpClient())
            {
                try
                {
                    IAsyncResult ar = tcp.BeginConnect(ip, port, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(timeoutMs, false)) return null;
                    tcp.EndConnect(ar);
                    if (!tcp.Connected) return null;
                    tcp.ReceiveTimeout = timeoutMs + 400;
                    tcp.SendTimeout = timeoutMs + 400;
                    X509Certificate2 captured = null;
                    using (SslStream ssl = new SslStream(tcp.GetStream(), false,
                        delegate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errs)
                        {
                            if (cert != null) captured = new X509Certificate2(cert);
                            return true;
                        }))
                    {
                        if (useOsDefault) ssl.AuthenticateAsClient(ip);
                        else ssl.AuthenticateAsClient(ip, null, protocols, false);
                        if (captured == null && ssl.RemoteCertificate != null)
                            captured = new X509Certificate2(ssl.RemoteCertificate);
                    }
                    return captured;
                }
                catch { return null; }
            }
        }

        // Inspects the X.509 certificate presented by an HTTPS/TLS endpoint (accepts self-signed certs for audit).
        // Tries OS default first (supports TLS 1.3 + 1.2 on Windows 10/11); falls back on a fresh socket to explicit TLS 1.2/1.1/1.0 for Win7/.NET 4.5.
        public static TlsCertInfo InspectTlsCert(string ip, int port, int timeoutMs)
        {
            TlsCertInfo info = new TlsCertInfo();
            int to = Math.Max(300, timeoutMs);
            X509Certificate2 captured = TryTlsHandshake(ip, port, to, SslProtocols.None, true);
            if (captured == null)
            {
                SslProtocols legacyPlus12 = (SslProtocols)3072 | (SslProtocols)768 | (SslProtocols)192;
                captured = TryTlsHandshake(ip, port, to, legacyPlus12, false);
            }
            if (captured != null)
            {
                try
                {
                    info.Valid = true;
                    info.Subject = CleanText(ExtractCN(captured.Subject), 120);
                    info.Issuer = CleanText(ExtractCN(captured.Issuer), 120);
                    info.ExpiryDate = captured.NotAfter.ToString("yyyy-MM-dd");
                    info.DaysLeft = (int)Math.Floor((captured.NotAfter - DateTime.Now).TotalDays);
                    info.IsExpired = info.DaysLeft < 0;
                    info.ExpiringSoon = !info.IsExpired && info.DaysLeft <= 30;
                }
                finally { captured.Dispose(); }
            }
            return info;
        }

        private static string CleanText(string s, int maxLen)
        {
            if (string.IsNullOrEmpty(s)) return "";
            StringBuilder sb = new StringBuilder(s.Length);
            bool prevSp = false;
            foreach (char ch in s)
            {
                if (ch < 32 || ch == 127)
                {
                    if (!prevSp) { sb.Append(' '); prevSp = true; }
                }
                else { sb.Append(ch); prevSp = (ch == ' '); }
            }
            string res = sb.ToString().Trim();
            if (maxLen > 3 && res.Length > maxLen) res = res.Substring(0, maxLen - 3) + "...";
            return res;
        }

        private static UdpClient CreateBoundUdp(string localIp)
        {
            IPAddress lip;
            if (!string.IsNullOrEmpty(localIp) && IPAddress.TryParse(localIp, out lip) && lip.AddressFamily == AddressFamily.InterNetwork)
            {
                UdpClient u = new UdpClient(new IPEndPoint(lip, 0));
                try { u.Client.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastInterface, lip.GetAddressBytes()); } catch { }
                return u;
            }
            return new UdpClient();
        }

        // SSDP M-SEARCH multicast discovery bound to the target adapter IP (Smart TVs, routers, NAS, cameras, IoT)
        public static Dictionary<string, string> DiscoverSsdp(int waitMs) { return DiscoverSsdp(waitMs, ""); }
        public static Dictionary<string, string> DiscoverSsdp(int waitMs, string localIp)
        {
            Dictionary<string, string> map = new Dictionary<string, string>();
            int ms = Math.Max(300, Math.Min(2500, waitMs));
            using (UdpClient udp = CreateBoundUdp(localIp))
            {
                try
                {
                    udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                    udp.Client.ReceiveTimeout = 200;
                    udp.Client.SendTimeout = 300;
                    byte[] q = Encoding.ASCII.GetBytes(
                        "M-SEARCH * HTTP/1.1\r\n" +
                        "HOST: 239.255.255.250:1900\r\n" +
                        "MAN: \"ssdp:discover\"\r\n" +
                        "MX: 1\r\n" +
                        "ST: ssdp:all\r\n\r\n");
                    IPEndPoint mcast = new IPEndPoint(IPAddress.Parse("239.255.255.250"), 1900);
                    udp.Send(q, q.Length, mcast);
                    DateTime end = DateTime.UtcNow.AddMilliseconds(ms);
                    while (DateTime.UtcNow < end)
                    {
                        try
                        {
                            IPEndPoint remote = new IPEndPoint(IPAddress.Any, 0);
                            byte[] data = udp.Receive(ref remote);
                            string ip = remote.Address.ToString();
                            string txt = Encoding.UTF8.GetString(data);
                            string srv = "";
                            Match m = Regex.Match(txt, @"(?mi)^SERVER:\s*([^\r\n]+)");
                            if (m.Success) srv = m.Groups[1].Value.Trim();
                            if (string.IsNullOrEmpty(srv))
                            {
                                Match m2 = Regex.Match(txt, @"(?mi)^ST:\s*([^\r\n]+)");
                                if (m2.Success) srv = m2.Groups[1].Value.Trim();
                            }
                            srv = CleanText(srv, 52);
                            if (!string.IsNullOrEmpty(srv))
                            {
                                if (!map.ContainsKey(ip) || map[ip].Length < srv.Length) map[ip] = srv;
                            }
                        }
                        catch (SocketException) { }
                    }
                }
                catch { }
            }
            return map;
        }

        private static byte[] BuildMdnsPtrQuery(string name)
        {
            List<byte> pkt = new List<byte> { 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
            foreach (string lbl in name.Split('.'))
            {
                if (lbl.Length == 0) continue;
                byte[] lb = Encoding.ASCII.GetBytes(lbl);
                pkt.Add((byte)lb.Length);
                pkt.AddRange(lb);
            }
            pkt.Add(0);
            pkt.Add(0); pkt.Add(12); // QTYPE = PTR
            pkt.Add(0); pkt.Add(1);  // QCLASS = IN
            return pkt.ToArray();
        }

        private static string ReadDnsName(byte[] buf, ref int pos)
        {
            StringBuilder sb = new StringBuilder();
            int jumps = 0;
            int origPos = -1;
            while (pos < buf.Length && jumps < 10)
            {
                byte len = buf[pos];
                if (len == 0) { pos++; break; }
                if ((len & 0xC0) == 0xC0)
                {
                    if (pos + 1 >= buf.Length) break;
                    int ptr = ((len & 0x3F) << 8) | buf[pos + 1];
                    if (origPos < 0) origPos = pos + 2;
                    pos = ptr;
                    jumps++;
                    continue;
                }
                pos++;
                if (pos + len > buf.Length) break;
                if (sb.Length > 0) sb.Append('.');
                sb.Append(Encoding.UTF8.GetString(buf, pos, len));
                pos += len;
            }
            if (origPos >= 0) pos = origPos;
            return sb.ToString();
        }

        // mDNS / Bonjour multicast discovery bound to the target adapter IP (sanitizes all returned labels)
        public static Dictionary<string, string> DiscoverMdns(int waitMs) { return DiscoverMdns(waitMs, ""); }
        public static Dictionary<string, string> DiscoverMdns(int waitMs, string localIp)
        {
            Dictionary<string, string> map = new Dictionary<string, string>();
            int ms = Math.Max(300, Math.Min(2500, waitMs));
            using (UdpClient udp = CreateBoundUdp(localIp))
            {
                try
                {
                    udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                    udp.Client.ReceiveTimeout = 200;
                    udp.Client.SendTimeout = 300;
                    IPEndPoint mcast = new IPEndPoint(IPAddress.Parse("224.0.0.251"), 5353);
                    string[] queries = new string[] {
                        "_services._dns-sd._udp.local",
                        "_ipp._tcp.local",
                        "_http._tcp.local",
                        "_airplay._tcp.local",
                        "_googlecast._tcp.local",
                        "_smb._tcp.local"
                    };
                    foreach (string qn in queries)
                    {
                        byte[] pkt = BuildMdnsPtrQuery(qn);
                        udp.Send(pkt, pkt.Length, mcast);
                    }
                    DateTime end = DateTime.UtcNow.AddMilliseconds(ms);
                    while (DateTime.UtcNow < end)
                    {
                        try
                        {
                            IPEndPoint remote = new IPEndPoint(IPAddress.Any, 0);
                            byte[] data = udp.Receive(ref remote);
                            if (data == null || data.Length < 12) continue;
                            string ip = remote.Address.ToString();
                            int qd = (data[4] << 8) | data[5];
                            int an = ((data[6] << 8) | data[7]) + ((data[8] << 8) | data[9]) + ((data[10] << 8) | data[11]);
                            int pos = 12;
                            for (int i = 0; i < qd && pos < data.Length; i++) { ReadDnsName(data, ref pos); pos += 4; }
                            string best = map.ContainsKey(ip) ? map[ip] : "";
                            for (int i = 0; i < an && pos < data.Length; i++)
                            {
                                string rrName = ReadDnsName(data, ref pos);
                                if (pos + 10 > data.Length) break;
                                int rtype = (data[pos] << 8) | data[pos + 1];
                                int rdlen = (data[pos + 8] << 8) | data[pos + 9];
                                pos += 10;
                                int rstart = pos;
                                if (rstart + rdlen > data.Length) break;
                                string candidate = "";
                                if (rtype == 12) // PTR
                                {
                                    int tp = rstart;
                                    candidate = ReadDnsName(data, ref tp);
                                }
                                else if (rtype == 1 && rrName.EndsWith(".local", StringComparison.OrdinalIgnoreCase)) // A record
                                {
                                    candidate = rrName;
                                }
                                if (!string.IsNullOrEmpty(candidate) && !candidate.StartsWith("_"))
                                {
                                    string stripped = Regex.Replace(candidate, @"\._[a-z0-9-]+\._(tcp|udp)\.local$", "", RegexOptions.IgnoreCase);
                                    string clean = CleanText(stripped, 48);
                                    if (!string.IsNullOrEmpty(clean) && (string.IsNullOrEmpty(best) || (!best.EndsWith(".local") && clean.EndsWith(".local"))))
                                        best = clean;
                                    else if (string.IsNullOrEmpty(best) && !string.IsNullOrEmpty(clean)) best = clean;
                                }
                                pos = rstart + rdlen;
                            }
                            if (!string.IsNullOrEmpty(best)) map[ip] = best;
                        }
                        catch (SocketException) { }
                    }
                }
                catch { }
            }
            return map;
        }
    }

    // Thread-safe C# process runner for Live Ping / Traceroute (avoids invoking PowerShell ScriptBlocks on .NET ThreadPool threads)
    public class LiveProc : IDisposable
    {
        private System.Diagnostics.Process proc;
        private readonly System.Collections.Concurrent.ConcurrentQueue<string> queue = new System.Collections.Concurrent.ConcurrentQueue<string>();
        private volatile bool running;

        public bool IsRunning { get { return running; } }

        public void Start(string fileName, string arguments)
        {
            Stop();
            string dummy;
            while (queue.TryDequeue(out dummy)) { }

            System.Diagnostics.ProcessStartInfo psi = new System.Diagnostics.ProcessStartInfo();
            psi.FileName = fileName;
            psi.Arguments = arguments;
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            try
            {
                int cp = System.Globalization.CultureInfo.CurrentCulture.TextInfo.OEMCodePage;
                Encoding enc = Encoding.GetEncoding(cp);
                psi.StandardOutputEncoding = enc;
                psi.StandardErrorEncoding = enc;
            }
            catch { }

            System.Diagnostics.Process p = new System.Diagnostics.Process();
            p.StartInfo = psi;
            p.EnableRaisingEvents = true;
            p.OutputDataReceived += delegate(object s, System.Diagnostics.DataReceivedEventArgs e)
            {
                if (e.Data != null) queue.Enqueue(e.Data);
            };
            p.ErrorDataReceived += delegate(object s, System.Diagnostics.DataReceivedEventArgs e)
            {
                if (e.Data != null) queue.Enqueue(e.Data);
            };
            p.Exited += delegate
            {
                running = false;
            };
            p.Start();
            running = true;
            p.BeginOutputReadLine();
            p.BeginErrorReadLine();
            proc = p;
        }

        public string Drain()
        {
            StringBuilder sb = new StringBuilder();
            string line;
            while (queue.TryDequeue(out line)) sb.Append(line).Append("\r\n");
            return sb.ToString();
        }

        public void Stop()
        {
            running = false;
            System.Diagnostics.Process p = proc;
            proc = null;
            if (p != null)
            {
                try { if (!p.HasExited) p.Kill(); } catch { }
                try { p.Dispose(); } catch { }
            }
        }

        public void Dispose() { Stop(); }
    }

    // Lightweight async C# TCP port range scanner (no per-port PowerShell instances, zero runspace leaks)
    public class AsyncPortScanner : IDisposable
    {
        private CancellationTokenSource cts;
        private readonly System.Collections.Concurrent.ConcurrentBag<int> openPorts = new System.Collections.Concurrent.ConcurrentBag<int>();
        private int scanned, total;
        private volatile bool done;
        private double elapsedSec;

        public int Scanned { get { return Volatile.Read(ref scanned); } }
        public int Total { get { return total; } }
        public bool Done { get { return done; } }
        public double ElapsedSeconds { get { return elapsedSec; } }

        public int[] GetOpenPorts()
        {
            int[] arr = openPorts.ToArray();
            Array.Sort(arr);
            return arr;
        }

        public void Start(string ip, int startPort, int endPort, int timeoutMs, int concurrency)
        {
            Cancel();
            cts = new CancellationTokenSource();
            CancellationToken ct = cts.Token;
            int trash;
            while (openPorts.TryTake(out trash)) { }
            scanned = 0;
            total = Math.Max(0, endPort - startPort + 1);
            done = false;
            elapsedSec = 0;
            int maxConc = Math.Max(16, Math.Min(256, concurrency));
            int to = Math.Max(60, timeoutMs);

            Task.Run(delegate
            {
                System.Diagnostics.Stopwatch sw = System.Diagnostics.Stopwatch.StartNew();
                using (SemaphoreSlim sem = new SemaphoreSlim(maxConc, maxConc))
                {
                    List<Task> tasks = new List<Task>(Math.Min(total, 1024));
                    for (int p = startPort; p <= endPort; p++)
                    {
                        if (ct.IsCancellationRequested) break;
                        try { sem.Wait(ct); } catch { break; }
                        int port = p;
                        Task t = Task.Run(async delegate
                        {
                            try
                            {
                                using (TcpClient tc = new TcpClient())
                                {
                                    Task conn = tc.ConnectAsync(ip, port);
                                    Task winner = await Task.WhenAny(conn, Task.Delay(to, ct)).ConfigureAwait(false);
                                    if (winner == conn && !conn.IsFaulted && !conn.IsCanceled && tc.Connected)
                                        openPorts.Add(port);
                                }
                            }
                            catch { }
                            finally
                            {
                                Interlocked.Increment(ref scanned);
                                try { sem.Release(); } catch { }
                            }
                        });
                        tasks.Add(t);
                        if (tasks.Count >= 512)
                        {
                            try { Task.WaitAll(tasks.ToArray()); } catch { }
                            tasks.Clear();
                        }
                    }
                    if (tasks.Count > 0) { try { Task.WaitAll(tasks.ToArray()); } catch { } }
                }
                sw.Stop();
                elapsedSec = sw.Elapsed.TotalSeconds;
                done = true;
            });
        }

        public void Cancel()
        {
            CancellationTokenSource c = cts;
            if (c != null) { try { c.Cancel(); } catch { } }
        }

        public void Dispose()
        {
            Cancel();
            CancellationTokenSource c = cts;
            cts = null;
            if (c != null) { try { c.Dispose(); } catch { } }
        }
    }

    // Minimal, zero-admin loopback-only HTTP/1.1 server for Localhost Web UI (127.0.0.1:<ephemeral>)
    public class HttpJob
    {
        public string Method;
        public string Path;
        public string Query;
        public Dictionary<string, string> Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public string Body = "";
        private TcpClient client;
        private NetworkStream stream;
        private bool responded;

        public HttpJob(TcpClient c, NetworkStream s) { client = c; stream = s; }

        public void Respond(int status, string statusText, string contentType, byte[] data, string extraHeaders)
        {
            if (responded) return;
            responded = true;
            try
            {
                if (data == null) data = new byte[0];
                StringBuilder sb = new StringBuilder();
                sb.Append("HTTP/1.1 ").Append(status).Append(' ').Append(statusText).Append("\r\n");
                sb.Append("Content-Type: ").Append(contentType).Append("\r\n");
                sb.Append("Content-Length: ").Append(data.Length).Append("\r\n");
                sb.Append("Cache-Control: no-store\r\n");
                sb.Append("X-Content-Type-Options: nosniff\r\n");
                sb.Append("X-Frame-Options: DENY\r\n");
                if (!string.IsNullOrEmpty(extraHeaders)) sb.Append(extraHeaders);
                sb.Append("Connection: close\r\n\r\n");
                byte[] hdr = Encoding.ASCII.GetBytes(sb.ToString());
                stream.Write(hdr, 0, hdr.Length);
                if (data.Length > 0) stream.Write(data, 0, data.Length);
                stream.Flush();
            }
            catch { }
            finally
            {
                try { stream.Close(); } catch { }
                try { client.Close(); } catch { }
            }
        }

        public void RespondText(int status, string contentType, string text, string extraHeaders)
        {
            string st = status == 200 ? "OK" : (status == 400 ? "Bad Request" : (status == 403 ? "Forbidden" : (status == 404 ? "Not Found" : "Error")));
            Respond(status, st, contentType, Encoding.UTF8.GetBytes(text ?? ""), extraHeaders);
        }
    }

    public class MiniHttpServer : IDisposable
    {
        private TcpListener listener;
        private volatile bool running;
        private readonly System.Collections.Concurrent.ConcurrentQueue<HttpJob> queue = new System.Collections.Concurrent.ConcurrentQueue<HttpJob>();
        private readonly ManualResetEventSlim signal = new ManualResetEventSlim(false);
        public int Port { get; private set; }
        public string Token { get; private set; }

        public MiniHttpServer()
        {
            Token = Guid.NewGuid().ToString("N");
        }

        public void Start()
        {
            listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start(32);
            Port = ((IPEndPoint)listener.LocalEndpoint).Port;
            running = true;
            Task.Run(delegate { AcceptLoop(); });
        }

        private void AcceptLoop()
        {
            while (running)
            {
                TcpClient cli = null;
                try { cli = listener.AcceptTcpClient(); }
                catch { if (!running) break; continue; }
                TcpClient captured = cli;
                Task.Run(delegate { ReadClient(captured); });
            }
        }

        private void ReadClient(TcpClient cli)
        {
            try
            {
                cli.ReceiveTimeout = 5000;
                cli.SendTimeout = 10000;
                NetworkStream ns = cli.GetStream();
                byte[] buf = new byte[8192];
                using (System.IO.MemoryStream ms = new System.IO.MemoryStream())
                {
                    int hdrEnd = -1;
                    while (ms.Length < 65536)
                    {
                        int n = ns.Read(buf, 0, buf.Length);
                        if (n <= 0) break;
                        ms.Write(buf, 0, n);
                        byte[] arr = ms.ToArray();
                        for (int i = 0; i <= arr.Length - 4; i++)
                        {
                            if (arr[i] == 13 && arr[i + 1] == 10 && arr[i + 2] == 13 && arr[i + 3] == 10)
                            {
                                hdrEnd = i + 4; break;
                            }
                        }
                        if (hdrEnd >= 0) break;
                    }
                    if (hdrEnd < 0) { cli.Close(); return; }
                    byte[] full = ms.ToArray();
                    string hdrStr = Encoding.ASCII.GetString(full, 0, hdrEnd - 4);
                    string[] lines = hdrStr.Split(new string[] { "\r\n" }, StringSplitOptions.None);
                    if (lines.Length == 0) { cli.Close(); return; }
                    string[] rl = lines[0].Split(' ');
                    if (rl.Length < 2) { cli.Close(); return; }

                    HttpJob job = new HttpJob(cli, ns);
                    job.Method = rl[0].ToUpperInvariant();
                    string rawUrl = rl[1];
                    int qi = rawUrl.IndexOf('?');
                    job.Path = qi >= 0 ? rawUrl.Substring(0, qi) : rawUrl;
                    job.Query = qi >= 0 ? rawUrl.Substring(qi + 1) : "";

                    int contentLen = 0;
                    for (int i = 1; i < lines.Length; i++)
                    {
                        int ci = lines[i].IndexOf(':');
                        if (ci <= 0) continue;
                        string k = lines[i].Substring(0, ci).Trim();
                        string v = lines[i].Substring(ci + 1).Trim();
                        job.Headers[k] = v;
                        if (k.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)) int.TryParse(v, out contentLen);
                    }
                    if (contentLen > 524288) { job.RespondText(400, "text/plain", "Payload too large", ""); return; }
                    if (contentLen > 0)
                    {
                        byte[] bodyBytes = new byte[contentLen];
                        int already = Math.Min(contentLen, full.Length - hdrEnd);
                        if (already > 0) Buffer.BlockCopy(full, hdrEnd, bodyBytes, 0, already);
                        int got = already;
                        while (got < contentLen)
                        {
                            int n = ns.Read(bodyBytes, got, contentLen - got);
                            if (n <= 0) break;
                            got += n;
                        }
                        job.Body = Encoding.UTF8.GetString(bodyBytes, 0, got);
                    }

                    // Strict Origin check on API routes (prevents CSRF / DNS rebinding from external sites)
                    string origin;
                    if (job.Headers.TryGetValue("Origin", out origin) && !string.IsNullOrEmpty(origin))
                    {
                        string expected = "http://127.0.0.1:" + Port;
                        if (!origin.Equals(expected, StringComparison.OrdinalIgnoreCase))
                        {
                            job.RespondText(403, "text/plain", "Forbidden origin", "");
                            return;
                        }
                    }

                    queue.Enqueue(job);
                    signal.Set();
                }
            }
            catch { try { cli.Close(); } catch { } }
        }

        public HttpJob TryDequeue(int waitMs)
        {
            HttpJob job;
            if (queue.TryDequeue(out job)) return job;
            signal.Wait(waitMs);
            signal.Reset();
            queue.TryDequeue(out job);
            return job;
        }

        public void Stop()
        {
            running = false;
            try { if (listener != null) listener.Stop(); } catch { }
            try { signal.Set(); } catch { }
            HttpJob j;
            while (queue.TryDequeue(out j)) { try { j.RespondText(503, "text/plain", "Shutting down", ""); } catch { } }
        }

        public void Dispose()
        {
            Stop();
            try { signal.Dispose(); } catch { }
        }
    }
}
'@

try {
    Add-Type -TypeDefinition $UiSource -ReferencedAssemblies System.Windows.Forms, System.Drawing -Language CSharp -ErrorAction Stop
} catch {
    [void][System.Windows.Forms.MessageBox]::Show(((T 'uiFail') + "`n`n" + $_.Exception.Message), $AppName, 'OK', 'Error')
    exit
}
[NetScanUI.Theme]::Init(960, 740)
if ([string](Get-Setting 'Theme' 'dark') -eq 'light') { [NetScanUI.Theme]::SetPalette($true) }

$WebUiHtmlTemplate = @'
<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 28 28'%3E%3Cdefs%3E%3ClinearGradient id='g' x1='0' y1='0' x2='1' y2='1'%3E%3Cstop offset='0%25' stop-color='%236366f1'/%3E%3Cstop offset='100%25' stop-color='%2338bdf8'/%3E%3C/linearGradient%3E%3C/defs%3E%3Crect width='28' height='28' rx='8' fill='url(%23g)'/%3E%3Ccircle cx='14' cy='14' r='9' fill='none' stroke='%23fff' stroke-opacity='.88' stroke-width='1.6'/%3E%3Cpath d='M16.5 9.67A5 5 0 1 1 9 14' fill='none' stroke='%23fff' stroke-opacity='.88' stroke-width='1.6' stroke-linecap='round'/%3E%3Cline x1='14' y1='14' x2='20.4' y2='7.6' stroke='%23fff' stroke-width='1.6' stroke-linecap='round'/%3E%3Ccircle cx='14' cy='14' r='1.8' fill='%23fff'/%3E%3Ccircle cx='20.6' cy='7.8' r='1.4' fill='%23fff'/%3E%3C/svg%3E">
<title>NetScan Web UI</title>
<style>
:root{--bg1:#1a1c3a;--bg2:#0b0d16;--card:rgba(16,18,30,.84);--card-solid:#141724;--field:#12141d;--line:rgba(255,255,255,.12);--grid-line:#282d42;--grid-alt:rgba(255,255,255,.025);--grid-head:#1c2030;--text:#eceff7;--dim:#929aae;--acc:#6366f1;--acc-hi:#818cf8;--acc2:#38bdf8;--ok:#4ade80;--warn:#fbbf24;--bad:#f87171;--btn:#222635;--btn-hot:#2c3143}
html[data-theme="light"]{--bg1:#e8eafc;--bg2:#f6f7fb;--card:rgba(255,255,255,.88);--card-solid:#ffffff;--field:#ffffff;--line:#d6dbe8;--grid-line:#dce0ec;--grid-alt:#f6f8fd;--grid-head:#eceff9;--text:#181b26;--dim:#626a7e;--acc:#4f46e5;--acc-hi:#6366f1;--acc2:#0284c7;--ok:#15803d;--warn:#b45309;--bad:#dc2626;--btn:#ffffff;--btn-hot:#eef0fb}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;padding:20px 20px 36px;font-family:"Segoe UI",system-ui,-apple-system,sans-serif;background:linear-gradient(155deg,var(--bg1),var(--bg2));color:var(--text)}
.wrap{max-width:1380px;margin:0 auto}
.hdr{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;margin-bottom:16px}
.brand{display:flex;align-items:center;gap:13px}
.logo{width:40px;height:40px;border-radius:11px;background:linear-gradient(135deg,var(--acc),var(--acc2));display:grid;place-items:center;flex-shrink:0;box-shadow:0 6px 18px rgba(99,102,241,.28)}
.brand h1{margin:0;font-size:21px;font-weight:600}.brand h1 span{color:var(--acc2);font-weight:500}.brand .sub{font-size:13px;color:var(--dim);margin-top:2px}
.controls{display:flex;flex-wrap:wrap;align-items:center;gap:8px;position:relative}
.ctrl-btn,.ctrl-sel{height:36px;padding:0 13px;border-radius:9px;border:1px solid var(--line);background:var(--btn);color:var(--text);font:600 13px "Segoe UI",system-ui,sans-serif;cursor:pointer;transition:background .15s;display:inline-flex;align-items:center;justify-content:center;gap:6px}
.ctrl-btn:hover,.ctrl-sel:hover{background:var(--btn-hot)}.ctrl-btn:disabled{opacity:.45;cursor:not-allowed}
.ctrl-btn.primary{background:linear-gradient(90deg,var(--acc),var(--acc2));border-color:var(--acc-hi);color:#fff}
.ctrl-btn.danger{background:#dc2626;border-color:var(--bad);color:#fff}
.icon-btn{width:36px;padding:0}.icon-btn svg{width:17px;height:17px}
.ctrl-sel option{background:var(--card-solid);color:var(--text)}
.dd-wrap{position:relative;display:inline-block}
.dd-menu{position:absolute;top:40px;right:0;min-width:210px;background:var(--card-solid);border:1px solid var(--line);border-radius:10px;padding:5px;box-shadow:0 12px 28px rgba(0,0,0,.38);z-index:80;display:none}
.dd-menu.open{display:block}
.dd-item{width:100%;text-align:left;background:transparent;border:none;color:var(--text);padding:8px 11px;border-radius:7px;font:500 13px "Segoe UI",system-ui,sans-serif;cursor:pointer;display:block}
.dd-item:hover{background:rgba(99,102,241,.18)}
.dd-sep{height:1px;background:var(--line);margin:4px 6px}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(360px,1fr));gap:14px;margin-bottom:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px 18px;margin-bottom:14px;backdrop-filter:blur(10px)}
.grid2 .card{margin-bottom:0}
.ctitle{display:flex;align-items:center;gap:9px;font-size:14.5px;font-weight:600;margin-bottom:12px}
.ctitle::before{content:"";width:4px;height:16px;border-radius:4px;background:linear-gradient(180deg,var(--acc2),var(--acc))}
.lbl{display:block;font-size:12px;color:var(--dim);margin-bottom:5px;margin-top:10px}.lbl:first-of-type{margin-top:0}
.row-in{display:flex;gap:8px;align-items:center}
.inp{width:100%;height:36px;padding:0 12px;border-radius:9px;border:1px solid var(--line);background:var(--field);color:var(--text);font:400 13.5px "Segoe UI",system-ui,sans-serif;outline:none}
.inp:focus{border-color:var(--acc)}
.hint{font-size:12px;color:var(--dim);margin-top:6px;min-height:16px}
.seg{display:flex;background:var(--field);border:1px solid var(--line);border-radius:999px;padding:3px;gap:2px}
.seg button{flex:1;border:none;background:transparent;color:var(--dim);padding:6px 10px;border-radius:999px;font:600 12.5px "Segoe UI",system-ui,sans-serif;cursor:pointer}
.seg button.active{background:linear-gradient(90deg,var(--acc),var(--acc-hi));color:#fff}
.tg-list{display:flex;flex-direction:column;gap:8px;margin-top:10px}
.tg{display:flex;align-items:center;gap:10px;cursor:pointer;font-size:13px;user-select:none}
.tg input{appearance:none;width:36px;height:20px;border-radius:999px;background:var(--field);border:1px solid var(--line);position:relative;cursor:pointer;flex-shrink:0;transition:background .15s}
.tg input::after{content:"";position:absolute;top:2px;left:2px;width:14px;height:14px;border-radius:50%;background:var(--dim);transition:transform .15s,background .15s}
.tg input:checked{background:linear-gradient(90deg,var(--acc),var(--acc-hi));border-color:var(--acc-hi)}
.tg input:checked::after{transform:translateX(16px);background:#fff}
.stat-top{display:flex;justify-content:space-between;align-items:center;gap:10px;margin-bottom:8px}
.stat-txt{font-weight:600;font-size:14px}.stat-time{font-size:12.5px;color:var(--dim);font-family:Consolas,monospace}
.gbar{height:10px;border-radius:999px;background:var(--field);overflow:hidden;border:1px solid var(--line)}
.gfill{display:block;height:100%;width:0%;border-radius:999px;background:linear-gradient(90deg,var(--acc),var(--acc2));transition:width .18s}
.gfill.err{background:linear-gradient(90deg,var(--bad),#fb923c)}
.stat-det{font-size:12.5px;color:var(--dim);margin-top:7px;min-height:17px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:11px;margin-bottom:14px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:13px;padding:12px 15px}.kpi .k{font-size:12px;color:var(--dim)}.kpi .v{font-size:23px;font-weight:700;margin-top:3px}
.kpi.high .v{color:var(--bad)}.kpi.med .v{color:var(--warn)}.kpi.low .v{color:var(--ok)}.kpi.new .v{color:var(--acc2)}
.charts{display:grid;grid-template-columns:repeat(auto-fit,minmax(285px,1fr));gap:12px;margin-bottom:14px}
.ch-card{background:var(--card);border:1px solid var(--line);border-radius:13px;padding:14px 16px}.ch-title{font-size:13px;font-weight:600;margin-bottom:10px}
.donut-wrap{display:flex;align-items:center;gap:18px}.leg{display:flex;flex-direction:column;gap:6px;font-size:12.5px}.leg-it{display:flex;align-items:center;gap:8px}.dot{width:10px;height:10px;border-radius:50%}
.hb-list{display:flex;flex-direction:column;gap:7px}.hb-row{display:flex;align-items:center;gap:8px;font-size:12px}.hb-nm{width:120px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--dim)}.hb-tr{flex:1;height:8px;background:var(--grid-line);border-radius:999px;overflow:hidden}.hb-fl{display:block;height:100%;border-radius:999px;background:linear-gradient(90deg,var(--acc),var(--acc2))}.hb-v{width:28px;text-align:right;font-weight:600}
.alert-box{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--bad);border-radius:12px;padding:11px 15px;margin-bottom:12px;font-size:13px;display:none}
.alert-box.warn{border-left-color:var(--warn)}.alert-box.show{display:block}.alert-box b{display:block;margin-bottom:3px}
.toolbar{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;margin-bottom:12px}
.tb-left{display:flex;flex-wrap:wrap;align-items:center;gap:10px;flex:1}
.search{flex:1;min-width:210px;max-width:340px;height:36px;padding:0 12px;border-radius:9px;border:1px solid var(--line);background:var(--field);color:var(--text);font-size:13px;outline:none}
.search:focus{border-color:var(--acc)}
.pills{display:inline-flex;flex-wrap:wrap;background:var(--field);border:1px solid var(--line);border-radius:999px;padding:3px;gap:2px}
.pill{border:none;background:transparent;color:var(--dim);padding:5px 12px;border-radius:999px;font:600 12px "Segoe UI",system-ui,sans-serif;cursor:pointer}
.pill.active{background:linear-gradient(90deg,var(--acc),var(--acc2));color:#fff}
.cnt{font-size:12.5px;color:var(--dim);white-space:nowrap}
.tbl-wrap{overflow-x:auto;border-radius:10px;border:1px solid var(--grid-line)}
table{width:100%;border-collapse:collapse;background:var(--field);font-size:13px}
th,td{padding:8px 10px;text-align:left;border-bottom:1px solid var(--grid-line);vertical-align:middle}
th{background:var(--grid-head);color:var(--dim);font-weight:600;white-space:nowrap;cursor:pointer;user-select:none}th:hover{color:var(--text)}
tbody tr:nth-child(even){background:var(--grid-alt)}tbody tr:hover{background:rgba(99,102,241,.11);cursor:pointer}
.mono{font-family:Consolas,"Cascadia Mono",monospace;font-size:12.2px}
.r-High{color:var(--bad);font-weight:700}.r-Medium{color:var(--warn);font-weight:700}.r-Low{color:var(--ok);font-weight:600}
.tag-new{color:var(--acc2);font-weight:700}.tag-unk{color:var(--bad);font-weight:700}.tag-trust{color:var(--ok);font-weight:700}
.tls-ok{color:var(--ok);font-size:12px}.tls-warn{color:var(--warn);font-weight:600;font-size:12px}.tls-bad{color:var(--bad);font-weight:700;font-size:12px}
.toner-list{display:flex;flex-direction:column;gap:4px;min-width:160px}.t-row{display:flex;align-items:center;gap:6px;font-size:11.5px}.t-nm{width:70px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--dim)}.t-bar{flex:1;height:7px;background:var(--grid-line);border-radius:999px;overflow:hidden}.t-fill{display:block;height:100%;border-radius:999px}.t-black{background:#94a3b8}html[data-theme="light"] .t-black{background:#334155}.t-cyan{background:#06b6d4}.t-magenta{background:#ec4899}.t-yellow{background:#eab308}.t-other{background:var(--acc)}.t-ok{background:var(--ok)}.t-val{width:34px;text-align:right;font-weight:600}.t-low .t-val{color:var(--bad)}.t-low .t-bar{outline:1px solid var(--bad)}.t-pg{font-size:11px;color:var(--acc2)}
.empty{padding:28px;text-align:center;color:var(--dim);font-size:13.5px}
.mini-btn{border:1px solid var(--line);background:var(--btn);color:var(--text);border-radius:6px;padding:3px 7px;font:600 11.5px "Segoe UI",sans-serif;cursor:pointer}
.mini-btn:hover{background:var(--btn-hot);border-color:var(--acc-hi)}
.mini-btn.danger{color:var(--bad)}.mini-btn.danger:hover{border-color:var(--bad)}
.act-cell{display:flex;gap:5px;white-space:nowrap}
tr.inv-sel{background:rgba(99,102,241,.22)!important}
.modal-bg{position:fixed;inset:0;background:rgba(6,8,14,.68);backdrop-filter:blur(4px);display:none;align-items:center;justify-content:center;padding:18px;z-index:200}
.modal-bg.open{display:flex}
.modal{width:100%;max-width:680px;max-height:88vh;overflow:auto;background:var(--card-solid);border:1px solid var(--line);border-radius:16px;padding:20px 22px;box-shadow:0 20px 55px rgba(0,0,0,.5)}
.modal.wide{max-width:840px}
.m-hdr{display:flex;justify-content:space-between;align-items:center;margin-bottom:14px}.m-hdr h2{margin:0;font-size:18px}.m-sub{font-size:12.5px;color:var(--dim);margin-top:2px}
.m-ftr{display:flex;justify-content:flex-end;gap:8px;margin-top:16px;flex-wrap:wrap}
.kv-grid{display:grid;grid-template-columns:155px 1fr;gap:7px 12px;font-size:13px;margin-bottom:12px}
.kv-k{color:var(--dim)}.kv-v{font-weight:600;word-break:break-word}
.term{width:100%;min-height:220px;max-height:340px;overflow:auto;background:var(--field);border:1px solid var(--line);border-radius:9px;padding:11px 12px;font:12.5px/1.45 Consolas,monospace;color:var(--text);white-space:pre-wrap;margin-top:10px}
.act-grid{display:flex;flex-wrap:wrap;gap:7px;margin-top:10px}
.toast{position:fixed;bottom:20px;right:20px;background:var(--card-solid);border:1px solid var(--acc);color:var(--text);padding:10px 16px;border-radius:10px;box-shadow:0 10px 28px rgba(0,0,0,.4);font-size:13px;z-index:300;display:none}
.toast.show{display:block}
.ftr{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-top:14px;font-size:12px;color:var(--dim)}.ftr a{color:var(--acc2);text-decoration:none}.ftr-right{display:flex;align-items:center;flex-wrap:wrap;gap:12px}
.bmc{display:inline-flex;align-items:center;gap:7px;height:32px;padding:0 12px;border-radius:9px;background:#FFDD00;color:#0D0C22!important;font:700 12.5px "Segoe UI",system-ui,sans-serif;text-decoration:none!important;box-shadow:0 3px 10px rgba(0,0,0,.18);transition:transform .12s,filter .12s}.bmc:hover{filter:brightness(1.04);transform:translateY(-1px)}.bmc svg{width:16px;height:16px;flex-shrink:0}
@page{size:A4 landscape;margin:8mm}
@media print{*{-webkit-print-color-adjust:exact!important;print-color-adjust:exact!important}html,html[data-theme="dark"]{--text:#181b26;--dim:#4b5563;--grid-line:#cbd5e1;--grid-alt:#f8fafc;--grid-head:#f1f5f9;--ok:#15803d;--warn:#b45309;--bad:#dc2626;--acc:#4f46e5;--acc2:#0284c7}body{background:#fff!important;color:#111!important;padding:0!important;min-height:0!important}.wrap{max-width:none!important;width:100%!important}.controls,.grid2,.toolbar,.bmc,.modal-bg,.toast,th:last-child,td:last-child{display:none!important}.card,.kpi,.ch-card,.alert-box{background:#fff!important;border-color:#cbd5e1!important;backdrop-filter:none!important;box-shadow:none!important}.tbl-wrap{overflow:visible!important;border-radius:0!important}table{width:100%!important;table-layout:fixed!important;background:#fff!important;color:#111!important;font-size:8.5px!important}thead{display:table-header-group}tr,.kpi,.ch-card,.alert-box{break-inside:avoid;page-break-inside:avoid}th,td{padding:4px 5px!important;white-space:normal!important;overflow-wrap:anywhere!important;word-break:break-word!important;vertical-align:top!important}th{background:#f1f5f9!important;color:#111!important}.mono{font-size:8px!important}.toner-list{min-width:0!important}.t-nm{width:42px!important}.t-val{width:24px!important}.t-black{background:#334155!important}}
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div class="brand">
      <div class="logo"><svg width="24" height="24" viewBox="0 0 28 28" fill="none"><circle cx="14" cy="14" r="9" stroke="#fff" stroke-width="1.8" opacity=".9"/><path d="M14 14L20.4 7.6" stroke="#fff" stroke-width="1.8" stroke-linecap="round"/><circle cx="14" cy="14" r="2" fill="#fff"/><circle cx="20.6" cy="7.4" r="1.7" fill="#fff"/></svg></div>
      <div><h1><span id="hTitle">NetScan Web UI</span> <span id="hVer">v3</span></h1><div class="sub" id="hSub"></div></div>
    </div>
    <div class="controls">
      <select id="langSel" class="ctrl-sel" aria-label="Language"></select>
      <button id="btnLog" class="ctrl-btn" type="button" data-i="btnLog"></button>
      <div class="dd-wrap">
        <button id="btnExp" class="ctrl-btn" type="button"></button>
        <div id="mnuExp" class="dd-menu">
          <button class="dd-item" data-exp="html" data-i="mnuExpHtml"></button>
          <button class="dd-item" data-exp="csv"  data-i="mnuExpCsv"></button>
          <button class="dd-item" data-exp="json" data-i="mnuExpJson"></button>
          <button class="dd-item" data-exp="txt"  data-i="mnuExpTxt"></button>
        </div>
      </div>
      <div class="dd-wrap">
        <button id="btnTools" class="ctrl-btn" type="button"></button>
        <div id="mnuTools" class="dd-menu">
          <button class="dd-item" data-tool="settings" data-i="mnuToolSettings"></button>
          <button class="dd-item" data-tool="inv"      data-i="mnuToolInv"></button>
          <div class="dd-sep"></div>
          <button class="dd-item" data-tool="wol"      data-i="mnuToolWol"></button>
          <button class="dd-item" data-tool="watch"    data-i="mnuToolWatch"></button>
          <button class="dd-item" data-tool="compare"  data-i="mnuToolCompare"></button>
          <div class="dd-sep"></div>
          <button class="dd-item" data-tool="shutdown" data-i="webShutdown" style="color:var(--bad)"></button>
        </div>
      </div>
      <div class="dd-wrap">
        <button id="btnHist" class="ctrl-btn" type="button"></button>
        <div id="mnuHist" class="dd-menu">
          <button class="dd-item" data-hist="one" data-i="mnuClearHist"></button>
          <button class="dd-item" data-hist="all" data-i="mnuClearAll"></button>
        </div>
      </div>
      <button id="btnAbout" class="ctrl-btn" type="button" data-i="btnAbout"></button>
      <button id="btnTheme" class="ctrl-btn icon-btn" type="button" aria-label="Theme"></button>
    </div>
  </div>

  <div class="grid2">
    <div class="card">
      <div class="ctitle" data-i="cardTarget"></div>
      <label class="lbl" data-i="lblAdapter"></label>
      <div class="row-in">
        <select id="adpSel" class="inp"></select>
        <button id="btnRefAdp" class="ctrl-btn icon-btn" type="button" title="Refresh">&#x21BB;</button>
      </div>
      <label class="lbl" data-i="lblTarget"></label>
      <div class="row-in">
        <input id="inpTarget" class="inp mono" type="text">
        <button id="btnScan" class="ctrl-btn primary" type="button" style="min-width:112px"></button>
      </div>
      <div class="hint" id="lblTargetInfo"></div>
    </div>

    <div class="card">
      <div class="ctitle" data-i="cardOptions"></div>
      <label class="lbl" data-i="lblProfile"></label>
      <div class="seg" id="segProf">
        <button type="button" data-p="0" data-i="profFast"></button>
        <button type="button" data-p="1" class="active" data-i="profBalanced"></button>
        <button type="button" data-p="2" data-i="profDeep"></button>
      </div>
      <div class="hint" id="lblProfHint"></div>
      <div class="tg-list">
        <label class="tg"><input type="checkbox" id="tgPorts" checked><span data-i="tgPorts"></span></label>
        <label class="tg"><input type="checkbox" id="tgStealth" checked><span data-i="tgStealth"></span></label>
        <label class="tg"><input type="checkbox" id="tgShares"><span data-i="tgShares"></span></label>
      </div>
    </div>
  </div>

  <div class="card">
    <div class="stat-top"><div class="stat-txt" id="lblStat"></div><div class="stat-time" id="lblTime"></div></div>
    <div class="gbar"><span class="gfill" id="gfill"></span></div>
    <div class="stat-det" id="lblDet"></div>
  </div>

  <div id="analyticsWrap" style="display:none">
    <div class="kpis" id="kpiRow"></div>
    <div class="charts">
      <div class="ch-card"><div class="ch-title" data-i="chartRisk"></div><div class="donut-wrap" id="chRisk"></div></div>
      <div class="ch-card"><div class="ch-title" data-i="chartOS"></div><div class="hb-list" id="chOS"></div></div>
      <div class="ch-card"><div class="ch-title" data-i="chartVendors"></div><div class="hb-list" id="chVen"></div></div>
    </div>
    <div class="alert-box" id="boxLowToner"><b data-i="alertLowToner"></b><div id="txtLowToner"></div></div>
    <div class="alert-box warn" id="boxTlsWarn"><b data-i="alertTlsCert"></b><div id="txtTlsWarn"></div></div>
  </div>

  <div class="card">
    <div class="ctitle" data-i="cardResults"></div>
    <div class="toolbar">
      <div class="tb-left">
        <input id="q" class="search" type="search">
        <div class="pills" id="pills">
          <button class="pill active" data-f="all" data-i="fltAll"></button>
          <button class="pill" data-f="High" data-i="fltHigh"></button>
          <button class="pill" data-f="Medium" data-i="fltMed"></button>
          <button class="pill" data-f="Low" data-i="fltLow"></button>
          <button class="pill" data-f="new" data-i="fltNew"></button>
          <button class="pill" data-f="printer" data-i="fltPrinters"></button>
          <button class="pill" data-f="unknown" data-i="fltUnknown"></button>
        </div>
      </div>
      <div class="cnt" id="cntLbl"></div>
    </div>
    <div class="tbl-wrap">
      <table id="tbl">
        <thead><tr>
          <th data-col="no">#</th>
          <th data-col="ip" data-i="colIP"></th>
          <th data-col="host" data-i="colHost"></th>
          <th data-col="mac" data-i="colMAC"></th>
          <th data-col="vendor" data-i="colVendor"></th>
          <th data-col="os" data-i="colOS"></th>
          <th data-col="ports" data-i="colPorts"></th>
          <th data-col="risk" data-i="colRisk"></th>
          <th data-i="colToner"></th>
          <th data-i="colTls"></th>
          <th data-i="colBanner"></th>
          <th data-i="colDiff"></th>
          <th data-i="webActions"></th>
        </tr></thead>
        <tbody id="tbody"></tbody>
      </table>
      <div class="empty" id="emptyMsg"></div>
    </div>
  </div>

  <div class="ftr">
    <span id="ftrLeft"></span>
    <div class="ftr-right">
      <span><a href="https://github.com/abdullah-erturk/Network-Inventory-Scanner" target="_blank" rel="noopener">github.com/abdullah-erturk/Network-Inventory-Scanner</a> &nbsp;·&nbsp; <a href="https://erturk-dev.netlify.app" target="_blank" rel="noopener">erturk-dev.netlify.app</a></span>
      <a class="bmc" href="https://buymeacoffee.com/abdullaherturk" target="_blank" rel="noopener" title="buymeacoffee.com/abdullaherturk"><svg viewBox="0 0 24 24" fill="none"><path d="M5 10h11l-1.3 9.2A2 2 0 0 1 12.7 21H8.3a2 2 0 0 1-2-1.8L5 10z" fill="#0D0C22"/><path d="M16 11.5h1.5a2.5 2.5 0 0 1 0 5H15.4" stroke="#0D0C22" stroke-width="2" stroke-linecap="round"/><path d="M8.5 7.5c-.7-1 .7-2 0-3M12 7.5c-.7-1 .7-2 0-3" stroke="#0D0C22" stroke-width="1.8" stroke-linecap="round"/></svg>Buy me a coffee</a>
    </div>
  </div>
</div>

<div class="modal-bg" id="modalBg"><div class="modal" id="modalBox"></div></div>
<div class="toast" id="toast"></div>

<script>
const BOOT = /*@@BOOT_JSON@@*/{};
const I18N = /*@@I18N_JSON@@*/{};
const _qTok = new URLSearchParams(location.search).get("token");
if (_qTok) { try { sessionStorage.setItem("ns_tok", _qTok); } catch(e){} }
try { BOOT.token = sessionStorage.getItem("ns_tok") || _qTok || ""; } catch(e) { BOOT.token = _qTok || ""; }
if (window.history && window.history.replaceState) { try { history.replaceState({}, "", "/"); } catch(e){} }

let curLang = I18N[BOOT.lang] ? BOOT.lang : "en";
let curTheme = BOOT.theme === "light" ? "light" : "dark";
let curFilter = "all";
let sortKey = "ip", sortAsc = true;
let state = { busy:false, stopped:false, adapters:[], rows:[], diff:{}, settings:{}, inventory:{}, watchOn:false, watchMin:5, watchSound:true, watchNext:0 };
let pollTmr = null, diagTmr = null, deepTmr = null, watchTmr = null, hbTmr = null;

const SVG_SUN = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>';
const SVG_MOON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>';

function t(key) {
  let s = (I18N[curLang] && I18N[curLang][key]) || (I18N.en && I18N.en[key]) || key;
  for (let i = 1; i < arguments.length; i++) s = s.replace("{" + (i - 1) + "}", arguments[i]);
  return s;
}
function toast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg; el.classList.add("show");
  clearTimeout(el._t); el._t = setTimeout(() => el.classList.remove("show"), 3000);
}
async function api(path, method, body) {
  const opts = { method: method || "GET", headers: { "X-NetScan-Token": BOOT.token } };
  if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
  const r = await fetch(path, opts);
  if (!r.ok) throw new Error("HTTP " + r.status);
  const ct = r.headers.get("content-type") || "";
  return ct.indexOf("application/json") >= 0 ? r.json() : r.text();
}
function el(tag, cls, txt) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (txt !== undefined && txt !== null) n.textContent = String(txt);
  return n;
}
function ipNum(ip) {
  const p = String(ip || "").split(".");
  return p.length === 4 ? (((+p[0] << 24) >>> 0) + ((+p[1] << 16) >>> 0) + ((+p[2] << 8) >>> 0) + (+p[3] >>> 0)) : 0;
}

function applyTheme(th, save) {
  curTheme = th;
  document.documentElement.setAttribute("data-theme", th);
  const btn = document.getElementById("btnTheme");
  const tip = th === "light" ? t("btnThemeDark") : t("btnThemeLight");
  btn.innerHTML = th === "light" ? SVG_MOON : SVG_SUN;
  btn.title = tip; btn.setAttribute("aria-label", tip);
  if (save && !state.stopped) api("/api/prefs", "POST", { theme: th }).catch(()=>{});
}

function copyText(txt, label) {
  if (!txt) return;
  const done = () => toast((label ? (label + ": ") : "") + txt);
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(txt).then(done).catch(() => { fallbackCopy(txt); done(); });
  } else { fallbackCopy(txt); done(); }
}
function fallbackCopy(txt) {
  const ta = document.createElement("textarea"); ta.value = txt; ta.style.position = "fixed"; ta.style.opacity = "0";
  document.body.appendChild(ta); ta.select(); try { document.execCommand("copy"); } catch(e){} ta.remove();
}
function playAlertBeep() {
  try {
    const AC = window.AudioContext || window.webkitAudioContext;
    if (!AC) return;
    const ctx = new AC();
    [880, 1175].forEach((freq, idx) => {
      const osc = ctx.createOscillator(), gain = ctx.createGain();
      osc.type = "sine"; osc.frequency.value = freq;
      gain.gain.setValueAtTime(0.08, ctx.currentTime + idx * 0.14);
      gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + idx * 0.14 + 0.12);
      osc.connect(gain); gain.connect(ctx.destination);
      osc.start(ctx.currentTime + idx * 0.14); osc.stop(ctx.currentTime + idx * 0.14 + 0.13);
    });
    setTimeout(() => { try { ctx.close(); } catch(e){} }, 500);
  } catch(e){}
}
function updateDiffDetailText() {
  const df = state.diff || {};
  const det = document.getElementById("lblDet");
  if (!df.hasPrev) det.textContent = t("dtDiffFirst");
  else if ((df.added||[]).length && (df.removed||[]).length) det.textContent = t("dtDiff", df.added.length, df.added.join(", "), df.removed.length, df.removed.join(", "));
  else if ((df.added||[]).length) det.textContent = t("dtDiffAdded", df.added.join(", "));
  else if ((df.removed||[]).length) det.textContent = t("dtDiffRemoved", df.removed.join(", "));
  else det.textContent = t("dtDiffSame");
}

function applyStoppedUi() {
  const ftr = document.getElementById("ftrLeft");
  ftr.textContent = t("webStopped") + " · " + t("footerBy", BOOT.version);
  ftr.style.color = "var(--bad)";
  const st = document.getElementById("lblStat");
  st.textContent = t("webStopped");
  st.style.color = "var(--bad)";
  document.getElementById("lblDet").textContent = t("webStoppedHint");
  document.getElementById("gfill").classList.add("err");
  document.getElementById("btnScan").disabled = true;
  document.getElementById("btnRefAdp").disabled = true;
  document.getElementById("btnExp").disabled = true;
  document.getElementById("btnHist").disabled = true;
  document.querySelectorAll("#mnuTools .dd-item").forEach(it => {
    const tk = it.getAttribute("data-tool");
    if (tk === "compare") return;
    it.disabled = true;
    it.style.opacity = ".5";
    it.style.cursor = "default";
    if (tk === "shutdown") {
      it.setAttribute("data-i", "webStopped");
      it.textContent = t("webStopped");
    }
  });
}

function applyLang(code, save) {
  if (!I18N[code]) code = "en";
  curLang = code;
  document.documentElement.lang = code;
  document.title = t("webTitle") + " " + BOOT.version;
  document.getElementById("hTitle").textContent = t("webTitle");
  document.getElementById("hVer").textContent = BOOT.version;
  document.getElementById("hSub").textContent = t("webSub");
  document.getElementById("btnExp").textContent = t("btnExport") + " \u25BE";
  document.getElementById("btnTools").textContent = t("btnTools") + " \u25BE";
  document.getElementById("btnHist").textContent = t("btnHistory") + " \u25BE";
  document.getElementById("q").placeholder = t("phSearch");
  document.getElementById("inpTarget").placeholder = t("phTarget");
  document.getElementById("ftrLeft").textContent = (state.stopped ? t("webStopped") : t("webConnected")) + " · " + t("footerBy", BOOT.version);
  document.querySelectorAll("[data-i]").forEach(e => { e.textContent = t(e.getAttribute("data-i")); });
  updateProfHint();
  updateScanBtn();
  applyTheme(curTheme, false);
  if (state.stopped) applyStoppedUi();
  renderAll();
  if (save && !state.stopped) api("/api/prefs", "POST", { lang: code }).catch(()=>{});
}

function getProf() {
  const b = document.querySelector("#segProf button.active");
  return b ? +b.getAttribute("data-p") : 1;
}
function updateProfHint() {
  const p = getProf();
  document.getElementById("lblProfHint").textContent = p === 0 ? t("hintFast") : (p === 2 ? t("hintDeep") : t("hintBalanced"));
}
function updateScanBtn() {
  const b = document.getElementById("btnScan");
  b.textContent = state.busy ? t("btnStop") : t("btnScan");
  b.classList.toggle("primary", !state.busy);
  b.classList.toggle("danger", state.busy);
}

function renderAdapters() {
  const sel = document.getElementById("adpSel");
  sel.textContent = "";
  const list = state.adapters || [];
  if (!list.length) {
    sel.appendChild(el("option", "", t("adpNone")));
    return;
  }
  list.forEach((a, idx) => {
    const o = el("option", "", a.Display); o.value = idx;
    sel.appendChild(o);
  });
  const inp = document.getElementById("inpTarget");
  if (!inp.value.trim() && list[0]) inp.value = list[0].CIDR;
  updateTargetHint();
}
function updateTargetHint() {
  const sel = document.getElementById("adpSel");
  const idx = +sel.value;
  const a = (state.adapters || [])[idx];
  const elH = document.getElementById("lblTargetInfo");
  elH.textContent = a ? (a.Alias + "  |  MAC: " + a.MAC + "  |  " + a.CIDR) : "";
}

function renderCharts() {
  const rows = state.rows || [];
  const wrap = document.getElementById("analyticsWrap");
  if (!rows.length) { wrap.style.display = "none"; return; }
  wrap.style.display = "block";

  const hi = rows.filter(r => r.Risk === "High").length;
  const med = rows.filter(r => r.Risk === "Medium").length;
  const low = rows.filter(r => r.Risk === "Low").length;
  const nw = rows.filter(r => r.IsNew).length;
  const prt = rows.filter(r => r.OS === "Printer" || r.IsPrinterMib).length;
  const unk = rows.filter(r => r.IsUnknown).length;

  const kpiRow = document.getElementById("kpiRow");
  kpiRow.textContent = "";
  const kpis = [
    ["statTotal", rows.length, ""], ["statHigh", hi, "high"], ["statMed", med, "med"],
    ["statLow", low, "low"], ["statNew", nw, "new"], ["statPrinters", prt, ""]
  ];
  if (unk > 0) kpis.push(["statUnknown", unk, "high"]);
  kpis.forEach(k => {
    const c = el("div", "kpi " + k[2]);
    c.appendChild(el("div", "k", t(k[0])));
    c.appendChild(el("div", "v", k[1]));
    kpiRow.appendChild(c);
  });

  // Risk Donut SVG
  const tot = Math.max(1, rows.length), C = 2 * Math.PI * 36;
  const segs = [{ k:"riskHigh", v:hi, c:"var(--bad)" }, { k:"riskMed", v:med, c:"var(--warn)" }, { k:"riskLow", v:low, c:"var(--ok)" }];
  let off = 0, circles = "";
  segs.forEach(s => {
    if (s.v <= 0) return;
    const len = (s.v / tot) * C;
    circles += '<circle cx="46" cy="46" r="36" fill="none" stroke="' + s.c + '" stroke-width="11" stroke-dasharray="' + len.toFixed(1) + ' ' + C.toFixed(1) + '" stroke-dashoffset="' + (-off).toFixed(1) + '"/>';
    off += len;
  });
  const chR = document.getElementById("chRisk");
  chR.innerHTML = '<svg width="92" height="92" viewBox="0 0 92 92" style="transform:rotate(-90deg);flex-shrink:0"><circle cx="46" cy="46" r="36" fill="none" stroke="var(--grid-line)" stroke-width="11"/>' + circles + '</svg><div class="leg" id="chRLeg"></div>';
  const leg = document.getElementById("chRLeg");
  segs.forEach(s => {
    const it = el("div", "leg-it");
    const dt = el("span", "dot"); dt.style.background = s.c;
    it.appendChild(dt); it.appendChild(el("span", "", t(s.k) + ": " + s.v));
    leg.appendChild(it);
  });

  function countBars(id, prop) {
    const map = {};
    rows.forEach(r => { const k = r[prop] || "Unknown"; map[k] = (map[k] || 0) + 1; });
    const arr = Object.keys(map).map(k => ({ n:k, c:map[k] })).sort((a,b) => b.c - a.c).slice(0, 6);
    const mx = Math.max(1, ...arr.map(x => x.c));
    const box = document.getElementById(id); box.textContent = "";
    arr.forEach(x => {
      const row = el("div", "hb-row");
      const nm = el("span", "hb-nm", x.n); nm.title = x.n;
      const tr = el("span", "hb-tr");
      const fl = el("span", "hb-fl"); fl.style.width = Math.round((x.c / mx) * 100) + "%";
      tr.appendChild(fl);
      row.appendChild(nm); row.appendChild(tr); row.appendChild(el("span", "hb-v", x.c));
      box.appendChild(row);
    });
  }
  countBars("chOS", "OS");
  countBars("chVen", "Vendor");

  const lowT = rows.filter(r => r.HasLowToner).map(r => r.IPAddress + " (" + r.Hostname + "): " + r.Toner);
  const bLT = document.getElementById("boxLowToner");
  bLT.classList.toggle("show", lowT.length > 0);
  document.getElementById("txtLowToner").textContent = lowT.join("  |  ");

  const tlsW = rows.filter(r => r.TlsCert && (r.TlsCert.IsExpired || r.TlsCert.ExpiringSoon)).map(r => r.IPAddress + " [" + r.TlsCert.Subject + "] — " + (r.TlsCert.IsExpired ? ("EXPIRED " + r.TlsCert.ExpiryDate) : (r.TlsCert.DaysLeft + "d")));
  const bTW = document.getElementById("boxTlsWarn");
  bTW.classList.toggle("show", tlsW.length > 0);
  document.getElementById("txtTlsWarn").textContent = tlsW.join("  |  ");
}

function renderTable() {
  const q = document.getElementById("q").value.trim().toLowerCase();
  const tbody = document.getElementById("tbody");
  tbody.textContent = "";
  let list = (state.rows || []).slice();
  list = list.filter(r => {
    if (curFilter === "new" && !r.IsNew) return false;
    if (curFilter === "printer" && r.OS !== "Printer" && !r.IsPrinterMib) return false;
    if (curFilter === "unknown" && !r.IsUnknown) return false;
    if ((curFilter === "High" || curFilter === "Medium" || curFilter === "Low") && r.Risk !== curFilter) return false;
    if (q) {
      const hay = (r.IPAddress + " " + r.Hostname + " " + (r.Alias||"") + " " + r.MACAddress + " " + r.Vendor + " " + r.OS + " " + (r.OpenPorts||[]).join(",") + " " + r.Banner + " " + r.Toner).toLowerCase();
      if (hay.indexOf(q) < 0) return false;
    }
    return true;
  });
  list.sort((a, b) => {
    let d = 0;
    if (sortKey === "ip" || sortKey === "no") d = ipNum(a.IPAddress) - ipNum(b.IPAddress);
    else d = String(a[sortKey] || "").localeCompare(String(b[sortKey] || ""));
    return sortAsc ? d : -d;
  });

  list.forEach((r, idx) => {
    const tr = el("tr");
    tr.addEventListener("click", e => { if (e.target.tagName !== "BUTTON") openDetails(r); });
    tr.appendChild(el("td", "", idx + 1));
    tr.appendChild(el("td", "mono", r.IPAddress));
    const hName = r.Alias ? (r.Alias + " (" + r.Hostname + ")") : r.Hostname;
    tr.appendChild(el("td", "", hName));
    tr.appendChild(el("td", "mono", r.MACAddress));
    tr.appendChild(el("td", "", r.Vendor));
    tr.appendChild(el("td", "", r.OS));
    tr.appendChild(el("td", "mono", (r.OpenPorts && r.OpenPorts.length) ? r.OpenPorts.join(", ") : t("none")));
    const rKey = r.Risk === "High" ? "riskHigh" : (r.Risk === "Medium" ? "riskMed" : "riskLow");
    tr.appendChild(el("td", "r-" + r.Risk, t(rKey)));

    // Toner column
    const tdT = el("td");
    if ((r.Supplies && r.Supplies.length) || (r.PageCount !== null && r.PageCount >= 0)) {
      const box = el("div", "toner-list");
      (r.Supplies || []).forEach(sp => {
        const pct = sp.Percent;
        const low = pct >= 0 && pct <= 15 && sp.SupplyType !== 4;
        const rw = el("div", "t-row" + (low ? " t-low" : "")); rw.title = sp.Name;
        rw.appendChild(el("span", "t-nm", sp.Name));
        const bar = el("span", "t-bar");
        const fl = el("span", "t-fill " + (pct === -3 ? "t-ok" : ("t-" + sp.ColorKey)));
        fl.style.width = (pct >= 0 ? Math.min(100, pct) : (pct === -3 ? 100 : 0)) + "%";
        bar.appendChild(fl); rw.appendChild(bar);
        rw.appendChild(el("span", "t-val", pct >= 0 ? (pct + "%") : (pct === -3 ? t("tonerOk") : t("tonerUnk"))));
        box.appendChild(rw);
      });
      if (r.PageCount !== null && r.PageCount >= 0) box.appendChild(el("div", "t-pg", t("pagesLbl", r.PageCount.toLocaleString())));
      tdT.appendChild(box);
    } else tdT.textContent = "-";
    tr.appendChild(tdT);

    // TLS column
    const tdC = el("td");
    if (r.TlsCert && r.TlsCert.Valid) {
      const c = r.TlsCert;
      tdC.className = c.IsExpired ? "tls-bad" : (c.ExpiringSoon ? "tls-warn" : "tls-ok");
      tdC.textContent = c.IsExpired ? (t("tlsExpired") + " (" + c.ExpiryDate + ")") : (c.ExpiryDate + " (" + t("tlsSoon", c.DaysLeft) + ")");
      tdC.title = "CN=" + c.Subject + " | " + c.Issuer;
    } else tdC.textContent = "-";
    tr.appendChild(tdC);

    tr.appendChild(el("td", "", r.Banner || ""));
    const tdS = el("td");
    if (r.IsUnknown) { tdS.className = "tag-unk"; tdS.textContent = t("diffTagUnk"); }
    else if (r.Trusted) { tdS.className = "tag-trust"; tdS.textContent = t("diffTagTrusted"); }
    else if (r.IsNew) { tdS.className = "tag-new"; tdS.textContent = t("diffTagNew"); }
    else tdS.textContent = "-";
    tr.appendChild(tdS);

    const tdA = el("td");
    const bD = el("button", "mini-btn", t("webOpenBtn"));
    bD.addEventListener("click", () => openDetails(r));
    tdA.appendChild(bD);
    tr.appendChild(tdA);
    tbody.appendChild(tr);
  });

  const empty = document.getElementById("emptyMsg");
  if ((state.rows || []).length === 0) { empty.style.display = "block"; empty.textContent = t("webNoScanYet"); }
  else if (list.length === 0) { empty.style.display = "block"; empty.textContent = t("noMatches"); }
  else empty.style.display = "none";
  document.getElementById("cntLbl").textContent = (state.rows || []).length ? t("showingCount", list.length, state.rows.length) : "";
}

function renderAll() { renderCharts(); renderTable(); }

let modalCleanup = null;
function showModal(title, sub, bodyEl, footerBtns, wide) {
  if (modalCleanup) { try { modalCleanup(); } catch(e){} modalCleanup = null; }
  const box = document.getElementById("modalBox");
  box.className = wide ? "modal wide" : "modal";
  box.textContent = "";
  const hdr = el("div", "m-hdr");
  const hl = el("div");
  hl.appendChild(el("h2", "", title));
  if (sub) hl.appendChild(el("div", "m-sub", sub));
  const x = el("button", "ctrl-btn icon-btn", "\u2715"); x.addEventListener("click", closeModal);
  hdr.appendChild(hl); hdr.appendChild(x); box.appendChild(hdr);
  box.appendChild(bodyEl);
  const ftr = el("div", "m-ftr");
  (footerBtns || []).forEach(b => ftr.appendChild(b));
  const cl = el("button", "ctrl-btn", t("btnCloseDlg")); cl.addEventListener("click", closeModal);
  ftr.appendChild(cl);
  box.appendChild(ftr);
  document.getElementById("modalBg").classList.add("open");
}
function closeModal() {
  if (modalCleanup) { try { modalCleanup(); } catch(e){} modalCleanup = null; }
  clearInterval(diagTmr); diagTmr = null;
  clearInterval(deepTmr); deepTmr = null;
  if (!state.stopped) {
    api("/api/diag/stop", "POST", {}).catch(()=>{});
    api("/api/deep/stop", "POST", {}).catch(()=>{});
  }
  document.getElementById("modalBg").classList.remove("open");
}

function openDetails(r) {
  const wrap = el("div");
  const kv = el("div", "kv-grid");
  const addKv = (k, v, cls) => { kv.appendChild(el("div", "kv-k", k)); kv.appendChild(el("div", "kv-v " + (cls||""), v)); };
  addKv(t("colIP"), r.IPAddress, "mono");
  addKv(t("colHost"), r.Hostname);
  addKv(t("colMAC"), r.MACAddress, "mono");
  addKv(t("colVendor"), r.Vendor);
  addKv(t("colOS"), r.OS);
  addKv(t("detPing"), r.PingBlocked ? t("detPingBlocked") : t("detTtlMs", r.TTL, r.LatencyMs));
  addKv(t("colPorts"), (r.OpenPorts && r.OpenPorts.length) ? r.OpenPorts.join(", ") : t("none"), "mono");
  addKv(t("colRisk"), t(r.Risk === "High" ? "riskHigh" : (r.Risk === "Medium" ? "riskMed" : "riskLow")), "r-" + r.Risk);
  if (r.Discovery) addKv(t("detDiscovery"), r.Discovery);
  if (r.TlsCert && r.TlsCert.Valid) addKv(t("detTlsCert"), t("detTlsVal", r.TlsCert.Subject, r.TlsCert.Issuer, r.TlsCert.ExpiryDate, r.TlsCert.DaysLeft), r.TlsCert.IsExpired ? "tls-bad" : (r.TlsCert.ExpiringSoon ? "tls-warn" : "tls-ok"));
  if (r.Alias || r.Trusted || r.IsUnknown || r.Note) addKv(t("detInventory"), [r.Alias, r.Location ? ("["+r.Location+"]") : "", r.Trusted ? t("detTrusted") : (r.IsUnknown ? t("detUnauthorized") : ""), r.Note].filter(Boolean).join(" · "));
  wrap.appendChild(kv);

  if ((r.Supplies && r.Supplies.length) || (r.PageCount !== null && r.PageCount >= 0)) {
    wrap.appendChild(el("div", "lbl", t("detToner")));
    if (r.PageCount !== null && r.PageCount >= 0) wrap.appendChild(el("div", "hint", t("detPages") + ": " + r.PageCount.toLocaleString()));
    const tl = el("div", "toner-list"); tl.style.marginTop = "6px";
    (r.Supplies || []).forEach(sp => {
      const pct = sp.Percent, low = pct >= 0 && pct <= 15 && sp.SupplyType !== 4;
      const rw = el("div", "t-row" + (low ? " t-low" : ""));
      const nm = el("span", "t-nm", sp.Name); nm.style.width = "180px"; rw.appendChild(nm);
      const bar = el("span", "t-bar"); bar.style.height = "9px";
      const fl = el("span", "t-fill " + (pct === -3 ? "t-ok" : ("t-" + sp.ColorKey)));
      fl.style.width = (pct >= 0 ? Math.min(100, pct) : (pct === -3 ? 100 : 0)) + "%";
      bar.appendChild(fl); rw.appendChild(bar);
      rw.appendChild(el("span", "t-val", pct >= 0 ? (pct + "%") : (pct === -3 ? t("tonerOk") : t("tonerUnk"))));
      tl.appendChild(rw);
    });
    wrap.appendChild(tl);
  }

  if (r.Banner) { wrap.appendChild(el("div", "lbl", t("colBanner"))); wrap.appendChild(el("div", "term", r.Banner)); }

  const rMap = { telnet:"detRiskTelnet", ftp:"detRiskFtp", rdp:"detRiskRdp", smbc:"detRiskSmbC", vnc:"detRiskVnc", redis:"detRiskRedis", db:"detRiskDb", tlsexp:"detRiskTlsExp" };
  wrap.appendChild(el("div", "lbl", t("detRiskWhy")));
  const rTxt = (r.RiskReasons && r.RiskReasons.length) ? r.RiskReasons.map(k => "• " + t(rMap[k] || k)).join("\n") : t("detRiskNone");
  wrap.appendChild(el("div", "hint", rTxt));

  wrap.appendChild(el("div", "lbl", t("webQuickConn")));
  const acts = el("div", "act-grid");
  const mkAct = (label, fn) => { const b = el("button", "ctrl-btn", label); b.addEventListener("click", fn); acts.appendChild(b); };
  mkAct("HTTP", () => window.open("http://" + r.IPAddress, "_blank"));
  mkAct("HTTPS", () => window.open("https://" + r.IPAddress, "_blank"));
  mkAct("RDP", () => openRdpModal(r.IPAddress));
  mkAct("SSH", () => api("/api/launch", "POST", { kind:"ssh", ip:r.IPAddress }).then(res => toast(res.ok ? ("SSH -> " + r.IPAddress) : (res.error || "Error"))).catch(e => toast(e.message)));
  mkAct("SMB", () => api("/api/launch", "POST", { kind:"smb", ip:r.IPAddress }).then(res => toast(res.ok ? ("SMB -> \\\\" + r.IPAddress) : (res.error || "Error"))).catch(e => toast(e.message)));
  mkAct(t("diagPing") + " / " + t("diagTrace"), () => openDiag(r.IPAddress));
  mkAct(t("dlgDeep"), () => openDeep(r.IPAddress));
  if (r.MACAddress && r.MACAddress !== "N/A") {
    mkAct("Wake-on-LAN", () => api("/api/wol", "POST", { mac:r.MACAddress, bcast:"" }).then(() => toast(t("wolSent", r.MACAddress))));
    mkAct(t("mnuEditInv"), () => openEditInv(r.MACAddress, r.IPAddress));
  }
  wrap.appendChild(acts);

  const cpRow = el("div", "act-grid");
  const mkCp = (label, val) => { const b = el("button", "mini-btn", label); b.onclick = () => copyText(val, label); cpRow.appendChild(b); };
  mkCp(t("mnuCopyIP"), r.IPAddress);
  if (r.MACAddress && r.MACAddress !== "N/A") mkCp(t("mnuCopyMAC"), r.MACAddress);
  if (r.Hostname && r.Hostname !== "N/A") mkCp(t("mnuCopyHost"), r.Hostname);
  const fullRow = [r.IPAddress, r.Hostname, r.MACAddress, r.Vendor, r.OS, (r.OpenPorts||[]).join(", "), r.Risk, r.Toner || "", r.Banner || ""].join("\t");
  mkCp(t("mnuCopyRow"), fullRow);
  wrap.appendChild(cpRow);

  showModal(t("dlgDetails"), t("detSub", r.IPAddress), wrap, []);
}

function openRdpModal(ip) {
  const wrap = el("div");
  wrap.appendChild(el("label", "lbl", t("rdpPortLbl")));
  const pInp = el("input", "inp");
  pInp.type = "number"; pInp.min = "1"; pInp.max = "65535"; pInp.value = "3389";
  wrap.appendChild(pInp);
  const doGo = async () => {
    const raw = pInp.value.trim();
    const p = raw === "" ? 3389 : parseInt(raw, 10);
    if (!Number.isInteger(p) || p < 1 || p > 65535) { toast(t("rdpBadPort")); pInp.focus(); pInp.select(); return; }
    try {
      const res = await api("/api/launch", "POST", { kind:"rdp", ip:ip, port:p });
      if (res && res.ok) { closeModal(); toast("RDP -> " + ip + ":" + p); }
      else toast((res && res.error) || "RDP error");
    } catch(e) { toast(e.message); }
  };
  pInp.addEventListener("keydown", e => { if (e.key === "Enter") { e.preventDefault(); doGo(); } });
  const bGo = el("button", "ctrl-btn primary", t("rdpConnect"));
  bGo.addEventListener("click", doGo);
  showModal(t("dlgRdp"), t("rdpSub", ip), wrap, [bGo]);
  setTimeout(() => { pInp.focus(); pInp.select(); }, 30);
}

function openDiag(ip) {
  const wrap = el("div");
  let mode = "ping";
  const top = el("div", "row-in");
  const seg = el("div", "seg"); seg.style.width = "300px";
  const b1 = el("button", "active", t("diagPing")), b2 = el("button", "", t("diagTrace"));
  b1.onclick = () => { mode="ping"; b1.classList.add("active"); b2.classList.remove("active"); };
  b2.onclick = () => { mode="trace"; b2.classList.add("active"); b1.classList.remove("active"); };
  seg.appendChild(b1); seg.appendChild(b2);
  const bRun = el("button", "ctrl-btn primary", t("diagStart"));
  top.appendChild(seg); top.appendChild(bRun); wrap.appendChild(top);
  const term = el("div", "term", ""); wrap.appendChild(term);
  let active = false;
  const stopD = async () => {
    clearInterval(diagTmr); diagTmr = null; active = false;
    bRun.textContent = t("diagStart"); bRun.classList.add("primary"); bRun.classList.remove("danger");
    await api("/api/diag/stop", "POST", {}).catch(()=>{});
  };
  const startD = async () => {
    term.textContent = ""; active = true;
    bRun.textContent = t("diagStop"); bRun.classList.remove("primary"); bRun.classList.add("danger");
    await api("/api/diag/start", "POST", { ip, mode });
    diagTmr = setInterval(async () => {
      try {
        const d = await api("/api/diag/poll");
        if (d.chunk) { term.textContent += d.chunk; term.scrollTop = term.scrollHeight; }
        if (!d.running) stopD();
      } catch { stopD(); }
    }, 250);
  };
  bRun.onclick = () => active ? stopD() : startD();
  showModal(t("dlgDiag"), t("diagSub", ip), wrap, []);
  startD();
}

function openDeep(ip) {
  const wrap = el("div");
  const top = el("div", "row-in");
  const inp = el("input", "inp mono"); inp.value = "1-1024";
  const bGo = el("button", "ctrl-btn primary", t("deepStart")); bGo.style.minWidth = "120px";
  top.appendChild(inp); top.appendChild(bGo); wrap.appendChild(top);
  const gb = el("div", "gbar"); gb.style.marginTop = "10px";
  const gf = el("span", "gfill"); gb.appendChild(gf); wrap.appendChild(gb);
  const st = el("div", "hint", ""); wrap.appendChild(st);
  const term = el("div", "term", ""); wrap.appendChild(term);
  let active = false;
  const startP = async () => {
    const m = inp.value.trim().match(/^(\d{1,5})\s*-\s*(\d{1,5})$/);
    if (!m || +m[1] < 1 || +m[2] > 65535 || +m[1] > +m[2]) { toast(t("deepBadRange")); return; }
    active = true; term.textContent = ""; gf.style.width = "0%";
    bGo.textContent = t("diagStop"); bGo.classList.remove("primary"); bGo.classList.add("danger");
    await api("/api/deep/start", "POST", { ip, p1:+m[1], p2:+m[2] });
    deepTmr = setInterval(async () => {
      try {
        const d = await api("/api/deep/poll");
        const pct = d.total > 0 ? Math.round((d.scanned / d.total) * 100) : 0;
        gf.style.width = pct + "%";
        st.textContent = d.done ? t("deepDone", (d.open||[]).length, d.elapsed) : t("deepScanning", +m[1], +m[2], d.scanned, d.total);
        if (d.done) {
          clearInterval(deepTmr); deepTmr = null; active = false; gf.style.width = "100%";
          bGo.textContent = t("deepStart"); bGo.classList.add("primary"); bGo.classList.remove("danger");
          term.textContent = (d.open && d.open.length) ? d.open.map(x => "TCP/" + String(x.port).padEnd(6) + " OPEN   " + x.svc).join("\n") : t("deepNone");
        }
      } catch { clearInterval(deepTmr); deepTmr = null; active = false; }
    }, 180);
  };
  bGo.onclick = () => { if (active) api("/api/deep/stop", "POST", {}); else startP(); };
  showModal(t("dlgDeep"), t("deepSub", ip), wrap, []);
}

function openSettings() {
  const s = state.settings || {};
  const wrap = el("div");
  wrap.appendChild(el("label", "lbl", t("setPortPreset")));
  const seg = el("div", "seg");
  let preset = s.portPreset || 0;
  [t("setPresStd"), t("setPresExt"), t("setPresCustom")].forEach((tx, idx) => {
    const b = el("button", idx === preset ? "active" : "", tx);
    b.onclick = () => { preset = idx; seg.querySelectorAll("button").forEach((x,j)=>x.classList.toggle("active", j===idx)); fC.disabled = (idx !== 2); };
    seg.appendChild(b);
  });
  wrap.appendChild(seg);
  wrap.appendChild(el("label", "lbl", t("setCustomLbl")));
  const fC = el("input", "inp mono"); fC.value = s.customPorts || "21,22,23,80,443,445,3306,3389,5900,8080,9100"; fC.disabled = (preset !== 2);
  wrap.appendChild(fC);
  wrap.appendChild(el("label", "lbl", t("setSnmpLbl")));
  const fS = el("input", "inp mono"); fS.value = s.snmpCommunity || "public";
  wrap.appendChild(fS);
  const tgl = el("div", "tg-list");
  const mkT = (key, val) => { const l = el("label", "tg"); const i = el("input"); i.type="checkbox"; i.checked = !!val; l.appendChild(i); l.appendChild(el("span","",t(key))); tgl.appendChild(l); return i; };
  const tRes = mkT("setTgResolve", s.doResolve !== false);
  const tMdn = mkT("setTgMdns", s.doMdns !== false);
  const tTls = mkT("setTgTls", s.doTls !== false);
  wrap.appendChild(tgl);
  const bSave = el("button", "ctrl-btn primary", t("btnOK"));
  bSave.onclick = async () => {
    const payload = { portPreset:preset, customPorts:fC.value.trim(), snmpCommunity:fS.value.trim()||"public", doResolve:tRes.checked, doMdns:tMdn.checked, doTls:tTls.checked };
    await api("/api/settings", "POST", payload);
    state.settings = payload;
    closeModal(); toast(t("setSaved"));
  };
  showModal(t("dlgSettings"), t("setSub"), wrap, [bSave]);
}

function openEditInv(mac, subIp) {
  const cur = (state.inventory || {})[mac] || { Alias:"", Location:"", Note:"", Trusted:true };
  const wrap = el("div");
  wrap.appendChild(el("label", "lbl", t("invAlias"))); const f1 = el("input", "inp"); f1.value = cur.Alias || ""; wrap.appendChild(f1);
  wrap.appendChild(el("label", "lbl", t("invLocation"))); const f2 = el("input", "inp"); f2.value = cur.Location || ""; wrap.appendChild(f2);
  wrap.appendChild(el("label", "lbl", t("invNote"))); const f3 = el("input", "inp"); f3.value = cur.Note || ""; wrap.appendChild(f3);
  const lT = el("label", "tg"); lT.style.marginTop = "12px"; const cT = el("input"); cT.type = "checkbox"; cT.checked = !!cur.Trusted;
  lT.appendChild(cT); lT.appendChild(el("span", "", t("invTrusted"))); wrap.appendChild(lT);
  const bRem = el("button", "ctrl-btn", t("invRemove"));
  bRem.onclick = async () => {
    const d = await api("/api/inventory", "POST", { action:"remove", mac });
    state.inventory = d.inventory; state.rows = d.rows; renderAll(); closeModal();
  };
  const bSv = el("button", "ctrl-btn primary", t("btnOK"));
  bSv.onclick = async () => {
    const d = await api("/api/inventory", "POST", { action:"save", mac, alias:f1.value.trim(), location:f2.value.trim(), note:f3.value.trim(), trusted:cT.checked });
    state.inventory = d.inventory; state.rows = d.rows; renderAll(); closeModal();
  };
  showModal(t("dlgInv"), mac + (subIp ? (" · " + subIp) : ""), wrap, [bRem, bSv]);
}

async function openInventoryMgr() {
  if (!state.stopped) {
    try {
      const sync = await api("/api/inventory", "POST", { action:"list" });
      if (sync && sync.inventory) { state.inventory = sync.inventory; state.rows = sync.rows || state.rows; renderAll(); }
    } catch(e){}
  }
  const wrap = el("div");
  wrap.appendChild(el("div", "hint", t("invHint")));
  const tw = el("div", "tbl-wrap"); tw.style.marginTop = "10px";
  const tb = el("table");
  const th = el("thead"); const trH = el("tr");
  const thChk = el("th"); thChk.style.width = "32px";
  const chkAll = el("input"); chkAll.type = "checkbox"; chkAll.style.cursor = "pointer";
  thChk.appendChild(chkAll); trH.appendChild(thChk);
  [t("colMAC"), t("invColAlias"), t("invColLoc"), t("invColTrust"), t("invColNote"), ""].forEach(x => trH.appendChild(el("th", "", x)));
  th.appendChild(trH); tb.appendChild(th);
  const body = el("tbody");
  tb.appendChild(body); tw.appendChild(tb); wrap.appendChild(tw);

  const bRemSel = el("button", "ctrl-btn danger", t("invRemove")); bRemSel.disabled = true;
  const bAll = el("button", "ctrl-btn primary", t("invTrustAll")); bAll.disabled = !(state.rows && state.rows.length);

  let keys = [];
  let selected = new Set();
  let lastIdx = -1;

  const syncSelection = () => {
    const trs = body.querySelectorAll("tr[data-mac]");
    trs.forEach(tr => {
      const m = tr.getAttribute("data-mac");
      const on = selected.has(m);
      tr.classList.toggle("inv-sel", on);
      const cb = tr.querySelector("input[type='checkbox']");
      if (cb) cb.checked = on;
    });
    chkAll.checked = keys.length > 0 && selected.size === keys.length;
    chkAll.indeterminate = selected.size > 0 && selected.size < keys.length;
    bRemSel.disabled = selected.size === 0;
    bRemSel.textContent = selected.size > 1 ? (t("invRemove") + " (" + selected.size + ")") : t("invRemove");
  };

  const removeMacs = async (macList) => {
    if (!macList || !macList.length) return;
    const d = await api("/api/inventory", "POST", { action:"removeMany", macs:macList });
    state.inventory = d.inventory; state.rows = d.rows; renderAll();
    macList.forEach(m => selected.delete(m));
    rebuildRows();
    toast(t("invSaved", d.trustedCount));
  };

  const toggleIndex = (idx, shiftKey, forceState) => {
    if (shiftKey && lastIdx >= 0 && lastIdx < keys.length) {
      const lo = Math.min(lastIdx, idx), hi = Math.max(lastIdx, idx);
      const want = forceState !== undefined ? forceState : !selected.has(keys[idx]);
      for (let i = lo; i <= hi; i++) { if (want) selected.add(keys[i]); else selected.delete(keys[i]); }
    } else {
      const m = keys[idx];
      const want = forceState !== undefined ? forceState : !selected.has(m);
      if (want) selected.add(m); else selected.delete(m);
    }
    lastIdx = idx;
    syncSelection();
  };

  const rebuildRows = () => {
    body.textContent = "";
    keys = Object.keys(state.inventory || {}).sort();
    selected = new Set(Array.from(selected).filter(m => state.inventory && state.inventory[m]));
    lastIdx = -1;
    if (!keys.length) {
      const tr = el("tr"); const td = el("td", "empty", t("invNone")); td.colSpan = 7; td.style.display = "table-cell"; tr.appendChild(td); body.appendChild(tr);
      syncSelection();
      return;
    }
    keys.forEach((m, idx) => {
      const e = state.inventory[m];
      const tr = el("tr"); tr.setAttribute("data-mac", m);
      const tdC = el("td");
      const cb = el("input"); cb.type = "checkbox"; cb.style.cursor = "pointer";
      cb.addEventListener("click", ev => { ev.stopPropagation(); toggleIndex(idx, ev.shiftKey, cb.checked); });
      tdC.appendChild(cb); tr.appendChild(tdC);
      tr.appendChild(el("td", "mono", m)); tr.appendChild(el("td", "", e.Alias)); tr.appendChild(el("td", "", e.Location));
      tr.appendChild(el("td", "", e.Trusted ? t("btnYes") : t("btnNo"))); tr.appendChild(el("td", "", e.Note));
      const td = el("td");
      const ac = el("div", "act-cell");
      const bEd = el("button", "mini-btn", t("webEditBtn"));
      bEd.onclick = ev => { ev.stopPropagation(); openEditInv(m, ""); };
      const bRm = el("button", "mini-btn danger", t("invRemove"));
      bRm.onclick = ev => { ev.stopPropagation(); removeMacs([m]); };
      ac.appendChild(bEd); ac.appendChild(bRm); td.appendChild(ac); tr.appendChild(td);
      tr.addEventListener("click", ev => {
        if (ev.shiftKey) { try { window.getSelection().removeAllRanges(); } catch(e){} }
        toggleIndex(idx, ev.shiftKey);
      });
      body.appendChild(tr);
    });
    syncSelection();
  };

  chkAll.onclick = () => {
    if (chkAll.checked) keys.forEach(m => selected.add(m)); else selected.clear();
    syncSelection();
  };
  bRemSel.onclick = () => removeMacs(Array.from(selected));
  bAll.onclick = async () => {
    const d = await api("/api/inventory", "POST", { action:"trustAll" });
    state.inventory = d.inventory; state.rows = d.rows; renderAll();
    rebuildRows();
    toast(t("invSaved", d.trustedCount));
  };

  rebuildRows();
  showModal(t("dlgInv"), t("invSub"), wrap, [bAll, bRemSel], true);

  const onKey = ev => {
    const tag = (document.activeElement && document.activeElement.tagName) || "";
    if (tag === "INPUT" && document.activeElement.type !== "checkbox") return;
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "a") {
      ev.preventDefault();
      keys.forEach(m => selected.add(m));
      syncSelection();
    } else if (ev.key === "Delete" && selected.size > 0) {
      ev.preventDefault();
      removeMacs(Array.from(selected));
    }
  };
  document.addEventListener("keydown", onKey);
  modalCleanup = () => document.removeEventListener("keydown", onKey);
}

function openWol() {
  const wrap = el("div");
  wrap.appendChild(el("label", "lbl", t("wolPick")));
  const sel = el("select", "inp");
  const items = [];
  const seen = {};
  (state.rows || []).forEach(r => { if (r.MACAddress && r.MACAddress !== "N/A" && !seen[r.MACAddress]) { seen[r.MACAddress]=1; items.push({ mac:r.MACAddress, lbl:(r.Alias||r.Hostname||r.IPAddress) + " · " + r.MACAddress }); } });
  Object.keys(state.inventory || {}).forEach(m => { if (!seen[m]) { seen[m]=1; items.push({ mac:m, lbl:(state.inventory[m].Alias||m) + " · " + m }); } });
  items.forEach(it => { const o = el("option", "", it.lbl); o.value = it.mac; sel.appendChild(o); });
  wrap.appendChild(sel);
  wrap.appendChild(el("label", "lbl", t("wolMac")));
  const fM = el("input", "inp mono"); fM.value = items[0] ? items[0].mac : ""; wrap.appendChild(fM);
  sel.onchange = () => { fM.value = sel.value; };
  wrap.appendChild(el("label", "lbl", t("wolBcast")));
  const fB = el("input", "inp mono"); fB.placeholder = "255.255.255.255"; wrap.appendChild(fB);
  const bSend = el("button", "ctrl-btn primary", t("wolSend"));
  bSend.onclick = async () => {
    try {
      const r = await api("/api/wol", "POST", { mac:fM.value.trim(), bcast:fB.value.trim() });
      toast(r.ok ? t("wolSent", fM.value.trim()) : t("wolBadMac"));
    } catch { toast(t("wolBadMac")); }
  };
  showModal(t("dlgWol"), t("wolSub"), wrap, [bSend]);
}

function openWatch() {
  const wrap = el("div");
  wrap.appendChild(el("label", "lbl", t("watchInt")));
  const seg = el("div", "seg");
  let selMin = state.watchMin || 5;
  [1, 5, 15, 30].forEach(m => {
    const b = el("button", m === selMin ? "active" : "", String(m));
    b.onclick = () => { selMin = m; seg.querySelectorAll("button").forEach(x=>x.classList.toggle("active", +x.textContent===m)); };
    seg.appendChild(b);
  });
  wrap.appendChild(seg);
  const lS = el("label", "tg"); lS.style.marginTop = "12px";
  const cS = el("input"); cS.type = "checkbox"; cS.checked = state.watchSound !== false;
  lS.appendChild(cS); lS.appendChild(el("span", "", t("watchSound")));
  wrap.appendChild(lS);
  if (state.watchOn) {
    const rem = Math.max(0, Math.ceil((state.watchNext - Date.now()) / 1000));
    const mm = String(Math.floor(rem/60)).padStart(2,"0"), ss = String(rem%60).padStart(2,"0");
    const stInfo = el("div", "hint", t("watchActive", state.watchMin, mm + ":" + ss));
    stInfo.style.color = "var(--acc2)";
    wrap.appendChild(stInfo);
  }
  const bGo = el("button", "ctrl-btn " + (state.watchOn ? "danger" : "primary"), state.watchOn ? t("watchStop") : t("watchStart"));
  bGo.onclick = () => {
    if (state.watchOn) {
      state.watchOn = false; clearInterval(watchTmr); watchTmr = null; closeModal();
      if (!state.busy) updateDiffDetailText();
    } else {
      state.watchOn = true; state.watchMin = selMin; state.watchSound = cS.checked; state.watchNext = Date.now() + selMin * 60000;
      watchTmr = setInterval(() => {
        if (!state.watchOn || state.busy) return;
        const rem = Math.ceil((state.watchNext - Date.now()) / 1000);
        if (rem <= 0) { state.watchNext = Date.now() + state.watchMin * 60000; startOrStopScan(); }
        else { const mm = String(Math.floor(rem/60)).padStart(2,"0"), ss = String(rem%60).padStart(2,"0"); document.getElementById("lblDet").textContent = t("watchActive", state.watchMin, mm + ":" + ss); }
      }, 1000);
      closeModal();
      if (!state.busy) startOrStopScan();
    }
  };
  showModal(t("dlgWatch"), t("watchSub"), wrap, [bGo]);
}

function parseCsvRows(text) {
  const clean = text.replace(/^\uFEFF/, "");
  const rows = []; let row = [], cell = "", inQ = false;
  for (let i = 0; i < clean.length; i++) {
    const ch = clean[i];
    if (inQ) {
      if (ch === '"' && clean[i+1] === '"') { cell += '"'; i++; }
      else if (ch === '"') inQ = false;
      else cell += ch;
    } else {
      if (ch === '"') inQ = true;
      else if (ch === ',') { row.push(cell); cell = ""; }
      else if (ch === '\r') { /* skip */ }
      else if (ch === '\n') { row.push(cell); rows.push(row); row = []; cell = ""; }
      else cell += ch;
    }
  }
  if (cell.length || row.length) { row.push(cell); rows.push(row); }
  if (rows.length < 2) return [];
  const hdrs = rows[0].map(h => h.trim());
  return rows.slice(1).filter(r => r.some(x => x.trim())).map(r => {
    const o = {}; hdrs.forEach((h, idx) => { o[h] = (r[idx] || "").trim(); }); return o;
  });
}

function parseSnapshotText(name, text) {
  const map = {};
  const isJson = /\.json$/i.test(name) || text.trim().startsWith("{") || text.trim().startsWith("[");
  if (isJson) {
    const obj = JSON.parse(text);
    const arr = Array.isArray(obj) ? obj : (Array.isArray(obj.Hosts) ? obj.Hosts : []);
    arr.forEach(r => {
      if (!r || !r.IPAddress) return;
      const ports = Array.isArray(r.OpenPorts) ? r.OpenPorts.join(",") : String(r.OpenPorts || "");
      map[String(r.IPAddress)] = {
        IP: String(r.IPAddress), Host: String(r.Hostname || ""), MAC: String(r.MACAddress || ""),
        OS: String(r.OS || r.OSGuess || ""), Ports: ports, Risk: String(r.Risk || ""), Toner: String(r.Toner || r.TonerSummary || "")
      };
    });
  } else {
    parseCsvRows(text).forEach(r => {
      if (!r.IPAddress) return;
      map[r.IPAddress] = {
        IP: r.IPAddress, Host: r.Hostname || "", MAC: r.MACAddress || "",
        OS: r.OS || "", Ports: (r.OpenPorts || "").replace(/;/g, ","), Risk: r.Risk || "", Toner: r.Toner || ""
      };
    });
  }
  return map;
}

function openCompare() {
  const wrap = el("div");
  let mapA = null, mapB = null, useCurB = false;

  const mkPicker = (lblKey, isB) => {
    wrap.appendChild(el("label", "lbl", t(lblKey)));
    const row = el("div", "row-in");
    const inp = el("input", "inp mono"); inp.readOnly = true; inp.placeholder = "*.json / *.csv";
    const fIn = document.createElement("input"); fIn.type = "file"; fIn.accept = ".json,.csv"; fIn.style.display = "none";
    const bBr = el("button", "ctrl-btn", t("cmpBrowse")); bBr.onclick = () => fIn.click();
    fIn.onchange = async () => {
      const f = fIn.files && fIn.files[0]; if (!f) return;
      try {
        const txt = await f.text();
        const mp = parseSnapshotText(f.name, txt);
        if (isB) { mapB = mp; useCurB = false; } else { mapA = mp; }
        inp.value = f.name + " (" + Object.keys(mp).length + ")";
      } catch (e) { toast(e.message); }
    };
    row.appendChild(inp);
    if (isB) {
      const bCur = el("button", "ctrl-btn", t("cmpUseCurrent"));
      bCur.disabled = !(state.rows && state.rows.length);
      bCur.onclick = () => { useCurB = true; mapB = null; inp.value = "<CURRENT> (" + state.rows.length + ")"; };
      if (state.rows && state.rows.length) { useCurB = true; inp.value = "<CURRENT> (" + state.rows.length + ")"; }
      row.appendChild(bCur);
    }
    row.appendChild(bBr); row.appendChild(fIn);
    wrap.appendChild(row);
    return inp;
  };

  mkPicker("cmpFileA", false);
  mkPicker("cmpFileB", true);

  const bar = el("div", "row-in"); bar.style.marginTop = "12px"; bar.style.justifyContent = "space-between";
  const lSum = el("div", "hint", ""); lSum.style.color = "var(--acc2)"; lSum.style.fontWeight = "600"; lSum.style.margin = "0";
  const bRun = el("button", "ctrl-btn primary", t("cmpRun"));
  bar.appendChild(lSum); bar.appendChild(bRun); wrap.appendChild(bar);

  const term = el("div", "term", "");
  wrap.appendChild(term);

  bRun.onclick = () => {
    let bData = mapB;
    if (useCurB) {
      bData = {};
      (state.rows || []).forEach(r => {
        bData[r.IPAddress] = {
          IP: r.IPAddress, Host: r.Hostname || "", MAC: r.MACAddress || "",
          OS: r.OS || "", Ports: (r.OpenPorts || []).join(","), Risk: r.Risk || "", Toner: r.Toner || ""
        };
      });
    }
    if (!mapA || !bData) { toast(t("cmpNeedBoth")); return; }
    const allIps = Array.from(new Set([...Object.keys(mapA), ...Object.keys(bData)])).sort((a,b) => ipNum(a) - ipNum(b));
    const added = [], removed = [], changed = []; let same = 0;
    allIps.forEach(ip => {
      const a = mapA[ip], b = bData[ip];
      if (!a && b) added.push("  + " + ip.padEnd(16) + " " + b.Host + "  [" + b.MAC + "]  " + b.OS);
      else if (a && !b) removed.push("  - " + ip.padEnd(16) + " " + a.Host + "  [" + a.MAC + "]  " + a.OS);
      else {
        const diffs = [];
        if (a.MAC !== b.MAC) diffs.push("MAC: " + a.MAC + " -> " + b.MAC);
        if (a.Host !== b.Host) diffs.push("Host: " + a.Host + " -> " + b.Host);
        if (a.Ports !== b.Ports) diffs.push("Ports: [" + a.Ports + "] -> [" + b.Ports + "]");
        if (a.Risk !== b.Risk) diffs.push("Risk: " + a.Risk + " -> " + b.Risk);
        if (a.Toner !== b.Toner) diffs.push("Toner: " + a.Toner + " -> " + b.Toner);
        if (diffs.length) changed.push("  ~ " + ip.padEnd(16) + " " + diffs.join(" | "));
        else same++;
      }
    });
    lSum.textContent = t("cmpSummary", added.length, removed.length, changed.length, same);
    const out = [];
    if (added.length) { out.push(t("cmpAddedHdr") + " (" + added.length + ")"); out.push(...added, ""); }
    if (removed.length) { out.push(t("cmpRemovedHdr") + " (" + removed.length + ")"); out.push(...removed, ""); }
    if (changed.length) { out.push(t("cmpChangedHdr") + " (" + changed.length + ")"); out.push(...changed, ""); }
    term.textContent = out.length ? out.join("\n").trimEnd() : t("cmpNoDiff");
  };

  const bCopy = el("button", "ctrl-btn", t("diagCopy"));
  bCopy.onclick = () => { if (term.textContent) copyText(term.textContent, t("dlgCompare")); };
  showModal(t("dlgCompare"), t("cmpSub"), wrap, [bCopy], true);
}

async function openLog() {
  const txt = state.stopped ? "" : await api("/api/log").catch(() => "");
  const wrap = el("div");
  const term = el("div", "term", txt || "-");
  term.style.maxHeight = "420px";
  wrap.appendChild(term);

  const bClr = el("button", "ctrl-btn", t("btnClear"));
  bClr.disabled = state.stopped;
  bClr.onclick = async () => {
    await api("/api/log/clear", "POST", {}).catch(()=>{});
    term.textContent = "-";
  };
  const bSv = el("button", "ctrl-btn primary", t("btnSave"));
  bSv.onclick = () => {
    const content = term.textContent || "";
    const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const d = new Date();
    const pad = n => String(n).padStart(2, "0");
    const fn = "NetScan_Log_" + d.getFullYear() + pad(d.getMonth()+1) + pad(d.getDate()) + "_" + pad(d.getHours()) + pad(d.getMinutes()) + pad(d.getSeconds()) + ".log";
    const a = document.createElement("a"); a.href = url; a.download = fn;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  };
  showModal(t("logTitle"), "", wrap, [bClr, bSv], true);
}

function openAbout() {
  const wrap = el("div");
  const top = el("div", "row-in"); top.style.justifyContent = "space-between"; top.style.flexWrap = "wrap";
  const left = el("div");
  const by = el("div", "", t("aboutBy")); by.style.fontWeight = "700"; by.style.fontSize = "14.5px";
  const links = el("div", "hint"); links.style.marginTop = "6px";
  const a1 = el("a", "", "erturk-dev.netlify.app"); a1.href = "https://erturk-dev.netlify.app/"; a1.target = "_blank"; a1.rel = "noopener"; a1.style.color = "var(--acc2)";
  const a2 = el("a", "", "github.com/abdullah-erturk/Network-Inventory-Scanner"); a2.href = "https://github.com/abdullah-erturk/Network-Inventory-Scanner"; a2.target = "_blank"; a2.rel = "noopener"; a2.style.color = "var(--acc2)";
  links.appendChild(a1); links.appendChild(document.createTextNode("  ·  ")); links.appendChild(a2);
  left.appendChild(by); left.appendChild(links);

  const bmc = document.createElement("a");
  bmc.className = "bmc"; bmc.href = "https://buymeacoffee.com/abdullaherturk"; bmc.target = "_blank"; bmc.rel = "noopener"; bmc.title = "buymeacoffee.com/abdullaherturk";
  bmc.innerHTML = '<svg viewBox="0 0 24 24" fill="none"><path d="M5 10h11l-1.3 9.2A2 2 0 0 1 12.7 21H8.3a2 2 0 0 1-2-1.8L5 10z" fill="#0D0C22"/><path d="M16 11.5h1.5a2.5 2.5 0 0 1 0 5H15.4" stroke="#0D0C22" stroke-width="2" stroke-linecap="round"/><path d="M8.5 7.5c-.7-1 .7-2 0-3M12 7.5c-.7-1 .7-2 0-3" stroke="#0D0C22" stroke-width="1.8" stroke-linecap="round"/></svg>Buy me a coffee';

  top.appendChild(left); top.appendChild(bmc); wrap.appendChild(top);
  const cr = el("div", "hint", t("credits")); cr.style.whiteSpace = "pre-line"; cr.style.marginTop = "10px"; wrap.appendChild(cr);
  const help = el("div", "term", t("helpText")); help.style.maxHeight = "300px"; help.style.fontFamily = '"Segoe UI",system-ui,sans-serif';
  wrap.appendChild(help);
  showModal(t("webTitle") + " " + BOOT.version, "", wrap, [], true);
}

async function clearHistory(all) {
  try {
    const d = await api("/api/history/clear", "POST", { all: !!all, target: document.getElementById("inpTarget").value.trim() });
    if (d && d.ok) {
      state.rows = d.rows || state.rows;
      state.diff = d.diff || { hasPrev:false, added:[], removed:[] };
      renderAll();
      toast(t("msgHistCleared"));
    }
  } catch (e) { toast(e.message); }
}

async function startOrStopScan() {
  if (state.busy) {
    await api("/api/scan/stop", "POST", {});
    document.getElementById("lblStat").textContent = t("stStopping");
    return;
  }
  const target = document.getElementById("inpTarget").value.trim();
  if (!target) { toast(t("errTarget")); return; }
  const payload = {
    target,
    profile: getProf(),
    doPorts: document.getElementById("tgPorts").checked,
    doStealth: document.getElementById("tgStealth").checked,
    doShares: document.getElementById("tgShares").checked
  };
  try {
    const r = await api("/api/scan/start", "POST", payload);
    if (!r.ok) { toast(r.error || t("errTarget")); return; }
    state.busy = true; updateScanBtn();
    document.getElementById("gfill").classList.remove("err");
    document.getElementById("gfill").style.width = "2%";
    document.getElementById("lblStat").textContent = t("stInit", r.total);
    startPolling();
  } catch (e) { toast(e.message); }
}

function startPolling() {
  clearInterval(pollTmr);
  pollTmr = setInterval(async () => {
    try {
      const s = await api("/api/status");
      state.busy = s.busy;
      updateScanBtn();
      document.getElementById("gfill").style.width = Math.round(s.percent) + "%";
      document.getElementById("lblTime").textContent = s.timeText || "";
      if (s.busy) {
        document.getElementById("lblStat").textContent = s.phase === "arp" ? t("stArp") : t("stScanning", s.target, s.scanned, s.total, s.alive);
      } else {
        clearInterval(pollTmr); pollTmr = null;
        state.rows = s.rows || [];
        state.diff = s.diff || {};
        state.inventory = s.inventory || state.inventory;
        if (s.result === "ok") {
          document.getElementById("gfill").style.width = "100%";
          document.getElementById("lblStat").textContent = state.rows.length ? t("stDone", state.rows.length, s.elapsed) : t("stDoneNone", s.elapsed);
          updateDiffDetailText();
          if (state.watchOn) {
            state.watchNext = Date.now() + state.watchMin * 60000;
            const df = state.diff || {};
            const hasUnk = state.rows.some(r => r.IsUnknown);
            const hasLow = state.rows.some(r => r.HasLowToner);
            if ((df.hasPrev && ((df.added||[]).length || (df.removed||[]).length)) || hasUnk || hasLow) {
              if (state.watchSound) playAlertBeep();
              toast(t("diffTitle") + " / " + t("dlgWatch"));
            }
          }
        } else if (s.result === "cancel") {
          document.getElementById("lblStat").textContent = t("stCancelled", state.rows.length);
        } else if (s.result === "error") {
          document.getElementById("gfill").classList.add("err");
          document.getElementById("lblStat").textContent = t("stFailed");
          document.getElementById("lblDet").textContent = s.error || "";
        }
        renderAll();
      }
    } catch { clearInterval(pollTmr); pollTmr = null; }
  }, 300);
}

async function exportFmt(fmt) {
  if (!(state.rows && state.rows.length)) { toast(t("errNoResults")); return; }
  try {
    const res = await fetch("/api/export?format=" + fmt, { headers: { "X-NetScan-Token": BOOT.token } });
    if (!res.ok) throw new Error("Export failed");
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = "NetScan_Report." + fmt;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  } catch (e) { toast(e.message); }
}

// Wire events
function initUi() {
  const ls = document.getElementById("langSel");
  Object.keys(I18N).sort((a,b) => (I18N[a].langName||a).localeCompare(I18N[b].langName||b)).forEach(c => {
    const o = el("option", "", I18N[c].langName || c); o.value = c; if (c === curLang) o.selected = true;
    ls.appendChild(o);
  });
  ls.onchange = e => applyLang(e.target.value, true);
  document.getElementById("btnTheme").onclick = () => applyTheme(curTheme === "light" ? "dark" : "light", true);

  const toggleMenu = (id) => {
    document.querySelectorAll(".dd-menu").forEach(m => { if (m.id !== id) m.classList.remove("open"); });
    document.getElementById(id).classList.toggle("open");
  };
  document.getElementById("btnLog").onclick = openLog;
  document.getElementById("btnExp").onclick = e => { e.stopPropagation(); toggleMenu("mnuExp"); };
  document.getElementById("btnTools").onclick = e => { e.stopPropagation(); toggleMenu("mnuTools"); };
  document.getElementById("btnHist").onclick = e => { e.stopPropagation(); toggleMenu("mnuHist"); };
  document.getElementById("btnAbout").onclick = openAbout;
  document.addEventListener("click", () => document.querySelectorAll(".dd-menu").forEach(m => m.classList.remove("open")));

  document.querySelectorAll("#mnuExp [data-exp]").forEach(b => b.onclick = () => exportFmt(b.getAttribute("data-exp")));
  document.querySelectorAll("#mnuHist [data-hist]").forEach(b => b.onclick = () => clearHistory(b.getAttribute("data-hist") === "all"));
  document.querySelectorAll("#mnuTools [data-tool]").forEach(b => b.onclick = async () => {
    const k = b.getAttribute("data-tool");
    if (k === "settings") openSettings();
    else if (k === "inv") openInventoryMgr();
    else if (k === "wol") openWol();
    else if (k === "watch") openWatch();
    else if (k === "compare") openCompare();
    else if (k === "shutdown") {
      if (state.stopped) return;
      state.stopped = true; state.busy = false; state.watchOn = false;
      clearInterval(pollTmr); pollTmr = null;
      clearInterval(diagTmr); diagTmr = null;
      clearInterval(deepTmr); deepTmr = null;
      clearInterval(watchTmr); watchTmr = null;
      clearInterval(hbTmr); hbTmr = null;
      await api("/api/shutdown", "POST", {}).catch(()=>{});
      updateScanBtn();
      applyStoppedUi();
      toast(t("webStopped"));
    }
  });

  document.querySelectorAll("#segProf button").forEach(b => b.onclick = () => {
    document.querySelectorAll("#segProf button").forEach(x => x.classList.remove("active"));
    b.classList.add("active"); updateProfHint();
  });
  document.getElementById("adpSel").onchange = () => {
    const a = (state.adapters || [])[+document.getElementById("adpSel").value];
    if (a) document.getElementById("inpTarget").value = a.CIDR;
    updateTargetHint();
  };
  document.getElementById("btnRefAdp").onclick = async () => {
    const d = await api("/api/init"); state.adapters = d.adapters || []; renderAdapters();
  };
  document.getElementById("btnScan").onclick = startOrStopScan;
  document.getElementById("inpTarget").addEventListener("keydown", e => { if (e.key === "Enter") startOrStopScan(); });
  document.getElementById("q").oninput = renderTable;
  document.querySelectorAll("#pills .pill").forEach(b => b.onclick = () => {
    document.querySelectorAll("#pills .pill").forEach(x => x.classList.remove("active"));
    b.classList.add("active"); curFilter = b.getAttribute("data-f"); renderTable();
  });
  document.querySelectorAll("#tbl thead th[data-col]").forEach(th => th.onclick = () => {
    const col = th.getAttribute("data-col");
    if (sortKey === col) sortAsc = !sortAsc; else { sortKey = col; sortAsc = true; }
    renderTable();
  });
  document.getElementById("modalBg").addEventListener("click", e => { if (e.target.id === "modalBg") closeModal(); });
  document.addEventListener("keydown", e => { if (e.key === "Escape") closeModal(); });

  applyLang(curLang, false);
  // Load initial state from backend
  api("/api/init").then(d => {
    state.busy = !!d.busy;
    state.adapters = d.adapters || [];
    state.rows = d.rows || [];
    state.settings = d.settings || {};
    state.inventory = d.inventory || {};
    state.diff = d.diff || {};
    renderAdapters();
    if (d.target) {
      document.getElementById("inpTarget").value = d.target;
      updateTargetHint();
    }
    updateScanBtn();
    if (state.busy) {
      startPolling();
    } else if (d.autoTarget) {
      document.getElementById("inpTarget").value = d.autoTarget;
      updateTargetHint();
      startOrStopScan();
    } else if (state.rows.length) {
      document.getElementById("gfill").style.width = "100%";
      document.getElementById("lblStat").textContent = t("stDone", state.rows.length, d.elapsed || "0");
      if (d.elapsed) document.getElementById("lblTime").textContent = d.elapsed + " s";
      updateDiffDetailText();
    } else {
      document.getElementById("lblStat").textContent = t("ready");
    }
    renderAll();
  }).catch(e => {
    const st = document.getElementById("lblStat");
    st.textContent = e && e.message ? e.message : "Forbidden";
    st.style.color = "var(--bad)";
  });

  // Heartbeat every 10s (and immediately on tab focus) so standalone --web server stays alive across background throttling
  hbTmr = setInterval(() => { if (!state.stopped) api("/api/ping", "POST", {}).catch(()=>{}); }, 10000);
  document.addEventListener("visibilitychange", () => { if (!document.hidden && !state.stopped) api("/api/ping", "POST", {}).catch(()=>{}); });
}
initUi();
</script>
</body>
</html>
'@
#endregion

#region ---------------------------------------------------------------- OUI Vendor Database
$OUITable = @{
    # Cisco
    '00000C'='Cisco'; '000142'='Cisco'; '000143'='Cisco'; '00107B'='Cisco'; '001201'='Cisco'; '00141C'='Cisco'
    '001B0C'='Cisco'; '001C58'='Cisco'; '001DFA'='Cisco'; '001E13'='Cisco'; '001EBD'='Cisco'; '001F00'='Cisco'
    # Apple
    '000393'='Apple'; '000A27'='Apple'; '001124'='Apple'; '001451'='Apple'; '0025BC'='Apple'; '003E00'='Apple'
    '04E536'='Apple'; '1040F3'='Apple'; '14109F'='Apple'; '1C5CFA'='Apple'; '28CFE9'='Apple'; '34159E'='Apple'
    '4C3275'='Apple'; '5855CA'='Apple'; '60FB42'='Apple'; '6476BA'='Apple'; '6CB158'='Apple'
    '8C2937'='Apple'; '98E0D9'='Apple'; 'A4D18C'='Apple'; 'B03495'='Apple'; 'C8E0EB'='Apple'; 'D02598'='Apple'
    'E4CE8F'='Apple'; 'F0C731'='Apple'; 'F81EAF'='Apple'
    # Microsoft
    '00155D'='Microsoft'; '0003FF'='Microsoft'; '001DD8'='Microsoft'; '281878'='Microsoft'; '6045BD'='Microsoft'
    '7C1E52'='Microsoft'; 'B4F547'='Microsoft'; 'C0335E'='Microsoft'; 'EC8350'='Microsoft'
    # VMware
    '000569'='VMware'; '000C29'='VMware'; '001C14'='VMware'; '005056'='VMware'
    # Intel
    '0002B3'='Intel'; '000347'='Intel'; '000E0C'='Intel'; '001111'='Intel'; '0013E8'='Intel'; '001517'='Intel'
    '001B21'='Intel'; '001CC4'='Intel'; '001E67'='Intel'; '00215C'='Intel'; '002314'='Intel'; '0024D6'='Intel'
    '3C970E'='Intel'; '58946B'='Intel'; '606720'='Intel'; '808600'='Intel'; 'A0A8CD'='Intel'; 'CCB0DA'='Intel'
    'E4F89C'='Intel'; 'F4B520'='Intel'; 'FCF8AE'='Intel'
    # Samsung
    '001599'='Samsung'; '001E90'='Samsung'; '00214C'='Samsung'; '0023CF'='Samsung'; '0024E4'='Samsung'
    '002639'='Samsung'; '14F42A'='Samsung'; '187AF5'='Samsung'; '244B03'='Samsung'; '2CD05A'='Samsung'
    '38EEDD'='Samsung'; '444CE6'='Samsung'; '5001D9'='Samsung'; '5C0A5B'='Samsung'; '64A2F9'='Samsung'
    '784B87'='Samsung'; '8018A7'='Samsung'; '8C8E76'='Samsung'; '9C0298'='Samsung'; 'A80600'='Samsung'
    'B46293'='Samsung'; 'B8BBAF'='Samsung'; 'C81BFF'='Samsung'; 'D4685D'='Samsung'; 'DC7144'='Samsung'
    'E01EE1'='Samsung'; 'EC1F72'='Samsung'; 'F40304'='Samsung'; 'FCF136'='Samsung'
    # Huawei
    '001882'='Huawei'; '001E10'='Huawei'; '0022A1'='Huawei'; '00259E'='Huawei'; '00464B'='Huawei'
    '0819A6'='Huawei'; '104780'='Huawei'; '14B968'='Huawei'; '1CBDF9'='Huawei'; '20F3A3'='Huawei'
    '286ED4'='Huawei'; '3400A3'='Huawei'; '3C8C40'='Huawei'; '4455C4'='Huawei'; '4C8BEE'='Huawei'
    '548998'='Huawei'; '5C4CA9'='Huawei'; '646CBA'='Huawei'; '707BD2'='Huawei'; '80B686'='Huawei'
    '8853D4'='Huawei'; '9CD073'='Huawei'; 'A4DCAF'='Huawei'; 'AC853D'='Huawei'; 'BC7670'='Huawei'
    'C4A366'='Huawei'; 'E0247F'='Huawei'; 'F4559C'='Huawei'; 'FCB2F4'='Huawei'
    # Xiaomi
    '143004'='Xiaomi'; '28E31F'='Xiaomi'; '38A4ED'='Xiaomi'; '508A06'='Xiaomi'; '58C38B'='Xiaomi'
    '60F5F6'='Xiaomi'; '640980'='Xiaomi'; '74E2F5'='Xiaomi'; '7C1DDA'='Xiaomi'; '8C4500'='Xiaomi'
    '9C99A0'='Xiaomi'; 'ACF7F3'='Xiaomi'; 'B0E235'='Xiaomi'; 'C45A3C'='Xiaomi'; 'C8F742'='Xiaomi'
    'D4970B'='Xiaomi'; 'E0B94D'='Xiaomi'; 'F48BC1'='Xiaomi'; 'FC017C'='Xiaomi'
    # TP-Link
    '000A18'='TP-Link'; '001D0F'='TP-Link'; '002111'='TP-Link'; '002315'='TP-Link'; '002521'='TP-Link'
    '100DBA'='TP-Link'; '14CC20'='TP-Link'; '1CA59A'='TP-Link'; '28DE65'='TP-Link'; '30B5C2'='TP-Link'
    '34E894'='TP-Link'; '4C0143'='TP-Link'; '5495A3'='TP-Link'; '5CE8EF'='TP-Link'; '6038E0'='TP-Link'
    '645601'='TP-Link'; '68FF7B'='TP-Link'; '704F57'='TP-Link'; '882593'='TP-Link'; '98DA06'='TP-Link'
    'B09575'='TP-Link'; 'C006C3'='TP-Link'; 'D46E0E'='TP-Link'; 'E41629'='TP-Link'; 'F4F26D'='TP-Link'
    'FAA1D6'='TP-Link'
    # Realtek & Virtualization
    '0005D2'='Realtek'; '000A3A'='Realtek'; '0014D1'='Realtek'; '001AA9'='Realtek'; '001CE1'='Realtek'
    '00E04C'='Realtek'
    '525400'='QEMU/KVM'; '001C42'='Parallels'; '080027'='VirtualBox'; '00163E'='Xen'
    # Asus
    '000C6E'='Asus'; '00112F'='Asus'; '0015F2'='Asus'; '001A8C'='Asus'; '001BFC'='Asus'; '001E8C'='Asus'
    '002215'='Asus'; '00E018'='Asus'; '049226'='Asus'; '08606E'='Asus'; '10BF48'='Asus'; '14DAE9'='Asus'
    '3085A9'='Asus'; '38D547'='Asus'; '4C7CF4'='Asus'; '509A4C'='Asus'; '60A44C'='Asus'; '74D02B'='Asus'
    'C86000'='Asus'; 'F07959'='Asus'
    # HP
    '000E7F'='HP'; '00110A'='HP'; '001438'='HP'; '001560'='HP'; '001708'='HP'; '0018FE'='HP'
    '001B78'='HP'; '001E0B'='HP'; '00215A'='HP'; '00237D'='HP'; '002481'='HP'; '0025B3'='HP'
    '002655'='HP'; '0030C1'='HP'; '0060B0'='HP'; '480FCF'='HP'
    # Dell
    '001422'='Dell'; '001E4F'='Dell'; '00219B'='Dell'; '002219'='Dell'; '0023AE'='Dell'; '0024E8'='Dell'
    '0026B9'='Dell'; '00B0D0'='Dell'; '0CB2B7'='Dell'; '109836'='Dell'; '14FEB5'='Dell'; '1866DA'='Dell'
    '30F772'='Dell'; '4C3488'='Dell'; '5C260A'='Dell'; '805609'='Dell'; '90B11C'='Dell'; 'B82A72'='Dell'
    'D4AE52'='Dell'; 'F8B156'='Dell'
    # Netgear
    '00095B'='Netgear'; '000FB5'='Netgear'; '00146C'='Netgear'; '00184D'='Netgear'; '001B2F'='Netgear'
    '001E2A'='Netgear'; '00223F'='Netgear'; '0024B2'='Netgear'; '0026F2'='Netgear'
    # Sony & LG
    '00014A'='Sony'; '000A13'='Sony'; '001315'='Sony'; '0019C5'='Sony'; '00248A'='Sony'
    '18002D'='Sony'; '2840D3'='Sony'; '3C0754'='Sony'; '54429E'='Sony'; '709E29'='Sony'; 'B4232C'='Sony'
    '000E39'='LG'; '0018C5'='LG'; '001C62'='LG'; '001E04'='LG'; '0021FB'='LG'
    # Synology & QNAP
    '001132'='Synology'; '001131'='Synology'; '00089B'='QNAP'; '245EBE'='QNAP'
    # Raspberry Pi & Espressif (IoT)
    'B827EB'='RaspberryPi'; 'DCA632'='RaspberryPi'; '28CDC1'='RaspberryPi'; 'E45F01'='RaspberryPi'; 'D83ADD'='RaspberryPi'
    '240AC4'='Espressif'; '30AEA4'='Espressif'; 'A4CF12'='Espressif'; 'CC50E3'='Espressif'; 'ECFABc'='Espressif'
    # Broadcom, D-Link, MikroTik, Ubiquiti
    '000AD0'='Broadcom'; '001018'='Broadcom'; '0014FD'='Broadcom'; '001A11'='Broadcom'
    '00055D'='D-Link'; '000D88'='D-Link'; '000F3D'='D-Link'; '001195'='D-Link'; '001346'='D-Link'; '0015E9'='D-Link'
    '000C42'='MikroTik'; '4C5E0C'='MikroTik'; '64D154'='MikroTik'; 'B869F4'='MikroTik'; 'CC2DE0'='MikroTik'; 'D4CA6D'='MikroTik'
    '002722'='Ubiquiti'; '0418D6'='Ubiquiti'; '18E829'='Ubiquiti'; '24A43C'='Ubiquiti'; '44D9E7'='Ubiquiti'
    '602232'='Ubiquiti'; '68D79A'='Ubiquiti'; '788A20'='Ubiquiti'; '802AA8'='Ubiquiti'; 'B4FBE4'='Ubiquiti'; 'F09FC2'='Ubiquiti'
    # Printers (Canon, Brother, Epson, Kyocera, Konica Minolta, Xerox, Ricoh, Lexmark, Zebra)
    '000085'='Canon'; '001E8F'='Canon'; '180CAC'='Canon'; '888717'='Canon'
    '008077'='Brother'; '001BA9'='Brother'; '30055C'='Brother'; 'B42200'='Brother'
    '000048'='Epson'; '0026AB'='Epson'; '44D244'='Epson'; '64EB8C'='Epson'
    '0017C8'='Kyocera'; '00C0EE'='Kyocera'; '00206B'='Konica Minolta'
    '0000AA'='Xerox'; '080011'='Xerox'; '9C934E'='Xerox'
    '000074'='Ricoh'; '002673'='Ricoh'; '583879'='Ricoh'
    '000400'='Lexmark'; '002000'='Lexmark'; '0021B7'='Lexmark'
    '00074D'='Zebra'; 'AC3FA4'='Zebra'
    # Motherboards & PCs (Lenovo, Gigabyte, MSI, ASRock, Acer, Supermicro, Fujitsu)
    '00145E'='Lenovo'; '10D38A'='Lenovo'; '207693'='Lenovo'; '3C18A0'='Lenovo'; '488A58'='Lenovo'; '001B59'='Lenovo'; '98FA9B'='Lenovo'
    '1C1B0D'='Gigabyte'; '408D5C'='Gigabyte'; '74D435'='Gigabyte'; 'B42E99'='Gigabyte'; 'D85ED3'='Gigabyte'; 'E0D55E'='Gigabyte'
    '00D861'='MSI'; '2CF05D'='MSI'; '309C23'='MSI'; '448A5B'='MSI'; 'D8BBC1'='MSI'; 'E09467'='MSI'
    '7085C2'='ASRock'; 'A8A159'='ASRock'; 'BC5FF4'='ASRock'; 'D05099'='ASRock'
    '0016D4'='Acer'; '00262D'='Acer'; '206A8A'='Acer'; '90E6BA'='Acer'
    '002590'='Supermicro'; '0CC47A'='Supermicro'; '3CECEF'='Supermicro'; 'AC1F6B'='Supermicro'
    '000B5D'='Fujitsu'; '001999'='Fujitsu'
    # Networking & Security (Aruba/HPE, Juniper, Fortinet, Zyxel, Linksys, Tenda, DrayTek)
    '000B86'='Aruba'; '24DE9A'='Aruba'; '6CF37F'='Aruba'; '9C1C12'='Aruba'; 'AC162D'='HPE'
    '000585'='Juniper'; '0010DB'='Juniper'; '288A1C'='Juniper'; '54E032'='Juniper'
    '00090F'='Fortinet'; '085B0E'='Fortinet'; '704CA5'='Fortinet'; '906CAC'='Fortinet'
    '001349'='Zyxel'; '0019CB'='Zyxel'; '5067F0'='Zyxel'; 'B0B2DC'='Zyxel'
    '000625'='Linksys'; '0014BF'='Linksys'; '20AA4B'='Linksys'; 'C05627'='Linksys'
    'C83A35'='Tenda'; 'CC2D21'='Tenda'; 'D83214'='Tenda'; '001DAA'='DrayTek'; '1449BC'='DrayTek'
    # Cameras, Smart Home & Media (Hikvision, Dahua, Axis, Google/Nest, Amazon, Sonos, Roku, Shelly, Nintendo)
    '2857BE'='Hikvision'; '4419B6'='Hikvision'; '4C1F86'='Hikvision'; 'BCAD28'='Hikvision'; 'C056E3'='Hikvision'
    '3CEF8C'='Dahua'; '4C11BF'='Dahua'; 'A0BD1D'='Dahua'; 'E0508B'='Dahua'
    '00408C'='Axis'; 'ACCC8E'='Axis'; 'B8A44F'='Axis'
    '3C5AB4'='Google'; '546009'='Google'; '94EB2C'='Google'; 'F4F5D8'='Google'; '18B430'='Nest'
    '00FC8B'='Amazon'; '34D270'='Amazon'; '6837E9'='Amazon'; '74C246'='Amazon'; 'F0F0A4'='Amazon'
    '000E58'='Sonos'; '5CAAFD'='Sonos'; '949F3E'='Sonos'; 'B8E937'='Sonos'
    '000D4B'='Roku'; '84EAED'='Roku'; 'B83E59'='Roku'; 'D83134'='Roku'
    'E8DB84'='Shelly'; 'C45BBE'='Shelly'; '98F4AB'='Shelly'
    '001BEA'='Nintendo'; '7CBB8A'='Nintendo'; '98B6E9'='Nintendo'
    # Newer Intel / Apple / Realtek / Mobile
    '04D9F5'='Asus'; '88D7F6'='Asus'; 'A85E45'='Asus'
    '38F9D3'='Apple'; '70ECE4'='Apple'; 'A483E7'='Apple'; 'DC2B2A'='Apple'; 'F01898'='Apple'
    '047C16'='Intel'; '482AE3'='Intel'; '80C5F2'='Intel'; 'B46BFC'='Intel'; 'D43B04'='Intel'
    '107B44'='Realtek'; '4851B7'='Intel'
    'C0EEFB'='OnePlus'; '94652D'='OnePlus'; '2C5BB8'='Oppo'; '34CE00'='Xiaomi'
}
# Normalize keys to uppercase
$tmpOui = @{}
foreach ($k in $OUITable.Keys) { $tmpOui[$k.ToUpperInvariant()] = $OUITable[$k] }
$OUITable = $tmpOui
#endregion

#region ---------------------------------------------------------------- Network & IP Helpers
$script:IPv4Strict = '^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$'
$script:MaxHosts   = 4094

function ConvertTo-IPInt([string]$IpStr) {
    $bytes = [System.Net.IPAddress]::Parse($IpStr).GetAddressBytes()
    if ([BitConverter]::IsLittleEndian) { [Array]::Reverse($bytes) }
    return [int64][BitConverter]::ToUInt32($bytes, 0)
}

function ConvertFrom-IPInt([int64]$Num) {
    $bytes = [BitConverter]::GetBytes([uint32]$Num)
    if ([BitConverter]::IsLittleEndian) { [Array]::Reverse($bytes) }
    return ([System.Net.IPAddress]$bytes).IPAddressToString
}

function Get-NetworkCidr([string]$IpStr, [int]$Prefix) {
    if ($Prefix -lt 0 -or $Prefix -gt 32) { $Prefix = 24 }
    if ($Prefix -eq 0) { return "0.0.0.0/0" }
    $mask = [int64]([Convert]::ToUInt32(('1' * $Prefix).PadRight(32, '0'), 2))
    $net  = (ConvertTo-IPInt $IpStr) -band $mask
    return "$(ConvertFrom-IPInt $net)/$Prefix"
}

function Get-IPRangeInfo([string]$InputStr) {
    if (-not $InputStr) { return $null }
    $s = $InputStr.Trim().Trim('"').Trim("'")
    if (-not $s) { return $null }

    # 1. CIDR: a.b.c.d/m
    if ($s -match '^([^/\s]+)/(\d{1,2})$') {
        $base = $Matches[1]; $prefix = [int]$Matches[2]
        if ($base -notmatch $script:IPv4Strict -or $prefix -lt 0 -or $prefix -gt 32) { return $null }
        $ipInt = ConvertTo-IPInt $base
        if ($prefix -eq 32) {
            return [pscustomobject]@{ Hosts = @($base); Total = 1; Truncated = $false; Normalized = "$base/32" }
        }
        $mask = if ($prefix -eq 0) { [int64]0 } else { [int64]([Convert]::ToUInt32(('1' * $prefix).PadRight(32, '0'), 2)) }
        $inv  = if ($prefix -eq 32) { [int64]0 } else { [int64]([Convert]::ToUInt32(('0' * $prefix).PadRight(32, '1'), 2)) }
        $net  = $ipInt -band $mask
        $bcast = $net -bor $inv
        # Skip network & broadcast for prefixes < 31 (RFC 3021 allows /31 point-to-point)
        $start = if ($prefix -lt 31) { $net + 1 } else { $net }
        $end   = if ($prefix -lt 31) { $bcast - 1 } else { $bcast }
        $total = [int64]($end - $start + 1)
        if ($total -lt 1) { return $null }
        $trunc = $total -gt $script:MaxHosts
        $limit = if ($trunc) { $start + $script:MaxHosts - 1 } else { $end }
        $list = New-Object System.Collections.Generic.List[string]
        for ($i = $start; $i -le $limit; $i++) { $list.Add((ConvertFrom-IPInt $i)) }
        $norm = "$(ConvertFrom-IPInt $net)/$prefix"
        return [pscustomobject]@{ Hosts = @($list.ToArray()); Total = $total; Truncated = $trunc; Normalized = $norm }
    }

    # 2. Short range: a.b.c.x-y
    if ($s -match '^(\d{1,3}\.\d{1,3}\.\d{1,3})\.(\d{1,3})\s*-\s*(\d{1,3})$') {
        $p3 = $Matches[1]; $a = [int]$Matches[2]; $b = [int]$Matches[3]
        $ip1 = "$p3.$a"; $ip2 = "$p3.$b"
        if ($ip1 -notmatch $script:IPv4Strict -or $ip2 -notmatch $script:IPv4Strict -or $a -gt $b) { return $null }
        $list = New-Object System.Collections.Generic.List[string]
        for ($x = $a; $x -le $b; $x++) { $list.Add("$p3.$x") }
        return [pscustomobject]@{ Hosts = @($list.ToArray()); Total = $list.Count; Truncated = $false; Normalized = "$ip1-$ip2" }
    }

    # 3. Full range: a.b.c.d-e.f.g.h
    if ($s -match '^([^\s-]+)\s*-\s*([^\s-]+)$') {
        $ip1 = $Matches[1]; $ip2 = $Matches[2]
        if ($ip1 -notmatch $script:IPv4Strict -or $ip2 -notmatch $script:IPv4Strict) { return $null }
        $start = ConvertTo-IPInt $ip1; $end = ConvertTo-IPInt $ip2
        if ($start -gt $end) { return $null }
        $total = [int64]($end - $start + 1)
        $trunc = $total -gt $script:MaxHosts
        $limit = if ($trunc) { $start + $script:MaxHosts - 1 } else { $end }
        $list = New-Object System.Collections.Generic.List[string]
        for ($i = $start; $i -le $limit; $i++) { $list.Add((ConvertFrom-IPInt $i)) }
        return [pscustomobject]@{ Hosts = @($list.ToArray()); Total = $total; Truncated = $trunc; Normalized = "$ip1-$ip2" }
    }

    # 4. Single strict IPv4
    if ($s -match $script:IPv4Strict) {
        return [pscustomobject]@{ Hosts = @($s); Total = 1; Truncated = $false; Normalized = $s }
    }

    return $null
}

function Get-ActiveAdapters {
    $list = New-Object System.Collections.Generic.List[object]
    $usedNetCmd = $false
    if (Get-Command Get-NetIPAddress -ErrorAction SilentlyContinue) {
        try {
            $ips = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object {
                $_.IPAddress -notmatch '^127\.' -and $_.IPAddress -notmatch '^169\.254\.' -and $_.AddressState -eq 'Preferred'
            })
            $adpMap = @{}
            try {
                foreach ($a in @(Get-NetAdapter -ErrorAction SilentlyContinue)) {
                    if ($a.Name) { $adpMap[$a.Name] = $a }
                }
            } catch {}
            foreach ($row in $ips) {
                $alias = [string]$row.InterfaceAlias
                $ip    = [string]$row.IPAddress
                $pref  = [int]$row.PrefixLength
                if ($pref -lt 1 -or $pref -gt 32) { $pref = 24 }
                $cidr  = Get-NetworkCidr $ip $pref
                $mac   = 'N/A'
                if ($adpMap.ContainsKey($alias) -and $adpMap[$alias].MacAddress) {
                    $mac = ([string]$adpMap[$alias].MacAddress).Replace('-', ':').ToUpperInvariant()
                }
                $list.Add([pscustomobject]@{
                    Alias   = $alias
                    IP      = $ip
                    Prefix  = $pref
                    CIDR    = $cidr
                    MAC     = $mac
                    Display = "$alias  ·  $ip/$pref"
                    SortKey = if ($alias -match 'vEthernet|WSL|Hyper-V|VMware|VirtualBox|Loopback') { 1 } else { 0 }
                })
            }
            $usedNetCmd = $true
        } catch {}
    }
    if (-not $usedNetCmd) {
        # Fallback for Windows 7 / restricted environments via .NET NetworkInterface
        try {
            foreach ($ni in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
                if ($ni.OperationalStatus -ne 'Up') { continue }
                if ($ni.NetworkInterfaceType -eq 'Loopback') { continue }
                $macBytes = $ni.GetPhysicalAddress().GetAddressBytes()
                $mac = if ($macBytes.Length -eq 6) { ($macBytes | ForEach-Object { $_.ToString('X2') }) -join ':' } else { 'N/A' }
                foreach ($ua in $ni.GetIPProperties().UnicastAddresses) {
                    if ($ua.Address.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { continue }
                    $ip = $ua.Address.IPAddressToString
                    if ($ip -match '^127\.' -or $ip -match '^169\.254\.') { continue }
                    $pref = 24
                    try { $pref = [int]$ua.PrefixLength } catch {
                        if ($ua.IPv4Mask) {
                            $mb = $ua.IPv4Mask.GetAddressBytes()
                            $bits = ($mb | ForEach-Object { [Convert]::ToString($_, 2) }) -join ''
                            $pref = ($bits.ToCharArray() | Where-Object { $_ -eq '1' }).Count
                        }
                    }
                    $cidr = Get-NetworkCidr $ip $pref
                    $list.Add([pscustomobject]@{
                        Alias   = $ni.Name
                        IP      = $ip
                        Prefix  = $pref
                        CIDR    = $cidr
                        MAC     = $mac
                        Display = "$($ni.Name)  ·  $ip/$pref"
                        SortKey = if ($ni.Name -match 'vEthernet|WSL|Hyper-V|VMware|VirtualBox|Loopback') { 1 } else { 0 }
                    })
                }
            }
        } catch {}
    }
    return @($list.ToArray() | Sort-Object SortKey, Prefix, Alias)
}

function Get-HistoryPath([string]$NormKey) {
    $safe = ($NormKey -replace '[^A-Za-z0-9._-]', '_').Trim('_')
    if (-not $safe) { $safe = 'default' }
    return (Join-Path $HistoryDir "last_$safe.csv")
}

function Protect-Csv($v) {
    if ($null -eq $v) { return '' }
    $s = [string]$v
    if ($s -match '^[=+\-@\t\r]') { return "'$s" }
    return $s
}

function Load-Inventory {
    $map = @{}
    if (Test-Path -LiteralPath $InventoryFile) {
        try {
            $raw = [IO.File]::ReadAllText($InventoryFile, [Text.Encoding]::UTF8)
            $obj = $raw | ConvertFrom-Json -ErrorAction Stop
            if ($obj) {
                foreach ($prop in $obj.PSObject.Properties) {
                    $mac = $prop.Name.ToUpperInvariant()
                    $v = $prop.Value
                    $map[$mac] = @{
                        Alias    = [string]$v.Alias
                        Location = [string]$v.Location
                        Note     = [string]$v.Note
                        Trusted  = [bool]$v.Trusted
                    }
                }
            }
        } catch {
            $bak = "$InventoryFile.bad"
            try { Copy-Item -LiteralPath $InventoryFile -Destination $bak -Force -ErrorAction SilentlyContinue } catch {}
            $sync.Log.Enqueue(('[{0:HH:mm:ss}] {1}' -f (Get-Date), (T 'logInvCorrupt' $bak)))
        }
    }
    $App.Inventory = $map
}

function Save-Inventory {
    try {
        $dir = [IO.Path]::GetDirectoryName($InventoryFile)
        if (!(Test-Path -LiteralPath $dir)) { New-Item -Path $dir -ItemType Directory -Force | Out-Null }
        $json = $App.Inventory | ConvertTo-Json -Depth 4
        if (-not $json) { $json = '{}' }
        [IO.File]::WriteAllText($InventoryFile, $json, (New-Object System.Text.UTF8Encoding $false))
    } catch {}
}

function Get-TrustedCount {
    $c = 0
    foreach ($k in $App.Inventory.Keys) { if ($App.Inventory[$k].Trusted) { $c++ } }
    return $c
}

function Apply-InventoryToRows([object[]]$Rows) {
    $hasTrustList = (Get-TrustedCount) -gt 0
    foreach ($r in $Rows) {
        $mac = ([string]$r.MACAddress).ToUpperInvariant()
        $inv = if ($mac -and $mac -ne 'N/A' -and $App.Inventory.ContainsKey($mac)) { $App.Inventory[$mac] } else { $null }
        $alias = if ($inv -and $inv.Alias) { [string]$inv.Alias } else { '' }
        $loc   = if ($inv -and $inv.Location) { [string]$inv.Location } else { '' }
        $note  = if ($inv -and $inv.Note) { [string]$inv.Note } else { '' }
        $trusted = if ($inv) { [bool]$inv.Trusted } else { $false }
        $isUnk   = ($hasTrustList -and $mac -and $mac -ne 'N/A' -and -not $trusted)
        $r | Add-Member -NotePropertyName Alias -NotePropertyValue $alias -Force
        $r | Add-Member -NotePropertyName Location -NotePropertyValue $loc -Force
        $r | Add-Member -NotePropertyName Note -NotePropertyValue $note -Force
        $r | Add-Member -NotePropertyName Trusted -NotePropertyValue $trusted -Force
        $r | Add-Member -NotePropertyName IsUnknown -NotePropertyValue $isUnk -Force
    }
}

function Get-ScanTcpPorts {
    $preset = [int](Get-Setting 'PortPreset' 0)
    $std = @(21, 22, 23, 80, 135, 139, 443, 445, 515, 631, 2000, 3389, 8080, 9100)
    $ext = @($std + @(1433, 1883, 3306, 5432, 5900, 5985, 6379, 8443) | Sort-Object -Unique)
    if ($preset -eq 1) { return $ext }
    if ($preset -eq 2) {
        $raw = [string](Get-Setting 'CustomPorts' '')
        $parsed = @()
        foreach ($tok in ($raw -split '[,\s;]+')) {
            $n = 0
            if ([int]::TryParse($tok.Trim(), [ref]$n) -and $n -ge 1 -and $n -le 65535) { $parsed += $n }
        }
        $parsed = @($parsed | Sort-Object -Unique)
        if ($parsed.Count -gt 0) { return $parsed }
    }
    return $std
}
#endregion

#region ---------------------------------------------------------------- Background Worker (Parallel Scanner)
$sync = [hashtable]::Synchronized(@{
    Log       = New-Object 'System.Collections.Concurrent.ConcurrentQueue[string]'
    Percent   = 0.0
    Status    = ''
    Detail    = ''
    Done      = $false
    Cancel    = $false
    Result    = ''
    Error     = ''
    Alive     = 0
    Scanned   = 0
    Total     = 0
    Elapsed   = 0.0
    Rows      = @()
})

$WorkerScan = {
    param($sync, $P)
    $ErrorActionPreference = 'SilentlyContinue'

    $log = { param([string]$m) $sync.Log.Enqueue(('[{0:HH:mm:ss}] {1}' -f (Get-Date), $m)) }

    $HostScanScript = {
        param($IP, $TcpPorts, $PingTimeout, $PortTimeout, $DoPorts, $DoResolve, $DoShares, $DoStealth, $DoTls, $SnmpCommunity, $CancelRef)
        $ErrorActionPreference = 'SilentlyContinue'

        $res = [pscustomobject]@{
            IPAddress    = $IP
            IsAlive      = $false
            PingBlocked  = $false
            TTL          = 0
            LatencyMs    = 0
            MACAddress   = 'N/A'
            Hostname     = 'N/A'
            OSGuess      = 'Unknown'
            Vendor       = 'Unknown'
            OpenPorts    = @()
            UdpSnmp      = $false
            IsPrinterMib = $false
            PageCount    = [long]-1
            Supplies     = @()
            TonerSummary = ''
            HasLowToner  = $false
            TlsCert      = $null
            Discovery    = ''
            Banner       = ''
            Risk         = 'Low'
            RiskScore    = 0
            RiskReasons  = @()
            CShareOpen   = $false
        }

        if ($CancelRef.Cancel) { return $res }

        # 1. ICMP Ping (.NET Ping, properly disposed) + optional ARP/TCP fallback for ICMP-blocked hosts
        $ping = New-Object System.Net.NetworkInformation.Ping
        try {
            $reply = $ping.Send($IP, $PingTimeout)
            if ($reply -and $reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                $res.IsAlive   = $true
                $res.LatencyMs = [int]$reply.RoundtripTime
                if ($reply.Options) { $res.TTL = [int]$reply.Options.Ttl }
            }
        } catch {}
        finally { $ping.Dispose() }

        if (-not $res.IsAlive -and $DoStealth -and -not $CancelRef.Cancel) {
            # Layer-2 ARP probe (catches firewalled Windows, iPhone, Android, Smart TV on local LAN)
            $arpMac = [NetScanUI.NetProbes]::SendArp($IP)
            if ($arpMac) {
                $res.IsAlive     = $true
                $res.PingBlocked = $true
                $res.MACAddress  = $arpMac
            } else {
                # Routed L3 fallback: fast TCP liveness check on common ports
                $tcpProbeTo = [math]::Min(120, $PortTimeout)
                foreach ($pp in @(80, 443, 445, 135, 22, 3389)) {
                    if ($CancelRef.Cancel) { break }
                    $tc = New-Object System.Net.Sockets.TcpClient
                    try {
                        $ar = $tc.BeginConnect($IP, $pp, $null, $null)
                        if ($ar.AsyncWaitHandle.WaitOne($tcpProbeTo, $false)) {
                            try { $tc.EndConnect($ar) } catch {}
                            if ($tc.Connected) { $res.IsAlive = $true; $res.PingBlocked = $true; break }
                        }
                    } catch {}
                    finally { try { $tc.Close(); $tc.Dispose() } catch {} }
                }
            }
        }

        if (-not $res.IsAlive -or $CancelRef.Cancel) { return $res }

        # 2. TCP Port Scan + Banner Grabbing + UDP 161 (SNMP)
        $openList   = New-Object System.Collections.Generic.List[string]
        $bannerList = New-Object System.Collections.Generic.List[string]

        if ($DoPorts) {
            foreach ($p in $TcpPorts) {
                if ($CancelRef.Cancel) { break }
                $tcp = New-Object System.Net.Sockets.TcpClient
                try {
                    $iar = $tcp.BeginConnect($IP, $p, $null, $null)
                    if ($iar.AsyncWaitHandle.WaitOne($PortTimeout, $false)) {
                        try { $tcp.EndConnect($iar) } catch {}
                        if ($tcp.Connected) {
                            $openList.Add([string]$p)
                            # Banner & HTTP <title> grabbing for FTP(21), SSH(22), HTTP(80, 8080)
                            if ($p -in 21, 22, 80, 8080) {
                                $stream = $tcp.GetStream()
                                $readTo = [math]::Max(150, $PortTimeout)
                                $stream.ReadTimeout = $readTo
                                if ($p -in 80, 8080) {
                                    $req = [System.Text.Encoding]::ASCII.GetBytes("GET / HTTP/1.1`r`nHost: $IP`r`nUser-Agent: NetScan/3`r`nConnection: close`r`n`r`n")
                                    $stream.Write($req, 0, $req.Length)
                                    $stream.Flush()
                                    # Loop-read up to 4 KB or </title> / </head> / deadline so multi-packet bodies aren't missed
                                    $buf = New-Object byte[] 4096
                                    $totalRead = 0
                                    $deadline = [DateTime]::UtcNow.AddMilliseconds([math]::Min(450, [math]::Max(250, $PortTimeout * 2)))
                                    while ($totalRead -lt $buf.Length -and [DateTime]::UtcNow -lt $deadline) {
                                        if (-not $stream.DataAvailable) {
                                            Start-Sleep -Milliseconds 15
                                            continue
                                        }
                                        $n = 0
                                        try { $n = $stream.Read($buf, $totalRead, $buf.Length - $totalRead) } catch { break }
                                        if ($n -le 0) { break }
                                        $totalRead += $n
                                        $soFar = [System.Text.Encoding]::UTF8.GetString($buf, 0, $totalRead)
                                        if ($soFar -match '(?i)</title>|</head>') { break }
                                    }
                                    if ($totalRead -gt 0) {
                                        $raw = [System.Text.Encoding]::UTF8.GetString($buf, 0, $totalRead)
                                        $title = ''
                                        if ($raw -match '(?si)<title[^>]*>([^<]{1,160})</title>') {
                                            $dec = [System.Net.WebUtility]::HtmlDecode($Matches[1])
                                            $title = ($dec -replace '[\x00-\x1F\x7F]+', ' ' -replace '\s+', ' ').Trim()
                                        }
                                        $srv = ''
                                        if ($raw -match '(?mi)^Server:\s*([^\r\n]+)') {
                                            $srv = ($Matches[1] -replace '[\x00-\x1F\x7F]+', ' ' -replace '\s+', ' ').Trim()
                                        }
                                        $clean = ''
                                        if ($title -and $srv) { $clean = "$title ($srv)" }
                                        elseif ($title) { $clean = $title }
                                        elseif ($srv) { $clean = $srv }
                                        elseif ($raw -match '^(HTTP/[^\r\n]+)') { $clean = ($Matches[1] -replace '[\x00-\x1F\x7F]+', ' ' -replace '\s+', ' ').Trim() }
                                        if ($clean) {
                                            if ($clean.Length -gt 52) { $clean = $clean.Substring(0, 49) + '...' }
                                            $bannerList.Add("${p}:$clean")
                                        }
                                    }
                                } else {
                                    $waited = 0
                                    $waitMax = [math]::Min(280, [math]::Max(150, $PortTimeout))
                                    while (-not $stream.DataAvailable -and $waited -lt $waitMax) {
                                        Start-Sleep -Milliseconds 20
                                        $waited += 20
                                    }
                                    if ($stream.DataAvailable) {
                                        $buf = New-Object byte[] 512
                                        $read = $stream.Read($buf, 0, $buf.Length)
                                        if ($read -gt 0) {
                                            $raw = [System.Text.Encoding]::UTF8.GetString($buf, 0, $read)
                                            $firstLine = ($raw -split "`r?`n")[0].Trim()
                                            $clean = ($firstLine -replace '[\x00-\x1F\x7F]+', ' ' -replace '\s+', ' ').Trim()
                                            if ($clean) {
                                                if ($clean.Length -gt 52) { $clean = $clean.Substring(0, 49) + '...' }
                                                $bannerList.Add("${p}:$clean")
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                } catch {}
                finally {
                    try { $tcp.Close() } catch {}
                    try { $tcp.Dispose() } catch {}
                }
            }

            # UDP 161 (SNMPv1/v2c sysDescr + RFC 3805 Printer-MIB toner & page counter)
            if (-not $CancelRef.Cancel) {
                try {
                    $snmp = [NetScanUI.SnmpProbe]::Probe($IP, $PortTimeout, $SnmpCommunity)
                    if ($snmp -and $snmp.IsOpen) {
                        $res.UdpSnmp      = $true
                        $res.IsPrinterMib = [bool]$snmp.IsPrinterMib
                        $res.PageCount    = [long]$snmp.PageCount
                        $res.TonerSummary = [string]$snmp.Summary
                        $res.HasLowToner  = [bool]$snmp.HasLowToner
                        if ($snmp.Supplies -and $snmp.Supplies.Count -gt 0) {
                            $res.Supplies = @($snmp.Supplies.ToArray())
                        }
                        $openList.Add('161/udp')
                        if ($res.TonerSummary) {
                            $bannerList.Insert(0, "Toner: $($res.TonerSummary)")
                        }
                        if ($snmp.SysDescr) {
                            $sd = [string]$snmp.SysDescr
                            if ($sd.Length -gt 48) { $sd = $sd.Substring(0, 45) + '...' }
                            $bannerList.Add("161:$sd")
                        }
                    }
                } catch {}
            }
            # HTTPS (443 / 8443) TLS Certificate inspection
            if ($DoTls -and -not $CancelRef.Cancel) {
                $tlsPort = if ($openList -contains '443') { 443 } elseif ($openList -contains '8443') { 8443 } else { 0 }
                if ($tlsPort -gt 0) {
                    try {
                        $cert = [NetScanUI.NetProbes]::InspectTlsCert($IP, $tlsPort, $PortTimeout)
                        if ($cert -and $cert.Valid) {
                            $res.TlsCert = $cert
                            if ($cert.IsExpired) { $bannerList.Add("[TLS EXPIRED $($cert.ExpiryDate)]") }
                            elseif ($cert.ExpiringSoon) { $bannerList.Add("[TLS $($cert.DaysLeft)d]") }
                        }
                    } catch {}
                }
            }
        }

        $res.OpenPorts = @($openList.ToArray())
        $res.Banner    = ($bannerList.ToArray() -join ' | ')

        # 3. Hostname Resolution (DNS + NetBIOS fallback)
        if ($DoResolve -and -not $CancelRef.Cancel) {
            try {
                $dnsName = [System.Net.Dns]::GetHostEntry($IP).HostName
                if ($dnsName -and $dnsName -notmatch '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$') {
                    $res.Hostname = $dnsName.Trim()
                }
            } catch {}
            if (($res.Hostname -eq 'N/A' -or -not $res.Hostname) -and -not $CancelRef.Cancel) {
                try {
                    $psi = New-Object System.Diagnostics.ProcessStartInfo
                    $psi.FileName = "$env:windir\System32\nbtstat.exe"
                    $psi.Arguments = "-A $IP"
                    $psi.UseShellExecute = $false
                    $psi.CreateNoWindow = $true
                    $psi.RedirectStandardOutput = $true
                    $proc = [System.Diagnostics.Process]::Start($psi)
                    if ($proc.WaitForExit(900)) {
                        $nbtOut = $proc.StandardOutput.ReadToEnd()
                        foreach ($line in ($nbtOut -split "`r?`n")) {
                            if ($line -match '^\s+([^\s]+)\s+<00>') {
                                $res.Hostname = $Matches[1].Trim()
                                break
                            }
                        }
                    } else {
                        try { $proc.Kill() } catch {}
                    }
                    $proc.Dispose()
                } catch {}
            }
        }

        # 4. Security / Risk Analysis (C$ check is opt-in)
        $score = 0
        $reasons = New-Object System.Collections.Generic.List[string]
        if ($res.OpenPorts -contains '23')   { $score += 2; $reasons.Add('telnet') }
        if ($res.OpenPorts -contains '21')   { $score += 1; $reasons.Add('ftp') }
        if ($res.OpenPorts -contains '3389') { $score += 1; $reasons.Add('rdp') }
        if ($res.OpenPorts -contains '5900') { $score += 2; $reasons.Add('vnc') }
        if ($res.OpenPorts -contains '6379') { $score += 2; $reasons.Add('redis') }
        if (($res.OpenPorts -contains '1433') -or ($res.OpenPorts -contains '3306') -or ($res.OpenPorts -contains '5432')) {
            $score += 1; $reasons.Add('db')
        }
        if ($res.TlsCert -and $res.TlsCert.IsExpired) { $score += 1; $reasons.Add('tlsexp') }
        if ($DoShares -and ($res.OpenPorts -contains '445') -and -not $CancelRef.Cancel) {
            try {
                if (Test-Path -LiteralPath "\\$IP\C$" -ErrorAction Stop) {
                    $score += 3
                    $res.CShareOpen = $true
                    $reasons.Add('smbc')
                    if ($res.Banner) { $res.Banner += ' | [C$ ACCESSIBLE]' } else { $res.Banner = '[C$ ACCESSIBLE]' }
                }
            } catch {}
        }
        $res.RiskScore = $score
        $res.RiskReasons = @($reasons.ToArray())
        if ($score -ge 3) { $res.Risk = 'High' }
        elseif ($score -ge 1) { $res.Risk = 'Medium' }
        else { $res.Risk = 'Low' }

        return $res
    }

    try {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $targets = @($P.Hosts)
        $total   = $targets.Count
        $sync.Total = $total
        $sync.Scanned = 0
        $sync.Alive = 0

        $maxThreads = [math]::Min(100, [math]::Max(16, [Environment]::ProcessorCount * 6))
        $pool = [runspacefactory]::CreateRunspacePool(1, $maxThreads)
        $pool.Open()
        $jobs = New-Object System.Collections.Generic.List[object]

        # Launch mDNS + SSDP multicast discovery bound to the target adapter's local IP (zero extra latency)
        $mdnsJob = $null; $ssdpJob = $null
        if ($P.DoMdns) {
            $bindIp = [string]$P.LocalBindIP
            $pM = [powershell]::Create().AddScript({ param($lip) [NetScanUI.NetProbes]::DiscoverMdns(900, $lip) }).AddArgument($bindIp)
            $pM.RunspacePool = $pool
            $mdnsJob = @{ Pipe = $pM; Handle = $pM.BeginInvoke() }
            $pS = [powershell]::Create().AddScript({ param($lip) [NetScanUI.NetProbes]::DiscoverSsdp(900, $lip) }).AddArgument($bindIp)
            $pS.RunspacePool = $pool
            $ssdpJob = @{ Pipe = $pS; Handle = $pS.BeginInvoke() }
        }

        foreach ($ip in $targets) {
            if ($sync.Cancel) { break }
            $ps = [powershell]::Create().AddScript($HostScanScript).
                AddArgument($ip).
                AddArgument($P.TcpPorts).
                AddArgument($P.PingTimeout).
                AddArgument($P.PortTimeout).
                AddArgument($P.DoPorts).
                AddArgument($P.DoResolve).
                AddArgument($P.DoShares).
                AddArgument($P.DoStealth).
                AddArgument($P.DoTls).
                AddArgument($P.SnmpCommunity).
                AddArgument($sync)
            $ps.RunspacePool = $pool
            $jobs.Add([pscustomobject]@{ IP = $ip; Pipe = $ps; Handle = $ps.BeginInvoke(); Done = $false; Result = $null })
        }

        $aliveCount = 0
        while ($true) {
            $doneCount = 0
            foreach ($j in $jobs) {
                if (-not $j.Done -and $j.Handle.IsCompleted) {
                    $j.Done = $true
                    try {
                        $out = $j.Pipe.EndInvoke($j.Handle)
                        if ($out -and $out.Count -gt 0) {
                            $r = $out[0]
                            $j.Result = $r
                            if ($r -and $r.IsAlive) { $aliveCount++ }
                        }
                    } catch {}
                    finally { try { $j.Pipe.Dispose() } catch {} }
                }
                if ($j.Done) { $doneCount++ }
            }
            $sync.Scanned = $doneCount
            $sync.Alive   = $aliveCount
            $sync.Percent = if ($jobs.Count -gt 0) { [math]::Min(96.0, ($doneCount / $jobs.Count) * 96.0) } else { 96.0 }
            if ($doneCount -ge $jobs.Count) { break }
            Start-Sleep -Milliseconds 80
        }

        # Collect mDNS & SSDP maps
        $mdnsMap = @{}; $ssdpMap = @{}
        if ($mdnsJob) {
            try { $mo = $mdnsJob.Pipe.EndInvoke($mdnsJob.Handle); if ($mo -and $mo.Count -gt 0 -and $mo[0]) { $mdnsMap = $mo[0] } } catch {}
            finally { try { $mdnsJob.Pipe.Dispose() } catch {} }
        }
        if ($ssdpJob) {
            try { $so = $ssdpJob.Pipe.EndInvoke($ssdpJob.Handle); if ($so -and $so.Count -gt 0 -and $so[0]) { $ssdpMap = $so[0] } } catch {}
            finally { try { $ssdpJob.Pipe.Dispose() } catch {} }
        }

        $pool.Close()
        $pool.Dispose()

        # Bulk ARP table lookup (single pass instead of N arp.exe processes)
        $sync.Percent = 98.0
        $sync.Status  = '__ARP__'
        $arpMap = @{}
        foreach ($k in $P.LocalMACs.Keys) { $arpMap[$k] = $P.LocalMACs[$k] }

        $gotNeighbor = $false
        if (Get-Command Get-NetNeighbor -ErrorAction SilentlyContinue) {
            try {
                foreach ($n in @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop)) {
                    $ll = [string]$n.LinkLayerAddress
                    if ($ll -and $ll -match '^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$') {
                        $normMac = $ll.Replace('-', ':').ToUpperInvariant()
                        if ($normMac -ne '00:00:00:00:00:00' -and $normMac -ne 'FF:FF:FF:FF:FF:FF') {
                            if (-not $arpMap.ContainsKey($n.IPAddress)) { $arpMap[$n.IPAddress] = $normMac }
                        }
                    }
                }
                $gotNeighbor = $true
            } catch {}
        }
        if (-not $gotNeighbor) {
            try {
                $arpOut = (& "$env:windir\System32\arp.exe" -a 2>$null | Out-String)
                foreach ($line in ($arpOut -split "`r?`n")) {
                    if ($line -match '^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+(([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})') {
                        $aip = $Matches[1]
                        $normMac = $Matches[2].Replace('-', ':').ToUpperInvariant()
                        if ($normMac -ne '00:00:00:00:00:00' -and $normMac -ne 'FF:FF:FF:FF:FF:FF') {
                            if (-not $arpMap.ContainsKey($aip)) { $arpMap[$aip] = $normMac }
                        }
                    }
                }
            } catch {}
        }

        # Enrich alive hosts with MAC, Vendor, and refined OS/Device classification
        $oui = $P.OUITable
        $netVendors     = @('Cisco', 'TP-Link', 'Ubiquiti', 'MikroTik', 'Netgear', 'D-Link', 'Aruba', 'Juniper', 'Fortinet', 'Zyxel', 'Linksys', 'Tenda', 'DrayTek')
        $printerVendors = @('Canon', 'Brother', 'Epson', 'Kyocera', 'Konica Minolta', 'Xerox', 'Ricoh', 'Lexmark', 'Zebra')
        $nasVendors     = @('Synology', 'QNAP')

        $aliveRows = New-Object System.Collections.Generic.List[object]
        foreach ($j in $jobs) {
            $r = $j.Result
            if (-not $r -or -not $r.IsAlive) { continue }

            if ($r.MACAddress -eq 'N/A' -and $arpMap.ContainsKey($r.IPAddress)) {
                $r.MACAddress = $arpMap[$r.IPAddress]
            }
            if ($r.MACAddress -ne 'N/A' -and $r.MACAddress.Length -ge 8) {
                $pref = $r.MACAddress.Substring(0, 8).Replace(':', '').ToUpperInvariant()
                if ($oui.ContainsKey($pref)) { $r.Vendor = $oui[$pref] }
            }

            # Merge mDNS / SSDP discovery info
            $dParts = @()
            if ($mdnsMap.ContainsKey($r.IPAddress) -and $mdnsMap[$r.IPAddress]) {
                $mName = [string]$mdnsMap[$r.IPAddress]
                $dParts += "mDNS: $mName"
                if ($r.Hostname -eq 'N/A' -or -not $r.Hostname) { $r.Hostname = $mName }
            }
            if ($ssdpMap.ContainsKey($r.IPAddress) -and $ssdpMap[$r.IPAddress]) {
                $dParts += "SSDP: $($ssdpMap[$r.IPAddress])"
            }
            if ($dParts.Count -gt 0) {
                $r.Discovery = $dParts -join ' | '
                if (-not $r.Banner) { $r.Banner = $r.Discovery }
            }

            # Improved OS / Device classification (no dead code, vendor + TTL + port aware)
            $ports = @($r.OpenPorts)
            $ttl   = [int]$r.TTL
            $ven   = [string]$r.Vendor
            $hasWinRpc = ($ports -contains '135') -or ($ports -contains '3389')
            $hasSmb    = ($ports -contains '445') -or ($ports -contains '139')
            $hasSsh    = ($ports -contains '22')
            $hasWeb    = ($ports -contains '80') -or ($ports -contains '443') -or ($ports -contains '8080')
            $hasPrint  = ($ports -contains '9100') -or ($ports -contains '515') -or ($ports -contains '631')
            $hasNet    = ($ports -contains '23') -or ($ports -contains '161/udp') -or ($ports -contains '2000')

            if ($r.IsPrinterMib -or $hasPrint -or ($printerVendors -contains $ven)) {
                $r.OSGuess = 'Printer'
            } elseif ($nasVendors -contains $ven) {
                $r.OSGuess = 'NAS / Linux'
            } elseif ($ven -eq 'RaspberryPi') {
                $r.OSGuess = 'Linux (Raspberry Pi)'
            } elseif ($ven -eq 'Espressif') {
                $r.OSGuess = 'IoT / Embedded'
            } elseif ($hasWinRpc -or ($hasSmb -and $ttl -gt 64 -and $ttl -le 128)) {
                $r.OSGuess = 'Windows'
            } elseif ($hasNet -or ($netVendors -contains $ven)) {
                $r.OSGuess = if ($r.IPAddress -match '\.(1|254)$') { 'Router / Gateway' } else { 'Network Device' }
            } elseif ($r.IPAddress -match '\.(1|254)$') {
                $r.OSGuess = 'Network Device / Gateway'
            } elseif ($ven -eq 'Apple') {
                $r.OSGuess = if ($hasSsh -or $hasSmb) { 'macOS' } else { 'Apple (macOS / iOS)' }
            } elseif ($hasSsh) {
                $r.OSGuess = if ($ttl -gt 64 -and $ttl -le 128) { 'Windows (SSH)' } else { 'Linux / Unix (SSH)' }
            } elseif ($hasSmb -and $ttl -gt 0 -and $ttl -le 64) {
                $r.OSGuess = 'Linux / Samba'
            } elseif ($ttl -gt 0) {
                if ($ttl -le 64) {
                    $r.OSGuess = if ($hasWeb) { 'Linux / IoT (Web)' } else { 'Linux / macOS / Android' }
                } elseif ($ttl -le 128) {
                    $r.OSGuess = 'Windows'
                } else {
                    $r.OSGuess = 'Network Device'
                }
            } elseif ($hasWeb) {
                $r.OSGuess = 'Web Server / IoT'
            } else {
                $r.OSGuess = 'Unknown'
            }

            $aliveRows.Add($r)
        }

        # Safe single-item sort
        $sorted = @($aliveRows.ToArray() | Sort-Object { [System.Version]$_.IPAddress })
        $sw.Stop()
        $sync.Rows    = $sorted
        $sync.Elapsed = $sw.Elapsed.TotalSeconds
        $sync.Percent = 100.0
        $sync.Result  = if ($sync.Cancel) { 'cancel' } else { 'ok' }
    } catch {
        $sync.Error  = $_.Exception.Message
        $sync.Result = 'error'
    } finally {
        $sync.Done = $true
    }
}
#endregion

#region ---------------------------------------------------------------- UI Helpers
function P([double]$v) { return [NetScanUI.Theme]::Px($v) }
function Place($c, [int]$x, [int]$y, [int]$w, [int]$h) { [NetScanUI.Theme]::Place($c, $x, $y, $w, $h) }

function New-Text($Parent, [int]$x, [int]$y, [int]$w, [int]$h, $Font, $Color) {
    $l = New-Object System.Windows.Forms.Label
    $l.UseMnemonic = $false; $l.AutoSize = $false; $l.BackColor = [System.Drawing.Color]::Transparent
    $l.Font = $Font; $l.ForeColor = $Color
    Place $l $x $y $w $h
    $Parent.Controls.Add($l)
    return $l
}
function New-Caption($Parent, [int]$x, [int]$y, [int]$w) {
    return (New-Text $Parent $x $y $w 18 ([NetScanUI.Theme]::Small) ([NetScanUI.Theme]::Dim))
}
function New-Ctl([string]$Type, $Parent, [int]$x, [int]$y, [int]$w, [int]$h) {
    $c = New-Object "NetScanUI.$Type"
    Place $c $x $y $w $h
    $Parent.Controls.Add($c)
    return $c
}
function New-Dialog([string]$Title, [string]$Sub, [int]$W, [int]$H) {
    $d = New-Object NetScanUI.AppForm
    $d.Title = $Title; $d.Subtitle = $Sub; $d.Text = $Title
    $d.ShowInTaskbar = $false; $d.MinimizeBox = $false
    $d.StartPosition = 'CenterParent'
    $d.SetDesignSize($W, $H)
    return $d
}

function Write-Log([string]$Msg) {
    $sync.Log.Enqueue(('[{0:HH:mm:ss}] {1}' -f (Get-Date), $Msg))
    Read-LogQueue
}
function Read-LogQueue {
    $line = $null
    $sb = New-Object System.Text.StringBuilder
    while ($sync.Log.TryDequeue([ref]$line)) { [void]$sb.Append($line).Append("`r`n") }
    if (-not ($sb.Length -and $LogBox)) { return }
    $end = $LogBox.GetPositionFromCharIndex([math]::Max(0, $LogBox.TextLength - 1))
    $atEnd = ($LogBox.TextLength -eq 0) -or ($end.Y -le $LogBox.ClientSize.Height + 2 * $LogBox.Font.Height)
    $LogBox.AppendText($sb.ToString())
    if ($atEnd) { $LogBox.SelectionStart = $LogBox.TextLength; $LogBox.SelectionLength = 0; $LogBox.ScrollToCaret() }
}

function Show-Msg([string]$Text, [string]$Kind = 'info', [string]$Buttons = 'OK', [string]$OkText = '') {
    $k = @{ info = 0; warn = 1; error = 2; question = 3 }[$Kind]
    $title = @{ info = $AppName; warn = (T 'warnTitle'); error = (T 'errTitle'); question = $AppName }[$Kind]
    switch ($Buttons) {
        'YesNo'    { $names = @((T 'btnNo'), (T 'btnYes')); $codes = @('No', 'Yes'); $prim = 1; $cancel = 0 }
        'OKCancel' { $ok = $OkText; if (-not $ok) { $ok = T 'btnOK' }; $names = @((T 'btnCancelDlg'), $ok); $codes = @('Cancel', 'OK'); $prim = 1; $cancel = 0 }
        default    { $names = @((T 'btnOK')); $codes = @('OK'); $prim = 0; $cancel = 0 }
    }
    $owner = $null; if ($Form -and $Form.Visible) { $owner = $Form }
    $i = [NetScanUI.Dialogs]::Msg($owner, $title, $Text, [string[]]$names, $prim, $k, $cancel)
    return $codes[$i]
}

function Set-Status([string]$Text, $Color = $null) {
    $lblStatus.Text = $Text
    $lblStatus.ForeColor = if ($null -ne $Color) { $Color } else { [NetScanUI.Theme]::Text }
}

function Get-RiskLabel([string]$RiskKey) {
    switch ($RiskKey) {
        'High'   { return (T 'riskHigh') }
        'Medium' { return (T 'riskMed') }
        default  { return (T 'riskLow') }
    }
}
#endregion

#region ---------------------------------------------------------------- Main Window
$Form = New-Object NetScanUI.AppForm
$Form.Title = "$AppName  $AppVerText"
$Form.Text  = "$AppName $AppVerText"
$Form.MinimizeBox = $true
$Form.SubtitleRight = 554
$Form.SetDesignSize(960, 740)

$btnWebUi = New-Ctl 'FlatButton' $Form 564 24 116 34
$btnLang  = New-Ctl 'FlatButton' $Form 686 24 104 34
$btnAbout = New-Ctl 'FlatButton' $Form 796 24 104 34
$btnTheme = New-Ctl 'FlatButton' $Form 906 24 34 34
$btnTheme.Font = [NetScanUI.Theme]::Icon
function Set-ThemeGlyph { $btnTheme.Text = if ([NetScanUI.Theme]::Light) { [string][char]0xE708 } else { [string][char]0xE706 } }
Set-ThemeGlyph

# --- Top Left Card: Target & Network
$cardTarget    = New-Ctl 'Card' $Form 20 84 454 194
$capAdapter    = New-Caption $cardTarget 18 44 418
$dropAdapter   = New-Ctl 'DropField' $cardTarget 18 64 372 34
$btnRefresh    = New-Ctl 'FlatButton' $cardTarget 396 64 40 34
$btnRefresh.Font = [NetScanUI.Theme]::Icon
$btnRefresh.Text = [string][char]0xE72C
$capTarget     = New-Caption $cardTarget 18 108 418
$fldTarget     = New-Ctl 'Field' $cardTarget 18 128 418 34
$lblTargetInfo = New-Text $cardTarget 18 166 418 20 ([NetScanUI.Theme]::Small) ([NetScanUI.Theme]::Dim)

# --- Top Right Card: Scan Options
$cardOptions    = New-Ctl 'Card' $Form 486 84 454 194
$capProfile     = New-Caption $cardOptions 18 44 418
$segProfile     = New-Ctl 'Segmented' $cardOptions 18 64 418 30
$lblProfileHint = New-Text $cardOptions 18 96 418 18 ([NetScanUI.Theme]::Small) ([NetScanUI.Theme]::Dim)
$tgPorts        = New-Ctl 'Toggle' $cardOptions 18 118 418 22
$tgStealth      = New-Ctl 'Toggle' $cardOptions 18 142 418 22
$tgShares       = New-Ctl 'Toggle' $cardOptions 18 166 418 22

$tgPorts.Checked   = [bool][int](Get-Setting 'DoPorts' 1)
$tgStealth.Checked = [bool][int](Get-Setting 'DoStealth' 1)
$tgShares.Checked  = [bool][int](Get-Setting 'DoShares' 0)

# --- Middle Card: Discovered Devices
$cardResults = New-Ctl 'Card' $Form 20 288 920 294
$lblSummary  = New-Text $cardResults 340 14 562 22 ([NetScanUI.Theme]::Small) ([NetScanUI.Theme]::Dim)
$lblSummary.TextAlign = 'MiddleRight'
$fldSearch   = New-Ctl 'Field' $cardResults 18 44 330 30
$segFilter   = New-Ctl 'Segmented' $cardResults 358 44 544 30

$grid = New-Ctl 'ThemedGrid' $cardResults 18 82 884 198
$colSpecs = @(
    @{ Name='No';       W=34;  Align='MiddleCenter'; Fill=$false },
    @{ Name='IP';       W=102; Align='MiddleLeft';   Fill=$false },
    @{ Name='Host';     W=122; Align='MiddleLeft';   Fill=$false },
    @{ Name='MAC';      W=114; Align='MiddleLeft';   Fill=$false },
    @{ Name='Vendor';   W=80;  Align='MiddleLeft';   Fill=$false },
    @{ Name='OS';       W=116; Align='MiddleLeft';   Fill=$false },
    @{ Name='Ports';    W=98;  Align='MiddleLeft';   Fill=$false },
    @{ Name='Risk';     W=56;  Align='MiddleCenter'; Fill=$false },
    @{ Name='Banner';   W=92;  Align='MiddleLeft';   Fill=$true  },
    @{ Name='Diff';     W=68;  Align='MiddleCenter'; Fill=$false }
)
foreach ($cs in $colSpecs) {
    $col = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $col.Name = $cs.Name
    $col.Width = P $cs.W
    if ($cs.Fill) { $col.AutoSizeMode = 'Fill'; $col.MinimumWidth = P 80 }
    $col.SortMode = 'Automatic'
    $col.DefaultCellStyle.Alignment = $cs.Align
    [void]$grid.Columns.Add($col)
}

# --- Status Card
$cardStat  = New-Ctl 'Card' $Form 20 592 920 84
$lblStatus = New-Text $cardStat 18 12 660 22 ([NetScanUI.Theme]::Bold) ([NetScanUI.Theme]::Text)
$lblTime   = New-Text $cardStat 684 12 218 22 ([NetScanUI.Theme]::Small) ([NetScanUI.Theme]::Dim)
$lblTime.TextAlign = 'MiddleRight'
$bar       = New-Ctl 'GlowBar' $cardStat 18 42 884 10
$lblDetail = New-Text $cardStat 18 58 884 20 ([NetScanUI.Theme]::Small) ([NetScanUI.Theme]::Dim)

# --- Bottom Buttons
$btnLog     = New-Ctl 'FlatButton' $Form 20 688 106 38
$btnExport  = New-Ctl 'FlatButton' $Form 134 688 134 38
$btnTools   = New-Ctl 'FlatButton' $Form 276 688 136 38
$btnHistory = New-Ctl 'FlatButton' $Form 420 688 124 38
$btnClose   = New-Ctl 'FlatButton' $Form 688 688 120 38
$btnScan    = New-Ctl 'FlatButton' $Form 816 688 124 38
$btnScan.Primary = $true

$ToolTip = New-Object System.Windows.Forms.ToolTip

# --- Menus
$LangMenu = [NetScanUI.DarkColors]::NewMenu()
foreach ($code in @($Lang.Keys | Sort-Object { $Lang[$_].langName })) {
    $mi = New-Object System.Windows.Forms.ToolStripMenuItem($Lang[$code].langName)
    $mi.Tag = $code; $mi.ForeColor = [NetScanUI.Theme]::Text
    $mi.Add_Click({ param($o, $e) Set-Language ([string]$o.Tag) })
    [void]$LangMenu.Items.Add($mi)
}

$ExportMenu = [NetScanUI.DarkColors]::NewMenu()
foreach ($it in @(@('mnuExpHtml', { Export-Report 'html' }), @('mnuExpCsv', { Export-Report 'csv' }), @('mnuExpJson', { Export-Report 'json' }), @('mnuExpTxt', { Export-Report 'txt' }))) {
    $mi = New-Object System.Windows.Forms.ToolStripMenuItem
    $mi.Tag = $it[0]; $mi.ForeColor = [NetScanUI.Theme]::Text
    $mi.Add_Click($it[1])
    [void]$ExportMenu.Items.Add($mi)
}

$ToolsMenu = [NetScanUI.DarkColors]::NewMenu()
foreach ($it in @(
    @('mnuToolSettings', { Show-SettingsDialog }),
    @('mnuToolInv',      { Show-InventoryManagerDialog }),
    @('-', $null),
    @('mnuToolWol',      { Show-WolDialog '' }),
    @('mnuToolWatch',    { Show-WatchDialog }),
    @('mnuToolCompare',  { Show-CompareDialog })
)) {
    if ($it[0] -eq '-') {
        [void]$ToolsMenu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    } else {
        $mi = New-Object System.Windows.Forms.ToolStripMenuItem
        $mi.Tag = $it[0]; $mi.ForeColor = [NetScanUI.Theme]::Text
        $mi.Add_Click($it[1])
        [void]$ToolsMenu.Items.Add($mi)
    }
}

$HistoryMenu = [NetScanUI.DarkColors]::NewMenu()
foreach ($it in @(@('mnuClearHist', { Clear-DiffHistory $false }), @('mnuClearAll', { Clear-DiffHistory $true }))) {
    $mi = New-Object System.Windows.Forms.ToolStripMenuItem
    $mi.Tag = $it[0]; $mi.ForeColor = [NetScanUI.Theme]::Text
    $mi.Add_Click($it[1])
    [void]$HistoryMenu.Items.Add($mi)
}

$RowMenu = [NetScanUI.DarkColors]::NewMenu()
$rowMenuSpec = @(
    @('mnuDetails',   { Show-SelectedDetails }),
    @('mnuEditInv',   { Show-EditSelectedInventory }),
    @('-', $null),
    @('mnuOpenHttp',  { Open-SelectedWeb 'http' }),
    @('mnuOpenHttps', { Open-SelectedWeb 'https' }),
    @('mnuOpenRdp',   { Open-SelectedRdp }),
    @('mnuOpenSsh',   { Open-SelectedSsh }),
    @('mnuOpenSmb',   { Open-SelectedSmb }),
    @('-', $null),
    @('mnuDiagPing',  { $r = Get-SelectedRowData; if ($r) { Show-DiagDialog $r.IPAddress } }),
    @('mnuDeepPorts', { $r = Get-SelectedRowData; if ($r) { Show-DeepPortDialog $r.IPAddress } }),
    @('mnuWol',       { Send-SelectedWol }),
    @('-', $null),
    @('mnuCopyIP',    { Copy-SelectedField 'IPAddress' }),
    @('mnuCopyMAC',   { Copy-SelectedField 'MACAddress' }),
    @('mnuCopyHost',  { Copy-SelectedField 'Hostname' }),
    @('mnuCopyRow',   { Copy-SelectedRow })
)
foreach ($it in $rowMenuSpec) {
    if ($it[0] -eq '-') {
        [void]$RowMenu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    } else {
        $mi = New-Object System.Windows.Forms.ToolStripMenuItem
        $mi.Tag = $it[0]; $mi.ForeColor = [NetScanUI.Theme]::Text
        $mi.Add_Click($it[1])
        [void]$RowMenu.Items.Add($mi)
    }
}

# --- Log Window
$LogForm = New-Object NetScanUI.AppForm
$LogForm.Header = $false; $LogForm.ShowInTaskbar = $false; $LogForm.StartPosition = 'Manual'
$LogForm.SetDesignSize(700, 460)
$LogBox = New-Object System.Windows.Forms.RichTextBox
$LogBox.ReadOnly = $true; $LogBox.BorderStyle = 'None'; $LogBox.WordWrap = $false; $LogBox.DetectUrls = $false
$LogBox.BackColor = [NetScanUI.Theme]::Field; $LogBox.ForeColor = [NetScanUI.Theme]::Text; $LogBox.Font = [NetScanUI.Theme]::Mono
[NetScanUI.Glass]::DarkScroll($LogBox)
$logCard = New-Ctl 'Card' $LogForm 16 16 668 374
Place $LogBox 12 12 644 350
$logCard.Controls.Add($LogBox)
$btnLogClear = New-Ctl 'FlatButton' $LogForm 16 404 120 38
$btnLogSave  = New-Ctl 'FlatButton' $LogForm 434 404 120 38
$btnLogClose = New-Ctl 'FlatButton' $LogForm 564 404 120 38
$LogForm.Owner = $Form
$LogForm.Add_FormClosing({ param($o, $e) if ($e.CloseReason -eq 'UserClosing') { $e.Cancel = $true; $LogForm.Hide() } })
$btnLogClose.Add_Click({ $LogForm.Hide() })
$btnLogClear.Add_Click({ $LogBox.Clear() })
$btnLogSave.Add_Click({
    $f = New-Object System.Windows.Forms.SaveFileDialog -Property @{
        Filter = 'Log (*.log)|*.log|Text (*.txt)|*.txt'
        FileName = ('NetScan_{0:yyyyMMdd_HHmmss}.log' -f (Get-Date))
    }
    if ($f.ShowDialog($LogForm) -eq 'OK') {
        [IO.File]::WriteAllText($f.FileName, ($LogBox.Text -replace "`r?`n", "`r`n"), [Text.Encoding]::UTF8)
    }
})
#endregion

#region ---------------------------------------------------------------- UI State & Localization
function Update-ProfileHint {
    switch ($segProfile.SelectedIndex) {
        0 { $lblProfileHint.Text = T 'hintFast' }
        2 { $lblProfileHint.Text = T 'hintDeep' }
        default { $lblProfileHint.Text = T 'hintBalanced' }
    }
}

function Update-TargetInfo {
    $raw = $fldTarget.Text.Trim()
    $info = Get-IPRangeInfo $raw
    if (-not $info) {
        $lblTargetInfo.ForeColor = [NetScanUI.Theme]::Warn
        $lblTargetInfo.Text = T 'targetInvalid'
        return
    }
    $lblTargetInfo.ForeColor = [NetScanUI.Theme]::Dim
    if ($info.Truncated) {
        $lblTargetInfo.ForeColor = [NetScanUI.Theme]::Warn
        $lblTargetInfo.Text = T 'targetTrunc' $info.Hosts.Count $script:MaxHosts
        return
    }
    $ai = $dropAdapter.SelectedIndex
    if ($ai -ge 0 -and $ai -lt $App.Adapters.Count -and $App.Adapters[$ai].CIDR -eq $info.Normalized) {
        $a = $App.Adapters[$ai]
        $lblTargetInfo.Text = T 'targetInfo' $info.Hosts.Count $a.Alias $a.MAC
    } else {
        $lblTargetInfo.Text = T 'targetInfoMan' $info.Hosts.Count
    }
}

function Refresh-Adapters([switch]$KeepTarget) {
    $App.Adapters = @(Get-ActiveAdapters)
    $dropAdapter.Placeholder = T 'adpNone'
    $App.SyncingAdp = $true
    try {
        if ($App.Adapters.Count -gt 0) {
            $dropAdapter.SetItems([string[]]@($App.Adapters | ForEach-Object { $_.Display }), 0)
            if (-not $KeepTarget -and -not $fldTarget.Text.Trim()) {
                $fldTarget.Text = $App.Adapters[0].CIDR
            }
            if (-not $App.Busy) {
                Set-Status (T 'ready') ([NetScanUI.Theme]::Ok)
                $lblDetail.Text = T 'adpFound' $App.Adapters.Count
            }
        } else {
            $dropAdapter.SetItems([string[]]@(), -1)
            if (-not $App.Busy) {
                Set-Status (T 'adpNone') ([NetScanUI.Theme]::Warn)
            }
        }
    } finally { $App.SyncingAdp = $false }
    Update-TargetInfo
}

function Update-SummaryBadge {
    $all = @($App.Results)
    if ($all.Count -eq 0) { $lblSummary.Text = ''; return }
    $hi  = @($all | Where-Object { $_.Risk -eq 'High' }).Count
    $med = @($all | Where-Object { $_.Risk -eq 'Medium' }).Count
    if ($App.DiffHasPrev -and ($App.DiffAdded.Count -gt 0 -or $App.DiffRemoved.Count -gt 0)) {
        $lblSummary.Text = T 'summaryDiff' $all.Count $App.DiffAdded.Count $App.DiffRemoved.Count
    } else {
        $lblSummary.Text = T 'summaryBadge' $all.Count $hi $med
    }
}

function Populate-Grid {
    $q = $fldSearch.Text.Trim().ToLowerInvariant()
    $fi = $segFilter.SelectedIndex
    $grid.SuspendLayout()
    try {
        $grid.Rows.Clear()
        $seq = 0
        foreach ($r in @($App.Results)) {
            if ($fi -eq 1 -and $r.Risk -ne 'High') { continue }
            if ($fi -eq 2 -and $r.Risk -ne 'Medium') { continue }
            if ($fi -eq 3 -and -not $r.IsNew) { continue }
            if ($fi -eq 4 -and $r.OSGuess -ne 'Printer' -and -not $r.IsPrinterMib) { continue }
            if ($fi -eq 5 -and -not $r.IsUnknown) { continue }
            $portsText = if ($r.OpenPorts.Count -gt 0) { $r.OpenPorts -join ', ' } else { T 'none' }
            $hostDisp = if ($r.Alias) { "$($r.Alias) ($($r.Hostname))" } else { $r.Hostname }
            if ($q) {
                $hay = "$($r.IPAddress) $hostDisp $($r.MACAddress) $($r.Vendor) $($r.OSGuess) $portsText $($r.Banner) $($r.Note) $($r.Location)".ToLowerInvariant()
                if (-not $hay.Contains($q)) { continue }
            }
            $seq++
            $diffStr = if ($r.IsUnknown) { T 'diffUnknown' } elseif ($r.Trusted) { T 'diffTrusted' } elseif ($r.IsNew) { T 'diffNew' } else { T 'diffSame' }
            $riskDisp = Get-RiskLabel $r.Risk
            $idx = $grid.Rows.Add($seq, $r.IPAddress, $hostDisp, $r.MACAddress, $r.Vendor, $r.OSGuess, $portsText, $riskDisp, $r.Banner, $diffStr)
            $row = $grid.Rows[$idx]
            $row.Tag = $r
            $row.Cells['Risk'].Tag = $r.Risk
            if ($r.IsUnknown) {
                $row.Cells['Diff'].Style.ForeColor = [NetScanUI.Theme]::Danger
                $row.Cells['Diff'].Style.SelectionForeColor = [NetScanUI.Theme]::Danger
                $row.Cells['Diff'].Style.Font = [NetScanUI.Theme]::Bold
            } elseif ($r.Trusted) {
                $row.Cells['Diff'].Style.ForeColor = [NetScanUI.Theme]::Ok
                $row.Cells['Diff'].Style.SelectionForeColor = [NetScanUI.Theme]::Ok
                $row.Cells['Diff'].Style.Font = [NetScanUI.Theme]::Bold
            }
        }
    } finally { $grid.ResumeLayout() }
    Update-SummaryBadge
}

function Set-Busy([bool]$Busy) {
    $App.Busy = $Busy
    $dropAdapter.Enabled = -not $Busy
    $btnRefresh.Enabled  = -not $Busy
    $fldTarget.Enabled   = -not $Busy
    $segProfile.Enabled  = -not $Busy
    $tgPorts.Enabled     = -not $Busy
    $tgStealth.Enabled   = -not $Busy
    $tgShares.Enabled    = -not $Busy
    $btnExport.Enabled   = -not $Busy
    $btnTools.Enabled    = -not $Busy
    $btnHistory.Enabled  = -not $Busy
    if ($Busy) {
        $btnScan.Text = T 'btnStop'
        $btnScan.Primary = $false
        $btnScan.DangerStyle = $true
        $bar.Error = $false
        $bar.Value = 0
    } else {
        $btnScan.Text = T 'btnScan'
        $btnScan.DangerStyle = $false
        $btnScan.Primary = $true
    }
}

function Update-DiffDetail {
    if ($App.DiffHasPrev) {
        if ($App.DiffAdded.Count -gt 0 -and $App.DiffRemoved.Count -gt 0) {
            $lblDetail.Text = T 'dtDiff' $App.DiffAdded.Count ($App.DiffAdded -join ', ') $App.DiffRemoved.Count ($App.DiffRemoved -join ', ')
        } elseif ($App.DiffAdded.Count -gt 0) {
            $lblDetail.Text = T 'dtDiffAdded' ($App.DiffAdded -join ', ')
        } elseif ($App.DiffRemoved.Count -gt 0) {
            $lblDetail.Text = T 'dtDiffRemoved' ($App.DiffRemoved -join ', ')
        } else {
            $lblDetail.Text = T 'dtDiffSame'
        }
    } else {
        $lblDetail.Text = T 'dtDiffFirst'
    }
}

function Apply-Language {
    $Form.Subtitle = T 'subtitle'
    $btnWebUi.Text = T 'btnWebUi'
    $ToolTip.SetToolTip($btnWebUi, (T 'ttWebUi'))
    $btnLang.Text  = $Lang[$App.Lang].langName + '  ' + [char]0x25BE
    $btnAbout.Text = T 'btnAbout'
    $cardTarget.Title  = T 'cardTarget'
    $capAdapter.Text   = T 'lblAdapter'
    $dropAdapter.Placeholder = T 'adpNone'
    $ToolTip.SetToolTip($btnRefresh, (T 'ttRefresh'))
    $capTarget.Text    = T 'lblTarget'
    $fldTarget.Placeholder = T 'phTarget'

    $cardOptions.Title = T 'cardOptions'
    $capProfile.Text   = T 'lblProfile'
    $segProfile.SetOptions([string[]]@((T 'profFast'), (T 'profBalanced'), (T 'profDeep')))
    Update-ProfileHint
    $tgPorts.Text      = T 'tgPorts'
    $tgStealth.Text    = T 'tgStealth'
    $tgShares.Text     = T 'tgShares'

    $cardResults.Title = T 'cardResults'
    $fldSearch.Placeholder = T 'phSearch'
    $segFilter.SetOptions([string[]]@((T 'fltAll'), (T 'fltHigh'), (T 'fltMed'), (T 'fltNew'), (T 'fltPrinters'), (T 'fltUnknown')))

    $colMap = @{ No='colNo'; IP='colIP'; Host='colHost'; MAC='colMAC'; Vendor='colVendor'; OS='colOS'; Ports='colPorts'; Risk='colRisk'; Banner='colBanner'; Diff='colDiff' }
    foreach ($c in $grid.Columns) { if ($colMap.ContainsKey($c.Name)) { $c.HeaderText = T $colMap[$c.Name] } }

    $btnLog.Text     = T 'btnLog'
    $btnExport.Text  = (T 'btnExport') + '  ' + [char]0x25BE
    $btnTools.Text   = (T 'btnTools') + '  ' + [char]0x25BE
    $btnHistory.Text = (T 'btnHistory') + '  ' + [char]0x25BE
    $btnClose.Text   = T 'btnClose'
    $btnScan.Text    = if ($App.Busy) { T 'btnStop' } else { T 'btnScan' }

    $LogForm.Text    = T 'logTitle'
    $btnLogClear.Text = T 'btnClear'
    $btnLogSave.Text  = T 'btnSave'
    $btnLogClose.Text = T 'btnCloseDlg'

    foreach ($m in @($ExportMenu, $ToolsMenu, $HistoryMenu, $RowMenu)) {
        foreach ($it in $m.Items) {
            if ($it -is [System.Windows.Forms.ToolStripMenuItem] -and $it.Tag) { $it.Text = T ([string]$it.Tag) }
        }
    }
    foreach ($it in $LangMenu.Items) { $it.Checked = ([string]$it.Tag -eq $App.Lang) }

    Update-TargetInfo
    Populate-Grid
    if (-not $App.Busy) {
        switch ($App.LastState) {
            'done'   { Set-Status (T 'stDone' $App.Results.Count $App.LastElapsed) ([NetScanUI.Theme]::Ok); Update-DiffDetail }
            'none'   { Set-Status (T 'stDoneNone' $App.LastElapsed) ([NetScanUI.Theme]::Warn); Update-DiffDetail }
            'cancel' { Set-Status (T 'stCancelled' $App.Results.Count) ([NetScanUI.Theme]::Warn) }
            default  {
                Set-Status (T 'ready') ([NetScanUI.Theme]::Ok)
                if ($App.Adapters.Count -gt 0) { $lblDetail.Text = T 'adpFound' $App.Adapters.Count }
            }
        }
    }
}

function Set-Language([string]$Code) {
    if (-not $Lang.ContainsKey($Code) -or $Code -eq $App.Lang) { return }
    $App.Lang = $Code
    Set-Setting 'Language' $Code
    Apply-Language
}
#endregion

#region ---------------------------------------------------------------- Actions (Scan, Diff, Context, Export)
function Get-SelectedRowData {
    if ($grid.SelectedRows.Count -eq 0) { return $null }
    return $grid.SelectedRows[0].Tag
}

function Copy-SelectedField([string]$Prop) {
    $r = Get-SelectedRowData
    if (-not $r) { return }
    $v = [string]$r.$Prop
    if ($v) { try { [System.Windows.Forms.Clipboard]::SetText($v) } catch {} }
}

function Copy-SelectedRow {
    $r = Get-SelectedRowData
    if (-not $r) { return }
    $ports = if ($r.OpenPorts.Count -gt 0) { $r.OpenPorts -join ',' } else { 'None' }
    $line = "$($r.IPAddress)`t$($r.Hostname)`t$($r.MACAddress)`t$($r.Vendor)`t$($r.OSGuess)`t$ports`t$($r.Risk)`t$($r.Banner)"
    try { [System.Windows.Forms.Clipboard]::SetText($line) } catch {}
}

function Start-ExternalApp([string]$FileName, [string]$Arguments) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName        = $FileName
    $psi.Arguments       = $Arguments
    $psi.UseShellExecute = $true
    $psi.WindowStyle     = [System.Diagnostics.ProcessWindowStyle]::Normal
    [void][System.Diagnostics.Process]::Start($psi)
}

function Open-SelectedWeb([string]$Scheme) {
    $r = Get-SelectedRowData
    if (-not $r) { return }
    try { Start-ExternalApp "${Scheme}://$($r.IPAddress)" '' } catch {}
}

function Show-RdpDialog([string]$TargetIP) {
    if (-not $TargetIP) { return }
    $d = New-Dialog (T 'dlgRdp') (T 'rdpSub' $TargetIP) 440 262
    $card = New-Ctl 'Card' $d 20 80 400 108
    $cap  = New-Caption $card 18 18 364; $cap.Text = T 'rdpPortLbl'
    $fP   = New-Ctl 'Field' $card 18 42 364 36; $fP.Text = '3389'
    $bCan = New-Ctl 'FlatButton' $d 184 204 114 38; $bCan.Text = T 'btnCancelDlg'
    $bGo  = New-Ctl 'FlatButton' $d 306 204 114 38; $bGo.Text  = T 'rdpConnect'; $bGo.Primary = $true

    $ctx = @{ d = $d; ip = $TargetIP; fp = $fP }
    $doConnect = {
        $raw = $ctx.fp.Text.Trim()
        if (-not $raw) { $raw = '3389' }
        $pNum = 0
        if (-not [int]::TryParse($raw, [ref]$pNum) -or $pNum -lt 1 -or $pNum -gt 65535) {
            [void](Show-Msg (T 'rdpBadPort') 'warn')
            $ctx.fp.Box.Focus(); $ctx.fp.Box.SelectAll()
            return
        }
        $ctx.d.Close()
        try {
            Start-ExternalApp "$env:SystemRoot\System32\mstsc.exe" "/v:$($ctx.ip):$pNum"
        } catch {
            [void](Show-Msg $_.Exception.Message 'error')
        }
    }.GetNewClosure()

    $bCan.Add_Click({ $ctx.d.Close() }.GetNewClosure())
    $bGo.Add_Click($doConnect)
    $fP.Box.Add_KeyDown({ param($o, $e) if ($e.KeyCode -eq 'Return') { $e.SuppressKeyPress = $true; & $doConnect } }.GetNewClosure())
    $d.Add_KeyDown({ param($o, $e) if ($e.KeyCode -eq 'Escape') { $ctx.d.Close() } }.GetNewClosure())
    $d.Add_Shown({ $ctx.fp.Box.Focus(); $ctx.fp.Box.SelectAll() }.GetNewClosure())
    [void]$d.ShowDialog($Form)
    $d.Dispose()
}

function Open-SelectedRdp {
    $r = Get-SelectedRowData; if (-not $r) { return }
    Show-RdpDialog $r.IPAddress
}

function Open-SelectedSsh {
    $r = Get-SelectedRowData; if (-not $r) { return }
    try { Start-ExternalApp 'cmd.exe' "/k ssh $($r.IPAddress)" } catch {}
}

function Open-SelectedSmb {
    $r = Get-SelectedRowData; if (-not $r) { return }
    try { Start-ExternalApp 'explorer.exe' "\\$($r.IPAddress)" } catch {}
}

function Send-SelectedWol {
    $r = Get-SelectedRowData; if (-not $r) { return }
    if (-not $r.MACAddress -or $r.MACAddress -eq 'N/A') { [void](Show-Msg (T 'wolBadMac') 'warn'); return }
    if ([NetScanUI.NetProbes]::SendWakeOnLan($r.MACAddress, '')) {
        Write-Log (T 'wolSent' "$($r.MACAddress) ($($r.IPAddress))")
        [void](Show-Msg (T 'wolSent' "$($r.MACAddress) ($($r.IPAddress))") 'info')
    } else {
        [void](Show-Msg (T 'wolBadMac') 'error')
    }
}

function Show-SelectedDetails {
    $r = Get-SelectedRowData
    if (-not $r) { return }
    $supList = @($r.Supplies)
    $hasTonerUi = ($supList.Count -gt 0 -or $r.PageCount -ge 0)
    $showSups = @($supList | Select-Object -First 6)

    $pingTxt = if ($r.PingBlocked) { T 'detPingBlocked' } else { T 'detTtlMs' $r.TTL $r.LatencyMs }
    $ports = if ($r.OpenPorts.Count -gt 0) { $r.OpenPorts -join ', ' } else { T 'none' }
    $banner = if ($r.Banner) { $r.Banner } else { T 'none' }

    $pairs = New-Object System.Collections.Generic.List[object]
    $pairs.Add(@((T 'colIP'),     $r.IPAddress, 'text'))
    $pairs.Add(@((T 'colHost'),   $r.Hostname,  'text'))
    $pairs.Add(@((T 'colMAC'),    $r.MACAddress,'text'))
    $pairs.Add(@((T 'colVendor'), $r.Vendor,    'text'))
    $pairs.Add(@((T 'colOS'),     $r.OSGuess,   'text'))
    $pairs.Add(@((T 'detPing'),   $pingTxt,     $(if ($r.PingBlocked) { 'warn' } else { 'text' })))
    $pairs.Add(@((T 'colPorts'),  $ports,       'text'))
    $pairs.Add(@((T 'colRisk'),   (Get-RiskLabel $r.Risk), 'risk'))
    if ($r.Discovery) { $pairs.Add(@((T 'detDiscovery'), $r.Discovery, 'acc')) }
    if ($r.TlsCert -and $r.TlsCert.Valid) {
        $c = $r.TlsCert
        $tlsStr = T 'detTlsVal' $c.Subject $c.Issuer $c.ExpiryDate $c.DaysLeft
        $tlsKind = if ($c.IsExpired) { 'bad' } elseif ($c.ExpiringSoon) { 'warn' } else { 'ok' }
        $pairs.Add(@((T 'detTlsCert'), $tlsStr, $tlsKind))
    }
    if ($r.Alias -or $r.Trusted -or $r.IsUnknown -or $r.Note) {
        $invParts = @()
        if ($r.Alias) { $invParts += $r.Alias }
        if ($r.Location) { $invParts += "[$($r.Location)]" }
        if ($r.Trusted) { $invParts += (T 'detTrusted') } elseif ($r.IsUnknown) { $invParts += (T 'detUnauthorized') }
        if ($r.Note) { $invParts += $r.Note }
        $invKind = if ($r.IsUnknown) { 'bad' } elseif ($r.Trusted) { 'ok' } else { 'text' }
        $pairs.Add(@((T 'detInventory'), ($invParts -join ' · '), $invKind))
    }

    $extraRows = [math]::Max(0, $pairs.Count - 8)
    $extraH = $extraRows * 25
    if ($hasTonerUi) {
        $extraH += 34 + ($showSups.Count * 24)
        if ($r.PageCount -ge 0) { $extraH += 24 }
    }
    $dlgH  = [math]::Min(740, 500 + $extraH)
    $cardH = $dlgH - 152

    $d = New-Dialog (T 'dlgDetails') (T 'detSub' $r.IPAddress) 640 $dlgH
    $card = New-Ctl 'Card' $d 20 80 600 $cardH
    $y = 16
    foreach ($pr in $pairs) {
        $k = New-Text $card 18 $y 150 22 ([NetScanUI.Theme]::Small) ([NetScanUI.Theme]::Dim)
        $k.Text = $pr[0]
        $valColor = [NetScanUI.Theme]::Text
        switch ($pr[2]) {
            'risk' { $valColor = if ($r.Risk -eq 'High') { [NetScanUI.Theme]::Danger } elseif ($r.Risk -eq 'Medium') { [NetScanUI.Theme]::Warn } else { [NetScanUI.Theme]::Ok } }
            'bad'  { $valColor = [NetScanUI.Theme]::Danger }
            'warn' { $valColor = [NetScanUI.Theme]::Warn }
            'ok'   { $valColor = [NetScanUI.Theme]::Ok }
            'acc'  { $valColor = [NetScanUI.Theme]::Accent2 }
        }
        $v = New-Text $card 172 $y 410 22 ([NetScanUI.Theme]::Bold) $valColor
        $v.Text = [string]$pr[1]
        $y += 24
    }

    if ($hasTonerUi) {
        $y += 4
        $capT = New-Caption $card 18 $y 564; $capT.Text = T 'detToner'
        $y += 20
        if ($r.PageCount -ge 0) {
            $kP = New-Text $card 18 $y 150 20 ([NetScanUI.Theme]::Small) ([NetScanUI.Theme]::Dim); $kP.Text = T 'detPages'
            $vP = New-Text $card 172 $y 410 20 ([NetScanUI.Theme]::Bold) ([NetScanUI.Theme]::Accent2); $vP.Text = ('{0:N0}' -f $r.PageCount)
            $y += 24
        }
        foreach ($sup in $showSups) {
            $tb = New-Ctl 'TonerBar' $card 18 $y 564 22
            $tb.LabelText  = [string]$sup.Name
            $tb.Percent    = [int]$sup.Percent
            $tb.ColorKey   = [string]$sup.ColorKey
            $tb.SupplyType = [int]$sup.SupplyType
            $tb.ValueText  = if ($sup.Percent -ge 0) { "$($sup.Percent)%" } elseif ($sup.Percent -eq -3) { T 'detTonerOk' } else { T 'detTonerUnk' }
            $y += 24
        }
        $y += 4
    }

    $capB = New-Caption $card 18 ($y + 2) 564; $capB.Text = T 'colBanner'
    $txtB = New-Object System.Windows.Forms.RichTextBox
    $txtB.ReadOnly = $true; $txtB.BorderStyle = 'None'; $txtB.DetectUrls = $false
    $txtB.BackColor = [NetScanUI.Theme]::Field; $txtB.ForeColor = [NetScanUI.Theme]::Text; $txtB.Font = [NetScanUI.Theme]::Mono
    $txtB.Text = $banner
    [NetScanUI.Glass]::DarkScroll($txtB)
    Place $txtB 18 ($y + 22) 564 38
    $card.Controls.Add($txtB)

    $capR = New-Caption $card 18 ($y + 66) 564; $capR.Text = T 'detRiskWhy'
    $reasonMap = @{
        telnet='detRiskTelnet'; ftp='detRiskFtp'; rdp='detRiskRdp'; smbc='detRiskSmbC'
        vnc='detRiskVnc'; redis='detRiskRedis'; db='detRiskDb'; tlsexp='detRiskTlsExp'
    }
    $rLines = @()
    foreach ($rk in @($r.RiskReasons)) { if ($reasonMap.ContainsKey($rk)) { $rLines += ('• ' + (T $reasonMap[$rk])) } }
    $lblR = New-Text $card 18 ($y + 86) 564 ([math]::Max(36, $cardH - $y - 96)) ([NetScanUI.Theme]::Small) ([NetScanUI.Theme]::Dim)
    $lblR.Text = if ($rLines.Count) { $rLines -join "`n" } else { T 'detRiskNone' }

    $btnCopy = New-Ctl 'FlatButton' $d 20 ($dlgH - 58) 136 38; $btnCopy.Text = T 'mnuCopyRow'
    $btnEdit = New-Ctl 'FlatButton' $d 164 ($dlgH - 58) 220 38; $btnEdit.Text = T 'mnuEditInv'
    $btnOk   = New-Ctl 'FlatButton' $d 500 ($dlgH - 58) 120 38; $btnOk.Text = T 'btnCloseDlg'; $btnOk.Primary = $true
    $ctx = @{ d = $d; row = $r; openEdit = $false }
    $btnCopy.Add_Click({ Copy-SelectedRow }.GetNewClosure())
    $btnEdit.Add_Click({ $ctx.openEdit = $true; $ctx.d.Close() }.GetNewClosure())
    $btnOk.Add_Click({ $ctx.d.Close() }.GetNewClosure())
    $d.Add_KeyDown({ param($o, $e) if ($e.KeyCode -eq 'Escape') { $ctx.d.Close() } }.GetNewClosure())
    [void]$d.ShowDialog($Form)
    $d.Dispose()
    if ($ctx.openEdit) {
        [void](Show-EditInventoryForMac ([string]$ctx.row.MACAddress) "$($ctx.row.MACAddress) · $($ctx.row.IPAddress)")
    }
}

# --- Dialog: Advanced Settings (Port Preset, Custom Ports, SNMP Community, Resolve, mDNS/SSDP, TLS)
function Show-SettingsDialog {
    $d = New-Dialog (T 'dlgSettings') (T 'setSub') 560 490
    $card = New-Ctl 'Card' $d 20 80 520 338
    $cP = New-Caption $card 18 18 484; $cP.Text = T 'setPortPreset'
    $sP = New-Ctl 'Segmented' $card 18 38 484 32
    $sP.SetOptions([string[]]@((T 'setPresStd'), (T 'setPresExt'), (T 'setPresCustom')))
    $sP.SelectedIndex = [math]::Max(0, [math]::Min(2, [int](Get-Setting 'PortPreset' 0)))

    $cC = New-Caption $card 18 82 484; $cC.Text = T 'setCustomLbl'
    $fC = New-Ctl 'Field' $card 18 102 484 34
    $fC.Text = [string](Get-Setting 'CustomPorts' '21,22,23,80,443,445,3306,3389,5900,8080,9100')
    $fC.Enabled = ($sP.SelectedIndex -eq 2)

    $cS = New-Caption $card 18 148 484; $cS.Text = T 'setSnmpLbl'
    $fS = New-Ctl 'Field' $card 18 168 484 34
    $fS.Text = [string](Get-Setting 'SnmpCommunity' 'public')

    $tRes = New-Ctl 'Toggle' $card 18 218 484 26; $tRes.Text = T 'setTgResolve'; $tRes.Checked = [bool][int](Get-Setting 'DoResolve' 1)
    $tMdn = New-Ctl 'Toggle' $card 18 252 484 26; $tMdn.Text = T 'setTgMdns';    $tMdn.Checked = [bool][int](Get-Setting 'DoMdns' 1)
    $tTls = New-Ctl 'Toggle' $card 18 286 484 26; $tTls.Text = T 'setTgTls';     $tTls.Checked = [bool][int](Get-Setting 'DoTls' 1)

    $bCancel = New-Ctl 'FlatButton' $d 290 432 120 38; $bCancel.Text = T 'btnCancelDlg'
    $bSave   = New-Ctl 'FlatButton' $d 420 432 120 38; $bSave.Text = T 'btnOK'; $bSave.Primary = $true

    $ctx = @{ d = $d; sP = $sP; fC = $fC; fS = $fS; tRes = $tRes; tMdn = $tMdn; tTls = $tTls }
    $sP.add_Changed({ $ctx.fC.Enabled = ($ctx.sP.SelectedIndex -eq 2) }.GetNewClosure())
    $bCancel.Add_Click({ $ctx.d.Close() }.GetNewClosure())
    $bSave.Add_Click({
        Set-Setting 'PortPreset' $ctx.sP.SelectedIndex
        Set-Setting 'CustomPorts' $ctx.fC.Text.Trim()
        $sc = $ctx.fS.Text.Trim(); if (-not $sc) { $sc = 'public' }
        Set-Setting 'SnmpCommunity' $sc
        Set-Setting 'DoResolve' ([int]$ctx.tRes.Checked)
        Set-Setting 'DoMdns'    ([int]$ctx.tMdn.Checked)
        Set-Setting 'DoTls'     ([int]$ctx.tTls.Checked)
        $ctx.d.Close()
        [void](Show-Msg (T 'setSaved') 'info')
    }.GetNewClosure())
    $d.Add_KeyDown({ param($o, $e) if ($e.KeyCode -eq 'Escape') { $ctx.d.Close() } }.GetNewClosure())
    [void]$d.ShowDialog($Form)
    $d.Dispose()
}

# --- Dialog: Edit Inventory entry for any MAC
function Show-EditInventoryForMac([string]$Mac, [string]$SubLabel, [System.Windows.Forms.Form]$OwnerForm = $null) {
    $mac = $Mac.ToUpperInvariant()
    if (-not $mac -or $mac -eq 'N/A') { [void](Show-Msg (T 'invNoMac') 'warn'); return $false }
    Load-Inventory
    $cur = if ($App.Inventory.ContainsKey($mac)) { $App.Inventory[$mac] } else { @{ Alias=''; Location=''; Note=''; Trusted=$true } }

    $d = New-Dialog (T 'dlgInv') $SubLabel 520 400
    $card = New-Ctl 'Card' $d 20 80 480 248
    $c1 = New-Caption $card 18 16 444; $c1.Text = T 'invAlias'
    $f1 = New-Ctl 'Field' $card 18 36 444 34; $f1.Text = [string]$cur.Alias
    $c2 = New-Caption $card 18 80 444; $c2.Text = T 'invLocation'
    $f2 = New-Ctl 'Field' $card 18 100 444 34; $f2.Text = [string]$cur.Location
    $c3 = New-Caption $card 18 144 444; $c3.Text = T 'invNote'
    $f3 = New-Ctl 'Field' $card 18 164 444 34; $f3.Text = [string]$cur.Note
    $tT = New-Ctl 'Toggle' $card 18 208 444 26; $tT.Text = T 'invTrusted'; $tT.Checked = [bool]$cur.Trusted

    $bRem  = New-Ctl 'FlatButton' $d 20 342 110 38; $bRem.Text = T 'invRemove'; $bRem.Enabled = $App.Inventory.ContainsKey($mac)
    $bCan  = New-Ctl 'FlatButton' $d 252 342 118 38; $bCan.Text = T 'btnCancelDlg'
    $bSave = New-Ctl 'FlatButton' $d 380 342 120 38; $bSave.Text = T 'btnOK'; $bSave.Primary = $true

    $ctx = @{ d = $d; mac = $mac; f1 = $f1; f2 = $f2; f3 = $f3; tT = $tT; changed = $false }
    $doSave = {
        $App.Inventory[$ctx.mac] = @{
            Alias    = $ctx.f1.Text.Trim()
            Location = $ctx.f2.Text.Trim()
            Note     = $ctx.f3.Text.Trim()
            Trusted  = [bool]$ctx.tT.Checked
        }
        Save-Inventory
        Apply-InventoryToRows $App.Results
        Populate-Grid
        $ctx.changed = $true; $ctx.d.Close()
    }.GetNewClosure()
    $bRem.Add_Click({
        $App.Inventory.Remove($ctx.mac); Save-Inventory
        Apply-InventoryToRows $App.Results; Populate-Grid
        $ctx.changed = $true; $ctx.d.Close()
    }.GetNewClosure())
    $bCan.Add_Click({ $ctx.d.Close() }.GetNewClosure())
    $bSave.Add_Click($doSave)
    foreach ($fld in @($f1, $f2, $f3)) {
        $fld.Box.Add_KeyDown({ param($o, $e) if ($e.KeyCode -eq 'Return') { $e.SuppressKeyPress = $true; & $doSave } }.GetNewClosure())
    }
    $d.Add_KeyDown({ param($o, $e) if ($e.KeyCode -eq 'Escape') { $ctx.d.Close() } }.GetNewClosure())
    $own = if ($OwnerForm) { $OwnerForm } else { $Form }
    [void]$d.ShowDialog($own)
    $d.Dispose()
    return $ctx.changed
}

function Show-EditSelectedInventory {
    $r = Get-SelectedRowData; if (-not $r) { return }
    [void](Show-EditInventoryForMac ([string]$r.MACAddress) "$($r.MACAddress) · $($r.IPAddress)")
}

# --- Dialog: Inventory Manager (view/edit/remove known MACs or Trust All Current in 1 click)
function Show-InventoryManagerDialog {
    Load-Inventory
    if ($App.Results.Count -gt 0) { Apply-InventoryToRows $App.Results; Populate-Grid }
    $d = New-Dialog (T 'dlgInv') (T 'invSub') 720 510
    $card = New-Ctl 'Card' $d 20 80 680 356
    $hint = New-Text $card 18 14 644 34 ([NetScanUI.Theme]::Small) ([NetScanUI.Theme]::Dim); $hint.Text = T 'invHint'
    $ig = New-Ctl 'ThemedGrid' $card 18 54 644 284
    $ig.MultiSelect = $true
    foreach ($cs in @(
        @('MAC',      (T 'colMAC'),      126),
        @('Alias',    (T 'invColAlias'), 148),
        @('Location', (T 'invColLoc'),   114),
        @('Trusted',  (T 'invColTrust'),  72),
        @('Note',     (T 'invColNote'),  170)
    )) {
        $col = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $col.Name = $cs[0]; $col.HeaderText = $cs[1]; $col.Width = P $cs[2]
        if ($cs[0] -eq 'Note') { $col.AutoSizeMode = 'Fill' }
        [void]$ig.Columns.Add($col)
    }
    $bTrustAll = New-Ctl 'FlatButton' $d 20  450 256 38; $bTrustAll.Text = T 'invTrustAll'; $bTrustAll.Enabled = ($App.Results.Count -gt 0)
    $bEdit     = New-Ctl 'FlatButton' $d 284 450 96  38; $bEdit.Text     = T 'invEdit'
    $bRemove   = New-Ctl 'FlatButton' $d 388 450 134 38; $bRemove.Text   = T 'invRemove'
    $bClose    = New-Ctl 'FlatButton' $d 580 450 120 38; $bClose.Text    = T 'btnCloseDlg'; $bClose.Primary = $true

    $ctx = @{ d = $d; ig = $ig; bEdit = $bEdit; bRem = $bRemove }
    $ctx.updRem = {
        $cnt = $ctx.ig.SelectedRows.Count
        $ctx.bEdit.Enabled = ($cnt -eq 1)
        $ctx.bRem.Enabled  = ($cnt -gt 0)
        $ctx.bRem.Text = if ($cnt -gt 1) { (T 'invRemove') + " ($cnt)" } else { T 'invRemove' }
    }.GetNewClosure()
    $ctx.reload = {
        $ctx.ig.Rows.Clear()
        foreach ($mac in @($App.Inventory.Keys | Sort-Object)) {
            $e = $App.Inventory[$mac]
            $tr = if ($e.Trusted) { T 'btnYes' } else { T 'btnNo' }
            [void]$ctx.ig.Rows.Add($mac, $e.Alias, $e.Location, $tr, $e.Note)
        }
        & $ctx.updRem
    }.GetNewClosure()
    $ctx.editSelected = {
        if ($ctx.ig.SelectedRows.Count -ne 1) { return }
        $m = [string]$ctx.ig.SelectedRows[0].Cells[0].Value
        if ($m -and (Show-EditInventoryForMac $m $m $ctx.d)) { & $ctx.reload }
    }.GetNewClosure()
    $ctx.removeSelected = {
        if ($ctx.ig.SelectedRows.Count -eq 0) { return }
        $macs = @($ctx.ig.SelectedRows | ForEach-Object { [string]$_.Cells[0].Value } | Where-Object { $_ -and $App.Inventory.ContainsKey($_) } | Select-Object -Unique)
        if ($macs.Count -eq 0) { return }
        foreach ($m in $macs) { $App.Inventory.Remove($m) }
        Save-Inventory; Apply-InventoryToRows $App.Results; Populate-Grid; & $ctx.reload
    }.GetNewClosure()
    & $ctx.reload

    $ig.Add_SelectionChanged({ & $ctx.updRem }.GetNewClosure())
    $ig.Add_KeyDown({
        param($o, $e)
        if ($e.Control -and $e.KeyCode -eq 'A') {
            $ctx.ig.SelectAll(); & $ctx.updRem; $e.SuppressKeyPress = $true; $e.Handled = $true
        } elseif ($e.KeyCode -eq 'Return') {
            & $ctx.editSelected; $e.SuppressKeyPress = $true; $e.Handled = $true
        } elseif ($e.KeyCode -eq 'Delete') {
            & $ctx.removeSelected; $e.SuppressKeyPress = $true; $e.Handled = $true
        }
    }.GetNewClosure())
    $ig.Add_CellDoubleClick({
        param($o, $e)
        if ($e.RowIndex -lt 0) { return }
        $m = [string]$ctx.ig.Rows[$e.RowIndex].Cells[0].Value
        if ($m -and (Show-EditInventoryForMac $m $m $ctx.d)) { & $ctx.reload }
    }.GetNewClosure())

    $bTrustAll.Add_Click({
        foreach ($r in @($App.Results)) {
            $m = ([string]$r.MACAddress).ToUpperInvariant()
            if (-not $m -or $m -eq 'N/A') { continue }
            if ($App.Inventory.ContainsKey($m)) { $App.Inventory[$m].Trusted = $true }
            else {
                $al = if ($r.Hostname -and $r.Hostname -ne 'N/A') { $r.Hostname } else { $r.OSGuess }
                $App.Inventory[$m] = @{ Alias = $al; Location = ''; Note = ''; Trusted = $true }
            }
        }
        Save-Inventory; Apply-InventoryToRows $App.Results; Populate-Grid
        & $ctx.reload
        [void](Show-Msg (T 'invSaved' (Get-TrustedCount)) 'info')
    }.GetNewClosure())
    $bEdit.Add_Click($ctx.editSelected)
    $bRemove.Add_Click($ctx.removeSelected)
    $bClose.Add_Click({ $ctx.d.Close() }.GetNewClosure())
    $d.Add_KeyDown({
        param($o, $e)
        if ($e.KeyCode -eq 'Escape') { $ctx.d.Close() }
        elseif ($e.Control -and $e.KeyCode -eq 'A') { $ctx.ig.SelectAll(); & $ctx.updRem; $e.SuppressKeyPress = $true; $e.Handled = $true }
        elseif ($e.KeyCode -eq 'Delete') { & $ctx.removeSelected; $e.SuppressKeyPress = $true; $e.Handled = $true }
    }.GetNewClosure())
    [void]$d.ShowDialog($Form)
    $d.Dispose()
}

# --- Dialog: Wake-on-LAN Tool
function Show-WolDialog([string]$InitMac) {
    $d = New-Dialog (T 'dlgWol') (T 'wolSub') 520 350
    $card = New-Ctl 'Card' $d 20 80 480 196
    $c1 = New-Caption $card 18 16 444; $c1.Text = T 'wolPick'
    $dr = New-Ctl 'DropField' $card 18 36 444 34
    $c2 = New-Caption $card 18 80 444; $c2.Text = T 'wolMac'
    $fM = New-Ctl 'Field' $card 18 100 444 34; $fM.Text = $InitMac
    $c3 = New-Caption $card 18 140 444; $c3.Text = T 'wolBcast'
    $fB = New-Ctl 'Field' $card 18 158 444 30; $fB.Placeholder = '255.255.255.255'

    # Collect known + recently scanned MACs
    $macList = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    foreach ($r in @($App.Results)) {
        $m = ([string]$r.MACAddress).ToUpperInvariant()
        if ($m -and $m -ne 'N/A' -and -not $seen.ContainsKey($m)) {
            $seen[$m] = $true
            $lbl = if ($r.Alias) { $r.Alias } elseif ($r.Hostname -ne 'N/A') { $r.Hostname } else { $r.IPAddress }
            $macList.Add([pscustomobject]@{ MAC = $m; Display = "$lbl  ·  $m ($($r.IPAddress))" })
        }
    }
    foreach ($m in @($App.Inventory.Keys | Sort-Object)) {
        if (-not $seen.ContainsKey($m)) {
            $seen[$m] = $true
            $al = if ($App.Inventory[$m].Alias) { $App.Inventory[$m].Alias } else { $m }
            $macList.Add([pscustomobject]@{ MAC = $m; Display = "$al  ·  $m" })
        }
    }
    if ($macList.Count -gt 0) {
        $dr.SetItems([string[]]@($macList | ForEach-Object { $_.Display }), 0)
        if (-not $InitMac) { $fM.Text = $macList[0].MAC }
    }

    $bCan  = New-Ctl 'FlatButton' $d 242 290 120 38; $bCan.Text = T 'btnCloseDlg'
    $bSend = New-Ctl 'FlatButton' $d 372 290 128 38; $bSend.Text = T 'wolSend'; $bSend.Primary = $true

    $ctx = @{ d = $d; dr = $dr; fM = $fM; fB = $fB; list = $macList }
    $dr.add_Changed({
        $idx = $ctx.dr.SelectedIndex
        if ($idx -ge 0 -and $idx -lt $ctx.list.Count) { $ctx.fM.Text = $ctx.list[$idx].MAC }
    }.GetNewClosure())
    $bCan.Add_Click({ $ctx.d.Close() }.GetNewClosure())
    $bSend.Add_Click({
        $mac = $ctx.fM.Text.Trim()
        $bc  = $ctx.fB.Text.Trim()
        if ([NetScanUI.NetProbes]::SendWakeOnLan($mac, $bc)) {
            Write-Log (T 'wolSent' $mac)
            [void](Show-Msg (T 'wolSent' $mac) 'info')
        } else {
            [void](Show-Msg (T 'wolBadMac') 'error')
        }
    }.GetNewClosure())
    $d.Add_KeyDown({ param($o, $e) if ($e.KeyCode -eq 'Escape') { $ctx.d.Close() } }.GetNewClosure())
    [void]$d.ShowDialog($Form)
    $d.Dispose()
}

# --- Dialog: Live Ping / Traceroute Diagnostics
function Show-DiagDialog([string]$TargetIP) {
    $d = New-Dialog (T 'dlgDiag') (T 'diagSub' $TargetIP) 680 500
    $card = New-Ctl 'Card' $d 20 80 640 346
    $seg = New-Ctl 'Segmented' $card 18 16 340 32
    $seg.SetOptions([string[]]@((T 'diagPing'), (T 'diagTrace')))
    $bRun = New-Ctl 'FlatButton' $card 512 16 110 32; $bRun.Text = T 'diagStart'; $bRun.Primary = $true
    $box = New-Object System.Windows.Forms.RichTextBox
    $box.ReadOnly = $true; $box.BorderStyle = 'None'; $box.WordWrap = $false; $box.DetectUrls = $false
    $box.BackColor = [NetScanUI.Theme]::Field; $box.ForeColor = [NetScanUI.Theme]::Text; $box.Font = [NetScanUI.Theme]::Mono
    [NetScanUI.Glass]::DarkScroll($box)
    Place $box 18 58 604 270
    $card.Controls.Add($box)

    $bCopy  = New-Ctl 'FlatButton' $d 20 440 140 38; $bCopy.Text = T 'diagCopy'
    $bClose = New-Ctl 'FlatButton' $d 540 440 120 38; $bClose.Text = T 'btnCloseDlg'

    $lp = New-Object NetScanUI.LiveProc
    $tmr = New-Object System.Windows.Forms.Timer -Property @{ Interval = 120 }
    $ctx = @{ d = $d; seg = $seg; bRun = $bRun; box = $box; ip = $TargetIP; lp = $lp; tmr = $tmr }

    $ctx.stopProc = {
        $ctx.lp.Stop()
        $ctx.tmr.Stop()
        $ctx.bRun.Text = T 'diagStart'; $ctx.bRun.DangerStyle = $false; $ctx.bRun.Primary = $true
        $ctx.seg.Enabled = $true
    }.GetNewClosure()

    $ctx.startProc = {
        & $ctx.stopProc
        $ctx.box.Clear()
        try {
            if ($ctx.seg.SelectedIndex -eq 0) {
                $ctx.lp.Start("$env:windir\System32\ping.exe", "-t $($ctx.ip)")
            } else {
                $ctx.lp.Start("$env:windir\System32\tracert.exe", "-d -w 1000 $($ctx.ip)")
            }
            $ctx.bRun.Text = T 'diagStop'; $ctx.bRun.Primary = $false; $ctx.bRun.DangerStyle = $true
            $ctx.seg.Enabled = $false
            $ctx.tmr.Start()
        } catch {
            $ctx.box.AppendText($_.Exception.Message)
        }
    }.GetNewClosure()

    $tmr.Add_Tick({
        $chunk = $ctx.lp.Drain()
        if ($chunk.Length -gt 0) {
            $ctx.box.AppendText($chunk)
            $ctx.box.SelectionStart = $ctx.box.TextLength; $ctx.box.ScrollToCaret()
        }
        if (-not $ctx.lp.IsRunning) {
            $tail = $ctx.lp.Drain()
            if ($tail.Length -gt 0) { $ctx.box.AppendText($tail) }
            & $ctx.stopProc
        }
    }.GetNewClosure())

    $bRun.Add_Click({ if ($ctx.lp.IsRunning) { & $ctx.stopProc } else { & $ctx.startProc } }.GetNewClosure())
    $bCopy.Add_Click({ if ($ctx.box.Text) { try { [System.Windows.Forms.Clipboard]::SetText($ctx.box.Text) } catch {} } }.GetNewClosure())
    $bClose.Add_Click({ $ctx.d.Close() }.GetNewClosure())
    $d.Add_FormClosing({ & $ctx.stopProc }.GetNewClosure())
    $d.Add_Shown({ & $ctx.startProc }.GetNewClosure())
    $d.Add_KeyDown({ param($o, $e) if ($e.KeyCode -eq 'Escape') { $ctx.d.Close() } }.GetNewClosure())
    [void]$d.ShowDialog($Form)
    $lp.Dispose()
    $tmr.Dispose()
    $d.Dispose()
}

# --- Dialog: Single-Host Deep Port Scanner (e.g. 1-1024)
function Show-DeepPortDialog([string]$TargetIP) {
    $svcNames = @{
        20='FTP-Data'; 21='FTP'; 22='SSH'; 23='Telnet'; 25='SMTP'; 53='DNS'; 67='DHCP'; 80='HTTP'; 88='Kerberos'
        110='POP3'; 111='RPCBind'; 123='NTP'; 135='MSRPC'; 137='NetBIOS'; 139='SMB-NB'; 143='IMAP'; 161='SNMP'
        389='LDAP'; 443='HTTPS'; 445='SMB'; 465='SMTPS'; 514='Syslog'; 515='LPD'; 548='AFP'; 554='RTSP'
        587='SMTP-Sub'; 631='IPP'; 636='LDAPS'; 873='Rsync'; 993='IMAPS'; 995='POP3S'; 1433='MSSQL'; 1521='Oracle'
        1883='MQTT'; 2049='NFS'; 3306='MySQL'; 3389='RDP'; 5000='UPnP/API'; 5432='PostgreSQL'; 5900='VNC'
        5985='WinRM'; 5986='WinRM-S'; 6379='Redis'; 8000='HTTP-Alt'; 8080='HTTP-Proxy'; 8443='HTTPS-Alt'; 9100='JetDirect'
    }

    $d = New-Dialog (T 'dlgDeep') (T 'deepSub' $TargetIP) 600 490
    $card = New-Ctl 'Card' $d 20 80 560 336
    $cR = New-Caption $card 18 14 260; $cR.Text = T 'deepRange'
    $fR = New-Ctl 'Field' $card 18 34 260 32; $fR.Text = '1-1024'
    $bGo = New-Ctl 'FlatButton' $card 416 34 126 32; $bGo.Text = T 'deepStart'; $bGo.Primary = $true
    $pBar = New-Ctl 'GlowBar' $card 18 76 524 10
    $lSt  = New-Text $card 18 92 524 20 ([NetScanUI.Theme]::Small) ([NetScanUI.Theme]::Dim)
    $box  = New-Object System.Windows.Forms.RichTextBox
    $box.ReadOnly = $true; $box.BorderStyle = 'None'; $box.WordWrap = $false; $box.DetectUrls = $false
    $box.BackColor = [NetScanUI.Theme]::Field; $box.ForeColor = [NetScanUI.Theme]::Text; $box.Font = [NetScanUI.Theme]::Mono
    [NetScanUI.Glass]::DarkScroll($box)
    Place $box 18 118 524 200
    $card.Controls.Add($box)

    $bCopy  = New-Ctl 'FlatButton' $d 20 430 140 38; $bCopy.Text = T 'diagCopy'
    $bClose = New-Ctl 'FlatButton' $d 460 430 120 38; $bClose.Text = T 'btnCloseDlg'

    $scanner = New-Object NetScanUI.AsyncPortScanner
    $tmr = New-Object System.Windows.Forms.Timer -Property @{ Interval = 100 }
    $ctx = @{ d=$d; ip=$TargetIP; fR=$fR; bGo=$bGo; pBar=$pBar; lSt=$lSt; box=$box; sc=$scanner; tmr=$tmr; active=$false; svc=$svcNames; p1=1; p2=1024 }

    $tmr.Add_Tick({
        $tot = [math]::Max(1, $ctx.sc.Total)
        $ctx.pBar.Value = ($ctx.sc.Scanned / $tot) * 100.0
        $ctx.lSt.Text = T 'deepScanning' $ctx.p1 $ctx.p2 $ctx.sc.Scanned $ctx.sc.Total
        if ($ctx.sc.Done) {
            $ctx.tmr.Stop()
            $ctx.active = $false
            $ctx.pBar.Value = 100
            $ctx.bGo.Text = T 'deepStart'; $ctx.bGo.DangerStyle = $false; $ctx.bGo.Primary = $true; $ctx.fR.Enabled = $true
            $open = @($ctx.sc.GetOpenPorts())
            $sec = ([double]$ctx.sc.ElapsedSeconds).ToString('F2')
            $ctx.lSt.Text = T 'deepDone' $open.Count $sec
            $ctx.box.Clear()
            if ($open.Count -eq 0) { $ctx.box.Text = T 'deepNone' }
            else {
                foreach ($pt in $open) {
                    $nm = if ($ctx.svc.ContainsKey($pt)) { $ctx.svc[$pt] } else { 'Unknown' }
                    $ctx.box.AppendText(("TCP/{0,-6}  OPEN   {1}`r`n" -f $pt, $nm))
                }
            }
        }
    }.GetNewClosure())

    $bGo.Add_Click({
        if ($ctx.active) { $ctx.sc.Cancel(); return }
        if ($ctx.fR.Text.Trim() -notmatch '^(\d{1,5})\s*-\s*(\d{1,5})$') { [void](Show-Msg (T 'deepBadRange') 'error'); return }
        $a = [int]$Matches[1]; $b = [int]$Matches[2]
        if ($a -lt 1 -or $b -gt 65535 -or $a -gt $b) { [void](Show-Msg (T 'deepBadRange') 'error'); return }
        $ctx.p1 = $a; $ctx.p2 = $b
        $ctx.active = $true
        $ctx.box.Clear(); $ctx.pBar.Value = 0; $ctx.fR.Enabled = $false
        $ctx.bGo.Text = T 'diagStop'; $ctx.bGo.Primary = $false; $ctx.bGo.DangerStyle = $true
        $ctx.sc.Start($ctx.ip, $a, $b, 150, 128)
        $ctx.tmr.Start()
    }.GetNewClosure())

    $bCopy.Add_Click({ if ($ctx.box.Text) { try { [System.Windows.Forms.Clipboard]::SetText($ctx.box.Text) } catch {} } }.GetNewClosure())
    $bClose.Add_Click({ $ctx.d.Close() }.GetNewClosure())
    $d.Add_FormClosing({ $ctx.sc.Cancel(); $ctx.tmr.Stop() }.GetNewClosure())
    $d.Add_KeyDown({ param($o, $e) if ($e.KeyCode -eq 'Escape') { $ctx.d.Close() } }.GetNewClosure())
    [void]$d.ShowDialog($Form)
    $scanner.Dispose()
    $tmr.Dispose()
    $d.Dispose()
}

# --- Dialog: Watch Mode (Periodic Monitoring)
function Show-WatchDialog {
    $d = New-Dialog (T 'dlgWatch') (T 'watchSub') 500 320
    $card = New-Ctl 'Card' $d 20 80 460 166
    $cI = New-Caption $card 18 18 424; $cI.Text = T 'watchInt'
    $sI = New-Ctl 'Segmented' $card 18 38 424 32
    $sI.SetOptions([string[]]@('1', '5', '15', '30'))
    $mins = @(1, 5, 15, 30)
    $curIdx = [Array]::IndexOf($mins, [int]$App.WatchMin); if ($curIdx -lt 0) { $curIdx = 1 }
    $sI.SelectedIndex = $curIdx
    $tSnd = New-Ctl 'Toggle' $card 18 86 424 26; $tSnd.Text = T 'watchSound'; $tSnd.Checked = [bool]$App.WatchSound
    $lCur = New-Text $card 18 124 424 22 ([NetScanUI.Theme]::Small) ([NetScanUI.Theme]::Accent2)
    if ($App.WatchOn) {
        $rem = [math]::Max(0, [int]($App.WatchNext - (Get-Date)).TotalSeconds)
        $lCur.Text = T 'watchActive' $App.WatchMin ([TimeSpan]::FromSeconds($rem).ToString('mm\:ss'))
    }

    $bCan = New-Ctl 'FlatButton' $d 220 260 120 38; $bCan.Text = T 'btnCloseDlg'
    $bGo  = New-Ctl 'FlatButton' $d 350 260 130 38
    if ($App.WatchOn) { $bGo.Text = T 'watchStop'; $bGo.DangerStyle = $true }
    else { $bGo.Text = T 'watchStart'; $bGo.Primary = $true }

    $ctx = @{ d=$d; sI=$sI; tSnd=$tSnd; mins=$mins }
    $bCan.Add_Click({ $ctx.d.Close() }.GetNewClosure())
    $bGo.Add_Click({
        if ($App.WatchOn) {
            $App.WatchOn = $false
            $WatchTimer.Stop()
            $ctx.d.Close()
            if (-not $App.Busy) { Update-DiffDetail }
        } else {
            $App.WatchMin   = $ctx.mins[$ctx.sI.SelectedIndex]
            $App.WatchSound = [bool]$ctx.tSnd.Checked
            $App.WatchOn    = $true
            $App.WatchNext  = (Get-Date).AddMinutes($App.WatchMin)
            $WatchTimer.Start()
            $ctx.d.Close()
            if (-not $App.Busy) { Start-Scan }
        }
    }.GetNewClosure())
    $d.Add_KeyDown({ param($o, $e) if ($e.KeyCode -eq 'Escape') { $ctx.d.Close() } }.GetNewClosure())
    [void]$d.ShowDialog($Form)
    $d.Dispose()
}

# --- Dialog: Compare Two Scan Snapshots (.json or .csv or Current Scan)
function Read-SnapshotFile([string]$Path) {
    $ext = [IO.Path]::GetExtension($Path).ToLowerInvariant()
    $map = @{}
    if ($ext -eq '.json') {
        $obj = ([IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8) | ConvertFrom-Json -ErrorAction Stop)
        $arr = if ($obj.Hosts) { @($obj.Hosts) } else { @($obj) }
        foreach ($r in $arr) {
            if (-not $r.IPAddress) { continue }
            $ports = if ($r.OpenPorts -is [array]) { $r.OpenPorts -join ',' } else { [string]$r.OpenPorts }
            $map[[string]$r.IPAddress] = [pscustomobject]@{
                IP=[string]$r.IPAddress; Host=[string]$r.Hostname; MAC=[string]$r.MACAddress
                OS=[string]$r.OS; Ports=$ports; Risk=[string]$r.Risk; Toner=[string]$r.Toner
            }
        }
    } else {
        foreach ($r in @(Import-Csv -LiteralPath $Path -ErrorAction Stop)) {
            if (-not $r.IPAddress) { continue }
            $map[[string]$r.IPAddress] = [pscustomobject]@{
                IP=[string]$r.IPAddress; Host=[string]$r.Hostname; MAC=[string]$r.MACAddress
                OS=[string]$r.OS; Ports=([string]$r.OpenPorts -replace ';',','); Risk=[string]$r.Risk; Toner=[string]$r.Toner
            }
        }
    }
    return $map
}

function Show-CompareDialog {
    $d = New-Dialog (T 'dlgCompare') (T 'cmpSub') 700 540
    $card = New-Ctl 'Card' $d 20 80 660 384
    $cA = New-Caption $card 18 14 480; $cA.Text = T 'cmpFileA'
    $fA = New-Ctl 'Field' $card 18 34 510 32; $fA.ReadOnly = $true
    $bA = New-Ctl 'FlatButton' $card 536 34 106 32; $bA.Text = T 'cmpBrowse'

    $cB = New-Caption $card 18 74 480; $cB.Text = T 'cmpFileB'
    $fB = New-Ctl 'Field' $card 18 94 374 32; $fB.ReadOnly = $true
    $bCur = New-Ctl 'FlatButton' $card 400 94 128 32; $bCur.Text = T 'cmpUseCurrent'; $bCur.Enabled = ($App.Results.Count -gt 0)
    $bB   = New-Ctl 'FlatButton' $card 536 94 106 32; $bB.Text = T 'cmpBrowse'

    $lSum = New-Text $card 18 134 500 22 ([NetScanUI.Theme]::Bold) ([NetScanUI.Theme]::Accent2)
    $bRun = New-Ctl 'FlatButton' $card 536 132 106 30; $bRun.Text = T 'cmpRun'; $bRun.Primary = $true

    $box = New-Object System.Windows.Forms.RichTextBox
    $box.ReadOnly = $true; $box.BorderStyle = 'None'; $box.WordWrap = $false; $box.DetectUrls = $false
    $box.BackColor = [NetScanUI.Theme]::Field; $box.ForeColor = [NetScanUI.Theme]::Text; $box.Font = [NetScanUI.Theme]::Mono
    [NetScanUI.Glass]::DarkScroll($box)
    Place $box 18 170 624 198
    $card.Controls.Add($box)

    $bCopy  = New-Ctl 'FlatButton' $d 20 478 140 38; $bCopy.Text = T 'diagCopy'
    $bClose = New-Ctl 'FlatButton' $d 560 478 120 38; $bClose.Text = T 'btnCloseDlg'

    $ctx = @{ d=$d; fA=$fA; fB=$fB; lSum=$lSum; box=$box; useCurB=$false }
    if ($App.Results.Count -gt 0) { $fB.Text = '<CURRENT>'; $ctx.useCurB = $true }
    $pickSnap = {
        $of = New-Object System.Windows.Forms.OpenFileDialog -Property @{ Filter = 'NetScan Snapshots (*.json;*.csv)|*.json;*.csv' }
        if ($of.ShowDialog($ctx.d) -eq 'OK') { return $of.FileName }
        return $null
    }.GetNewClosure()

    $bA.Add_Click({ $p = & $pickSnap; if ($p) { $ctx.fA.Text = $p } }.GetNewClosure())
    $bB.Add_Click({ $p = & $pickSnap; if ($p) { $ctx.fB.Text = $p; $ctx.useCurB = $false } }.GetNewClosure())
    $bCur.Add_Click({ $ctx.fB.Text = '<CURRENT>'; $ctx.useCurB = $true }.GetNewClosure())
    $bRun.Add_Click({
        if (-not $ctx.fA.Text -or -not $ctx.fB.Text) { [void](Show-Msg (T 'cmpNeedBoth') 'warn'); return }
        try {
            $mapA = Read-SnapshotFile $ctx.fA.Text
            $mapB = @{}
            if ($ctx.useCurB) {
                foreach ($r in @($App.Results)) {
                    $mapB[$r.IPAddress] = [pscustomobject]@{
                        IP=$r.IPAddress; Host=$r.Hostname; MAC=$r.MACAddress; OS=$r.OSGuess
                        Ports=($r.OpenPorts -join ','); Risk=$r.Risk; Toner=$r.TonerSummary
                    }
                }
            } else { $mapB = Read-SnapshotFile $ctx.fB.Text }

            $added   = @($mapB.Keys | Where-Object { -not $mapA.ContainsKey($_) } | Sort-Object { [System.Version]$_ })
            $removed = @($mapA.Keys | Where-Object { -not $mapB.ContainsKey($_) } | Sort-Object { [System.Version]$_ })
            $changed = New-Object System.Collections.Generic.List[string]
            $sameCnt = 0
            foreach ($ip in @($mapA.Keys | Where-Object { $mapB.ContainsKey($_) } | Sort-Object { [System.Version]$_ })) {
                $a = $mapA[$ip]; $b = $mapB[$ip]; $diffs = @()
                if ($a.Host  -ne $b.Host)  { $diffs += "Host: $($a.Host) -> $($b.Host)" }
                if ($a.MAC   -ne $b.MAC)   { $diffs += "MAC: $($a.MAC) -> $($b.MAC)" }
                if ($a.Ports -ne $b.Ports) { $diffs += "Ports: [$($a.Ports)] -> [$($b.Ports)]" }
                if ($a.Risk  -ne $b.Risk)  { $diffs += "Risk: $($a.Risk) -> $($b.Risk)" }
                if ($a.Toner -ne $b.Toner) { $diffs += "Toner: $($a.Toner) -> $($b.Toner)" }
                if ($diffs.Count -gt 0) { $changed.Add("  ~ $ip : " + ($diffs -join ' | ')) } else { $sameCnt++ }
            }
            $ctx.lSum.Text = T 'cmpSummary' $added.Count $removed.Count $changed.Count $sameCnt
            $sb = New-Object System.Text.StringBuilder
            if ($added.Count -eq 0 -and $removed.Count -eq 0 -and $changed.Count -eq 0) {
                [void]$sb.AppendLine((T 'cmpNoDiff'))
            } else {
                if ($added.Count -gt 0) {
                    [void]$sb.AppendLine((T 'cmpAddedHdr'))
                    foreach ($ip in $added) { $x = $mapB[$ip]; [void]$sb.AppendLine("  + $ip  ($($x.Host) | $($x.MAC) | $($x.OS))") }
                    [void]$sb.AppendLine()
                }
                if ($removed.Count -gt 0) {
                    [void]$sb.AppendLine((T 'cmpRemovedHdr'))
                    foreach ($ip in $removed) { $x = $mapA[$ip]; [void]$sb.AppendLine("  - $ip  ($($x.Host) | $($x.MAC) | $($x.OS))") }
                    [void]$sb.AppendLine()
                }
                if ($changed.Count -gt 0) {
                    [void]$sb.AppendLine((T 'cmpChangedHdr'))
                    foreach ($ln in $changed) { [void]$sb.AppendLine($ln) }
                }
            }
            $ctx.box.Text = $sb.ToString()
        } catch {
            [void](Show-Msg $_.Exception.Message 'error')
        }
    }.GetNewClosure())
    $bCopy.Add_Click({ if ($ctx.box.Text) { try { [System.Windows.Forms.Clipboard]::SetText($ctx.box.Text) } catch {} } }.GetNewClosure())
    $bClose.Add_Click({ $ctx.d.Close() }.GetNewClosure())
    $d.Add_KeyDown({ param($o, $e) if ($e.KeyCode -eq 'Escape') { $ctx.d.Close() } }.GetNewClosure())
    [void]$d.ShowDialog($Form)
    $d.Dispose()
}

function Start-Scan {
    if ($App.Busy) {
        $sync.Cancel = $true
        Set-Status (T 'stStopping') ([NetScanUI.Theme]::Warn)
        return
    }
    $targetRaw = $fldTarget.Text.Trim()
    $range = Get-IPRangeInfo $targetRaw
    if (-not $range -or $range.Hosts.Count -eq 0) {
        [void](Show-Msg (T 'errTarget') 'error')
        return
    }

    $profIdx = $segProfile.SelectedIndex
    $pingTo = 250; $portTo = 180; $profName = 'Balanced'
    if ($profIdx -eq 0) { $pingTo = 150; $portTo = 100; $profName = 'Fast' }
    elseif ($profIdx -eq 2) { $pingTo = 500; $portTo = 350; $profName = 'Deep' }

    $localMacs = @{}
    foreach ($a in $App.Adapters) { if ($a.IP -and $a.MAC -ne 'N/A') { $localMacs[$a.IP] = $a.MAC } }

    $App.LastTarget  = $targetRaw
    $App.LastNormKey = $range.Normalized
    $App.Results     = @()
    $App.DiffAdded   = @()
    $App.DiffRemoved = @()
    $App.DiffHasPrev = $false
    $grid.Rows.Clear()
    $lblSummary.Text = ''

    $sync.Percent = 0.0; $sync.Status = ''; $sync.Detail = ''
    $sync.Done = $false; $sync.Cancel = $false; $sync.Result = ''; $sync.Error = ''
    $sync.Alive = 0; $sync.Scanned = 0; $sync.Total = $range.Hosts.Count; $sync.Rows = @()

    $App.JobStart = Get-Date
    Set-Busy $true
    Set-Status (T 'stInit' $range.Hosts.Count)
    $lblDetail.Text = if ($range.Truncated) { T 'dtTruncWarn' $script:MaxHosts } else { '' }
    $lblTime.Text   = '0.0%   00:00:00'

    $doResolve = [bool][int](Get-Setting 'DoResolve' 1)
    $doMdns    = [bool][int](Get-Setting 'DoMdns' 1) -and $tgStealth.Checked
    $doTls     = [bool][int](Get-Setting 'DoTls' 1)
    $tcpPorts  = Get-ScanTcpPorts
    Write-Log '------------------------------------------------------------'
    Write-Log (T 'logScanStart' $range.Normalized $range.Hosts.Count $profName $tgPorts.Checked $doResolve $tgShares.Checked)

    # Pick the adapter whose subnet actually contains the first target IP (longest-prefix match), fallback to selected adapter
    $bindIp = ''
    $bestPref = -1
    if ($range.Hosts.Count -gt 0) {
        try {
            $firstInt = ConvertTo-IPInt $range.Hosts[0]
            foreach ($a in $App.Adapters) {
                $pr = [int]$a.Prefix
                if ($pr -lt 0 -or $pr -gt 32) { continue }
                $msk = if ($pr -eq 0) { [int64]0 } else { [int64]([Convert]::ToUInt32(('1' * $pr).PadRight(32, '0'), 2)) }
                if ((($firstInt -band $msk) -eq ((ConvertTo-IPInt $a.IP) -band $msk)) -and $pr -gt $bestPref) {
                    $bestPref = $pr
                    $bindIp = $a.IP
                }
            }
        } catch {}
    }
    if (-not $bindIp -and $dropAdapter.SelectedIndex -ge 0 -and $dropAdapter.SelectedIndex -lt $App.Adapters.Count) {
        $bindIp = $App.Adapters[$dropAdapter.SelectedIndex].IP
    }

    $snmpComm = [string](Get-Setting 'SnmpCommunity' 'public')
    if (-not $snmpComm) { $snmpComm = 'public' }
    $params = @{
        Hosts         = $range.Hosts
        TcpPorts      = $tcpPorts
        PingTimeout   = $pingTo
        PortTimeout   = $portTo
        DoPorts       = $tgPorts.Checked
        DoResolve     = $doResolve
        DoShares      = $tgShares.Checked
        DoStealth     = $tgStealth.Checked
        DoMdns        = $doMdns
        DoTls         = $doTls
        SnmpCommunity = $snmpComm
        LocalBindIP   = $bindIp
        LocalMACs     = $localMacs
        OUITable      = $OUITable
    }

    $rs = [runspacefactory]::CreateRunspace()
    $rs.ApartmentState = 'MTA'
    $rs.Open()
    $ps = [powershell]::Create()
    $ps.Runspace = $rs
    [void]$ps.AddScript($WorkerScan).AddArgument($sync).AddArgument($params)
    $handle = $ps.BeginInvoke()
    $App.Worker = @{ RS = $rs; PS = $ps; Handle = $handle }
    $JobTimer.Start()
}

function Apply-DiffHistory([object[]]$Rows, [string]$NormKey) {
    # Never overwrite history or compute false "removed" diffs on failed or cancelled scans
    if ($sync.Result -ne 'ok') {
        foreach ($r in $Rows) { $r | Add-Member -NotePropertyName IsNew -NotePropertyValue $false -Force }
        $App.DiffHasPrev = $false; $App.DiffAdded = @(); $App.DiffRemoved = @()
        return
    }
    $histFile = Get-HistoryPath $NormKey
    $oldIPs = @()
    $hasPrev = $false
    if (Test-Path -LiteralPath $histFile) {
        try {
            $oldCsv = @(Import-Csv -LiteralPath $histFile -ErrorAction Stop)
            $oldIPs = @($oldCsv | ForEach-Object { $_.IPAddress } | Where-Object { $_ })
            $hasPrev = $true
        } catch {}
    }

    $newIPs = @($Rows | ForEach-Object { $_.IPAddress })
    $added   = if ($hasPrev) { @($newIPs | Where-Object { $oldIPs -notcontains $_ }) } else { @() }
    $removed = if ($hasPrev) { @($oldIPs | Where-Object { $newIPs -notcontains $_ }) } else { @() }

    foreach ($r in $Rows) {
        $isNew = ($hasPrev -and ($added -contains $r.IPAddress))
        $r | Add-Member -NotePropertyName IsNew -NotePropertyValue $isNew -Force
    }

    $App.DiffHasPrev = $hasPrev
    $App.DiffAdded   = $added
    $App.DiffRemoved = $removed

    # Persist current snapshot per subnet (only reached when $sync.Result -eq 'ok')
    try {
        if (!(Test-Path -LiteralPath $HistoryDir)) { New-Item -Path $HistoryDir -ItemType Directory -Force | Out-Null }
        $exportRows = @($Rows | ForEach-Object {
            [pscustomobject]@{
                IPAddress  = $_.IPAddress
                MACAddress = $_.MACAddress
                Hostname   = Protect-Csv $_.Hostname
                Vendor     = Protect-Csv $_.Vendor
                OS         = Protect-Csv $_.OSGuess
                Risk       = $_.Risk
            }
        })
        if ($exportRows.Count -gt 0) {
            $exportRows | Export-Csv -LiteralPath $histFile -NoTypeInformation -Encoding UTF8 -Force
        } else {
            Set-Content -LiteralPath $histFile -Value '"IPAddress","MACAddress","Hostname","Vendor","OS","Risk"' -Encoding UTF8
        }
    } catch {}
}

function Clear-DiffHistory([bool]$All) {
    try {
        if ($All) {
            if (Test-Path -LiteralPath $HistoryDir) {
                Get-ChildItem -LiteralPath $HistoryDir -Filter 'last_*.csv' -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
            }
        } else {
            $key = $App.LastNormKey
            if (-not $key) {
                $ri = Get-IPRangeInfo $fldTarget.Text.Trim()
                if ($ri) { $key = $ri.Normalized }
            }
            if ($key) {
                $f = Get-HistoryPath $key
                if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
            }
        }
        $App.DiffHasPrev = $false; $App.DiffAdded = @(); $App.DiffRemoved = @()
        foreach ($r in $App.Results) { $r | Add-Member -NotePropertyName IsNew -NotePropertyValue $false -Force }
        Populate-Grid
        [void](Show-Msg (T 'msgHistCleared') 'info')
    } catch {
        [void](Show-Msg $_.Exception.Message 'error')
    }
}

function WT([string]$Code, [string]$Key) {
    $s = if ($WebLang.ContainsKey($Code)) { $WebLang[$Code][$Key] } else { $null }
    if ($null -eq $s) { $s = $WebLang.en[$Key] }
    if ($null -eq $s) { $s = $Key }
    if ($args.Count) { return ($s -f $args) }
    return $s
}

function ConvertTo-SafeJsJson($Obj) {
    return (($Obj | ConvertTo-Json -Compress -Depth 6) -replace '</', '<\/')
}

function Build-HtmlReport([object[]]$Rows, [string]$TargetKey, [string]$NowStr) {
    $enc = { param([string]$s) [System.Net.WebUtility]::HtmlEncode($s) }
    $initLang = if ($WebLang.ContainsKey($App.Lang)) { $App.Lang } else { 'en' }
    $initTheme = if ([NetScanUI.Theme]::Light) { 'light' } else { 'dark' }

    $hiCount  = @($Rows | Where-Object { $_.Risk -eq 'High' }).Count
    $medCount = @($Rows | Where-Object { $_.Risk -eq 'Medium' }).Count
    $lowCount = @($Rows | Where-Object { $_.Risk -eq 'Low' }).Count
    $newCount = @($Rows | Where-Object { $_.IsNew }).Count
    $prtCount = @($Rows | Where-Object { $_.OSGuess -eq 'Printer' -or $_.IsPrinterMib }).Count
    $unkCount = @($Rows | Where-Object { $_.IsUnknown }).Count

    # Aggregate top OS and Vendors + Low Toner & TLS warnings for offline SVG/CSS charts
    $osGroups  = @($Rows | Group-Object OSGuess | Sort-Object Count -Descending | Select-Object -First 6 | ForEach-Object { @{ name = [string]$_.Name; count = $_.Count } })
    $venGroups = @($Rows | Group-Object Vendor  | Sort-Object Count -Descending | Select-Object -First 6 | ForEach-Object { @{ name = [string]$_.Name; count = $_.Count } })
    $lowToners = @($Rows | Where-Object { $_.HasLowToner } | ForEach-Object { "$($_.IPAddress) ($($_.Hostname)): $($_.TonerSummary)" })
    $tlsWarns  = @($Rows | Where-Object { $_.TlsCert -and $_.TlsCert.Valid -and ($_.TlsCert.IsExpired -or $_.TlsCert.ExpiringSoon) } | ForEach-Object {
        $c = $_.TlsCert
        $st = if ($c.IsExpired) { "EXPIRED $($c.ExpiryDate)" } else { "$($c.DaysLeft)d ($($c.ExpiryDate))" }
        "$($_.IPAddress) [$($c.Subject)] — $st"
    })

    $i18nJson = ConvertTo-SafeJsJson $WebLang
    $metaJson = ConvertTo-SafeJsJson @{
        lang        = $initLang
        theme       = $initTheme
        version     = $AppVerText
        target      = $TargetKey
        date        = $NowStr
        total       = $Rows.Count
        high        = $hiCount
        medium      = $medCount
        low         = $lowCount
        newCount    = $newCount
        printers    = $prtCount
        unknown     = $unkCount
        osStats     = $osGroups
        vendorStats = $venGroups
        lowToners   = $lowToners
        tlsWarns    = $tlsWarns
        diffHasPrev = [bool]$App.DiffHasPrev
        diffAdded   = @($App.DiffAdded | Where-Object { $_ })
        diffRemoved = @($App.DiffRemoved | Where-Object { $_ })
    }

    $langOptsSb = New-Object System.Text.StringBuilder
    foreach ($code in @($WebLang.Keys | Sort-Object { $WebLang[$_].langName })) {
        $sel = if ($code -eq $initLang) { ' selected' } else { '' }
        [void]$langOptsSb.Append('<option value="' + (& $enc $code) + '"' + $sel + '>' + (& $enc ([string]$WebLang[$code].langName)) + '</option>')
    }

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<!DOCTYPE html>')
    [void]$sb.AppendLine('<html lang="' + (& $enc $initLang) + '" data-theme="' + $initTheme + '"><head><meta charset="UTF-8">')
    [void]$sb.AppendLine('<meta name="viewport" content="width=device-width,initial-scale=1">')
    [void]$sb.AppendLine('<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns=''http://www.w3.org/2000/svg'' viewBox=''0 0 28 28''%3E%3Cdefs%3E%3ClinearGradient id=''g'' x1=''0'' y1=''0'' x2=''1'' y2=''1''%3E%3Cstop offset=''0%25'' stop-color=''%236366f1''/%3E%3Cstop offset=''100%25'' stop-color=''%2338bdf8''/%3E%3C/linearGradient%3E%3C/defs%3E%3Crect width=''28'' height=''28'' rx=''8'' fill=''url(%23g)''/%3E%3Ccircle cx=''14'' cy=''14'' r=''9'' fill=''none'' stroke=''%23fff'' stroke-opacity=''.88'' stroke-width=''1.6''/%3E%3Cpath d=''M16.5 9.67A5 5 0 1 1 9 14'' fill=''none'' stroke=''%23fff'' stroke-opacity=''.88'' stroke-width=''1.6'' stroke-linecap=''round''/%3E%3Cline x1=''14'' y1=''14'' x2=''20.4'' y2=''7.6'' stroke=''%23fff'' stroke-width=''1.6'' stroke-linecap=''round''/%3E%3Ccircle cx=''14'' cy=''14'' r=''1.8'' fill=''%23fff''/%3E%3Ccircle cx=''20.6'' cy=''7.8'' r=''1.4'' fill=''%23fff''/%3E%3C/svg%3E">')
    [void]$sb.AppendLine('<title>' + (& $enc ((WT $initLang 'docTitle') + ' — ' + $TargetKey)) + '</title>')
    [void]$sb.AppendLine('<style>')
    [void]$sb.AppendLine(':root{--bg1:#1a1c3a;--bg2:#0b0d16;--card:rgba(16,18,30,.82);--card-solid:#141724;--field:#12141d;--line:rgba(255,255,255,.12);--grid-line:#282d42;--grid-alt:rgba(255,255,255,.025);--grid-head:#1c2030;--text:#eceff7;--dim:#929aae;--acc:#6366f1;--acc2:#38bdf8;--ok:#4ade80;--warn:#fbbf24;--bad:#f87171;--btn:#222635;--btn-hot:#2c3143}')
    [void]$sb.AppendLine('html[data-theme="light"]{--bg1:#e8eafc;--bg2:#f6f7fb;--card:rgba(255,255,255,.86);--card-solid:#ffffff;--field:#ffffff;--line:#d6dbe8;--grid-line:#dce0ec;--grid-alt:#f6f8fd;--grid-head:#eceff9;--text:#181b26;--dim:#626a7e;--acc:#4f46e5;--acc2:#0284c7;--ok:#15803d;--warn:#b45309;--bad:#dc2626;--btn:#ffffff;--btn-hot:#eef0fb}')
    [void]$sb.AppendLine('*{box-sizing:border-box}body{margin:0;min-height:100vh;padding:24px 20px 36px;font-family:"Segoe UI",system-ui,-apple-system,sans-serif;background:linear-gradient(155deg,var(--bg1),var(--bg2));color:var(--text)}')
    [void]$sb.AppendLine('.wrap{max-width:1360px;margin:0 auto}.hdr{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:14px;margin-bottom:18px}')
    [void]$sb.AppendLine('.brand{display:flex;align-items:center;gap:14px}.logo{width:40px;height:40px;border-radius:11px;background:linear-gradient(135deg,var(--acc),var(--acc2));display:grid;place-items:center;flex-shrink:0;box-shadow:0 6px 18px rgba(99,102,241,.28)}')
    [void]$sb.AppendLine('.brand h1{margin:0;font-size:21px;font-weight:600;letter-spacing:-.2px}.brand h1 span{color:var(--acc2);font-weight:500}.brand .sub{font-size:13px;color:var(--dim);margin-top:2px}')
    [void]$sb.AppendLine('.controls{display:flex;flex-wrap:wrap;align-items:center;gap:8px}')
    [void]$sb.AppendLine('.ctrl-btn,.ctrl-sel{height:36px;padding:0 13px;border-radius:9px;border:1px solid var(--line);background:var(--btn);color:var(--text);font:600 13px "Segoe UI",system-ui,sans-serif;cursor:pointer;transition:background .15s;display:inline-flex;align-items:center;justify-content:center}')
    [void]$sb.AppendLine('.icon-btn{width:36px;padding:0}.icon-btn svg{width:17px;height:17px}')
    [void]$sb.AppendLine('.ctrl-btn:hover,.ctrl-sel:hover{background:var(--btn-hot)}.ctrl-sel option{background:var(--card-solid);color:var(--text)}')
    [void]$sb.AppendLine('.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px 18px;margin-bottom:14px;backdrop-filter:blur(10px)}')
    [void]$sb.AppendLine('.meta-row{display:flex;flex-wrap:wrap;gap:18px;font-size:13px;color:var(--dim)}.meta-row b{color:var(--text);font-weight:600}')
    [void]$sb.AppendLine('.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:14px}')
    [void]$sb.AppendLine('.kpi{background:var(--card);border:1px solid var(--line);border-radius:13px;padding:13px 16px}.kpi .k{font-size:12px;color:var(--dim)}.kpi .v{font-size:24px;font-weight:700;margin-top:4px}')
    [void]$sb.AppendLine('.kpi.high .v{color:var(--bad)}.kpi.med .v{color:var(--warn)}.kpi.low .v{color:var(--ok)}.kpi.new .v{color:var(--acc2)}')
    [void]$sb.AppendLine('.diff-card{border-left:4px solid var(--acc2);font-size:13px;line-height:1.5}.diff-card .dt{font-weight:600;margin-bottom:4px;color:var(--text)}.diff-card .dl{color:var(--dim)}.diff-card .add{color:var(--acc2);font-weight:600}.diff-card .rem{color:var(--warn);font-weight:600}')
    [void]$sb.AppendLine('.toolbar{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;margin-bottom:12px}')
    [void]$sb.AppendLine('.tb-left{display:flex;flex-wrap:wrap;align-items:center;gap:10px;flex:1}.search{flex:1;min-width:220px;max-width:380px;height:36px;padding:0 12px;border-radius:9px;border:1px solid var(--line);background:var(--field);color:var(--text);font-size:13.5px;outline:none}.search:focus{border-color:var(--acc)}')
    [void]$sb.AppendLine('.pills{display:inline-flex;background:var(--field);border:1px solid var(--line);border-radius:999px;padding:3px;gap:2px}')
    [void]$sb.AppendLine('.pill{border:none;background:transparent;color:var(--dim);padding:5px 13px;border-radius:999px;font:600 12.5px "Segoe UI",system-ui,sans-serif;cursor:pointer}.pill.active{background:linear-gradient(90deg,var(--acc),var(--acc2));color:#fff}')
    [void]$sb.AppendLine('.cnt{font-size:12.5px;color:var(--dim);white-space:nowrap}')
    [void]$sb.AppendLine('.tbl-wrap{overflow-x:auto;border-radius:10px;border:1px solid var(--grid-line)}')
    [void]$sb.AppendLine('table{width:100%;border-collapse:collapse;background:var(--field);font-size:13px}')
    [void]$sb.AppendLine('th,td{padding:9px 11px;text-align:left;border-bottom:1px solid var(--grid-line);vertical-align:middle}')
    [void]$sb.AppendLine('th{background:var(--grid-head);color:var(--dim);font-weight:600;white-space:nowrap;cursor:pointer;user-select:none}th:hover{color:var(--text)}th .arw{margin-left:4px;font-size:10px;opacity:.7}')
    [void]$sb.AppendLine('tbody tr:nth-child(even){background:var(--grid-alt)}tbody tr:hover{background:rgba(99,102,241,.10)}')
    [void]$sb.AppendLine('.mono{font-family:Consolas,"Cascadia Mono",monospace;font-size:12.5px}.r-High{color:var(--bad);font-weight:700}.r-Medium{color:var(--warn);font-weight:700}.r-Low{color:var(--ok);font-weight:600}.tag-new{color:var(--acc2);font-weight:700}.empty{padding:24px;text-align:center;color:var(--dim);display:none}')
    [void]$sb.AppendLine('.toner-list{display:flex;flex-direction:column;gap:4px;min-width:170px}.t-row{display:flex;align-items:center;gap:6px;font-size:11.5px}.t-nm{width:76px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--dim)}.t-bar{flex:1;height:7px;background:var(--grid-line);border-radius:999px;overflow:hidden}.t-fill{display:block;height:100%;border-radius:999px}.t-black{background:#94a3b8}html[data-theme="light"] .t-black{background:#334155}.t-cyan{background:#06b6d4}.t-magenta{background:#ec4899}.t-yellow{background:#eab308}.t-other{background:var(--acc)}.t-ok{background:var(--ok)}.t-val{width:34px;text-align:right;font-weight:600}.t-low .t-val{color:var(--bad)}.t-low .t-bar{outline:1px solid var(--bad)}.t-pg{font-size:11px;color:var(--acc2);margin-top:2px}')
    [void]$sb.AppendLine('.charts{display:grid;grid-template-columns:repeat(auto-fit,minmax(290px,1fr));gap:12px;margin-bottom:14px}.ch-card{background:var(--card);border:1px solid var(--line);border-radius:13px;padding:14px 16px}.ch-title{font-size:13px;font-weight:600;margin-bottom:10px;color:var(--text)}.donut-wrap{display:flex;align-items:center;gap:18px}.leg{display:flex;flex-direction:column;gap:6px;font-size:12.5px}.leg-it{display:flex;align-items:center;gap:8px}.dot{width:10px;height:10px;border-radius:50%;flex-shrink:0}.hb-list{display:flex;flex-direction:column;gap:7px}.hb-row{display:flex;align-items:center;gap:8px;font-size:12px}.hb-nm{width:120px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--dim)}.hb-tr{flex:1;height:8px;background:var(--grid-line);border-radius:999px;overflow:hidden}.hb-fl{display:block;height:100%;border-radius:999px;background:linear-gradient(90deg,var(--acc),var(--acc2))}.hb-v{width:28px;text-align:right;font-weight:600}')
    [void]$sb.AppendLine('.alert-box{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--bad);border-radius:12px;padding:12px 16px;margin-bottom:14px;font-size:13px}.alert-box.warn{border-left-color:var(--warn)}.alert-box b{display:block;margin-bottom:4px}.tag-unk{color:var(--bad);font-weight:700}.tag-trust{color:var(--ok);font-weight:700}.tls-ok{color:var(--ok);font-size:12px}.tls-warn{color:var(--warn);font-weight:600;font-size:12px}.tls-bad{color:var(--bad);font-weight:700;font-size:12px}')
    [void]$sb.AppendLine('.ftr{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-top:14px;font-size:12px;color:var(--dim)}.ftr a{color:var(--acc2);text-decoration:none}.ftr a:hover{text-decoration:underline}.ftr-right{display:flex;align-items:center;flex-wrap:wrap;gap:12px}')
    [void]$sb.AppendLine('.bmc{display:inline-flex;align-items:center;gap:7px;height:32px;padding:0 12px;border-radius:9px;background:#FFDD00;color:#0D0C22!important;font:700 12.5px "Segoe UI",system-ui,sans-serif;text-decoration:none!important;box-shadow:0 3px 10px rgba(0,0,0,.18);transition:transform .12s,filter .12s}.bmc:hover{filter:brightness(1.04);transform:translateY(-1px)}.bmc svg{width:16px;height:16px;flex-shrink:0}')
    [void]$sb.AppendLine('@page{size:A4 landscape;margin:8mm}')
    [void]$sb.AppendLine('@media print{*{ -webkit-print-color-adjust:exact!important;print-color-adjust:exact!important}html,html[data-theme="dark"]{--text:#181b26;--dim:#4b5563;--grid-line:#cbd5e1;--grid-alt:#f8fafc;--grid-head:#f1f5f9;--ok:#15803d;--warn:#b45309;--bad:#dc2626;--acc:#4f46e5;--acc2:#0284c7}body{background:#fff!important;color:#111!important;padding:0!important;min-height:0!important}.wrap{max-width:none!important;width:100%!important}.controls,.toolbar,.bmc,th .arw{display:none!important}.hdr{margin-bottom:10px!important}.brand h1{font-size:17px!important}.card,.kpi,.ch-card,.alert-box{background:#fff!important;border-color:#cbd5e1!important;backdrop-filter:none!important;box-shadow:none!important}.card{padding:8px 10px!important;margin-bottom:8px!important;border-radius:8px!important}.kpis{grid-template-columns:repeat(7,1fr)!important;gap:6px!important;margin-bottom:8px!important}.kpi{padding:7px 9px!important;border-radius:8px!important}.kpi .k{font-size:10px!important}.kpi .v{font-size:17px!important}.charts{gap:8px!important;margin-bottom:8px!important}.ch-card{padding:8px 10px!important}.alert-box{padding:8px 10px!important;margin-bottom:8px!important;font-size:11px!important}.diff-card .dl{color:#374151!important}.tbl-wrap{overflow:visible!important;border-radius:0!important;border-color:#cbd5e1!important}table{width:100%!important;table-layout:fixed!important;background:#fff!important;color:#111!important;font-size:8.5px!important;line-height:1.3!important}thead{display:table-header-group}tr,.kpi,.ch-card,.alert-box,.diff-card{break-inside:avoid;page-break-inside:avoid}th,td{padding:4px 5px!important;white-space:normal!important;overflow-wrap:anywhere!important;word-break:break-word!important;vertical-align:top!important}th{background:#f1f5f9!important;color:#111!important;font-size:8.5px!important}.mono{font-size:8px!important}th:nth-child(1),td:nth-child(1){width:2.5%}th:nth-child(2),td:nth-child(2){width:7.5%}th:nth-child(3),td:nth-child(3){width:10.5%}th:nth-child(4),td:nth-child(4){width:9.5%}th:nth-child(5),td:nth-child(5){width:6.5%}th:nth-child(6),td:nth-child(6){width:8%}th:nth-child(7),td:nth-child(7){width:6.5%}th:nth-child(8),td:nth-child(8){width:8.5%}th:nth-child(9),td:nth-child(9){width:4.5%}th:nth-child(10),td:nth-child(10){width:11.5%}th:nth-child(11),td:nth-child(11){width:8.5%}th:nth-child(12),td:nth-child(12){width:11%}th:nth-child(13),td:nth-child(13){width:5%}.toner-list{min-width:0!important;gap:2px!important}.t-row{font-size:7.5px!important;gap:3px!important}.t-nm{width:42px!important}.t-val{width:24px!important}.t-bar{height:5px!important}.t-pg{font-size:7.5px!important}.t-black{background:#334155!important}.tls-ok,.tls-warn,.tls-bad{font-size:8px!important}}')
    [void]$sb.AppendLine('</style></head><body><div class="wrap">')

    # Header
    [void]$sb.AppendLine('<div class="hdr"><div class="brand"><div class="logo"><svg width="24" height="24" viewBox="0 0 28 28" fill="none"><circle cx="14" cy="14" r="9" stroke="#fff" stroke-width="1.8" opacity=".9"/><path d="M14 14L20.4 7.6" stroke="#fff" stroke-width="1.8" stroke-linecap="round"/><circle cx="14" cy="14" r="2" fill="#fff"/><circle cx="20.6" cy="7.4" r="1.7" fill="#fff"/></svg></div>')
    [void]$sb.AppendLine('<div><h1><span id="tDocTitle">' + (& $enc (WT $initLang 'docTitle')) + '</span> <span>' + (& $enc $AppVerText) + '</span></h1><div class="sub" id="tSub">' + (& $enc (WT $initLang 'subtitle')) + '</div></div></div>')
    [void]$sb.AppendLine('<div class="controls"><select id="langSel" class="ctrl-sel" aria-label="Language">' + $langOptsSb.ToString() + '</select><button id="btnPrint" class="ctrl-btn" type="button" onclick="window.print()">' + (& $enc (WT $initLang 'btnPrint')) + '</button><button id="btnTheme" class="ctrl-btn icon-btn" type="button" aria-label="Theme"></button></div></div>')

    # Metadata bar
    [void]$sb.AppendLine('<div class="card"><div class="meta-row"><span><span data-i="metaTarget">' + (& $enc (WT $initLang 'metaTarget')) + '</span>: <b class="mono">' + (& $enc $TargetKey) + '</b></span><span><span data-i="metaDate">' + (& $enc (WT $initLang 'metaDate')) + '</span>: <b>' + (& $enc $NowStr) + '</b></span><span><span data-i="metaHosts">' + (& $enc (WT $initLang 'metaHosts')) + '</span>: <b>' + $Rows.Count + '</b></span></div></div>')

    # KPI cards
    [void]$sb.AppendLine('<div class="kpis">')
    [void]$sb.AppendLine('<div class="kpi"><div class="k" data-i="statTotal">' + (& $enc (WT $initLang 'statTotal')) + '</div><div class="v">' + $Rows.Count + '</div></div>')
    [void]$sb.AppendLine('<div class="kpi high"><div class="k" data-i="statHigh">' + (& $enc (WT $initLang 'statHigh')) + '</div><div class="v">' + $hiCount + '</div></div>')
    [void]$sb.AppendLine('<div class="kpi med"><div class="k" data-i="statMed">' + (& $enc (WT $initLang 'statMed')) + '</div><div class="v">' + $medCount + '</div></div>')
    [void]$sb.AppendLine('<div class="kpi low"><div class="k" data-i="statLow">' + (& $enc (WT $initLang 'statLow')) + '</div><div class="v">' + $lowCount + '</div></div>')
    [void]$sb.AppendLine('<div class="kpi new"><div class="k" data-i="statNew">' + (& $enc (WT $initLang 'statNew')) + '</div><div class="v">' + $newCount + '</div></div>')
    [void]$sb.AppendLine('<div class="kpi"><div class="k" data-i="statPrinters">' + (& $enc (WT $initLang 'statPrinters')) + '</div><div class="v">' + $prtCount + '</div></div>')
    if ($unkCount -gt 0) {
        [void]$sb.AppendLine('<div class="kpi high"><div class="k" data-i="statUnknown">' + (& $enc (WT $initLang 'statUnknown')) + '</div><div class="v">' + $unkCount + '</div></div>')
    }
    [void]$sb.AppendLine('</div>')

    # Offline SVG/CSS Visual Summary Charts
    [void]$sb.AppendLine('<div class="charts">')
    [void]$sb.AppendLine('<div class="ch-card"><div class="ch-title" data-i="chartRisk">' + (& $enc (WT $initLang 'chartRisk')) + '</div><div class="donut-wrap" id="chRisk"></div></div>')
    [void]$sb.AppendLine('<div class="ch-card"><div class="ch-title" data-i="chartOS">' + (& $enc (WT $initLang 'chartOS')) + '</div><div class="hb-list" id="chOS"></div></div>')
    [void]$sb.AppendLine('<div class="ch-card"><div class="ch-title" data-i="chartVendors">' + (& $enc (WT $initLang 'chartVendors')) + '</div><div class="hb-list" id="chVen"></div></div>')
    [void]$sb.AppendLine('</div>')

    # Optional Low Toner & TLS Certificate Warning Banners
    if ($lowToners.Count -gt 0) {
        [void]$sb.AppendLine('<div class="alert-box"><b data-i="alertLowToner">' + (& $enc (WT $initLang 'alertLowToner')) + '</b><div>' + (& $enc ($lowToners -join '  |  ')) + '</div></div>')
    }
    if ($tlsWarns.Count -gt 0) {
        [void]$sb.AppendLine('<div class="alert-box warn"><b data-i="alertTlsCert">' + (& $enc (WT $initLang 'alertTlsCert')) + '</b><div>' + (& $enc ($tlsWarns -join '  |  ')) + '</div></div>')
    }

    # Diff card
    [void]$sb.AppendLine('<div class="card diff-card"><div class="dt" data-i="diffTitle">' + (& $enc (WT $initLang 'diffTitle')) + '</div><div class="dl" id="diffBody"></div></div>')

    # Results card + filter toolbar + table
    [void]$sb.AppendLine('<div class="card"><div class="toolbar"><div class="tb-left"><input id="q" class="search" type="search" placeholder="' + (& $enc (WT $initLang 'phSearch')) + '">')
    [void]$sb.AppendLine('<div class="pills" id="pills"><button class="pill active" data-f="all" data-i="fltAll">' + (& $enc (WT $initLang 'fltAll')) + '</button><button class="pill" data-f="High" data-i="fltHigh">' + (& $enc (WT $initLang 'fltHigh')) + '</button><button class="pill" data-f="Medium" data-i="fltMed">' + (& $enc (WT $initLang 'fltMed')) + '</button><button class="pill" data-f="Low" data-i="fltLow">' + (& $enc (WT $initLang 'fltLow')) + '</button><button class="pill" data-f="new" data-i="fltNew">' + (& $enc (WT $initLang 'fltNew')) + '</button><button class="pill" data-f="printer" data-i="fltPrinters">' + (& $enc (WT $initLang 'fltPrinters')) + '</button><button class="pill" data-f="unknown" data-i="fltUnknown">' + (& $enc (WT $initLang 'fltUnknown')) + '</button></div></div>')
    [void]$sb.AppendLine('<div class="cnt" id="cntLbl"></div></div>')

    [void]$sb.AppendLine('<div class="tbl-wrap"><table id="tbl"><thead><tr>')
    $hdrKeys = @('colNo','colIP','colHost','colMAC','colVendor','colOS','colLatency','colPorts','colRisk','colToner','colTls','colBanner','colDiff')
    for ($ci = 0; $ci -lt $hdrKeys.Count; $ci++) {
        $hk = $hdrKeys[$ci]
        [void]$sb.Append('<th data-col="' + $ci + '"><span data-i="' + $hk + '">' + (& $enc (WT $initLang $hk)) + '</span><span class="arw"></span></th>')
    }
    [void]$sb.AppendLine('</tr></thead><tbody>')

    $i = 0
    foreach ($r in $Rows) {
        $i++
        $hasPorts  = $r.OpenPorts.Count -gt 0
        $portsStr  = if ($hasPorts) { $r.OpenPorts -join ', ' } else { WT $initLang 'none' }
        $latStr    = if ($r.PingBlocked) { 'ARP/TCP' } else { "TTL $($r.TTL) · $($r.LatencyMs)ms" }
        $hostDisp  = if ($r.Alias) { "$($r.Alias) ($($r.Hostname))" } else { $r.Hostname }
        $isNewAttr = if ($r.IsNew) { '1' } else { '0' }
        $isPrtAttr = if ($r.OSGuess -eq 'Printer' -or $r.IsPrinterMib) { '1' } else { '0' }
        $isUnkAttr = if ($r.IsUnknown) { '1' } else { '0' }
        $riskKey   = if ($r.Risk -eq 'High') { 'riskHigh' } elseif ($r.Risk -eq 'Medium') { 'riskMed' } else { 'riskLow' }
        [void]$sb.Append('<tr data-risk="' + (& $enc $r.Risk) + '" data-new="' + $isNewAttr + '" data-printer="' + $isPrtAttr + '" data-unknown="' + $isUnkAttr + '" data-ip="' + (& $enc $r.IPAddress) + '" data-no="' + $i + '">')
        [void]$sb.Append('<td>' + $i + '</td>')
        [void]$sb.Append('<td class="mono">' + (& $enc $r.IPAddress) + '</td>')
        [void]$sb.Append('<td>' + (& $enc $hostDisp) + '</td>')
        [void]$sb.Append('<td class="mono">' + (& $enc $r.MACAddress) + '</td>')
        [void]$sb.Append('<td>' + (& $enc $r.Vendor) + '</td>')
        [void]$sb.Append('<td>' + (& $enc $r.OSGuess) + '</td>')
        [void]$sb.Append('<td class="mono">' + (& $enc $latStr) + '</td>')
        if ($hasPorts) {
            [void]$sb.Append('<td class="mono">' + (& $enc $portsStr) + '</td>')
        } else {
            [void]$sb.Append('<td class="mono" data-i="none">' + (& $enc $portsStr) + '</td>')
        }
        [void]$sb.Append('<td class="r-' + (& $enc $r.Risk) + '" data-i="' + $riskKey + '">' + (& $enc (WT $initLang $riskKey)) + '</td>')

        # Toner / Supplies column with visual CMYK bars
        $sups = @($r.Supplies)
        if ($sups.Count -gt 0 -or $r.PageCount -ge 0) {
            [void]$sb.Append('<td><div class="toner-list">')
            foreach ($sp in $sups) {
                $pct = [int]$sp.Percent
                $cls = 't-' + $sp.ColorKey
                $lowCls = if ($pct -ge 0 -and $pct -le 15 -and $sp.SupplyType -ne 4) { ' t-low' } else { '' }
                $wPct = if ($pct -ge 0) { [math]::Min(100, $pct) } elseif ($pct -eq -3) { 100 } else { 0 }
                if ($pct -eq -3) { $cls = 't-ok' }
                [void]$sb.Append('<div class="t-row' + $lowCls + '" title="' + (& $enc $sp.Name) + '"><span class="t-nm">' + (& $enc $sp.Name) + '</span><span class="t-bar"><span class="t-fill ' + $cls + '" style="width:' + $wPct + '%"></span></span>')
                if ($pct -ge 0) {
                    [void]$sb.Append('<span class="t-val">' + $pct + '%</span>')
                } elseif ($pct -eq -3) {
                    [void]$sb.Append('<span class="t-val" data-i="tonerOk">' + (& $enc (WT $initLang 'tonerOk')) + '</span>')
                } else {
                    [void]$sb.Append('<span class="t-val" data-i="tonerUnk">' + (& $enc (WT $initLang 'tonerUnk')) + '</span>')
                }
                [void]$sb.Append('</div>')
            }
            if ($r.PageCount -ge 0) {
                $pgFmt = '{0:N0}' -f $r.PageCount
                [void]$sb.Append('<div class="t-pg" data-pages="' + (& $enc $pgFmt) + '">' + (& $enc (WT $initLang 'pagesLbl' $pgFmt)) + '</div>')
            }
            [void]$sb.Append('</div></td>')
        } else {
            [void]$sb.Append('<td>-</td>')
        }

        # HTTPS TLS Cert column
        if ($r.TlsCert -and $r.TlsCert.Valid) {
            $tc = $r.TlsCert
            $tCls = if ($tc.IsExpired) { 'tls-bad' } elseif ($tc.ExpiringSoon) { 'tls-warn' } else { 'tls-ok' }
            $tTip = "CN=$($tc.Subject) | Issuer=$($tc.Issuer) | Exp=$($tc.ExpiryDate)"
            if ($tc.IsExpired) {
                [void]$sb.Append('<td class="' + $tCls + '" title="' + (& $enc $tTip) + '"><span data-i="tlsExpired">' + (& $enc (WT $initLang 'tlsExpired')) + '</span> (' + (& $enc $tc.ExpiryDate) + ')</td>')
            } else {
                [void]$sb.Append('<td class="' + $tCls + '" title="' + (& $enc $tTip) + '">' + (& $enc $tc.ExpiryDate) + ' (<span data-days="' + $tc.DaysLeft + '">' + (& $enc (WT $initLang 'tlsSoon' $tc.DaysLeft)) + '</span>)</td>')
            }
        } else {
            [void]$sb.Append('<td>-</td>')
        }

        [void]$sb.Append('<td>' + (& $enc $r.Banner) + '</td>')
        if ($r.IsUnknown) {
            [void]$sb.Append('<td class="tag-unk" data-i="diffTagUnk">' + (& $enc (WT $initLang 'diffTagUnk')) + '</td>')
        } elseif ($r.Trusted) {
            [void]$sb.Append('<td class="tag-trust" data-i="diffTagTrusted">' + (& $enc (WT $initLang 'diffTagTrusted')) + '</td>')
        } elseif ($r.IsNew) {
            [void]$sb.Append('<td class="tag-new" data-i="diffTagNew">' + (& $enc (WT $initLang 'diffTagNew')) + '</td>')
        } else {
            [void]$sb.Append('<td>-</td>')
        }
        [void]$sb.AppendLine('</tr>')
    }
    [void]$sb.AppendLine('</tbody></table><div class="empty" id="emptyMsg" data-i="noMatches">' + (& $enc (WT $initLang 'noMatches')) + '</div></div></div>')

    # Footer
    [void]$sb.AppendLine('<div class="ftr"><span id="ftrBy"></span><div class="ftr-right"><span><a href="https://github.com/abdullah-erturk/Network-Inventory-Scanner" target="_blank" rel="noopener">github.com/abdullah-erturk/Network-Inventory-Scanner</a> &nbsp;·&nbsp; <a href="https://erturk-dev.netlify.app" target="_blank" rel="noopener">erturk-dev.netlify.app</a></span><a class="bmc" href="https://buymeacoffee.com/abdullaherturk" target="_blank" rel="noopener" title="buymeacoffee.com/abdullaherturk"><svg viewBox="0 0 24 24" fill="none"><path d="M5 10h11l-1.3 9.2A2 2 0 0 1 12.7 21H8.3a2 2 0 0 1-2-1.8L5 10z" fill="#0D0C22"/><path d="M16 11.5h1.5a2.5 2.5 0 0 1 0 5H15.4" stroke="#0D0C22" stroke-width="2" stroke-linecap="round"/><path d="M8.5 7.5c-.7-1 .7-2 0-3M12 7.5c-.7-1 .7-2 0-3" stroke="#0D0C22" stroke-width="1.8" stroke-linecap="round"/></svg>Buy me a coffee</a></div></div>')
    [void]$sb.AppendLine('</div>')

    # Interactive client-side i18n, theme toggle, search, filter, and sorting script
    [void]$sb.AppendLine('<script>')
    [void]$sb.AppendLine('const I18N = ' + $i18nJson + ';')
    [void]$sb.AppendLine('const META = ' + $metaJson + ';')
    [void]$sb.AppendLine(@'
let curLang = I18N[META.lang] ? META.lang : "en";
let curFilter = "all";
let sortCol = 1, sortAsc = true;

function t(key) {
  let s = (I18N[curLang] && I18N[curLang][key]) || (I18N.en && I18N.en[key]) || key;
  for (let i = 1; i < arguments.length; i++) s = s.replace("{" + (i - 1) + "}", arguments[i]);
  return s;
}

function renderDiff() {
  const el = document.getElementById("diffBody");
  el.textContent = "";
  if (!META.diffHasPrev) { el.textContent = t("diffFirst"); return; }
  const add = (Array.isArray(META.diffAdded) ? META.diffAdded : []).filter(Boolean);
  const rem = (Array.isArray(META.diffRemoved) ? META.diffRemoved : []).filter(Boolean);
  if (!add.length && !rem.length) { el.textContent = t("diffSame"); return; }
  if (add.length) {
    const sp = document.createElement("div");
    const b = document.createElement("span"); b.className = "add"; b.textContent = "+ " + t("diffAdded") + " (" + add.length + "): ";
    sp.appendChild(b); sp.appendChild(document.createTextNode(add.join(", ")));
    el.appendChild(sp);
  }
  if (rem.length) {
    const sp = document.createElement("div");
    const b = document.createElement("span"); b.className = "rem"; b.textContent = "- " + t("diffRemoved") + " (" + rem.length + "): ";
    sp.appendChild(b); sp.appendChild(document.createTextNode(rem.join(", ")));
    el.appendChild(sp);
  }
}

const SVG_SUN = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>';
const SVG_MOON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>';

function applyTheme(th) {
  document.documentElement.setAttribute("data-theme", th);
  const btn = document.getElementById("btnTheme");
  const tip = th === "light" ? t("btnThemeDark") : t("btnThemeLight");
  btn.innerHTML = th === "light" ? SVG_MOON : SVG_SUN;
  btn.title = tip;
  btn.setAttribute("aria-label", tip);
}

function applyFilter() {
  const q = document.getElementById("q").value.trim().toLowerCase();
  const rows = Array.from(document.querySelectorAll("#tbl tbody tr"));
  let shown = 0;
  rows.forEach(tr => {
    const risk = tr.getAttribute("data-risk");
    const isNew = tr.getAttribute("data-new") === "1";
    const isPrt = tr.getAttribute("data-printer") === "1";
    const isUnk = tr.getAttribute("data-unknown") === "1";
    let ok = true;
    if (curFilter === "new") ok = isNew;
    else if (curFilter === "printer") ok = isPrt;
    else if (curFilter === "unknown") ok = isUnk;
    else if (curFilter !== "all") ok = (risk === curFilter);
    if (ok && q) ok = tr.textContent.toLowerCase().indexOf(q) >= 0;
    tr.style.display = ok ? "" : "none";
    if (ok) shown++;
  });
  document.getElementById("cntLbl").textContent = t("showingCount", shown, rows.length);
  document.getElementById("emptyMsg").style.display = shown === 0 ? "block" : "none";
}

function ipNum(ip) {
  const p = ip.split(".");
  return p.length === 4 ? (((+p[0] << 24) >>> 0) + ((+p[1] << 16) >>> 0) + ((+p[2] << 8) >>> 0) + (+p[3] >>> 0)) : 0;
}

function sortTable(col) {
  if (sortCol === col) sortAsc = !sortAsc; else { sortCol = col; sortAsc = true; }
  const tbody = document.querySelector("#tbl tbody");
  const rows = Array.from(tbody.querySelectorAll("tr"));
  rows.sort((a, b) => {
    let va, vb;
    if (col === 0) { va = +a.getAttribute("data-no"); vb = +b.getAttribute("data-no"); return sortAsc ? va - vb : vb - va; }
    if (col === 1) { va = ipNum(a.getAttribute("data-ip")); vb = ipNum(b.getAttribute("data-ip")); return sortAsc ? va - vb : vb - va; }
    va = (a.cells[col] ? a.cells[col].textContent : "").toLowerCase();
    vb = (b.cells[col] ? b.cells[col].textContent : "").toLowerCase();
    return sortAsc ? va.localeCompare(vb) : vb.localeCompare(va);
  });
  rows.forEach(r => tbody.appendChild(r));
  document.querySelectorAll("#tbl thead th .arw").forEach((s, idx) => { s.textContent = idx === col ? (sortAsc ? "\u25B2" : "\u25BC") : ""; });
}

function renderCharts() {
  const tot = Math.max(1, META.total || 0);
  const C = 2 * Math.PI * 36;
  const segs = [
    { key: "riskHigh", val: META.high || 0,   col: "var(--bad)" },
    { key: "riskMed",  val: META.medium || 0, col: "var(--warn)" },
    { key: "riskLow",  val: META.low || 0,    col: "var(--ok)" }
  ];
  let off = 0, circles = "";
  segs.forEach(s => {
    if (s.val <= 0) return;
    const len = (s.val / tot) * C;
    circles += '<circle cx="46" cy="46" r="36" fill="none" stroke="' + s.col + '" stroke-width="11" stroke-dasharray="' + len.toFixed(1) + ' ' + C.toFixed(1) + '" stroke-dashoffset="' + (-off).toFixed(1) + '"/>';
    off += len;
  });
  const rWrap = document.getElementById("chRisk");
  rWrap.innerHTML = '<svg width="92" height="92" viewBox="0 0 92 92" style="transform:rotate(-90deg);flex-shrink:0"><circle cx="46" cy="46" r="36" fill="none" stroke="var(--grid-line)" stroke-width="11"/>' + circles + '</svg><div class="leg" id="chRiskLeg"></div>';
  const leg = document.getElementById("chRiskLeg");
  segs.forEach(s => {
    const it = document.createElement("div"); it.className = "leg-it";
    const dt = document.createElement("span"); dt.className = "dot"; dt.style.background = s.col;
    const tx = document.createElement("span"); tx.textContent = t(s.key) + ": " + s.val;
    it.appendChild(dt); it.appendChild(tx); leg.appendChild(it);
  });

  function renderBars(elId, arr) {
    const box = document.getElementById(elId); box.textContent = "";
    const list = Array.isArray(arr) ? arr : (arr ? [arr] : []);
    const mx = Math.max(1, ...list.map(x => x.count || 0));
    list.forEach(x => {
      const row = document.createElement("div"); row.className = "hb-row";
      const nm = document.createElement("span"); nm.className = "hb-nm"; nm.textContent = x.name; nm.title = x.name;
      const tr = document.createElement("span"); tr.className = "hb-tr";
      const fl = document.createElement("span"); fl.className = "hb-fl"; fl.style.width = Math.round(((x.count || 0) / mx) * 100) + "%";
      tr.appendChild(fl);
      const vl = document.createElement("span"); vl.className = "hb-v"; vl.textContent = x.count;
      row.appendChild(nm); row.appendChild(tr); row.appendChild(vl); box.appendChild(row);
    });
  }
  renderBars("chOS", META.osStats);
  renderBars("chVen", META.vendorStats);
}

function applyLang(code) {
  if (!I18N[code]) code = "en";
  curLang = code;
  document.documentElement.lang = code;
  document.title = t("docTitle") + " \u2014 " + META.target;
  document.getElementById("tDocTitle").textContent = t("docTitle");
  document.getElementById("tSub").textContent = t("subtitle");
  document.getElementById("btnPrint").textContent = t("btnPrint");
  document.getElementById("q").placeholder = t("phSearch");
  document.getElementById("ftrBy").textContent = t("footerBy", META.version);
  document.querySelectorAll("[data-i]").forEach(el => { el.textContent = t(el.getAttribute("data-i")); });
  document.querySelectorAll("[data-pages]").forEach(el => { el.textContent = t("pagesLbl", el.getAttribute("data-pages")); });
  document.querySelectorAll("[data-days]").forEach(el => { el.textContent = t("tlsSoon", el.getAttribute("data-days")); });
  applyTheme(document.documentElement.getAttribute("data-theme") || "dark");
  renderDiff();
  renderCharts();
  applyFilter();
}

document.getElementById("langSel").addEventListener("change", e => applyLang(e.target.value));
document.getElementById("btnTheme").addEventListener("click", () => {
  const next = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
  applyTheme(next);
});
document.getElementById("q").addEventListener("input", applyFilter);
document.querySelectorAll("#pills .pill").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("#pills .pill").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    curFilter = btn.getAttribute("data-f");
    applyFilter();
  });
});
document.querySelectorAll("#tbl thead th").forEach(th => {
  th.addEventListener("click", () => sortTable(+th.getAttribute("data-col")));
});

applyLang(curLang);
'@)
    [void]$sb.AppendLine('</script></body></html>')
    return $sb.ToString()
}

function Export-Report([string]$Format) {
    $rows = @($App.Results)
    if ($rows.Count -eq 0) { [void](Show-Msg (T 'errNoResults') 'warn'); return }

    $fltMap = @{
        html = 'HTML Report (*.html)|*.html'
        csv  = 'CSV Spreadsheet (*.csv)|*.csv'
        json = 'JSON Snapshot (*.json)|*.json'
        txt  = 'Plain Text Report (*.txt)|*.txt'
    }
    $sfd = New-Object System.Windows.Forms.SaveFileDialog
    $sfd.Filter   = $fltMap[$Format]
    $sfd.Title    = T 'btnExport'
    $sfd.FileName = 'NetScan_Report_{0:yyyy-MM-dd_HHmm}.{1}' -f (Get-Date), $Format
    if ($sfd.ShowDialog($Form) -ne 'OK') { return }

    $path = $sfd.FileName
    $nowStr = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $diffLine = ''
    if ($App.DiffHasPrev) {
        $parts = @()
        if ($App.DiffAdded.Count)   { $parts += ('+NEW: ' + ($App.DiffAdded -join ', ')) }
        if ($App.DiffRemoved.Count) { $parts += ('-GONE: ' + ($App.DiffRemoved -join ', ')) }
        $diffLine = if ($parts.Count) { $parts -join '  |  ' } else { T 'dtDiffSame' }
    }

    try {
        if ($Format -eq 'html') {
            $html = Build-HtmlReport $rows $App.LastNormKey $nowStr
            [IO.File]::WriteAllText($path, $html, (New-Object System.Text.UTF8Encoding $true))
        }
        elseif ($Format -eq 'json') {
            $snap = [ordered]@{
                Tool      = "$AppName $AppVerText"
                Generated = $nowStr
                Target    = $App.LastNormKey
                Total     = $rows.Count
                Hosts     = @($rows | ForEach-Object {
                    [ordered]@{
                        IPAddress    = $_.IPAddress
                        Hostname     = $_.Hostname
                        Alias        = $_.Alias
                        Location     = $_.Location
                        Note         = $_.Note
                        Trusted      = [bool]$_.Trusted
                        IsUnknown    = [bool]$_.IsUnknown
                        MACAddress   = $_.MACAddress
                        Vendor       = $_.Vendor
                        OS           = $_.OSGuess
                        PingBlocked  = [bool]$_.PingBlocked
                        TTL          = $_.TTL
                        LatencyMs    = $_.LatencyMs
                        OpenPorts    = @($_.OpenPorts)
                        Risk         = $_.Risk
                        RiskReasons  = @($_.RiskReasons)
                        Toner        = $_.TonerSummary
                        PageCount    = if ($_.PageCount -ge 0) { $_.PageCount } else { $null }
                        TlsCert      = if ($_.TlsCert -and $_.TlsCert.Valid) {
                            [ordered]@{ Subject=$_.TlsCert.Subject; Issuer=$_.TlsCert.Issuer; ExpiryDate=$_.TlsCert.ExpiryDate; DaysLeft=$_.TlsCert.DaysLeft; IsExpired=$_.TlsCert.IsExpired }
                        } else { $null }
                        Discovery    = $_.Discovery
                        Banner       = $_.Banner
                        IsNew        = [bool]$_.IsNew
                    }
                })
            }
            $jsonText = $snap | ConvertTo-Json -Depth 6
            [IO.File]::WriteAllText($path, $jsonText, (New-Object System.Text.UTF8Encoding $false))
        }
        elseif ($Format -eq 'csv') {
            $i = 0
            $csvObjs = @($rows | ForEach-Object {
                $i++
                [pscustomobject]@{
                    No          = $i
                    IPAddress   = $_.IPAddress
                    Hostname    = Protect-Csv $_.Hostname
                    Alias       = Protect-Csv $_.Alias
                    MACAddress  = $_.MACAddress
                    Vendor      = Protect-Csv $_.Vendor
                    OS          = Protect-Csv $_.OSGuess
                    TTL         = $_.TTL
                    LatencyMs   = $_.LatencyMs
                    OpenPorts   = Protect-Csv $(if ($_.OpenPorts.Count -gt 0) { $_.OpenPorts -join ';' } else { 'None' })
                    Risk        = $_.Risk
                    Toner       = Protect-Csv $_.TonerSummary
                    PageCount   = if ($_.PageCount -ge 0) { $_.PageCount } else { '' }
                    Banner      = Protect-Csv $_.Banner
                    Diff        = if ($_.IsUnknown) { 'Unknown' } elseif ($_.IsNew) { 'New' } else { '' }
                }
            })
            $csvLines = $csvObjs | ConvertTo-Csv -NoTypeInformation
            [IO.File]::WriteAllText($path, ($csvLines -join "`r`n"), (New-Object System.Text.UTF8Encoding $true))
        }
        else {
            $i = 0
            $tblObjs = @($rows | ForEach-Object {
                $i++
                [pscustomobject]@{
                    '#'       = $i
                    IP        = $_.IPAddress
                    Hostname  = $_.Hostname
                    MAC       = $_.MACAddress
                    Vendor    = $_.Vendor
                    OS        = $_.OSGuess
                    Ports     = if ($_.OpenPorts.Count -gt 0) { $_.OpenPorts -join ',' } else { 'None' }
                    Risk      = $_.Risk
                    Toner     = $_.TonerSummary
                    Banner    = $_.Banner
                }
            })
            $sb = New-Object System.Text.StringBuilder
            [void]$sb.AppendLine("$AppName $AppVerText  |  github.com/abdullah-erturk")
            [void]$sb.AppendLine("Generated: $nowStr")
            [void]$sb.AppendLine("Target   : $($App.LastNormKey)  ($($rows.Count) host(s))")
            if ($diffLine) { [void]$sb.AppendLine("Diff     : $diffLine") }
            [void]$sb.AppendLine(('=' * 100))
            [void]$sb.AppendLine(($tblObjs | Format-Table -AutoSize | Out-String -Width 400).TrimEnd())
            [IO.File]::WriteAllText($path, $sb.ToString(), (New-Object System.Text.UTF8Encoding $true))
        }
        Write-Log (T 'logExported' $Format.ToUpperInvariant() $path)
        [void](Show-Msg (T 'msgSaved' $path) 'info')
    } catch {
        [void](Show-Msg (T 'errExport' $_.Exception.Message) 'error')
    }
}

function Show-About {
    $d = New-Dialog $AppName $AppVerText 640 580
    $card = New-Ctl 'Card' $d 20 80 600 424
    $links = @(
        @('erturk-dev.netlify.app', 'https://erturk-dev.netlify.app/'),
        @('github.com/abdullah-erturk/Network-Inventory-Scanner', 'https://github.com/abdullah-erturk/Network-Inventory-Scanner')
    )
    $by = New-Text $card 18 16 400 24 ([NetScanUI.Theme]::Bold) ([NetScanUI.Theme]::Text)
    $by.Text = T 'aboutBy'

    # Buy me a coffee button (crisp 2x vector render)
    $bmc = New-Object System.Windows.Forms.PictureBox
    $bmc.BackColor = [System.Drawing.Color]::Transparent; $bmc.SizeMode = 'Zoom'
    $bmc.Cursor = [System.Windows.Forms.Cursors]::Hand; $bmc.Tag = 'https://buymeacoffee.com/abdullaherturk'
    $bw = 320; $bh = 64
    $img = New-Object System.Drawing.Bitmap $bw, $bh
    $g = [System.Drawing.Graphics]::FromImage($img)
    $g.SmoothingMode = 'AntiAlias'; $g.TextRenderingHint = 'AntiAliasGridFit'
    $gp = New-Object System.Drawing.Drawing2D.GraphicsPath
    $rr = 20; $gp.AddArc(0, 0, $rr, $rr, 180, 90); $gp.AddArc($bw - $rr - 1, 0, $rr, $rr, 270, 90)
    $gp.AddArc($bw - $rr - 1, $bh - $rr - 1, $rr, $rr, 0, 90); $gp.AddArc(0, $bh - $rr - 1, $rr, $rr, 90, 90); $gp.CloseFigure()
    $yb = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(255, 221, 0))
    $g.FillPath($yb, $gp)
    $ink = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(13, 12, 34))
    $pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(13, 12, 34)), 4
    $g.FillPolygon($ink, [System.Drawing.PointF[]]@((New-Object System.Drawing.PointF 22, 24), (New-Object System.Drawing.PointF 50, 24), (New-Object System.Drawing.PointF 46, 50), (New-Object System.Drawing.PointF 26, 50)))
    $g.DrawArc($pen, 44, 28, 14, 14, 270, 180)
    $g.DrawBezier($pen, 30, 18, 27, 14, 33, 11, 30, 7); $g.DrawBezier($pen, 40, 18, 37, 14, 43, 11, 40, 7)
    $fnt = New-Object System.Drawing.Font 'Segoe UI Semibold', 22, ([System.Drawing.FontStyle]::Regular), ([System.Drawing.GraphicsUnit]::Pixel)
    $sf = New-Object System.Drawing.StringFormat; $sf.LineAlignment = 'Center'
    $g.DrawString('Buy me a coffee', $fnt, $ink, (New-Object System.Drawing.RectangleF 70, 0, ($bw - 74), $bh), $sf)
    $g.Dispose(); $fnt.Dispose(); $pen.Dispose(); $ink.Dispose(); $yb.Dispose(); $gp.Dispose()
    $bmc.Image = $img
    $bmc.Add_Click({ param($o, $e) try { Start-Process ([string]$o.Tag) } catch {} })
    $ToolTip.SetToolTip($bmc, 'buymeacoffee.com/abdullaherturk')
    Place $bmc 422 10 160 32
    $card.Controls.Add($bmc)

    $y = 46
    foreach ($l in $links) {
        $ll = New-Object System.Windows.Forms.LinkLabel
        $ll.Text = $l[0]; $ll.Tag = $l[1]; $ll.AutoSize = $false; $ll.UseMnemonic = $false
        $ll.BackColor = [System.Drawing.Color]::Transparent; $ll.Font = [NetScanUI.Theme]::Body
        $ll.LinkColor = [NetScanUI.Theme]::AccentHi; $ll.ActiveLinkColor = [NetScanUI.Theme]::Accent2; $ll.VisitedLinkColor = [NetScanUI.Theme]::AccentHi
        $ll.LinkBehavior = 'HoverUnderline'
        $ll.Add_LinkClicked({ param($o, $e) try { Start-Process ([string]$o.Tag) } catch {} })
        Place $ll 18 $y 560 22
        $card.Controls.Add($ll)
        $y += 24
    }
    $cr = New-Text $card 18 ($y + 4) 564 36 ([NetScanUI.Theme]::Small) ([NetScanUI.Theme]::Dim)
    $cr.Text = T 'credits'
    $help = New-Object System.Windows.Forms.RichTextBox
    $help.ReadOnly = $true; $help.BorderStyle = 'None'; $help.DetectUrls = $false
    $help.BackColor = [NetScanUI.Theme]::Field; $help.ForeColor = [NetScanUI.Theme]::Text; $help.Font = [NetScanUI.Theme]::Small
    $help.Text = T 'helpText'
    [NetScanUI.Glass]::DarkScroll($help)
    Place $help 18 ($y + 46) 564 (424 - $y - 46 - 16)
    $card.Controls.Add($help)

    $ok = New-Ctl 'FlatButton' $d 500 520 120 38; $ok.Text = T 'btnCloseDlg'; $ok.Primary = $true
    $ctx = @{ d = $d }
    $ok.Add_Click({ $ctx.d.Close() }.GetNewClosure())
    $d.Add_KeyDown({ param($o, $e) if ($e.KeyCode -eq 'Escape') { $ctx.d.Close() } }.GetNewClosure())
    [void]$d.ShowDialog($Form)
    $d.Dispose()
}
#endregion

#region ---------------------------------------------------------------- Timers & Events
$JobTimer = New-Object System.Windows.Forms.Timer -Property @{ Interval = 100 }
$JobTimer.Add_Tick({
    Read-LogQueue
    $pct = [double]$sync.Percent
    $bar.Value = $pct
    if ($sync.Status -eq '__ARP__') {
        Set-Status (T 'stArp') ([NetScanUI.Theme]::Accent2)
    } elseif (-not $sync.Cancel) {
        Set-Status (T 'stScanning' $App.LastNormKey $sync.Scanned $sync.Total $sync.Alive)
    }
    $elapsedStr = ((Get-Date) - $App.JobStart).ToString('hh\:mm\:ss')
    $lblTime.Text = ('{0:N0}%   {1}' -f $pct, $elapsedStr)

    if ($sync.Done) {
        $JobTimer.Stop()
        $w = $App.Worker
        try { [void]$w.PS.EndInvoke($w.Handle) } catch { Write-Log $_.Exception.Message }
        foreach ($er in $w.PS.Streams.Error) { Write-Log ('PS: ' + $er) }
        try { $w.PS.Dispose() } catch {}
        try { $w.RS.Close(); $w.RS.Dispose() } catch {}
        $App.Worker = $null
        Read-LogQueue

        Set-Busy $false
        $secStr = ([double]$sync.Elapsed).ToString('F2')
        $rows = @($sync.Rows)
        Apply-DiffHistory $rows $App.LastNormKey
        Apply-InventoryToRows $rows
        $App.Results = $rows
        Populate-Grid

        # Watch Mode alerts (new / gone / unauthorized / low toner)
        if ($App.WatchOn -and $sync.Result -eq 'ok') {
            $App.WatchNext = (Get-Date).AddMinutes($App.WatchMin)
            $alerted = $false
            if ($App.DiffHasPrev -and $App.DiffAdded.Count -gt 0) {
                Write-Log (T 'watchAlertNew' ($App.DiffAdded -join ', ')); $alerted = $true
            }
            if ($App.DiffHasPrev -and $App.DiffRemoved.Count -gt 0) {
                Write-Log (T 'watchAlertGone' ($App.DiffRemoved -join ', ')); $alerted = $true
            }
            $unkIPs = @($rows | Where-Object { $_.IsUnknown } | ForEach-Object { $_.IPAddress })
            if ($unkIPs.Count -gt 0) {
                Write-Log (T 'watchAlertUnk' ($unkIPs -join ', ')); $alerted = $true
            }
            $lowPrt = @($rows | Where-Object { $_.HasLowToner } | ForEach-Object { "$($_.IPAddress) ($($_.TonerSummary))" })
            if ($lowPrt.Count -gt 0) {
                Write-Log (T 'watchAlertTon' ($lowPrt -join '; ')); $alerted = $true
            }
            if ($alerted -and $App.WatchSound) { [System.Media.SystemSounds]::Exclamation.Play() }
        }

        switch ($sync.Result) {
            'ok' {
                $bar.Value = 100
                $lblTime.Text = "$secStr s"
                $App.LastElapsed = $secStr
                Write-Log (T 'logScanDone' $rows.Count $sync.Total $secStr)
                if ($rows.Count -gt 0) {
                    $App.LastState = 'done'
                    Set-Status (T 'stDone' $rows.Count $secStr) ([NetScanUI.Theme]::Ok)
                } else {
                    $App.LastState = 'none'
                    Set-Status (T 'stDoneNone' $secStr) ([NetScanUI.Theme]::Warn)
                }
                Update-DiffDetail
            }
            'cancel' {
                $bar.Value = 0
                $App.LastState = 'cancel'
                Set-Status (T 'stCancelled' $rows.Count) ([NetScanUI.Theme]::Warn)
                $lblDetail.Text = ''
            }
            default {
                $bar.Error = $true
                $App.LastState = 'error'
                Set-Status (T 'stFailed') ([NetScanUI.Theme]::Danger)
                $lblDetail.Text = [string]$sync.Error
                [void](Show-Msg ([string]$sync.Error) 'error')
            }
        }
        if ($App.CloseAfter) { $Form.Close() }
    }
})

$WatchTimer = New-Object System.Windows.Forms.Timer -Property @{ Interval = 1000 }
$WatchTimer.Add_Tick({
    if (-not $App.WatchOn) { $WatchTimer.Stop(); return }
    if ($App.Busy) { return }
    $rem = ($App.WatchNext - (Get-Date)).TotalSeconds
    if ($rem -le 0) {
        $App.WatchNext = (Get-Date).AddMinutes($App.WatchMin)
        Start-Scan
    } else {
        $lblDetail.Text = T 'watchActive' $App.WatchMin ([TimeSpan]::FromSeconds([math]::Ceiling($rem)).ToString('mm\:ss'))
    }
})

$dropAdapter.add_Changed({
    if ($App.SyncingAdp) { return }
    $i = $dropAdapter.SelectedIndex
    if ($i -ge 0 -and $i -lt $App.Adapters.Count) {
        $fldTarget.Text = $App.Adapters[$i].CIDR
        Update-TargetInfo
    }
})
$btnRefresh.Add_Click({ Refresh-Adapters })
$fldTarget.Box.Add_TextChanged({ Update-TargetInfo })
$fldTarget.Box.Add_KeyDown({ param($o, $e) if ($e.KeyCode -eq 'Enter') { $e.SuppressKeyPress = $true; Start-Scan } })

$segProfile.add_Changed({ Set-Setting 'Profile' $segProfile.SelectedIndex; Update-ProfileHint })
$tgPorts.add_CheckedChanged({ Set-Setting 'DoPorts' ([int]$tgPorts.Checked) })
$tgStealth.add_CheckedChanged({ Set-Setting 'DoStealth' ([int]$tgStealth.Checked) })
$tgShares.add_CheckedChanged({ Set-Setting 'DoShares' ([int]$tgShares.Checked) })

$fldSearch.Box.Add_TextChanged({ Populate-Grid })
$segFilter.add_Changed({ Populate-Grid })

# Proper IPv4 & numeric sorting on DataGridView column click
$grid.Add_SortCompare({
    param($o, $e)
    if ($e.Column.Name -eq 'IP') {
        try {
            $e.SortResult = ([System.Version][string]$e.CellValue1).CompareTo([System.Version][string]$e.CellValue2)
            $e.Handled = $true
        } catch {}
    } elseif ($e.Column.Name -eq 'No') {
        $a = 0; $b = 0
        if ([int]::TryParse([string]$e.CellValue1, [ref]$a) -and [int]::TryParse([string]$e.CellValue2, [ref]$b)) {
            $e.SortResult = $a.CompareTo($b)
            $e.Handled = $true
        }
    }
})
$grid.Add_CellDoubleClick({ param($o, $e) if ($e.RowIndex -ge 0) { Show-SelectedDetails } })
$grid.Add_CellMouseDown({
    param($o, $e)
    if ($e.Button -eq 'Right' -and $e.RowIndex -ge 0) {
        $grid.ClearSelection()
        $grid.Rows[$e.RowIndex].Selected = $true
        $RowMenu.Show([System.Windows.Forms.Cursor]::Position)
    }
})

$btnScan.Add_Click({ Start-Scan })
$btnExport.Add_Click({ $ExportMenu.Show($btnExport, (New-Object System.Drawing.Point(0, ($btnExport.Height + (P 2))))) })
$btnTools.Add_Click({ $ToolsMenu.Show($btnTools, (New-Object System.Drawing.Point(0, ($btnTools.Height + (P 2))))) })
$btnHistory.Add_Click({ $HistoryMenu.Show($btnHistory, (New-Object System.Drawing.Point(0, ($btnHistory.Height + (P 2))))) })
$btnWebUi.Add_Click({ Start-ExternalWebUi })
$btnLang.Add_Click({ $LangMenu.Show($btnLang, (New-Object System.Drawing.Point(0, ($btnLang.Height + (P 2))))) })
$btnAbout.Add_Click({ Show-About })
$btnTheme.Add_Click({
    $light = -not [NetScanUI.Theme]::Light
    [NetScanUI.Theme]::Switch($light, [System.Windows.Forms.Control[]]@($Form, $LogForm, $LangMenu, $ExportMenu, $ToolsMenu, $HistoryMenu, $RowMenu))
    Set-ThemeGlyph
    Set-Setting 'Theme' $(if ($light) { 'light' } else { 'dark' })
})
$btnLog.Add_Click({
    if ($LogForm.Visible) { $LogForm.Hide(); return }
    if (-not $App.LogShown) {
        $wa = [System.Windows.Forms.Screen]::FromControl($Form).WorkingArea
        $x = [math]::Min($Form.Right + 6, $wa.Right - $LogForm.Width)
        $LogForm.Location = New-Object System.Drawing.Point($x, $Form.Top)
        $App.LogShown = $true
    }
    $LogForm.Show()
    $LogBox.SelectionStart = $LogBox.TextLength; $LogBox.ScrollToCaret()
})
$btnClose.Add_Click({ $Form.Close() })

$Form.Add_FormClosing({
    param($o, $e)
    if ($App.Busy) {
        $e.Cancel = $true
        if ((Show-Msg (T 'askCancel') 'question' 'YesNo') -eq 'Yes') {
            $sync.Cancel = $true
            $App.CloseAfter = $true
            Set-Status (T 'stStopping') ([NetScanUI.Theme]::Warn)
        }
        return
    }
    $JobTimer.Stop()
    $WatchTimer.Stop()
})

$Form.Add_Shown({
    if ($App.AutoTarget) {
        $fldTarget.Text = $App.AutoTarget
        Update-TargetInfo
        if (Get-IPRangeInfo $App.AutoTarget) { Start-Scan }
    }
})
#endregion

#region ---------------------------------------------------------------- Localhost Web UI Server (--web)
function Start-ExternalWebUi {
    try {
        # Hand off current desktop scan results (if any) so Web UI opens with them already loaded
        $handoffFile = Join-Path $DataDir 'handoff.json'
        if ($App.Results.Count -gt 0) {
            try {
                if (!(Test-Path -LiteralPath $DataDir)) { New-Item -Path $DataDir -ItemType Directory -Force | Out-Null }
                $ho = [ordered]@{
                    target      = [string]$App.LastTarget
                    normKey     = [string]$App.LastNormKey
                    elapsed     = [string]$App.LastElapsed
                    diffHasPrev = [bool]$App.DiffHasPrev
                    diffAdded   = @($App.DiffAdded | Where-Object { $_ })
                    diffRemoved = @($App.DiffRemoved | Where-Object { $_ })
                    rows        = @($App.Results | ForEach-Object { ConvertTo-WebRow $_ })
                }
                [IO.File]::WriteAllText($handoffFile, ($ho | ConvertTo-Json -Compress -Depth 7), (New-Object System.Text.UTF8Encoding $false))
            } catch {}
        } elseif (Test-Path -LiteralPath $handoffFile) {
            Remove-Item -LiteralPath $handoffFile -Force -ErrorAction SilentlyContinue
        }
        if ($env:NS_SCRIPT -and (Test-Path -LiteralPath $env:NS_SCRIPT)) {
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = 'cmd.exe'
            $psi.Arguments = '/c ""' + $env:NS_SCRIPT + '" --web"'
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            [void][System.Diagnostics.Process]::Start($psi)
        } else {
            Start-WebUiServer
        }
    } catch {
        [void](Show-Msg $_.Exception.Message 'error')
    }
}

function ConvertTo-WebRow($r) {
    $sups = @()
    foreach ($sp in @($r.Supplies)) {
        $sups += [ordered]@{ Name=[string]$sp.Name; ColorKey=[string]$sp.ColorKey; Percent=[int]$sp.Percent; SupplyType=[int]$sp.SupplyType }
    }
    $tls = $null
    if ($r.TlsCert -and $r.TlsCert.Valid) {
        $tls = [ordered]@{ Valid=$true; Subject=[string]$r.TlsCert.Subject; Issuer=[string]$r.TlsCert.Issuer; ExpiryDate=[string]$r.TlsCert.ExpiryDate; DaysLeft=[int]$r.TlsCert.DaysLeft; IsExpired=[bool]$r.TlsCert.IsExpired; ExpiringSoon=[bool]$r.TlsCert.ExpiringSoon }
    }
    return [ordered]@{
        IPAddress    = [string]$r.IPAddress
        Hostname     = [string]$r.Hostname
        Alias        = [string]$r.Alias
        Location     = [string]$r.Location
        Note         = [string]$r.Note
        Trusted      = [bool]$r.Trusted
        IsUnknown    = [bool]$r.IsUnknown
        MACAddress   = [string]$r.MACAddress
        Vendor       = [string]$r.Vendor
        OS           = [string]$r.OSGuess
        PingBlocked  = [bool]$r.PingBlocked
        TTL          = [int]$r.TTL
        LatencyMs    = [int]$r.LatencyMs
        OpenPorts    = @($r.OpenPorts)
        Risk         = [string]$r.Risk
        RiskReasons  = @($r.RiskReasons)
        IsPrinterMib = [bool]$r.IsPrinterMib
        Toner        = [string]$r.TonerSummary
        HasLowToner  = [bool]$r.HasLowToner
        PageCount    = if ($r.PageCount -ge 0) { [long]$r.PageCount } else { $null }
        Supplies     = $sups
        TlsCert      = $tls
        Discovery    = [string]$r.Discovery
        Banner       = [string]$r.Banner
        IsNew        = [bool]$r.IsNew
    }
}

function Get-MergedWebI18n {
    $merged = [ordered]@{}
    foreach ($code in $Lang.Keys) {
        $m = [ordered]@{}
        foreach ($k in $Lang[$code].Keys) { $m[$k] = $Lang[$code][$k] }
        if ($WebLang.ContainsKey($code)) {
            foreach ($k in $WebLang[$code].Keys) { $m[$k] = $WebLang[$code][$k] }
        }
        $merged[$code] = $m
    }
    return $merged
}

function Start-WebUiServer([switch]$NoBrowser) {
    Load-Inventory
    $App.Adapters = @(Get-ActiveAdapters)

    # Import desktop scan results if launched from NetScan desktop GUI
    $handoffFile = Join-Path $DataDir 'handoff.json'
    if (Test-Path -LiteralPath $handoffFile) {
        try {
            $ho = [IO.File]::ReadAllText($handoffFile, [Text.Encoding]::UTF8) | ConvertFrom-Json -ErrorAction Stop
            Remove-Item -LiteralPath $handoffFile -Force -ErrorAction SilentlyContinue
            if ($ho -and $ho.rows) {
                $impRows = @()
                foreach ($hr in @($ho.rows)) {
                    $impRows += [pscustomobject]@{
                        IPAddress    = [string]$hr.IPAddress
                        Hostname     = [string]$hr.Hostname
                        Alias        = [string]$hr.Alias
                        Location     = [string]$hr.Location
                        Note         = [string]$hr.Note
                        Trusted      = [bool]$hr.Trusted
                        IsUnknown    = [bool]$hr.IsUnknown
                        MACAddress   = [string]$hr.MACAddress
                        Vendor       = [string]$hr.Vendor
                        OSGuess      = [string]$hr.OS
                        PingBlocked  = [bool]$hr.PingBlocked
                        TTL          = [int]$hr.TTL
                        LatencyMs    = [int]$hr.LatencyMs
                        OpenPorts    = @($hr.OpenPorts)
                        Risk         = [string]$hr.Risk
                        RiskReasons  = @($hr.RiskReasons)
                        IsPrinterMib = [bool]$hr.IsPrinterMib
                        TonerSummary = [string]$hr.Toner
                        HasLowToner  = [bool]$hr.HasLowToner
                        PageCount    = if ($null -ne $hr.PageCount) { [long]$hr.PageCount } else { [long]-1 }
                        Supplies     = @($hr.Supplies)
                        TlsCert      = $hr.TlsCert
                        Discovery    = [string]$hr.Discovery
                        Banner       = [string]$hr.Banner
                        IsNew        = [bool]$hr.IsNew
                    }
                }
                $App.Results     = $impRows
                $App.LastTarget  = [string]$ho.target
                $App.LastNormKey = [string]$ho.normKey
                $App.LastElapsed = [string]$ho.elapsed
                $App.DiffHasPrev = [bool]$ho.diffHasPrev
                $App.DiffAdded   = @($ho.diffAdded | Where-Object { $_ })
                $App.DiffRemoved = @($ho.diffRemoved | Where-Object { $_ })
                Apply-InventoryToRows $App.Results
            }
        } catch {
            Remove-Item -LiteralPath $handoffFile -Force -ErrorAction SilentlyContinue
        }
    }

    $srv = New-Object NetScanUI.MiniHttpServer
    $srv.Start()
    $port  = $srv.Port
    $token = $srv.Token
    $url   = "http://127.0.0.1:$port/?token=$token"

    $logHistory = New-Object System.Collections.Generic.List[string]
    $addLog = {
        param([string]$m)
        $line = '[{0:HH:mm:ss}] {1}' -f (Get-Date), $m
        $logHistory.Add($line)
        if ($logHistory.Count -gt 500) { $logHistory.RemoveAt(0) }
    }
    & $addLog (T 'logStart' $AppName $AppVersion ([Environment]::OSVersion.Version) $PSVersionTable.PSVersion)
    & $addLog "Web UI listening on http://127.0.0.1:$port"

    $svcNames = @{
        20='FTP-Data'; 21='FTP'; 22='SSH'; 23='Telnet'; 25='SMTP'; 53='DNS'; 67='DHCP'; 80='HTTP'; 88='Kerberos'
        110='POP3'; 111='RPCBind'; 123='NTP'; 135='MSRPC'; 139='SMB-NB'; 143='IMAP'; 161='SNMP'; 389='LDAP'
        443='HTTPS'; 445='SMB'; 515='LPD'; 554='RTSP'; 631='IPP'; 1433='MSSQL'; 1883='MQTT'; 3306='MySQL'
        3389='RDP'; 5432='PostgreSQL'; 5900='VNC'; 5985='WinRM'; 6379='Redis'; 8080='HTTP-Proxy'; 8443='HTTPS-Alt'; 9100='JetDirect'
    }

    $liveProc = New-Object NetScanUI.LiveProc
    $deepScan = New-Object NetScanUI.AsyncPortScanner
    $webWorker = $null
    $scanFinalized = $true
    $seenClient = $false
    $serverStart = Get-Date
    $lastBeat = Get-Date
    $stopRequested = $false
    $pendingAutoTarget = [string]$App.AutoTarget

    if (-not $NoBrowser) {
        try { Start-Process $url } catch {}
    }

    try {
        while (-not $stopRequested) {
            # Drain worker log queue into logHistory
            $qLine = $null
            while ($sync.Log.TryDequeue([ref]$qLine)) {
                $logHistory.Add($qLine)
                if ($logHistory.Count -gt 500) { $logHistory.RemoveAt(0) }
            }

            # Finalize completed scan in the main loop so refresh/tab-close never leaves server stuck in Busy state
            if ($App.Busy -and $sync.Done -and -not $scanFinalized) {
                $scanFinalized = $true
                if ($webWorker) {
                    try { [void]$webWorker.PS.EndInvoke($webWorker.Handle) } catch {}
                    try { $webWorker.PS.Dispose(); $webWorker.RS.Close(); $webWorker.RS.Dispose() } catch {}
                    $webWorker = $null
                }
                $App.Busy = $false
                $rows = @($sync.Rows)
                Apply-DiffHistory $rows $App.LastNormKey
                Apply-InventoryToRows $rows
                $App.Results = $rows
                $App.LastElapsed = ([double]$sync.Elapsed).ToString('F2')
                & $addLog (T 'logScanDone' $rows.Count $sync.Total $App.LastElapsed)
                if ($sync.Result -eq 'ok') {
                    if ($App.DiffHasPrev -and $App.DiffAdded.Count -gt 0) { & $addLog (T 'watchAlertNew' ($App.DiffAdded -join ', ')) }
                    if ($App.DiffHasPrev -and $App.DiffRemoved.Count -gt 0) { & $addLog (T 'watchAlertGone' ($App.DiffRemoved -join ', ')) }
                    $unkIPs = @($rows | Where-Object { $_.IsUnknown } | ForEach-Object { $_.IPAddress })
                    if ($unkIPs.Count -gt 0) { & $addLog (T 'watchAlertUnk' ($unkIPs -join ', ')) }
                    $lowPrt = @($rows | Where-Object { $_.HasLowToner } | ForEach-Object { "$($_.IPAddress) ($($_.TonerSummary))" })
                    if ($lowPrt.Count -gt 0) { & $addLog (T 'watchAlertTon' ($lowPrt -join '; ')) }
                }
            }

            # Exit if browser never connected within 2 minutes (prevents orphan background process)
            if (-not $seenClient -and ((Get-Date) - $serverStart).TotalSeconds -gt 120) {
                break
            }

            # Auto-exit standalone web server if browser tab closed (180s tolerates background-tab timer throttling)
            if ($seenClient -and -not $App.Busy -and ((Get-Date) - $lastBeat).TotalSeconds -gt 180) {
                break
            }

            $job = $srv.TryDequeue(150)
            if ($null -eq $job) { continue }

            try {
                # 1. Serve Web UI SPA shell without embedding or setting any cookie/token
                #    (token stays strictly in browser URL -> per-port sessionStorage -> X-NetScan-Token header on /api/*)
                if ($job.Method -eq 'GET' -and $job.Path -eq '/') {
                    $bootJson = ConvertTo-SafeJsJson ([ordered]@{
                        lang    = $App.Lang
                        theme   = if ([NetScanUI.Theme]::Light) { 'light' } else { 'dark' }
                        version = $AppVerText
                    })
                    $i18nJson = ConvertTo-SafeJsJson (Get-MergedWebI18n)
                    $htmlOut = $WebUiHtmlTemplate.Replace('/*@@BOOT_JSON@@*/{}', $bootJson).Replace('/*@@I18N_JSON@@*/{}', $i18nJson)
                    $job.RespondText(200, 'text/html; charset=utf-8', $htmlOut, '')
                    continue
                }

                # 2. All /api/* routes require strict X-NetScan-Token header
                $hdrTok = ''
                if ($job.Headers.ContainsKey('X-NetScan-Token')) { $hdrTok = $job.Headers['X-NetScan-Token'] }
                if ($hdrTok -cne $token) {
                    $job.RespondText(403, 'application/json; charset=utf-8', '{"error":"Forbidden"}', '')
                    continue
                }
                $seenClient = $true; $lastBeat = Get-Date

                $sendJson = { param($obj, [int]$st = 200) $job.RespondText($st, 'application/json; charset=utf-8', ($obj | ConvertTo-Json -Compress -Depth 7), '') }
                $bodyObj  = $null
                if ($job.Body) { try { $bodyObj = $job.Body | ConvertFrom-Json -ErrorAction Stop } catch {} }

                switch ($job.Path) {
                    '/api/ping' {
                        & $sendJson @{ ok = $true }
                    }
                    '/api/shutdown' {
                        $stopRequested = $true
                        $sync.Cancel = $true
                        & $sendJson @{ ok = $true }
                    }
                    '/api/init' {
                        Load-Inventory
                        if ($App.Results.Count -gt 0) { Apply-InventoryToRows $App.Results }
                        $App.Adapters = @(Get-ActiveAdapters)
                        $settingsObj = @{
                            portPreset    = [int](Get-Setting 'PortPreset' 0)
                            customPorts   = [string](Get-Setting 'CustomPorts' '21,22,23,80,443,445,3306,3389,5900,8080,9100')
                            snmpCommunity = [string](Get-Setting 'SnmpCommunity' 'public')
                            doResolve     = [bool][int](Get-Setting 'DoResolve' 1)
                            doMdns        = [bool][int](Get-Setting 'DoMdns' 1)
                            doTls         = [bool][int](Get-Setting 'DoTls' 1)
                        }
                        $autoT = $pendingAutoTarget
                        $pendingAutoTarget = ''
                        & $sendJson @{
                            busy       = [bool]$App.Busy
                            autoTarget = $autoT
                            adapters   = @($App.Adapters)
                            rows       = @($App.Results | ForEach-Object { ConvertTo-WebRow $_ })
                            target     = [string]$App.LastNormKey
                            elapsed    = [string]$App.LastElapsed
                            settings   = $settingsObj
                            inventory  = $App.Inventory
                            diff       = @{ hasPrev = [bool]$App.DiffHasPrev; added = @($App.DiffAdded | Where-Object { $_ }); removed = @($App.DiffRemoved | Where-Object { $_ }) }
                        }
                    }
                    '/api/prefs' {
                        if ($bodyObj) {
                            if ($bodyObj.lang -and $Lang.ContainsKey([string]$bodyObj.lang)) {
                                $App.Lang = [string]$bodyObj.lang; Set-Setting 'Language' $App.Lang
                            }
                            if ($bodyObj.theme -in 'dark', 'light') {
                                [NetScanUI.Theme]::SetPalette($bodyObj.theme -eq 'light')
                                Set-Setting 'Theme' ([string]$bodyObj.theme)
                            }
                        }
                        & $sendJson @{ ok = $true }
                    }
                    '/api/settings' {
                        if ($bodyObj) {
                            Set-Setting 'PortPreset' ([math]::Max(0, [math]::Min(2, [int]$bodyObj.portPreset)))
                            Set-Setting 'CustomPorts' ([string]$bodyObj.customPorts).Trim()
                            $sc = ([string]$bodyObj.snmpCommunity).Trim(); if (-not $sc) { $sc = 'public' }
                            Set-Setting 'SnmpCommunity' $sc
                            Set-Setting 'DoResolve' ([int][bool]$bodyObj.doResolve)
                            Set-Setting 'DoMdns'    ([int][bool]$bodyObj.doMdns)
                            Set-Setting 'DoTls'     ([int][bool]$bodyObj.doTls)
                        }
                        & $sendJson @{ ok = $true }
                    }
                    '/api/scan/start' {
                        if ($App.Busy) { & $sendJson @{ ok = $false; error = 'Scan already running' }; break }
                        $rawT = if ($bodyObj -and $bodyObj.target) { [string]$bodyObj.target } else { '' }
                        $range = Get-IPRangeInfo $rawT
                        if (-not $range -or $range.Hosts.Count -eq 0) { & $sendJson @{ ok = $false; error = (T 'errTarget') }; break }

                        $profIdx = if ($null -ne $bodyObj.profile) { [int]$bodyObj.profile } else { 1 }
                        $pingTo = 250; $portTo = 180; $profName = 'Balanced'
                        if ($profIdx -eq 0) { $pingTo = 150; $portTo = 100; $profName = 'Fast' }
                        elseif ($profIdx -eq 2) { $pingTo = 500; $portTo = 350; $profName = 'Deep' }

                        $localMacs = @{}
                        foreach ($a in $App.Adapters) { if ($a.IP -and $a.MAC -ne 'N/A') { $localMacs[$a.IP] = $a.MAC } }
                        $bindIp = ''; $bestPref = -1
                        try {
                            $firstInt = ConvertTo-IPInt $range.Hosts[0]
                            foreach ($a in $App.Adapters) {
                                $pr = [int]$a.Prefix
                                $msk = if ($pr -eq 0) { [int64]0 } else { [int64]([Convert]::ToUInt32(('1' * $pr).PadRight(32, '0'), 2)) }
                                if ((($firstInt -band $msk) -eq ((ConvertTo-IPInt $a.IP) -band $msk)) -and $pr -gt $bestPref) { $bestPref = $pr; $bindIp = $a.IP }
                            }
                        } catch {}
                        if (-not $bindIp -and $App.Adapters.Count -gt 0) { $bindIp = $App.Adapters[0].IP }

                        $doPorts   = [bool]$bodyObj.doPorts
                        $doStealth = [bool]$bodyObj.doStealth
                        $doShares  = [bool]$bodyObj.doShares
                        $doResolve = [bool][int](Get-Setting 'DoResolve' 1)
                        $doMdns    = [bool][int](Get-Setting 'DoMdns' 1) -and $doStealth
                        $doTls     = [bool][int](Get-Setting 'DoTls' 1)
                        $snmpComm  = [string](Get-Setting 'SnmpCommunity' 'public'); if (-not $snmpComm) { $snmpComm = 'public' }

                        $App.LastTarget = $rawT; $App.LastNormKey = $range.Normalized; $App.Results = @()
                        $App.Busy = $true; $App.JobStart = Get-Date; $scanFinalized = $false
                        $sync.Percent = 0.0; $sync.Status = ''; $sync.Done = $false; $sync.Cancel = $false
                        $sync.Result = ''; $sync.Error = ''; $sync.Alive = 0; $sync.Scanned = 0; $sync.Total = $range.Hosts.Count; $sync.Rows = @()

                        & $addLog '------------------------------------------------------------'
                        & $addLog (T 'logScanStart' $range.Normalized $range.Hosts.Count $profName $doPorts $doResolve $doShares)
                        $prm = @{
                            Hosts=$range.Hosts; TcpPorts=(Get-ScanTcpPorts); PingTimeout=$pingTo; PortTimeout=$portTo
                            DoPorts=$doPorts; DoResolve=$doResolve; DoShares=$doShares; DoStealth=$doStealth
                            DoMdns=$doMdns; DoTls=$doTls; SnmpCommunity=$snmpComm; LocalBindIP=$bindIp
                            LocalMACs=$localMacs; OUITable=$OUITable
                        }
                        $rs = [runspacefactory]::CreateRunspace(); $rs.ApartmentState = 'MTA'; $rs.Open()
                        $ps = [powershell]::Create(); $ps.Runspace = $rs
                        [void]$ps.AddScript($WorkerScan).AddArgument($sync).AddArgument($prm)
                        $webWorker = @{ RS=$rs; PS=$ps; Handle=$ps.BeginInvoke() }
                        & $sendJson @{ ok = $true; total = $range.Hosts.Count; target = $range.Normalized }
                    }
                    '/api/scan/stop' {
                        $sync.Cancel = $true
                        & $sendJson @{ ok = $true }
                    }
                    '/api/status' {
                        $elapsedStr = ((Get-Date) - $App.JobStart).ToString('hh\:mm\:ss')
                        $resp = [ordered]@{
                            busy     = [bool]$App.Busy
                            percent  = [double]$sync.Percent
                            scanned  = [int]$sync.Scanned
                            total    = [int]$sync.Total
                            alive    = [int]$sync.Alive
                            phase    = if ($sync.Status -eq '__ARP__') { 'arp' } else { 'scan' }
                            target   = $App.LastNormKey
                            timeText = if ($App.Busy) { ('{0:N0}%  {1}' -f $sync.Percent, $elapsedStr) } else { "$($App.LastElapsed) s" }
                            result   = [string]$sync.Result
                            error    = [string]$sync.Error
                            elapsed  = $App.LastElapsed
                        }
                        if (-not $App.Busy) {
                            $resp.rows      = @($App.Results | ForEach-Object { ConvertTo-WebRow $_ })
                            $resp.diff      = @{ hasPrev = [bool]$App.DiffHasPrev; added = @($App.DiffAdded | Where-Object { $_ }); removed = @($App.DiffRemoved | Where-Object { $_ }) }
                            $resp.inventory = $App.Inventory
                        }
                        & $sendJson $resp
                    }
                    '/api/inventory' {
                        Load-Inventory
                        if ($bodyObj) {
                            $act = [string]$bodyObj.action
                            if ($act -eq 'save' -and $bodyObj.mac) {
                                $m = ([string]$bodyObj.mac).ToUpperInvariant()
                                $App.Inventory[$m] = @{ Alias=[string]$bodyObj.alias; Location=[string]$bodyObj.location; Note=[string]$bodyObj.note; Trusted=[bool]$bodyObj.trusted }
                                Save-Inventory
                            } elseif ($act -eq 'remove' -and $bodyObj.mac) {
                                $App.Inventory.Remove(([string]$bodyObj.mac).ToUpperInvariant()); Save-Inventory
                            } elseif ($act -eq 'removeMany' -and $bodyObj.macs) {
                                foreach ($rawM in @($bodyObj.macs)) {
                                    $m = ([string]$rawM).ToUpperInvariant()
                                    if ($m -and $App.Inventory.ContainsKey($m)) { $App.Inventory.Remove($m) }
                                }
                                Save-Inventory
                            } elseif ($act -eq 'trustAll') {
                                foreach ($r in @($App.Results)) {
                                    $m = ([string]$r.MACAddress).ToUpperInvariant()
                                    if (-not $m -or $m -eq 'N/A') { continue }
                                    if ($App.Inventory.ContainsKey($m)) { $App.Inventory[$m].Trusted = $true }
                                    else { $App.Inventory[$m] = @{ Alias=$(if ($r.Hostname -ne 'N/A') { $r.Hostname } else { $r.OSGuess }); Location=''; Note=''; Trusted=$true } }
                                }
                                Save-Inventory
                            }
                            Apply-InventoryToRows $App.Results
                            if ($act -ne 'list') { & $addLog (T 'invSaved' (Get-TrustedCount)) }
                        }
                        & $sendJson @{
                            ok           = $true
                            trustedCount = (Get-TrustedCount)
                            inventory    = $App.Inventory
                            rows         = @($App.Results | ForEach-Object { ConvertTo-WebRow $_ })
                        }
                    }
                    '/api/wol' {
                        $mac = if ($bodyObj) { [string]$bodyObj.mac } else { '' }
                        $bc  = if ($bodyObj) { [string]$bodyObj.bcast } else { '' }
                        $ok  = [NetScanUI.NetProbes]::SendWakeOnLan($mac, $bc)
                        if ($ok) { & $addLog (T 'wolSent' $mac) }
                        & $sendJson @{ ok = $ok }
                    }
                    '/api/launch' {
                        $ip = if ($bodyObj) { [string]$bodyObj.ip } else { '' }
                        $kd = if ($bodyObj) { [string]$bodyObj.kind } else { '' }
                        if ($ip -notmatch $script:IPv4Strict) { & $sendJson @{ ok = $false; error = 'Invalid IP' } 400; break }
                        try {
                            if ($kd -eq 'rdp') {
                                $rawPort = if ($bodyObj -and $null -ne $bodyObj.port) { ([string]$bodyObj.port).Trim() } else { '' }
                                $rdpPort = 3389
                                if ($rawPort) {
                                    if (-not [int]::TryParse($rawPort, [ref]$rdpPort) -or $rdpPort -lt 1 -or $rdpPort -gt 65535) {
                                        & $sendJson @{ ok = $false; error = (T 'rdpBadPort') } 400; break
                                    }
                                }
                                Start-ExternalApp "$env:SystemRoot\System32\mstsc.exe" "/v:${ip}:${rdpPort}"
                                & $addLog "RDP -> ${ip}:${rdpPort}"
                            }
                            elseif ($kd -eq 'ssh') { Start-ExternalApp 'cmd.exe' "/k ssh $ip"; & $addLog "SSH -> $ip" }
                            elseif ($kd -eq 'smb') { Start-ExternalApp 'explorer.exe' "\\$ip"; & $addLog "SMB -> \\$ip" }
                            & $sendJson @{ ok = $true }
                        } catch { & $sendJson @{ ok = $false; error = $_.Exception.Message } }
                    }
                    '/api/diag/start' {
                        $ip = if ($bodyObj) { [string]$bodyObj.ip } else { '' }
                        $md = if ($bodyObj) { [string]$bodyObj.mode } else { 'ping' }
                        if ($ip -notmatch $script:IPv4Strict) { & $sendJson @{ ok = $false } 400; break }
                        if ($md -eq 'trace') { $liveProc.Start("$env:windir\System32\tracert.exe", "-d -w 1000 $ip") }
                        else { $liveProc.Start("$env:windir\System32\ping.exe", "-t $ip") }
                        & $sendJson @{ ok = $true }
                    }
                    '/api/diag/poll' {
                        & $sendJson @{ running = [bool]$liveProc.IsRunning; chunk = $liveProc.Drain() }
                    }
                    '/api/diag/stop' {
                        $liveProc.Stop()
                        & $sendJson @{ ok = $true }
                    }
                    '/api/deep/start' {
                        $ip = if ($bodyObj) { [string]$bodyObj.ip } else { '' }
                        $p1 = if ($bodyObj) { [int]$bodyObj.p1 } else { 1 }
                        $p2 = if ($bodyObj) { [int]$bodyObj.p2 } else { 1024 }
                        if ($ip -notmatch $script:IPv4Strict -or $p1 -lt 1 -or $p2 -gt 65535 -or $p1 -gt $p2) { & $sendJson @{ ok = $false } 400; break }
                        $deepScan.Start($ip, $p1, $p2, 150, 128)
                        & $sendJson @{ ok = $true }
                    }
                    '/api/deep/poll' {
                        $open = @()
                        if ($deepScan.Done) {
                            foreach ($pt in @($deepScan.GetOpenPorts())) {
                                $nm = if ($svcNames.ContainsKey($pt)) { $svcNames[$pt] } else { 'Unknown' }
                                $open += @{ port = $pt; svc = $nm }
                            }
                        }
                        & $sendJson @{ done = [bool]$deepScan.Done; scanned = [int]$deepScan.Scanned; total = [int]$deepScan.Total; elapsed = $deepScan.ElapsedSeconds.ToString('F2'); open = $open }
                    }
                    '/api/deep/stop' {
                        $deepScan.Cancel()
                        & $sendJson @{ ok = $true }
                    }
                    '/api/log' {
                        $job.RespondText(200, 'text/plain; charset=utf-8', ($logHistory -join "`r`n"), '')
                    }
                    '/api/log/clear' {
                        $logHistory.Clear()
                        & $sendJson @{ ok = $true }
                    }
                    '/api/history/clear' {
                        $clrAll = [bool]($bodyObj -and $bodyObj.all)
                        try {
                            if ($clrAll) {
                                if (Test-Path -LiteralPath $HistoryDir) {
                                    Get-ChildItem -LiteralPath $HistoryDir -Filter 'last_*.csv' -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
                                }
                            } else {
                                $key = $App.LastNormKey
                                if (-not $key -and $bodyObj -and $bodyObj.target) {
                                    $ri = Get-IPRangeInfo ([string]$bodyObj.target).Trim()
                                    if ($ri) { $key = $ri.Normalized }
                                }
                                if ($key) {
                                    $f = Get-HistoryPath $key
                                    if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
                                }
                            }
                            $App.DiffHasPrev = $false; $App.DiffAdded = @(); $App.DiffRemoved = @()
                            foreach ($r in @($App.Results)) { $r | Add-Member -NotePropertyName IsNew -NotePropertyValue $false -Force }
                            & $addLog (T 'msgHistCleared')
                            & $sendJson @{
                                ok   = $true
                                rows = @($App.Results | ForEach-Object { ConvertTo-WebRow $_ })
                                diff = @{ hasPrev = $false; added = @(); removed = @() }
                            }
                        } catch {
                            & $sendJson @{ ok = $false; error = $_.Exception.Message } 500
                        }
                    }
                    '/api/export' {
                        $fmt = 'html'
                        if ($job.Query -match '(?:^|&)format=(html|csv|json|txt)') { $fmt = $Matches[1] }
                        $rows = @($App.Results)
                        $nowStr = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
                        & $addLog (T 'logExported' $fmt.ToUpperInvariant() "NetScan_Report.$fmt")
                        if ($fmt -eq 'html') {
                            $h = Build-HtmlReport $rows $App.LastNormKey $nowStr
                            $job.RespondText(200, 'text/html; charset=utf-8', $h, "Content-Disposition: attachment; filename=`"NetScan_Report.html`"`r`n")
                        } elseif ($fmt -eq 'csv') {
                            $i = 0
                            $csvObjs = @($rows | ForEach-Object {
                                $i++
                                [pscustomobject]@{
                                    No=$i; IPAddress=$_.IPAddress; Hostname=(Protect-Csv $_.Hostname); Alias=(Protect-Csv $_.Alias)
                                    MACAddress=$_.MACAddress; Vendor=(Protect-Csv $_.Vendor); OS=(Protect-Csv $_.OSGuess)
                                    TTL=$_.TTL; LatencyMs=$_.LatencyMs; OpenPorts=(Protect-Csv $(if ($_.OpenPorts.Count) { $_.OpenPorts -join ';' } else { 'None' }))
                                    Risk=$_.Risk; Toner=(Protect-Csv $_.TonerSummary); PageCount=$(if ($_.PageCount -ge 0) { $_.PageCount } else { '' }); Banner=(Protect-Csv $_.Banner)
                                }
                            })
                            $csvOut = [char]0xFEFF + (($csvObjs | ConvertTo-Csv -NoTypeInformation) -join "`r`n")
                            $job.RespondText(200, 'text/csv; charset=utf-8', $csvOut, "Content-Disposition: attachment; filename=`"NetScan_Report.csv`"`r`n")
                        } elseif ($fmt -eq 'json') {
                            $snap = [ordered]@{ Tool="$AppName $AppVerText"; Generated=$nowStr; Target=$App.LastNormKey; Total=$rows.Count; Hosts=@($rows | ForEach-Object { ConvertTo-WebRow $_ }) }
                            $job.RespondText(200, 'application/json; charset=utf-8', ($snap | ConvertTo-Json -Depth 7), "Content-Disposition: attachment; filename=`"NetScan_Report.json`"`r`n")
                        } else {
                            $i = 0
                            $tObjs = @($rows | ForEach-Object { $i++; [pscustomobject]@{ '#'= $i; IP=$_.IPAddress; Hostname=$_.Hostname; MAC=$_.MACAddress; Vendor=$_.Vendor; OS=$_.OSGuess; Ports=$(if ($_.OpenPorts.Count) { $_.OpenPorts -join ',' } else { 'None' }); Risk=$_.Risk; Toner=$_.TonerSummary; Banner=$_.Banner } })
                            $txtOut = "$AppName $AppVerText`r`nGenerated: $nowStr`r`nTarget: $($App.LastNormKey)`r`n" + ('='*100) + "`r`n" + (($tObjs | Format-Table -AutoSize | Out-String -Width 400).TrimEnd())
                            $job.RespondText(200, 'text/plain; charset=utf-8', $txtOut, "Content-Disposition: attachment; filename=`"NetScan_Report.txt`"`r`n")
                        }
                    }
                    default {
                        $job.RespondText(404, 'application/json; charset=utf-8', '{"error":"Not found"}', '')
                    }
                }
            } catch {
                try { $job.RespondText(500, 'application/json; charset=utf-8', (@{ error = $_.Exception.Message } | ConvertTo-Json -Compress), '') } catch {}
            }
        }
    } finally {
        $sync.Cancel = $true
        $liveProc.Dispose()
        $deepScan.Dispose()
        if ($webWorker) { try { $webWorker.PS.Dispose(); $webWorker.RS.Close(); $webWorker.RS.Dispose() } catch {} }
        $srv.Dispose()
    }
}
#endregion

#region ---------------------------------------------------------------- Start
if ($App.WebMode) {
    $Form.Dispose()
    Start-WebUiServer
    exit 0
}
Load-Inventory
Apply-Language
$segProfile.SelectedIndex = [math]::Max(0, [math]::Min(2, [int](Get-Setting 'Profile' 1)))
Update-ProfileHint
Refresh-Adapters
Write-Log (T 'logStart' $AppName $AppVersion ([Environment]::OSVersion.Version) $PSVersionTable.PSVersion)

[void]$Form.ShowDialog()
$Form.Dispose()
#endregion
