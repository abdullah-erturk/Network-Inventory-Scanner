# Privacy Policy — NetScan (Network Inventory Scanner)

**Last updated:** 2026  
**Developer:** Abdullah ERTÜRK  
**Website:** https://erturk-dev.netlify.app/  
**Project / Support:** https://github.com/abdullah-erturk/Network-Inventory-Scanner/issues

---

## English

**NetScan - Network Inventory Scanner** is a local network discovery, inventory, printer supply monitoring, and security auditing utility for Windows. Your privacy is fully respected:

- **No Personal Data Collection:** NetScan does **not** collect, store, sell, share, or transmit any personal information, usage analytics, crash reports, or telemetry to the developer or any third party.
- **Local Network Operations Only:** All network scanning (ICMP ping, ARP, TCP/UDP port scanning, SNMP printer toner/counter queries, TLS certificate inspection, mDNS/SSDP discovery, and Wake-on-LAN) operates strictly on the IP addresses or subnets explicitly selected by the user.
- **Local Data Storage:** Scan history, device inventory labels/notes, settings, and exported reports (HTML, CSV, JSON) are stored exclusively on your local computer under `%LOCALAPPDATA%\NetScan` or the folder you choose when exporting.
- **Built-in Web UI:** When launched by the user, the optional local Web UI server binds strictly to the loopback address (`127.0.0.1`) on a random local port and requires a per-session authentication token. It is never exposed to external networks.
- **No External Connections:** NetScan does not connect to external servers in the background. External links (such as the developer's website or optional support page) are opened only when explicitly clicked by the user.
- **Permissions (`privateNetworkClientServer`, `internetClient`, `runFullTrust`):** Required solely so Windows allows the app to scan devices on your local network, query SNMP/TLS/HTTP banners, and launch standard local Windows tools (`mstsc.exe`, `ssh`, `explorer.exe`) upon your request.

If you have any questions about this Privacy Policy, you can reach the developer via [erturk-dev.netlify.app](https://erturk-dev.netlify.app/) or open an issue on [GitHub](https://github.com/abdullah-erturk/Network-Inventory-Scanner/issues).

---

## Türkçe (Gizlilik Politikası)

**NetScan - Network Inventory Scanner**, Windows için yerel ağ keşif, envanter, yazıcı toner takibi ve güvenlik denetimi aracıdır. Gizliliğinize tam saygı gösterilir:

- **Kişisel Veri Toplanmaz:** NetScan; geliştiriciye veya herhangi bir üçüncü tarafa hiçbir kişisel veri, kullanım istatistiği, telemetri veya hata raporu **toplamaz, saklamaz ve göndermez**.
- **Yalnızca Yerel Ağ İşlemleri:** Tüm ağ taramaları (ICMP ping, ARP, TCP/UDP port tarama, SNMP yazıcı toner/sayaç sorguları, TLS sertifika kontrolü, mDNS/SSDP keşfi ve Wake-on-LAN) yalnızca kullanıcının açıkça seçtiği IP adresleri ve alt ağlar üzerinde çalışır.
- **Yerel Veri Saklama:** Tarama geçmişi, cihaz envanter etiketleri/notları, ayarlar ve dışa aktarılan raporlar (HTML, CSV, JSON) yalnızca kendi bilgisayarınızda (`%LOCALAPPDATA%\NetScan` veya dışa aktarma için seçtiğiniz klasörde) saklanır.
- **Yerleşik Web Arayüzü:** Kullanıcı tarafından başlatıldığında isteğe bağlı yerel Web UI sunucusu yalnızca yerel geri dönüş adresine (`127.0.0.1`) ve rastgele bir porta bağlanır; oturuma özel belirteç (token) ile korunur ve dış ağa açılmaz.
- **Arka Plan Dış Bağlantısı Yoktur:** NetScan arka planda hiçbir dış sunucuya bağlanmaz. Geliştirici web sitesi gibi bağlantılar yalnızca kullanıcı tıkladığında açılır.
- **İzinler (`privateNetworkClientServer`, `internetClient`, `runFullTrust`):** Yalnızca yerel ağdaki cihazları taramak, SNMP/TLS/HTTP bilgilerini okumak ve kullanıcının isteğiyle yerel Windows araçlarını (`mstsc.exe`, `ssh`, `explorer.exe`) başlatmak için gereklidir.

Bu gizlilik politikasıyla ilgili sorularınız için [erturk-dev.netlify.app](https://erturk-dev.netlify.app/) üzerinden veya [GitHub](https://github.com/abdullah-erturk/Network-Inventory-Scanner/issues) sayfasından iletişime geçebilirsiniz.
