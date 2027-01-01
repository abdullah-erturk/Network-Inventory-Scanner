using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using NetScanUI;

namespace NetScanApp
{
    public class ScanParams
    {
        public List<string> Hosts = new List<string>();
        public int[] TcpPorts = new int[0];
        public int PingTimeout = 250;
        public int PortTimeout = 180;
        public bool DoPorts = true;
        public bool DoResolve = true;
        public bool DoShares = false;
        public bool DoStealth = true;
        public bool DoMdns = true;
        public bool DoTls = true;
        public string SnmpCommunity = "public";
        public string LocalBindIP = "";
        public Dictionary<string, string> LocalMACs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    }

    public class ScanJob
    {
        public volatile bool Done;
        public volatile bool Cancel;
        public string Status = "";
        public string Result = "";
        public string Error = "";
        public double Percent;
        public int Scanned;
        public int Total;
        public int Alive;
        public double Elapsed;
        public List<HostResult> Rows = new List<HostResult>();

        private CancellationTokenSource cts;

        public void Start(ScanParams prm)
        {
            Done = false; Cancel = false; Status = ""; Result = ""; Error = "";
            Percent = 0; Scanned = 0; Total = prm.Hosts.Count; Alive = 0; Elapsed = 0;
            Rows = new List<HostResult>();
            cts = new CancellationTokenSource();
            Task.Run(delegate { Run(prm); });
        }

        public void RequestCancel()
        {
            Cancel = true;
            try { if (cts != null) cts.Cancel(); } catch { }
        }

        private void Run(ScanParams prm)
        {
            Stopwatch sw = Stopwatch.StartNew();
            try
            {
                CancellationToken ct = cts.Token;

                // Parallel mDNS + SSDP bound to target adapter
                Task<Dictionary<string, string>> mdnsTask = null;
                Task<Dictionary<string, string>> ssdpTask = null;
                if (prm.DoMdns)
                {
                    string lip = prm.LocalBindIP ?? "";
                    mdnsTask = Task.Run(delegate { return NetProbes.DiscoverMdns(900, lip); });
                    ssdpTask = Task.Run(delegate { return NetProbes.DiscoverSsdp(900, lip); });
                }

                ConcurrentBag<HostResult> found = new ConcurrentBag<HostResult>();
                int scanned = 0;
                int alive = 0;
                int total = prm.Hosts.Count;

                using (SemaphoreSlim sem = new SemaphoreSlim(64, 64))
                {
                    List<Task> tasks = new List<Task>(total);
                    foreach (string ip in prm.Hosts)
                    {
                        if (Cancel || ct.IsCancellationRequested) break;
                        string curIp = ip;
                        tasks.Add(Task.Run(async delegate
                        {
                            try { await sem.WaitAsync(ct).ConfigureAwait(false); }
                            catch { return; }
                            try
                            {
                                if (Cancel || ct.IsCancellationRequested) return;
                                HostResult hr = ScanSingleHost(curIp, prm);
                                int sc = Interlocked.Increment(ref scanned);
                                Scanned = sc;
                                if (hr != null && hr.IsAlive)
                                {
                                    found.Add(hr);
                                    Alive = Interlocked.Increment(ref alive);
                                }
                                Percent = total > 0 ? Math.Min(96.0, (sc * 96.0) / total) : 96.0;
                            }
                            finally { sem.Release(); }
                        }));
                    }
                    try { Task.WaitAll(tasks.ToArray()); } catch { }
                }

                Dictionary<string, string> mdnsMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                Dictionary<string, string> ssdpMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                if (mdnsTask != null) { try { mdnsMap = mdnsTask.Result ?? mdnsMap; } catch { } }
                if (ssdpTask != null) { try { ssdpMap = ssdpTask.Result ?? ssdpMap; } catch { } }

                // Bulk MAC resolution via Win32 GetIpNetTable (no arp.exe subprocess)
                Status = "__ARP__";
                Percent = 97.0;
                Dictionary<string, string> arpMap = GetSystemArpTable();
                foreach (KeyValuePair<string, string> kv in prm.LocalMACs)
                    if (!arpMap.ContainsKey(kv.Key)) arpMap[kv.Key] = kv.Value;

                List<HostResult> list = found.ToList();
                foreach (HostResult h in list)
                {
                    if ((string.IsNullOrEmpty(h.MACAddress) || h.MACAddress == "N/A") && arpMap.ContainsKey(h.IPAddress))
                        h.MACAddress = arpMap[h.IPAddress];
                    if (string.IsNullOrEmpty(h.MACAddress) || h.MACAddress == "N/A")
                    {
                        string directMac = NetProbes.SendArp(h.IPAddress);
                        if (!string.IsNullOrEmpty(directMac)) h.MACAddress = directMac;
                    }
                    h.Vendor = OuiTable.Lookup(h.MACAddress);

                    List<string> disc = new List<string>();
                    if (h.PingBlocked) disc.Add("ARP/TCP"); else disc.Add("ICMP");
                    string md;
                    if (mdnsMap.TryGetValue(h.IPAddress, out md) && !string.IsNullOrEmpty(md))
                    {
                        disc.Add("mDNS");
                        if (h.Hostname == "N/A" || string.IsNullOrEmpty(h.Hostname)) h.Hostname = md;
                        else if (string.IsNullOrEmpty(h.Banner)) h.Banner = "mDNS:" + md;
                    }
                    string sd;
                    if (ssdpMap.TryGetValue(h.IPAddress, out sd) && !string.IsNullOrEmpty(sd))
                    {
                        disc.Add("SSDP");
                        if (string.IsNullOrEmpty(h.Banner)) h.Banner = "SSDP:" + sd;
                        else if (!h.Banner.Contains(sd)) h.Banner = h.Banner + " | " + sd;
                    }
                    if (h.IsPrinterMib) disc.Add("SNMP");
                    h.Discovery = string.Join(", ", disc);

                    ClassifyOs(h);
                }

                list.Sort(delegate(HostResult a, HostResult b) { return AppCtx.IPToLong(a.IPAddress).CompareTo(AppCtx.IPToLong(b.IPAddress)); });
                Rows = list;
                Percent = 100.0;
                Elapsed = sw.Elapsed.TotalSeconds;
                Result = Cancel ? "cancel" : "ok";
            }
            catch (Exception ex)
            {
                Elapsed = sw.Elapsed.TotalSeconds;
                Error = ex.Message;
                Result = "error";
            }
            finally
            {
                sw.Stop();
                Done = true;
            }
        }

        private HostResult ScanSingleHost(string ip, ScanParams prm)
        {
            HostResult res = new HostResult { IPAddress = ip };
            if (Cancel) return res;

            // 1. ICMP Ping
            try
            {
                using (Ping ping = new Ping())
                {
                    PingReply rep = ping.Send(ip, prm.PingTimeout);
                    if (rep != null && rep.Status == IPStatus.Success)
                    {
                        res.IsAlive = true;
                        res.LatencyMs = (int)rep.RoundtripTime;
                        res.TTL = rep.Options != null ? rep.Options.Ttl : 0;
                    }
                }
            }
            catch { }

            // 2. Stealth fallback (Layer-2 ARP + TCP probe)
            if (!res.IsAlive && prm.DoStealth && !Cancel)
            {
                string arpMac = NetProbes.SendArp(ip);
                if (!string.IsNullOrEmpty(arpMac))
                {
                    res.IsAlive = true;
                    res.PingBlocked = true;
                    res.MACAddress = arpMac;
                }
                else
                {
                    int[] probes = new int[] { 80, 443, 445, 135, 22, 3389 };
                    foreach (int pt in probes)
                    {
                        if (Cancel) break;
                        if (TcpProbe(ip, pt, Math.Min(prm.PortTimeout, 140)))
                        {
                            res.IsAlive = true;
                            res.PingBlocked = true;
                            break;
                        }
                    }
                }
            }

            if (!res.IsAlive || Cancel) return res;

            // 3. Reverse DNS
            if (prm.DoResolve && !Cancel)
            {
                try
                {
                    Task<IPHostEntry> dnsTask = Dns.GetHostEntryAsync(ip);
                    if (dnsTask.Wait(450) && dnsTask.Result != null && !string.IsNullOrEmpty(dnsTask.Result.HostName))
                    {
                        string hn = CleanText(dnsTask.Result.HostName);
                        if (!string.IsNullOrEmpty(hn) && hn != ip) res.Hostname = hn;
                    }
                }
                catch { }
            }

            // 4. Ports, Banners, SNMP Printer-MIB, TLS Certs
            List<string> banners = new List<string>();
            if (prm.DoPorts && !Cancel)
            {
                foreach (int port in prm.TcpPorts)
                {
                    if (Cancel) break;
                    if (TcpProbe(ip, port, prm.PortTimeout))
                    {
                        res.OpenPorts.Add(port.ToString());
                        if (port == 21 || port == 22 || port == 80 || port == 8080)
                        {
                            string b = GrabBanner(ip, port, Math.Max(prm.PortTimeout + 250, 450));
                            if (!string.IsNullOrEmpty(b)) banners.Add(port + ":" + b);
                        }
                    }
                }

                // SNMP UDP/161 + RFC 3805 Printer-MIB
                if (!Cancel)
                {
                    SnmpResult snmp = SnmpProbe.Probe(ip, Math.Max(prm.PortTimeout + 200, 450), prm.SnmpCommunity);
                    if (snmp != null && snmp.IsOpen)
                    {
                        res.UdpSnmp = true;
                        res.OpenPorts.Add("161/udp");
                        if (snmp.IsPrinterMib)
                        {
                            res.IsPrinterMib = true;
                            res.PageCount = snmp.PageCount;
                            res.Supplies = snmp.Supplies ?? new List<PrinterSupply>();
                            res.TonerSummary = snmp.Summary ?? "";
                            res.HasLowToner = snmp.HasLowToner;
                            if (!string.IsNullOrEmpty(res.TonerSummary))
                                banners.Add("Toner: " + res.TonerSummary);
                        }
                        if (!string.IsNullOrEmpty(snmp.SysDescr))
                        {
                            string sd = snmp.SysDescr.Length > 72 ? snmp.SysDescr.Substring(0, 72) + "..." : snmp.SysDescr;
                            banners.Add("161:" + sd);
                        }
                    }
                }

                // HTTPS TLS cert audit (443 or 8443)
                if (prm.DoTls && !Cancel)
                {
                    int tlsPort = res.OpenPorts.Contains("443") ? 443 : (res.OpenPorts.Contains("8443") ? 8443 : 0);
                    if (tlsPort > 0)
                    {
                        TlsCertInfo tc = NetProbes.InspectTlsCert(ip, tlsPort, 900);
                        if (tc != null && tc.Valid)
                        {
                            res.TlsCert = tc;
                            if (tc.IsExpired) banners.Add("[TLS EXPIRED]");
                            else if (tc.ExpiringSoon) banners.Add("[TLS " + tc.DaysLeft + "d]");
                        }
                    }
                }
            }

            // 5. Optional SMB C$ share check (OFF by default)
            if (prm.DoShares && res.OpenPorts.Contains("445") && !Cancel)
            {
                try
                {
                    if (Directory.Exists(@"\\" + ip + @"\C$"))
                    {
                        res.CShareOpen = true;
                        banners.Add("C$ OPEN (current account)");
                    }
                }
                catch { }
            }

            res.Banner = string.Join(" | ", banners);

            // 6. Risk scoring
            int score = 0;
            if (res.OpenPorts.Contains("23")) { score += 2; res.RiskReasons.Add("telnet"); }
            if (res.OpenPorts.Contains("21")) { score += 1; res.RiskReasons.Add("ftp"); }
            if (res.OpenPorts.Contains("3389")) { score += 1; res.RiskReasons.Add("rdp"); }
            if (res.OpenPorts.Contains("5900")) { score += 2; res.RiskReasons.Add("vnc"); }
            if (res.OpenPorts.Contains("6379")) { score += 2; res.RiskReasons.Add("redis"); }
            if (res.OpenPorts.Contains("1433") || res.OpenPorts.Contains("3306") || res.OpenPorts.Contains("5432"))
            {
                score += 1; res.RiskReasons.Add("db");
            }
            if (res.TlsCert != null && res.TlsCert.Valid && res.TlsCert.IsExpired) { score += 1; res.RiskReasons.Add("tlsexp"); }
            if (res.CShareOpen) { score += 3; res.RiskReasons.Add("smbc"); }
            res.RiskScore = score;
            res.Risk = score >= 3 ? "High" : (score >= 1 ? "Medium" : "Low");

            return res;
        }

        private static bool TcpProbe(string ip, int port, int timeoutMs)
        {
            TcpClient cli = new TcpClient();
            try
            {
                IAsyncResult ar = cli.BeginConnect(ip, port, null, null);
                if (ar.AsyncWaitHandle.WaitOne(timeoutMs, false))
                {
                    cli.EndConnect(ar);
                    return true;
                }
                return false;
            }
            catch { return false; }
            finally { try { cli.Close(); } catch { } }
        }

        private static string GrabBanner(string ip, int port, int timeoutMs)
        {
            TcpClient cli = new TcpClient();
            try
            {
                cli.ReceiveTimeout = timeoutMs;
                cli.SendTimeout = timeoutMs;
                IAsyncResult ar = cli.BeginConnect(ip, port, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(timeoutMs, false)) return "";
                cli.EndConnect(ar);
                NetworkStream ns = cli.GetStream();

                if (port == 80 || port == 8080)
                {
                    byte[] req = Encoding.ASCII.GetBytes("GET / HTTP/1.0\r\nHost: " + ip + "\r\nUser-Agent: NetScan\r\nConnection: close\r\n\r\n");
                    ns.Write(req, 0, req.Length);
                    byte[] buf = new byte[4096];
                    int total = 0;
                    Stopwatch sw = Stopwatch.StartNew();
                    while (total < buf.Length && sw.ElapsedMilliseconds < timeoutMs + 350)
                    {
                        int n = 0;
                        try { n = ns.Read(buf, total, buf.Length - total); } catch { break; }
                        if (n <= 0) break;
                        total += n;
                        string cur = Encoding.UTF8.GetString(buf, 0, total);
                        if (cur.IndexOf("</title>", StringComparison.OrdinalIgnoreCase) >= 0) break;
                    }
                    if (total == 0) return "";
                    string resp = Encoding.UTF8.GetString(buf, 0, total);
                    string srv = "";
                    Match ms = Regex.Match(resp, @"(?im)^Server:\s*([^\r\n]+)");
                    if (ms.Success) srv = CleanText(ms.Groups[1].Value);
                    string title = "";
                    Match mt = Regex.Match(resp, @"(?is)<title[^>]*>(.*?)</title>");
                    if (mt.Success) title = CleanText(WebUtility.HtmlDecode(mt.Groups[1].Value));
                    if (title.Length > 52) title = title.Substring(0, 52) + "...";
                    if (!string.IsNullOrEmpty(title) && !string.IsNullOrEmpty(srv)) return title + " (" + srv + ")";
                    if (!string.IsNullOrEmpty(title)) return title;
                    return srv;
                }
                else
                {
                    byte[] buf = new byte[256];
                    int n = ns.Read(buf, 0, buf.Length);
                    if (n <= 0) return "";
                    string line = CleanText(Encoding.ASCII.GetString(buf, 0, n).Split('\n')[0]);
                    return line.Length > 60 ? line.Substring(0, 60) + "..." : line;
                }
            }
            catch { return ""; }
            finally { try { cli.Close(); } catch { } }
        }

        private static string CleanText(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            StringBuilder sb = new StringBuilder(s.Length);
            bool prevSpace = false;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (char.IsControl(c) || c == '\t' || c == '\r' || c == '\n')
                {
                    if (!prevSpace && sb.Length > 0) { sb.Append(' '); prevSpace = true; }
                }
                else if (c == ' ')
                {
                    if (!prevSpace && sb.Length > 0) { sb.Append(' '); prevSpace = true; }
                }
                else
                {
                    sb.Append(c);
                    prevSpace = false;
                }
            }
            return sb.ToString().Trim();
        }

        private static void ClassifyOs(HostResult h)
        {
            string b = (h.Banner ?? "").ToLowerInvariant();
            string v = (h.Vendor ?? "").ToLowerInvariant();
            if (h.IsPrinterMib || h.OpenPorts.Contains("9100") || h.OpenPorts.Contains("515") || h.OpenPorts.Contains("631") ||
                b.Contains("printer") || b.Contains("laserjet") || b.Contains("officejet") || b.Contains("kyocera") || b.Contains("konica") || b.Contains("xerox"))
            {
                h.OSGuess = "Printer";
                return;
            }
            if (v.Contains("synology") || v.Contains("qnap") || b.Contains("synology") || b.Contains("qnap") || b.Contains("truenas"))
            {
                h.OSGuess = "NAS / Linux";
                return;
            }
            if (v.Contains("raspberry")) { h.OSGuess = "Linux (Raspberry Pi)"; return; }
            if (v.Contains("apple")) { h.OSGuess = "Apple (macOS / iOS)"; return; }
            if (b.Contains("router") || b.Contains("mikrotik") || b.Contains("openwrt") || b.Contains("ubiquiti") || b.Contains("fortigate") || h.IPAddress.EndsWith(".1"))
            {
                if (h.OpenPorts.Contains("80") || h.OpenPorts.Contains("443") || h.OpenPorts.Contains("161/udp") || h.OpenPorts.Contains("22"))
                {
                    h.OSGuess = "Router / Gateway";
                    return;
                }
            }
            if (b.Contains("switch") || v.Contains("cisco") || v.Contains("juniper") || v.Contains("aruba") || v.Contains("mikrotik") || v.Contains("ubiquiti"))
            {
                h.OSGuess = "Network Device";
                return;
            }
            if (h.OpenPorts.Contains("3389") || h.OpenPorts.Contains("135") || (h.OpenPorts.Contains("445") && h.TTL > 64 && h.TTL <= 128))
            {
                h.OSGuess = "Windows";
                return;
            }
            if (h.TTL > 64 && h.TTL <= 128) { h.OSGuess = "Windows"; return; }
            if (h.TTL > 128) { h.OSGuess = "Network Device"; return; }
            if (h.OpenPorts.Contains("22")) { h.OSGuess = "Linux / Unix (SSH)"; return; }
            if (h.TTL > 0 && h.TTL <= 64) { h.OSGuess = "Linux / Unix / IoT"; return; }
            h.OSGuess = "Unknown";
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_IPNETROW
        {
            public int dwIndex;
            public int dwPhysAddrLen;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)]
            public byte[] bPhysAddr;
            public uint dwAddr;
            public int dwType;
        }

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern int GetIpNetTable(IntPtr pIpNetTable, ref int pdwSize, bool bOrder);

        private static Dictionary<string, string> GetSystemArpTable()
        {
            Dictionary<string, string> map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            int bytes = 0;
            GetIpNetTable(IntPtr.Zero, ref bytes, false);
            if (bytes <= 0) return map;
            IntPtr buf = Marshal.AllocHGlobal(bytes);
            try
            {
                if (GetIpNetTable(buf, ref bytes, false) == 0)
                {
                    int entries = Marshal.ReadInt32(buf);
                    IntPtr rowPtr = new IntPtr(buf.ToInt64() + 4);
                    int rowSize = Marshal.SizeOf(typeof(MIB_IPNETROW));
                    for (int i = 0; i < entries; i++)
                    {
                        MIB_IPNETROW row = (MIB_IPNETROW)Marshal.PtrToStructure(rowPtr, typeof(MIB_IPNETROW));
                        rowPtr = new IntPtr(rowPtr.ToInt64() + rowSize);
                        if (row.dwPhysAddrLen == 6 && row.dwType != 2 && row.bPhysAddr != null)
                        {
                            bool allZero = true, allFf = true;
                            for (int k = 0; k < 6; k++)
                            {
                                if (row.bPhysAddr[k] != 0) allZero = false;
                                if (row.bPhysAddr[k] != 0xFF) allFf = false;
                            }
                            if (allZero || allFf) continue;
                            string ip = new IPAddress(row.dwAddr).ToString();
                            string mac = string.Format("{0:X2}:{1:X2}:{2:X2}:{3:X2}:{4:X2}:{5:X2}",
                                row.bPhysAddr[0], row.bPhysAddr[1], row.bPhysAddr[2], row.bPhysAddr[3], row.bPhysAddr[4], row.bPhysAddr[5]);
                            map[ip] = mac;
                        }
                    }
                }
            }
            catch { }
            finally { Marshal.FreeHGlobal(buf); }
            return map;
        }
    }
}
