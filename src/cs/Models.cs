using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using Microsoft.Win32;
using NetScanUI;

namespace NetScanApp
{
    public class AdapterInfo
    {
        public string Alias = "";
        public string Name = "";
        public string IP = "";
        public int Prefix = 24;
        public string CIDR = "";
        public string MAC = "N/A";
        public string Display = "";
        public int SortOrder = 1;
    }

    public class RangeInfo
    {
        public List<string> Hosts = new List<string>();
        public long Total;
        public bool Truncated;
        public string Normalized = "";
    }

    public class InventoryEntry
    {
        public string Alias = "";
        public string Location = "";
        public string Note = "";
        public bool Trusted = true;
    }

    public class HostResult
    {
        public string IPAddress = "";
        public bool IsAlive;
        public bool PingBlocked;
        public int TTL;
        public int LatencyMs;
        public string MACAddress = "N/A";
        public string Hostname = "N/A";
        public string Alias = "";
        public string Location = "";
        public string Note = "";
        public bool Trusted;
        public bool IsUnknown;
        public string OSGuess = "Unknown";
        public string Vendor = "Unknown";
        public List<string> OpenPorts = new List<string>();
        public bool UdpSnmp;
        public bool IsPrinterMib;
        public long PageCount = -1;
        public List<PrinterSupply> Supplies = new List<PrinterSupply>();
        public string TonerSummary = "";
        public bool HasLowToner;
        public TlsCertInfo TlsCert;
        public string Discovery = "";
        public string Banner = "";
        public string Risk = "Low";
        public int RiskScore;
        public List<string> RiskReasons = new List<string>();
        public bool CShareOpen;
        public bool IsNew;
    }

    public class SnapshotHost
    {
        public string IP = "";
        public string Host = "";
        public string MAC = "";
        public string OS = "";
        public string Ports = "";
        public string Risk = "";
        public string Toner = "";
    }

    internal static class AppCtx
    {
        public const string AppName = "NetScan";
        public const string AppVersion = "3.0";
        public const string AppVerText = "v3";
        public const string RegPath = @"Software\abdullah-erturk\NetScan";
        public const int MaxHosts = 4094;

        public static readonly Regex IPv4Strict = new Regex(
            @"^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$",
            RegexOptions.Compiled);

        public static readonly string DataDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetScan");
        public static readonly string HistoryDir = Path.Combine(DataDir, "history");
        public static readonly string InventoryFile = Path.Combine(DataDir, "inventory.json");
        public static readonly string HandoffFile = Path.Combine(DataDir, "handoff.json");

        public static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 32 * 1024 * 1024 };

        public static readonly Dictionary<string, Dictionary<string, string>> Lang =
            new Dictionary<string, Dictionary<string, string>>(StringComparer.OrdinalIgnoreCase);
        public static readonly Dictionary<string, Dictionary<string, string>> WebLang =
            new Dictionary<string, Dictionary<string, string>>(StringComparer.OrdinalIgnoreCase);
        public static string WebUiHtmlTemplate = "";

        public static string CurrentLang = "en";
        public static bool Busy;
        public static bool WatchOn;
        public static int WatchMin = 5;
        public static bool WatchSound = true;
        public static DateTime WatchNext = DateTime.Now;
        public static bool WebMode;
        public static string AutoTarget = "";

        public static List<AdapterInfo> Adapters = new List<AdapterInfo>();
        public static List<HostResult> Results = new List<HostResult>();
        public static Dictionary<string, InventoryEntry> Inventory =
            new Dictionary<string, InventoryEntry>(StringComparer.OrdinalIgnoreCase);

        public static string LastTarget = "";
        public static string LastNormKey = "";
        public static string LastElapsed = "0.00";
        public static string LastState = "ready";
        public static bool DiffHasPrev;
        public static List<string> DiffAdded = new List<string>();
        public static List<string> DiffRemoved = new List<string>();

        public static readonly ConcurrentQueue<string> LogQueue = new ConcurrentQueue<string>();

        public static void InitResources()
        {
            Assembly asm = Assembly.GetExecutingAssembly();
            foreach (string res in asm.GetManifestResourceNames())
            {
                if (res.StartsWith("lang.", StringComparison.OrdinalIgnoreCase) && res.EndsWith(".ini", StringComparison.OrdinalIgnoreCase))
                {
                    string code = res.Substring(5, res.Length - 9).ToLowerInvariant();
                    using (Stream s = asm.GetManifestResourceStream(res))
                    using (StreamReader sr = new StreamReader(s, Encoding.UTF8))
                        Lang[code] = ParseIni(sr.ReadToEnd());
                }
                else if (res.StartsWith("web_lang.", StringComparison.OrdinalIgnoreCase) && res.EndsWith(".ini", StringComparison.OrdinalIgnoreCase))
                {
                    string code = res.Substring(9, res.Length - 13).ToLowerInvariant();
                    using (Stream s = asm.GetManifestResourceStream(res))
                    using (StreamReader sr = new StreamReader(s, Encoding.UTF8))
                        WebLang[code] = ParseIni(sr.ReadToEnd());
                }
                else if (res.Equals("web_ui.html", StringComparison.OrdinalIgnoreCase))
                {
                    using (Stream s = asm.GetManifestResourceStream(res))
                    using (StreamReader sr = new StreamReader(s, Encoding.UTF8))
                        WebUiHtmlTemplate = sr.ReadToEnd();
                }
            }

            string saved = GetSetting("Language", "");
            if (!string.IsNullOrEmpty(saved) && Lang.ContainsKey(saved)) CurrentLang = saved.ToLowerInvariant();
            else
            {
                string ui = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName.ToLowerInvariant();
                CurrentLang = Lang.ContainsKey(ui) ? ui : "en";
            }
        }

        public static Dictionary<string, string> ParseIni(string text)
        {
            Dictionary<string, string> map = new Dictionary<string, string>(StringComparer.Ordinal);
            string[] lines = text.Replace("\r\n", "\n").Replace("\r", "\n").Split('\n');
            int n = 0;
            while (n < lines.Length)
            {
                string l = lines[n++].Trim();
                if (l.Length == 0 || l.StartsWith(";") || l.StartsWith("#")) continue;
                int eq = l.IndexOf('=');
                if (eq < 1) continue;
                string key = l.Substring(0, eq).Trim();
                string val = l.Substring(eq + 1).Trim();
                if (val == "<<<")
                {
                    StringBuilder sb = new StringBuilder();
                    while (n < lines.Length)
                    {
                        string ml = lines[n++];
                        if (ml.Trim() == ">>>") break;
                        if (sb.Length > 0) sb.Append("\n");
                        sb.Append(ml.TrimEnd());
                    }
                    map[key] = sb.ToString();
                    continue;
                }
                if (val.Length >= 2 && val.StartsWith("\"") && val.EndsWith("\""))
                    val = val.Substring(1, val.Length - 2);
                map[key] = val.Replace("\\n", "\n");
            }
            return map;
        }

        public static string T(string key, params object[] args)
        {
            string val = null;
            Dictionary<string, string> d;
            if (Lang.TryGetValue(CurrentLang, out d) && d.TryGetValue(key, out val)) { }
            else if (Lang.TryGetValue("en", out d) && d.TryGetValue(key, out val)) { }
            else val = key;
            if (args == null || args.Length == 0) return val;
            try { return string.Format(CultureInfo.CurrentCulture, val, args); }
            catch { return val; }
        }

        public static string WT(string langCode, string key, params object[] args)
        {
            string val = null;
            Dictionary<string, string> d;
            if (!string.IsNullOrEmpty(langCode) && WebLang.TryGetValue(langCode, out d) && d.TryGetValue(key, out val)) { }
            else if (WebLang.TryGetValue("en", out d) && d.TryGetValue(key, out val)) { }
            else val = key;
            if (args == null || args.Length == 0) return val;
            try { return string.Format(CultureInfo.CurrentCulture, val, args); }
            catch { return val; }
        }

        public static string GetSetting(string name, string defVal)
        {
            try
            {
                using (RegistryKey rk = Registry.CurrentUser.OpenSubKey(RegPath))
                {
                    if (rk == null) return defVal;
                    object o = rk.GetValue(name);
                    return o == null ? defVal : Convert.ToString(o, CultureInfo.InvariantCulture);
                }
            }
            catch { return defVal; }
        }

        public static int GetSettingInt(string name, int defVal)
        {
            int v;
            return int.TryParse(GetSetting(name, defVal.ToString(CultureInfo.InvariantCulture)), NumberStyles.Integer, CultureInfo.InvariantCulture, out v) ? v : defVal;
        }

        public static void SetSetting(string name, object val)
        {
            try
            {
                using (RegistryKey rk = Registry.CurrentUser.CreateSubKey(RegPath))
                {
                    if (rk != null) rk.SetValue(name, val ?? "");
                }
            }
            catch { }
        }

        public static void EnqueueLog(string msg)
        {
            LogQueue.Enqueue(string.Format("[{0:HH:mm:ss}] {1}", DateTime.Now, msg));
        }

        public static int[] GetScanTcpPorts()
        {
            int preset = GetSettingInt("PortPreset", 0);
            if (preset == 1)
                return new int[] { 21, 22, 23, 80, 135, 139, 443, 445, 515, 631, 1433, 1883, 3306, 3389, 5432, 5900, 5985, 6379, 8080, 8443, 9100 };
            if (preset == 2)
            {
                string raw = GetSetting("CustomPorts", "21,22,23,80,443,445,3306,3389,5900,8080,9100");
                List<int> list = new List<int>();
                foreach (string tok in Regex.Split(raw ?? "", @"[\s,;]+"))
                {
                    int p;
                    if (int.TryParse(tok.Trim(), out p) && p >= 1 && p <= 65535 && !list.Contains(p))
                        list.Add(p);
                }
                if (list.Count > 0) { list.Sort(); return list.ToArray(); }
            }
            return new int[] { 21, 22, 23, 80, 135, 139, 443, 445, 515, 631, 3389, 8080, 9100 };
        }

        public static long IPToLong(string ipStr)
        {
            IPAddress ip;
            if (!IPAddress.TryParse(ipStr, out ip)) return 0;
            byte[] b = ip.GetAddressBytes();
            if (b.Length != 4) return 0;
            return ((long)b[0] << 24) | ((long)b[1] << 16) | ((long)b[2] << 8) | b[3];
        }

        public static string LongToIP(long v)
        {
            return string.Format("{0}.{1}.{2}.{3}", (v >> 24) & 255, (v >> 16) & 255, (v >> 8) & 255, v & 255);
        }

        public static RangeInfo GetIPRangeInfo(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return null;
            string s = raw.Trim();

            // 1. CIDR
            Match m = Regex.Match(s, @"^([^/\s]+)/(\d{1,2})$");
            if (m.Success)
            {
                string baseIp = m.Groups[1].Value;
                int prefix = int.Parse(m.Groups[2].Value, CultureInfo.InvariantCulture);
                if (!IPv4Strict.IsMatch(baseIp) || prefix < 0 || prefix > 32) return null;
                long ipInt = IPToLong(baseIp);
                if (prefix == 32)
                    return new RangeInfo { Hosts = new List<string> { baseIp }, Total = 1, Truncated = false, Normalized = baseIp + "/32" };
                uint mask = prefix == 0 ? 0u : (0xFFFFFFFFu << (32 - prefix));
                long netInt = ipInt & mask;
                long bcInt = netInt | (~mask & 0xFFFFFFFFu);
                long first = prefix == 31 ? netInt : netInt + 1;
                long last = prefix == 31 ? bcInt : bcInt - 1;
                long total = Math.Max(0, last - first + 1);
                bool trunc = total > MaxHosts;
                long count = Math.Min(total, MaxHosts);
                List<string> hosts = new List<string>((int)count);
                for (long x = 0; x < count; x++) hosts.Add(LongToIP(first + x));
                return new RangeInfo { Hosts = hosts, Total = total, Truncated = trunc, Normalized = LongToIP(netInt) + "/" + prefix };
            }

            // 2. Short range A.B.C.start-end
            m = Regex.Match(s, @"^(\d{1,3}\.\d{1,3}\.\d{1,3})\.(\d{1,3})\s*-\s*(\d{1,3})$");
            if (m.Success)
            {
                string p3 = m.Groups[1].Value;
                int a = int.Parse(m.Groups[2].Value, CultureInfo.InvariantCulture);
                int b = int.Parse(m.Groups[3].Value, CultureInfo.InvariantCulture);
                string ip1 = p3 + "." + a, ip2 = p3 + "." + b;
                if (!IPv4Strict.IsMatch(ip1) || !IPv4Strict.IsMatch(ip2) || a > b) return null;
                List<string> hosts = new List<string>();
                for (int x = a; x <= b; x++) hosts.Add(p3 + "." + x);
                return new RangeInfo { Hosts = hosts, Total = hosts.Count, Truncated = false, Normalized = ip1 + "-" + ip2 };
            }

            // 3. Full IP1-IP2
            m = Regex.Match(s, @"^([^\s-]+)\s*-\s*([^\s-]+)$");
            if (m.Success)
            {
                string ip1 = m.Groups[1].Value, ip2 = m.Groups[2].Value;
                if (!IPv4Strict.IsMatch(ip1) || !IPv4Strict.IsMatch(ip2)) return null;
                long st = IPToLong(ip1), en = IPToLong(ip2);
                if (st > en) return null;
                long total = en - st + 1;
                bool trunc = total > MaxHosts;
                long count = Math.Min(total, MaxHosts);
                List<string> hosts = new List<string>((int)count);
                for (long x = 0; x < count; x++) hosts.Add(LongToIP(st + x));
                return new RangeInfo { Hosts = hosts, Total = total, Truncated = trunc, Normalized = ip1 + "-" + ip2 };
            }

            // 4. Single IPv4
            if (IPv4Strict.IsMatch(s))
                return new RangeInfo { Hosts = new List<string> { s }, Total = 1, Truncated = false, Normalized = s };

            return null;
        }

        public static List<AdapterInfo> GetActiveAdapters()
        {
            List<AdapterInfo> list = new List<AdapterInfo>();
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback || ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                    IPInterfaceProperties props = ni.GetIPProperties();
                    byte[] pb = ni.GetPhysicalAddress() != null ? ni.GetPhysicalAddress().GetAddressBytes() : null;
                    string mac = (pb != null && pb.Length == 6) ? string.Join(":", pb.Select(b => b.ToString("X2"))) : "N/A";

                    foreach (UnicastIPAddressInformation ua in props.UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        string ip = ua.Address.ToString();
                        if (ip.StartsWith("127.") || ip.StartsWith("169.254.")) continue;
                        int pref = ua.PrefixLength;
                        if (pref < 1 || pref > 32) pref = 24;
                        uint mask = 0xFFFFFFFFu << (32 - pref);
                        string net = LongToIP(IPToLong(ip) & mask);
                        string cidr = net + "/" + pref;
                        string desc = (ni.Name + " " + ni.Description).ToLowerInvariant();
                        bool isVirt = desc.Contains("vethernet") || desc.Contains("vmware") || desc.Contains("virtualbox") ||
                                      desc.Contains("wsl") || desc.Contains("hyper-v") || desc.Contains("loopback") || desc.Contains("vpn") || desc.Contains("tailscale");
                        list.Add(new AdapterInfo
                        {
                            Alias = ni.Name,
                            Name = ni.Name,
                            IP = ip,
                            Prefix = pref,
                            CIDR = cidr,
                            MAC = mac,
                            Display = ni.Name + "  ·  " + ip + "/" + pref,
                            SortOrder = isVirt ? 2 : 1
                        });
                    }
                }
            }
            catch { }
            list.Sort(delegate(AdapterInfo a, AdapterInfo b)
            {
                int c = a.SortOrder.CompareTo(b.SortOrder);
                return c != 0 ? c : string.Compare(a.Alias, b.Alias, StringComparison.OrdinalIgnoreCase);
            });
            return list;
        }

        public static string GetHistoryPath(string normKey)
        {
            string safe = Regex.Replace(normKey ?? "", @"[^A-Za-z0-9._-]", "_");
            if (string.IsNullOrEmpty(safe)) safe = "default";
            return Path.Combine(HistoryDir, "last_" + safe + ".csv");
        }

        public static string ProtectCsv(string v)
        {
            if (string.IsNullOrEmpty(v)) return "";
            char c = v[0];
            if (c == '=' || c == '+' || c == '-' || c == '@' || c == '\t' || c == '\r')
                return "'" + v;
            return v;
        }

        public static string CsvEscape(string v)
        {
            if (v == null) return "\"\"";
            return "\"" + v.Replace("\"", "\"\"") + "\"";
        }

        public static void LoadInventory()
        {
            Dictionary<string, InventoryEntry> map = new Dictionary<string, InventoryEntry>(StringComparer.OrdinalIgnoreCase);
            if (File.Exists(InventoryFile))
            {
                try
                {
                    string raw = File.ReadAllText(InventoryFile, Encoding.UTF8);
                    Dictionary<string, object> obj = Json.Deserialize<Dictionary<string, object>>(raw);
                    if (obj != null)
                    {
                        foreach (KeyValuePair<string, object> kv in obj)
                        {
                            Dictionary<string, object> e = kv.Value as Dictionary<string, object>;
                            if (e == null) continue;
                            string m = kv.Key.ToUpperInvariant();
                            map[m] = new InventoryEntry
                            {
                                Alias = e.ContainsKey("Alias") && e["Alias"] != null ? Convert.ToString(e["Alias"]) : "",
                                Location = e.ContainsKey("Location") && e["Location"] != null ? Convert.ToString(e["Location"]) : "",
                                Note = e.ContainsKey("Note") && e["Note"] != null ? Convert.ToString(e["Note"]) : "",
                                Trusted = e.ContainsKey("Trusted") && e["Trusted"] != null && Convert.ToBoolean(e["Trusted"])
                            };
                        }
                    }
                }
                catch
                {
                    string bak = InventoryFile + ".bad";
                    try { File.Copy(InventoryFile, bak, true); } catch { }
                    EnqueueLog(T("logInvCorrupt", bak));
                }
            }
            Inventory = map;
        }

        public static void SaveInventory()
        {
            try
            {
                if (!Directory.Exists(DataDir)) Directory.CreateDirectory(DataDir);
                Dictionary<string, object> outObj = new Dictionary<string, object>();
                foreach (string k in Inventory.Keys.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
                {
                    InventoryEntry e = Inventory[k];
                    outObj[k.ToUpperInvariant()] = new Dictionary<string, object>
                    {
                        { "Alias", e.Alias ?? "" },
                        { "Location", e.Location ?? "" },
                        { "Note", e.Note ?? "" },
                        { "Trusted", e.Trusted }
                    };
                }
                File.WriteAllText(InventoryFile, Json.Serialize(outObj), new UTF8Encoding(false));
            }
            catch { }
        }

        public static int GetTrustedCount()
        {
            int n = 0;
            foreach (InventoryEntry e in Inventory.Values) if (e.Trusted) n++;
            return n;
        }

        public static void ApplyInventoryToRows(List<HostResult> rows)
        {
            if (rows == null) return;
            bool hasTrusted = GetTrustedCount() > 0;
            foreach (HostResult r in rows)
            {
                string mac = (r.MACAddress ?? "").ToUpperInvariant();
                InventoryEntry e;
                if (!string.IsNullOrEmpty(mac) && mac != "N/A" && Inventory.TryGetValue(mac, out e))
                {
                    r.Alias = e.Alias ?? "";
                    r.Location = e.Location ?? "";
                    r.Note = e.Note ?? "";
                    r.Trusted = e.Trusted;
                    r.IsUnknown = hasTrusted && !e.Trusted;
                }
                else
                {
                    r.Alias = "";
                    r.Location = "";
                    r.Note = "";
                    r.Trusted = false;
                    r.IsUnknown = hasTrusted && !string.IsNullOrEmpty(mac) && mac != "N/A";
                }
            }
        }

        public static string GetRiskLabel(string risk)
        {
            if (risk == "High") return T("riskHigh");
            if (risk == "Medium") return T("riskMed");
            return T("riskLow");
        }

        public static void StartExternalApp(string fileName, string arguments)
        {
            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = fileName;
            psi.Arguments = arguments ?? "";
            psi.UseShellExecute = true;
            psi.WindowStyle = ProcessWindowStyle.Normal;
            Process.Start(psi);
        }

        public static string SafeJsJson(object obj)
        {
            return Json.Serialize(obj).Replace("</", "<\\/");
        }

        public static Dictionary<string, object> ToWebRow(HostResult r)
        {
            List<object> sups = new List<object>();
            if (r.Supplies != null)
            {
                foreach (PrinterSupply sp in r.Supplies)
                {
                    sups.Add(new Dictionary<string, object>
                    {
                        { "Name", sp.Name ?? "" },
                        { "ColorKey", sp.ColorKey ?? "other" },
                        { "Percent", sp.Percent },
                        { "SupplyType", sp.SupplyType }
                    });
                }
            }
            Dictionary<string, object> tls = null;
            if (r.TlsCert != null && r.TlsCert.Valid)
            {
                tls = new Dictionary<string, object>
                {
                    { "Valid", true },
                    { "Subject", r.TlsCert.Subject ?? "" },
                    { "Issuer", r.TlsCert.Issuer ?? "" },
                    { "ExpiryDate", r.TlsCert.ExpiryDate ?? "" },
                    { "DaysLeft", r.TlsCert.DaysLeft },
                    { "IsExpired", r.TlsCert.IsExpired },
                    { "ExpiringSoon", r.TlsCert.ExpiringSoon }
                };
            }
            return new Dictionary<string, object>
            {
                { "IPAddress", r.IPAddress ?? "" },
                { "Hostname", r.Hostname ?? "N/A" },
                { "Alias", r.Alias ?? "" },
                { "Location", r.Location ?? "" },
                { "Note", r.Note ?? "" },
                { "Trusted", r.Trusted },
                { "IsUnknown", r.IsUnknown },
                { "MACAddress", r.MACAddress ?? "N/A" },
                { "Vendor", r.Vendor ?? "Unknown" },
                { "OS", r.OSGuess ?? "Unknown" },
                { "PingBlocked", r.PingBlocked },
                { "TTL", r.TTL },
                { "LatencyMs", r.LatencyMs },
                { "OpenPorts", r.OpenPorts ?? new List<string>() },
                { "Risk", r.Risk ?? "Low" },
                { "RiskReasons", r.RiskReasons ?? new List<string>() },
                { "IsPrinterMib", r.IsPrinterMib },
                { "Toner", r.TonerSummary ?? "" },
                { "HasLowToner", r.HasLowToner },
                { "PageCount", r.PageCount >= 0 ? (object)r.PageCount : null },
                { "Supplies", sups },
                { "TlsCert", tls },
                { "Discovery", r.Discovery ?? "" },
                { "Banner", r.Banner ?? "" },
                { "IsNew", r.IsNew }
            };
        }

        public static HostResult FromWebRowDict(Dictionary<string, object> d)
        {
            HostResult r = new HostResult();
            if (d == null) return r;
            r.IsAlive = true;
            r.IPAddress = GetStr(d, "IPAddress", "");
            r.Hostname = GetStr(d, "Hostname", "N/A");
            r.Alias = GetStr(d, "Alias", "");
            r.Location = GetStr(d, "Location", "");
            r.Note = GetStr(d, "Note", "");
            r.Trusted = GetBool(d, "Trusted");
            r.IsUnknown = GetBool(d, "IsUnknown");
            r.MACAddress = GetStr(d, "MACAddress", "N/A");
            r.Vendor = GetStr(d, "Vendor", "Unknown");
            r.OSGuess = GetStr(d, "OS", "Unknown");
            r.PingBlocked = GetBool(d, "PingBlocked");
            r.TTL = GetInt(d, "TTL", 0);
            r.LatencyMs = GetInt(d, "LatencyMs", 0);
            r.Risk = GetStr(d, "Risk", "Low");
            r.IsPrinterMib = GetBool(d, "IsPrinterMib");
            r.TonerSummary = GetStr(d, "Toner", "");
            r.HasLowToner = GetBool(d, "HasLowToner");
            object pc;
            r.PageCount = (d.TryGetValue("PageCount", out pc) && pc != null) ? Convert.ToInt64(pc) : -1;
            r.Discovery = GetStr(d, "Discovery", "");
            r.Banner = GetStr(d, "Banner", "");
            r.IsNew = GetBool(d, "IsNew");

            object op;
            if (d.TryGetValue("OpenPorts", out op) && op is System.Collections.IEnumerable && !(op is string))
                foreach (object x in (System.Collections.IEnumerable)op) if (x != null) r.OpenPorts.Add(Convert.ToString(x));
            object rr;
            if (d.TryGetValue("RiskReasons", out rr) && rr is System.Collections.IEnumerable && !(rr is string))
                foreach (object x in (System.Collections.IEnumerable)rr) if (x != null) r.RiskReasons.Add(Convert.ToString(x));
            object sups;
            if (d.TryGetValue("Supplies", out sups) && sups is System.Collections.IEnumerable && !(sups is string))
            {
                foreach (object item in (System.Collections.IEnumerable)sups)
                {
                    Dictionary<string, object> sd = item as Dictionary<string, object>;
                    if (sd == null) continue;
                    r.Supplies.Add(new PrinterSupply
                    {
                        Name = GetStr(sd, "Name", ""),
                        ColorKey = GetStr(sd, "ColorKey", "other"),
                        Percent = GetInt(sd, "Percent", -1),
                        SupplyType = GetInt(sd, "SupplyType", 0)
                    });
                }
            }
            object tcObj;
            if (d.TryGetValue("TlsCert", out tcObj) && tcObj is Dictionary<string, object>)
            {
                Dictionary<string, object> td = (Dictionary<string, object>)tcObj;
                if (GetBool(td, "Valid"))
                {
                    r.TlsCert = new TlsCertInfo
                    {
                        Valid = true,
                        Subject = GetStr(td, "Subject", ""),
                        Issuer = GetStr(td, "Issuer", ""),
                        ExpiryDate = GetStr(td, "ExpiryDate", ""),
                        DaysLeft = GetInt(td, "DaysLeft", 9999),
                        IsExpired = GetBool(td, "IsExpired"),
                        ExpiringSoon = GetBool(td, "ExpiringSoon")
                    };
                }
            }
            return r;
        }

        public static string GetStr(Dictionary<string, object> d, string k, string def)
        {
            object v;
            return (d != null && d.TryGetValue(k, out v) && v != null) ? Convert.ToString(v) : def;
        }
        public static bool GetBool(Dictionary<string, object> d, string k)
        {
            object v;
            if (d == null || !d.TryGetValue(k, out v) || v == null) return false;
            try { return Convert.ToBoolean(v); } catch { return false; }
        }
        public static int GetInt(Dictionary<string, object> d, string k, int def)
        {
            object v;
            if (d == null || !d.TryGetValue(k, out v) || v == null) return def;
            try { return Convert.ToInt32(v); } catch { return def; }
        }

        public static Dictionary<string, object> GetMergedWebI18n()
        {
            Dictionary<string, object> merged = new Dictionary<string, object>();
            foreach (string code in Lang.Keys)
            {
                Dictionary<string, string> m = new Dictionary<string, string>();
                foreach (KeyValuePair<string, string> kv in Lang[code]) m[kv.Key] = kv.Value;
                if (WebLang.ContainsKey(code))
                    foreach (KeyValuePair<string, string> kv in WebLang[code]) m[kv.Key] = kv.Value;
                merged[code] = m;
            }
            return merged;
        }

        public static void ApplyDiffHistory(List<HostResult> rows, string normKey, string scanResult)
        {
            if (scanResult != "ok")
            {
                foreach (HostResult r in rows) r.IsNew = false;
                DiffHasPrev = false; DiffAdded = new List<string>(); DiffRemoved = new List<string>();
                return;
            }
            string histFile = GetHistoryPath(normKey);
            HashSet<string> oldIPs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            bool hasPrev = false;
            if (File.Exists(histFile))
            {
                try
                {
                    foreach (Dictionary<string, string> row in ReadCsvFile(histFile))
                    {
                        string ip;
                        if (row.TryGetValue("IPAddress", out ip) && !string.IsNullOrWhiteSpace(ip))
                            oldIPs.Add(ip.Trim());
                    }
                    hasPrev = true;
                }
                catch { }
            }

            HashSet<string> newIPs = new HashSet<string>(rows.Select(x => x.IPAddress), StringComparer.OrdinalIgnoreCase);
            List<string> added = new List<string>();
            List<string> removed = new List<string>();
            if (hasPrev)
            {
                foreach (HostResult r in rows)
                {
                    bool isNew = !oldIPs.Contains(r.IPAddress);
                    r.IsNew = isNew;
                    if (isNew) added.Add(r.IPAddress);
                }
                foreach (string oip in oldIPs)
                    if (!newIPs.Contains(oip)) removed.Add(oip);
                removed.Sort(delegate(string a, string b) { return IPToLong(a).CompareTo(IPToLong(b)); });
            }
            else
            {
                foreach (HostResult r in rows) r.IsNew = false;
            }

            DiffHasPrev = hasPrev;
            DiffAdded = added;
            DiffRemoved = removed;

            try
            {
                if (!Directory.Exists(HistoryDir)) Directory.CreateDirectory(HistoryDir);
                StringBuilder sb = new StringBuilder();
                sb.AppendLine("\"IPAddress\",\"MACAddress\",\"Hostname\",\"Vendor\",\"OS\",\"Risk\"");
                foreach (HostResult r in rows)
                {
                    sb.AppendLine(string.Join(",", new string[] {
                        CsvEscape(r.IPAddress),
                        CsvEscape(r.MACAddress),
                        CsvEscape(ProtectCsv(r.Hostname)),
                        CsvEscape(ProtectCsv(r.Vendor)),
                        CsvEscape(ProtectCsv(r.OSGuess)),
                        CsvEscape(r.Risk)
                    }));
                }
                File.WriteAllText(histFile, sb.ToString(), new UTF8Encoding(true));
            }
            catch { }
        }

        public static void ClearDiffHistory(bool all, string targetText)
        {
            if (all)
            {
                if (Directory.Exists(HistoryDir))
                    foreach (string f in Directory.GetFiles(HistoryDir, "last_*.csv"))
                        try { File.Delete(f); } catch { }
            }
            else
            {
                string key = LastNormKey;
                if (string.IsNullOrEmpty(key) && !string.IsNullOrWhiteSpace(targetText))
                {
                    RangeInfo ri = GetIPRangeInfo(targetText);
                    if (ri != null) key = ri.Normalized;
                }
                if (!string.IsNullOrEmpty(key))
                {
                    string f = GetHistoryPath(key);
                    if (File.Exists(f)) try { File.Delete(f); } catch { }
                }
            }
            DiffHasPrev = false; DiffAdded = new List<string>(); DiffRemoved = new List<string>();
            foreach (HostResult r in Results) r.IsNew = false;
        }

        public static List<Dictionary<string, string>> ReadCsvFile(string path)
        {
            return ParseCsvText(File.ReadAllText(path, Encoding.UTF8));
        }

        public static List<Dictionary<string, string>> ParseCsvText(string text)
        {
            List<Dictionary<string, string>> res = new List<Dictionary<string, string>>();
            if (string.IsNullOrEmpty(text)) return res;
            if (text[0] == '\uFEFF') text = text.Substring(1);
            List<List<string>> rows = new List<List<string>>();
            List<string> curRow = new List<string>();
            StringBuilder cell = new StringBuilder();
            bool inQ = false;
            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];
                if (inQ)
                {
                    if (c == '"' && i + 1 < text.Length && text[i + 1] == '"') { cell.Append('"'); i++; }
                    else if (c == '"') inQ = false;
                    else cell.Append(c);
                }
                else
                {
                    if (c == '"') inQ = true;
                    else if (c == ',') { curRow.Add(cell.ToString()); cell.Clear(); }
                    else if (c == '\r') { }
                    else if (c == '\n') { curRow.Add(cell.ToString()); cell.Clear(); rows.Add(curRow); curRow = new List<string>(); }
                    else cell.Append(c);
                }
            }
            if (cell.Length > 0 || curRow.Count > 0) { curRow.Add(cell.ToString()); rows.Add(curRow); }
            if (rows.Count < 2) return res;
            List<string> hdrs = rows[0].Select(h => h.Trim()).ToList();
            for (int r = 1; r < rows.Count; r++)
            {
                if (!rows[r].Any(x => !string.IsNullOrWhiteSpace(x))) continue;
                Dictionary<string, string> d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                for (int c = 0; c < hdrs.Count; c++)
                    d[hdrs[c]] = c < rows[r].Count ? rows[r][c].Trim() : "";
                res.Add(d);
            }
            return res;
        }
    }
}
