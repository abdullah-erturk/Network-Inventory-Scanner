using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using NetScanUI;

namespace NetScanApp
{
    internal static class WebServer
    {
        public static void Run(bool noBrowser)
        {
            AppCtx.LoadInventory();
            AppCtx.Adapters = AppCtx.GetActiveAdapters();

            // Import desktop scan results if handed off via handoff.json
            if (File.Exists(AppCtx.HandoffFile))
            {
                try
                {
                    string raw = File.ReadAllText(AppCtx.HandoffFile, Encoding.UTF8);
                    try { File.Delete(AppCtx.HandoffFile); } catch { }
                    Dictionary<string, object> ho = AppCtx.Json.Deserialize<Dictionary<string, object>>(raw);
                    if (ho != null && ho.ContainsKey("rows") && ho["rows"] is System.Collections.IEnumerable)
                    {
                        List<HostResult> imp = new List<HostResult>();
                        foreach (object item in (System.Collections.IEnumerable)ho["rows"])
                        {
                            Dictionary<string, object> rd = item as Dictionary<string, object>;
                            if (rd != null) imp.Add(AppCtx.FromWebRowDict(rd));
                        }
                        AppCtx.Results = imp;
                        AppCtx.LastTarget = AppCtx.GetStr(ho, "target", "");
                        AppCtx.LastNormKey = AppCtx.GetStr(ho, "normKey", "");
                        AppCtx.LastElapsed = AppCtx.GetStr(ho, "elapsed", "0.00");
                        AppCtx.DiffHasPrev = AppCtx.GetBool(ho, "diffHasPrev");
                        AppCtx.DiffAdded = ReadStrList(ho, "diffAdded");
                        AppCtx.DiffRemoved = ReadStrList(ho, "diffRemoved");
                        AppCtx.ApplyInventoryToRows(AppCtx.Results);
                    }
                }
                catch { try { File.Delete(AppCtx.HandoffFile); } catch { } }
            }

            MiniHttpServer srv = new MiniHttpServer();
            srv.Start();
            int port = srv.Port;
            string token = srv.Token;
            string url = "http://127.0.0.1:" + port + "/?token=" + token;

            List<string> logHistory = new List<string>();
            Action<string> addLog = delegate(string m)
            {
                logHistory.Add(string.Format("[{0:HH:mm:ss}] {1}", DateTime.Now, m));
                if (logHistory.Count > 500) logHistory.RemoveAt(0);
            };
            addLog(AppCtx.T("logStart", AppCtx.AppName, AppCtx.AppVersion, Environment.OSVersion.Version, ".NET " + Environment.Version));
            addLog("Web UI listening on http://127.0.0.1:" + port);

            LiveProc liveProc = new LiveProc();
            AsyncPortScanner deepScan = new AsyncPortScanner();
            ScanJob scanJob = null;
            DateTime jobStart = DateTime.Now;
            bool scanFinalized = true;
            bool seenClient = false;
            DateTime serverStart = DateTime.Now;
            DateTime lastBeat = DateTime.Now;
            bool stopRequested = false;
            string pendingAutoTarget = AppCtx.AutoTarget ?? "";

            if (!noBrowser)
            {
                try { AppCtx.StartExternalApp(url, ""); } catch { }
            }

            try
            {
                while (!stopRequested)
                {
                    string qLine;
                    while (AppCtx.LogQueue.TryDequeue(out qLine))
                    {
                        logHistory.Add(qLine);
                        if (logHistory.Count > 500) logHistory.RemoveAt(0);
                    }

                    // Finalize completed scan in main loop so F5 / tab close never leaves server stuck in Busy state
                    if (AppCtx.Busy && scanJob != null && scanJob.Done && !scanFinalized)
                    {
                        scanFinalized = true;
                        AppCtx.Busy = false;
                        List<HostResult> rows = scanJob.Rows ?? new List<HostResult>();
                        AppCtx.ApplyDiffHistory(rows, AppCtx.LastNormKey, scanJob.Result);
                        AppCtx.ApplyInventoryToRows(rows);
                        AppCtx.Results = rows;
                        AppCtx.LastElapsed = scanJob.Elapsed.ToString("F2", CultureInfo.InvariantCulture);
                        addLog(AppCtx.T("logScanDone", rows.Count, scanJob.Total, AppCtx.LastElapsed));
                        if (scanJob.Result == "ok")
                        {
                            if (AppCtx.DiffHasPrev && AppCtx.DiffAdded.Count > 0) addLog(AppCtx.T("watchAlertNew", string.Join(", ", AppCtx.DiffAdded)));
                            if (AppCtx.DiffHasPrev && AppCtx.DiffRemoved.Count > 0) addLog(AppCtx.T("watchAlertGone", string.Join(", ", AppCtx.DiffRemoved)));
                            List<string> unks = rows.Where(x => x.IsUnknown).Select(x => x.IPAddress).ToList();
                            if (unks.Count > 0) addLog(AppCtx.T("watchAlertUnk", string.Join(", ", unks)));
                            List<string> lows = rows.Where(x => x.HasLowToner).Select(x => x.IPAddress + " (" + x.TonerSummary + ")").ToList();
                            if (lows.Count > 0) addLog(AppCtx.T("watchAlertTon", string.Join("; ", lows)));
                        }
                    }

                    if (!seenClient && (DateTime.Now - serverStart).TotalSeconds > 120) break;
                    if (seenClient && !AppCtx.Busy && (DateTime.Now - lastBeat).TotalSeconds > 180) break;

                    HttpJob job = srv.TryDequeue(150);
                    if (job == null) continue;

                    try
                    {
                        // 1. Serve Web UI SPA shell without embedding token or setting cookies
                        if (job.Method == "GET" && job.Path == "/")
                        {
                            string bootJson = AppCtx.SafeJsJson(new Dictionary<string, object>
                            {
                                { "lang", AppCtx.CurrentLang },
                                { "theme", Theme.Light ? "light" : "dark" },
                                { "version", AppCtx.AppVerText }
                            });
                            string i18nJson = AppCtx.SafeJsJson(AppCtx.GetMergedWebI18n());
                            string htmlOut = AppCtx.WebUiHtmlTemplate
                                .Replace("/*@@BOOT_JSON@@*/{}", bootJson)
                                .Replace("/*@@I18N_JSON@@*/{}", i18nJson);
                            job.RespondText(200, "text/html; charset=utf-8", htmlOut, "");
                            continue;
                        }

                        // 2. All /api/* routes require strict X-NetScan-Token header
                        string hdrTok;
                        if (!job.Headers.TryGetValue("X-NetScan-Token", out hdrTok) || !string.Equals(hdrTok, token, StringComparison.Ordinal))
                        {
                            job.RespondText(403, "application/json; charset=utf-8", "{\"error\":\"Forbidden\"}", "");
                            continue;
                        }
                        seenClient = true;
                        lastBeat = DateTime.Now;

                        Action<object, int> sendJson = delegate(object obj, int st)
                        {
                            job.RespondText(st, "application/json; charset=utf-8", AppCtx.Json.Serialize(obj), "");
                        };
                        Dictionary<string, object> body = null;
                        if (!string.IsNullOrEmpty(job.Body))
                            try { body = AppCtx.Json.Deserialize<Dictionary<string, object>>(job.Body); } catch { }

                        switch (job.Path)
                        {
                            case "/api/ping":
                                sendJson(new Dictionary<string, object> { { "ok", true } }, 200);
                                break;

                            case "/api/shutdown":
                                stopRequested = true;
                                if (scanJob != null) scanJob.RequestCancel();
                                sendJson(new Dictionary<string, object> { { "ok", true } }, 200);
                                break;

                            case "/api/init":
                                AppCtx.LoadInventory();
                                if (AppCtx.Results.Count > 0) AppCtx.ApplyInventoryToRows(AppCtx.Results);
                                AppCtx.Adapters = AppCtx.GetActiveAdapters();
                                string autoT = pendingAutoTarget; pendingAutoTarget = "";
                                sendJson(new Dictionary<string, object>
                                {
                                    { "busy", AppCtx.Busy },
                                    { "autoTarget", autoT },
                                    { "adapters", AppCtx.Adapters },
                                    { "rows", AppCtx.Results.Select(r => AppCtx.ToWebRow(r)).ToList() },
                                    { "target", AppCtx.LastNormKey ?? "" },
                                    { "elapsed", AppCtx.LastElapsed ?? "" },
                                    { "settings", new Dictionary<string, object>
                                        {
                                            { "portPreset", AppCtx.GetSettingInt("PortPreset", 0) },
                                            { "customPorts", AppCtx.GetSetting("CustomPorts", "21,22,23,80,443,445,3306,3389,5900,8080,9100") },
                                            { "snmpCommunity", AppCtx.GetSetting("SnmpCommunity", "public") },
                                            { "doResolve", AppCtx.GetSettingInt("DoResolve", 1) != 0 },
                                            { "doMdns", AppCtx.GetSettingInt("DoMdns", 1) != 0 },
                                            { "doTls", AppCtx.GetSettingInt("DoTls", 1) != 0 }
                                        }
                                    },
                                    { "inventory", BuildInvJson() },
                                    { "diff", new Dictionary<string, object>
                                        {
                                            { "hasPrev", AppCtx.DiffHasPrev },
                                            { "added", AppCtx.DiffAdded.Where(x => !string.IsNullOrEmpty(x)).ToList() },
                                            { "removed", AppCtx.DiffRemoved.Where(x => !string.IsNullOrEmpty(x)).ToList() }
                                        }
                                    }
                                }, 200);
                                break;

                            case "/api/prefs":
                                if (body != null)
                                {
                                    string lg = AppCtx.GetStr(body, "lang", "");
                                    if (!string.IsNullOrEmpty(lg) && AppCtx.Lang.ContainsKey(lg)) { AppCtx.CurrentLang = lg; AppCtx.SetSetting("Language", lg); }
                                    string th = AppCtx.GetStr(body, "theme", "");
                                    if (th == "dark" || th == "light") { Theme.SetPalette(th == "light"); AppCtx.SetSetting("Theme", th); }
                                }
                                sendJson(new Dictionary<string, object> { { "ok", true } }, 200);
                                break;

                            case "/api/settings":
                                if (body != null)
                                {
                                    AppCtx.SetSetting("PortPreset", Math.Max(0, Math.Min(2, AppCtx.GetInt(body, "portPreset", 0))));
                                    AppCtx.SetSetting("CustomPorts", AppCtx.GetStr(body, "customPorts", "").Trim());
                                    string sc = AppCtx.GetStr(body, "snmpCommunity", "public").Trim(); if (sc.Length == 0) sc = "public";
                                    AppCtx.SetSetting("SnmpCommunity", sc);
                                    AppCtx.SetSetting("DoResolve", AppCtx.GetBool(body, "doResolve") ? 1 : 0);
                                    AppCtx.SetSetting("DoMdns", AppCtx.GetBool(body, "doMdns") ? 1 : 0);
                                    AppCtx.SetSetting("DoTls", AppCtx.GetBool(body, "doTls") ? 1 : 0);
                                }
                                sendJson(new Dictionary<string, object> { { "ok", true } }, 200);
                                break;

                            case "/api/scan/start":
                                if (AppCtx.Busy) { sendJson(new Dictionary<string, object> { { "ok", false }, { "error", "Scan already running" } }, 200); break; }
                                string rawT = AppCtx.GetStr(body, "target", "");
                                RangeInfo range = AppCtx.GetIPRangeInfo(rawT);
                                if (range == null || range.Hosts.Count == 0) { sendJson(new Dictionary<string, object> { { "ok", false }, { "error", AppCtx.T("errTarget") } }, 200); break; }
                                int profIdx = AppCtx.GetInt(body, "profile", 1);
                                int pingTo = profIdx == 0 ? 150 : (profIdx == 2 ? 500 : 250);
                                int portTo = profIdx == 0 ? 100 : (profIdx == 2 ? 350 : 180);
                                string profName = profIdx == 0 ? "Fast" : (profIdx == 2 ? "Deep" : "Balanced");

                                Dictionary<string, string> localMacs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                                foreach (AdapterInfo a in AppCtx.Adapters) if (!string.IsNullOrEmpty(a.IP) && a.MAC != "N/A") localMacs[a.IP] = a.MAC;
                                string bindIp = FindMatchingAdapterIp(range.Hosts[0]);
                                bool doPorts = AppCtx.GetBool(body, "doPorts");
                                bool doStealth = AppCtx.GetBool(body, "doStealth");
                                bool doShares = AppCtx.GetBool(body, "doShares");
                                bool doResolve = AppCtx.GetSettingInt("DoResolve", 1) != 0;
                                bool doMdns = AppCtx.GetSettingInt("DoMdns", 1) != 0 && doStealth;
                                bool doTls = AppCtx.GetSettingInt("DoTls", 1) != 0;
                                string snmpComm = AppCtx.GetSetting("SnmpCommunity", "public"); if (string.IsNullOrEmpty(snmpComm)) snmpComm = "public";

                                AppCtx.LastTarget = rawT; AppCtx.LastNormKey = range.Normalized; AppCtx.Results = new List<HostResult>();
                                AppCtx.Busy = true; jobStart = DateTime.Now; scanFinalized = false;
                                addLog("------------------------------------------------------------");
                                addLog(AppCtx.T("logScanStart", range.Normalized, range.Hosts.Count, profName, doPorts, doResolve, doShares));

                                scanJob = new ScanJob();
                                scanJob.Start(new ScanParams
                                {
                                    Hosts = range.Hosts, TcpPorts = AppCtx.GetScanTcpPorts(), PingTimeout = pingTo, PortTimeout = portTo,
                                    DoPorts = doPorts, DoResolve = doResolve, DoShares = doShares, DoStealth = doStealth,
                                    DoMdns = doMdns, DoTls = doTls, SnmpCommunity = snmpComm, LocalBindIP = bindIp, LocalMACs = localMacs
                                });
                                sendJson(new Dictionary<string, object> { { "ok", true }, { "total", range.Hosts.Count }, { "target", range.Normalized } }, 200);
                                break;

                            case "/api/scan/stop":
                                if (scanJob != null) scanJob.RequestCancel();
                                sendJson(new Dictionary<string, object> { { "ok", true } }, 200);
                                break;

                            case "/api/status":
                                string elStr = (DateTime.Now - jobStart).ToString(@"hh\:mm\:ss");
                                Dictionary<string, object> resp = new Dictionary<string, object>
                                {
                                    { "busy", AppCtx.Busy },
                                    { "percent", scanJob != null ? scanJob.Percent : 0.0 },
                                    { "scanned", scanJob != null ? scanJob.Scanned : 0 },
                                    { "total", scanJob != null ? scanJob.Total : 0 },
                                    { "alive", scanJob != null ? scanJob.Alive : 0 },
                                    { "phase", (scanJob != null && scanJob.Status == "__ARP__") ? "arp" : "scan" },
                                    { "target", AppCtx.LastNormKey ?? "" },
                                    { "timeText", AppCtx.Busy ? string.Format("{0:N0}%  {1}", scanJob != null ? scanJob.Percent : 0, elStr) : (AppCtx.LastElapsed + " s") },
                                    { "result", scanJob != null ? (scanJob.Result ?? "") : "" },
                                    { "error", scanJob != null ? (scanJob.Error ?? "") : "" },
                                    { "elapsed", AppCtx.LastElapsed ?? "0.00" }
                                };
                                if (!AppCtx.Busy)
                                {
                                    resp["rows"] = AppCtx.Results.Select(r => AppCtx.ToWebRow(r)).ToList();
                                    resp["diff"] = new Dictionary<string, object>
                                    {
                                        { "hasPrev", AppCtx.DiffHasPrev },
                                        { "added", AppCtx.DiffAdded.Where(x => !string.IsNullOrEmpty(x)).ToList() },
                                        { "removed", AppCtx.DiffRemoved.Where(x => !string.IsNullOrEmpty(x)).ToList() }
                                    };
                                    resp["inventory"] = BuildInvJson();
                                }
                                sendJson(resp, 200);
                                break;

                            case "/api/inventory":
                                AppCtx.LoadInventory();
                                if (body != null)
                                {
                                    string act = AppCtx.GetStr(body, "action", "");
                                    if (act == "save")
                                    {
                                        string m = AppCtx.GetStr(body, "mac", "").ToUpperInvariant();
                                        if (!string.IsNullOrEmpty(m))
                                        {
                                            AppCtx.Inventory[m] = new InventoryEntry
                                            {
                                                Alias = AppCtx.GetStr(body, "alias", ""),
                                                Location = AppCtx.GetStr(body, "location", ""),
                                                Note = AppCtx.GetStr(body, "note", ""),
                                                Trusted = AppCtx.GetBool(body, "trusted")
                                            };
                                            AppCtx.SaveInventory();
                                        }
                                    }
                                    else if (act == "remove")
                                    {
                                        string m = AppCtx.GetStr(body, "mac", "").ToUpperInvariant();
                                        if (!string.IsNullOrEmpty(m)) { AppCtx.Inventory.Remove(m); AppCtx.SaveInventory(); }
                                    }
                                    else if (act == "removeMany")
                                    {
                                        foreach (string m in ReadStrList(body, "macs"))
                                            AppCtx.Inventory.Remove(m.ToUpperInvariant());
                                        AppCtx.SaveInventory();
                                    }
                                    else if (act == "trustAll")
                                    {
                                        foreach (HostResult r in AppCtx.Results)
                                        {
                                            string m = (r.MACAddress ?? "").ToUpperInvariant();
                                            if (string.IsNullOrEmpty(m) || m == "N/A") continue;
                                            InventoryEntry ex;
                                            if (AppCtx.Inventory.TryGetValue(m, out ex)) ex.Trusted = true;
                                            else AppCtx.Inventory[m] = new InventoryEntry { Alias = (r.Hostname != "N/A" ? r.Hostname : r.OSGuess), Trusted = true };
                                        }
                                        AppCtx.SaveInventory();
                                    }
                                    AppCtx.ApplyInventoryToRows(AppCtx.Results);
                                    if (act != "list") addLog(AppCtx.T("invSaved", AppCtx.GetTrustedCount()));
                                }
                                sendJson(new Dictionary<string, object>
                                {
                                    { "ok", true },
                                    { "trustedCount", AppCtx.GetTrustedCount() },
                                    { "inventory", BuildInvJson() },
                                    { "rows", AppCtx.Results.Select(r => AppCtx.ToWebRow(r)).ToList() }
                                }, 200);
                                break;

                            case "/api/wol":
                                string wmac = AppCtx.GetStr(body, "mac", "");
                                string wbc = AppCtx.GetStr(body, "bcast", "");
                                bool wok = NetProbes.SendWakeOnLan(wmac, wbc);
                                if (wok) addLog(AppCtx.T("wolSent", wmac));
                                sendJson(new Dictionary<string, object> { { "ok", wok } }, 200);
                                break;

                            case "/api/launch":
                                string lip = AppCtx.GetStr(body, "ip", "");
                                string kd = AppCtx.GetStr(body, "kind", "");
                                if (!AppCtx.IPv4Strict.IsMatch(lip)) { sendJson(new Dictionary<string, object> { { "ok", false }, { "error", "Invalid IP" } }, 400); break; }
                                try
                                {
                                    if (kd == "rdp")
                                    {
                                        string rp = AppCtx.GetStr(body, "port", "").Trim();
                                        int rdpPort = 3389;
                                        if (rp.Length > 0 && (!int.TryParse(rp, out rdpPort) || rdpPort < 1 || rdpPort > 65535))
                                        {
                                            sendJson(new Dictionary<string, object> { { "ok", false }, { "error", AppCtx.T("rdpBadPort") } }, 400);
                                            break;
                                        }
                                        AppCtx.StartExternalApp(Environment.ExpandEnvironmentVariables(@"%SystemRoot%\System32\mstsc.exe"), "/v:" + lip + ":" + rdpPort);
                                        addLog("RDP -> " + lip + ":" + rdpPort);
                                    }
                                    else if (kd == "ssh") { AppCtx.StartExternalApp("cmd.exe", "/k ssh " + lip); addLog("SSH -> " + lip); }
                                    else if (kd == "smb") { AppCtx.StartExternalApp("explorer.exe", @"\\" + lip); addLog(@"SMB -> \\" + lip); }
                                    sendJson(new Dictionary<string, object> { { "ok", true } }, 200);
                                }
                                catch (Exception ex) { sendJson(new Dictionary<string, object> { { "ok", false }, { "error", ex.Message } }, 200); }
                                break;

                            case "/api/diag/start":
                                string dip = AppCtx.GetStr(body, "ip", "");
                                string dmd = AppCtx.GetStr(body, "mode", "ping");
                                if (!AppCtx.IPv4Strict.IsMatch(dip)) { sendJson(new Dictionary<string, object> { { "ok", false } }, 400); break; }
                                if (dmd == "trace") liveProc.Start(Environment.ExpandEnvironmentVariables(@"%windir%\System32\tracert.exe"), "-d -w 1000 " + dip);
                                else liveProc.Start(Environment.ExpandEnvironmentVariables(@"%windir%\System32\ping.exe"), "-t " + dip);
                                sendJson(new Dictionary<string, object> { { "ok", true } }, 200);
                                break;

                            case "/api/diag/poll":
                                sendJson(new Dictionary<string, object> { { "running", liveProc.IsRunning }, { "chunk", liveProc.Drain() } }, 200);
                                break;

                            case "/api/diag/stop":
                                liveProc.Stop();
                                sendJson(new Dictionary<string, object> { { "ok", true } }, 200);
                                break;

                            case "/api/deep/start":
                                string pip = AppCtx.GetStr(body, "ip", "");
                                int dp1 = AppCtx.GetInt(body, "p1", 1), dp2 = AppCtx.GetInt(body, "p2", 1024);
                                if (!AppCtx.IPv4Strict.IsMatch(pip) || dp1 < 1 || dp2 > 65535 || dp1 > dp2) { sendJson(new Dictionary<string, object> { { "ok", false } }, 400); break; }
                                deepScan.Start(pip, dp1, dp2, 150, 128);
                                sendJson(new Dictionary<string, object> { { "ok", true } }, 200);
                                break;

                            case "/api/deep/poll":
                                List<object> openList = new List<object>();
                                if (deepScan.Done)
                                {
                                    foreach (int pt in deepScan.GetOpenPorts())
                                    {
                                        string sn; if (!Dialogs.ServiceNames.TryGetValue(pt, out sn)) sn = "Unknown";
                                        openList.Add(new Dictionary<string, object> { { "port", pt }, { "svc", sn } });
                                    }
                                }
                                sendJson(new Dictionary<string, object>
                                {
                                    { "done", deepScan.Done }, { "scanned", deepScan.Scanned }, { "total", deepScan.Total },
                                    { "elapsed", deepScan.ElapsedSeconds.ToString("F2", CultureInfo.InvariantCulture) }, { "open", openList }
                                }, 200);
                                break;

                            case "/api/deep/stop":
                                deepScan.Cancel();
                                sendJson(new Dictionary<string, object> { { "ok", true } }, 200);
                                break;

                            case "/api/log":
                                job.RespondText(200, "text/plain; charset=utf-8", string.Join("\r\n", logHistory), "");
                                break;

                            case "/api/log/clear":
                                logHistory.Clear();
                                sendJson(new Dictionary<string, object> { { "ok", true } }, 200);
                                break;

                            case "/api/history/clear":
                                AppCtx.ClearDiffHistory(AppCtx.GetBool(body, "all"), AppCtx.GetStr(body, "target", ""));
                                addLog(AppCtx.T("msgHistCleared"));
                                sendJson(new Dictionary<string, object>
                                {
                                    { "ok", true },
                                    { "rows", AppCtx.Results.Select(r => AppCtx.ToWebRow(r)).ToList() },
                                    { "diff", new Dictionary<string, object> { { "hasPrev", false }, { "added", new List<string>() }, { "removed", new List<string>() } } }
                                }, 200);
                                break;

                            case "/api/export":
                                string fmt = "html";
                                Match fm = Regex.Match(job.Query ?? "", @"(?:^|&)format=(html|csv|json|txt)");
                                if (fm.Success) fmt = fm.Groups[1].Value;
                                string nowStr = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                                addLog(AppCtx.T("logExported", fmt.ToUpperInvariant(), "NetScan_Report." + fmt));
                                if (fmt == "html")
                                    job.RespondText(200, "text/html; charset=utf-8", Reports.BuildHtmlReport(AppCtx.Results, AppCtx.LastNormKey, nowStr), "Content-Disposition: attachment; filename=\"NetScan_Report.html\"\r\n");
                                else if (fmt == "csv")
                                    job.RespondText(200, "text/csv; charset=utf-8", "\uFEFF" + Reports.BuildCsvReport(AppCtx.Results), "Content-Disposition: attachment; filename=\"NetScan_Report.csv\"\r\n");
                                else if (fmt == "json")
                                    job.RespondText(200, "application/json; charset=utf-8", Reports.BuildJsonReport(AppCtx.Results, AppCtx.LastNormKey, nowStr), "Content-Disposition: attachment; filename=\"NetScan_Report.json\"\r\n");
                                else
                                    job.RespondText(200, "text/plain; charset=utf-8", Reports.BuildTxtReport(AppCtx.Results, AppCtx.LastNormKey, nowStr), "Content-Disposition: attachment; filename=\"NetScan_Report.txt\"\r\n");
                                break;

                            default:
                                job.RespondText(404, "application/json; charset=utf-8", "{\"error\":\"Not found\"}", "");
                                break;
                        }
                    }
                    catch (Exception ex)
                    {
                        try { job.RespondText(500, "application/json; charset=utf-8", AppCtx.Json.Serialize(new Dictionary<string, object> { { "error", ex.Message } }), ""); }
                        catch { }
                    }
                }
            }
            finally
            {
                if (scanJob != null) scanJob.RequestCancel();
                liveProc.Dispose();
                deepScan.Dispose();
                srv.Dispose();
            }
        }

        private static string FindMatchingAdapterIp(string firstHostIp)
        {
            string bindIp = "";
            int bestPref = -1;
            long firstInt = AppCtx.IPToLong(firstHostIp);
            foreach (AdapterInfo a in AppCtx.Adapters)
            {
                uint mask = a.Prefix == 0 ? 0u : (0xFFFFFFFFu << (32 - a.Prefix));
                if ((firstInt & mask) == (AppCtx.IPToLong(a.IP) & mask) && a.Prefix > bestPref)
                {
                    bestPref = a.Prefix; bindIp = a.IP;
                }
            }
            if (string.IsNullOrEmpty(bindIp) && AppCtx.Adapters.Count > 0) bindIp = AppCtx.Adapters[0].IP;
            return bindIp;
        }

        private static List<string> ReadStrList(Dictionary<string, object> d, string key)
        {
            List<string> res = new List<string>();
            object val;
            if (d != null && d.TryGetValue(key, out val) && val is System.Collections.IEnumerable && !(val is string))
                foreach (object x in (System.Collections.IEnumerable)val)
                    if (x != null && !string.IsNullOrEmpty(Convert.ToString(x))) res.Add(Convert.ToString(x));
            return res;
        }

        private static Dictionary<string, object> BuildInvJson()
        {
            Dictionary<string, object> d = new Dictionary<string, object>();
            foreach (KeyValuePair<string, InventoryEntry> kv in AppCtx.Inventory)
            {
                d[kv.Key] = new Dictionary<string, object>
                {
                    { "Alias", kv.Value.Alias ?? "" },
                    { "Location", kv.Value.Location ?? "" },
                    { "Note", kv.Value.Note ?? "" },
                    { "Trusted", kv.Value.Trusted }
                };
            }
            return d;
        }
    }
}
