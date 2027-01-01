using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using NetScanUI;

namespace NetScanApp
{
    internal static class Reports
    {
        private static string Enc(string s) { return WebUtility.HtmlEncode(s ?? ""); }

        public static string BuildHtmlReport(List<HostResult> rows, string targetKey, string nowStr)
        {
            string initLang = AppCtx.WebLang.ContainsKey(AppCtx.CurrentLang) ? AppCtx.CurrentLang : "en";
            string initTheme = Theme.Light ? "light" : "dark";

            int hiCount = rows.Count(r => r.Risk == "High");
            int medCount = rows.Count(r => r.Risk == "Medium");
            int lowCount = rows.Count(r => r.Risk == "Low");
            int newCount = rows.Count(r => r.IsNew);
            int prtCount = rows.Count(r => r.OSGuess == "Printer" || r.IsPrinterMib);
            int unkCount = rows.Count(r => r.IsUnknown);

            var osGroups = rows.GroupBy(r => r.OSGuess ?? "Unknown")
                .OrderByDescending(g => g.Count()).Take(6)
                .Select(g => new Dictionary<string, object> { { "name", g.Key }, { "count", g.Count() } }).ToList();
            var venGroups = rows.GroupBy(r => r.Vendor ?? "Unknown")
                .OrderByDescending(g => g.Count()).Take(6)
                .Select(g => new Dictionary<string, object> { { "name", g.Key }, { "count", g.Count() } }).ToList();
            var lowToners = rows.Where(r => r.HasLowToner)
                .Select(r => string.Format("{0} ({1}): {2}", r.IPAddress, r.Hostname, r.TonerSummary)).ToList();
            var tlsWarns = rows.Where(r => r.TlsCert != null && r.TlsCert.Valid && (r.TlsCert.IsExpired || r.TlsCert.ExpiringSoon))
                .Select(r => string.Format("{0} [{1}] — {2}", r.IPAddress, r.TlsCert.Subject,
                    r.TlsCert.IsExpired ? ("EXPIRED " + r.TlsCert.ExpiryDate) : (r.TlsCert.DaysLeft + "d (" + r.TlsCert.ExpiryDate + ")"))).ToList();

            string i18nJson = AppCtx.SafeJsJson(AppCtx.WebLang);
            string metaJson = AppCtx.SafeJsJson(new Dictionary<string, object>
            {
                { "lang", initLang }, { "theme", initTheme }, { "version", AppCtx.AppVerText },
                { "target", targetKey ?? "" }, { "date", nowStr }, { "total", rows.Count },
                { "high", hiCount }, { "medium", medCount }, { "low", lowCount },
                { "newCount", newCount }, { "printers", prtCount }, { "unknown", unkCount },
                { "osStats", osGroups }, { "vendorStats", venGroups },
                { "lowToners", lowToners }, { "tlsWarns", tlsWarns },
                { "diffHasPrev", AppCtx.DiffHasPrev },
                { "diffAdded", AppCtx.DiffAdded.Where(x => !string.IsNullOrEmpty(x)).ToList() },
                { "diffRemoved", AppCtx.DiffRemoved.Where(x => !string.IsNullOrEmpty(x)).ToList() }
            });

            StringBuilder langOpts = new StringBuilder();
            foreach (string code in AppCtx.WebLang.Keys.OrderBy(c => AppCtx.WT(c, "langName")))
            {
                string sel = code == initLang ? " selected" : "";
                langOpts.Append("<option value=\"").Append(Enc(code)).Append("\"").Append(sel).Append(">")
                    .Append(Enc(AppCtx.WT(code, "langName"))).Append("</option>");
            }

            StringBuilder sb = new StringBuilder();
            sb.AppendLine("<!DOCTYPE html>");
            sb.AppendLine("<html lang=\"" + Enc(initLang) + "\" data-theme=\"" + initTheme + "\"><head><meta charset=\"UTF-8\">");
            sb.AppendLine("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
            sb.AppendLine("<link rel=\"icon\" type=\"image/svg+xml\" href=\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 28 28'%3E%3Cdefs%3E%3ClinearGradient id='g' x1='0' y1='0' x2='1' y2='1'%3E%3Cstop offset='0%25' stop-color='%236366f1'/%3E%3Cstop offset='100%25' stop-color='%2338bdf8'/%3E%3C/linearGradient%3E%3C/defs%3E%3Crect width='28' height='28' rx='8' fill='url(%23g)'/%3E%3Ccircle cx='14' cy='14' r='9' fill='none' stroke='%23fff' stroke-opacity='.88' stroke-width='1.6'/%3E%3Cpath d='M16.5 9.67A5 5 0 1 1 9 14' fill='none' stroke='%23fff' stroke-opacity='.88' stroke-width='1.6' stroke-linecap='round'/%3E%3Cline x1='14' y1='14' x2='20.4' y2='7.6' stroke='%23fff' stroke-width='1.6' stroke-linecap='round'/%3E%3Ccircle cx='14' cy='14' r='1.8' fill='%23fff'/%3E%3Ccircle cx='20.6' cy='7.8' r='1.4' fill='%23fff'/%3E%3C/svg%3E\">");
            sb.AppendLine("<title>" + Enc(AppCtx.WT(initLang, "docTitle") + " — " + targetKey) + "</title>");
            sb.AppendLine("<style>");
            sb.AppendLine(":root{--bg1:#1a1c3a;--bg2:#0b0d16;--card:rgba(16,18,30,.82);--card-solid:#141724;--field:#12141d;--line:rgba(255,255,255,.12);--grid-line:#282d42;--grid-alt:rgba(255,255,255,.025);--grid-head:#1c2030;--text:#eceff7;--dim:#929aae;--acc:#6366f1;--acc2:#38bdf8;--ok:#4ade80;--warn:#fbbf24;--bad:#f87171;--btn:#222635;--btn-hot:#2c3143}");
            sb.AppendLine("html[data-theme=\"light\"]{--bg1:#e8eafc;--bg2:#f6f7fb;--card:rgba(255,255,255,.86);--card-solid:#ffffff;--field:#ffffff;--line:#d6dbe8;--grid-line:#dce0ec;--grid-alt:#f6f8fd;--grid-head:#eceff9;--text:#181b26;--dim:#626a7e;--acc:#4f46e5;--acc2:#0284c7;--ok:#15803d;--warn:#b45309;--bad:#dc2626;--btn:#ffffff;--btn-hot:#eef0fb}");
            sb.AppendLine("*{box-sizing:border-box}body{margin:0;min-height:100vh;padding:24px 20px 36px;font-family:\"Segoe UI\",system-ui,-apple-system,sans-serif;background:linear-gradient(155deg,var(--bg1),var(--bg2));color:var(--text)}");
            sb.AppendLine(".wrap{max-width:1360px;margin:0 auto}.hdr{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:14px;margin-bottom:18px}");
            sb.AppendLine(".brand{display:flex;align-items:center;gap:14px}.logo{width:40px;height:40px;border-radius:11px;background:linear-gradient(135deg,var(--acc),var(--acc2));display:grid;place-items:center;flex-shrink:0;box-shadow:0 6px 18px rgba(99,102,241,.28)}");
            sb.AppendLine(".brand h1{margin:0;font-size:21px;font-weight:600;letter-spacing:-.2px}.brand h1 span{color:var(--acc2);font-weight:500}.brand .sub{font-size:13px;color:var(--dim);margin-top:2px}");
            sb.AppendLine(".controls{display:flex;flex-wrap:wrap;align-items:center;gap:8px}.ctrl-btn,.ctrl-sel{height:36px;padding:0 13px;border-radius:9px;border:1px solid var(--line);background:var(--btn);color:var(--text);font:600 13px \"Segoe UI\",system-ui,sans-serif;cursor:pointer;transition:background .15s;display:inline-flex;align-items:center;justify-content:center}");
            sb.AppendLine(".icon-btn{width:36px;padding:0}.icon-btn svg{width:17px;height:17px}.ctrl-btn:hover,.ctrl-sel:hover{background:var(--btn-hot)}.ctrl-sel option{background:var(--card-solid);color:var(--text)}");
            sb.AppendLine(".card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px 18px;margin-bottom:14px;backdrop-filter:blur(10px)}.meta-row{display:flex;flex-wrap:wrap;gap:18px;font-size:13px;color:var(--dim)}.meta-row b{color:var(--text);font-weight:600}");
            sb.AppendLine(".kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:14px}.kpi{background:var(--card);border:1px solid var(--line);border-radius:13px;padding:13px 16px}.kpi .k{font-size:12px;color:var(--dim)}.kpi .v{font-size:24px;font-weight:700;margin-top:4px}");
            sb.AppendLine(".kpi.high .v{color:var(--bad)}.kpi.med .v{color:var(--warn)}.kpi.low .v{color:var(--ok)}.kpi.new .v{color:var(--acc2)}");
            sb.AppendLine(".diff-card{border-left:4px solid var(--acc2);font-size:13px;line-height:1.5}.diff-card .dt{font-weight:600;margin-bottom:4px;color:var(--text)}.diff-card .dl{color:var(--dim)}.diff-card .add{color:var(--acc2);font-weight:600}.diff-card .rem{color:var(--warn);font-weight:600}");
            sb.AppendLine(".toolbar{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;margin-bottom:12px}.tb-left{display:flex;flex-wrap:wrap;align-items:center;gap:10px;flex:1}.search{flex:1;min-width:220px;max-width:380px;height:36px;padding:0 12px;border-radius:9px;border:1px solid var(--line);background:var(--field);color:var(--text);font-size:13.5px;outline:none}.search:focus{border-color:var(--acc)}");
            sb.AppendLine(".pills{display:inline-flex;background:var(--field);border:1px solid var(--line);border-radius:999px;padding:3px;gap:2px}.pill{border:none;background:transparent;color:var(--dim);padding:5px 13px;border-radius:999px;font:600 12.5px \"Segoe UI\",system-ui,sans-serif;cursor:pointer}.pill.active{background:linear-gradient(90deg,var(--acc),var(--acc2));color:#fff}");
            sb.AppendLine(".cnt{font-size:12.5px;color:var(--dim);white-space:nowrap}.tbl-wrap{overflow-x:auto;border-radius:10px;border:1px solid var(--grid-line)}table{width:100%;border-collapse:collapse;background:var(--field);font-size:13px}");
            sb.AppendLine("th,td{padding:9px 11px;text-align:left;border-bottom:1px solid var(--grid-line);vertical-align:middle}th{background:var(--grid-head);color:var(--dim);font-weight:600;white-space:nowrap;cursor:pointer;user-select:none}th:hover{color:var(--text)}th .arw{margin-left:4px;font-size:10px;opacity:.7}");
            sb.AppendLine("tbody tr:nth-child(even){background:var(--grid-alt)}tbody tr:hover{background:rgba(99,102,241,.10)}");
            sb.AppendLine(".mono{font-family:Consolas,\"Cascadia Mono\",monospace;font-size:12.5px}.r-High{color:var(--bad);font-weight:700}.r-Medium{color:var(--warn);font-weight:700}.r-Low{color:var(--ok);font-weight:600}.tag-new{color:var(--acc2);font-weight:700}.empty{padding:24px;text-align:center;color:var(--dim);display:none}");
            sb.AppendLine(".toner-list{display:flex;flex-direction:column;gap:4px;min-width:170px}.t-row{display:flex;align-items:center;gap:6px;font-size:11.5px}.t-nm{width:76px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--dim)}.t-bar{flex:1;height:7px;background:var(--grid-line);border-radius:999px;overflow:hidden}.t-fill{display:block;height:100%;border-radius:999px}.t-black{background:#94a3b8}html[data-theme=\"light\"] .t-black{background:#334155}.t-cyan{background:#06b6d4}.t-magenta{background:#ec4899}.t-yellow{background:#eab308}.t-other{background:var(--acc)}.t-ok{background:var(--ok)}.t-val{width:34px;text-align:right;font-weight:600}.t-low .t-val{color:var(--bad)}.t-low .t-bar{outline:1px solid var(--bad)}.t-pg{font-size:11px;color:var(--acc2);margin-top:2px}");
            sb.AppendLine(".charts{display:grid;grid-template-columns:repeat(auto-fit,minmax(290px,1fr));gap:12px;margin-bottom:14px}.ch-card{background:var(--card);border:1px solid var(--line);border-radius:13px;padding:14px 16px}.ch-title{font-size:13px;font-weight:600;margin-bottom:10px;color:var(--text)}.donut-wrap{display:flex;align-items:center;gap:18px}.leg{display:flex;flex-direction:column;gap:6px;font-size:12.5px}.leg-it{display:flex;align-items:center;gap:8px}.dot{width:10px;height:10px;border-radius:50%;flex-shrink:0}.hb-list{display:flex;flex-direction:column;gap:7px}.hb-row{display:flex;align-items:center;gap:8px;font-size:12px}.hb-nm{width:120px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--dim)}.hb-tr{flex:1;height:8px;background:var(--grid-line);border-radius:999px;overflow:hidden}.hb-fl{display:block;height:100%;border-radius:999px;background:linear-gradient(90deg,var(--acc),var(--acc2))}.hb-v{width:28px;text-align:right;font-weight:600}");
            sb.AppendLine(".alert-box{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--bad);border-radius:12px;padding:12px 16px;margin-bottom:14px;font-size:13px}.alert-box.warn{border-left-color:var(--warn)}.alert-box b{display:block;margin-bottom:4px}.tag-unk{color:var(--bad);font-weight:700}.tag-trust{color:var(--ok);font-weight:700}.tls-ok{color:var(--ok);font-size:12px}.tls-warn{color:var(--warn);font-weight:600;font-size:12px}.tls-bad{color:var(--bad);font-weight:700;font-size:12px}");
            sb.AppendLine(".ftr{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-top:14px;font-size:12px;color:var(--dim)}.ftr a{color:var(--acc2);text-decoration:none}.ftr a:hover{text-decoration:underline}.ftr-right{display:flex;align-items:center;flex-wrap:wrap;gap:12px}");
            sb.AppendLine(".bmc{display:inline-flex;align-items:center;gap:7px;height:32px;padding:0 12px;border-radius:9px;background:#FFDD00;color:#0D0C22!important;font:700 12.5px \"Segoe UI\",system-ui,sans-serif;text-decoration:none!important;box-shadow:0 3px 10px rgba(0,0,0,.18);transition:transform .12s,filter .12s}.bmc:hover{filter:brightness(1.04);transform:translateY(-1px)}.bmc svg{width:16px;height:16px;flex-shrink:0}");
            sb.AppendLine("@page{size:A4 landscape;margin:8mm}");
            sb.AppendLine("@media print{*{-webkit-print-color-adjust:exact!important;print-color-adjust:exact!important}html,html[data-theme=\"dark\"]{--text:#181b26;--dim:#4b5563;--grid-line:#cbd5e1;--grid-alt:#f8fafc;--grid-head:#f1f5f9;--ok:#15803d;--warn:#b45309;--bad:#dc2626;--acc:#4f46e5;--acc2:#0284c7}body{background:#fff!important;color:#111!important;padding:0!important;min-height:0!important}.wrap{max-width:none!important;width:100%!important}.controls,.toolbar,.bmc,th .arw{display:none!important}.hdr{margin-bottom:10px!important}.brand h1{font-size:17px!important}.card,.kpi,.ch-card,.alert-box{background:#fff!important;border-color:#cbd5e1!important;backdrop-filter:none!important;box-shadow:none!important}.card{padding:8px 10px!important;margin-bottom:8px!important;border-radius:8px!important}.kpis{grid-template-columns:repeat(7,1fr)!important;gap:6px!important;margin-bottom:8px!important}.kpi{padding:7px 9px!important;border-radius:8px!important}.kpi .k{font-size:10px!important}.kpi .v{font-size:17px!important}.charts{gap:8px!important;margin-bottom:8px!important}.ch-card{padding:8px 10px!important}.alert-box{padding:8px 10px!important;margin-bottom:8px!important;font-size:11px!important}.diff-card .dl{color:#374151!important}.tbl-wrap{overflow:visible!important;border-radius:0!important;border-color:#cbd5e1!important}table{width:100%!important;table-layout:fixed!important;background:#fff!important;color:#111!important;font-size:8.5px!important;line-height:1.3!important}thead{display:table-header-group}tr,.kpi,.ch-card,.alert-box,.diff-card{break-inside:avoid;page-break-inside:avoid}th,td{padding:4px 5px!important;white-space:normal!important;overflow-wrap:anywhere!important;word-break:break-word!important;vertical-align:top!important}th{background:#f1f5f9!important;color:#111!important;font-size:8.5px!important}.mono{font-size:8px!important}th:nth-child(1),td:nth-child(1){width:2.5%}th:nth-child(2),td:nth-child(2){width:7.5%}th:nth-child(3),td:nth-child(3){width:10.5%}th:nth-child(4),td:nth-child(4){width:9.5%}th:nth-child(5),td:nth-child(5){width:6.5%}th:nth-child(6),td:nth-child(6){width:8%}th:nth-child(7),td:nth-child(7){width:6.5%}th:nth-child(8),td:nth-child(8){width:8.5%}th:nth-child(9),td:nth-child(9){width:4.5%}th:nth-child(10),td:nth-child(10){width:11.5%}th:nth-child(11),td:nth-child(11){width:8.5%}th:nth-child(12),td:nth-child(12){width:11%}th:nth-child(13),td:nth-child(13){width:5%}.toner-list{min-width:0!important;gap:2px!important}.t-row{font-size:7.5px!important;gap:3px!important}.t-nm{width:42px!important}.t-val{width:24px!important}.t-bar{height:5px!important}.t-pg{font-size:7.5px!important}.t-black{background:#334155!important}.tls-ok,.tls-warn,.tls-bad{font-size:8px!important}}");
            sb.AppendLine("</style></head><body><div class=\"wrap\">");

            sb.AppendLine("<div class=\"hdr\"><div class=\"brand\"><div class=\"logo\"><svg width=\"24\" height=\"24\" viewBox=\"0 0 28 28\" fill=\"none\"><circle cx=\"14\" cy=\"14\" r=\"9\" stroke=\"#fff\" stroke-width=\"1.8\" opacity=\".9\"/><path d=\"M14 14L20.4 7.6\" stroke=\"#fff\" stroke-width=\"1.8\" stroke-linecap=\"round\"/><circle cx=\"14\" cy=\"14\" r=\"2\" fill=\"#fff\"/><circle cx=\"20.6\" cy=\"7.4\" r=\"1.7\" fill=\"#fff\"/></svg></div>");
            sb.AppendLine("<div><h1><span id=\"tDocTitle\">" + Enc(AppCtx.WT(initLang, "docTitle")) + "</span> <span>" + Enc(AppCtx.AppVerText) + "</span></h1><div class=\"sub\" id=\"tSub\">" + Enc(AppCtx.WT(initLang, "subtitle")) + "</div></div></div>");
            sb.AppendLine("<div class=\"controls\"><select id=\"langSel\" class=\"ctrl-sel\" aria-label=\"Language\">" + langOpts + "</select><button id=\"btnPrint\" class=\"ctrl-btn\" type=\"button\" onclick=\"window.print()\">" + Enc(AppCtx.WT(initLang, "btnPrint")) + "</button><button id=\"btnTheme\" class=\"ctrl-btn icon-btn\" type=\"button\" aria-label=\"Theme\"></button></div></div>");

            sb.AppendLine("<div class=\"card\"><div class=\"meta-row\"><span><span data-i=\"metaTarget\">" + Enc(AppCtx.WT(initLang, "metaTarget")) + "</span>: <b class=\"mono\">" + Enc(targetKey) + "</b></span><span><span data-i=\"metaDate\">" + Enc(AppCtx.WT(initLang, "metaDate")) + "</span>: <b>" + Enc(nowStr) + "</b></span><span><span data-i=\"metaHosts\">" + Enc(AppCtx.WT(initLang, "metaHosts")) + "</span>: <b>" + rows.Count + "</b></span></div></div>");

            sb.AppendLine("<div class=\"kpis\">");
            sb.AppendLine("<div class=\"kpi\"><div class=\"k\" data-i=\"statTotal\">" + Enc(AppCtx.WT(initLang, "statTotal")) + "</div><div class=\"v\">" + rows.Count + "</div></div>");
            sb.AppendLine("<div class=\"kpi high\"><div class=\"k\" data-i=\"statHigh\">" + Enc(AppCtx.WT(initLang, "statHigh")) + "</div><div class=\"v\">" + hiCount + "</div></div>");
            sb.AppendLine("<div class=\"kpi med\"><div class=\"k\" data-i=\"statMed\">" + Enc(AppCtx.WT(initLang, "statMed")) + "</div><div class=\"v\">" + medCount + "</div></div>");
            sb.AppendLine("<div class=\"kpi low\"><div class=\"k\" data-i=\"statLow\">" + Enc(AppCtx.WT(initLang, "statLow")) + "</div><div class=\"v\">" + lowCount + "</div></div>");
            sb.AppendLine("<div class=\"kpi new\"><div class=\"k\" data-i=\"statNew\">" + Enc(AppCtx.WT(initLang, "statNew")) + "</div><div class=\"v\">" + newCount + "</div></div>");
            sb.AppendLine("<div class=\"kpi\"><div class=\"k\" data-i=\"statPrinters\">" + Enc(AppCtx.WT(initLang, "statPrinters")) + "</div><div class=\"v\">" + prtCount + "</div></div>");
            sb.AppendLine("<div class=\"kpi high\"><div class=\"k\" data-i=\"statUnknown\">" + Enc(AppCtx.WT(initLang, "statUnknown")) + "</div><div class=\"v\">" + unkCount + "</div></div>");
            sb.AppendLine("</div>");

            sb.AppendLine("<div class=\"charts\">");
            sb.AppendLine("<div class=\"ch-card\"><div class=\"ch-title\" data-i=\"chartRisk\">" + Enc(AppCtx.WT(initLang, "chartRisk")) + "</div><div class=\"donut-wrap\" id=\"chRisk\"></div></div>");
            sb.AppendLine("<div class=\"ch-card\"><div class=\"ch-title\" data-i=\"chartOS\">" + Enc(AppCtx.WT(initLang, "chartOS")) + "</div><div class=\"hb-list\" id=\"chOS\"></div></div>");
            sb.AppendLine("<div class=\"ch-card\"><div class=\"ch-title\" data-i=\"chartVendors\">" + Enc(AppCtx.WT(initLang, "chartVendors")) + "</div><div class=\"hb-list\" id=\"chVen\"></div></div>");
            sb.AppendLine("</div>");

            if (lowToners.Count > 0)
                sb.AppendLine("<div class=\"alert-box\"><b data-i=\"alertLowToner\">" + Enc(AppCtx.WT(initLang, "alertLowToner")) + "</b><div>" + Enc(string.Join("  |  ", lowToners)) + "</div></div>");
            if (tlsWarns.Count > 0)
                sb.AppendLine("<div class=\"alert-box warn\"><b data-i=\"alertTlsCert\">" + Enc(AppCtx.WT(initLang, "alertTlsCert")) + "</b><div>" + Enc(string.Join("  |  ", tlsWarns)) + "</div></div>");

            sb.AppendLine("<div class=\"card diff-card\"><div class=\"dt\" data-i=\"diffTitle\">" + Enc(AppCtx.WT(initLang, "diffTitle")) + "</div><div class=\"dl\" id=\"diffBody\"></div></div>");

            sb.AppendLine("<div class=\"card\"><div class=\"toolbar\"><div class=\"tb-left\"><input id=\"q\" class=\"search\" type=\"search\" placeholder=\"" + Enc(AppCtx.WT(initLang, "phSearch")) + "\">");
            sb.AppendLine("<div class=\"pills\" id=\"pills\"><button class=\"pill active\" data-f=\"all\" data-i=\"fltAll\">" + Enc(AppCtx.WT(initLang, "fltAll")) + "</button><button class=\"pill\" data-f=\"High\" data-i=\"fltHigh\">" + Enc(AppCtx.WT(initLang, "fltHigh")) + "</button><button class=\"pill\" data-f=\"Medium\" data-i=\"fltMed\">" + Enc(AppCtx.WT(initLang, "fltMed")) + "</button><button class=\"pill\" data-f=\"Low\" data-i=\"fltLow\">" + Enc(AppCtx.WT(initLang, "fltLow")) + "</button><button class=\"pill\" data-f=\"new\" data-i=\"fltNew\">" + Enc(AppCtx.WT(initLang, "fltNew")) + "</button><button class=\"pill\" data-f=\"printer\" data-i=\"fltPrinters\">" + Enc(AppCtx.WT(initLang, "fltPrinters")) + "</button><button class=\"pill\" data-f=\"unknown\" data-i=\"fltUnknown\">" + Enc(AppCtx.WT(initLang, "fltUnknown")) + "</button></div></div>");
            sb.AppendLine("<div class=\"cnt\" id=\"cntLbl\"></div></div>");

            sb.AppendLine("<div class=\"tbl-wrap\"><table id=\"tbl\"><thead><tr>");
            string[] hdrKeys = { "colNo", "colIP", "colHost", "colMAC", "colVendor", "colOS", "colLatency", "colPorts", "colRisk", "colToner", "colTls", "colBanner", "colDiff" };
            for (int ci = 0; ci < hdrKeys.Length; ci++)
                sb.Append("<th data-col=\"").Append(ci).Append("\"><span data-i=\"").Append(hdrKeys[ci]).Append("\">").Append(Enc(AppCtx.WT(initLang, hdrKeys[ci]))).Append("</span><span class=\"arw\"></span></th>");
            sb.AppendLine("</tr></thead><tbody>");

            int idx = 0;
            foreach (HostResult r in rows)
            {
                idx++;
                bool hasPorts = r.OpenPorts != null && r.OpenPorts.Count > 0;
                string portsStr = hasPorts ? string.Join(", ", r.OpenPorts) : AppCtx.WT(initLang, "none");
                string latStr = r.PingBlocked ? "ARP/TCP" : ("TTL " + r.TTL + " · " + r.LatencyMs + "ms");
                string hostDisp = !string.IsNullOrEmpty(r.Alias) ? (r.Alias + " (" + r.Hostname + ")") : r.Hostname;
                string riskKey = r.Risk == "High" ? "riskHigh" : (r.Risk == "Medium" ? "riskMed" : "riskLow");

                sb.Append("<tr data-risk=\"").Append(Enc(r.Risk))
                  .Append("\" data-new=\"").Append(r.IsNew ? "1" : "0")
                  .Append("\" data-printer=\"").Append((r.OSGuess == "Printer" || r.IsPrinterMib) ? "1" : "0")
                  .Append("\" data-unknown=\"").Append(r.IsUnknown ? "1" : "0")
                  .Append("\" data-ip=\"").Append(Enc(r.IPAddress))
                  .Append("\" data-no=\"").Append(idx).Append("\">");
                sb.Append("<td>").Append(idx).Append("</td>");
                sb.Append("<td class=\"mono\">").Append(Enc(r.IPAddress)).Append("</td>");
                sb.Append("<td>").Append(Enc(hostDisp)).Append("</td>");
                sb.Append("<td class=\"mono\">").Append(Enc(r.MACAddress)).Append("</td>");
                sb.Append("<td>").Append(Enc(r.Vendor)).Append("</td>");
                sb.Append("<td>").Append(Enc(r.OSGuess)).Append("</td>");
                sb.Append("<td class=\"mono\">").Append(Enc(latStr)).Append("</td>");
                sb.Append(hasPorts ? "<td class=\"mono\">" : "<td class=\"mono\" data-i=\"none\">").Append(Enc(portsStr)).Append("</td>");
                sb.Append("<td class=\"r-").Append(Enc(r.Risk)).Append("\" data-i=\"").Append(riskKey).Append("\">").Append(Enc(AppCtx.WT(initLang, riskKey))).Append("</td>");

                if ((r.Supplies != null && r.Supplies.Count > 0) || r.PageCount >= 0)
                {
                    sb.Append("<td><div class=\"toner-list\">");
                    if (r.Supplies != null)
                    {
                        foreach (PrinterSupply sp in r.Supplies)
                        {
                            string cls = sp.Percent == -3 ? "t-ok" : ("t-" + sp.ColorKey);
                            string lowCls = (sp.Percent >= 0 && sp.Percent <= 15 && sp.SupplyType != 4) ? " t-low" : "";
                            int wPct = sp.Percent >= 0 ? Math.Min(100, sp.Percent) : (sp.Percent == -3 ? 100 : 0);
                            sb.Append("<div class=\"t-row").Append(lowCls).Append("\" title=\"").Append(Enc(sp.Name)).Append("\"><span class=\"t-nm\">").Append(Enc(sp.Name))
                              .Append("</span><span class=\"t-bar\"><span class=\"t-fill ").Append(cls).Append("\" style=\"width:").Append(wPct).Append("%\"></span></span>");
                            if (sp.Percent >= 0) sb.Append("<span class=\"t-val\">").Append(sp.Percent).Append("%</span>");
                            else if (sp.Percent == -3) sb.Append("<span class=\"t-val\" data-i=\"tonerOk\">").Append(Enc(AppCtx.WT(initLang, "tonerOk"))).Append("</span>");
                            else sb.Append("<span class=\"t-val\" data-i=\"tonerUnk\">").Append(Enc(AppCtx.WT(initLang, "tonerUnk"))).Append("</span>");
                            sb.Append("</div>");
                        }
                    }
                    if (r.PageCount >= 0)
                    {
                        string pgFmt = string.Format(CultureInfo.CurrentCulture, "{0:N0}", r.PageCount);
                        sb.Append("<div class=\"t-pg\" data-pages=\"").Append(Enc(pgFmt)).Append("\">").Append(Enc(AppCtx.WT(initLang, "pagesLbl", pgFmt))).Append("</div>");
                    }
                    sb.Append("</div></td>");
                }
                else sb.Append("<td>-</td>");

                if (r.TlsCert != null && r.TlsCert.Valid)
                {
                    string tCls = r.TlsCert.IsExpired ? "tls-bad" : (r.TlsCert.ExpiringSoon ? "tls-warn" : "tls-ok");
                    string tip = "CN=" + r.TlsCert.Subject + " | Issuer=" + r.TlsCert.Issuer + " | Exp=" + r.TlsCert.ExpiryDate;
                    if (r.TlsCert.IsExpired)
                        sb.Append("<td class=\"").Append(tCls).Append("\" title=\"").Append(Enc(tip)).Append("\"><span data-i=\"tlsExpired\">").Append(Enc(AppCtx.WT(initLang, "tlsExpired"))).Append("</span> (").Append(Enc(r.TlsCert.ExpiryDate)).Append(")</td>");
                    else
                        sb.Append("<td class=\"").Append(tCls).Append("\" title=\"").Append(Enc(tip)).Append("\">").Append(Enc(r.TlsCert.ExpiryDate)).Append(" (<span data-days=\"").Append(r.TlsCert.DaysLeft).Append("\">").Append(Enc(AppCtx.WT(initLang, "tlsSoon", r.TlsCert.DaysLeft))).Append("</span>)</td>");
                }
                else sb.Append("<td>-</td>");

                sb.Append("<td>").Append(Enc(r.Banner)).Append("</td>");
                if (r.IsUnknown) sb.Append("<td class=\"tag-unk\" data-i=\"diffTagUnk\">").Append(Enc(AppCtx.WT(initLang, "diffTagUnk"))).Append("</td>");
                else if (r.Trusted) sb.Append("<td class=\"tag-trust\" data-i=\"diffTagTrusted\">").Append(Enc(AppCtx.WT(initLang, "diffTagTrusted"))).Append("</td>");
                else if (r.IsNew) sb.Append("<td class=\"tag-new\" data-i=\"diffTagNew\">").Append(Enc(AppCtx.WT(initLang, "diffTagNew"))).Append("</td>");
                else sb.Append("<td>-</td>");
                sb.AppendLine("</tr>");
            }

            sb.AppendLine("</tbody></table><div class=\"empty\" id=\"emptyMsg\" data-i=\"noMatches\">" + Enc(AppCtx.WT(initLang, "noMatches")) + "</div></div></div>");
            sb.AppendLine("<div class=\"ftr\"><span id=\"ftrBy\"></span><div class=\"ftr-right\"><span><a href=\"https://github.com/abdullah-erturk/Network-Inventory-Scanner\" target=\"_blank\" rel=\"noopener\">github.com/abdullah-erturk/Network-Inventory-Scanner</a> &nbsp;·&nbsp; <a href=\"https://erturk-dev.netlify.app\" target=\"_blank\" rel=\"noopener\">erturk-dev.netlify.app</a></span><a class=\"bmc\" href=\"https://buymeacoffee.com/abdullaherturk\" target=\"_blank\" rel=\"noopener\" title=\"buymeacoffee.com/abdullaherturk\"><svg viewBox=\"0 0 24 24\" fill=\"none\"><path d=\"M5 10h11l-1.3 9.2A2 2 0 0 1 12.7 21H8.3a2 2 0 0 1-2-1.8L5 10z\" fill=\"#0D0C22\"/><path d=\"M16 11.5h1.5a2.5 2.5 0 0 1 0 5H15.4\" stroke=\"#0D0C22\" stroke-width=\"2\" stroke-linecap=\"round\"/><path d=\"M8.5 7.5c-.7-1 .7-2 0-3M12 7.5c-.7-1 .7-2 0-3\" stroke=\"#0D0C22\" stroke-width=\"1.8\" stroke-linecap=\"round\"/></svg>Buy me a coffee</a></div></div>");
            sb.AppendLine("</div>");

            sb.AppendLine("<script>");
            sb.AppendLine("const I18N = " + i18nJson + ";");
            sb.AppendLine("const META = " + metaJson + ";");
            sb.AppendLine(@"let curLang = I18N[META.lang] ? META.lang : 'en', curFilter = 'all', sortCol = 1, sortAsc = true;
function t(k){let s=(I18N[curLang]&&I18N[curLang][k])||(I18N.en&&I18N.en[k])||k;for(let i=1;i<arguments.length;i++)s=s.replace('{'+(i-1)+'}',arguments[i]);return s;}
function renderDiff(){const el=document.getElementById('diffBody');el.textContent='';if(!META.diffHasPrev){el.textContent=t('diffFirst');return;}const add=(Array.isArray(META.diffAdded)?META.diffAdded:[]).filter(Boolean),rem=(Array.isArray(META.diffRemoved)?META.diffRemoved:[]).filter(Boolean);if(!add.length&&!rem.length){el.textContent=t('diffSame');return;}if(add.length){const sp=document.createElement('div'),b=document.createElement('span');b.className='add';b.textContent='+ '+t('diffAdded')+' ('+add.length+'): ';sp.appendChild(b);sp.appendChild(document.createTextNode(add.join(', ')));el.appendChild(sp);}if(rem.length){const sp=document.createElement('div'),b=document.createElement('span');b.className='rem';b.textContent='- '+t('diffRemoved')+' ('+rem.length+'): ';sp.appendChild(b);sp.appendChild(document.createTextNode(rem.join(', ')));el.appendChild(sp);}}
const SVG_SUN='<svg viewBox=""0 0 24 24"" fill=""none"" stroke=""currentColor"" stroke-width=""2"" stroke-linecap=""round"" stroke-linejoin=""round""><circle cx=""12"" cy=""12"" r=""4""/><path d=""M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41""/></svg>';
const SVG_MOON='<svg viewBox=""0 0 24 24"" fill=""none"" stroke=""currentColor"" stroke-width=""2"" stroke-linecap=""round"" stroke-linejoin=""round""><path d=""M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z""/></svg>';
function applyTheme(th){document.documentElement.setAttribute('data-theme',th);const b=document.getElementById('btnTheme'),tip=th==='light'?t('btnThemeDark'):t('btnThemeLight');b.innerHTML=th==='light'?SVG_MOON:SVG_SUN;b.title=tip;b.setAttribute('aria-label',tip);}
function applyFilter(){const q=document.getElementById('q').value.trim().toLowerCase(),rows=Array.from(document.querySelectorAll('#tbl tbody tr'));let shown=0;rows.forEach(tr=>{let ok=true;if(curFilter==='new')ok=tr.getAttribute('data-new')==='1';else if(curFilter==='printer')ok=tr.getAttribute('data-printer')==='1';else if(curFilter==='unknown')ok=tr.getAttribute('data-unknown')==='1';else if(curFilter!=='all')ok=tr.getAttribute('data-risk')===curFilter;if(ok&&q)ok=tr.textContent.toLowerCase().indexOf(q)>=0;tr.style.display=ok?'':'none';if(ok)shown++;});document.getElementById('cntLbl').textContent=t('showingCount',shown,rows.length);document.getElementById('emptyMsg').style.display=shown===0?'block':'none';}
function ipNum(ip){const p=ip.split('.');return p.length===4?(((+p[0]<<24)>>>0)+((+p[1]<<16)>>>0)+((+p[2]<<8)>>>0)+(+p[3]>>>0)):0;}
function sortTable(col){if(sortCol===col)sortAsc=!sortAsc;else{sortCol=col;sortAsc=true;}const tb=document.querySelector('#tbl tbody'),rows=Array.from(tb.querySelectorAll('tr'));rows.sort((a,b)=>{if(col===0)return sortAsc?(+a.getAttribute('data-no')-+b.getAttribute('data-no')):(+b.getAttribute('data-no')-+a.getAttribute('data-no'));if(col===1)return sortAsc?(ipNum(a.getAttribute('data-ip'))-ipNum(b.getAttribute('data-ip'))):(ipNum(b.getAttribute('data-ip'))-ipNum(a.getAttribute('data-ip')));const va=(a.cells[col]?a.cells[col].textContent:'').toLowerCase(),vb=(b.cells[col]?b.cells[col].textContent:'').toLowerCase();return sortAsc?va.localeCompare(vb):vb.localeCompare(va);});rows.forEach(r=>tb.appendChild(r));document.querySelectorAll('#tbl thead th .arw').forEach((s,i)=>{s.textContent=i===col?(sortAsc?'\u25B2':'\u25BC'):'';});}
function renderCharts(){const tot=Math.max(1,META.total||0),C=2*Math.PI*36,segs=[{k:'riskHigh',v:META.high||0,c:'var(--bad)'},{k:'riskMed',v:META.medium||0,c:'var(--warn)'},{k:'riskLow',v:META.low||0,c:'var(--ok)'}];let off=0,cir='';segs.forEach(s=>{if(s.v<=0)return;const len=(s.v/tot)*C;cir+='<circle cx=""46"" cy=""46"" r=""36"" fill=""none"" stroke=""'+s.c+'"" stroke-width=""11"" stroke-dasharray=""'+len.toFixed(1)+' '+C.toFixed(1)+'"" stroke-dashoffset=""'+(-off).toFixed(1)+'""/>';off+=len;});document.getElementById('chRisk').innerHTML='<svg width=""92"" height=""92"" viewBox=""0 0 92 92"" style=""transform:rotate(-90deg);flex-shrink:0""><circle cx=""46"" cy=""46"" r=""36"" fill=""none"" stroke=""var(--grid-line)"" stroke-width=""11""/>'+cir+'</svg><div class=""leg"" id=""chRiskLeg""></div>';const leg=document.getElementById('chRiskLeg');segs.forEach(s=>{const it=document.createElement('div');it.className='leg-it';const dt=document.createElement('span');dt.className='dot';dt.style.background=s.c;const tx=document.createElement('span');tx.textContent=t(s.k)+': '+s.v;it.appendChild(dt);it.appendChild(tx);leg.appendChild(it);});const rb=(id,arr)=>{const box=document.getElementById(id);box.textContent='';const list=Array.isArray(arr)?arr:[];const mx=Math.max(1,...list.map(x=>x.count||0));list.forEach(x=>{const r=document.createElement('div');r.className='hb-row';const n=document.createElement('span');n.className='hb-nm';n.textContent=x.name;n.title=x.name;const tr=document.createElement('span');tr.className='hb-tr';const fl=document.createElement('span');fl.className='hb-fl';fl.style.width=Math.round(((x.count||0)/mx)*100)+'%';tr.appendChild(fl);const v=document.createElement('span');v.className='hb-v';v.textContent=x.count;r.appendChild(n);r.appendChild(tr);r.appendChild(v);box.appendChild(r);});};rb('chOS',META.osStats);rb('chVen',META.vendorStats);}
function applyLang(c){if(!I18N[c])c='en';curLang=c;document.documentElement.lang=c;document.title=t('docTitle')+' \u2014 '+META.target;document.getElementById('tDocTitle').textContent=t('docTitle');document.getElementById('tSub').textContent=t('subtitle');document.getElementById('btnPrint').textContent=t('btnPrint');document.getElementById('q').placeholder=t('phSearch');document.getElementById('ftrBy').textContent=t('footerBy',META.version);document.querySelectorAll('[data-i]').forEach(e=>{e.textContent=t(e.getAttribute('data-i'));});document.querySelectorAll('[data-pages]').forEach(e=>{e.textContent=t('pagesLbl',e.getAttribute('data-pages'));});document.querySelectorAll('[data-days]').forEach(e=>{e.textContent=t('tlsSoon',e.getAttribute('data-days'));});applyTheme(document.documentElement.getAttribute('data-theme')||'dark');renderDiff();renderCharts();applyFilter();}
document.getElementById('langSel').addEventListener('change',e=>applyLang(e.target.value));
document.getElementById('btnTheme').addEventListener('click',()=>{applyTheme(document.documentElement.getAttribute('data-theme')==='light'?'dark':'light');});
document.getElementById('q').addEventListener('input',applyFilter);
document.querySelectorAll('#pills .pill').forEach(b=>b.addEventListener('click',()=>{document.querySelectorAll('#pills .pill').forEach(x=>x.classList.remove('active'));b.classList.add('active');curFilter=b.getAttribute('data-f');applyFilter();}));
document.querySelectorAll('#tbl thead th').forEach(th=>th.addEventListener('click',()=>sortTable(+th.getAttribute('data-col'))));
applyLang(curLang);
</script></body></html>");
            return sb.ToString();
        }

        public static string BuildCsvReport(List<HostResult> rows)
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("\"No\",\"IPAddress\",\"Hostname\",\"Alias\",\"Location\",\"Trusted\",\"MACAddress\",\"Vendor\",\"OS\",\"TTL\",\"LatencyMs\",\"OpenPorts\",\"Risk\",\"Toner\",\"PageCount\",\"TlsExpiry\",\"Discovery\",\"Banner\",\"IsNew\"");
            int i = 0;
            foreach (HostResult r in rows)
            {
                i++;
                string ports = (r.OpenPorts != null && r.OpenPorts.Count > 0) ? string.Join(";", r.OpenPorts) : "None";
                sb.AppendLine(string.Join(",", new string[] {
                    i.ToString(CultureInfo.InvariantCulture),
                    AppCtx.CsvEscape(r.IPAddress),
                    AppCtx.CsvEscape(AppCtx.ProtectCsv(r.Hostname)),
                    AppCtx.CsvEscape(AppCtx.ProtectCsv(r.Alias)),
                    AppCtx.CsvEscape(AppCtx.ProtectCsv(r.Location)),
                    r.Trusted ? "True" : "False",
                    AppCtx.CsvEscape(r.MACAddress),
                    AppCtx.CsvEscape(AppCtx.ProtectCsv(r.Vendor)),
                    AppCtx.CsvEscape(AppCtx.ProtectCsv(r.OSGuess)),
                    r.TTL.ToString(CultureInfo.InvariantCulture),
                    r.LatencyMs.ToString(CultureInfo.InvariantCulture),
                    AppCtx.CsvEscape(AppCtx.ProtectCsv(ports)),
                    AppCtx.CsvEscape(r.Risk),
                    AppCtx.CsvEscape(AppCtx.ProtectCsv(r.TonerSummary)),
                    r.PageCount >= 0 ? r.PageCount.ToString(CultureInfo.InvariantCulture) : "\"\"",
                    AppCtx.CsvEscape(r.TlsCert != null && r.TlsCert.Valid ? r.TlsCert.ExpiryDate : ""),
                    AppCtx.CsvEscape(AppCtx.ProtectCsv(r.Discovery)),
                    AppCtx.CsvEscape(AppCtx.ProtectCsv(r.Banner)),
                    r.IsNew ? "True" : "False"
                }));
            }
            return sb.ToString();
        }

        public static string BuildJsonReport(List<HostResult> rows, string targetKey, string nowStr)
        {
            Dictionary<string, object> snap = new Dictionary<string, object>
            {
                { "Tool", AppCtx.AppName + " " + AppCtx.AppVerText },
                { "Generated", nowStr },
                { "Target", targetKey ?? "" },
                { "Total", rows.Count },
                { "Hosts", rows.Select(r => AppCtx.ToWebRow(r)).ToList() }
            };
            return AppCtx.Json.Serialize(snap);
        }

        public static string BuildTxtReport(List<HostResult> rows, string targetKey, string nowStr)
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine(AppCtx.AppName + " " + AppCtx.AppVerText + " - Network Inventory Report");
            sb.AppendLine("Generated: " + nowStr);
            sb.AppendLine("Target:    " + targetKey);
            sb.AppendLine("Hosts:     " + rows.Count);
            if (AppCtx.DiffHasPrev)
            {
                List<string> parts = new List<string>();
                if (AppCtx.DiffAdded.Count > 0) parts.Add("+NEW: " + string.Join(", ", AppCtx.DiffAdded));
                if (AppCtx.DiffRemoved.Count > 0) parts.Add("-GONE: " + string.Join(", ", AppCtx.DiffRemoved));
                sb.AppendLine("Diff:      " + (parts.Count > 0 ? string.Join(" | ", parts) : AppCtx.T("dtDiffSame")));
            }
            sb.AppendLine(new string('=', 115));
            sb.AppendLine(string.Format("{0,-4} {1,-16} {2,-24} {3,-18} {4,-14} {5,-18} {6,-8} {7}",
                "#", "IP", "Hostname", "MAC", "Vendor", "OS", "Risk", "Ports / Banner"));
            sb.AppendLine(new string('-', 115));
            int i = 0;
            foreach (HostResult r in rows)
            {
                i++;
                string hn = !string.IsNullOrEmpty(r.Alias) ? (r.Alias + " (" + r.Hostname + ")") : r.Hostname;
                if (hn.Length > 23) hn = hn.Substring(0, 22) + "~";
                string ports = (r.OpenPorts != null && r.OpenPorts.Count > 0) ? string.Join(",", r.OpenPorts) : "None";
                string tail = ports + (string.IsNullOrEmpty(r.Banner) ? "" : (" | " + r.Banner));
                sb.AppendLine(string.Format("{0,-4} {1,-16} {2,-24} {3,-18} {4,-14} {5,-18} {6,-8} {7}",
                    i, r.IPAddress, hn, r.MACAddress, r.Vendor, r.OSGuess, r.Risk, tail));
            }
            return sb.ToString();
        }

        public static Dictionary<string, SnapshotHost> ReadSnapshotFile(string path)
        {
            Dictionary<string, SnapshotHost> map = new Dictionary<string, SnapshotHost>(StringComparer.OrdinalIgnoreCase);
            string ext = Path.GetExtension(path).ToLowerInvariant();
            if (ext == ".json")
            {
                string raw = File.ReadAllText(path, Encoding.UTF8);
                object obj = AppCtx.Json.DeserializeObject(raw);
                System.Collections.IEnumerable arr = null;
                if (obj is Dictionary<string, object>)
                {
                    Dictionary<string, object> d = (Dictionary<string, object>)obj;
                    if (d.ContainsKey("Hosts")) arr = d["Hosts"] as System.Collections.IEnumerable;
                }
                else if (obj is System.Collections.IEnumerable) arr = (System.Collections.IEnumerable)obj;
                if (arr != null)
                {
                    foreach (object item in arr)
                    {
                        Dictionary<string, object> r = item as Dictionary<string, object>;
                        if (r == null) continue;
                        string ip = AppCtx.GetStr(r, "IPAddress", "");
                        if (string.IsNullOrEmpty(ip)) continue;
                        string ports = "";
                        object op;
                        if (r.TryGetValue("OpenPorts", out op) && op is System.Collections.IEnumerable && !(op is string))
                            ports = string.Join(",", ((System.Collections.IEnumerable)op).Cast<object>().Select(x => Convert.ToString(x)));
                        else if (op != null) ports = Convert.ToString(op);
                        map[ip] = new SnapshotHost
                        {
                            IP = ip,
                            Host = AppCtx.GetStr(r, "Hostname", ""),
                            MAC = AppCtx.GetStr(r, "MACAddress", ""),
                            OS = AppCtx.GetStr(r, "OS", ""),
                            Ports = ports,
                            Risk = AppCtx.GetStr(r, "Risk", ""),
                            Toner = AppCtx.GetStr(r, "Toner", "")
                        };
                    }
                }
            }
            else
            {
                foreach (Dictionary<string, string> r in AppCtx.ReadCsvFile(path))
                {
                    string ip;
                    if (!r.TryGetValue("IPAddress", out ip) || string.IsNullOrEmpty(ip)) continue;
                    string hn = "", mac = "", os = "", pt = "", rk = "", tn = "";
                    r.TryGetValue("Hostname", out hn); r.TryGetValue("MACAddress", out mac);
                    r.TryGetValue("OS", out os); r.TryGetValue("OpenPorts", out pt);
                    r.TryGetValue("Risk", out rk); r.TryGetValue("Toner", out tn);
                    map[ip] = new SnapshotHost { IP = ip, Host = hn ?? "", MAC = mac ?? "", OS = os ?? "", Ports = (pt ?? "").Replace(';', ','), Risk = rk ?? "", Toner = tn ?? "" };
                }
            }
            return map;
        }
    }
}
