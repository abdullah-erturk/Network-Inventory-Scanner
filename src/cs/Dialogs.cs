using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Forms;
using NetScanUI;

namespace NetScanApp
{
    internal static class Dialogs
    {
        public static readonly Dictionary<int, string> ServiceNames = new Dictionary<int, string>
        {
            { 20,"FTP-Data" }, { 21,"FTP" }, { 22,"SSH" }, { 23,"Telnet" }, { 25,"SMTP" }, { 53,"DNS" }, { 67,"DHCP" },
            { 80,"HTTP" }, { 88,"Kerberos" }, { 110,"POP3" }, { 111,"RPCBind" }, { 123,"NTP" }, { 135,"MSRPC" },
            { 137,"NetBIOS" }, { 139,"SMB-NB" }, { 143,"IMAP" }, { 161,"SNMP" }, { 389,"LDAP" }, { 443,"HTTPS" },
            { 445,"SMB" }, { 465,"SMTPS" }, { 514,"Syslog" }, { 515,"LPD" }, { 548,"AFP" }, { 554,"RTSP" },
            { 587,"SMTP-Sub" }, { 631,"IPP" }, { 636,"LDAPS" }, { 873,"Rsync" }, { 993,"IMAPS" }, { 995,"POP3S" },
            { 1433,"MSSQL" }, { 1521,"Oracle" }, { 1883,"MQTT" }, { 2049,"NFS" }, { 3306,"MySQL" }, { 3389,"RDP" },
            { 5000,"UPnP/API" }, { 5432,"PostgreSQL" }, { 5900,"VNC" }, { 5985,"WinRM" }, { 5986,"WinRM-S" },
            { 6379,"Redis" }, { 8000,"HTTP-Alt" }, { 8080,"HTTP-Proxy" }, { 8443,"HTTPS-Alt" }, { 9100,"JetDirect" }
        };

        public static T Ctl<T>(Control parent, int x, int y, int w, int h) where T : Control, new()
        {
            T c = new T();
            Theme.Place(c, x, y, w, h);
            parent.Controls.Add(c);
            return c;
        }

        public static Label Text(Control parent, int x, int y, int w, int h, Font font, Color color)
        {
            Label l = new Label();
            l.BackColor = Color.Transparent;
            l.AutoSize = false;
            l.UseMnemonic = false;
            l.Font = font;
            l.ForeColor = color;
            Theme.Place(l, x, y, w, h);
            parent.Controls.Add(l);
            return l;
        }

        public static Label Caption(Control parent, int x, int y, int w)
        {
            return Text(parent, x, y, w, 18, Theme.Small, Theme.Dim);
        }

        public static AppForm NewDialog(string title, string sub, int w, int h)
        {
            AppForm d = new AppForm();
            d.Title = title;
            d.Subtitle = sub ?? "";
            d.Text = title;
            d.StartPosition = FormStartPosition.CenterParent;
            d.ShowInTaskbar = false;
            d.KeyPreview = true;
            d.SetDesignSize(w, h);
            return d;
        }

        public static DialogResult ShowMsg(Form owner, string text, string kind, bool askYesNo)
        {
            AppForm d = new AppForm();
            d.Header = false;
            d.Text = kind == "error" ? AppCtx.T("msgErrTitle") : (kind == "warn" ? AppCtx.T("msgWarnTitle") : (kind == "ask" ? AppCtx.T("msgAskTitle") : AppCtx.T("msgInfoTitle")));
            d.StartPosition = FormStartPosition.CenterParent;
            d.ShowInTaskbar = false;
            d.KeyPreview = true;
            d.SetDesignSize(480, 210);

            Color icCol = kind == "error" ? Theme.Danger : (kind == "warn" ? Theme.Warn : Theme.Accent2);
            string glyph = kind == "error" ? "\u2715" : (kind == "warn" ? "!" : (kind == "ask" ? "?" : "i"));
            Panel badge = new Panel();
            badge.BackColor = Color.Transparent;
            Theme.Place(badge, 24, 28, 36, 36);
            badge.Paint += delegate(object s, PaintEventArgs e)
            {
                e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
                Rectangle rc = new Rectangle(1, 1, badge.Width - 3, badge.Height - 3);
                using (SolidBrush br = new SolidBrush(Color.FromArgb(40, icCol))) e.Graphics.FillEllipse(br, rc);
                using (Pen pn = new Pen(icCol, 1.5f)) e.Graphics.DrawEllipse(pn, rc);
                TextRenderer.DrawText(e.Graphics, glyph, Theme.Head, rc, icCol, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
            };
            d.Controls.Add(badge);

            Label lbl = Text(d, 74, 26, 382, 108, Theme.Body, Theme.Text);
            lbl.Text = text ?? "";

            if (askYesNo)
            {
                FlatButton bNo = Ctl<FlatButton>(d, 224, 152, 112, 36); bNo.Text = AppCtx.T("btnNo");
                FlatButton bYes = Ctl<FlatButton>(d, 344, 152, 112, 36); bYes.Text = AppCtx.T("btnYes"); bYes.Primary = true;
                bNo.Click += delegate { d.DialogResult = DialogResult.No; d.Close(); };
                bYes.Click += delegate { d.DialogResult = DialogResult.Yes; d.Close(); };
                d.KeyDown += delegate(object s, KeyEventArgs e) { if (e.KeyCode == Keys.Escape) { d.DialogResult = DialogResult.No; d.Close(); } };
            }
            else
            {
                FlatButton bOk = Ctl<FlatButton>(d, 344, 152, 112, 36); bOk.Text = AppCtx.T("btnOK"); bOk.Primary = true;
                bOk.Click += delegate { d.DialogResult = DialogResult.OK; d.Close(); };
                d.KeyDown += delegate(object s, KeyEventArgs e) { if (e.KeyCode == Keys.Escape || e.KeyCode == Keys.Return) { d.DialogResult = DialogResult.OK; d.Close(); } };
            }
            DialogResult res = owner != null ? d.ShowDialog(owner) : d.ShowDialog();
            d.Dispose();
            return res;
        }

        public static void ShowRdpDialog(Form owner, string targetIp)
        {
            if (string.IsNullOrEmpty(targetIp)) return;
            AppForm d = NewDialog(AppCtx.T("dlgRdp"), AppCtx.T("rdpSub", targetIp), 440, 262);
            Card card = Ctl<Card>(d, 20, 80, 400, 108);
            Caption(card, 18, 18, 364).Text = AppCtx.T("rdpPortLbl");
            Field fP = Ctl<Field>(card, 18, 42, 364, 36); fP.Text = "3389";
            FlatButton bCan = Ctl<FlatButton>(d, 184, 204, 114, 38); bCan.Text = AppCtx.T("btnCancelDlg");
            FlatButton bGo = Ctl<FlatButton>(d, 306, 204, 114, 38); bGo.Text = AppCtx.T("rdpConnect"); bGo.Primary = true;

            Action doConnect = delegate
            {
                string raw = fP.Text.Trim();
                if (raw.Length == 0) raw = "3389";
                int pNum;
                if (!int.TryParse(raw, out pNum) || pNum < 1 || pNum > 65535)
                {
                    ShowMsg(d, AppCtx.T("rdpBadPort"), "warn", false);
                    fP.Box.Focus(); fP.Box.SelectAll();
                    return;
                }
                d.Close();
                try
                {
                    string mstsc = Environment.ExpandEnvironmentVariables(@"%SystemRoot%\System32\mstsc.exe");
                    AppCtx.StartExternalApp(mstsc, "/v:" + targetIp + ":" + pNum);
                }
                catch (Exception ex) { ShowMsg(owner, ex.Message, "error", false); }
            };

            bCan.Click += delegate { d.Close(); };
            bGo.Click += delegate { doConnect(); };
            fP.Box.KeyDown += delegate(object s, KeyEventArgs e) { if (e.KeyCode == Keys.Return) { e.SuppressKeyPress = true; doConnect(); } };
            d.KeyDown += delegate(object s, KeyEventArgs e) { if (e.KeyCode == Keys.Escape) d.Close(); };
            d.Shown += delegate { fP.Box.Focus(); fP.Box.SelectAll(); };
            d.ShowDialog(owner);
            d.Dispose();
        }

        public static void ShowDetailsDialog(Form owner, HostResult r, Action onChanged)
        {
            if (r == null) return;
            string ports = (r.OpenPorts != null && r.OpenPorts.Count > 0) ? string.Join(", ", r.OpenPorts) : AppCtx.T("none");
            string banner = string.IsNullOrEmpty(r.Banner) ? AppCtx.T("none") : r.Banner;
            string pingStr = r.PingBlocked ? AppCtx.T("detPingBlocked") : AppCtx.T("detTtlMs", r.TTL, r.LatencyMs);
            List<PrinterSupply> sups = r.Supplies ?? new List<PrinterSupply>();
            List<PrinterSupply> showSups = sups.Take(6).ToList();
            bool hasToner = showSups.Count > 0 || r.PageCount >= 0;

            List<string[]> pairs = new List<string[]>
            {
                new string[] { AppCtx.T("colIP"), r.IPAddress, "text" },
                new string[] { AppCtx.T("colHost"), r.Hostname, "text" },
                new string[] { AppCtx.T("colMAC"), r.MACAddress, "text" },
                new string[] { AppCtx.T("colVendor"), r.Vendor, "text" },
                new string[] { AppCtx.T("colOS"), r.OSGuess, "text" },
                new string[] { AppCtx.T("detPing"), pingStr, "text" },
                new string[] { AppCtx.T("colPorts"), ports, "text" },
                new string[] { AppCtx.T("colRisk"), AppCtx.GetRiskLabel(r.Risk) + " (" + r.RiskScore + ")", "risk" }
            };
            if (!string.IsNullOrEmpty(r.Discovery)) pairs.Add(new string[] { AppCtx.T("detDiscovery"), r.Discovery, "acc" });
            if (r.TlsCert != null && r.TlsCert.Valid)
            {
                string st = r.TlsCert.IsExpired ? AppCtx.T("detTlsExp", r.TlsCert.ExpiryDate) : AppCtx.T("detTlsValid", r.TlsCert.ExpiryDate, r.TlsCert.DaysLeft);
                string tk = r.TlsCert.IsExpired ? "bad" : (r.TlsCert.ExpiringSoon ? "warn" : "ok");
                pairs.Add(new string[] { AppCtx.T("detTls"), r.TlsCert.Subject + " · " + st, tk });
            }
            if (!string.IsNullOrEmpty(r.Alias) || r.Trusted || r.IsUnknown || !string.IsNullOrEmpty(r.Note))
            {
                List<string> p = new List<string>();
                if (!string.IsNullOrEmpty(r.Alias)) p.Add(r.Alias);
                if (!string.IsNullOrEmpty(r.Location)) p.Add("[" + r.Location + "]");
                if (r.Trusted) p.Add(AppCtx.T("detTrusted")); else if (r.IsUnknown) p.Add(AppCtx.T("detUnauthorized"));
                if (!string.IsNullOrEmpty(r.Note)) p.Add(r.Note);
                pairs.Add(new string[] { AppCtx.T("detInventory"), string.Join(" · ", p), r.IsUnknown ? "bad" : (r.Trusted ? "ok" : "text") });
            }

            int extraH = Math.Max(0, pairs.Count - 8) * 25;
            if (hasToner) { extraH += 34 + showSups.Count * 24; if (r.PageCount >= 0) extraH += 24; }
            int dlgH = Math.Min(740, 500 + extraH);
            int cardH = dlgH - 152;

            AppForm d = NewDialog(AppCtx.T("dlgDetails"), AppCtx.T("detSub", r.IPAddress), 640, dlgH);
            Card card = Ctl<Card>(d, 20, 80, 600, cardH);
            int y = 16;
            foreach (string[] pr in pairs)
            {
                Text(card, 18, y, 150, 22, Theme.Small, Theme.Dim).Text = pr[0];
                Color col = Theme.Text;
                if (pr[2] == "risk") col = r.Risk == "High" ? Theme.Danger : (r.Risk == "Medium" ? Theme.Warn : Theme.Ok);
                else if (pr[2] == "bad") col = Theme.Danger;
                else if (pr[2] == "warn") col = Theme.Warn;
                else if (pr[2] == "ok") col = Theme.Ok;
                else if (pr[2] == "acc") col = Theme.Accent2;
                Text(card, 172, y, 410, 22, Theme.Bold, col).Text = pr[1];
                y += 24;
            }
            if (hasToner)
            {
                y += 4;
                Caption(card, 18, y, 564).Text = AppCtx.T("detToner"); y += 20;
                if (r.PageCount >= 0)
                {
                    Text(card, 18, y, 150, 20, Theme.Small, Theme.Dim).Text = AppCtx.T("detPages");
                    Text(card, 172, y, 410, 20, Theme.Bold, Theme.Accent2).Text = string.Format(CultureInfo.CurrentCulture, "{0:N0}", r.PageCount);
                    y += 24;
                }
                foreach (PrinterSupply sup in showSups)
                {
                    TonerBar tb = Ctl<TonerBar>(card, 18, y, 564, 22);
                    tb.LabelText = sup.Name; tb.Percent = sup.Percent; tb.ColorKey = sup.ColorKey; tb.SupplyType = sup.SupplyType;
                    tb.ValueText = sup.Percent >= 0 ? (sup.Percent + "%") : (sup.Percent == -3 ? AppCtx.T("detTonerOk") : AppCtx.T("detTonerUnk"));
                    y += 24;
                }
                y += 4;
            }
            Caption(card, 18, y + 2, 564).Text = AppCtx.T("colBanner");
            RichTextBox txtB = new RichTextBox();
            txtB.ReadOnly = true; txtB.BorderStyle = BorderStyle.None; txtB.DetectUrls = false;
            txtB.BackColor = Theme.Field; txtB.ForeColor = Theme.Text; txtB.Font = Theme.Mono; txtB.Text = banner;
            Glass.DarkScroll(txtB); Theme.Place(txtB, 18, y + 22, 564, 38); card.Controls.Add(txtB);

            Caption(card, 18, y + 66, 564).Text = AppCtx.T("detRiskWhy");
            Dictionary<string, string> rMap = new Dictionary<string, string>
            {
                { "telnet","detRiskTelnet" }, { "ftp","detRiskFtp" }, { "rdp","detRiskRdp" }, { "smbc","detRiskSmbC" },
                { "vnc","detRiskVnc" }, { "redis","detRiskRedis" }, { "db","detRiskDb" }, { "tlsexp","detRiskTlsExp" }
            };
            List<string> rLines = new List<string>();
            if (r.RiskReasons != null)
                foreach (string rk in r.RiskReasons)
                    if (rMap.ContainsKey(rk)) rLines.Add("• " + AppCtx.T(rMap[rk]));
            Text(card, 18, y + 86, 564, Math.Max(36, cardH - y - 96), Theme.Small, Theme.Dim).Text =
                rLines.Count > 0 ? string.Join("\n", rLines) : AppCtx.T("detRiskNone");

            FlatButton btnCopy = Ctl<FlatButton>(d, 20, dlgH - 58, 136, 38); btnCopy.Text = AppCtx.T("mnuCopyRow");
            FlatButton btnEdit = Ctl<FlatButton>(d, 164, dlgH - 58, 220, 38); btnEdit.Text = AppCtx.T("mnuEditInv");
            FlatButton btnOk = Ctl<FlatButton>(d, 500, dlgH - 58, 120, 38); btnOk.Text = AppCtx.T("btnCloseDlg"); btnOk.Primary = true;
            bool openEdit = false;
            btnCopy.Click += delegate
            {
                try { Clipboard.SetText(string.Join("\t", new string[] { r.IPAddress, r.Hostname, r.MACAddress, r.Vendor, r.OSGuess, ports, r.Risk, r.TonerSummary, r.Banner })); }
                catch { }
            };
            btnEdit.Click += delegate { openEdit = true; d.Close(); };
            btnOk.Click += delegate { d.Close(); };
            d.KeyDown += delegate(object s, KeyEventArgs e) { if (e.KeyCode == Keys.Escape) d.Close(); };
            d.ShowDialog(owner);
            d.Dispose();

            if (openEdit && ShowEditInventoryForMac(owner, r.MACAddress, r.MACAddress + " · " + r.IPAddress, onChanged))
            {
                if (onChanged != null) onChanged();
            }
        }

        public static void ShowSettingsDialog(Form owner)
        {
            AppForm d = NewDialog(AppCtx.T("dlgSettings"), AppCtx.T("setSub"), 560, 490);
            Card card = Ctl<Card>(d, 20, 80, 520, 338);
            Caption(card, 18, 18, 484).Text = AppCtx.T("setPortPreset");
            Segmented segP = Ctl<Segmented>(card, 18, 38, 484, 30);
            segP.SetOptions(new string[] { AppCtx.T("setPresStd"), AppCtx.T("setPresExt"), AppCtx.T("setPresCustom") });
            segP.SelectedIndex = Math.Max(0, Math.Min(2, AppCtx.GetSettingInt("PortPreset", 0)));

            Caption(card, 18, 78, 484).Text = AppCtx.T("setCustomLbl");
            Field fPorts = Ctl<Field>(card, 18, 98, 484, 34);
            fPorts.Text = AppCtx.GetSetting("CustomPorts", "21,22,23,80,443,445,3306,3389,5900,8080,9100");
            fPorts.Enabled = segP.SelectedIndex == 2;
            segP.Changed += delegate { fPorts.Enabled = segP.SelectedIndex == 2; };

            Caption(card, 18, 144, 484).Text = AppCtx.T("setSnmpLbl");
            Field fSnmp = Ctl<Field>(card, 18, 164, 484, 34);
            fSnmp.Text = AppCtx.GetSetting("SnmpCommunity", "public");

            Toggle tRes = Ctl<Toggle>(card, 18, 214, 484, 24); tRes.Text = AppCtx.T("setTgResolve"); tRes.Checked = AppCtx.GetSettingInt("DoResolve", 1) != 0;
            Toggle tMdn = Ctl<Toggle>(card, 18, 244, 484, 24); tMdn.Text = AppCtx.T("setTgMdns"); tMdn.Checked = AppCtx.GetSettingInt("DoMdns", 1) != 0;
            Toggle tTls = Ctl<Toggle>(card, 18, 274, 484, 24); tTls.Text = AppCtx.T("setTgTls"); tTls.Checked = AppCtx.GetSettingInt("DoTls", 1) != 0;

            FlatButton bCan = Ctl<FlatButton>(d, 290, 432, 120, 38); bCan.Text = AppCtx.T("btnCancelDlg");
            FlatButton bSave = Ctl<FlatButton>(d, 420, 432, 120, 38); bSave.Text = AppCtx.T("btnOK"); bSave.Primary = true;
            bCan.Click += delegate { d.Close(); };
            bSave.Click += delegate
            {
                AppCtx.SetSetting("PortPreset", segP.SelectedIndex);
                AppCtx.SetSetting("CustomPorts", fPorts.Text.Trim());
                string comm = fSnmp.Text.Trim(); if (comm.Length == 0) comm = "public";
                AppCtx.SetSetting("SnmpCommunity", comm);
                AppCtx.SetSetting("DoResolve", tRes.Checked ? 1 : 0);
                AppCtx.SetSetting("DoMdns", tMdn.Checked ? 1 : 0);
                AppCtx.SetSetting("DoTls", tTls.Checked ? 1 : 0);
                d.Close();
                ShowMsg(owner, AppCtx.T("setSaved"), "info", false);
            };
            d.KeyDown += delegate(object s, KeyEventArgs e) { if (e.KeyCode == Keys.Escape) d.Close(); };
            d.ShowDialog(owner);
            d.Dispose();
        }

        public static bool ShowEditInventoryForMac(Form owner, string macRaw, string subLabel, Action onChanged)
        {
            string mac = (macRaw ?? "").ToUpperInvariant();
            if (string.IsNullOrEmpty(mac) || mac == "N/A")
            {
                ShowMsg(owner, AppCtx.T("invNoMac"), "warn", false);
                return false;
            }
            AppCtx.LoadInventory();
            InventoryEntry cur;
            if (!AppCtx.Inventory.TryGetValue(mac, out cur)) cur = new InventoryEntry { Trusted = true };

            AppForm d = NewDialog(AppCtx.T("dlgInv"), subLabel, 520, 400);
            Card card = Ctl<Card>(d, 20, 80, 480, 248);
            Caption(card, 18, 16, 444).Text = AppCtx.T("invAlias");
            Field f1 = Ctl<Field>(card, 18, 36, 444, 34); f1.Text = cur.Alias;
            Caption(card, 18, 80, 444).Text = AppCtx.T("invLocation");
            Field f2 = Ctl<Field>(card, 18, 100, 444, 34); f2.Text = cur.Location;
            Caption(card, 18, 144, 444).Text = AppCtx.T("invNote");
            Field f3 = Ctl<Field>(card, 18, 164, 444, 34); f3.Text = cur.Note;
            Toggle tT = Ctl<Toggle>(card, 18, 208, 444, 26); tT.Text = AppCtx.T("invTrusted"); tT.Checked = cur.Trusted;

            FlatButton bRem = Ctl<FlatButton>(d, 20, 342, 110, 38); bRem.Text = AppCtx.T("invRemove"); bRem.Enabled = AppCtx.Inventory.ContainsKey(mac);
            FlatButton bCan = Ctl<FlatButton>(d, 252, 342, 118, 38); bCan.Text = AppCtx.T("btnCancelDlg");
            FlatButton bSave = Ctl<FlatButton>(d, 380, 342, 120, 38); bSave.Text = AppCtx.T("btnOK"); bSave.Primary = true;
            bool changed = false;

            Action doSave = delegate
            {
                AppCtx.Inventory[mac] = new InventoryEntry { Alias = f1.Text.Trim(), Location = f2.Text.Trim(), Note = f3.Text.Trim(), Trusted = tT.Checked };
                AppCtx.SaveInventory();
                AppCtx.ApplyInventoryToRows(AppCtx.Results);
                if (onChanged != null) onChanged();
                changed = true;
                d.Close();
            };

            bRem.Click += delegate
            {
                AppCtx.Inventory.Remove(mac);
                AppCtx.SaveInventory();
                AppCtx.ApplyInventoryToRows(AppCtx.Results);
                if (onChanged != null) onChanged();
                changed = true;
                d.Close();
            };
            bCan.Click += delegate { d.Close(); };
            bSave.Click += delegate { doSave(); };
            foreach (Field fld in new Field[] { f1, f2, f3 })
                fld.Box.KeyDown += delegate(object s, KeyEventArgs e) { if (e.KeyCode == Keys.Return) { e.SuppressKeyPress = true; doSave(); } };
            d.KeyDown += delegate(object s, KeyEventArgs e) { if (e.KeyCode == Keys.Escape) d.Close(); };
            d.ShowDialog(owner);
            d.Dispose();
            return changed;
        }

        public static void ShowInventoryManagerDialog(Form owner, Action onChanged)
        {
            AppCtx.LoadInventory();
            if (AppCtx.Results.Count > 0) { AppCtx.ApplyInventoryToRows(AppCtx.Results); if (onChanged != null) onChanged(); }

            AppForm d = NewDialog(AppCtx.T("dlgInv"), AppCtx.T("invSub"), 720, 510);
            Card card = Ctl<Card>(d, 20, 80, 680, 356);
            Text(card, 18, 14, 644, 34, Theme.Small, Theme.Dim).Text = AppCtx.T("invHint");
            ThemedGrid ig = Ctl<ThemedGrid>(card, 18, 54, 644, 284);
            ig.MultiSelect = true;
            string[][] cols = {
                new[] { "MAC", AppCtx.T("colMAC"), "126" },
                new[] { "Alias", AppCtx.T("invColAlias"), "148" },
                new[] { "Location", AppCtx.T("invColLoc"), "114" },
                new[] { "Trusted", AppCtx.T("invColTrust"), "72" },
                new[] { "Note", AppCtx.T("invColNote"), "170" }
            };
            foreach (string[] cs in cols)
            {
                DataGridViewTextBoxColumn col = new DataGridViewTextBoxColumn { Name = cs[0], HeaderText = cs[1], Width = Theme.Px(int.Parse(cs[2])) };
                if (cs[0] == "Note") col.AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill;
                ig.Columns.Add(col);
            }
            FlatButton bTrustAll = Ctl<FlatButton>(d, 20, 450, 256, 38); bTrustAll.Text = AppCtx.T("invTrustAll"); bTrustAll.Enabled = AppCtx.Results.Count > 0;
            FlatButton bEdit = Ctl<FlatButton>(d, 284, 450, 96, 38); bEdit.Text = AppCtx.T("invEdit");
            FlatButton bRemove = Ctl<FlatButton>(d, 388, 450, 134, 38); bRemove.Text = AppCtx.T("invRemove");
            FlatButton bClose = Ctl<FlatButton>(d, 580, 450, 120, 38); bClose.Text = AppCtx.T("btnCloseDlg"); bClose.Primary = true;

            Action updRem = delegate
            {
                int cnt = ig.SelectedRows.Count;
                bEdit.Enabled = cnt == 1;
                bRemove.Enabled = cnt > 0;
                bRemove.Text = cnt > 1 ? (AppCtx.T("invRemove") + " (" + cnt + ")") : AppCtx.T("invRemove");
            };
            Action reload = delegate
            {
                ig.Rows.Clear();
                foreach (string mac in AppCtx.Inventory.Keys.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
                {
                    InventoryEntry e = AppCtx.Inventory[mac];
                    ig.Rows.Add(mac, e.Alias, e.Location, e.Trusted ? AppCtx.T("btnYes") : AppCtx.T("btnNo"), e.Note);
                }
                updRem();
            };
            Action editSel = delegate
            {
                if (ig.SelectedRows.Count != 1) return;
                string m = Convert.ToString(ig.SelectedRows[0].Cells[0].Value);
                if (!string.IsNullOrEmpty(m) && ShowEditInventoryForMac(d, m, m, onChanged)) reload();
            };
            Action remSel = delegate
            {
                if (ig.SelectedRows.Count == 0) return;
                List<string> macs = new List<string>();
                foreach (DataGridViewRow sr in ig.SelectedRows)
                {
                    string m = Convert.ToString(sr.Cells[0].Value);
                    if (!string.IsNullOrEmpty(m) && AppCtx.Inventory.ContainsKey(m) && !macs.Contains(m)) macs.Add(m);
                }
                if (macs.Count == 0) return;
                foreach (string m in macs) AppCtx.Inventory.Remove(m);
                AppCtx.SaveInventory(); AppCtx.ApplyInventoryToRows(AppCtx.Results);
                if (onChanged != null) onChanged();
                reload();
            };
            reload();

            ig.SelectionChanged += delegate { updRem(); };
            ig.CellDoubleClick += delegate(object s, DataGridViewCellEventArgs e)
            {
                if (e.RowIndex < 0) return;
                string m = Convert.ToString(ig.Rows[e.RowIndex].Cells[0].Value);
                if (!string.IsNullOrEmpty(m) && ShowEditInventoryForMac(d, m, m, onChanged)) reload();
            };
            ig.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.Control && e.KeyCode == Keys.A) { ig.SelectAll(); updRem(); e.SuppressKeyPress = true; e.Handled = true; }
                else if (e.KeyCode == Keys.Return) { editSel(); e.SuppressKeyPress = true; e.Handled = true; }
                else if (e.KeyCode == Keys.Delete) { remSel(); e.SuppressKeyPress = true; e.Handled = true; }
            };
            bTrustAll.Click += delegate
            {
                foreach (HostResult r in AppCtx.Results)
                {
                    string m = (r.MACAddress ?? "").ToUpperInvariant();
                    if (string.IsNullOrEmpty(m) || m == "N/A") continue;
                    InventoryEntry ex;
                    if (AppCtx.Inventory.TryGetValue(m, out ex)) ex.Trusted = true;
                    else AppCtx.Inventory[m] = new InventoryEntry { Alias = (!string.IsNullOrEmpty(r.Hostname) && r.Hostname != "N/A") ? r.Hostname : r.OSGuess, Trusted = true };
                }
                AppCtx.SaveInventory(); AppCtx.ApplyInventoryToRows(AppCtx.Results);
                if (onChanged != null) onChanged();
                reload();
                ShowMsg(d, AppCtx.T("invSaved", AppCtx.GetTrustedCount()), "info", false);
            };
            bEdit.Click += delegate { editSel(); };
            bRemove.Click += delegate { remSel(); };
            bClose.Click += delegate { d.Close(); };
            d.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.KeyCode == Keys.Escape) d.Close();
                else if (e.Control && e.KeyCode == Keys.A) { ig.SelectAll(); updRem(); e.SuppressKeyPress = true; e.Handled = true; }
                else if (e.KeyCode == Keys.Delete) { remSel(); e.SuppressKeyPress = true; e.Handled = true; }
            };
            d.ShowDialog(owner);
            d.Dispose();
        }

        public static void ShowWolDialog(Form owner, string initMac)
        {
            AppForm d = NewDialog(AppCtx.T("dlgWol"), AppCtx.T("wolSub"), 520, 350);
            Card card = Ctl<Card>(d, 20, 80, 480, 196);
            Caption(card, 18, 16, 444).Text = AppCtx.T("wolPick");
            DropField drp = Ctl<DropField>(card, 18, 36, 444, 34);
            List<string> labels = new List<string>();
            List<string> macs = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (HostResult r in AppCtx.Results)
            {
                if (!string.IsNullOrEmpty(r.MACAddress) && r.MACAddress != "N/A" && seen.Add(r.MACAddress))
                {
                    string n = !string.IsNullOrEmpty(r.Alias) ? r.Alias : (r.Hostname != "N/A" ? r.Hostname : r.IPAddress);
                    labels.Add(n + "  ·  " + r.MACAddress); macs.Add(r.MACAddress);
                }
            }
            foreach (KeyValuePair<string, InventoryEntry> kv in AppCtx.Inventory)
            {
                if (seen.Add(kv.Key))
                {
                    labels.Add((string.IsNullOrEmpty(kv.Value.Alias) ? kv.Key : kv.Value.Alias) + "  ·  " + kv.Key);
                    macs.Add(kv.Key);
                }
            }
            drp.SetItems(labels.ToArray(), labels.Count > 0 ? 0 : -1);

            Caption(card, 18, 80, 444).Text = AppCtx.T("wolMac");
            Field fMac = Ctl<Field>(card, 18, 100, 444, 32);
            fMac.Text = !string.IsNullOrEmpty(initMac) ? initMac : (macs.Count > 0 ? macs[0] : "");
            Caption(card, 18, 138, 444).Text = AppCtx.T("wolBcast");
            Field fBc = Ctl<Field>(card, 18, 158, 444, 30); fBc.Placeholder = "255.255.255.255";

            drp.Changed += delegate { if (drp.SelectedIndex >= 0 && drp.SelectedIndex < macs.Count) fMac.Text = macs[drp.SelectedIndex]; };
            FlatButton bClose = Ctl<FlatButton>(d, 252, 290, 118, 38); bClose.Text = AppCtx.T("btnCloseDlg");
            FlatButton bSend = Ctl<FlatButton>(d, 380, 290, 120, 38); bSend.Text = AppCtx.T("wolSend"); bSend.Primary = true;
            bClose.Click += delegate { d.Close(); };
            bSend.Click += delegate
            {
                string m = fMac.Text.Trim(), bc = fBc.Text.Trim();
                if (NetProbes.SendWakeOnLan(m, bc))
                {
                    AppCtx.EnqueueLog(AppCtx.T("wolSent", m));
                    ShowMsg(d, AppCtx.T("wolSent", m), "info", false);
                }
                else ShowMsg(d, AppCtx.T("wolBadMac"), "error", false);
            };
            d.KeyDown += delegate(object s, KeyEventArgs e) { if (e.KeyCode == Keys.Escape) d.Close(); };
            d.ShowDialog(owner);
            d.Dispose();
        }

        public static void ShowDiagDialog(Form owner, string targetIp)
        {
            AppForm d = NewDialog(AppCtx.T("dlgDiag"), AppCtx.T("diagSub", targetIp), 640, 490);
            Card card = Ctl<Card>(d, 20, 80, 600, 336);
            Segmented segM = Ctl<Segmented>(card, 18, 16, 320, 30);
            segM.SetOptions(new string[] { AppCtx.T("diagPing"), AppCtx.T("diagTrace") });
            FlatButton bRun = Ctl<FlatButton>(card, 464, 15, 118, 32); bRun.Text = AppCtx.T("diagStart"); bRun.Primary = true;

            RichTextBox box = new RichTextBox();
            box.ReadOnly = true; box.BorderStyle = BorderStyle.None; box.WordWrap = false; box.DetectUrls = false;
            box.BackColor = Theme.Field; box.ForeColor = Theme.Text; box.Font = Theme.Mono;
            Glass.DarkScroll(box); Theme.Place(box, 18, 56, 564, 264); card.Controls.Add(box);

            FlatButton bCopy = Ctl<FlatButton>(d, 20, 430, 140, 38); bCopy.Text = AppCtx.T("diagCopy");
            FlatButton bClose = Ctl<FlatButton>(d, 500, 430, 120, 38); bClose.Text = AppCtx.T("btnCloseDlg");

            LiveProc lp = new LiveProc();
            Timer tmr = new Timer { Interval = 120 };
            Action stopProc = delegate
            {
                tmr.Stop(); lp.Stop();
                bRun.Text = AppCtx.T("diagStart"); bRun.DangerStyle = false; bRun.Primary = true; segM.Enabled = true;
            };
            tmr.Tick += delegate
            {
                string chunk = lp.Drain();
                if (!string.IsNullOrEmpty(chunk)) { box.AppendText(chunk); box.SelectionStart = box.TextLength; box.ScrollToCaret(); }
                if (!lp.IsRunning) stopProc();
            };
            Action startProc = delegate
            {
                stopProc(); box.Clear();
                string exe = segM.SelectedIndex == 1 ? Environment.ExpandEnvironmentVariables(@"%windir%\System32\tracert.exe") : Environment.ExpandEnvironmentVariables(@"%windir%\System32\ping.exe");
                string arg = segM.SelectedIndex == 1 ? ("-d -w 1000 " + targetIp) : ("-t " + targetIp);
                try { lp.Start(exe, arg); bRun.Text = AppCtx.T("diagStop"); bRun.Primary = false; bRun.DangerStyle = true; segM.Enabled = false; tmr.Start(); }
                catch (Exception ex) { box.AppendText(ex.Message + "\r\n"); }
            };
            bRun.Click += delegate { if (lp.IsRunning) stopProc(); else startProc(); };
            bCopy.Click += delegate { try { if (box.TextLength > 0) Clipboard.SetText(box.Text); } catch { } };
            bClose.Click += delegate { d.Close(); };
            d.FormClosing += delegate { stopProc(); };
            d.KeyDown += delegate(object s, KeyEventArgs e) { if (e.KeyCode == Keys.Escape) d.Close(); };
            d.Shown += delegate { startProc(); };
            d.ShowDialog(owner);
            tmr.Dispose(); lp.Dispose(); d.Dispose();
        }

        public static void ShowDeepPortDialog(Form owner, string targetIp)
        {
            AppForm d = NewDialog(AppCtx.T("dlgDeep"), AppCtx.T("deepSub", targetIp), 600, 490);
            Card card = Ctl<Card>(d, 20, 80, 560, 336);
            Caption(card, 18, 14, 340).Text = AppCtx.T("deepRange");
            Field fRng = Ctl<Field>(card, 18, 34, 340, 32); fRng.Text = "1-1024";
            FlatButton bGo = Ctl<FlatButton>(card, 370, 34, 172, 32); bGo.Text = AppCtx.T("deepStart"); bGo.Primary = true;
            GlowBar gBar = Ctl<GlowBar>(card, 18, 76, 524, 8);
            Label lSt = Text(card, 18, 90, 524, 20, Theme.Small, Theme.Dim);

            RichTextBox box = new RichTextBox();
            box.ReadOnly = true; box.BorderStyle = BorderStyle.None; box.DetectUrls = false;
            box.BackColor = Theme.Field; box.ForeColor = Theme.Text; box.Font = Theme.Mono;
            Glass.DarkScroll(box); Theme.Place(box, 18, 114, 524, 206); card.Controls.Add(box);

            FlatButton bCopy = Ctl<FlatButton>(d, 20, 430, 140, 38); bCopy.Text = AppCtx.T("diagCopy");
            FlatButton bClose = Ctl<FlatButton>(d, 460, 430, 120, 38); bClose.Text = AppCtx.T("btnCloseDlg");

            AsyncPortScanner sc = new AsyncPortScanner();
            Timer tmr = new Timer { Interval = 120 };
            bool active = false; int p1 = 1, p2 = 1024;
            Action finish = delegate
            {
                tmr.Stop(); active = false;
                bGo.Text = AppCtx.T("deepStart"); bGo.DangerStyle = false; bGo.Primary = true; fRng.Enabled = true;
            };
            tmr.Tick += delegate
            {
                if (!active) return;
                int tot = sc.Total, done = sc.Scanned;
                gBar.Value = tot > 0 ? Math.Min(100, (int)Math.Round(done * 100.0 / tot)) : 0;
                lSt.Text = AppCtx.T("deepScanning", p1, p2, done, tot);
                if (sc.Done)
                {
                    finish(); gBar.Value = 100;
                    int[] open = sc.GetOpenPorts();
                    lSt.Text = AppCtx.T("deepDone", open.Length, sc.ElapsedSeconds.ToString("F2"));
                    lSt.ForeColor = open.Length > 0 ? Theme.Ok : Theme.Warn;
                    if (open.Length == 0) box.Text = AppCtx.T("deepNone");
                    else
                    {
                        StringBuilder sb = new StringBuilder();
                        foreach (int pt in open)
                        {
                            string svc; if (!ServiceNames.TryGetValue(pt, out svc)) svc = "Unknown";
                            sb.AppendFormat("TCP/{0,-6} OPEN   {1}\r\n", pt, svc);
                        }
                        box.Text = sb.ToString();
                    }
                }
            };
            bGo.Click += delegate
            {
                if (active) { sc.Cancel(); finish(); return; }
                Match m = Regex.Match(fRng.Text.Trim(), @"^(\d{1,5})\s*-\s*(\d{1,5})$");
                if (!m.Success) { ShowMsg(d, AppCtx.T("deepBadRange"), "warn", false); return; }
                p1 = int.Parse(m.Groups[1].Value); p2 = int.Parse(m.Groups[2].Value);
                if (p1 < 1 || p2 > 65535 || p1 > p2) { ShowMsg(d, AppCtx.T("deepBadRange"), "warn", false); return; }
                box.Clear(); gBar.Value = 0; lSt.ForeColor = Theme.Dim;
                bGo.Text = AppCtx.T("btnStop"); bGo.Primary = false; bGo.DangerStyle = true; fRng.Enabled = false;
                active = true; sc.Start(targetIp, p1, p2, 150, 128); tmr.Start();
            };
            bCopy.Click += delegate { try { if (box.TextLength > 0) Clipboard.SetText(box.Text); } catch { } };
            bClose.Click += delegate { d.Close(); };
            d.FormClosing += delegate { sc.Cancel(); tmr.Stop(); };
            d.KeyDown += delegate(object s, KeyEventArgs e) { if (e.KeyCode == Keys.Escape) d.Close(); };
            d.ShowDialog(owner);
            sc.Dispose(); tmr.Dispose(); d.Dispose();
        }

        public static void ShowWatchDialog(Form owner, Action onStart, Action onStop)
        {
            AppForm d = NewDialog(AppCtx.T("dlgWatch"), AppCtx.T("watchSub"), 500, 320);
            Card card = Ctl<Card>(d, 20, 80, 460, 166);
            Caption(card, 18, 18, 424).Text = AppCtx.T("watchInt");
            Segmented sI = Ctl<Segmented>(card, 18, 38, 424, 32);
            int[] mins = { 1, 5, 15, 30 };
            sI.SetOptions(new string[] { "1", "5", "15", "30" });
            int ci = Array.IndexOf(mins, AppCtx.WatchMin); sI.SelectedIndex = ci < 0 ? 1 : ci;
            Toggle tSnd = Ctl<Toggle>(card, 18, 86, 424, 26); tSnd.Text = AppCtx.T("watchSound"); tSnd.Checked = AppCtx.WatchSound;
            Label lCur = Text(card, 18, 124, 424, 22, Theme.Small, Theme.Accent2);
            if (AppCtx.WatchOn)
            {
                int rem = Math.Max(0, (int)(AppCtx.WatchNext - DateTime.Now).TotalSeconds);
                lCur.Text = AppCtx.T("watchActive", AppCtx.WatchMin, TimeSpan.FromSeconds(rem).ToString(@"mm\:ss"));
            }
            FlatButton bCan = Ctl<FlatButton>(d, 220, 260, 120, 38); bCan.Text = AppCtx.T("btnCloseDlg");
            FlatButton bGo = Ctl<FlatButton>(d, 350, 260, 130, 38);
            if (AppCtx.WatchOn) { bGo.Text = AppCtx.T("watchStop"); bGo.DangerStyle = true; }
            else { bGo.Text = AppCtx.T("watchStart"); bGo.Primary = true; }

            bCan.Click += delegate { d.Close(); };
            bGo.Click += delegate
            {
                if (AppCtx.WatchOn) { AppCtx.WatchOn = false; d.Close(); if (onStop != null) onStop(); }
                else { AppCtx.WatchMin = mins[sI.SelectedIndex]; AppCtx.WatchSound = tSnd.Checked; AppCtx.WatchOn = true; AppCtx.WatchNext = DateTime.Now.AddMinutes(AppCtx.WatchMin); d.Close(); if (onStart != null) onStart(); }
            };
            d.KeyDown += delegate(object s, KeyEventArgs e) { if (e.KeyCode == Keys.Escape) d.Close(); };
            d.ShowDialog(owner);
            d.Dispose();
        }

        public static void ShowCompareDialog(Form owner)
        {
            AppForm d = NewDialog(AppCtx.T("dlgCompare"), AppCtx.T("cmpSub"), 700, 540);
            Card card = Ctl<Card>(d, 20, 80, 660, 384);
            Caption(card, 18, 14, 480).Text = AppCtx.T("cmpFileA");
            Field fA = Ctl<Field>(card, 18, 34, 510, 32); fA.ReadOnly = true;
            FlatButton bA = Ctl<FlatButton>(card, 536, 34, 106, 32); bA.Text = AppCtx.T("cmpBrowse");

            Caption(card, 18, 74, 480).Text = AppCtx.T("cmpFileB");
            Field fB = Ctl<Field>(card, 18, 94, 374, 32); fB.ReadOnly = true;
            FlatButton bCur = Ctl<FlatButton>(card, 400, 94, 128, 32); bCur.Text = AppCtx.T("cmpUseCurrent"); bCur.Enabled = AppCtx.Results.Count > 0;
            FlatButton bB = Ctl<FlatButton>(card, 536, 94, 106, 32); bB.Text = AppCtx.T("cmpBrowse");

            Label lSum = Text(card, 18, 134, 500, 22, Theme.Bold, Theme.Accent2);
            FlatButton bRun = Ctl<FlatButton>(card, 536, 132, 106, 30); bRun.Text = AppCtx.T("cmpRun"); bRun.Primary = true;

            RichTextBox box = new RichTextBox();
            box.ReadOnly = true; box.BorderStyle = BorderStyle.None; box.WordWrap = false; box.DetectUrls = false;
            box.BackColor = Theme.Field; box.ForeColor = Theme.Text; box.Font = Theme.Mono;
            Glass.DarkScroll(box); Theme.Place(box, 18, 170, 624, 198); card.Controls.Add(box);

            FlatButton bCopy = Ctl<FlatButton>(d, 20, 478, 140, 38); bCopy.Text = AppCtx.T("diagCopy");
            FlatButton bClose = Ctl<FlatButton>(d, 560, 478, 120, 38); bClose.Text = AppCtx.T("btnCloseDlg");

            bool useCurB = AppCtx.Results.Count > 0;
            if (useCurB) fB.Text = "<CURRENT>";
            Func<string> pickSnap = delegate
            {
                using (OpenFileDialog of = new OpenFileDialog { Filter = "NetScan Snapshots (*.json;*.csv)|*.json;*.csv" })
                    return of.ShowDialog(d) == DialogResult.OK ? of.FileName : null;
            };
            bA.Click += delegate { string p = pickSnap(); if (p != null) fA.Text = p; };
            bB.Click += delegate { string p = pickSnap(); if (p != null) { fB.Text = p; useCurB = false; } };
            bCur.Click += delegate { fB.Text = "<CURRENT>"; useCurB = true; };
            bRun.Click += delegate
            {
                if (string.IsNullOrEmpty(fA.Text) || string.IsNullOrEmpty(fB.Text)) { ShowMsg(d, AppCtx.T("cmpNeedBoth"), "warn", false); return; }
                try
                {
                    Dictionary<string, SnapshotHost> mapA = Reports.ReadSnapshotFile(fA.Text);
                    Dictionary<string, SnapshotHost> mapB;
                    if (useCurB)
                    {
                        mapB = new Dictionary<string, SnapshotHost>(StringComparer.OrdinalIgnoreCase);
                        foreach (HostResult r in AppCtx.Results)
                            mapB[r.IPAddress] = new SnapshotHost { IP = r.IPAddress, Host = r.Hostname, MAC = r.MACAddress, OS = r.OSGuess, Ports = string.Join(",", r.OpenPorts), Risk = r.Risk, Toner = r.TonerSummary };
                    }
                    else mapB = Reports.ReadSnapshotFile(fB.Text);

                    List<string> allIps = mapA.Keys.Union(mapB.Keys, StringComparer.OrdinalIgnoreCase).OrderBy(ip => AppCtx.IPToLong(ip)).ToList();
                    List<string> added = new List<string>(), removed = new List<string>(), changed = new List<string>();
                    int same = 0;
                    foreach (string ip in allIps)
                    {
                        SnapshotHost a, b;
                        bool ha = mapA.TryGetValue(ip, out a), hb = mapB.TryGetValue(ip, out b);
                        if (!ha && hb) added.Add(string.Format("  + {0,-16} {1}  [{2}]  {3}", ip, b.Host, b.MAC, b.OS));
                        else if (ha && !hb) removed.Add(string.Format("  - {0,-16} {1}  [{2}]  {3}", ip, a.Host, a.MAC, a.OS));
                        else if (ha && hb)
                        {
                            List<string> df = new List<string>();
                            if (a.MAC != b.MAC) df.Add("MAC: " + a.MAC + " -> " + b.MAC);
                            if (a.Host != b.Host) df.Add("Host: " + a.Host + " -> " + b.Host);
                            if (a.Ports != b.Ports) df.Add("Ports: [" + a.Ports + "] -> [" + b.Ports + "]");
                            if (a.Risk != b.Risk) df.Add("Risk: " + a.Risk + " -> " + b.Risk);
                            if (a.Toner != b.Toner) df.Add("Toner: " + a.Toner + " -> " + b.Toner);
                            if (df.Count > 0) changed.Add(string.Format("  ~ {0,-16} {1}", ip, string.Join(" | ", df)));
                            else same++;
                        }
                    }
                    lSum.Text = AppCtx.T("cmpSummary", added.Count, removed.Count, changed.Count, same);
                    List<string> lines = new List<string>();
                    if (added.Count > 0) { lines.Add(AppCtx.T("cmpAddedHdr") + " (" + added.Count + ")"); lines.AddRange(added); lines.Add(""); }
                    if (removed.Count > 0) { lines.Add(AppCtx.T("cmpRemovedHdr") + " (" + removed.Count + ")"); lines.AddRange(removed); lines.Add(""); }
                    if (changed.Count > 0) { lines.Add(AppCtx.T("cmpChangedHdr") + " (" + changed.Count + ")"); lines.AddRange(changed); lines.Add(""); }
                    box.Text = lines.Count > 0 ? string.Join("\r\n", lines).TrimEnd() : AppCtx.T("cmpNoDiff");
                }
                catch (Exception ex) { ShowMsg(d, ex.Message, "error", false); }
            };
            bCopy.Click += delegate { try { if (box.TextLength > 0) Clipboard.SetText(box.Text); } catch { } };
            bClose.Click += delegate { d.Close(); };
            d.KeyDown += delegate(object s, KeyEventArgs e) { if (e.KeyCode == Keys.Escape) d.Close(); };
            d.ShowDialog(owner);
            d.Dispose();
        }

        public static void ShowAboutDialog(Form owner, ToolTip tip)
        {
            AppForm d = NewDialog(AppCtx.AppName, AppCtx.AppVerText, 640, 580);
            Card card = Ctl<Card>(d, 20, 80, 600, 424);
            Text(card, 18, 16, 400, 24, Theme.Bold, Theme.Text).Text = AppCtx.T("aboutBy");

            // Buy me a coffee 2x vector pill
            PictureBox bmc = new PictureBox { BackColor = Color.Transparent, SizeMode = PictureBoxSizeMode.Zoom, Cursor = Cursors.Hand };
            Bitmap img = new Bitmap(320, 64);
            using (Graphics g = Graphics.FromImage(img))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
                using (GraphicsPath gp = Theme.Round(new Rectangle(0, 0, 319, 63), 10))
                using (SolidBrush yb = new SolidBrush(Color.FromArgb(255, 221, 0)))
                    g.FillPath(yb, gp);
                using (SolidBrush ink = new SolidBrush(Color.FromArgb(13, 12, 34)))
                using (Pen pen = new Pen(Color.FromArgb(13, 12, 34), 4f))
                using (Font fnt = new Font("Segoe UI Semibold", 22f, FontStyle.Regular, GraphicsUnit.Pixel))
                using (StringFormat sf = new StringFormat { LineAlignment = StringAlignment.Center })
                {
                    g.FillPolygon(ink, new PointF[] { new PointF(22, 24), new PointF(50, 24), new PointF(46, 50), new PointF(26, 50) });
                    g.DrawArc(pen, 44, 28, 14, 14, 270, 180);
                    g.DrawBezier(pen, 30, 18, 27, 14, 33, 11, 30, 7);
                    g.DrawBezier(pen, 40, 18, 37, 14, 43, 11, 40, 7);
                    g.DrawString("Buy me a coffee", fnt, ink, new RectangleF(70, 0, 246, 64), sf);
                }
            }
            bmc.Image = img;
            bmc.Click += delegate { try { Process.Start("https://buymeacoffee.com/abdullaherturk"); } catch { } };
            if (tip != null) tip.SetToolTip(bmc, "buymeacoffee.com/abdullaherturk");
            Theme.Place(bmc, 422, 10, 160, 32); card.Controls.Add(bmc);

            string[][] links = {
                new[] { "erturk-dev.netlify.app", "https://erturk-dev.netlify.app/" },
                new[] { "github.com/abdullah-erturk/Network-Inventory-Scanner", "https://github.com/abdullah-erturk/Network-Inventory-Scanner" }
            };
            int y = 46;
            foreach (string[] l in links)
            {
                LinkLabel ll = new LinkLabel
                {
                    Text = l[0], Tag = l[1], AutoSize = false, UseMnemonic = false,
                    BackColor = Color.Transparent, Font = Theme.Body,
                    LinkColor = Theme.AccentHi, ActiveLinkColor = Theme.Accent2, VisitedLinkColor = Theme.AccentHi,
                    LinkBehavior = LinkBehavior.HoverUnderline
                };
                ll.LinkClicked += delegate(object s, LinkLabelLinkClickedEventArgs e) { try { Process.Start((string)((LinkLabel)s).Tag); } catch { } };
                Theme.Place(ll, 18, y, 560, 22); card.Controls.Add(ll);
                y += 24;
            }
            Text(card, 18, y + 4, 564, 36, Theme.Small, Theme.Dim).Text = AppCtx.T("credits");

            RichTextBox help = new RichTextBox();
            help.ReadOnly = true; help.BorderStyle = BorderStyle.None; help.DetectUrls = false;
            help.BackColor = Theme.Field; help.ForeColor = Theme.Text; help.Font = Theme.Small;
            help.Text = AppCtx.T("helpText");
            Glass.DarkScroll(help); Theme.Place(help, 18, y + 46, 564, 424 - y - 62); card.Controls.Add(help);

            FlatButton bClose = Ctl<FlatButton>(d, 500, 520, 120, 38); bClose.Text = AppCtx.T("btnCloseDlg"); bClose.Primary = true;
            bClose.Click += delegate { d.Close(); };
            d.KeyDown += delegate(object s, KeyEventArgs e) { if (e.KeyCode == Keys.Escape) d.Close(); };
            d.ShowDialog(owner);
            img.Dispose();
            d.Dispose();
        }
    }
}
