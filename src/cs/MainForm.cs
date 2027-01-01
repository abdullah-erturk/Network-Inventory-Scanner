using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Media;
using System.Text;
using System.Windows.Forms;
using NetScanUI;

namespace NetScanApp
{
    internal class MainForm : AppForm
    {
        private readonly FlatButton btnWebUi, btnLang, btnAbout, btnTheme;
        private readonly Card cardTarget, cardOptions, cardResults, cardStatus;
        private readonly Label capAdapter, capTarget, lblTargetInfo, capProfile, lblProfileHint, lblSummary, lblStatus, lblTime, lblDetail;
        private readonly DropField dropAdapter;
        private readonly FlatButton btnRefresh;
        private readonly Field fldTarget, fldSearch;
        private readonly Segmented segProfile, segFilter;
        private readonly Toggle tgPorts, tgStealth, tgShares;
        private readonly ThemedGrid grid;
        private readonly GlowBar bar;
        private readonly FlatButton btnLog, btnExport, btnTools, btnHistory, btnClose, btnScan;
        private readonly ToolTip toolTip = new ToolTip();

        private readonly ContextMenuStrip langMenu, exportMenu, toolsMenu, historyMenu, rowMenu;
        private readonly AppForm logForm;
        private readonly RichTextBox logBox;
        private readonly FlatButton btnLogClear, btnLogSave, btnLogClose;
        private bool logShown;

        private readonly Timer jobTimer = new Timer { Interval = 120 };
        private readonly Timer watchTimer = new Timer { Interval = 1000 };
        private ScanJob scanJob;
        private DateTime jobStart;
        private bool syncingAdp;
        private bool closeAfter;

        public MainForm()
        {
            Title = AppCtx.AppName + "  " + AppCtx.AppVerText;
            Text = AppCtx.AppName + " " + AppCtx.AppVerText;
            MinimizeBox = true;
            SubtitleRight = 554;
            SetDesignSize(960, 740);

            btnWebUi = Dialogs.Ctl<FlatButton>(this, 564, 24, 116, 34);
            btnLang = Dialogs.Ctl<FlatButton>(this, 686, 24, 104, 34);
            btnAbout = Dialogs.Ctl<FlatButton>(this, 796, 24, 104, 34);
            btnTheme = Dialogs.Ctl<FlatButton>(this, 906, 24, 34, 34);
            btnTheme.Font = Theme.Icon;
            SetThemeGlyph();

            // Top Left Card: Target & Network
            cardTarget = Dialogs.Ctl<Card>(this, 20, 84, 454, 194);
            capAdapter = Dialogs.Caption(cardTarget, 18, 44, 418);
            dropAdapter = Dialogs.Ctl<DropField>(cardTarget, 18, 64, 372, 34);
            btnRefresh = Dialogs.Ctl<FlatButton>(cardTarget, 396, 64, 40, 34);
            btnRefresh.Font = Theme.Icon;
            btnRefresh.Text = "\uE72C";
            capTarget = Dialogs.Caption(cardTarget, 18, 108, 418);
            fldTarget = Dialogs.Ctl<Field>(cardTarget, 18, 128, 418, 34);
            lblTargetInfo = Dialogs.Text(cardTarget, 18, 166, 418, 20, Theme.Small, Theme.Dim);

            // Top Right Card: Scan Options
            cardOptions = Dialogs.Ctl<Card>(this, 486, 84, 454, 194);
            capProfile = Dialogs.Caption(cardOptions, 18, 44, 418);
            segProfile = Dialogs.Ctl<Segmented>(cardOptions, 18, 64, 418, 30);
            lblProfileHint = Dialogs.Text(cardOptions, 18, 96, 418, 18, Theme.Small, Theme.Dim);
            tgPorts = Dialogs.Ctl<Toggle>(cardOptions, 18, 118, 418, 22);
            tgStealth = Dialogs.Ctl<Toggle>(cardOptions, 18, 142, 418, 22);
            tgShares = Dialogs.Ctl<Toggle>(cardOptions, 18, 166, 418, 22);
            tgPorts.Checked = AppCtx.GetSettingInt("DoPorts", 1) != 0;
            tgStealth.Checked = AppCtx.GetSettingInt("DoStealth", 1) != 0;
            tgShares.Checked = AppCtx.GetSettingInt("DoShares", 0) != 0;

            // Middle Card: Discovered Devices
            cardResults = Dialogs.Ctl<Card>(this, 20, 288, 920, 294);
            lblSummary = Dialogs.Text(cardResults, 340, 14, 562, 22, Theme.Small, Theme.Dim);
            lblSummary.TextAlign = ContentAlignment.MiddleRight;
            fldSearch = Dialogs.Ctl<Field>(cardResults, 18, 44, 330, 30);
            segFilter = Dialogs.Ctl<Segmented>(cardResults, 358, 44, 544, 30);

            grid = Dialogs.Ctl<ThemedGrid>(cardResults, 18, 82, 884, 198);
            object[][] colSpecs = {
                new object[] { "No", 34, DataGridViewContentAlignment.MiddleCenter, false },
                new object[] { "IP", 102, DataGridViewContentAlignment.MiddleLeft, false },
                new object[] { "Host", 122, DataGridViewContentAlignment.MiddleLeft, false },
                new object[] { "MAC", 114, DataGridViewContentAlignment.MiddleLeft, false },
                new object[] { "Vendor", 80, DataGridViewContentAlignment.MiddleLeft, false },
                new object[] { "OS", 116, DataGridViewContentAlignment.MiddleLeft, false },
                new object[] { "Ports", 98, DataGridViewContentAlignment.MiddleLeft, false },
                new object[] { "Risk", 56, DataGridViewContentAlignment.MiddleCenter, false },
                new object[] { "Banner", 92, DataGridViewContentAlignment.MiddleLeft, true },
                new object[] { "Diff", 68, DataGridViewContentAlignment.MiddleCenter, false }
            };
            foreach (object[] cs in colSpecs)
            {
                DataGridViewTextBoxColumn col = new DataGridViewTextBoxColumn();
                col.Name = (string)cs[0];
                col.Width = Theme.Px((int)cs[1]);
                if ((bool)cs[3]) { col.AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill; col.MinimumWidth = Theme.Px(80); }
                col.SortMode = DataGridViewColumnSortMode.Automatic;
                col.DefaultCellStyle.Alignment = (DataGridViewContentAlignment)cs[2];
                grid.Columns.Add(col);
            }

            // Bottom Card: Status & Progress
            cardStatus = Dialogs.Ctl<Card>(this, 20, 592, 920, 86);
            lblStatus = Dialogs.Text(cardStatus, 18, 12, 740, 22, Theme.Bold, Theme.Ok);
            lblTime = Dialogs.Text(cardStatus, 760, 12, 142, 22, Theme.Small, Theme.Dim);
            lblTime.TextAlign = ContentAlignment.MiddleRight;
            bar = Dialogs.Ctl<GlowBar>(cardStatus, 18, 40, 884, 10);
            lblDetail = Dialogs.Text(cardStatus, 18, 56, 884, 20, Theme.Small, Theme.Dim);

            // Footer buttons
            btnLog = Dialogs.Ctl<FlatButton>(this, 20, 688, 106, 38);
            btnExport = Dialogs.Ctl<FlatButton>(this, 134, 688, 134, 38);
            btnTools = Dialogs.Ctl<FlatButton>(this, 276, 688, 136, 38);
            btnHistory = Dialogs.Ctl<FlatButton>(this, 420, 688, 124, 38);
            btnClose = Dialogs.Ctl<FlatButton>(this, 688, 688, 120, 38);
            btnScan = Dialogs.Ctl<FlatButton>(this, 816, 688, 124, 38);
            btnScan.Primary = true;

            // Menus
            langMenu = DarkColors.NewMenu();
            foreach (string code in AppCtx.Lang.Keys.OrderBy(c => AppCtx.Lang[c]["langName"]))
            {
                string c = code;
                ToolStripMenuItem mi = new ToolStripMenuItem { Text = AppCtx.Lang[c]["langName"], Tag = c, ForeColor = Theme.Text };
                mi.Click += delegate { SetLanguage(c); };
                langMenu.Items.Add(mi);
            }

            exportMenu = BuildMenu(new object[][] {
                new object[] { "mnuExpHtml", (Action)delegate { ExportResults("html"); } },
                new object[] { "mnuExpCsv", (Action)delegate { ExportResults("csv"); } },
                new object[] { "mnuExpJson", (Action)delegate { ExportResults("json"); } },
                new object[] { "mnuExpTxt", (Action)delegate { ExportResults("txt"); } }
            });

            toolsMenu = BuildMenu(new object[][] {
                new object[] { "mnuToolSettings", (Action)delegate { Dialogs.ShowSettingsDialog(this); } },
                new object[] { "mnuToolInv", (Action)delegate { Dialogs.ShowInventoryManagerDialog(this, PopulateGrid); } },
                new object[] { "-", null },
                new object[] { "mnuToolWol", (Action)delegate { Dialogs.ShowWolDialog(this, ""); } },
                new object[] { "mnuToolWatch", (Action)delegate { Dialogs.ShowWatchDialog(this, OnWatchStart, OnWatchStop); } },
                new object[] { "mnuToolCompare", (Action)delegate { Dialogs.ShowCompareDialog(this); } }
            });

            historyMenu = BuildMenu(new object[][] {
                new object[] { "mnuClearHist", (Action)delegate { DoClearHistory(false); } },
                new object[] { "mnuClearAll", (Action)delegate { DoClearHistory(true); } }
            });

            rowMenu = BuildMenu(new object[][] {
                new object[] { "mnuCopyIP", (Action)delegate { CopySelected("IPAddress"); } },
                new object[] { "mnuCopyMAC", (Action)delegate { CopySelected("MACAddress"); } },
                new object[] { "mnuCopyHost", (Action)delegate { CopySelected("Hostname"); } },
                new object[] { "mnuCopyRow", (Action)CopySelectedRow },
                new object[] { "-", null },
                new object[] { "mnuOpenHttp", (Action)delegate { OpenSelectedWeb("http"); } },
                new object[] { "mnuOpenHttps", (Action)delegate { OpenSelectedWeb("https"); } },
                new object[] { "mnuOpenRdp", (Action)delegate { HostResult r = GetSelectedRow(); if (r != null) Dialogs.ShowRdpDialog(this, r.IPAddress); } },
                new object[] { "mnuOpenSsh", (Action)delegate { HostResult r = GetSelectedRow(); if (r != null) try { AppCtx.StartExternalApp("cmd.exe", "/k ssh " + r.IPAddress); } catch { } } },
                new object[] { "mnuOpenSmb", (Action)delegate { HostResult r = GetSelectedRow(); if (r != null) try { AppCtx.StartExternalApp("explorer.exe", @"\\" + r.IPAddress); } catch { } } },
                new object[] { "-", null },
                new object[] { "mnuDiagPing", (Action)delegate { HostResult r = GetSelectedRow(); if (r != null) Dialogs.ShowDiagDialog(this, r.IPAddress); } },
                new object[] { "mnuDeepPorts", (Action)delegate { HostResult r = GetSelectedRow(); if (r != null) Dialogs.ShowDeepPortDialog(this, r.IPAddress); } },
                new object[] { "mnuWol", (Action)SendSelectedWol },
                new object[] { "mnuEditInv", (Action)delegate { HostResult r = GetSelectedRow(); if (r != null) Dialogs.ShowEditInventoryForMac(this, r.MACAddress, r.MACAddress + " · " + r.IPAddress, PopulateGrid); } },
                new object[] { "-", null },
                new object[] { "mnuDetails", (Action)delegate { HostResult r = GetSelectedRow(); if (r != null) Dialogs.ShowDetailsDialog(this, r, PopulateGrid); } }
            });
            grid.ContextMenuStrip = rowMenu;

            // Log Window
            logForm = new AppForm { Header = false, MinimizeBox = true, ShowInTaskbar = false, StartPosition = FormStartPosition.Manual };
            logForm.SetDesignSize(640, 440);
            Card logCard = Dialogs.Ctl<Card>(logForm, 16, 16, 608, 360);
            logBox = new RichTextBox
            {
                ReadOnly = true, BorderStyle = BorderStyle.None, WordWrap = false, DetectUrls = false,
                BackColor = Theme.Field, ForeColor = Theme.Text, Font = Theme.Mono
            };
            Glass.DarkScroll(logBox); Theme.Place(logBox, 12, 12, 584, 336); logCard.Controls.Add(logBox);
            btnLogClear = Dialogs.Ctl<FlatButton>(logForm, 16, 388, 110, 36);
            btnLogSave = Dialogs.Ctl<FlatButton>(logForm, 134, 388, 120, 36);
            btnLogClose = Dialogs.Ctl<FlatButton>(logForm, 514, 388, 110, 36); btnLogClose.Primary = true;
            btnLogClear.Click += delegate { logBox.Clear(); };
            btnLogSave.Click += SaveLogToFile;
            btnLogClose.Click += delegate { logForm.Hide(); };
            logForm.FormClosing += delegate(object s, FormClosingEventArgs e)
            {
                if (e.CloseReason == CloseReason.UserClosing) { e.Cancel = true; logForm.Hide(); }
            };

            WireEvents();

            AppCtx.LoadInventory();
            ApplyLanguage();
            segProfile.SelectedIndex = Math.Max(0, Math.Min(2, AppCtx.GetSettingInt("Profile", 1)));
            UpdateProfileHint();
            RefreshAdapters(false);
            WriteLog(AppCtx.T("logStart", AppCtx.AppName, AppCtx.AppVersion, Environment.OSVersion.Version, ".NET " + Environment.Version));
        }

        private ContextMenuStrip BuildMenu(object[][] items)
        {
            ContextMenuStrip m = DarkColors.NewMenu();
            foreach (object[] it in items)
            {
                string key = (string)it[0];
                if (key == "-") m.Items.Add(new ToolStripSeparator());
                else
                {
                    Action act = (Action)it[1];
                    ToolStripMenuItem mi = new ToolStripMenuItem { Tag = key, ForeColor = Theme.Text };
                    mi.Click += delegate { if (act != null) act(); };
                    m.Items.Add(mi);
                }
            }
            return m;
        }

        private void SetThemeGlyph()
        {
            btnTheme.Text = Theme.Light ? "\uE708" : "\uE706";
        }

        private void WriteLog(string msg)
        {
            AppCtx.EnqueueLog(msg);
            ReadLogQueue();
        }

        private void ReadLogQueue()
        {
            string line;
            while (AppCtx.LogQueue.TryDequeue(out line))
            {
                logBox.AppendText(line + "\r\n");
                logBox.SelectionStart = logBox.TextLength;
                logBox.ScrollToCaret();
            }
        }

        private void WireEvents()
        {
            dropAdapter.Changed += delegate
            {
                if (syncingAdp) return;
                int i = dropAdapter.SelectedIndex;
                if (i >= 0 && i < AppCtx.Adapters.Count) { fldTarget.Text = AppCtx.Adapters[i].CIDR; UpdateTargetInfo(); }
            };
            btnRefresh.Click += delegate { RefreshAdapters(false); };
            fldTarget.Box.TextChanged += delegate { UpdateTargetInfo(); };
            fldTarget.Box.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.KeyCode == Keys.Return) { e.SuppressKeyPress = true; if (!AppCtx.Busy) StartScan(); }
            };
            segProfile.Changed += delegate { UpdateProfileHint(); AppCtx.SetSetting("Profile", segProfile.SelectedIndex); };
            tgPorts.CheckedChanged += delegate { AppCtx.SetSetting("DoPorts", tgPorts.Checked ? 1 : 0); };
            tgStealth.CheckedChanged += delegate { AppCtx.SetSetting("DoStealth", tgStealth.Checked ? 1 : 0); };
            tgShares.CheckedChanged += delegate { AppCtx.SetSetting("DoShares", tgShares.Checked ? 1 : 0); };

            fldSearch.Box.TextChanged += delegate { PopulateGrid(); };
            segFilter.Changed += delegate { PopulateGrid(); };

            grid.SortCompare += delegate(object s, DataGridViewSortCompareEventArgs e)
            {
                if (e.Column.Name == "IP")
                {
                    e.SortResult = AppCtx.IPToLong(Convert.ToString(e.CellValue1)).CompareTo(AppCtx.IPToLong(Convert.ToString(e.CellValue2)));
                    e.Handled = true;
                }
                else if (e.Column.Name == "No")
                {
                    int a = 0, b = 0; int.TryParse(Convert.ToString(e.CellValue1), out a); int.TryParse(Convert.ToString(e.CellValue2), out b);
                    e.SortResult = a.CompareTo(b); e.Handled = true;
                }
            };
            grid.CellMouseDown += delegate(object s, DataGridViewCellMouseEventArgs e)
            {
                if (e.Button == MouseButtons.Right && e.RowIndex >= 0) { grid.ClearSelection(); grid.Rows[e.RowIndex].Selected = true; }
            };
            grid.CellDoubleClick += delegate(object s, DataGridViewCellEventArgs e)
            {
                if (e.RowIndex >= 0) { HostResult r = GetSelectedRow(); if (r != null) Dialogs.ShowDetailsDialog(this, r, PopulateGrid); }
            };

            btnScan.Click += delegate { StartScan(); };
            btnExport.Click += delegate { exportMenu.Show(btnExport, new Point(0, btnExport.Height + Theme.Px(2))); };
            btnTools.Click += delegate { toolsMenu.Show(btnTools, new Point(0, btnTools.Height + Theme.Px(2))); };
            btnHistory.Click += delegate { historyMenu.Show(btnHistory, new Point(0, btnHistory.Height + Theme.Px(2))); };
            btnWebUi.Click += delegate { StartExternalWebUi(); };
            btnLang.Click += delegate { langMenu.Show(btnLang, new Point(0, btnLang.Height + Theme.Px(2))); };
            btnAbout.Click += delegate { Dialogs.ShowAboutDialog(this, toolTip); };
            btnTheme.Click += delegate
            {
                bool light = !Theme.Light;
                Theme.Switch(light, new Control[] { this, logForm, langMenu, exportMenu, toolsMenu, historyMenu, rowMenu });
                SetThemeGlyph();
                AppCtx.SetSetting("Theme", light ? "light" : "dark");
            };
            btnLog.Click += delegate
            {
                if (logForm.Visible) { logForm.Hide(); return; }
                if (!logShown) { logForm.Location = new Point(Left + Theme.Px(40), Top + Theme.Px(60)); logShown = true; }
                logForm.Show(this);
            };
            btnClose.Click += delegate { Close(); };

            jobTimer.Tick += OnJobTick;
            watchTimer.Tick += OnWatchTick;

            FormClosing += delegate(object s, FormClosingEventArgs e)
            {
                if (AppCtx.Busy)
                {
                    e.Cancel = true;
                    if (Dialogs.ShowMsg(this, AppCtx.T("askCancel"), "ask", true) == DialogResult.Yes)
                    {
                        if (scanJob != null) scanJob.RequestCancel();
                        closeAfter = true;
                        SetStatus(AppCtx.T("stStopping"), Theme.Warn);
                    }
                    return;
                }
                jobTimer.Stop();
                watchTimer.Stop();
            };

            Shown += delegate
            {
                if (!string.IsNullOrEmpty(AppCtx.AutoTarget))
                {
                    fldTarget.Text = AppCtx.AutoTarget;
                    UpdateTargetInfo();
                    if (AppCtx.GetIPRangeInfo(AppCtx.AutoTarget) != null) StartScan();
                }
            };
        }

        private void SetLanguage(string code)
        {
            if (!AppCtx.Lang.ContainsKey(code)) return;
            AppCtx.CurrentLang = code;
            AppCtx.SetSetting("Language", code);
            ApplyLanguage();
        }

        private void ApplyLanguage()
        {
            Subtitle = AppCtx.T("subtitle");
            btnWebUi.Text = AppCtx.T("btnWebUi");
            toolTip.SetToolTip(btnWebUi, AppCtx.T("ttWebUi"));
            btnLang.Text = AppCtx.Lang[AppCtx.CurrentLang]["langName"] + "  \u25BE";
            btnAbout.Text = AppCtx.T("btnAbout");
            cardTarget.Title = AppCtx.T("cardTarget");
            capAdapter.Text = AppCtx.T("lblAdapter");
            dropAdapter.Placeholder = AppCtx.T("adpNone");
            toolTip.SetToolTip(btnRefresh, AppCtx.T("ttRefresh"));
            capTarget.Text = AppCtx.T("lblTarget");
            fldTarget.Placeholder = AppCtx.T("phTarget");
            cardOptions.Title = AppCtx.T("cardOptions");
            capProfile.Text = AppCtx.T("lblProfile");
            segProfile.SetOptions(new string[] { AppCtx.T("profFast"), AppCtx.T("profBalanced"), AppCtx.T("profDeep") });
            UpdateProfileHint();
            tgPorts.Text = AppCtx.T("tgPorts");
            tgStealth.Text = AppCtx.T("tgStealth");
            tgShares.Text = AppCtx.T("tgShares");
            cardResults.Title = AppCtx.T("cardResults");
            fldSearch.Placeholder = AppCtx.T("phSearch");
            segFilter.SetOptions(new string[] { AppCtx.T("fltAll"), AppCtx.T("fltHigh"), AppCtx.T("fltMed"), AppCtx.T("fltNew"), AppCtx.T("fltPrinters"), AppCtx.T("fltUnknown") });

            string[] colKeys = { "colNo", "colIP", "colHost", "colMAC", "colVendor", "colOS", "colPorts", "colRisk", "colBanner", "colDiff" };
            for (int i = 0; i < colKeys.Length; i++) grid.Columns[i].HeaderText = AppCtx.T(colKeys[i]);

            btnLog.Text = AppCtx.T("btnLog");
            btnExport.Text = AppCtx.T("btnExport") + "  \u25BE";
            btnTools.Text = AppCtx.T("btnTools") + "  \u25BE";
            btnHistory.Text = AppCtx.T("btnHistory") + "  \u25BE";
            btnClose.Text = AppCtx.T("btnClose");
            btnScan.Text = AppCtx.Busy ? AppCtx.T("btnStop") : AppCtx.T("btnScan");
            logForm.Text = AppCtx.T("logTitle");
            btnLogClear.Text = AppCtx.T("btnClear");
            btnLogSave.Text = AppCtx.T("btnSave");
            btnLogClose.Text = AppCtx.T("btnCloseDlg");

            foreach (ContextMenuStrip m in new ContextMenuStrip[] { exportMenu, toolsMenu, historyMenu, rowMenu })
                foreach (ToolStripItem it in m.Items)
                    if (it is ToolStripMenuItem && it.Tag is string) it.Text = AppCtx.T((string)it.Tag);
            foreach (ToolStripItem it in langMenu.Items)
                if (it is ToolStripMenuItem) ((ToolStripMenuItem)it).Checked = string.Equals((string)it.Tag, AppCtx.CurrentLang, StringComparison.OrdinalIgnoreCase);

            UpdateTargetInfo();
            PopulateGrid();
            if (!AppCtx.Busy)
            {
                if (AppCtx.LastState == "done") { SetStatus(AppCtx.T("stDone", AppCtx.Results.Count, AppCtx.LastElapsed), Theme.Ok); UpdateDiffDetail(); }
                else if (AppCtx.LastState == "none") { SetStatus(AppCtx.T("stDoneNone", AppCtx.LastElapsed), Theme.Warn); UpdateDiffDetail(); }
                else if (AppCtx.LastState == "cancel") { SetStatus(AppCtx.T("stCancelled", AppCtx.Results.Count), Theme.Warn); }
                else { SetStatus(AppCtx.T("ready"), Theme.Ok); if (AppCtx.Adapters.Count > 0) lblDetail.Text = AppCtx.T("adpFound", AppCtx.Adapters.Count); }
            }
        }

        private void SetStatus(string text, Color color) { lblStatus.Text = text; lblStatus.ForeColor = color; }

        private void UpdateProfileHint()
        {
            int idx = segProfile.SelectedIndex;
            lblProfileHint.Text = idx == 0 ? AppCtx.T("hintFast") : (idx == 2 ? AppCtx.T("hintDeep") : AppCtx.T("hintBalanced"));
        }

        private void UpdateTargetInfo()
        {
            RangeInfo info = AppCtx.GetIPRangeInfo(fldTarget.Text);
            if (info == null || info.Hosts.Count == 0)
            {
                lblTargetInfo.Text = string.IsNullOrWhiteSpace(fldTarget.Text) ? "" : AppCtx.T("errTargetShort");
                lblTargetInfo.ForeColor = Theme.Warn;
                return;
            }
            lblTargetInfo.ForeColor = Theme.Dim;
            int ai = dropAdapter.SelectedIndex;
            if (ai >= 0 && ai < AppCtx.Adapters.Count && AppCtx.Adapters[ai].CIDR == info.Normalized)
                lblTargetInfo.Text = AppCtx.T("targetInfo", info.Hosts.Count, AppCtx.Adapters[ai].Alias, AppCtx.Adapters[ai].MAC);
            else if (info.Truncated)
                lblTargetInfo.Text = AppCtx.T("targetInfoTrunc", info.Hosts.Count, info.Total);
            else
                lblTargetInfo.Text = AppCtx.T("targetInfoCustom", info.Hosts.Count, info.Normalized);
        }

        private void RefreshAdapters(bool keepTarget)
        {
            AppCtx.Adapters = AppCtx.GetActiveAdapters();
            dropAdapter.Placeholder = AppCtx.T("adpNone");
            syncingAdp = true;
            try
            {
                if (AppCtx.Adapters.Count > 0)
                {
                    dropAdapter.SetItems(AppCtx.Adapters.Select(a => a.Display).ToArray(), 0);
                    if (!keepTarget && string.IsNullOrWhiteSpace(fldTarget.Text)) fldTarget.Text = AppCtx.Adapters[0].CIDR;
                    if (!AppCtx.Busy && AppCtx.LastState == "ready")
                    {
                        SetStatus(AppCtx.T("ready"), Theme.Ok);
                        lblDetail.Text = AppCtx.T("adpFound", AppCtx.Adapters.Count);
                    }
                }
                else
                {
                    dropAdapter.SetItems(new string[0], -1);
                    if (!AppCtx.Busy) SetStatus(AppCtx.T("adpNone"), Theme.Warn);
                }
            }
            finally { syncingAdp = false; }
            UpdateTargetInfo();
        }

        private void UpdateSummaryBadge()
        {
            if (AppCtx.Results.Count == 0) { lblSummary.Text = ""; return; }
            int hi = AppCtx.Results.Count(r => r.Risk == "High");
            int med = AppCtx.Results.Count(r => r.Risk == "Medium");
            if (AppCtx.DiffHasPrev && (AppCtx.DiffAdded.Count > 0 || AppCtx.DiffRemoved.Count > 0))
                lblSummary.Text = AppCtx.T("summaryDiff", AppCtx.Results.Count, AppCtx.DiffAdded.Count, AppCtx.DiffRemoved.Count);
            else
                lblSummary.Text = AppCtx.T("summaryBadge", AppCtx.Results.Count, hi, med);
        }

        private void PopulateGrid()
        {
            string q = fldSearch.Text.Trim().ToLowerInvariant();
            int fi = segFilter.SelectedIndex;
            grid.SuspendLayout();
            try
            {
                grid.Rows.Clear();
                int seq = 0;
                foreach (HostResult r in AppCtx.Results)
                {
                    if (fi == 1 && r.Risk != "High") continue;
                    if (fi == 2 && r.Risk != "Medium") continue;
                    if (fi == 3 && !r.IsNew) continue;
                    if (fi == 4 && r.OSGuess != "Printer" && !r.IsPrinterMib) continue;
                    if (fi == 5 && !r.IsUnknown) continue;
                    string portsText = (r.OpenPorts != null && r.OpenPorts.Count > 0) ? string.Join(", ", r.OpenPorts) : AppCtx.T("none");
                    string hostDisp = !string.IsNullOrEmpty(r.Alias) ? (r.Alias + " (" + r.Hostname + ")") : r.Hostname;
                    if (q.Length > 0)
                    {
                        string hay = (r.IPAddress + " " + hostDisp + " " + r.MACAddress + " " + r.Vendor + " " + r.OSGuess + " " + portsText + " " + r.Banner + " " + r.Note + " " + r.Location).ToLowerInvariant();
                        if (!hay.Contains(q)) continue;
                    }
                    seq++;
                    string diffStr = r.IsUnknown ? AppCtx.T("diffUnknown") : (r.Trusted ? AppCtx.T("diffTrusted") : (r.IsNew ? AppCtx.T("diffNew") : AppCtx.T("diffSame")));
                    int idx = grid.Rows.Add(seq, r.IPAddress, hostDisp, r.MACAddress, r.Vendor, r.OSGuess, portsText, AppCtx.GetRiskLabel(r.Risk), r.Banner, diffStr);
                    DataGridViewRow row = grid.Rows[idx];
                    row.Tag = r;
                    row.Cells["Risk"].Tag = r.Risk;
                    if (r.IsUnknown)
                    {
                        row.Cells["Diff"].Style.ForeColor = Theme.Danger;
                        row.Cells["Diff"].Style.SelectionForeColor = Theme.Danger;
                        row.Cells["Diff"].Style.Font = Theme.Bold;
                    }
                    else if (r.Trusted)
                    {
                        row.Cells["Diff"].Style.ForeColor = Theme.Ok;
                        row.Cells["Diff"].Style.SelectionForeColor = Theme.Ok;
                        row.Cells["Diff"].Style.Font = Theme.Bold;
                    }
                }
            }
            finally { grid.ResumeLayout(); }
            UpdateSummaryBadge();
        }

        private void SetBusy(bool busy)
        {
            AppCtx.Busy = busy;
            dropAdapter.Enabled = !busy; btnRefresh.Enabled = !busy; fldTarget.Enabled = !busy;
            segProfile.Enabled = !busy; tgPorts.Enabled = !busy; tgStealth.Enabled = !busy; tgShares.Enabled = !busy;
            btnExport.Enabled = !busy; btnTools.Enabled = !busy; btnHistory.Enabled = !busy;
            if (busy) { btnScan.Text = AppCtx.T("btnStop"); btnScan.Primary = false; btnScan.DangerStyle = true; bar.Error = false; bar.Value = 0; }
            else { btnScan.Text = AppCtx.T("btnScan"); btnScan.DangerStyle = false; btnScan.Primary = true; }
        }

        private void UpdateDiffDetail()
        {
            if (AppCtx.DiffHasPrev)
            {
                if (AppCtx.DiffAdded.Count > 0 && AppCtx.DiffRemoved.Count > 0)
                    lblDetail.Text = AppCtx.T("dtDiff", AppCtx.DiffAdded.Count, string.Join(", ", AppCtx.DiffAdded), AppCtx.DiffRemoved.Count, string.Join(", ", AppCtx.DiffRemoved));
                else if (AppCtx.DiffAdded.Count > 0)
                    lblDetail.Text = AppCtx.T("dtDiffAdded", string.Join(", ", AppCtx.DiffAdded));
                else if (AppCtx.DiffRemoved.Count > 0)
                    lblDetail.Text = AppCtx.T("dtDiffRemoved", string.Join(", ", AppCtx.DiffRemoved));
                else
                    lblDetail.Text = AppCtx.T("dtDiffSame");
            }
            else lblDetail.Text = AppCtx.T("dtDiffFirst");
        }

        private void StartScan()
        {
            if (AppCtx.Busy)
            {
                if (scanJob != null) scanJob.RequestCancel();
                SetStatus(AppCtx.T("stStopping"), Theme.Warn);
                return;
            }
            string raw = fldTarget.Text.Trim();
            RangeInfo range = AppCtx.GetIPRangeInfo(raw);
            if (range == null || range.Hosts.Count == 0) { Dialogs.ShowMsg(this, AppCtx.T("errTarget"), "warn", false); return; }

            int pi = segProfile.SelectedIndex;
            int pingTo = pi == 0 ? 150 : (pi == 2 ? 500 : 250);
            int portTo = pi == 0 ? 100 : (pi == 2 ? 350 : 180);
            string profName = pi == 0 ? "Fast" : (pi == 2 ? "Deep" : "Balanced");

            AppCtx.LastTarget = raw; AppCtx.LastNormKey = range.Normalized;
            AppCtx.Results = new List<HostResult>(); AppCtx.DiffAdded = new List<string>(); AppCtx.DiffRemoved = new List<string>(); AppCtx.DiffHasPrev = false;
            grid.Rows.Clear(); lblSummary.Text = "";
            SetBusy(true);
            jobStart = DateTime.Now;
            SetStatus(AppCtx.T("stInit", range.Hosts.Count), Theme.Text);
            lblDetail.Text = range.Truncated ? AppCtx.T("dtTruncWarn", AppCtx.MaxHosts) : "";
            lblTime.Text = "0.0%   00:00:00";

            bool doResolve = AppCtx.GetSettingInt("DoResolve", 1) != 0;
            bool doMdns = AppCtx.GetSettingInt("DoMdns", 1) != 0 && tgStealth.Checked;
            bool doTls = AppCtx.GetSettingInt("DoTls", 1) != 0;
            string snmpComm = AppCtx.GetSetting("SnmpCommunity", "public"); if (string.IsNullOrEmpty(snmpComm)) snmpComm = "public";

            Dictionary<string, string> localMacs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (AdapterInfo a in AppCtx.Adapters) if (!string.IsNullOrEmpty(a.IP) && a.MAC != "N/A") localMacs[a.IP] = a.MAC;
            string bindIp = ""; int bestPref = -1;
            long firstInt = AppCtx.IPToLong(range.Hosts[0]);
            foreach (AdapterInfo a in AppCtx.Adapters)
            {
                uint mask = a.Prefix == 0 ? 0u : (0xFFFFFFFFu << (32 - a.Prefix));
                if ((firstInt & mask) == (AppCtx.IPToLong(a.IP) & mask) && a.Prefix > bestPref) { bestPref = a.Prefix; bindIp = a.IP; }
            }
            if (string.IsNullOrEmpty(bindIp) && dropAdapter.SelectedIndex >= 0 && dropAdapter.SelectedIndex < AppCtx.Adapters.Count)
                bindIp = AppCtx.Adapters[dropAdapter.SelectedIndex].IP;

            WriteLog("------------------------------------------------------------");
            WriteLog(AppCtx.T("logScanStart", range.Normalized, range.Hosts.Count, profName, tgPorts.Checked, doResolve, tgShares.Checked));

            scanJob = new ScanJob();
            scanJob.Start(new ScanParams
            {
                Hosts = range.Hosts, TcpPorts = AppCtx.GetScanTcpPorts(), PingTimeout = pingTo, PortTimeout = portTo,
                DoPorts = tgPorts.Checked, DoResolve = doResolve, DoShares = tgShares.Checked, DoStealth = tgStealth.Checked,
                DoMdns = doMdns, DoTls = doTls, SnmpCommunity = snmpComm, LocalBindIP = bindIp, LocalMACs = localMacs
            });
            jobTimer.Start();
        }

        private void OnJobTick(object sender, EventArgs e)
        {
            ReadLogQueue();
            if (scanJob == null) { jobTimer.Stop(); return; }

            double pct = Math.Max(0, Math.Min(100, scanJob.Percent));
            bar.Value = (int)Math.Round(pct);
            string el = (DateTime.Now - jobStart).ToString(@"hh\:mm\:ss");
            lblTime.Text = string.Format("{0:F1}%   {1}", pct, el);
            if (!scanJob.Done)
            {
                if (scanJob.Status == "__ARP__") SetStatus(AppCtx.T("stArp"), Theme.Accent2);
                else SetStatus(AppCtx.T("stScanning", AppCtx.LastNormKey, scanJob.Scanned, scanJob.Total, scanJob.Alive), Theme.Text);
                return;
            }

            jobTimer.Stop();
            ReadLogQueue();
            string secStr = scanJob.Elapsed.ToString("F2", CultureInfo.InvariantCulture);
            AppCtx.LastElapsed = secStr;
            List<HostResult> rows = scanJob.Rows ?? new List<HostResult>();
            AppCtx.ApplyDiffHistory(rows, AppCtx.LastNormKey, scanJob.Result);
            AppCtx.ApplyInventoryToRows(rows);
            AppCtx.Results = rows;
            PopulateGrid();

            if (AppCtx.WatchOn && scanJob.Result == "ok")
            {
                AppCtx.WatchNext = DateTime.Now.AddMinutes(AppCtx.WatchMin);
                bool alerted = false;
                if (AppCtx.DiffHasPrev && AppCtx.DiffAdded.Count > 0) { WriteLog(AppCtx.T("watchAlertNew", string.Join(", ", AppCtx.DiffAdded))); alerted = true; }
                if (AppCtx.DiffHasPrev && AppCtx.DiffRemoved.Count > 0) { WriteLog(AppCtx.T("watchAlertGone", string.Join(", ", AppCtx.DiffRemoved))); alerted = true; }
                List<string> unks = rows.Where(x => x.IsUnknown).Select(x => x.IPAddress).ToList();
                if (unks.Count > 0) { WriteLog(AppCtx.T("watchAlertUnk", string.Join(", ", unks))); alerted = true; }
                List<string> lows = rows.Where(x => x.HasLowToner).Select(x => x.IPAddress + " (" + x.TonerSummary + ")").ToList();
                if (lows.Count > 0) { WriteLog(AppCtx.T("watchAlertTon", string.Join("; ", lows))); alerted = true; }
                if (alerted && AppCtx.WatchSound) try { SystemSounds.Exclamation.Play(); } catch { }
            }

            SetBusy(false);
            lblTime.Text = secStr + " s";
            if (scanJob.Result == "ok")
            {
                bar.Value = 100;
                WriteLog(AppCtx.T("logScanDone", rows.Count, scanJob.Total, secStr));
                if (rows.Count > 0) { AppCtx.LastState = "done"; SetStatus(AppCtx.T("stDone", rows.Count, secStr), Theme.Ok); }
                else { AppCtx.LastState = "none"; SetStatus(AppCtx.T("stDoneNone", secStr), Theme.Warn); }
                UpdateDiffDetail();
            }
            else if (scanJob.Result == "cancel")
            {
                bar.Value = 0; AppCtx.LastState = "cancel"; SetStatus(AppCtx.T("stCancelled", rows.Count), Theme.Warn); lblDetail.Text = "";
            }
            else
            {
                bar.Error = true; AppCtx.LastState = "error"; SetStatus(AppCtx.T("stFailed"), Theme.Danger); lblDetail.Text = scanJob.Error;
                Dialogs.ShowMsg(this, scanJob.Error, "error", false);
            }
            if (closeAfter) Close();
        }

        private void OnWatchStart() { watchTimer.Start(); if (!AppCtx.Busy) StartScan(); }
        private void OnWatchStop() { watchTimer.Stop(); if (!AppCtx.Busy) UpdateDiffDetail(); }

        private void OnWatchTick(object sender, EventArgs e)
        {
            if (!AppCtx.WatchOn) { watchTimer.Stop(); return; }
            if (AppCtx.Busy) return;
            double rem = (AppCtx.WatchNext - DateTime.Now).TotalSeconds;
            if (rem <= 0) { AppCtx.WatchNext = DateTime.Now.AddMinutes(AppCtx.WatchMin); StartScan(); }
            else lblDetail.Text = AppCtx.T("watchActive", AppCtx.WatchMin, TimeSpan.FromSeconds(Math.Ceiling(rem)).ToString(@"mm\:ss"));
        }

        private HostResult GetSelectedRow()
        {
            return grid.SelectedRows.Count > 0 ? grid.SelectedRows[0].Tag as HostResult : null;
        }

        private void CopySelected(string prop)
        {
            HostResult r = GetSelectedRow(); if (r == null) return;
            string v = prop == "IPAddress" ? r.IPAddress : (prop == "MACAddress" ? r.MACAddress : r.Hostname);
            if (!string.IsNullOrEmpty(v)) try { Clipboard.SetText(v); } catch { }
        }

        private void CopySelectedRow()
        {
            HostResult r = GetSelectedRow(); if (r == null) return;
            string ports = r.OpenPorts.Count > 0 ? string.Join(", ", r.OpenPorts) : AppCtx.T("none");
            try { Clipboard.SetText(string.Join("\t", new string[] { r.IPAddress, r.Hostname, r.MACAddress, r.Vendor, r.OSGuess, ports, r.Risk, r.TonerSummary, r.Banner })); }
            catch { }
        }

        private void OpenSelectedWeb(string scheme)
        {
            HostResult r = GetSelectedRow(); if (r == null) return;
            try { AppCtx.StartExternalApp(scheme + "://" + r.IPAddress, ""); } catch { }
        }

        private void SendSelectedWol()
        {
            HostResult r = GetSelectedRow(); if (r == null) return;
            if (string.IsNullOrEmpty(r.MACAddress) || r.MACAddress == "N/A") { Dialogs.ShowMsg(this, AppCtx.T("wolBadMac"), "warn", false); return; }
            if (NetProbes.SendWakeOnLan(r.MACAddress, ""))
            {
                string msg = AppCtx.T("wolSent", r.MACAddress + " (" + r.IPAddress + ")");
                WriteLog(msg); Dialogs.ShowMsg(this, msg, "info", false);
            }
            else Dialogs.ShowMsg(this, AppCtx.T("wolBadMac"), "error", false);
        }

        private void DoClearHistory(bool all)
        {
            try
            {
                AppCtx.ClearDiffHistory(all, fldTarget.Text.Trim());
                PopulateGrid();
                Dialogs.ShowMsg(this, AppCtx.T("msgHistCleared"), "info", false);
            }
            catch (Exception ex) { Dialogs.ShowMsg(this, ex.Message, "error", false); }
        }

        private void ExportResults(string fmt)
        {
            if (AppCtx.Results.Count == 0) { Dialogs.ShowMsg(this, AppCtx.T("errNoResults"), "warn", false); return; }
            string filter = fmt == "html" ? "HTML (*.html)|*.html" : (fmt == "csv" ? "CSV (*.csv)|*.csv" : (fmt == "json" ? "JSON (*.json)|*.json" : "Text (*.txt)|*.txt"));
            using (SaveFileDialog sfd = new SaveFileDialog { Filter = filter, FileName = "NetScan_" + DateTime.Now.ToString("yyyyMMdd_HHmmss") + "." + fmt })
            {
                if (sfd.ShowDialog(this) != DialogResult.OK) return;
                try
                {
                    string nowStr = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                    string targetKey = string.IsNullOrEmpty(AppCtx.LastNormKey) ? fldTarget.Text.Trim() : AppCtx.LastNormKey;
                    if (fmt == "html") File.WriteAllText(sfd.FileName, Reports.BuildHtmlReport(AppCtx.Results, targetKey, nowStr), new UTF8Encoding(false));
                    else if (fmt == "csv") File.WriteAllText(sfd.FileName, Reports.BuildCsvReport(AppCtx.Results), new UTF8Encoding(true));
                    else if (fmt == "json") File.WriteAllText(sfd.FileName, Reports.BuildJsonReport(AppCtx.Results, targetKey, nowStr), new UTF8Encoding(false));
                    else File.WriteAllText(sfd.FileName, Reports.BuildTxtReport(AppCtx.Results, targetKey, nowStr), new UTF8Encoding(true));
                    WriteLog(AppCtx.T("logExported", fmt.ToUpperInvariant(), sfd.FileName));
                    Dialogs.ShowMsg(this, AppCtx.T("msgSaved", sfd.FileName), "info", false);
                }
                catch (Exception ex) { Dialogs.ShowMsg(this, AppCtx.T("errExport", ex.Message), "error", false); }
            }
        }

        private void SaveLogToFile(object sender, EventArgs e)
        {
            using (SaveFileDialog sfd = new SaveFileDialog { Filter = "Log (*.log)|*.log|Text (*.txt)|*.txt", FileName = "NetScan_Log_" + DateTime.Now.ToString("yyyyMMdd_HHmmss") + ".log" })
            {
                if (sfd.ShowDialog(logForm) != DialogResult.OK) return;
                try { File.WriteAllText(sfd.FileName, logBox.Text, new UTF8Encoding(true)); }
                catch (Exception ex) { Dialogs.ShowMsg(logForm, ex.Message, "error", false); }
            }
        }

        private void StartExternalWebUi()
        {
            try
            {
                if (AppCtx.Results.Count > 0)
                {
                    if (!Directory.Exists(AppCtx.DataDir)) Directory.CreateDirectory(AppCtx.DataDir);
                    Dictionary<string, object> ho = new Dictionary<string, object>
                    {
                        { "target", AppCtx.LastTarget },
                        { "normKey", AppCtx.LastNormKey },
                        { "elapsed", AppCtx.LastElapsed },
                        { "diffHasPrev", AppCtx.DiffHasPrev },
                        { "diffAdded", AppCtx.DiffAdded.Where(x => !string.IsNullOrEmpty(x)).ToList() },
                        { "diffRemoved", AppCtx.DiffRemoved.Where(x => !string.IsNullOrEmpty(x)).ToList() },
                        { "rows", AppCtx.Results.Select(r => AppCtx.ToWebRow(r)).ToList() }
                    };
                    File.WriteAllText(AppCtx.HandoffFile, AppCtx.Json.Serialize(ho), new UTF8Encoding(false));
                }
                else if (File.Exists(AppCtx.HandoffFile))
                {
                    try { File.Delete(AppCtx.HandoffFile); } catch { }
                }

                ProcessStartInfo psi = new ProcessStartInfo(Application.ExecutablePath, "--web");
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                Process.Start(psi);
            }
            catch (Exception ex) { Dialogs.ShowMsg(this, ex.Message, "error", false); }
        }
    }
}
