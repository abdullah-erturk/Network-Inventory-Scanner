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
