using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using NetScanUI;

namespace NetScanApp
{
    internal static class Program
    {
        [DllImport("user32.dll")]
        private static extern bool SetProcessDPIAware();

        [STAThread]
        private static void Main(string[] args)
        {
            try { SetProcessDPIAware(); } catch { }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            bool noBrowser = false;
            List<string> rest = new List<string>();
            if (args != null)
            {
                foreach (string a in args)
                {
                    string lo = (a ?? "").Trim().ToLowerInvariant();
                    if (lo == "--web" || lo == "-web" || lo == "/web") AppCtx.WebMode = true;
                    else if (lo == "--nobrowser") noBrowser = true;
                    else if (lo.Length > 0) rest.Add(a.Trim());
                }
            }
            AppCtx.AutoTarget = string.Join(" ", rest);

            AppCtx.InitResources();
            Theme.Init(960, 740);
            if (AppCtx.GetSetting("Theme", "dark") == "light") Theme.SetPalette(true);

            if (AppCtx.WebMode)
            {
                WebServer.Run(noBrowser);
                return;
            }

            Application.Run(new MainForm());
        }
    }
}
