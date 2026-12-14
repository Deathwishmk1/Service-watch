// Service Watch - start-up, one window at a time, settings, the app icon and the text report.
//
//   ServiceWatch.exe                      open the widget
//   ServiceWatch.exe --report FILE        write a text report of everything and exit
//   ServiceWatch.exe --screenshot FILE    open, wait a few seconds, save a picture of the window, exit
//   ServiceWatch.exe --write-icon FILE    write the app icon (used by build.ps1)
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Globalization;
using System.IO;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

namespace ServiceWatch
{
    internal static class Program
    {
        const string ShowEventName = "Local\\ServiceWatch.Show";
        // The installer's AppMutex: while these exist, Setup and Uninstall ask to close Service Watch first.
        const string RunningMutexName = "ServiceWatch.Running";
        static EventWaitHandle showEvent;
        static RegisteredWaitHandle showWait;
        static readonly List<Mutex> runningMutexes = new List<Mutex>();

        /// <summary>"1.0", from AssemblyInfo.cs.</summary>
        public static string Version
        {
            get
            {
                Version v = typeof(Program).Assembly.GetName().Version;
                return v.Major + "." + v.Minor + (v.Build > 0 ? "." + v.Build : "");
            }
        }

        static void MarkRunning()
        {
            foreach (string name in new[] { RunningMutexName, "Global\\" + RunningMutexName })
            {
                try { runningMutexes.Add(new Mutex(false, name)); }
                catch (UnauthorizedAccessException) { } // a copy running as administrator already made it
                catch (WaitHandleCannotBeOpenedException) { }
            }
        }

        [STAThread]
        static int Main(string[] args)
        {
            Native.HardenDllSearch();
            string report = Arg(args, "--report"), shot = Arg(args, "--screenshot"), icon = Arg(args, "--write-icon");
            if (icon != null) { WriteIcon(icon); return 0; }
            if (report != null) return WriteReport(report);

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
            Application.ThreadException += (sender, e) =>
            {
                if (shot != null) { try { File.WriteAllText(shot + ".error.txt", e.Exception.ToString()); } catch (Exception) { } Environment.Exit(1); }
                MessageBox.Show("Service Watch ran into a problem and skipped it:\n\n" + e.Exception.Message, "Service Watch",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
            };

            if (shot == null && !TryClaim()) return 0; // already open: the other copy comes to the front
            if (shot == null) MarkRunning();
            Settings settings = Settings.Load();
            string size = Arg(args, "--size"); // e.g. 460x780, for screenshots (never saved)
            if (shot != null && size != null)
            {
                string[] wh = size.Split('x');
                int w, h;
                if (wh.Length == 2 && int.TryParse(wh[0], out w) && int.TryParse(wh[1], out h) && w >= 300 && h >= 300) { settings.W = w; settings.H = h; }
            }
            var form = new MainForm(settings, shot, Arg(args, "--view"), Arg(args, "--search"));
            if (shot == null) Listen(form);
            Application.Run(form);
            return 0;
        }

        static string Arg(string[] args, string name)
        {
            for (int i = 0; i < args.Length - 1; i++)
                if (string.Equals(args[i], name, StringComparison.OrdinalIgnoreCase)) return args[i + 1];
            return null;
        }

        public static bool IsAdmin()
        {
            using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }

        public static bool HasFont(string name)
        {
            try
            {
                using (var f = new FontFamily(name)) return true;
            }
            catch (ArgumentException) { return false; }
        }

        // ---- one copy at a time ----------------------------------------------------------------

        static bool TryClaim()
        {
            try
            {
                bool created;
                showEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ShowEventName, out created);
                if (created) return true;
                showEvent.Set();
                showEvent.Dispose();
                showEvent = null;
                return false;
            }
            catch (UnauthorizedAccessException)
            {
                return true; // a copy running as administrator owns the name: just open another window
            }
        }

        static void Listen(MainForm form)
        {
            if (showEvent == null) return;
            showWait = ThreadPool.RegisterWaitForSingleObject(showEvent, delegate
            {
                try { form.BeginInvoke(new Action(form.BringUp)); }
                catch (InvalidOperationException) { } // closing
            }, null, -1, false);
        }

        public static void ReleaseInstance()
        {
            if (showWait != null) { showWait.Unregister(null); showWait = null; }
            if (showEvent != null) { showEvent.Dispose(); showEvent = null; }
        }

        public static void ClaimInstance(MainForm form)
        {
            if (TryClaim()) Listen(form);
        }

        // ---- report ------------------------------------------------------------------------

        static int WriteReport(string path)
        {
            try
            {
                var collector = new Collector();
                collector.Names.Start(4);
                collector.Collect();
                Thread.Sleep(2500);
                collector.Collect();
                Thread.Sleep(2500);
                collector.Collect();
                Lookups.WaitUntilChecked(TimeSpan.FromSeconds(60)); // ratings need every signature
                Snapshot snap = collector.Collect();
                var doc = new TextDoc();
                new DetailWriter(doc, snap, collector.Names, Palette.DarkPalette(), IsAdmin(), true, null)
                    .Report(Views.Network(snap, collector.Names, false, true, ""));
                File.WriteAllText(path, doc.ToString(), new UTF8Encoding(true));
                return 0;
            }
            catch (Exception ex)
            {
                try { File.WriteAllText(path + ".error.txt", ex.ToString()); } catch (Exception) { }
                return 1;
            }
        }

        // ---- icon ----------------------------------------------------------------------------

        static Icon icon;

        public static Icon AppIcon()
        {
            if (icon != null) return icon;
            try { icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); }
            catch (Exception) { icon = null; } // fall back to drawing it
            if (icon == null)
            {
                using (Bitmap b = DrawIcon(32)) icon = Icon.FromHandle(b.GetHicon());
            }
            return icon;
        }

        /// <summary>A rounded blue square with a node, a ring and one amber connection.</summary>
        public static Bitmap DrawIcon(int size)
        {
            var bmp = new Bitmap(size, size, PixelFormat.Format32bppArgb);
            using (Graphics g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                float s = size;
                var box = new RectangleF(s * 0.04f, s * 0.04f, s * 0.92f, s * 0.92f);
                using (GraphicsPath path = Rounded(box, s * 0.24f))
                using (var fill = new LinearGradientBrush(new PointF(0, 0), new PointF(s, s), Color.FromArgb(0x2A, 0x7F, 0xE8), Color.FromArgb(0x14, 0x3C, 0x82)))
                    g.FillPath(fill, path);
                float cx = s * 0.44f, cy = s * 0.56f;
                using (var ring = new Pen(Color.FromArgb(150, 255, 255, 255), Math.Max(1f, s * 0.055f)))
                    g.DrawEllipse(ring, cx - s * 0.25f, cy - s * 0.25f, s * 0.5f, s * 0.5f);
                var amber = Color.FromArgb(0xF2, 0xA9, 0x50);
                float ax = s * 0.74f, ay = s * 0.27f;
                using (var line = new Pen(amber, Math.Max(1f, s * 0.07f)) { StartCap = LineCap.Round, EndCap = LineCap.Round })
                    g.DrawLine(line, cx, cy, ax, ay);
                using (var white = new SolidBrush(Color.White))
                    g.FillEllipse(white, cx - s * 0.09f, cy - s * 0.09f, s * 0.18f, s * 0.18f);
                using (var dot = new SolidBrush(amber))
                    g.FillEllipse(dot, ax - s * 0.1f, ay - s * 0.1f, s * 0.2f, s * 0.2f);
            }
            return bmp;
        }

        static GraphicsPath Rounded(RectangleF r, float radius)
        {
            var path = new GraphicsPath();
            float d = radius * 2;
            path.AddArc(r.X, r.Y, d, d, 180, 90);
            path.AddArc(r.Right - d, r.Y, d, d, 270, 90);
            path.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            path.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
            path.CloseFigure();
            return path;
        }

        static void WriteIcon(string path)
        {
            int[] sizes = { 16, 20, 24, 32, 40, 48, 64, 256 };
            var images = new List<byte[]>();
            foreach (int size in sizes)
            {
                using (Bitmap b = DrawIcon(size))
                using (var ms = new MemoryStream())
                {
                    b.Save(ms, ImageFormat.Png);
                    images.Add(ms.ToArray());
                }
            }
            using (var file = new FileStream(path, FileMode.Create, FileAccess.Write))
            using (var w = new BinaryWriter(file))
            {
                w.Write((short)0);
                w.Write((short)1);
                w.Write((short)sizes.Length);
                int offset = 6 + 16 * sizes.Length;
                for (int i = 0; i < sizes.Length; i++)
                {
                    w.Write((byte)(sizes[i] >= 256 ? 0 : sizes[i]));
                    w.Write((byte)(sizes[i] >= 256 ? 0 : sizes[i]));
                    w.Write((byte)0);
                    w.Write((byte)0);
                    w.Write((short)1);
                    w.Write((short)32);
                    w.Write(images[i].Length);
                    w.Write(offset);
                    offset += images[i].Length;
                }
                foreach (byte[] image in images) w.Write(image);
            }
        }
    }

    /// <summary>Window place and options, kept in %APPDATA%\ServiceWatch\settings.ini.</summary>
    internal sealed class Settings
    {
        public int X = int.MinValue, Y, W, H, Interval = 2;
        public bool TopMost, InternetOnly, Lookup = true, Earlier = true;
        public string View = "network";
        public double Split = 0.44;

        static string FilePath
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "ServiceWatch", "settings.ini"); }
        }

        public static Settings Load()
        {
            var s = new Settings();
            try
            {
                if (!File.Exists(FilePath)) return s;
                foreach (string line in File.ReadAllLines(FilePath))
                {
                    int eq = line.IndexOf('=');
                    if (eq <= 0) continue;
                    string key = line.Substring(0, eq).Trim(), value = line.Substring(eq + 1).Trim();
                    int n;
                    double d;
                    bool on = value == "1";
                    switch (key)
                    {
                        case "x": if (int.TryParse(value, out n)) s.X = n; break;
                        case "y": if (int.TryParse(value, out n)) s.Y = n; break;
                        case "w": if (int.TryParse(value, out n)) s.W = n; break;
                        case "h": if (int.TryParse(value, out n)) s.H = n; break;
                        case "interval": if (int.TryParse(value, out n) && n >= 1 && n <= 60) s.Interval = n; break;
                        case "topmost": s.TopMost = on; break;
                        case "internet": s.InternetOnly = on; break;
                        case "lookup": s.Lookup = on; break;
                        case "earlier": s.Earlier = on; break;
                        case "view": if (value == "network" || value == "services" || value == "outbound" || value == "apps") s.View = value; break;
                        case "split": if (double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out d)) s.Split = d; break;
                    }
                }
            }
            catch (Exception) { } // unreadable settings: start with the defaults
            return s;
        }

        public void Save()
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(FilePath));
                var sb = new StringBuilder();
                sb.AppendLine("x=" + X).AppendLine("y=" + Y).AppendLine("w=" + W).AppendLine("h=" + H);
                sb.AppendLine("interval=" + Interval).AppendLine("topmost=" + (TopMost ? 1 : 0));
                sb.AppendLine("internet=" + (InternetOnly ? 1 : 0)).AppendLine("lookup=" + (Lookup ? 1 : 0));
                sb.AppendLine("earlier=" + (Earlier ? 1 : 0)).AppendLine("view=" + View);
                sb.AppendLine("split=" + Split.ToString("0.###", CultureInfo.InvariantCulture));
                File.WriteAllText(FilePath, sb.ToString());
            }
            catch (Exception) { } // read-only profile: the next start uses the defaults
        }
    }

    /// <summary>"Start with Windows": a value under HKCU\...\Run, for this user only.</summary>
    internal static class Startup
    {
        const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
        const string Name = "Service Watch";

        public static bool IsOn()
        {
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(RunKey))
                    return key != null && key.GetValue(Name) != null;
            }
            catch (Exception) { return false; }
        }

        public static void Set(bool on)
        {
            using (RegistryKey key = Registry.CurrentUser.CreateSubKey(RunKey))
            {
                if (on) key.SetValue(Name, "\"" + Application.ExecutablePath + "\"");
                else key.DeleteValue(Name, false);
            }
        }
    }
}
