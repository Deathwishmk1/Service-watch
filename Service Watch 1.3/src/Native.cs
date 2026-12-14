// Service Watch - the Win32 calls it needs: connection tables, process paths,
// reverse DNS, and a few window-styling messages.
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;

namespace ServiceWatch
{
    internal static class Native
    {
        const int AF_INET = 2;
        const int AF_INET6 = 23;
        const int TCP_TABLE_OWNER_PID_ALL = 5;
        const int UDP_TABLE_OWNER_PID = 1;
        const uint ERROR_INSUFFICIENT_BUFFER = 122;

        [DllImport("iphlpapi.dll")]
        static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool sort, int af, int tableClass, uint reserved);

        [DllImport("iphlpapi.dll")]
        static extern uint GetExtendedUdpTable(IntPtr table, ref int size, bool sort, int af, int tableClass, uint reserved);

        /// <summary>Every TCP connection and listener and every UDP socket, IPv4 and IPv6, with its process id.</summary>
        public static List<Conn> AllSockets()
        {
            var list = new List<Conn>();
            ReadTable(true, AF_INET, list);
            ReadTable(true, AF_INET6, list);
            ReadTable(false, AF_INET, list);
            ReadTable(false, AF_INET6, list);
            return list;
        }

        static void ReadTable(bool tcp, int af, List<Conn> list)
        {
            int size = 0, allocated = 0;
            IntPtr buffer = IntPtr.Zero;
            try
            {
                for (int attempt = 0; attempt < 6; attempt++)
                {
                    uint result = tcp
                        ? GetExtendedTcpTable(buffer, ref size, false, af, TCP_TABLE_OWNER_PID_ALL, 0)
                        : GetExtendedUdpTable(buffer, ref size, false, af, UDP_TABLE_OWNER_PID, 0);
                    if (result == 0)
                    {
                        if (buffer != IntPtr.Zero) Parse(buffer, allocated, tcp, af, list);
                        return;
                    }
                    if (result != ERROR_INSUFFICIENT_BUFFER || size <= 0 || size > 64 * 1024 * 1024) return;
                    if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
                    size += 8192; // room for connections opened in the meantime
                    allocated = size;
                    buffer = Marshal.AllocHGlobal(allocated);
                }
            }
            finally
            {
                if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
            }
        }

        static void Parse(IntPtr table, int allocated, bool tcp, int af, List<Conn> list)
        {
            int count = Marshal.ReadInt32(table);
            int rowSize = tcp ? (af == AF_INET ? 24 : 56) : (af == AF_INET ? 12 : 28);
            // Never read past the buffer, whatever the row count says.
            count = Math.Max(0, Math.Min(count, (allocated - 4) / rowSize));
            for (int i = 0; i < count; i++)
            {
                IntPtr r = IntPtr.Add(table, 4 + i * rowSize);
                var c = new Conn();
                c.Tcp = tcp;
                if (tcp && af == AF_INET)
                {
                    c.State = Marshal.ReadInt32(r, 0);
                    c.LocalIP = V4(r, 4);
                    c.LocalPort = Port(r, 8);
                    c.RemoteIP = V4(r, 12);
                    c.RemotePort = Port(r, 16);
                    c.Pid = Marshal.ReadInt32(r, 20);
                }
                else if (tcp)
                {
                    c.LocalIP = V6(r, 0);
                    c.LocalPort = Port(r, 20);
                    c.RemoteIP = V6(r, 24);
                    c.RemotePort = Port(r, 44);
                    c.State = Marshal.ReadInt32(r, 48);
                    c.Pid = Marshal.ReadInt32(r, 52);
                }
                else if (af == AF_INET)
                {
                    c.LocalIP = V4(r, 0);
                    c.LocalPort = Port(r, 4);
                    c.Pid = Marshal.ReadInt32(r, 8);
                }
                else
                {
                    c.LocalIP = V6(r, 0);
                    c.LocalPort = Port(r, 20);
                    c.Pid = Marshal.ReadInt32(r, 24);
                }
                list.Add(c);
            }
        }

        static IPAddress V4(IntPtr row, int offset)
        {
            return new IPAddress((long)(uint)Marshal.ReadInt32(row, offset));
        }

        static IPAddress V6(IntPtr row, int offset)
        {
            var bytes = new byte[16];
            Marshal.Copy(IntPtr.Add(row, offset), bytes, 0, 16);
            var ip = new IPAddress(bytes);
            return ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
        }

        static int Port(IntPtr row, int offset)
        {
            int p = Marshal.ReadInt32(row, offset);
            return ((p & 0xFF) << 8) | ((p >> 8) & 0xFF);
        }

        // ---- processes ----------------------------------------------------------------

        [DllImport("kernel32.dll")]
        static extern IntPtr OpenProcess(int access, bool inherit, int pid);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        static extern bool QueryFullProcessImageName(IntPtr process, int flags, StringBuilder name, ref int size);

        [DllImport("kernel32.dll")]
        static extern bool CloseHandle(IntPtr handle);

        /// <summary>The program file a process runs, or null when Windows won't say (protected processes).</summary>
        public static string ProcessPath(int pid)
        {
            IntPtr h = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, false, pid);
            if (h == IntPtr.Zero) return null;
            try
            {
                var sb = new StringBuilder(1024);
                int size = sb.Capacity;
                return QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString(0, size) : null;
            }
            finally
            {
                CloseHandle(h);
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        struct UNICODE_STRING
        {
            public ushort Length;
            public ushort MaximumLength;
            public IntPtr Buffer;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct SYSTEM_PROCESS_ID_INFORMATION
        {
            public IntPtr ProcessId;
            public UNICODE_STRING ImageName;
        }

        [DllImport("ntdll.dll")]
        static extern int NtQuerySystemInformation(int infoClass, ref SYSTEM_PROCESS_ID_INFORMATION info, int length, out int returnLength);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        static extern int QueryDosDevice(string device, StringBuilder target, int max);

        static Dictionary<string, string> devices;
        static DateTime devicesAt;

        /// <summary>
        /// The program file of any process, straight from the kernel's process list
        /// (SystemProcessIdInformation). Needs no access to the process itself, so it works for
        /// protected Windows processes without administrator rights.
        /// </summary>
        public static string ProcessPathFromKernel(int pid)
        {
            const int SystemProcessIdInformation = 88;
            const int bytes = 4096;
            IntPtr buffer = Marshal.AllocHGlobal(bytes);
            try
            {
                var info = new SYSTEM_PROCESS_ID_INFORMATION();
                info.ProcessId = new IntPtr(pid);
                info.ImageName.MaximumLength = bytes - 2;
                info.ImageName.Buffer = buffer;
                int returned;
                if (NtQuerySystemInformation(SystemProcessIdInformation, ref info, Marshal.SizeOf(typeof(SYSTEM_PROCESS_ID_INFORMATION)), out returned) != 0)
                    return null;
                if (info.ImageName.Length == 0 || info.ImageName.Length > bytes - 2) return null;
                return DosPath(Marshal.PtrToStringUni(buffer, info.ImageName.Length / 2));
            }
            catch (EntryPointNotFoundException) { return null; }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        /// <summary>"C:\Windows\..." for "\Device\HarddiskVolume3\Windows\...".</summary>
        static string DosPath(string nt)
        {
            if (string.IsNullOrEmpty(nt)) return null;
            if (nt.StartsWith(@"\??\")) return nt.Substring(4);
            if (nt.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
                return Environment.GetFolderPath(Environment.SpecialFolder.Windows) + nt.Substring(11);
            if (devices == null || DateTime.Now - devicesAt > TimeSpan.FromMinutes(1))
            {
                var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                var target = new StringBuilder(1024);
                foreach (string drive in Environment.GetLogicalDrives())
                {
                    string letter = drive.Substring(0, 2);
                    target.Clear();
                    if (QueryDosDevice(letter, target, target.Capacity) > 0) map[target.ToString()] = letter;
                }
                devices = map;
                devicesAt = DateTime.Now;
            }
            foreach (var kv in devices)
                if (nt.StartsWith(kv.Key + "\\", StringComparison.OrdinalIgnoreCase)) return kv.Value + nt.Substring(kv.Key.Length);
            return null;
        }

        // ---- reverse DNS -------------------------------------------------------------

        [DllImport("dnsapi.dll", CharSet = CharSet.Unicode, EntryPoint = "DnsQuery_W")]
        static extern int DnsQuery(string name, ushort type, uint options, IntPtr extra, out IntPtr results, IntPtr reserved);

        [DllImport("dnsapi.dll")]
        static extern void DnsRecordListFree(IntPtr list, int freeType);

        /// <summary>The PTR name your DNS server gives for an address, or null.</summary>
        public static string ReverseLookup(IPAddress ip)
        {
            IntPtr results;
            int status = DnsQuery(ReverseName(ip), 12 /* PTR */, 0, IntPtr.Zero, out results, IntPtr.Zero);
            if (status != 0 || results == IntPtr.Zero) return null;
            try
            {
                int typeOffset = 2 * IntPtr.Size;      // after pNext and pName
                int dataOffset = 2 * IntPtr.Size + 16; // after wType, wDataLength, Flags, dwTtl, dwReserved
                for (IntPtr r = results; r != IntPtr.Zero; r = Marshal.ReadIntPtr(r))
                {
                    if ((ushort)Marshal.ReadInt16(r, typeOffset) != 12) continue;
                    IntPtr host = Marshal.ReadIntPtr(r, dataOffset);
                    if (host != IntPtr.Zero) return Marshal.PtrToStringUni(host);
                }
                return null;
            }
            finally
            {
                DnsRecordListFree(results, 1);
            }
        }

        static string ReverseName(IPAddress ip)
        {
            byte[] b = ip.GetAddressBytes();
            var sb = new StringBuilder();
            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                for (int i = 3; i >= 0; i--) sb.Append(b[i]).Append('.');
                return sb.Append("in-addr.arpa").ToString();
            }
            const string hex = "0123456789abcdef";
            for (int i = 15; i >= 0; i--)
            {
                sb.Append(hex[b[i] & 0xF]).Append('.');
                sb.Append(hex[b[i] >> 4]).Append('.');
            }
            return sb.Append("ip6.arpa").ToString();
        }

        // ---- windows ------------------------------------------------------------------

        [DllImport("dwmapi.dll")]
        static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

        /// <summary>Dark (or light) title bar in the window's own colour on Windows 10/11.</summary>
        public static void StyleTitleBar(IntPtr hwnd, bool dark, Color caption)
        {
            try
            {
                int on = dark ? 1 : 0;
                DwmSetWindowAttribute(hwnd, 20 /* DWMWA_USE_IMMERSIVE_DARK_MODE */, ref on, 4);
                int colour = caption.R | (caption.G << 8) | (caption.B << 16);
                DwmSetWindowAttribute(hwnd, 35 /* DWMWA_CAPTION_COLOR, Windows 11 */, ref colour, 4);
            }
            catch (DllNotFoundException)
            {
                // No DWM: the title bar keeps its default look.
            }
        }

        [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)]
        static extern int SetWindowTheme(IntPtr hwnd, string app, string idList);

        /// <summary>Dark scroll bars for list and text controls.</summary>
        public static void ThemeScrollbars(Control control, bool dark)
        {
            try { SetWindowTheme(control.Handle, dark ? "DarkMode_Explorer" : "Explorer", null); }
            catch (DllNotFoundException) { }
        }

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        static extern IntPtr SendMessage(IntPtr hwnd, int msg, IntPtr wParam, string lParam);

        [DllImport("user32.dll")]
        static extern IntPtr SendMessage(IntPtr hwnd, int msg, IntPtr wParam, ref Point lParam);

        [DllImport("user32.dll")]
        static extern IntPtr SendMessage(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam);

        public static void SetCueBanner(TextBox box, string text)
        {
            SendMessage(box.Handle, 0x1501 /* EM_SETCUEBANNER */, (IntPtr)1, text);
        }

        public static Point GetScroll(RichTextBox box)
        {
            var p = new Point();
            SendMessage(box.Handle, 0x4DD /* EM_GETSCROLLPOS */, IntPtr.Zero, ref p);
            return p;
        }

        public static void SetScroll(RichTextBox box, Point p)
        {
            SendMessage(box.Handle, 0x4DE /* EM_SETSCROLLPOS */, IntPtr.Zero, ref p);
        }

        public static void SetRedraw(Control control, bool on)
        {
            SendMessage(control.Handle, 0x000B /* WM_SETREDRAW */, (IntPtr)(on ? 1 : 0), IntPtr.Zero);
            if (on) control.Invalidate(true);
        }

        [DllImport("user32.dll")]
        static extern int GetWindowLong(IntPtr hwnd, int index);

        [DllImport("user32.dll")]
        static extern int SetWindowLong(IntPtr hwnd, int index, int value);

        [DllImport("user32.dll")]
        static extern bool SetWindowPos(IntPtr hwnd, IntPtr after, int x, int y, int cx, int cy, uint flags);

        /// <summary>Removes WS_HSCROLL; called while a list recalculates its frame so the bar never shows.
        /// Returns true when it had to remove it (the frame then needs redrawing).</summary>
        public static bool DropHorizontalScrollbar(IntPtr hwnd)
        {
            const int GWL_STYLE = -16, WS_HSCROLL = 0x00100000;
            int style = GetWindowLong(hwnd, GWL_STYLE);
            if ((style & WS_HSCROLL) == 0) return false;
            SetWindowLong(hwnd, GWL_STYLE, style & ~WS_HSCROLL);
            return true;
        }

        public static void RedrawFrame(IntPtr hwnd)
        {
            // SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED
            SetWindowPos(hwnd, IntPtr.Zero, 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0004 | 0x0010 | 0x0020);
        }

        [DllImport("user32.dll")]
        static extern bool PrintWindow(IntPtr hwnd, IntPtr hdc, uint flags);

        /// <summary>A picture of a window, including its native child windows.</summary>
        public static Bitmap Capture(Form form)
        {
            var bmp = new Bitmap(form.Width, form.Height);
            using (var g = Graphics.FromImage(bmp))
            {
                IntPtr hdc = g.GetHdc();
                try { PrintWindow(form.Handle, hdc, 2 /* PW_RENDERFULLCONTENT */); }
                finally { g.ReleaseHdc(hdc); }
            }
            return bmp;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        static extern IntPtr LoadLibrary(string name);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        static extern bool SetDllDirectory(string path);

        /// <summary>Loads a Windows DLL by its full System32 path, never by bare name.</summary>
        public static bool LoadSystemLibrary(string name)
        {
            return LoadLibrary(System.IO.Path.Combine(Environment.SystemDirectory, name)) != IntPtr.Zero;
        }

        /// <summary>Takes the current directory out of the DLL search order for the whole process.</summary>
        public static void HardenDllSearch()
        {
            try { SetDllDirectory(""); }
            catch (EntryPointNotFoundException) { } // very old Windows: nothing to harden
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct ShellExecuteInfo
        {
            public int cbSize;
            public uint fMask;
            public IntPtr hwnd;
            public string lpVerb;
            public string lpFile;
            public string lpParameters;
            public string lpDirectory;
            public int nShow;
            public IntPtr hInstApp;
            public IntPtr lpIDList;
            public string lpClass;
            public IntPtr hkeyClass;
            public uint dwHotKey;
            public IntPtr hIcon;
            public IntPtr hProcess;
        }

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        static extern bool ShellExecuteEx(ref ShellExecuteInfo info);

        /// <summary>Opens Explorer's Properties window for a file (its Digital Signatures tab shows the publisher).</summary>
        public static void ShowFileProperties(string path, IntPtr owner)
        {
            var info = new ShellExecuteInfo();
            info.cbSize = Marshal.SizeOf(typeof(ShellExecuteInfo));
            info.fMask = 0x0000000C; // SEE_MASK_INVOKEIDLIST
            info.hwnd = owner;
            info.lpVerb = "properties";
            info.lpFile = path;
            info.nShow = 5;
            ShellExecuteEx(ref info);
        }
    }
}
