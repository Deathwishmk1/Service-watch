// Service Watch - gathers sockets, processes and services every few seconds, groups them by
// program, remembers recent destinations, and looks up names for addresses in the background.
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Threading;
using Microsoft.Win32;

namespace ServiceWatch
{
    internal sealed class Collector
    {
        public readonly Names Names = new Names();
        public static readonly TimeSpan Memory = TimeSpan.FromMinutes(30);
        public volatile bool RememberEarlier = true;

        static readonly HashSet<string> NoFile = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "Idle", "System", "Registry", "Memory Compression", "Secure System", "vmmem", "vmmemWSL", "Interrupts"
        };

        sealed class History
        {
            public Group Last;
            public DateTime LastActive;
            public readonly Dictionary<string, Endpoint> Seen = new Dictionary<string, Endpoint>();
        }

        readonly Dictionary<int, string> nameByPid = new Dictionary<int, string>();
        readonly Dictionary<int, string> pathByPid = new Dictionary<int, string>();
        readonly Dictionary<string, FileMeta> metaByPath = new Dictionary<string, FileMeta>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, History> history = new Dictionary<string, History>();
        readonly HashSet<int> unknownHosts = new HashSet<int>();
        List<ServiceInfo> services;
        DateTime servicesAt = DateTime.MinValue, netAt = DateTime.MinValue, dnsAt = DateTime.MinValue;
        bool servicesLoaded;
        NetInfo net;

        public static bool IsServiceHost(string exe)
        {
            return string.Equals(exe, "svchost.exe", StringComparison.OrdinalIgnoreCase);
        }

        public Snapshot Collect()
        {
            DateTime now = DateTime.Now;
            var snap = new Snapshot();
            snap.Time = now;
            if (net == null || now - netAt > TimeSpan.FromSeconds(60)) { net = ReadNetInfo(); netAt = now; }
            snap.Net = net;
            if (Names.Enabled && now - dnsAt > TimeSpan.FromSeconds(15)) { dnsAt = now; Names.ReadDnsCache(); }

            List<Conn> sockets = Native.AllSockets();
            Dictionary<int, string> procs = ReadProcesses();

            // Services: every 30 s, or sooner when a new service host appears.
            Dictionary<int, List<ServiceInfo>> byPid = ServicesByPid();
            bool refresh = services == null || now - servicesAt > TimeSpan.FromSeconds(30);
            if (!refresh && now - servicesAt > TimeSpan.FromSeconds(5))
            {
                foreach (var kv in procs)
                {
                    if (string.Equals(kv.Value, "svchost", StringComparison.OrdinalIgnoreCase)
                        && !byPid.ContainsKey(kv.Key) && !unknownHosts.Contains(kv.Key)) { refresh = true; break; }
                }
            }
            if (refresh)
            {
                servicesAt = now;
                try
                {
                    services = ReadServices();
                    servicesLoaded = true;
                    foreach (var s in services)
                        if (s.PathName != null && s.PathName.IndexOf("svchost.exe", StringComparison.OrdinalIgnoreCase) >= 0)
                            s.Dll = DllFor(s.Name);
                }
                catch (Exception) { if (services == null) services = new List<ServiceInfo>(); } // WMI busy: keep the old list
                byPid = ServicesByPid();
                unknownHosts.Clear();
                foreach (var kv in procs)
                    if (string.Equals(kv.Value, "svchost", StringComparison.OrdinalIgnoreCase) && !byPid.ContainsKey(kv.Key))
                        unknownHosts.Add(kv.Key);
            }

            // Program files, read once per process.
            foreach (var kv in procs)
            {
                string old;
                if (!nameByPid.TryGetValue(kv.Key, out old) || old != kv.Value)
                {
                    nameByPid[kv.Key] = kv.Value;
                    pathByPid[kv.Key] = kv.Key <= 4 || NoFile.Contains(kv.Value) ? null
                        : Native.ProcessPath(kv.Key) ?? Native.ProcessPathFromKernel(kv.Key);
                    Lookups.Revalidate(pathByPid[kv.Key]); // a new process: its file may have been updated
                }
                List<ServiceInfo> svcs;
                if (pathByPid[kv.Key] == null && byPid.TryGetValue(kv.Key, out svcs))
                    pathByPid[kv.Key] = ExeFromCommand(svcs[0].PathName, kv.Value);
            }
            foreach (int gone in nameByPid.Keys.Where(k => !procs.ContainsKey(k)).ToList())
            {
                nameByPid.Remove(gone);
                pathByPid.Remove(gone);
            }

            // Groups: one per program file; Windows service hosts one per set of services.
            var groups = new Dictionary<string, Group>();
            var keyOf = new Dictionary<int, string>();
            foreach (var kv in procs)
            {
                int pid = kv.Key;
                string path = pathByPid[pid];
                string exe = path != null ? Path.GetFileName(path) : (NoFile.Contains(kv.Value) ? kv.Value : kv.Value + ".exe");
                List<ServiceInfo> svcs;
                byPid.TryGetValue(pid, out svcs);
                string key;
                if (pid == 0) key = "idle";
                else if (pid == 4) key = "system";
                else if (IsServiceHost(exe))
                    key = svcs != null
                        ? "svc:" + string.Join("+", svcs.Select(s => s.Name).OrderBy(n => n, StringComparer.OrdinalIgnoreCase))
                        : "pid:" + pid;
                else key = path != null ? "exe:" + path.ToLowerInvariant() : "name:" + exe.ToLowerInvariant();
                Group g;
                if (!groups.TryGetValue(key, out g))
                {
                    g = new Group();
                    g.Key = key;
                    g.Exe = exe;
                    g.Path = path;
                    g.Special = pid == 0 ? "idle" : pid == 4 ? "system" : null;
                    groups[key] = g;
                }
                g.Pids.Add(pid);
                if (svcs != null) foreach (var s in svcs) if (!g.Services.Contains(s)) g.Services.Add(s);
                keyOf[pid] = key;
            }
            foreach (var g in groups.Values)
            {
                g.Pids.Sort();
                g.Services.Sort((a, b) => string.Compare(a.DisplayName ?? a.Name, b.DisplayName ?? b.Name, StringComparison.CurrentCultureIgnoreCase));
            }

            // Sockets to groups.
            var open = new Dictionary<string, List<Conn>>();
            var portKey = new Dictionary<int, string>();
            var anyListen = new HashSet<int>();
            foreach (var c in sockets)
            {
                string key;
                if (!keyOf.TryGetValue(c.Pid, out key)) continue; // the process ended between the two reads
                Group g = groups[key];
                if (c.Tcp && key != "idle")
                {
                    if (c.State == TcpStates.Listen) { portKey[c.LocalPort] = key; anyListen.Add(c.LocalPort); }
                    else if (!portKey.ContainsKey(c.LocalPort)) portKey[c.LocalPort] = key;
                }
                if (c.IsListener)
                {
                    g.Sockets.Add(c);
                    if (c.Tcp) g.ListenPorts.Add(c.LocalPort);
                    continue;
                }
                if (c.RemoteIP == null || Where.IsUnspecified(c.RemoteIP)) continue;
                List<Conn> list;
                if (!open.TryGetValue(key, out list)) { list = new List<Conn>(); open[key] = list; }
                list.Add(c);
            }

            int total = 0;
            foreach (var kv in open)
            {
                Group g = groups[kv.Key];
                HashSet<int> listening = g.Special == "idle" ? anyListen : g.ListenPorts;
                var eps = new Dictionary<string, Endpoint>();
                foreach (var c in kv.Value)
                {
                    bool incoming = listening.Contains(c.LocalPort);
                    var e = new Endpoint();
                    e.IP = c.RemoteIP;
                    e.Port = incoming ? c.LocalPort : c.RemotePort;
                    e.PeerPort = c.RemotePort;
                    e.Incoming = incoming;
                    e.Last = now;
                    Endpoint have;
                    if (eps.TryGetValue(e.Key, out have)) e = have; else eps[e.Key] = e;
                    e.Count++;
                    e.States.Add(c.State);
                }
                g.Active = eps.Values.ToList();
                g.ActiveCount = kv.Value.Count;
                if (g.Special != "idle") total += kv.Value.Count;
            }

            if (!RememberEarlier) history.Clear();
            else UpdateHistory(groups, now);

            foreach (var g in groups.Values)
            {
                if (!g.NotRunning)
                {
                    g.Meta = MetaFor(g.Path);
                    g.Title = Knowledge.TitleFor(g);
                }
                if (g.Title == null) g.Title = g.Exe;
                g.Scope = g.Active.Count == 0 ? Where.None : g.Active.Max(e => Where.Scope(e.IP, net));
                g.EarlierScope = g.Earlier.Count == 0 ? Where.None : g.Earlier.Max(e => Where.Scope(e.IP, net));
                foreach (var e in g.Active) WantName(e.IP);
                foreach (var e in g.Earlier) WantName(e.IP);
                Lookups.QueueSignature(g.Path); // every program gets checked, so every row can be rated
                foreach (var s in g.Services) Lookups.QueueSignature(s.Dll);
            }
            foreach (var kv in portKey)
            {
                Group g;
                if (groups.TryGetValue(kv.Value, out g)) snap.PortOwner[kv.Key] = g.Title;
            }

            snap.Services = (services ?? new List<ServiceInfo>())
                .OrderBy(s => s.DisplayName ?? s.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
            foreach (var g in groups.Values)
                if (!g.NotRunning) foreach (var s in g.Services) snap.ByService[s.Name] = g;
            snap.Groups = groups.Values.ToList();
            snap.Connections = total;
            snap.ServicesLoaded = servicesLoaded;
            return snap;
        }

        void UpdateHistory(Dictionary<string, Group> groups, DateTime now)
        {
            foreach (var g in groups.Values)
            {
                if (g.Special == "idle") continue;
                History h;
                if (!history.TryGetValue(g.Key, out h))
                {
                    if (g.Active.Count == 0) continue;
                    h = new History();
                    history[g.Key] = h;
                }
                h.Last = g;
                if (g.Active.Count == 0) continue;
                h.LastActive = now;
                foreach (var e in g.Active)
                {
                    Endpoint seen;
                    if (!h.Seen.TryGetValue(e.Key, out seen)) { seen = e.Copy(); h.Seen[e.Key] = seen; }
                    seen.Last = now;
                    seen.Count = Math.Max(seen.Count, e.Count);
                    seen.PeerPort = e.PeerPort;
                }
            }

            // Closed connections Windows no longer ties to a program: drop those we saw while they were open.
            Group idle;
            if (groups.TryGetValue("idle", out idle) && idle.Active.Count > 0)
            {
                var known = new HashSet<string>();
                foreach (var h in history.Values)
                    foreach (var e in h.Seen.Values) known.Add(Where.Key(e.IP) + "|" + e.Port);
                idle.Active = idle.Active.Where(e => !known.Contains(Where.Key(e.IP) + "|" + e.Port)).ToList();
                idle.ActiveCount = idle.Active.Sum(e => e.Count);
            }

            foreach (var kv in history.ToList())
            {
                History h = kv.Value;
                foreach (string old in h.Seen.Where(x => now - x.Value.Last > Memory).Select(x => x.Key).ToList())
                    h.Seen.Remove(old);
                if (h.Seen.Count == 0) { history.Remove(kv.Key); continue; }
                Group g;
                if (!groups.TryGetValue(kv.Key, out g))
                {
                    g = Ghost(h);
                    groups[kv.Key] = g;
                }
                var current = new HashSet<string>(g.Active.Select(e => e.Key));
                foreach (var e in h.Seen.Values)
                    if (!current.Contains(e.Key)) g.Earlier.Add(e.Copy());
                g.Earlier.Sort((a, b) => b.Last.CompareTo(a.Last));
            }
        }

        static Group Ghost(History h)
        {
            Group last = h.Last;
            var g = new Group();
            g.Key = last.Key;
            g.Title = last.Title;
            g.Exe = last.Exe;
            g.Path = last.Path;
            g.Meta = last.Meta;
            g.Special = last.Special;
            g.Services.AddRange(last.Services);
            g.Pids.AddRange(last.Pids);
            g.NotRunning = true;
            g.LastActive = h.LastActive;
            return g;
        }

        void WantName(IPAddress ip)
        {
            if (Where.IsMulticast(ip)) return;
            if (Where.Scope(ip, net) >= Where.Local) Names.Want(ip);
        }

        Dictionary<int, List<ServiceInfo>> ServicesByPid()
        {
            var map = new Dictionary<int, List<ServiceInfo>>();
            if (services == null) return map;
            foreach (var s in services)
            {
                if (s.Pid <= 0) continue;
                List<ServiceInfo> list;
                if (!map.TryGetValue(s.Pid, out list)) { list = new List<ServiceInfo>(); map[s.Pid] = list; }
                list.Add(s);
            }
            return map;
        }

        static Dictionary<int, string> ReadProcesses()
        {
            var map = new Dictionary<int, string>();
            foreach (var p in Process.GetProcesses())
            {
                try { map[p.Id] = p.ProcessName; }
                catch (InvalidOperationException) { } // ended while we looked
                finally { p.Dispose(); }
            }
            return map;
        }

        static List<ServiceInfo> ReadServices()
        {
            var list = new List<ServiceInfo>();
            const string query = "SELECT Name, DisplayName, Description, ProcessId, StartMode, StartName, PathName, State " +
                                 "FROM Win32_Service WHERE ProcessId <> 0";
            using (var searcher = new ManagementObjectSearcher(query))
            using (var results = searcher.Get())
            {
                foreach (ManagementBaseObject mo in results)
                {
                    using (mo)
                    {
                        var s = new ServiceInfo();
                        s.Name = Clean(mo["Name"]);
                        s.DisplayName = Clean(mo["DisplayName"]);
                        s.Description = Clean(mo["Description"]);
                        s.StartMode = Clean(mo["StartMode"]);
                        s.Account = Clean(mo["StartName"]);
                        s.PathName = Clean(mo["PathName"]);
                        s.State = Clean(mo["State"]);
                        object pid = mo["ProcessId"];
                        s.Pid = pid == null ? 0 : Convert.ToInt32(pid);
                        if (s.Name != null) list.Add(s);
                    }
                }
            }
            return list;
        }

        readonly Dictionary<string, string> dllByService = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        /// <summary>The ServiceDll a svchost service loads, from its registry key (or its per-user template's).</summary>
        string DllFor(string service)
        {
            string dll;
            if (dllByService.TryGetValue(service, out dll)) return dll;
            dll = null;
            foreach (string name in new[] { service, Knowledge.TemplateName(service) }.Distinct())
            {
                foreach (string sub in new[] { "\\Parameters", "" })
                {
                    try
                    {
                        using (RegistryKey key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + name + sub))
                        {
                            string value = key == null ? null : key.GetValue("ServiceDll") as string;
                            if (!string.IsNullOrEmpty(value)) { dll = Environment.ExpandEnvironmentVariables(value.Trim('"')); break; }
                        }
                    }
                    catch (Exception) { } // unreadable key: the DLL stays unknown
                }
                if (dll != null) break;
            }
            dllByService[service] = dll;
            return dll;
        }

        static string Clean(object value)
        {
            string s = value as string;
            if (s == null) return null;
            s = s.Trim();
            return s.Length == 0 ? null : s;
        }

        /// <summary>The program file in a service's command line, if it matches the process name.</summary>
        static string ExeFromCommand(string command, string processName)
        {
            if (string.IsNullOrEmpty(command)) return null;
            string path;
            if (command.StartsWith("\""))
            {
                int end = command.IndexOf('"', 1);
                path = end > 1 ? command.Substring(1, end - 1) : null;
            }
            else
            {
                int exe = command.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
                path = exe > 0 ? command.Substring(0, exe + 4) : null;
            }
            if (path == null) return null;
            try
            {
                path = Environment.ExpandEnvironmentVariables(path);
                return string.Equals(Path.GetFileNameWithoutExtension(path), processName, StringComparison.OrdinalIgnoreCase) ? path : null;
            }
            catch (ArgumentException) { return null; }
        }

        FileMeta MetaFor(string path)
        {
            if (path == null) return null;
            FileMeta meta;
            if (metaByPath.TryGetValue(path, out meta)) return meta;
            meta = new FileMeta();
            try
            {
                FileVersionInfo v = FileVersionInfo.GetVersionInfo(path);
                meta.Description = Clean(v.FileDescription);
                meta.Company = Clean(v.CompanyName);
                meta.Product = Clean(v.ProductName);
                string version = Clean(v.FileVersion) ?? Clean(v.ProductVersion);
                if (version != null)
                {
                    int space = version.IndexOf(' ');
                    meta.Version = space > 0 ? version.Substring(0, space) : version;
                }
            }
            catch (FileNotFoundException) { }
            catch (UnauthorizedAccessException) { }
            catch (IOException) { }
            metaByPath[path] = meta;
            return meta;
        }

        static NetInfo ReadNetInfo()
        {
            var info = new NetInfo();
            try
            {
                foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.OperationalStatus != OperationalStatus.Up) continue;
                    IPInterfaceProperties p = nic.GetIPProperties();
                    foreach (var a in p.UnicastAddresses) info.Own.Add(Where.Key(a.Address));
                    foreach (var gw in p.GatewayAddresses)
                        if (gw.Address != null && !Where.IsUnspecified(gw.Address)) info.Gateways.Add(Where.Key(gw.Address));
                    foreach (var d in p.DnsAddresses) info.DnsServers.Add(Where.Key(d));
                }
            }
            catch (NetworkInformationException) { } // adapters changing: try again next minute
            return info;
        }
    }

    /// <summary>Names for addresses: what this PC looked up (the DNS cache) and reverse DNS.</summary>
    internal sealed class Names
    {
        readonly ConcurrentDictionary<string, string[]> cached = new ConcurrentDictionary<string, string[]>();
        readonly ConcurrentDictionary<string, string> reverse = new ConcurrentDictionary<string, string>();
        readonly ConcurrentDictionary<string, bool> queued = new ConcurrentDictionary<string, bool>();
        readonly BlockingCollection<IPAddress> queue = new BlockingCollection<IPAddress>(4000);
        public volatile bool Enabled = true;
        bool started;

        public void Start(int threads)
        {
            if (started) return;
            started = true;
            for (int i = 0; i < threads; i++)
            {
                var t = new Thread(Work);
                t.IsBackground = true;
                t.Name = "names " + i;
                t.Start();
            }
        }

        public void Want(IPAddress ip)
        {
            if (!Enabled) return;
            string key = Where.Key(ip);
            if (reverse.ContainsKey(key) || !queued.TryAdd(key, true)) return;
            if (!queue.TryAdd(ip)) { bool ignored; queued.TryRemove(key, out ignored); }
        }

        public bool IsPending(IPAddress ip)
        {
            return queued.ContainsKey(Where.Key(ip));
        }

        /// <summary>The best name for an address; forward = a name this PC looked up (not reverse DNS).</summary>
        public string NameOf(IPAddress ip, out bool forward, out int more)
        {
            string key = Where.Key(ip);
            string[] names;
            if (cached.TryGetValue(key, out names) && names.Length > 0)
            {
                forward = true;
                more = names.Length - 1;
                return names[0];
            }
            forward = false;
            more = 0;
            string name;
            return reverse.TryGetValue(key, out name) && name.Length > 0 ? name : null;
        }

        void Work()
        {
            foreach (IPAddress ip in queue.GetConsumingEnumerable())
            {
                string key = Where.Key(ip);
                string name = null;
                if (Enabled)
                {
                    try { name = Native.ReverseLookup(ip); }
                    catch (Exception) { name = null; } // a failed lookup only means no name
                    if (name != null && name.Length > 255) name = null; // no real host name is that long
                    if (reverse.Count > 20000) reverse.Clear(); // runs all day from start-up: keep memory flat
                    reverse[key] = string.IsNullOrEmpty(name) ? "" : name.TrimEnd('.').ToLowerInvariant();
                }
                bool ignored;
                queued.TryRemove(key, out ignored);
            }
        }

        public void ReadDnsCache()
        {
            try
            {
                var scope = new ManagementScope(@"root\StandardCimv2");
                var query = new ObjectQuery("SELECT Entry, Data, Type FROM MSFT_DNSClientCache");
                using (var searcher = new ManagementObjectSearcher(scope, query))
                using (var results = searcher.Get())
                {
                    foreach (ManagementBaseObject mo in results)
                    {
                        using (mo)
                        {
                            object type = mo["Type"];
                            int t = type == null ? 0 : Convert.ToInt32(type);
                            if (t != 1 && t != 28) continue;
                            string entry = mo["Entry"] as string, data = mo["Data"] as string;
                            IPAddress ip;
                            if (entry == null || data == null || !IPAddress.TryParse(data, out ip)) continue;
                            Remember(Where.Key(ip), entry.TrimEnd('.').ToLowerInvariant());
                        }
                    }
                }
            }
            catch (Exception)
            {
                // The DNS cache can't be read here: reverse lookups still name most addresses.
            }
        }

        void Remember(string ip, string name)
        {
            if (name.Length > 255) return;
            if (cached.Count > 20000) cached.Clear();
            cached.AddOrUpdate(ip, new[] { name }, (k, old) =>
            {
                if (old.Contains(name)) return old;
                var list = new List<string> { name };
                list.AddRange(old.Take(3));
                return list.ToArray();
            });
        }
    }

    /// <summary>Slower checks done on demand for the selected program: signatures and command lines.</summary>
    internal static class Lookups
    {
        sealed class Signature { public string Status, Signer; public DateTime Stamp; }

        static readonly ConcurrentDictionary<string, Signature> signatures = new ConcurrentDictionary<string, Signature>(StringComparer.OrdinalIgnoreCase);
        static readonly ConcurrentDictionary<string, bool> queued = new ConcurrentDictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        static readonly ConcurrentDictionary<string, Action> waiting = new ConcurrentDictionary<string, Action>(StringComparer.OrdinalIgnoreCase);
        static readonly BlockingCollection<string> urgent = new BlockingCollection<string>();
        static readonly BlockingCollection<string> background = new BlockingCollection<string>(5000);
        static readonly ConcurrentDictionary<string, string> commandLines = new ConcurrentDictionary<string, string>();
        static readonly ConcurrentDictionary<string, bool> reading = new ConcurrentDictionary<string, bool>();
        static int workerStarted;

        public static bool SignatureOf(string path, out string status, out string signer)
        {
            Signature s;
            if (signatures.TryGetValue(path, out s)) { status = s.Status; signer = s.Signer; return true; }
            status = signer = null;
            return false;
        }

        /// <summary>Check this file next (the program the user is looking at); done runs afterwards.</summary>
        public static void CheckSignature(string path, Action done)
        {
            if (done != null) waiting[path] = done;
            Start();
            urgent.Add(path);
        }

        /// <summary>Check this file when there's time (one at a time, at low priority).</summary>
        public static void QueueSignature(string path)
        {
            if (path == null || signatures.ContainsKey(path) || !queued.TryAdd(path, true)) return;
            Start();
            if (!background.TryAdd(path)) { bool ignored; queued.TryRemove(path, out ignored); }
        }

        /// <summary>Waits (up to the limit) until every queued signature check is done; for reports.</summary>
        public static void WaitUntilChecked(TimeSpan limit)
        {
            DateTime end = DateTime.Now + limit;
            while (DateTime.Now < end && (!queued.IsEmpty || urgent.Count > 0)) Thread.Sleep(200);
        }

        /// <summary>Forget a result if the file changed since it was checked (an update, or tampering).</summary>
        public static void Revalidate(string path)
        {
            Signature s;
            if (path != null && signatures.TryGetValue(path, out s) && Stamp(path) != s.Stamp) signatures.TryRemove(path, out s);
        }

        static DateTime Stamp(string path)
        {
            try { return File.GetLastWriteTimeUtc(path); }
            catch (Exception) { return DateTime.MinValue; } // unreadable: compare as "unknown"
        }

        static void Start()
        {
            if (Interlocked.Exchange(ref workerStarted, 1) != 0) return;
            var t = new Thread(Work) { IsBackground = true, Priority = ThreadPriority.BelowNormal, Name = "signatures" };
            t.Start();
        }

        static void Work()
        {
            var queues = new[] { urgent, background };
            while (true)
            {
                string path;
                BlockingCollection<string>.TakeFromAny(queues, out path); // urgent first
                if (!signatures.ContainsKey(path))
                {
                    var s = new Signature { Stamp = Stamp(path) };
                    try
                    {
                        string signer;
                        s.Status = Trust.Check(path, out signer);
                        s.Signer = signer;
                    }
                    catch (Exception) { s.Status = "Unknown"; } // unreadable file: say so rather than guess
                    signatures[path] = s;
                }
                bool ignored;
                queued.TryRemove(path, out ignored);
                Action done;
                if (waiting.TryRemove(path, out done) && done != null) done();
            }
        }

        public static string CommandLineOf(int pid, string exe)
        {
            string c;
            return commandLines.TryGetValue(pid + ":" + exe, out c) ? c : null;
        }

        public static void ReadCommandLine(int pid, string exe, Action done)
        {
            string key = pid + ":" + exe;
            if (commandLines.ContainsKey(key) || !reading.TryAdd(key, true)) return;
            ThreadPool.QueueUserWorkItem(delegate
            {
                string line = "";
                try
                {
                    using (var searcher = new ManagementObjectSearcher("SELECT CommandLine FROM Win32_Process WHERE ProcessId = " + pid))
                    using (var results = searcher.Get())
                    {
                        foreach (ManagementBaseObject mo in results)
                        {
                            using (mo) { line = (mo["CommandLine"] as string) ?? ""; }
                            break;
                        }
                    }
                }
                catch (Exception) { line = ""; } // not allowed (another account's process): show nothing
                if (commandLines.Count > 2000) commandLines.Clear();
                commandLines[key] = line;
                bool ignored;
                reading.TryRemove(key, out ignored);
                if (done != null) done();
            });
        }
    }
}
