// Service Watch - the Outbound view: Windows services that talk to the internet, where they connect,
// why they normally would, and checks that help tell a genuine service from a tampered or hijacked one.
//
// Windows' connection tables record the process that owns each connection, not the service. When one
// svchost.exe process hosts several services, a connection can belong to any of them; the view says so
// instead of guessing.
using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;

namespace ServiceWatch
{
    /// <summary>How a destination fits what the service is expected to talk to.</summary>
    internal enum DestKind { Expected, Peer, CloudHost, Unexpected, OwnerUnknown, Checking, NoRule }

    /// <summary>How a tamper check came out.</summary>
    internal enum Level { Good, Info, Warn, Bad }

    internal sealed class Check
    {
        public Level Level;
        public string Text;
    }

    /// <summary>One internet address a service talks to, with the verdict on it.</summary>
    internal sealed class Dest
    {
        public Endpoint E;
        public bool Past;
        public string Name, Org; // Org: the owner's short name, or null when unknown
        public DestKind Kind;
        public string Why;
    }

    /// <summary>One row of the Outbound view: a service, its process, its internet destinations and findings.</summary>
    internal sealed class OutService
    {
        public ServiceInfo Service;
        public Group Group;
        public bool Shared;
        public int NowCount;
        public readonly List<Dest> Dests = new List<Dest>();
        public List<Check> Checks = new List<Check>();
        public readonly List<string> Problems = new List<string>(); // everything worth a closer look

        public string Key { get { return "service:" + Service.Name; } }
        public bool Pending
        {
            get { return Dests.Any(d => d.Kind == DestKind.Checking) || Checks.Any(c => c.Level == Level.Info && c.Text.StartsWith("Checking")); }
        }
    }

    /// <summary>What a service normally connects to on the internet, and why.</summary>
    internal sealed class Expectation
    {
        public string Why;
        public string[] Orgs = new string[0]; // owners (short names) that are normal for this service
        public int[] PeerPorts = new int[0];  // remote ports where any owner is normal (peer-to-peer)
        public bool Quiet;                    // the service normally stays off the internet altogether
        public bool ViaCdn = true;            // its downloads often come through delivery networks
    }

    internal static class Outbound
    {
        static readonly Dictionary<string, Expectation> rules = new Dictionary<string, Expectation>(StringComparer.OrdinalIgnoreCase);

        /// <summary>Owners that host many companies: normal for downloads, but they don't show who's behind it.</summary>
        static readonly HashSet<string> cloudHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "Akamai", "Amazon CloudFront", "Fastly", "Cloudflare", "Microsoft Azure", "Amazon Web Services",
            "Google Cloud", "DigitalOcean", "Hetzner", "OVH"
        };

        /// <summary>Ports Windows' own services normally use on the internet.</summary>
        static readonly HashSet<int> usualPorts = new HashSet<int> { 80, 443, 53, 853, 123 };

        static void E(string services, string orgs, string why)
        {
            Add(services, new Expectation { Why = why, Orgs = Split(orgs) });
        }

        static void Peer(string services, string orgs, int[] ports, string why)
        {
            Add(services, new Expectation { Why = why, Orgs = Split(orgs), PeerPorts = ports });
        }

        static void Quiet(string services, string why)
        {
            Add(services, new Expectation { Why = why, Quiet = true });
        }

        static void Add(string services, Expectation x)
        {
            foreach (string name in services.Split('|')) rules[name] = x;
        }

        static string[] Split(string orgs)
        {
            return string.IsNullOrEmpty(orgs) ? new string[0] : orgs.Split('|');
        }

        static Outbound()
        {
            E("wuauserv|UsoSvc|WaaSMedicSvc|BITS", "Microsoft",
                "Checks Windows Update for new updates and downloads them from Microsoft. The files often come through delivery networks such as Akamai.");
            Peer("DoSvc", "Microsoft", new[] { 7680 },
                "Downloads Windows and Store updates from Microsoft. If “Allow downloads from other PCs” includes PCs on the internet, it also swaps pieces of updates with other Windows PCs on port 7680; those peers are ordinary computers with unknown owners.");
            E("CryptSvc", "Microsoft|DigiCert|Let's Encrypt|Sectigo|GlobalSign",
                "Checks whether certificates have been revoked and downloads updated root certificates, from Microsoft and from the certificate authorities.");
            E("DiagTrack|dmwappushservice|InventorySvc|WerSvc|DPS|WdiServiceHost|WdiSystemHost|PcaSvc", "Microsoft",
                "Sends diagnostic, crash or compatibility data to Microsoft, depending on your privacy settings.");
            E("WpnService|WpnUserService|NcbService", "Microsoft",
                "Keeps a connection open to Microsoft's push notification service so apps can receive notifications.");
            E("NlaSvc", "Microsoft", "Checks whether you're online by fetching a test page from msftconnecttest.com.");
            E("wlidsvc|TokenBroker", "Microsoft", "Signs you in to your Microsoft (or work and school) account and refreshes sign-in tokens.");
            E("CDPSvc|CDPUserSvc|cbdhsvc|PimIndexMaintenanceSvc|UnistoreSvc|UserDataSvc|MessagingService", "Microsoft",
                "Syncs with your Microsoft account: your other devices, clipboard history, contacts and messages.");
            E("OneSyncSvc", "Microsoft|Google|Apple",
                "Syncs mail, contacts and calendar for Windows' built-in apps, with Microsoft or whichever mail provider you added (Gmail, iCloud…).");
            E("lfsvc|MapsBroker", "Microsoft", "Asks Microsoft's location service where you are (from nearby Wi-Fi networks), or downloads maps.");
            E("InstallService|ClipSVC|LicenseManager|AppXSvc|PushToInstall|sppsvc", "Microsoft",
                "Microsoft Store installs and updates, app licences and Windows activation.");
            E("WinDefend|MDCoreSvc|WdNisSvc|Sense|SecurityHealthService|webthreatdefsvc|webthreatdefusersvc|mpssvc", "Microsoft",
                "Microsoft Defender: cloud protection lookups, signature updates and sample submission.");
            E("XblAuthManager|XblGameSave|XboxNetApiSvc", "Microsoft", "Xbox Live sign-in, game saves and network checks.");
            E("W32Time", "Microsoft", "Sets the clock from time.windows.com.");
            E("gpsvc|Netlogon|IntuneManagementExtension", "Microsoft",
                "Gets policies and apps from your organisation (Intune / Entra ID). On a home PC this should be quiet.");
            Add("Dnscache", new Expectation
            {
                Orgs = Split("Cloudflare DNS|Google Public DNS|Quad9 DNS|Cisco OpenDNS"), ViaCdn = false,
                Why = "Looks up names for the whole PC. It normally talks only to your own DNS server, so other internet connections from it are worth a look unless you set up encrypted DNS."
            });
            E("iphlpsvc", "Microsoft", "IPv6 transition (Teredo / IP-HTTPS) through Microsoft's relay servers.");
            E("edgeupdate|edgeupdatem|MicrosoftEdgeElevationService", "Microsoft", "Checks for and downloads Microsoft Edge updates.");
            E("gupdate|gupdatem", "Google", "Checks for and downloads Chrome and other Google software updates.");
            E("MozillaMaintenance", "Mozilla", "Downloads Firefox updates.");
            E("Steam Client Service", "Valve", "Installs and updates Steam games.");
            E("NvContainerLocalSystem|NVDisplay.ContainerLocalSystem", "NVIDIA", "NVIDIA app: driver update checks and usage data.");
            E("VSSERV", "Bitdefender", "Bitdefender: cloud scanning, updates and licence checks.");
            E("Tailscale", "Tailscale", "Talks to Tailscale's coordination and relay servers, and directly to your own other devices.");
            E("com.docker.service", "Docker", "Docker Desktop: updates, sign-in and image downloads.");
            E("AdobeARMservice", "Adobe", "Checks for and downloads Acrobat and Reader updates.");
            Quiet("TermService|SessionEnv|UmRdpService|WinRM|sshd|RemoteRegistry",
                "Remote access. An internet connection here usually means someone outside your network is connected to this PC; check that you expect it.");
            Quiet("LanmanServer|LanmanWorkstation",
                "File sharing (SMB, port 445). It belongs on your own network; over the internet it is unusual and risky, and most internet providers block it.");
            Quiet("Spooler", "Printing. Internet connections are unusual unless you use a cloud printer.");
            Quiet("SSDPSRV|upnphost|FDResPub|fdPHost|lmhosts|NcdAutoSetup|Dhcp",
                "Finds and announces devices on your own network. It has no reason to talk to servers on the internet.");
            Quiet("RpcSs|RpcEptMapper|DcomLaunch|SamSs|KeyIso|VaultSvc|EventLog|Winmgmt|ssh-agent|seclogon|ProfSvc|Schedule",
                "A core Windows service that works inside this PC (or your own network). It normally never connects to the internet.");
        }

        public static Expectation RuleFor(ServiceInfo s)
        {
            Expectation x;
            if (rules.TryGetValue(s.Name, out x)) return x;
            string bare = Knowledge.TemplateName(s.Name);
            return bare != s.Name && rules.TryGetValue(bare, out x) ? x : null;
        }

        /// <summary>The file that holds the service's code: its DLL for svchost services, else the program.</summary>
        public static string CodeFile(OutService o)
        {
            return o.Service.Dll ?? o.Group.Path;
        }

        /// <summary>The publisher of the service's code, when Windows confirmed the signature; else null.</summary>
        public static string Publisher(OutService o)
        {
            string file = CodeFile(o), status, signer;
            if (file == null || !Lookups.SignatureOf(file, out status, out signer) || status != "Valid" || signer == null) return null;
            return signer.TrimEnd('.');
        }

        static string FirstWord(string s)
        {
            if (s == null) return "";
            int i = 0;
            while (i < s.Length && char.IsLetterOrDigit(s[i])) i++;
            return s.Substring(0, i).ToLowerInvariant();
        }

        /// <summary>Every running service whose process talks to the internet (now, or earlier when that's on).</summary>
        public static List<OutService> Build(Snapshot snap, Names names, bool earlier, string query)
        {
            var list = new List<OutService>();
            if (snap == null) return list;
            foreach (var g in snap.Groups)
            {
                if (g.NotRunning || g.Special != null || g.Services.Count == 0) continue;
                var now = g.Active.Where(e => Where.Scope(e.IP, snap.Net) == Where.Internet).ToList();
                var past = earlier ? g.Earlier.Where(e => Where.Scope(e.IP, snap.Net) == Where.Internet).ToList() : new List<Endpoint>();
                if (now.Count == 0 && past.Count == 0) continue;
                foreach (var s in g.Services)
                {
                    var o = new OutService { Service = s, Group = g, Shared = g.Services.Count > 1 };
                    foreach (var e in now.OrderByDescending(x => x.Count)) o.Dests.Add(Judge(o, e, false, snap, names));
                    foreach (var e in past) o.Dests.Add(Judge(o, e, true, snap, names));
                    o.NowCount = now.Sum(e => Math.Max(1, e.Count));
                    o.Checks = RunChecks(o);
                    Summarise(o, names);
                    if (Matches(o, query, names)) list.Add(o);
                }
            }
            return list
                .OrderByDescending(o => Safety.Rate(o.Group).Rating == Rating.Risk)
                .ThenByDescending(o => o.Problems.Count > 0)
                .ThenByDescending(o => o.NowCount > 0)
                .ThenByDescending(o => o.NowCount)
                .ThenBy(o => o.Service.DisplayName ?? o.Service.Name, StringComparer.CurrentCultureIgnoreCase)
                .ToList();
        }

        public static OutService Find(Snapshot snap, Names names, bool earlier, string serviceName)
        {
            return Build(snap, names, earlier, "").FirstOrDefault(o => string.Equals(o.Service.Name, serviceName, StringComparison.OrdinalIgnoreCase));
        }

        static bool Has(string text, string query)
        {
            return text != null && text.IndexOf(query, StringComparison.CurrentCultureIgnoreCase) >= 0;
        }

        static bool Matches(OutService o, string query, Names names)
        {
            if (string.IsNullOrWhiteSpace(query)) return true;
            query = query.Trim();
            ServiceInfo s = o.Service;
            if (Has(s.Name, query) || Has(s.DisplayName, query) || Has(s.Description, query) || Has(Knowledge.ServicePlain(s.Name), query)) return true;
            if (o.Problems.Count > 0 && Has("look closer", query)) return true;
            if (o.Dests.Any(d => Has(d.Org, query) || Has(d.Name, query) || Has(Where.Key(d.E.IP), query))) return true;
            return Views.Matches(o.Group, query, names);
        }

        static Dest Judge(OutService o, Endpoint e, bool past, Snapshot snap, Names names)
        {
            var d = new Dest { E = e, Past = past };
            bool forward;
            int more;
            d.Name = names.NameOf(e.IP, out forward, out more);
            string org = d.Name != null ? Knowledge.OrgFor(d.Name) : null;
            if (org == null) org = Knowledge.OrgForIP(e.IP);
            d.Org = org == null ? null : Knowledge.ShortOrg(org);

            Expectation rule = RuleFor(o.Service);
            string publisher = FirstWord(Publisher(o));
            string ip = Where.Key(e.IP);
            bool peerPort = rule != null && rule.PeerPorts.Contains(e.Port);

            if (e.Incoming)
            {
                if (peerPort) { d.Kind = DestKind.Peer; d.Why = "a peer connecting in, which this service does"; }
                else { d.Kind = DestKind.Unexpected; d.Why = "something on the internet connected in to this service"; }
                return d;
            }
            if (snap.Net.DnsServers.Contains(ip))
            {
                d.Kind = DestKind.Expected;
                d.Why = "your own DNS server";
                return d;
            }
            if (peerPort)
            {
                d.Kind = DestKind.Peer;
                d.Why = "peer-to-peer on " + Knowledge.PortName(e.Port, true) + ", which this service uses; peers are other people's computers";
            }
            else if (d.Org != null && rule != null && rule.Orgs.Any(x => string.Equals(x, d.Org, StringComparison.OrdinalIgnoreCase)))
            {
                d.Kind = DestKind.Expected;
                d.Why = d.Org + " is who this service normally talks to";
            }
            else if (d.Org != null && cloudHosts.Contains(d.Org))
            {
                d.Kind = DestKind.CloudHost;
                d.Why = "normal for downloads and updates, but it doesn't show which company is behind the server";
            }
            else if (d.Org != null && publisher.Length > 0 && FirstWord(d.Org) == publisher)
            {
                d.Kind = DestKind.Expected;
                d.Why = d.Org + " also made this service's code";
            }
            else if (d.Org != null)
            {
                bool judged = rule != null || publisher.Length > 0;
                d.Kind = judged ? DestKind.Unexpected : DestKind.NoRule;
                d.Why = judged ? "not a company this service normally talks to" : "Service Watch has no rule for this service, and its publisher isn't confirmed yet";
            }
            else if (d.Name == null && names.Enabled && names.IsPending(e.IP))
            {
                d.Kind = DestKind.Checking;
            }
            else
            {
                d.Kind = DestKind.OwnerUnknown;
                d.Why = names.Enabled ? "Service Watch can't tell who runs this server" : "host name lookup is turned off (… menu), so the owner can't be shown";
            }

            // In a shared process the connection may belong to another service in it: if it fits one of
            // them, it isn't held against this one.
            if (o.Shared && d.Kind != DestKind.Expected && d.Kind != DestKind.Peer && d.Kind != DestKind.Checking)
            {
                ServiceInfo owner = o.Group.Services.FirstOrDefault(x => x != o.Service && Fits(RuleFor(x), d));
                if (owner != null)
                {
                    d.Kind = DestKind.Expected;
                    d.Why = "normal for " + (owner.DisplayName ?? owner.Name) + ", which shares this process";
                    return d;
                }
            }
            if (rule != null && rule.Quiet && d.Kind != DestKind.Peer)
            {
                bool othersMayGoOnline = o.Shared && o.Group.Services.Any(x => x != o.Service && (RuleFor(x) == null || !RuleFor(x).Quiet));
                if (othersMayGoOnline)
                {
                    d.Kind = DestKind.NoRule;
                    d.Why = "this service normally stays off the internet, so this is probably another service in the same process";
                }
                else
                {
                    d.Kind = DestKind.Unexpected;
                    d.Why = "this service normally stays off the internet";
                }
            }
            return d;
        }

        static bool Fits(Expectation rule, Dest d)
        {
            if (rule == null || rule.Quiet) return false;
            if (rule.PeerPorts.Contains(d.E.Port)) return true;
            return d.Org != null && rule.Orgs.Any(x => string.Equals(x, d.Org, StringComparison.OrdinalIgnoreCase));
        }

        public static bool IsWarning(Dest d, Names names)
        {
            return d.Kind == DestKind.Unexpected || (d.Kind == DestKind.OwnerUnknown && names.Enabled);
        }

        static void Summarise(OutService o, Names names)
        {
            foreach (var d in o.Dests.Where(x => IsWarning(x, names)).Take(6))
            {
                string where = d.Name ?? Where.Key(d.E.IP);
                if (d.Org != null && d.Name != null) where += " (" + d.Org + ")";
                else if (d.Org != null) where += " (" + d.Org + ")";
                o.Problems.Add((d.E.Incoming ? "Incoming from " : "Connects to ") + where + ": " + d.Why + ".");
            }
            int extra = o.Dests.Count(x => IsWarning(x, names)) - 6;
            if (extra > 0) o.Problems.Add("… and " + Fmt.Count(extra, "more destination", "more destinations") + " like that.");
            foreach (var c in o.Checks.Where(c => c.Level == Level.Warn || c.Level == Level.Bad)) o.Problems.Add(c.Text);
        }

        // ---- tamper checks -------------------------------------------------------------------------

        static Check C(Level level, string text) { return new Check { Level = level, Text = text }; }

        static List<Check> RunChecks(OutService o)
        {
            var list = new List<Check>();
            ServiceInfo s = o.Service;
            Group g = o.Group;
            bool host = Collector.IsServiceHost(g.Exe);

            // The program file.
            if (g.Path == null)
                list.Add(C(Level.Info, "Windows hides which file this process runs (restart as admin to check it)."));
            else
            {
                list.Add(SignatureCheck(g.Path, g.Exe, host));
                if (host)
                    list.Add(Safety.InWindows(g.Path)
                        ? C(Level.Good, "svchost.exe runs from the Windows folder, where the real one lives.")
                        : C(Level.Bad, "svchost.exe runs from outside the Windows folder (" + g.Path + "). The real svchost.exe only lives in System32; this is a classic disguise for malware."));
            }

            // The service's code (svchost services load it from a DLL named in the registry).
            if (s.Dll != null)
            {
                bool exists;
                try { exists = File.Exists(s.Dll); }
                catch (Exception) { exists = true; } // can't tell: don't claim it's missing
                if (!exists)
                    list.Add(C(Level.Warn, "The registry points this service at " + s.Dll + ", but that file isn't there."));
                else
                {
                    list.Add(SignatureCheck(s.Dll, Path.GetFileName(s.Dll), false));
                    if (!Safety.InWindows(s.Dll))
                        list.Add(C(Level.Warn, "Its code (" + s.Dll + ") lives outside the Windows folder. Some third-party services do this, but for a Windows service it's a sign the service was hijacked."));
                }
            }
            else if (host)
                list.Add(C(Level.Info, "The registry doesn't say which DLL this service loads (or it couldn't be read)."));

            // Registered program vs the one actually running.
            string registered = RegisteredExe(s.PathName);
            if (registered != null && g.Path != null)
            {
                if (SamePath(registered, g.Path))
                    list.Add(C(Level.Good, "The running program is the one registered for this service."));
                else
                    list.Add(C(Level.Warn, "Windows says this service should run " + registered + ", but its process is running " + g.Path + "."));
            }
            if (UnquotedWithSpaces(s.PathName))
                list.Add(C(Level.Warn, "The service's program path has spaces but no quotes (" + Fmt.Clip(s.PathName, 120) + "). That's a known weakness: a program planted at a shorter path could run in its place with the service's rights."));

            // When the code last changed.
            string code = CodeFile(o);
            DateTime changed = LastChanged(code);
            if (changed != DateTime.MinValue)
            {
                double days = (DateTime.Now - changed).TotalDays;
                string name = Path.GetFileName(code);
                list.Add(days < 14
                    ? C(Level.Info, name + " changed on " + changed.ToString("d MMM yyyy") + ". Recent: normal after an update, otherwise worth checking.")
                    : C(Level.Info, name + " last changed on " + changed.ToString("d MMM yyyy") + "."));
            }

            // Rights.
            string account = Knowledge.AccountText(s.Account);
            if (account != null)
            {
                bool system = s.Account != null && s.Account.Equals("LocalSystem", StringComparison.OrdinalIgnoreCase);
                bool windows = Safety.InWindows(code);
                list.Add(C(Level.Info, char.ToUpperInvariant(account[0]) + account.Substring(1) + "."
                    + (system && !windows ? " A third-party service with full control of the PC that also talks to the internet is worth knowing about." : "")));
            }

            // Ports a Windows service doesn't normally use.
            Expectation rule = RuleFor(s);
            if (Safety.InWindows(code))
            {
                var odd = o.Dests.Where(d => !d.E.Incoming && !usualPorts.Contains(d.E.Port) && d.Kind != DestKind.Peer)
                    .Select(d => d.E.Port).Distinct().OrderBy(x => x).ToList();
                if (odd.Count > 0)
                    list.Add(C(Level.Warn, "Connects on " + string.Join(", ", odd.Take(5).Select(x => Knowledge.PortName(x, true)))
                        + ". Windows' own services normally use only web ports (443, 80) on the internet."));
            }

            if (o.Shared)
                list.Add(C(Level.Info, "Shares its process with " + string.Join(", ", g.Services.Where(x => x != s).Select(x => x.DisplayName ?? x.Name).Take(6))
                    + (g.Services.Count > 7 ? " and others" : "") + ". Windows records connections per process, so they may belong to any of these services."));
            if (rule == null && Publisher(o) == null)
                list.Add(C(Level.Info, "Service Watch has no note on this service, and its publisher isn't confirmed, so destinations can't be compared with what's normal."));
            return list;
        }

        static Check SignatureCheck(string path, string label, bool mustBeMicrosoft)
        {
            string status, signer;
            if (!Lookups.SignatureOf(path, out status, out signer)) return C(Level.Info, "Checking the digital signature of " + label + "…");
            switch (status)
            {
                case "Valid":
                    bool ms = signer != null && signer.StartsWith("Microsoft ", StringComparison.OrdinalIgnoreCase);
                    if (mustBeMicrosoft && !ms)
                        return C(Level.Bad, label + " is signed by " + (signer ?? "an unnamed publisher") + ", not Microsoft. The real one is always Microsoft's.");
                    return C(Level.Good, label + " is signed by " + (signer ?? "an unnamed publisher").TrimEnd('.') + ", and the signature is valid.");
                case "HashMismatch":
                    return C(Level.Bad, label + " was changed after it was signed: its signature no longer matches. That's what patched or infected files look like.");
                case "Revoked":
                    return C(Level.Bad, label + " is signed with a revoked certificate (usually stolen or misused).");
                case "NotSigned":
                    return C(mustBeMicrosoft ? Level.Bad : Level.Warn, label + " isn't digitally signed, so nothing confirms who made it.");
                case "Expired":
                    return C(Level.Warn, label + " is signed with an expired certificate.");
                case "NotTrusted":
                    return C(Level.Warn, label + " is signed by " + (signer ?? "someone") + ", but Windows doesn't trust that certificate.");
                default:
                    return C(Level.Warn, "Windows couldn't verify the signature of " + label + ".");
            }
        }

        static DateTime LastChanged(string path)
        {
            if (path == null) return DateTime.MinValue;
            try { return File.Exists(path) ? File.GetLastWriteTime(path) : DateTime.MinValue; }
            catch (Exception) { return DateTime.MinValue; } // unreadable: leave the line out
        }

        /// <summary>The program file in a service's registered command line, with variables expanded.</summary>
        static string RegisteredExe(string command)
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
            try { return Environment.ExpandEnvironmentVariables(path.Trim()); }
            catch (ArgumentException) { return null; }
        }

        static bool SamePath(string a, string b)
        {
            try
            {
                a = Path.GetFullPath(a).TrimEnd('\\');
                b = Path.GetFullPath(b).TrimEnd('\\');
            }
            catch (Exception) { } // odd path: compare as written
            if (string.Equals(a, b, StringComparison.OrdinalIgnoreCase)) return true;
            // 8.3 short names (PROGRA~1) and SysWOW64 redirection make the same file look different:
            // treat them as the same file when the name matches and one path uses a short form.
            return string.Equals(Path.GetFileName(a), Path.GetFileName(b), StringComparison.OrdinalIgnoreCase) && (a.Contains("~") || b.Contains("~"));
        }

        static bool UnquotedWithSpaces(string command)
        {
            if (string.IsNullOrEmpty(command) || command.StartsWith("\"")) return false;
            int exe = command.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            return exe > 0 && command.Substring(0, exe).IndexOf(' ') >= 0;
        }

        // ---- labels ---------------------------------------------------------------------------------

        public static string Label(DestKind k)
        {
            switch (k)
            {
                case DestKind.Expected: return "Expected";
                case DestKind.Peer: return "Peer-to-peer";
                case DestKind.CloudHost: return "Delivery network / cloud host";
                case DestKind.Unexpected: return "Unexpected";
                case DestKind.OwnerUnknown: return "Owner unknown";
                case DestKind.Checking: return "Looking up its name…";
                default: return "No rule on file";
            }
        }

        public static string Why(OutService o)
        {
            Expectation rule = RuleFor(o.Service);
            if (rule != null) return rule.Why;
            string publisher = Publisher(o);
            return "Service Watch has no note on why this service goes online. "
                + (publisher != null ? "Servers run by its publisher (" + publisher + ") count as expected; anything else is shown so you can judge."
                                     : "Once its signature is checked, servers run by its publisher count as expected.");
        }

        /// <summary>"Microsoft, Akamai +2": who the service talks to, for the list row.</summary>
        public static string Places(OutService o, int max)
        {
            var labels = new List<string>();
            foreach (var d in o.Dests.OrderBy(x => x.Past))
            {
                string label = d.Org ?? (d.Name != null ? Knowledge.ShortDomain(d.Name) : Where.Key(d.E.IP));
                if (!labels.Contains(label)) labels.Add(label);
            }
            string text = string.Join(", ", labels.Take(max));
            return labels.Count > max ? text + " +" + (labels.Count - max) : text;
        }
    }

    internal sealed partial class DetailWriter
    {
        public void OutboundEmpty(bool earlierOn)
        {
            Line(0, 0, "No service is on the internet right now", p.Text, Style.Title);
            Line(0, 4, "This view lists Windows services whose process has a connection to a server on the internet"
                + (earlierOn ? " now or in the last 30 minutes." : " right now. Turn on “Remember earlier connections” in the … menu to see the last 30 minutes too."), p.Dim, Style.Body);
            Line(0, 8, "Windows doesn't record where UDP traffic goes, so services that only use UDP (Windows Time, DNS lookups) don't show up here.", p.Faint, Style.Small);
        }

        public void WriteOutbound(OutService o)
        {
            ServiceInfo s = o.Service;
            Group g = o.Group;
            Line(0, 0, s.DisplayName ?? s.Name, p.Text, Style.Title);
            Line(0, 3, "Windows service “" + s.Name + "” · " + g.Exe + " · " + (g.Pids.Count == 1 ? "PID " + g.Pids[0] : g.Pids.Count + " processes"), p.Dim, Style.Small);
            if (g.Path != null) Line(0, 0, g.Path, p.Faint, Style.Small);
            Identity(g); // the safety verdict, and starts the signature checks this page relies on

            Heading("At a glance");
            if (o.Problems.Count == 0)
            {
                bool pending = o.Pending;
                doc.Para(0, 4);
                doc.Run(pending ? "● " : "✓ ", pending ? p.Dim : p.Good, Style.Strong);
                doc.Run(pending ? "Still checking: signatures or host names aren't all in yet."
                                : "Nothing unusual: every internet destination fits what this service does, and its files check out.",
                        pending ? p.Dim : p.Good, Style.Body);
                doc.EndPara();
            }
            else
            {
                doc.Para(0, 4);
                doc.Run("! ", p.Warn, Style.Strong);
                doc.Run(Fmt.Count(o.Problems.Count, "thing", "things") + " worth a closer look", p.Warn, Style.Strong);
                doc.EndPara();
                foreach (string problem in o.Problems) Line(1, 2, problem, p.Text, Style.Small);
            }

            Heading("Why it goes online");
            Line(0, 3, Outbound.Why(o), p.Text, Style.Body);
            Expectation rule = Outbound.RuleFor(s);
            var normal = new List<string>();
            if (rule != null) normal.AddRange(rule.Orgs);
            string publisher = Outbound.Publisher(o);
            if (publisher != null && !normal.Any(x => publisher.StartsWith(x, StringComparison.OrdinalIgnoreCase))) normal.Add(publisher + " (its publisher)");
            if (rule != null && rule.Quiet) Line(0, 3, "Normally talks to: nothing on the internet.", p.Dim, Style.Small);
            else if (normal.Count > 0)
                Line(0, 3, "Normally talks to: " + string.Join(", ", normal)
                    + (rule == null || rule.ViaCdn ? ", often through delivery networks such as Akamai." : "."), p.Dim, Style.Small);

            Heading("What it does");
            ServiceBlock(s, true);

            var now = o.Dests.Where(d => !d.Past).ToList();
            var past = o.Dests.Where(d => d.Past).ToList();
            Heading(now.Count == 0 ? "On the internet now" : "On the internet now · " + o.NowCount);
            if (now.Count == 0) Line(0, 3, "No internet connections at the moment.", p.Dim, Style.Body);
            foreach (var d in now.Take(40)) DestLine(d);
            if (now.Count > 40) Line(0, 4, "… and " + (now.Count - 40) + " more", p.Dim, Style.Small);
            if (past.Count > 0)
            {
                Heading("Earlier · last 30 minutes");
                foreach (var d in past.Take(30)) DestLine(d);
                if (past.Count > 30) Line(0, 4, "… and " + (past.Count - 30) + " more", p.Dim, Style.Small);
            }
            int other = g.Active.Count(e => Where.Scope(e.IP, snap.Net) != Where.Internet);
            if (other > 0)
                Line(0, 8, Fmt.Count(other, "other connection", "other connections") + " to this PC or your local network: see the Network view.", p.Faint, Style.Small);

            Heading("Is it genuine? (tamper checks)");
            foreach (var c in o.Checks) CheckLine(c);
            Line(0, 10, "Windows doesn't record where UDP traffic goes, so only TCP connections are judged here. Right-click an address to copy it or look up who owns it.", p.Faint, Style.Small);
        }

        void DestLine(Dest d)
        {
            Endpoint e = d.E;
            string ip = Where.Key(e.IP);
            Color tag = KindColor(d.Kind);
            doc.BeginLink(e.IP, e.Port, Where.Internet);
            doc.Para(0, 6);
            doc.Run("• ", d.Past ? p.Faint : tag, Style.Strong);
            doc.Run(d.Name ?? ip, d.Past ? p.Dim : p.Text, Style.Strong);
            if (e.Count > 1) doc.Run("   ×" + e.Count, p.Faint, Style.Small);
            doc.EndPara();
            var bits = new List<string> { d.Org ?? "owner unknown" };
            bits.Add((e.Incoming ? "incoming on " : "") + Knowledge.PortName(e.Port, true));
            if (d.Name != null) bits.Add(ip);
            bits.Add(d.Past ? Fmt.Ago(e.Last, snap.Time) : Fmt.State(e));
            Line(1, 0, string.Join(" · ", bits), d.Past ? p.Faint : p.Dim, Style.Small);
            Line(1, 0, Outbound.Label(d.Kind) + (d.Why != null ? ": " + d.Why : ""), tag, Style.Small);
            doc.EndLink();
        }

        void CheckLine(Check c)
        {
            Color color = c.Level == Level.Good ? p.Good : c.Level == Level.Bad ? p.Bad : c.Level == Level.Warn ? p.Warn : p.Dim;
            string mark = c.Level == Level.Good ? "✓ " : c.Level == Level.Info ? "• " : "! ";
            doc.Para(0, 5);
            doc.Run(mark, color, Style.Strong);
            doc.Run(c.Text, c.Level == Level.Info ? p.Dim : p.Text, Style.Small);
            doc.EndPara();
        }

        Color KindColor(DestKind k)
        {
            switch (k)
            {
                case DestKind.Expected: return p.Good;
                case DestKind.Unexpected: return p.Warn;
                case DestKind.OwnerUnknown: return names.Enabled ? p.Warn : p.Dim;
                case DestKind.Checking: return p.Faint;
                default: return p.Dim;
            }
        }

        void ReportOutbound()
        {
            List<OutService> outs = Outbound.Build(snap, names, earlier, "");
            Heading("Services calling out to the internet (" + outs.Count + ")");
            if (outs.Count == 0) Line(0, 3, "None right now.", p.Dim, Style.Small);
            foreach (var o in outs)
            {
                Rating rating = Safety.Rate(o.Group).Rating;
                doc.Para(0, 6);
                doc.Run("[" + Safety.Label(rating) + "] ", Fmt.RatingColor(p, rating), Style.SmallStrong);
                doc.Run(o.Service.DisplayName ?? o.Service.Name, p.Text, Style.Strong);
                doc.Run("  (" + o.Service.Name + ", " + o.Group.Exe + ") – " + Outbound.Places(o, 6), p.Dim, Style.Small);
                doc.EndPara();
                if (o.Problems.Count == 0) Line(1, 0, "Nothing unusual.", p.Dim, Style.Small);
                foreach (string problem in o.Problems) Line(1, 0, "! " + problem, p.Warn, Style.Small);
            }
        }
    }
}
