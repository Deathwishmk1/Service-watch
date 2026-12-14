// Service Watch - the detail text for a program or service (shown as rich text, saved as plain
// text in reports), the list's filters and ordering, and small formatting helpers.
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Net;
using System.Text;

namespace ServiceWatch
{
    internal enum Style { Body, Strong, Title, Heading, Small, SmallStrong }

    internal sealed class LinkRange
    {
        public int Start, End, Port, Scope;
        public IPAddress IP;
    }

    internal interface IDoc
    {
        void Para(int indent, int spaceBefore);
        void Run(string text, Color color, Style style);
        void EndPara();
        void Rule();
        void BeginLink(IPAddress ip, int port, int scope);
        void EndLink();
    }

    /// <summary>Builds RTF for the detail pane and remembers where each address is in the text.</summary>
    internal sealed class RtfDoc : IDoc
    {
        readonly StringBuilder body = new StringBuilder();
        readonly List<Color> colors = new List<Color>();
        public readonly List<LinkRange> Links = new List<LinkRange>();
        LinkRange open;
        int length;

        public void Para(int indent, int spaceBefore)
        {
            body.Append("\\pard\\li").Append(indent * 300).Append("\\sb").Append(spaceBefore * 20).Append("\\sa0 ");
        }

        public void Run(string text, Color color, Style style)
        {
            if (string.IsNullOrEmpty(text)) return;
            body.Append('{');
            switch (style)
            {
                case Style.Title: body.Append("\\f1\\fs27"); break;
                case Style.Heading: body.Append("\\f1\\fs16"); break;
                case Style.Strong: body.Append("\\f1\\fs18"); break;
                case Style.SmallStrong: body.Append("\\f1\\fs16"); break;
                case Style.Small: body.Append("\\f0\\fs16"); break;
                default: body.Append("\\f0\\fs18"); break;
            }
            body.Append("\\cf").Append(ColorIndex(color)).Append(' ');
            if (style == Style.Heading) text = text.ToUpperInvariant();
            foreach (char ch in text)
            {
                // Text here can come from other programs and from DNS, so nothing in it may act as RTF:
                // braces and backslashes are escaped, control characters become spaces.
                if (ch == '\\' || ch == '{' || ch == '}') body.Append('\\').Append(ch);
                else if (ch < 0x20 || ch == 0x7F) body.Append(' ');
                else if (ch < 0x80) body.Append(ch);
                else body.Append("\\u").Append((int)(short)ch).Append('?');
            }
            body.Append('}');
            length += text.Length;
        }

        public void EndPara()
        {
            body.Append("\\par\r\n");
            length += 1;
        }

        public void Rule() { }

        public void BeginLink(IPAddress ip, int port, int scope)
        {
            open = new LinkRange { Start = length, IP = ip, Port = port, Scope = scope };
        }

        public void EndLink()
        {
            if (open == null) return;
            open.End = length;
            Links.Add(open);
            open = null;
        }

        int ColorIndex(Color c)
        {
            for (int i = 0; i < colors.Count; i++) if (colors[i].ToArgb() == c.ToArgb()) return i + 1;
            colors.Add(c);
            return colors.Count;
        }

        public string Build()
        {
            var sb = new StringBuilder();
            sb.Append("{\\rtf1\\ansi\\ansicpg1252\\deff0\\uc1{\\fonttbl{\\f0\\fnil\\fcharset0 Segoe UI;}{\\f1\\fnil\\fcharset0 Segoe UI Semibold;}}{\\colortbl ;");
            foreach (Color c in colors) sb.Append("\\red").Append(c.R).Append("\\green").Append(c.G).Append("\\blue").Append(c.B).Append(';');
            sb.Append("}\\viewkind4 ");
            sb.Append(body);
            sb.Append('}');
            return sb.ToString();
        }
    }

    /// <summary>The same content as plain text, for reports and the clipboard.</summary>
    internal sealed class TextDoc : IDoc
    {
        readonly StringBuilder sb = new StringBuilder();

        public void Para(int indent, int spaceBefore)
        {
            if (spaceBefore >= 8) sb.AppendLine();
            sb.Append(' ', indent * 4);
        }

        public void Run(string text, Color color, Style style)
        {
            if (string.IsNullOrEmpty(text)) return;
            sb.Append(style == Style.Heading ? "== " + text.ToUpperInvariant() + " ==" : text);
        }

        public void EndPara() { sb.AppendLine(); }

        public void Rule()
        {
            sb.AppendLine();
            sb.AppendLine(new string('-', 72));
        }

        public void BeginLink(IPAddress ip, int port, int scope) { }

        public void EndLink() { }

        public override string ToString() { return sb.ToString(); }
    }

    internal static class Fmt
    {
        public static string Ago(DateTime t, DateTime now)
        {
            TimeSpan d = now - t;
            if (d.TotalSeconds < 10) return "just now";
            if (d.TotalSeconds < 60) return (int)d.TotalSeconds + " s ago";
            if (d.TotalMinutes < 60) return (int)d.TotalMinutes + " min ago";
            return "at " + t.ToString("HH:mm");
        }

        public static string State(Endpoint e)
        {
            if (e.States.Contains(TcpStates.Established)) return "connected";
            if (e.States.Contains(TcpStates.SynSent)) return "connecting…";
            if (e.States.Contains(TcpStates.SynReceived)) return "someone is connecting";
            if (e.States.Contains(TcpStates.CloseWait)) return "closing (the other side hung up)";
            if (e.States.Contains(TcpStates.TimeWait)) return "just closed";
            return "closing";
        }

        public static Color RatingColor(Palette p, Rating r)
        {
            return r == Rating.Safe ? p.Good : r == Rating.Risk ? p.Bad : p.Dim;
        }

        public static Color ScopeColor(Palette p, int scope)
        {
            switch (scope)
            {
                case Where.Internet: return p.Internet;
                case Where.Local: return p.Lan;
                case Where.ThisPC: return p.Local;
                default: return p.Faint;
            }
        }

        public static string Clip(string s, int max)
        {
            if (s == null || s.Length <= max) return s;
            return s.Substring(0, max - 1).TrimEnd() + "…";
        }

        public static string Count(int n, string one, string many)
        {
            return n + " " + (n == 1 ? one : many);
        }
    }

    /// <summary>Which groups each view shows, in which order, and the short "talks to" summary.</summary>
    internal static class Views
    {
        public static int Rank(Group g)
        {
            if (g.NotRunning) return 0;
            if (g.Special == "idle") return g.Active.Count > 0 ? 1 : -1;
            if (g.Active.Count > 0) return 3 + g.Scope;
            if (g.ListenPorts.Count > 0) return 3;
            if (g.Earlier.Count > 0) return 2;
            if (g.Sockets.Count > 0) return 1;
            return -1;
        }

        public static List<Group> Network(Snapshot s, Names names, bool internetOnly, bool earlier, string query)
        {
            return s.Groups
                .Where(g => Rank(g) >= (earlier ? 0 : 1))
                .Where(g => !internetOnly || g.Scope == Where.Internet || (earlier && g.EarlierScope == Where.Internet))
                .Where(g => Matches(g, query, names))
                .OrderByDescending(IsRisk) // known risks always come first
                .ThenByDescending(Rank)
                .ThenBy(g => g.Title, StringComparer.CurrentCultureIgnoreCase)
                .ToList();
        }

        public static List<Group> Apps(Snapshot s, Names names, string query)
        {
            return s.Groups
                .Where(g => !g.NotRunning && g.Special != "idle")
                .Where(g => Matches(g, query, names))
                .OrderByDescending(IsRisk)
                .ThenBy(g => g.Title, StringComparer.CurrentCultureIgnoreCase)
                .ToList();
        }

        public static List<ServiceInfo> Services(Snapshot s, string query)
        {
            IEnumerable<ServiceInfo> list = s.Services;
            if (!string.IsNullOrWhiteSpace(query))
                list = list.Where(x => Has(x.DisplayName, query) || Has(x.Name, query) || Has(x.Description, query)
                    || Has(Knowledge.ServicePlain(x.Name), query) || Has(x.PathName, query) || Has(x.Dll, query)
                    || Has(Safety.Label(RatingOf(s, x)), query));
            return list.OrderByDescending(x => RatingOf(s, x) == Rating.Risk).ToList(); // stable: otherwise by name
        }

        public static bool IsRisk(Group g)
        {
            return Safety.Rate(g).Rating == Rating.Risk;
        }

        public static Rating RatingOf(Snapshot s, ServiceInfo service)
        {
            Group g;
            return s.ByService.TryGetValue(service.Name, out g) ? Safety.Rate(g).Rating : Rating.Unknown;
        }

        static bool Has(string text, string query)
        {
            return text != null && text.IndexOf(query, StringComparison.CurrentCultureIgnoreCase) >= 0;
        }

        public static bool Matches(Group g, string query, Names names)
        {
            if (string.IsNullOrWhiteSpace(query)) return true;
            query = query.Trim();
            if (Has(g.Title, query) || Has(g.Exe, query) || Has(g.Path, query) || Has(g.Company, query)) return true;
            if (g.Pids.Any(p => p.ToString() == query)) return true;
            if (Has(Safety.Label(Safety.Rate(g).Rating), query)) return true; // "risk", "safe", "unknown"
            foreach (var s in g.Services) if (Has(s.Name, query) || Has(s.DisplayName, query)) return true;
            foreach (var e in g.Active.Concat(g.Earlier))
            {
                if (Has(Where.Key(e.IP), query)) return true;
                bool forward;
                int more;
                string name = names.NameOf(e.IP, out forward, out more);
                if (Has(name, query) || Has(Knowledge.OrgFor(name) ?? Knowledge.OrgForIP(e.IP), query)) return true;
            }
            return false;
        }

        /// <summary>"youtube.com, Akamai, your router +3".</summary>
        public static string Places(IEnumerable<Endpoint> endpoints, Snapshot s, Names names, int max)
        {
            var labels = new List<string>();
            foreach (var e in endpoints.OrderByDescending(x => Where.Scope(x.IP, s.Net)).ThenByDescending(x => x.Count))
            {
                string label = ShortPlace(e, s, names);
                if (!labels.Contains(label)) labels.Add(label);
            }
            if (labels.Count == 0) return "";
            string text = string.Join(", ", labels.Take(max));
            return labels.Count > max ? text + " +" + (labels.Count - max) : text;
        }

        static string ShortPlace(Endpoint e, Snapshot s, Names names)
        {
            int scope = Where.Scope(e.IP, s.Net);
            string ip = Where.Key(e.IP);
            if (scope == Where.ThisPC) return "this PC";
            if (s.Net.Gateways.Contains(ip)) return "your router";
            bool forward;
            int more;
            string name = names.NameOf(e.IP, out forward, out more);
            if (scope == Where.Local) return name ?? ip;
            if (name != null && forward) return Knowledge.ShortDomain(name);
            string org = name != null ? Knowledge.OrgFor(name) : null;
            if (org == null) org = Knowledge.OrgForIP(e.IP);
            if (org != null) return Knowledge.ShortOrg(org);
            return name != null ? Knowledge.ShortDomain(name) : ip;
        }
    }

    /// <summary>Writes the detail for one program or service into an IDoc.</summary>
    internal sealed partial class DetailWriter
    {
        readonly IDoc doc;
        readonly Snapshot snap;
        readonly Names names;
        readonly Palette p;
        readonly bool admin, earlier;
        readonly Action refresh; // called when a background check finishes; null = don't start any

        public DetailWriter(IDoc doc, Snapshot snap, Names names, Palette palette, bool admin, bool earlier, Action refresh)
        {
            this.doc = doc;
            this.snap = snap;
            this.names = names;
            p = palette;
            this.admin = admin;
            this.earlier = earlier;
            this.refresh = refresh;
        }

        void Line(int indent, int before, string text, Color color, Style style)
        {
            doc.Para(indent, before);
            doc.Run(text, color, style);
            doc.EndPara();
        }

        void Heading(string text)
        {
            Line(0, 12, text, p.Accent, Style.Heading);
        }

        public void Welcome(bool loading)
        {
            Line(0, 0, "Service Watch", p.Text, Style.Title);
            Line(0, 4, loading
                ? "Reading this computer's connections and services…"
                : "Every program and Windows service that is using the network, where it connects to, and what it really is.", p.Dim, Style.Body);
            Heading("Is it safe? (the bar on the left of each row)");
            Legend(p.Good, "Known safe", "part of Windows, or signed by a well-known publisher, and the signature checks out.");
            Legend(p.Dim, "Unknown", "not signed, signed by a publisher Service Watch doesn't know, or not checked yet.");
            Legend(p.Bad, "Known risk", "a broken signature, a fake Windows file, or software that's risky by nature (remote control, crypto miners, attack tools).");
            Heading("Where it connects (the badge on the right)");
            Legend(p.Internet, "Internet", "talking to a server outside your home or office.");
            Legend(p.Lan, "Local network", "your router, printers, phones and other devices nearby.");
            Legend(p.Local, "This computer", "programs talking to each other inside this PC.");
            Legend(p.Listen, "Listening", "waiting for others to connect (an open port).");
            Line(0, 10, "Pick a row to see its real name, publisher, digital signature and every address it talks to. Right-click an address to copy it or look up who owns it.", p.Dim, Style.Body);
            if (!admin)
                Line(0, 8, "Running without administrator rights: a few protected Windows processes hide their file location. Use “Restart as admin” at the bottom for the full picture.", p.Faint, Style.Small);
        }

        public void NoMatch(string query)
        {
            Line(0, 0, "Nothing matches “" + query + "”", p.Text, Style.Title);
            Line(0, 4, "Search looks at names, program files, services, host names and addresses. Press Esc to clear it.", p.Dim, Style.Body);
        }

        public void Gone(string what)
        {
            Line(0, 0, what, p.Text, Style.Title);
            Line(0, 4, "This is no longer running. Pick another row.", p.Dim, Style.Body);
        }

        void Legend(Color color, string name, string text)
        {
            doc.Para(0, 5);
            doc.Run("• ", color, Style.Strong);
            doc.Run(name, p.Text, Style.Strong);
            doc.Run(" – " + text, p.Dim, Style.Body);
            doc.EndPara();
        }

        public void Group(Group g, ServiceInfo focus)
        {
            string title = focus != null ? (focus.DisplayName ?? focus.Name) : g.Title;
            Line(0, 0, title, p.Text, Style.Title);

            var bits = new List<string>();
            if (focus != null) bits.Add("Windows service “" + focus.Name + "”");
            bits.Add(g.Exe);
            if (g.NotRunning) bits.Add("not running now");
            else if (g.Pids.Count == 1) bits.Add("PID " + g.Pids[0]);
            else if (g.Pids.Count > 1) bits.Add(g.Pids.Count + " processes");
            Line(0, 3, string.Join(" · ", bits), p.Dim, Style.Small);
            if (g.Path != null) Line(0, 0, g.Path, p.Faint, Style.Small);
            else if (g.Special == null)
                Line(0, 0, admin ? "Windows doesn't say which file this process runs."
                                 : "File location hidden: this process belongs to Windows or another account (restart as admin to see it).", p.Faint, Style.Small);
            if (g.NotRunning)
                Line(0, 3, "Ended – its last connection was " + Fmt.Ago(g.LastActive, snap.Time) + ".", p.Warn, Style.Small);
            Identity(g);

            Heading("What it does");
            if (focus != null)
            {
                ServiceBlock(focus, true);
                var others = g.Services.Where(s => s != focus).ToList();
                if (others.Count > 0)
                    Line(0, 6, "Shares its process with " + string.Join(", ", others.Select(s => s.DisplayName ?? s.Name))
                        + ". The connections below belong to the whole process.", p.Dim, Style.Small);
            }
            else
            {
                string what = Knowledge.What(g);
                if (what != null) Line(0, 3, what, p.Text, Style.Body);
                bool host = Collector.IsServiceHost(g.Exe);
                if (g.Services.Count > 0)
                {
                    if (!host) Line(0, 8, "Windows services in this process:", p.Dim, Style.Small);
                    foreach (var s in g.Services) ServiceBlock(s, host && g.Services.Count == 1);
                    if (host) Line(0, 6, "Runs inside svchost.exe, the shared container Windows uses for its services.", p.Faint, Style.Small);
                }
                if (what == null && g.Services.Count == 0) Line(0, 3, Knowledge.Fallback(g), p.Text, Style.Body);
            }
            Connections(g);
        }

        void Identity(Group g)
        {
            if (g.Meta != null && (g.Meta.Description != null || g.Meta.Company != null))
            {
                var s = new StringBuilder("The file says: ");
                if (g.Meta.Description != null) s.Append("“").Append(g.Meta.Description).Append("”");
                if (g.Meta.Company != null) s.Append(g.Meta.Description != null ? " by " : "made by ").Append(g.Meta.Company);
                if (g.Meta.Version != null) s.Append(", version ").Append(g.Meta.Version);
                Line(0, 3, s.ToString(), p.Dim, Style.Small);
            }
            if (refresh != null)
            {
                // The program the user is looking at is checked ahead of the background queue.
                string status, signer;
                if (g.Path != null && !Lookups.SignatureOf(g.Path, out status, out signer)) Lookups.CheckSignature(g.Path, refresh);
                foreach (var s in g.Services)
                    if (s.Dll != null && !Lookups.SignatureOf(s.Dll, out status, out signer)) Lookups.CheckSignature(s.Dll, refresh);
            }
            ShowVerdict(Safety.Rate(g));
            // Command lines can hold passwords or tokens, so they're only shown on screen, never in
            // copied details or saved reports (which are made with refresh == null).
            if (refresh != null && !g.NotRunning && Knowledge.ShowsCommandLine(g.Exe))
            {
                foreach (int pid in g.Pids.Take(4))
                {
                    string line = Lookups.CommandLineOf(pid, g.Exe);
                    if (line == null)
                    {
                        if (refresh != null) Lookups.ReadCommandLine(pid, g.Exe, refresh);
                        continue;
                    }
                    if (line.Length == 0) continue;
                    doc.Para(0, 4);
                    doc.Run("Command line" + (g.Pids.Count > 1 ? " (PID " + pid + ")" : "") + ": ", p.Dim, Style.SmallStrong);
                    doc.Run(Fmt.Clip(line, 400), p.Dim, Style.Small);
                    doc.EndPara();
                }
            }
        }

        void ShowVerdict(Verdict v)
        {
            Color color = Fmt.RatingColor(p, v.Rating);
            doc.Para(0, 7);
            doc.Run("● ", color, Style.Strong);
            doc.Run(Safety.Label(v.Rating), color, Style.Strong);
            doc.Run("  ·  " + v.Headline, color, Style.Body);
            doc.EndPara();
            foreach (string note in v.Notes)
                Line(1, 1, note, v.Rating == Rating.Risk ? p.Bad : p.Dim, Style.Small);
        }

        void ServiceBlock(ServiceInfo s, bool alone)
        {
            if (!alone)
            {
                doc.Para(0, 8);
                doc.Run(s.DisplayName ?? s.Name, p.Text, Style.Strong);
                doc.Run("   " + s.Name, p.Faint, Style.Small);
                doc.EndPara();
            }
            string plain = Knowledge.ServicePlain(s.Name);
            if (plain != null) Line(0, alone ? 3 : 1, plain, p.Text, Style.Body);
            if (s.Description != null)
                Line(0, 2, (plain != null ? "Windows says: " : "") + s.Description, plain != null ? p.Dim : p.Text, plain != null ? Style.Small : Style.Body);
            if (plain == null && s.Description == null) Line(0, 1, "No description is registered for this service.", p.Dim, Style.Small);
            var how = new List<string>();
            if (alone) how.Add("service name " + s.Name);
            string start = Knowledge.StartText(s.StartMode);
            if (start != null) how.Add(start);
            string account = Knowledge.AccountText(s.Account);
            if (account != null) how.Add(account);
            if (s.State != null && s.State != "Running") how.Add(s.State.ToLowerInvariant());
            if (how.Count > 0)
            {
                string text = string.Join(" · ", how);
                Line(0, 2, char.ToUpperInvariant(text[0]) + text.Substring(1), p.Faint, Style.Small);
            }
            if (s.Dll != null) Line(0, 1, "Its code: " + s.Dll, p.Faint, Style.Small);
        }

        void Connections(Group g)
        {
            if (!g.NotRunning)
            {
                Heading(g.Active.Count == 0 ? "Connected now" : "Connected now · " + g.ActiveCount);
                if (g.Active.Count == 0) Line(0, 3, "Not connected to anything right now.", p.Dim, Style.Body);
                else Endpoints(g, g.Active.OrderByDescending(e => Where.Scope(e.IP, snap.Net)).ThenByDescending(e => e.Count), false, 40);
            }
            if (earlier && g.Earlier.Count > 0)
            {
                Heading("Earlier · last 30 minutes");
                Endpoints(g, g.Earlier, true, 30);
            }
            Listening(g);
        }

        /// <summary>One line per outside address; connections inside this PC are merged per partner program.</summary>
        void Endpoints(Group g, IEnumerable<Endpoint> endpoints, bool past, int max)
        {
            var local = new Dictionary<string, List<Endpoint>>();
            var order = new List<object>();
            foreach (var e in endpoints)
            {
                if (Where.Scope(e.IP, snap.Net) != Where.ThisPC) { order.Add(e); continue; }
                string partner;
                if (!snap.PortOwner.TryGetValue(e.PeerPort, out partner)) partner = "";
                List<Endpoint> bucket;
                if (!local.TryGetValue(partner, out bucket))
                {
                    bucket = new List<Endpoint>();
                    local[partner] = bucket;
                    order.Add(partner);
                }
                bucket.Add(e);
            }
            for (int i = 0; i < order.Count; i++)
            {
                if (i == max)
                {
                    Line(0, 4, "… and " + (order.Count - max) + " more", p.Dim, Style.Small);
                    break;
                }
                var e = order[i] as Endpoint;
                if (e != null) EndpointLine(e, past);
                else LocalLine(g, (string)order[i], local[(string)order[i]], past);
            }
        }

        void LocalLine(Group g, string partner, List<Endpoint> eps, bool past)
        {
            int count = eps.Sum(e => Math.Max(1, e.Count));
            string who = partner.Length == 0 ? "This computer"
                : partner == g.Title ? "This computer – between its own processes"
                : "This computer – " + partner;
            doc.BeginLink(eps[0].IP, eps[0].Port, Where.ThisPC);
            doc.Para(0, 6);
            doc.Run("• ", past ? p.Faint : p.Local, Style.Strong);
            doc.Run(who, past ? p.Dim : p.Text, Style.Strong);
            if (count > 1) doc.Run("   ×" + count, p.Faint, Style.Small);
            doc.EndPara();
            var ports = eps.Select(e => e.Port).Distinct().OrderBy(x => x).ToList();
            string portText = ports.Count == 1 ? Knowledge.PortName(ports[0], true)
                : "ports " + string.Join(", ", ports.Take(5)) + (ports.Count > 5 ? " +" + (ports.Count - 5) : "");
            var bits = new List<string> { "inside this PC" };
            bits.Add((eps.All(e => e.Incoming) ? "incoming on " : "") + portText);
            bits.Add(string.Join(", ", eps.Select(e => Where.Key(e.IP)).Distinct()));
            bits.Add(past ? Fmt.Ago(eps.Max(e => e.Last), snap.Time) : Fmt.State(eps[0]));
            Line(1, 0, string.Join(" · ", bits), past ? p.Faint : p.Dim, Style.Small);
            doc.EndLink();
        }

        void EndpointLine(Endpoint e, bool past)
        {
            int scope = Where.Scope(e.IP, snap.Net);
            string ip = Where.Key(e.IP);
            bool forward;
            int more;
            string name = names.NameOf(e.IP, out forward, out more);
            string host, place;
            if (scope == Where.ThisPC)
            {
                string partner;
                host = snap.PortOwner.TryGetValue(e.PeerPort, out partner) ? "This computer – " + partner : "This computer";
                place = "inside this PC";
                more = 0;
            }
            else
            {
                host = name ?? ip;
                if (snap.Net.Gateways.Contains(ip)) host += " – your router";
                else if (snap.Net.DnsServers.Contains(ip)) host += " – your DNS server";
                place = Owner(name, e.IP, scope);
            }

            doc.BeginLink(e.IP, e.Port, scope);
            doc.Para(0, 6);
            doc.Run("• ", past ? p.Faint : Fmt.ScopeColor(p, scope), Style.Strong);
            doc.Run(host, past ? p.Dim : p.Text, Style.Strong);
            if (more > 0) doc.Run("   +" + Fmt.Count(more, "other name", "other names"), p.Faint, Style.Small);
            if (e.Count > 1) doc.Run("   ×" + e.Count, p.Faint, Style.Small);
            doc.EndPara();

            var bits = new List<string> { place };
            bits.Add((e.Incoming ? "incoming on " : "") + Knowledge.PortName(e.Port, true));
            if (name != null || scope == Where.ThisPC || !names.IsPending(e.IP)) bits.Add(ip);
            else bits.Add(ip + ", looking up its name…");
            bits.Add(past ? Fmt.Ago(e.Last, snap.Time) : Fmt.State(e));
            Line(1, 0, string.Join(" · ", bits), past ? p.Faint : p.Dim, Style.Small);
            doc.EndLink();
        }

        static string Owner(string name, IPAddress ip, int scope)
        {
            if (scope == Where.Local)
            {
                if (Where.IsCgnat(ip)) return "VPN or carrier network";
                return Where.IsMulticast(ip) ? "local network (broadcast to all devices)" : "your local network";
            }
            string org = name != null ? Knowledge.OrgFor(name) : null;
            if (org != null) return org;
            org = Knowledge.OrgForIP(ip);
            if (org != null) return "probably " + org;
            if (name != null) return Knowledge.ShortDomain(name);
            return "internet – owner unknown";
        }

        void Listening(Group g)
        {
            if (g.NotRunning || g.Sockets.Count == 0) return;
            var tcp = new SortedDictionary<int, int>();
            var udp = new SortedDictionary<int, int>();
            var bound = new Dictionary<string, string>();
            foreach (var c in g.Sockets)
            {
                int open = Where.IsUnspecified(c.LocalIP) ? 2 : IPAddress.IsLoopback(c.LocalIP) ? 0 : 1;
                SortedDictionary<int, int> map = c.Tcp ? tcp : udp;
                int have;
                if (!map.TryGetValue(c.LocalPort, out have) || open > have)
                {
                    map[c.LocalPort] = open;
                    if (open == 1) bound[(c.Tcp ? "t" : "u") + c.LocalPort] = Where.Key(c.LocalIP);
                }
            }
            var udpNamed = udp.Where(kv => kv.Key < 49152 || Knowledge.HasPort(kv.Key)).ToList();
            int udpTemporary = udp.Count - udpNamed.Count;
            if (tcp.Count == 0 && udpNamed.Count == 0 && udpTemporary == 0) return;

            Heading("Waiting for connections (open ports)");
            foreach (var kv in tcp) PortLine(true, kv.Key, kv.Value, bound);
            foreach (var kv in udpNamed) PortLine(false, kv.Key, kv.Value, bound);
            if (udpTemporary > 0)
            {
                doc.Para(0, 6);
                doc.Run("• ", p.Faint, Style.Strong);
                doc.Run("UDP: " + Fmt.Count(udpTemporary, "temporary port", "temporary ports"), p.Text, Style.Strong);
                doc.EndPara();
                Line(1, 0, "Used for DNS lookups, QUIC (HTTP/3) web traffic, or voice and video. Windows doesn't record where UDP sends.", p.Dim, Style.Small);
            }
        }

        void PortLine(bool tcp, int port, int open, Dictionary<string, string> bound)
        {
            doc.Para(0, 6);
            doc.Run("• ", p.Listen, Style.Strong);
            doc.Run((tcp ? "TCP " : "UDP ") + port, p.Text, Style.Strong);
            string what = Knowledge.PortLong(port, tcp);
            if (what != null) doc.Run(" – " + what, p.Text, Style.Body);
            doc.EndPara();
            string reach = open == 2 ? "open to other devices on the network (if the firewall lets them in)"
                : open == 0 ? "only programs on this computer can connect"
                : "only on address " + bound[(tcp ? "t" : "u") + port];
            Line(1, 0, reach, p.Dim, Style.Small);
        }

        public void Report(List<Group> network)
        {
            Line(0, 0, "Service Watch report", p.Text, Style.Title);
            Line(0, 3, snap.Time.ToString("dddd d MMMM yyyy, HH:mm:ss")
                + (admin ? " · run as administrator" : " · run without administrator rights (some details hidden)"), p.Dim, Style.Small);
            int online = snap.Groups.Count(g => !g.NotRunning && g.Special != "idle" && g.Active.Count > 0);
            Line(0, 3, Fmt.Count(online, "program", "programs") + " connected, " + Fmt.Count(snap.Connections, "connection", "connections")
                + ", " + Fmt.Count(snap.Services.Count, "service", "services") + " running.", p.Dim, Style.Small);

            var risky = snap.Groups.Where(g => !g.NotRunning && Views.IsRisk(g)).OrderBy(g => g.Title).ToList();
            Heading(risky.Count == 0 ? "Known risks: none found" : "Known risks: " + risky.Count);
            foreach (var g in risky)
            {
                Verdict v = Safety.Rate(g);
                doc.Para(0, 6);
                doc.Run(g.Title, p.Bad, Style.Strong);
                doc.Run("  (" + g.Exe + ") – " + v.Headline, p.Bad, Style.Body);
                doc.EndPara();
                foreach (string note in v.Notes) Line(1, 0, note, p.Dim, Style.Small);
            }
            var counts = snap.Groups.Where(g => !g.NotRunning && g.Special != "idle").GroupBy(g => Safety.Rate(g).Rating).ToDictionary(x => x.Key, x => x.Count());
            int safe, unknown;
            counts.TryGetValue(Rating.Safe, out safe);
            counts.TryGetValue(Rating.Unknown, out unknown);
            Line(0, 6, "All running programs: " + safe + " known safe, " + unknown + " unknown, " + risky.Count + " known risk.", p.Dim, Style.Small);
            var unknowns = snap.Groups.Where(g => !g.NotRunning && g.Special != "idle" && Safety.Rate(g).Rating == Rating.Unknown).OrderBy(g => g.Title).ToList();
            if (unknowns.Count > 0)
            {
                Heading("Unknown programs (" + unknowns.Count + ")");
                foreach (var g in unknowns)
                {
                    Verdict v = Safety.Rate(g);
                    doc.Para(0, 4);
                    doc.Run(g.Title, p.Text, Style.Strong);
                    doc.Run("  (" + g.Exe + ") – " + v.Headline, p.Dim, Style.Body);
                    doc.EndPara();
                    foreach (string note in v.Notes) Line(1, 0, note, p.Dim, Style.Small);
                }
            }

            ReportOutbound();

            Heading("Programs and services using the network");
            foreach (var g in network)
            {
                doc.Rule();
                Group(g, null);
            }
            doc.Rule();
            Heading("All running Windows services (" + snap.Services.Count + ")");
            foreach (var s in snap.Services)
            {
                Group g;
                snap.ByService.TryGetValue(s.Name, out g);
                Rating rating = g != null ? Safety.Rate(g).Rating : Rating.Unknown;
                doc.Para(0, 6);
                doc.Run("[" + Safety.Label(rating) + "] ", Fmt.RatingColor(p, rating), Style.SmallStrong);
                doc.Run(s.DisplayName ?? s.Name, p.Text, Style.Strong);
                doc.Run("  (" + s.Name + ", PID " + s.Pid + (g != null ? ", " + g.Exe : "") + ")", p.Dim, Style.Small);
                doc.EndPara();
                Line(1, 0, Knowledge.ServicePlain(s.Name) ?? s.Description ?? "No description.", p.Dim, Style.Small);
                if (s.Dll != null) Line(1, 0, "Code: " + s.Dll, p.Faint, Style.Small);
            }
        }
    }
}
