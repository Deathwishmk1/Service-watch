// Service Watch - what the collector hands to the window: sockets, services and the
// "groups" (one per program, or one per Windows service host) that the list shows.
using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;

namespace ServiceWatch
{
    internal static class TcpStates
    {
        public const int Closed = 1, Listen = 2, SynSent = 3, SynReceived = 4, Established = 5,
            FinWait1 = 6, FinWait2 = 7, CloseWait = 8, Closing = 9, LastAck = 10, TimeWait = 11, DeleteTcb = 12;
    }

    /// <summary>One row of Windows' TCP or UDP table.</summary>
    internal sealed class Conn
    {
        public bool Tcp;
        public IPAddress LocalIP, RemoteIP;
        public int LocalPort, RemotePort, State, Pid;

        /// <summary>A TCP listener, or a UDP socket (UDP keeps no remote end).</summary>
        public bool IsListener { get { return !Tcp || State == TcpStates.Listen; } }
    }

    internal sealed class ServiceInfo
    {
        public string Name, DisplayName, Description, StartMode, Account, PathName, State;
        public string Dll; // for services inside svchost.exe: the DLL that holds the service's code
        public int Pid;
    }

    internal sealed class FileMeta
    {
        public string Description, Company, Product, Version;
    }

    /// <summary>A place a program talks to: an address and port, how many connections, when.</summary>
    internal sealed class Endpoint
    {
        public IPAddress IP;
        public int Port;      // the port that says what it is: theirs going out, ours coming in
        public int PeerPort;  // the other side's port
        public bool Incoming;
        public int Count;
        public DateTime Last;
        public readonly HashSet<int> States = new HashSet<int>();

        public string Key { get { return Where.Key(IP) + "|" + Port + (Incoming ? "|in" : "|out"); } }

        public Endpoint Copy()
        {
            var e = new Endpoint();
            e.IP = IP; e.Port = Port; e.PeerPort = PeerPort; e.Incoming = Incoming; e.Count = Count; e.Last = Last;
            foreach (int s in States) e.States.Add(s);
            return e;
        }
    }

    /// <summary>One row of the list: a program (all its processes) or a service host.</summary>
    internal sealed class Group
    {
        public string Key, Title, Exe, Path, Special; // Special: "idle", "system" or null
        public FileMeta Meta;
        public readonly List<int> Pids = new List<int>();
        public readonly List<ServiceInfo> Services = new List<ServiceInfo>();
        public readonly List<Conn> Sockets = new List<Conn>();          // TCP listeners and UDP sockets
        public readonly HashSet<int> ListenPorts = new HashSet<int>();   // TCP
        public List<Endpoint> Active = new List<Endpoint>();
        public readonly List<Endpoint> Earlier = new List<Endpoint>();
        public int ActiveCount, Scope, EarlierScope;
        public bool NotRunning;
        public DateTime LastActive;

        public string Company { get { return Meta == null ? null : Meta.Company; } }
    }

    internal sealed class NetInfo
    {
        public readonly HashSet<string> Own = new HashSet<string>();
        public readonly HashSet<string> Gateways = new HashSet<string>();
        public readonly HashSet<string> DnsServers = new HashSet<string>();
    }

    internal sealed class Snapshot
    {
        public DateTime Time;
        public List<Group> Groups = new List<Group>();
        public List<ServiceInfo> Services = new List<ServiceInfo>();
        public readonly Dictionary<string, Group> ByService = new Dictionary<string, Group>(StringComparer.OrdinalIgnoreCase);
        public readonly Dictionary<int, string> PortOwner = new Dictionary<int, string>(); // local TCP port -> program
        public NetInfo Net = new NetInfo();
        public int Connections;
        public bool ServicesLoaded;
    }

    /// <summary>Where an address is: this PC, the local network or the internet.</summary>
    internal static class Where
    {
        public const int None = 0, ThisPC = 1, Local = 2, Internet = 3;

        public static string Key(IPAddress ip)
        {
            if (ip == null) return "";
            if (ip.AddressFamily == AddressFamily.InterNetworkV6 && ip.ScopeId != 0)
                return new IPAddress(ip.GetAddressBytes()).ToString();
            return ip.ToString();
        }

        public static bool IsUnspecified(IPAddress ip)
        {
            return ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any);
        }

        public static bool IsMulticast(IPAddress ip)
        {
            if (ip.AddressFamily == AddressFamily.InterNetwork) return ip.GetAddressBytes()[0] >= 224;
            return ip.IsIPv6Multicast;
        }

        public static bool IsCgnat(IPAddress ip)
        {
            if (ip.AddressFamily != AddressFamily.InterNetwork) return false;
            byte[] b = ip.GetAddressBytes();
            return b[0] == 100 && b[1] >= 64 && b[1] <= 127;
        }

        public static int Scope(IPAddress ip, NetInfo net)
        {
            if (ip == null) return None;
            if (IPAddress.IsLoopback(ip)) return ThisPC;
            if (net != null && net.Own.Contains(Key(ip))) return ThisPC;
            byte[] b = ip.GetAddressBytes();
            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                if (b[0] == 0 || b[0] == 127) return ThisPC;
                if (b[0] == 10) return Local;
                if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return Local;
                if (b[0] == 192 && b[1] == 168) return Local;
                if (b[0] == 169 && b[1] == 254) return Local;
                if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return Local;
                if (b[0] >= 224) return Local; // multicast and broadcast stay on the local network
                return Internet;
            }
            if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast) return Local;
            if ((b[0] & 0xFE) == 0xFC) return Local; // unique local fc00::/7
            return Internet;
        }

        public static string Label(int scope)
        {
            switch (scope)
            {
                case ThisPC: return "This computer";
                case Local: return "Local network";
                case Internet: return "Internet";
                default: return "";
            }
        }
    }
}
