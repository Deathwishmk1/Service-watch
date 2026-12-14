// Service Watch - the built-in knowledge: plain-language names and descriptions for common
// programs and Windows services, what well-known ports are for, and who owns common domains
// and address ranges. Anything not listed falls back to what the file itself says.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace ServiceWatch
{
    internal static class Knowledge
    {
        internal sealed class App { public string Name, What; }

        static readonly Dictionary<string, App> apps = new Dictionary<string, App>(StringComparer.OrdinalIgnoreCase);
        static readonly List<KeyValuePair<string, App>> prefixes = new List<KeyValuePair<string, App>>();
        static readonly Dictionary<string, string> services = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        static readonly Dictionary<int, string[]> ports = new Dictionary<int, string[]>();
        static readonly Dictionary<string, string> orgs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        static readonly Dictionary<string, string> knownIPs = new Dictionary<string, string>();
        static readonly List<Range> ranges = new List<Range>();
        static readonly Regex userServiceSuffix = new Regex("_[0-9a-f]{4,8}$", RegexOptions.IgnoreCase);

        /// <summary>Windows files that malware likes to imitate; the real ones live under C:\Windows.</summary>
        public static readonly HashSet<string> SystemExes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "svchost.exe", "csrss.exe", "lsass.exe", "services.exe", "smss.exe", "winlogon.exe", "wininit.exe",
            "explorer.exe", "dllhost.exe", "conhost.exe", "taskhostw.exe", "rundll32.exe", "spoolsv.exe", "dwm.exe",
            "sihost.exe", "ctfmon.exe", "runtimebroker.exe", "searchindexer.exe", "wmiprvse.exe", "lsaiso.exe",
            "fontdrvhost.exe", "audiodg.exe", "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe"
        };

        /// <summary>Programs whose command line says what they really run.</summary>
        static readonly HashSet<string> hosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "python.exe", "pythonw.exe", "python3.exe", "py.exe", "pyw.exe", "node.exe", "java.exe", "javaw.exe",
            "powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", "wscript.exe", "cscript.exe", "mshta.exe",
            "dotnet.exe", "uv.exe", "regsvr32.exe", "msiexec.exe", "wsl.exe", "ssh.exe", "git.exe", "dllhost.exe",
            "bun.exe", "deno.exe", "ruby.exe", "perl.exe", "php.exe"
        };

        sealed class Range
        {
            public byte[] Bytes;
            public int Bits;
            public string Org;
        }

        static void A(string exes, string name, string what)
        {
            var app = new App { Name = name, What = what };
            foreach (string exe in exes.Split('|')) apps[exe] = app;
        }

        static void Prefix(string prefix, string name, string what)
        {
            prefixes.Add(new KeyValuePair<string, App>(prefix, new App { Name = name, What = what }));
        }

        static void S(string names, string what)
        {
            foreach (string n in names.Split('|')) services[n] = what;
        }

        static void P(int port, string name, string what) { ports[port] = new[] { name, what }; }

        static void O(string domains, string org)
        {
            foreach (string d in domains.Split('|')) orgs[d] = org;
        }

        static void R(string cidrs, string org)
        {
            foreach (string cidr in cidrs.Split('|'))
            {
                string[] parts = cidr.Split('/');
                ranges.Add(new Range { Bytes = IPAddress.Parse(parts[0]).GetAddressBytes(), Bits = int.Parse(parts[1]), Org = org });
            }
        }

        static Knowledge()
        {
            Apps();
            Services();
            Ports();
            Owners();
            Risks();
        }

        // ---- programs ---------------------------------------------------------------------

        static void Apps()
        {
            const string browser = " Every tab and extension runs in its own process, so the places it talks to follow the websites and services you have open.";
            const string remote = " Anyone with your ID and password can control this PC through it, so if you don't use it, it shouldn't be running.";

            // Windows itself
            A("System", "Windows kernel (System)", "The core of Windows itself. Built-in networking runs here: file and printer sharing (SMB, port 445), NetBIOS, and web endpoints Windows features register (HTTP.sys). Its connections belong to Windows, not to an app.");
            A("Registry", "Registry", "Holds the Windows registry in memory. It never uses the network.");
            A("Memory Compression", "Memory Compression", "Compresses memory that hasn't been used for a while, so Windows needs the page file less. No network.");
            A("Secure System", "Secure System", "Virtualization-based security (Core isolation, Credential Guard): keeps secrets in a protected part of memory.");
            A("vmmem|vmmemWSL", "Virtual machine (WSL / Hyper-V)", "Shows the memory and processor time of WSL 2 Linux distributions, Windows Sandbox or Hyper-V virtual machines. Their network traffic goes through Windows' virtual network.");
            A("smss.exe", "Session Manager", "Starts the Windows sessions during boot. Part of Windows.");
            A("csrss.exe", "Client Server Runtime", "A core Windows process for console windows and parts of the desktop session. The real one lives in C:\\Windows\\System32 and can't be stopped.");
            A("wininit.exe", "Windows Start-Up Application", "Starts the service manager, the security authority and other core processes when Windows boots.");
            A("winlogon.exe", "Windows Logon", "Handles signing in and out, the lock screen and Ctrl+Alt+Del.");
            A("services.exe", "Service Control Manager", "Starts, stops and watches over every Windows service.");
            A("lsass.exe", "Local Security Authority", "Checks passwords and sign-ins and hands out security tokens. On work networks it talks to domain controllers (Kerberos, LDAP).");
            A("lsaiso.exe", "Credential Guard (isolated LSA)", "Keeps sign-in secrets in a virtualization-protected area so malware can't read them.");
            A("svchost.exe", "Service Host", "A shared container Windows uses to run background services. What matters is which service runs inside it.");
            A("explorer.exe", "Windows Explorer", "The desktop, the taskbar and File Explorer windows. Network use comes from opening shared folders, cloud files or online thumbnails.");
            A("dwm.exe", "Desktop Window Manager", "Draws everything you see on screen (window effects, transparency, animations). No network.");
            A("sihost.exe", "Shell Infrastructure Host", "Supports parts of the desktop such as notifications and the Action Center.");
            A("ctfmon.exe", "Text input (CTF Loader)", "Keyboard layouts, input methods, handwriting and speech input.");
            A("taskhostw.exe", "Host Process for Windows Tasks", "Runs scheduled tasks and other background jobs for your account.");
            A("runtimebroker.exe", "Runtime Broker", "Checks permissions (camera, location, files) for Microsoft Store apps on their behalf.");
            A("dllhost.exe", "COM Surrogate", "Runs a component - often for thumbnails, media or shell extensions - in its own process so it can't crash Explorer.");
            A("conhost.exe", "Console Window Host", "The window machinery behind command-line programs.");
            A("openconsole.exe", "Console host (Windows Terminal)", "The part of Windows Terminal that runs each command-line program.");
            A("windowsterminal.exe", "Windows Terminal", "Microsoft's terminal app for PowerShell, Command Prompt and WSL.");
            A("cmd.exe", "Command Prompt", "The classic Windows command line. Whatever it runs decides what it connects to.");
            A("powershell.exe", "Windows PowerShell", "Windows' command shell and scripting language. Network use comes from the script or command it is running - see its command line.");
            A("pwsh.exe", "PowerShell 7", "Microsoft's cross-platform command shell. Network use comes from the script or command it is running - see its command line.");
            A("fontdrvhost.exe", "Font Driver Host", "Draws fonts in a locked-down sandbox.");
            A("audiodg.exe", "Windows Audio Device Graph Isolation", "Mixes sound and applies audio effects.");
            A("searchhost.exe", "Windows Search (taskbar search)", "The search box and panel on the taskbar. It fetches web results and 'search highlights' from Bing.");
            A("searchapp.exe", "Windows Search", "The search panel (Windows 10). It fetches web results from Bing.");
            A("searchindexer.exe", "Windows Search Indexer", "Indexes your files, e-mail and settings so searching is fast. Works locally.");
            A("searchprotocolhost.exe|searchfilterhost.exe", "Windows Search indexing helper", "Reads the contents of files for the search index.");
            A("startmenuexperiencehost.exe", "Start menu", "Shows the Start menu; it fetches recommendations and app icons online.");
            A("shellexperiencehost.exe", "Windows Shell Experience Host", "Shows the taskbar flyouts: calendar, network, volume and notifications.");
            A("shellhost.exe", "Windows Shell host", "Runs parts of the Windows 11 taskbar and quick settings.");
            A("textinputhost.exe", "Text input (touch keyboard, emoji panel)", "The touch keyboard, emoji panel, clipboard history and voice typing windows.");
            A("lockapp.exe", "Lock screen", "Shows the lock screen (picture, time, notifications).");
            A("systemsettings.exe", "Windows Settings", "The Settings app.");
            A("applicationframehost.exe", "Application Frame Host", "Draws the window frames around Microsoft Store apps.");
            A("widgets.exe", "Windows Widgets", "The Widgets board (weather, news, stocks). It loads its content from Microsoft's MSN services.");
            A("widgetservice.exe", "Widget Service", "Background part of Windows Widgets.");
            A("msedgewebview2.exe", "Microsoft Edge WebView2", "A built-in copy of Edge that other apps use to show web pages inside themselves (Widgets, Teams, Outlook, Claude and many more). Its traffic belongs to whichever app started it.");
            A("phoneexperiencehost.exe", "Phone Link", "Connects your phone to this PC for messages, calls, photos and notifications.");
            A("crossdeviceservice.exe|crossdeviceresume.exe", "Cross-device experiences", "Lets you continue what you were doing between your phone and this PC.");
            A("backgroundtaskhost.exe", "Background Task Host", "Runs background jobs for Microsoft Store apps, such as notifications and sync.");
            A("compattelrunner.exe", "Microsoft Compatibility Telemetry", "Checks your apps and hardware for compatibility problems and sends diagnostic data to Microsoft.");
            A("devicecensus.exe", "Device Census", "Collects information about your hardware for Microsoft's diagnostic data.");
            A("wermgr.exe|werfault.exe", "Windows Error Reporting", "Collects information about crashes and, depending on your privacy settings, sends it to Microsoft.");
            A("wmiprvse.exe", "WMI Provider Host", "Answers system-information questions (WMI) from programs and scripts - Service Watch asks it about services too.");
            A("wudfhost.exe", "Windows Driver Foundation", "Runs drivers that work outside the kernel (USB devices, sensors, fingerprint readers).");
            A("spoolsv.exe", "Print Spooler", "Queues and sends print jobs. It talks to network printers (ports 9100, 631 and 515).");
            A("mousocoreworker.exe", "Windows Update (Update Orchestrator)", "Checks for, downloads and schedules Windows updates.");
            A("tiworker.exe", "Windows Modules Installer Worker", "Installs Windows updates and optional features.");
            A("trustedinstaller.exe", "Windows Modules Installer", "Installs, changes and removes Windows updates and system components.");
            A("wuauclt.exe", "Windows Update", "The Windows Update client.");
            A("msiexec.exe", "Windows Installer", "Installs, repairs or removes programs packaged as .msi files.");
            A("smartscreen.exe", "Microsoft Defender SmartScreen", "Checks downloads, apps and websites against Microsoft's list of known dangerous ones.");
            A("msmpeng.exe", "Microsoft Defender Antivirus", "Scans files for malware. It downloads virus definitions and asks Microsoft's cloud protection about suspicious files.");
            A("mpdefendercoreservice.exe", "Microsoft Defender Core Service", "Supports Microsoft Defender Antivirus and keeps it up to date.");
            A("nissrv.exe", "Microsoft Defender Network Inspection", "Watches network traffic for known attack patterns.");
            A("mssense.exe|sensendr.exe|sensece.exe", "Microsoft Defender for Endpoint", "Business security monitoring: reports security events to your organisation's Defender portal.");
            A("securityhealthservice.exe|securityhealthsystray.exe|securityhealthhost.exe", "Windows Security", "The Windows Security app and its health reports.");
            A("sgrmbroker.exe", "System Guard Runtime Monitor", "Checks that Windows' protected start-up hasn't been tampered with.");
            A("dashost.exe", "Device Association Framework", "Pairs and talks to wireless and network devices (Bluetooth, printers, Miracast displays).");
            A("rundll32.exe", "Windows host process (Rundll32)", "Runs code stored inside a DLL file. Windows uses it often, but malware does too - its command line shows which DLL it runs.");
            A("mshta.exe", "Microsoft HTML Application Host", "Runs .hta script applications. Rarely needed today and often misused by malware.");
            A("wscript.exe|cscript.exe", "Windows Script Host", "Runs VBScript and JScript files. Its command line shows which script.");
            A("regsvr32.exe", "Register Server", "Registers DLL components, normally only during installs.");
            A("notepad.exe", "Notepad", "Windows' text editor.");
            A("mspaint.exe", "Paint", "Windows' picture editor.");
            A("snippingtool.exe|screenclippinghost.exe", "Snipping Tool", "Takes screenshots and screen recordings.");
            A("microsoft.photos.exe|photos.exe", "Microsoft Photos", "Windows' photo viewer; it can sync with OneDrive.");
            A("calculatorapp.exe", "Calculator", "Windows' calculator; it downloads currency rates.");
            A("winstore.app.exe", "Microsoft Store", "Microsoft's app store.");
            A("copilot.exe|m365copilot.exe", "Microsoft Copilot", "Microsoft's AI assistant app; it talks to Microsoft's Copilot servers.");
            A("gamebar.exe|gamebarftserver.exe|gamebarpresencewriter.exe", "Xbox Game Bar", "The Win+G game overlay (recording, performance, Xbox chat).");
            A("xboxpcapp.exe|xboxappservices.exe", "Xbox app", "Microsoft's Xbox app for PC games and Game Pass.");
            A("gamingservices.exe|gamingservicesnet.exe", "Gaming Services", "Used by Xbox and Microsoft Store games for installs, sign-in and multiplayer.");
            A("wsl.exe|wslhost.exe|wslservice.exe|wslrelay.exe", "Windows Subsystem for Linux", "Runs Linux inside Windows. Network use comes from the Linux programs you run.");
            A("vmcompute.exe", "Hyper-V Host Compute Service", "Runs containers and lightweight virtual machines (WSL 2, Docker, Windows Sandbox).");
            A("vmms.exe", "Hyper-V Virtual Machine Management", "Manages Hyper-V virtual machines.");
            A("vmwp.exe", "Hyper-V virtual machine worker", "One of these runs for each running virtual machine.");

            // Browsers and Microsoft apps
            A("msedge.exe", "Microsoft Edge", "Microsoft's web browser." + browser);
            A("chrome.exe", "Google Chrome", "Google's web browser." + browser);
            A("firefox.exe", "Mozilla Firefox", "Mozilla's web browser." + browser);
            A("brave.exe", "Brave", "A Chromium-based web browser focused on privacy." + browser);
            A("opera.exe", "Opera", "Opera's web browser." + browser);
            A("vivaldi.exe", "Vivaldi", "Vivaldi's web browser." + browser);
            A("onedrive.exe", "Microsoft OneDrive", "Keeps your files in sync with your OneDrive cloud storage.");
            A("onedrivestandaloneupdater.exe", "OneDrive updater", "Keeps OneDrive up to date.");
            A("filecoauth.exe", "Office co-authoring", "Lets Office edit OneDrive and SharePoint files together with other people.");
            A("ms-teams.exe|msteams.exe", "Microsoft Teams", "Chat, meetings and calls. Calls send audio and video over UDP (ports 3478-3481).");
            A("teams.exe", "Microsoft Teams (classic)", "Chat, meetings and calls.");
            A("outlook.exe", "Microsoft Outlook", "E-mail and calendar; talks to your mail server (Microsoft 365/Exchange, IMAP or SMTP).");
            A("olk.exe", "Outlook (new)", "The new Outlook for Windows; it syncs mail and calendar through Microsoft's servers.");
            A("hxoutlook.exe|hxtsr.exe", "Mail and Calendar", "Windows' older Mail and Calendar app and its sync helper.");
            A("winword.exe", "Microsoft Word", "Microsoft's word processor; it connects for OneDrive files, add-ins and licensing.");
            A("excel.exe", "Microsoft Excel", "Microsoft's spreadsheet app; it connects for OneDrive files, add-ins and licensing.");
            A("powerpnt.exe", "Microsoft PowerPoint", "Microsoft's presentation app; it connects for OneDrive files, add-ins and licensing.");
            A("onenote.exe|onenotem.exe", "Microsoft OneNote", "Note-taking; it syncs notebooks with OneDrive.");
            A("msaccess.exe", "Microsoft Access", "Microsoft's desktop database app.");
            A("officeclicktorun.exe|officec2rclient.exe", "Microsoft Office Click-to-Run", "Installs Microsoft Office and keeps it up to date.");
            A("microsoftedgeupdate.exe", "Microsoft Edge Update", "Keeps Microsoft Edge and WebView2 up to date.");
            A("skype.exe", "Skype", "Calls and chat.");

            // Developer tools
            A("code.exe", "Visual Studio Code", "Microsoft's code editor. Extensions, updates, settings sync and language servers connect online or to helper processes on this PC.");
            A("code - insiders.exe", "Visual Studio Code Insiders", "The preview edition of Visual Studio Code.");
            A("cursor.exe", "Cursor", "An AI code editor based on VS Code; it sends code context to its AI servers.");
            A("devenv.exe", "Visual Studio", "Microsoft's development environment.");
            A("node.exe", "Node.js", "Runs JavaScript programs: development servers, build tools, or background parts of other apps (VS Code extensions, Claude Code, MCP servers). Its command line shows which.");
            A("bun.exe", "Bun", "Runs JavaScript and TypeScript programs; its command line shows which.");
            A("deno.exe", "Deno", "Runs JavaScript and TypeScript programs; its command line shows which.");
            A("python.exe|pythonw.exe|python3.exe", "Python", "Runs a Python script, and the script decides what it connects to. The command line shows which one.");
            A("py.exe|pyw.exe", "Python launcher", "Starts the right Python version for a script.");
            A("uv.exe|uvx.exe", "uv (Python package manager)", "Installs Python packages and Python itself; it downloads them from PyPI and GitHub.");
            A("git.exe", "Git", "Version control. It talks to remote repositories (GitHub and others) on push, pull and fetch.");
            A("git-remote-https.exe", "Git (HTTPS transfer)", "Git's helper that downloads and uploads to a remote repository over HTTPS.");
            A("ssh.exe", "OpenSSH client", "Secure shell: logs in to other computers, or talks to Git servers over SSH (port 22).");
            A("sshd.exe", "OpenSSH server", "Lets other computers log in to this PC over SSH (port 22).");
            A("ssh-agent.exe", "OpenSSH agent", "Keeps your SSH keys unlocked for ssh and git.");
            A("gh.exe", "GitHub CLI", "GitHub's command-line tool; it talks to api.github.com.");
            A("java.exe|javaw.exe", "Java", "Runs a Java program; its command line shows which.");
            A("dotnet.exe", ".NET", "Runs or builds a .NET program; its command line shows which.");
            A("docker desktop.exe", "Docker Desktop", "Runs Linux containers on Windows.");
            A("com.docker.backend.exe|com.docker.build.exe|com.docker.service.exe", "Docker Desktop (background)", "Runs Docker's engine and the networking for your containers.");
            A("dockerd.exe", "Docker Engine", "Runs containers; container traffic goes through it.");
            A("claude.exe", "Claude", "Anthropic's Claude - the desktop app or Claude Code. It talks to Anthropic's servers (claude.ai, api.anthropic.com) and to tools and MCP servers on this computer.");
            A("unrealeditor.exe|ue4editor.exe", "Unreal Editor", "Epic Games' Unreal Engine editor. It connects for Fab/Marketplace content, the shared derived-data cache, plugins (such as MCP bridges) and local tools.");
            A("unrealtraceserver.exe", "Unreal Trace Server", "Collects profiling traces from Unreal Engine; it listens on local ports.");
            A("crashreportclient.exe|crashreportclienteditor.exe", "Unreal crash reporter", "Sends Unreal Engine crash reports to Epic.");
            A("epicgameslauncher.exe", "Epic Games Launcher", "Epic's store and launcher for games and Unreal Engine.");
            A("epicwebhelper.exe", "Epic Games Launcher (web helper)", "Shows the Epic launcher's web pages.");
            A("epiconlineservices.exe|epiconlineservicesuserhelper.exe|epiconlineserviceshost.exe", "Epic Online Services", "Epic's sign-in, friends and multiplayer service used by games.");
            Prefix("servicehub.", "Visual Studio Service Hub", "Background helpers for Visual Studio (IntelliSense, testing, Git).");
            Prefix("powertoys", "Microsoft PowerToys", "Microsoft's power-user utilities (FancyZones, PowerToys Run and more).");

            // Games
            A("steam.exe", "Steam", "Valve's game store and launcher: game downloads, friends and chat.");
            A("steamwebhelper.exe", "Steam (web helper)", "Shows Steam's store, library and chat pages.");
            A("steamservice.exe", "Steam Client Service", "Installs and updates Steam games with administrator rights.");
            A("eadesktop.exe|eabackgroundservice.exe", "EA app", "Electronic Arts' game launcher.");
            A("battle.net.exe", "Battle.net", "Blizzard's game launcher.");
            A("galaxyclient.exe", "GOG Galaxy", "GOG's game launcher.");
            A("ubisoftconnect.exe|upc.exe", "Ubisoft Connect", "Ubisoft's game launcher.");
            A("riotclientservices.exe|riotclientux.exe", "Riot Client", "Riot Games' launcher (League of Legends, Valorant).");
            A("vgc.exe|vgtray.exe", "Riot Vanguard", "Riot Games' anti-cheat; it starts with Windows.");

            // Chat, media, cloud storage
            A("discord.exe", "Discord", "Chat, voice and video. Voice uses UDP to Discord's servers.");
            A("spotify.exe", "Spotify", "Music streaming.");
            A("slack.exe", "Slack", "Team chat.");
            A("zoom.exe", "Zoom", "Video meetings; audio and video go over UDP.");
            A("whatsapp.exe|whatsapp.root.exe", "WhatsApp", "Messaging and calls.");
            A("telegram.exe", "Telegram", "Messaging.");
            A("signal.exe", "Signal", "Encrypted messaging and calls.");
            A("obs64.exe|obs32.exe", "OBS Studio", "Screen recording and live streaming.");
            A("vlc.exe", "VLC media player", "Plays video and music, including network streams.");
            A("itunes.exe", "iTunes", "Apple's music app and iPhone backup tool.");
            A("dropbox.exe", "Dropbox", "Keeps your Dropbox folder in sync.");
            A("googledrivefs.exe", "Google Drive for desktop", "Keeps your Google Drive files in sync.");
            A("icloudservices.exe|iclouddrive.exe|icloudphotos.exe|icloudckks.exe|icloudhome.exe", "iCloud", "Apple's iCloud for Windows: photos, drive and passwords.");
            A("applemobiledeviceservice.exe", "Apple Mobile Device Service", "Talks to iPhones and iPads connected to this PC.");
            A("mdnsresponder.exe", "Bonjour", "Apple's network discovery: finds printers and devices on your network with multicast DNS (UDP 5353).");

            // Hardware helpers
            A("nvcontainer.exe", "NVIDIA Container", "Hosts NVIDIA's background services (the NVIDIA app or GeForce Experience: driver updates, overlay, telemetry).");
            A("nvdisplay.container.exe", "NVIDIA Display Container", "Supports the NVIDIA Control Panel and the display driver.");
            A("nvidia web helper.exe", "NVIDIA Web Helper", "The web part of GeForce Experience / the NVIDIA app.");
            A("nvidia app.exe|nvidia overlay.exe|nvidia share.exe", "NVIDIA app", "NVIDIA's app for drivers, game settings and the in-game overlay.");
            A("nvsphelper64.exe", "NVIDIA ShadowPlay helper", "Records gameplay for NVIDIA's overlay.");
            A("amdrsserv.exe|radeonsoftware.exe", "AMD Software (Radeon)", "AMD's graphics app: driver updates, settings, overlay.");
            A("atieclxx.exe|atiesrxx.exe", "AMD External Events", "AMD graphics driver helper.");
            A("rtkauduservice64.exe", "Realtek Audio Universal Service", "Realtek sound driver helper.");
            A("lghub.exe|lghub_agent.exe|lghub_updater.exe|lghub_system_tray.exe", "Logitech G HUB", "Settings and updates for Logitech mice, keyboards and headsets.");
            A("razercentralservice.exe|razer synapse service.exe|razer synapse 3.exe|rzsdkservice.exe", "Razer Synapse", "Settings and updates for Razer devices.");
            A("icue.exe|corsair.service.exe", "Corsair iCUE", "Settings and lighting for Corsair devices.");
            A("lenovovantageservice.exe", "Lenovo Vantage", "Lenovo's updates and device settings.");

            // Remote access and VPNs
            A("teamviewer.exe|teamviewer_service.exe", "TeamViewer", "Remote-control software." + remote);
            A("anydesk.exe", "AnyDesk", "Remote-control software." + remote);
            A("rustdesk.exe", "RustDesk", "Remote-control software." + remote);
            A("parsecd.exe", "Parsec", "Remote desktop and game streaming.");
            A("tailscaled.exe|tailscale-ipn.exe|tailscale.exe", "Tailscale", "A private network between your devices (WireGuard VPN, UDP 41641).");
            A("openvpn.exe|openvpnserv.exe|openvpnserv2.exe|openvpn-gui.exe", "OpenVPN", "VPN client.");
            A("wireguard.exe", "WireGuard", "VPN client.");
            A("nordvpn.exe|nordvpn-service.exe", "NordVPN", "VPN client.");
            A("protonvpn.exe|protonvpnservice.exe|protonvpn.client.exe", "Proton VPN", "VPN client.");
            A("expressvpn.exe|expressvpnd.exe", "ExpressVPN", "VPN client.");
            A("mullvad-daemon.exe|mullvad vpn.exe", "Mullvad VPN", "VPN client.");

            // AI
            A("ollama.exe|ollama app.exe", "Ollama", "Runs AI models on this PC and serves them to other programs on 127.0.0.1:11434.");
            A("lm studio.exe", "LM Studio", "Runs AI models on this PC.");
            A("chatgpt.exe", "ChatGPT", "OpenAI's ChatGPT desktop app.");

            // Everything else people commonly have
            A("qbittorrent.exe", "qBittorrent", "BitTorrent client: connects to many other people's computers to share files.");
            A("utorrent.exe|bittorrent.exe", "uTorrent / BitTorrent", "BitTorrent client: connects to many other people's computers to share files.");
            A("1password.exe", "1Password", "Password manager; it syncs your vault.");
            A("bitwarden.exe", "Bitwarden", "Password manager; it syncs your vault.");
            A("keepassxc.exe|keepass.exe", "KeePass", "Password manager with a local vault file.");
            A("notion.exe", "Notion", "Notes and documents, stored on Notion's servers.");
            A("obsidian.exe", "Obsidian", "Notes app with local files; sync and plugins connect online.");
            A("figma.exe", "Figma", "Design tool, working on Figma's servers.");
            A("postman.exe", "Postman", "Tool for testing web APIs.");
            A("everything.exe", "Everything", "Instant file-name search.");
            A("sharex.exe", "ShareX", "Screenshot and upload tool.");
            A("adobearm.exe", "Adobe Acrobat updater", "Checks for Adobe Acrobat and Reader updates.");
            A("armsvc.exe", "Adobe Acrobat Update Service", "Installs Acrobat and Reader updates.");
            A("acrobat.exe|acrord32.exe", "Adobe Acrobat", "PDF reader and editor.");
            A("acrocef.exe|rdrcef.exe", "Adobe Acrobat (web helper)", "Acrobat's sign-in, cloud documents and web pages.");
            A("creative cloud.exe|adobe desktop service.exe|adobeipcbroker.exe|ccxprocess.exe|coresync.exe|creative cloud ui helper.exe", "Adobe Creative Cloud", "Adobe's app manager: installs and updates Adobe apps, syncs fonts and files.");
            A("jusched.exe|jucheck.exe", "Java Update", "Checks for Java updates.");
            A("googleupdate.exe", "Google Update", "Keeps Chrome and other Google software up to date.");
            A("bdagent.exe", "Bitdefender (tray agent)", "Bitdefender's notification-area icon and alerts.");
            A("bdservicehost.exe", "Bitdefender Service Host", "Bitdefender antivirus' main background service: real-time protection, updates and cloud lookups.");
            A("vsserv.exe", "Bitdefender Virus Shield", "Bitdefender's real-time scanning service.");
            A("productagentservice.exe|productagentui.exe", "Bitdefender Agent", "Installs, updates and manages the Bitdefender products on this PC and checks the licence.");
            A("bdvpnservice.exe", "Bitdefender VPN (service)", "Bitdefender's VPN service. It stays running even while the VPN is off, so it can connect when you switch it on.");
            A("bdvpnapp.exe", "Bitdefender VPN", "The Bitdefender VPN app window and tray icon.");
            A("threatlockerservice.exe|threatlockertray.exe|threatlockerconsent.exe", "ThreatLocker", "Zero-trust security: only lets programs your administrator approved run, and reports to ThreatLocker's cloud portal.");
            A("jhi_service.exe", "Intel Dynamic Application Loader", "Runs small trusted programs inside Intel's security engine, used by some sign-in, DRM and device-security features. It only accepts connections from this PC.");
            A("eosoverlayrenderer-win64-shipping.exe|eosoverlayrenderer-win32-shipping.exe", "Epic Online Services overlay", "Draws Epic's in-game overlay (friends, achievements, purchases) on top of games that use Epic Online Services.");
            A("avastsvc.exe|avastui.exe", "Avast Antivirus", "Avast's antivirus service and its updates.");
            A("avgsvc.exe|avgui.exe", "AVG Antivirus", "AVG's antivirus service and its updates.");
            A("avp.exe|avpui.exe", "Kaspersky", "Kaspersky's antivirus engine and its updates.");
            A("mbamservice.exe|mbamtray.exe|malwarebytes.exe", "Malwarebytes", "Malwarebytes' anti-malware service and its updates.");
        }

        // ---- Windows services, in plain words -------------------------------------------------

        static void Services()
        {
            S("Dnscache", "Looks up website names (DNS) for the whole PC and remembers the answers.");
            S("Dhcp", "Gets this PC's IP address from your router (DHCP).");
            S("NlaSvc", "Network Location Awareness: decides whether you're on a home, public or work network and checks whether you're online.");
            S("netprofm", "Network List Service: keeps track of the networks you've connected to.");
            S("WinHttpAutoProxySvc", "Finds proxy settings automatically (WPAD) for programs that use WinHTTP.");
            S("wuauserv", "Windows Update: checks for, downloads and installs updates from Microsoft.");
            S("UsoSvc", "Update Orchestrator: schedules Windows Update scans, downloads and restarts.");
            S("WaaSMedicSvc", "Windows Update Medic: repairs Windows Update if it was disabled or damaged.");
            S("BITS", "Background Intelligent Transfer: downloads files (updates, Store apps) in the background using spare bandwidth.");
            S("DoSvc", "Delivery Optimization: downloads Windows and Store updates, and can share pieces of them with other PCs (port 7680).");
            S("CryptSvc", "Cryptographic Services: checks certificates and digital signatures and downloads updated root certificates.");
            S("DiagTrack", "Connected User Experiences and Telemetry: sends diagnostic and usage data to Microsoft.");
            S("dmwappushservice", "Device Management WAP Push: routes device-management messages (used by work device management and diagnostics).");
            S("DPS|WdiServiceHost|WdiSystemHost", "Diagnostics: notices problems and runs Windows' troubleshooters.");
            S("WpnService", "Windows Push Notifications (system): keeps a connection to Microsoft's notification servers so apps can receive notifications.");
            S("WpnUserService", "Windows Push Notifications (user): delivers notifications to your apps.");
            S("wlidsvc", "Microsoft Account Sign-in Assistant: signs you in to Microsoft services with your Microsoft account.");
            S("TokenBroker", "Web Account Manager: hands out sign-in tokens for your Microsoft and work accounts to apps.");
            S("LanmanServer", "Server: shares this PC's folders and printers with the network (SMB, port 445).");
            S("LanmanWorkstation", "Workstation: lets this PC open shared folders on other computers (SMB client).");
            S("mpssvc", "Windows Defender Firewall: blocks unwanted incoming (and chosen outgoing) connections.");
            S("BFE", "Base Filtering Engine: the engine the firewall and IPsec use to filter traffic.");
            S("WinDefend", "Microsoft Defender Antivirus: protects against viruses and malware.");
            S("WdNisSvc", "Microsoft Defender Network Inspection: detects network-based attacks.");
            S("MDCoreSvc", "Microsoft Defender Core Service: keeps Defender running and up to date.");
            S("Sense", "Microsoft Defender for Endpoint: sends security data to your organisation.");
            S("SecurityHealthService", "Windows Security Service: runs the Windows Security app and its health reports.");
            S("wscsvc", "Security Center: keeps track of your antivirus, firewall and update status.");
            S("webthreatdefsvc|webthreatdefusersvc", "Web Threat Defense: warns when you type your Windows password into a phishing site.");
            S("iphlpsvc", "IP Helper: IPv6 transition technologies (Teredo, IP-HTTPS) and port forwarding.");
            S("SSDPSRV", "SSDP Discovery: finds UPnP devices (smart TVs, media servers, routers) on your network (UDP 1900).");
            S("upnphost", "UPnP Device Host: lets this PC act as a UPnP device.");
            S("FDResPub", "Function Discovery Resource Publication: announces this PC and its shared items to the network.");
            S("fdPHost", "Function Discovery Provider Host: finds other computers and devices on the network.");
            S("NcdAutoSetup", "Network Connected Devices Auto-Setup: finds and installs network devices such as printers.");
            S("Spooler", "Print Spooler: manages printing.");
            S("W32Time", "Windows Time: keeps the clock right by asking a time server (time.windows.com, UDP 123).");
            S("RpcSs", "Remote Procedure Call (RPC): lets Windows components talk to each other; listens on port 135.");
            S("RpcEptMapper", "RPC Endpoint Mapper: tells programs which port an RPC service is on (port 135).");
            S("DcomLaunch", "DCOM Server Process Launcher: starts COM components and core system services.");
            S("TermService", "Remote Desktop Services: allows Remote Desktop connections to this PC (port 3389).");
            S("SessionEnv|UmRdpService", "Remote Desktop support services.");
            S("WinRM", "Windows Remote Management: lets this PC be managed remotely with PowerShell (ports 5985/5986).");
            S("RemoteRegistry", "Remote Registry: lets other computers change this PC's registry. Usually off at home.");
            S("CDPSvc", "Connected Devices Platform: finds and connects to your other devices (phones, PCs, Bluetooth, Xbox) for Phone Link, Nearby Sharing and more.");
            S("CDPUserSvc", "Connected Devices Platform (your account): the same, for your own devices.");
            S("DevicesFlowUserSvc|DeviceAssociationService", "Pairs Bluetooth, wireless and network devices.");
            S("OneSyncSvc", "Sync Host: syncs mail, contacts and calendar for Windows' built-in apps.");
            S("PimIndexMaintenanceSvc|UnistoreSvc|UserDataSvc", "Stores your contacts, calendar and messages for Windows apps.");
            S("MessagingService", "Messaging: text messaging for Phone Link and related apps.");
            S("InstallService", "Microsoft Store Install Service: installs Store apps.");
            S("ClipSVC", "Client License Service: checks the licences of Store apps.");
            S("LicenseManager", "Windows License Manager: licence checks for the Microsoft Store.");
            S("sppsvc", "Software Protection: Windows and Office activation; contacts Microsoft's activation servers.");
            S("AppXSvc", "AppX Deployment: installs and updates Microsoft Store apps.");
            S("PushToInstall", "Push To Install: installs apps you picked on the Microsoft Store website.");
            S("StorSvc", "Storage Service: manages storage settings and external drives.");
            S("WSearch", "Windows Search: indexes files, e-mail and other content.");
            S("SysMain", "SysMain: preloads apps you use often so they start faster.");
            S("EventLog", "Windows Event Log: records system events and errors.");
            S("Schedule", "Task Scheduler: runs scheduled tasks.");
            S("Winmgmt", "Windows Management Instrumentation: answers system-information queries from programs and scripts.");
            S("Audiosrv|AudioEndpointBuilder", "Windows Audio: manages sound devices and playback.");
            S("Themes", "Themes: applies the Windows look.");
            S("ShellHWDetection", "Shell Hardware Detection: AutoPlay for USB drives, discs and cameras.");
            S("ProfSvc", "User Profile Service: loads your user profile when you sign in.");
            S("UserManager", "User Manager: what Windows needs to run more than one user.");
            S("gpsvc", "Group Policy Client: applies policy settings (on work PCs, from your organisation's servers).");
            S("SENS|SystemEventsBroker|BrokerInfrastructure|TimeBrokerSvc", "System event and background-task brokers: tell apps about network, power and time events.");
            S("EventSystem", "COM+ Event System: delivers system events to programs.");
            S("Netman", "Network Connections: manages the Network Connections folder.");
            S("NcbService", "Network Connection Broker: lets Store apps receive notifications from the internet.");
            S("Wcmsvc", "Windows Connection Manager: connects and disconnects networks automatically depending on what's available.");
            S("WlanSvc", "WLAN AutoConfig: manages Wi-Fi connections.");
            S("dot3svc", "Wired AutoConfig: 802.1X sign-in on wired networks.");
            S("WwanSvc", "WWAN AutoConfig: mobile broadband (SIM / LTE / 5G).");
            S("icssvc", "Mobile Hotspot: shares this PC's internet with other devices.");
            S("WFDSConMgrSvc", "Wi-Fi Direct: connects directly to wireless displays and printers.");
            S("lmhosts", "TCP/IP NetBIOS Helper: supports old-style NetBIOS name lookups for file sharing.");
            S("nsi", "Network Store Interface: keeps network adapter information up to date for other services.");
            S("IKEEXT", "IKE and AuthIP IPsec Keying Modules: sets up IPsec / VPN encryption keys (UDP 500/4500).");
            S("PolicyAgent", "IPsec Policy Agent: applies IPsec security rules.");
            S("RasMan", "Remote Access Connection Manager: manages VPN and dial-up connections.");
            S("SstpSvc", "Secure Socket Tunneling Protocol: supports SSTP VPN connections.");
            S("KeyIso", "CNG Key Isolation: keeps private keys safe in a separate process.");
            S("SamSs", "Security Accounts Manager: stores the PC's local user accounts.");
            S("VaultSvc", "Credential Manager: stores saved passwords for websites, networks and apps.");
            S("Netlogon", "Netlogon: signs in to a Windows domain (work networks).");
            S("NgcSvc|NgcCtnrSvc", "Windows Hello: PIN, face and fingerprint sign-in keys.");
            S("WbioSrvc", "Windows Biometric Service: fingerprint and face sign-in.");
            S("Appinfo", "Application Information: shows the UAC prompt when a program asks for administrator rights.");
            S("camsvc", "Capability Access Manager: controls which apps may use the camera, microphone and location.");
            S("seclogon", "Secondary Logon: 'Run as a different user'.");
            S("WerSvc", "Windows Error Reporting: sends crash reports to Microsoft, depending on your privacy settings.");
            S("InventorySvc", "Inventory and Compatibility Appraisal: checks apps and hardware for Windows upgrades and sends compatibility data to Microsoft.");
            S("LxssManager|WSLService", "Windows Subsystem for Linux: runs your Linux distributions.");
            S("P9RdrService", "Lets Windows open files inside WSL Linux distributions.");
            S("vmcompute", "Hyper-V Host Compute Service: runs containers and WSL 2 virtual machines.");
            S("hns", "Host Network Service: the virtual network for WSL, Docker and Hyper-V.");
            S("SharedAccess", "Internet Connection Sharing: shares this PC's internet; WSL and Hyper-V networking use it too.");
            S("cbdhsvc", "Clipboard: clipboard history, and syncing the clipboard across your devices.");
            S("DusmSvc", "Data Usage: counts how much data each app uses and applies metered-connection limits.");
            S("lfsvc", "Geolocation: tells apps where you are (from Wi-Fi networks and Microsoft's location service).");
            S("MapsBroker", "Downloaded Maps Manager: downloads offline maps.");
            S("XblAuthManager", "Xbox Live Auth Manager: signs in to Xbox Live.");
            S("XblGameSave", "Xbox Live Game Save: syncs game saves.");
            S("XboxNetApiSvc", "Xbox Live Networking: checks network quality for online games.");
            S("XboxGipSvc", "Xbox Accessory Management: Xbox controllers and accessories.");
            S("BcastDVRUserService|CaptureService", "Game recording and screen capture.");
            S("bthserv|BthAvctpSvc|BTAGService", "Bluetooth: connects Bluetooth devices and audio.");
            S("Bonjour Service", "Bonjour (Apple): finds printers and devices on your network (mDNS, UDP 5353).");
            S("TrkWks", "Distributed Link Tracking Client: keeps shortcuts working when files move, even across network shares.");
            S("PcaSvc", "Program Compatibility Assistant: warns about known compatibility problems.");
            S("PlugPlay|DeviceInstall|DsmSvc", "Plug and Play and device setup: detects hardware and may download its drivers and apps.");
            S("Power", "Power: manages power plans and sleep.");
            S("LSM", "Local Session Manager: manages who is signed in.");
            S("StateRepository|CoreMessagingRegistrar|TextInputManagementService|DispBrokerDesktopSvc|UdkUserSvc", "Part of the Windows desktop and app platform.");
            S("AarSvc", "Agent Activation Runtime: lets voice assistants listen for their wake word.");
            S("NPSMSvc", "Now Playing Session Manager: the media controls on the taskbar and lock screen.");
            S("edgeupdate|edgeupdatem", "Microsoft Edge Update: keeps Edge up to date.");
            S("MicrosoftEdgeElevationService", "Microsoft Edge Elevation Service: lets Edge do tasks that need administrator rights.");
            S("gupdate|gupdatem", "Google Update: keeps Chrome and other Google software up to date.");
            S("MozillaMaintenance", "Mozilla Maintenance Service: updates Firefox in the background.");
            S("Steam Client Service", "Steam Client Service: installs and updates Steam games with administrator rights.");
            S("NVDisplay.ContainerLocalSystem", "NVIDIA Display Container: supports the NVIDIA Control Panel and display driver.");
            S("NvContainerLocalSystem", "NVIDIA LocalSystem Container: NVIDIA app / GeForce Experience services (updates, overlay, telemetry).");
            S("RtkAudioUniversalService", "Realtek audio driver helper.");
            S("WebClient", "WebClient: lets Windows open WebDAV folders on web servers.");
            S("Tailscale", "Tailscale: the VPN network between your devices.");
            S("com.docker.service", "Docker Desktop service.");
            S("ssh-agent", "OpenSSH Authentication Agent: keeps your SSH keys unlocked for ssh and git.");
            S("sshd", "OpenSSH Server: lets others log in to this PC over SSH (port 22).");
            S("MSDTC", "Distributed Transaction Coordinator: coordinates database transactions.");
            S("IntuneManagementExtension", "Microsoft Intune Management Extension: installs apps and runs scripts from your organisation.");
            S("stisvc", "Windows Image Acquisition: scanners and cameras.");
            S("FontCache", "Windows Font Cache: makes fonts load faster.");
            S("TrustedInstaller|msiserver", "Installs Windows updates, components and programs.");
            S("AdobeARMservice", "Adobe Acrobat Update Service: keeps Acrobat and Reader up to date.");
            S("VSSERV", "Bitdefender Virus Shield: real-time scanning.");
            S("TapiSrv", "Telephony: dial-up and phone-system support.");
            S("Wcncsvc", "Windows Connect Now: sets up Wi-Fi devices with WPS.");
        }

        // ---- ports ---------------------------------------------------------------------------

        static void Ports()
        {
            P(20, "FTP data", "file transfer (unencrypted)");
            P(21, "FTP", "file transfer (unencrypted)");
            P(22, "SSH", "secure remote login and Git over SSH");
            P(23, "Telnet", "old, unencrypted remote login");
            P(25, "SMTP", "mail between mail servers");
            P(53, "DNS", "looking up website names");
            P(67, "DHCP", "getting an IP address");
            P(68, "DHCP", "getting an IP address");
            P(69, "TFTP", "simple file transfer (network boot, device firmware)");
            P(80, "HTTP", "unencrypted web traffic");
            P(88, "Kerberos", "Windows domain sign-in");
            P(110, "POP3", "fetching mail (unencrypted)");
            P(123, "NTP", "setting the clock");
            P(135, "RPC", "Windows remote procedure calls");
            P(137, "NetBIOS", "old-style Windows name lookups");
            P(138, "NetBIOS", "old-style Windows network browsing");
            P(139, "NetBIOS", "old-style Windows file sharing");
            P(143, "IMAP", "mail (unencrypted)");
            P(161, "SNMP", "device monitoring");
            P(162, "SNMP traps", "device alerts");
            P(389, "LDAP", "directory lookups (Active Directory)");
            P(443, "HTTPS", "encrypted web traffic");
            P(445, "SMB", "Windows file and printer sharing");
            P(465, "SMTPS", "sending mail (encrypted)");
            P(500, "IKE", "setting up VPN / IPsec encryption");
            P(502, "Modbus", "industrial and IoT device control");
            P(514, "Syslog", "device logs");
            P(515, "LPD", "printing");
            P(548, "AFP", "Apple file sharing");
            P(554, "RTSP", "video streams (often IP cameras)");
            P(587, "SMTP", "sending mail");
            P(631, "IPP", "printing");
            P(636, "LDAPS", "directory lookups (encrypted)");
            P(853, "DNS over TLS", "encrypted name lookups");
            P(993, "IMAPS", "mail (encrypted)");
            P(995, "POP3S", "fetching mail (encrypted)");
            P(1080, "SOCKS", "proxy");
            P(1194, "OpenVPN", "VPN");
            P(1433, "SQL Server", "Microsoft SQL Server database");
            P(1434, "SQL Browser", "finding SQL Server databases");
            P(1701, "L2TP", "VPN");
            P(1723, "PPTP", "old VPN");
            P(1883, "MQTT", "IoT messaging (unencrypted)");
            P(1900, "SSDP", "finding UPnP devices (TVs, media servers, routers)");
            P(1935, "RTMP", "live video streaming");
            P(2049, "NFS", "network file sharing");
            P(2869, "UPnP", "UPnP device control");
            P(3000, "dev server", "a local development server");
            P(3074, "Xbox Live", "Xbox online gaming");
            P(3306, "MySQL", "MySQL database");
            P(3389, "RDP", "Remote Desktop");
            for (int p = 3478; p <= 3481; p++) P(p, "STUN/TURN", "voice and video calls (Teams, Zoom, WebRTC)");
            P(3702, "WS-Discovery", "finding printers and devices");
            P(3910, "Printer request", "talking to a network printer");
            P(3911, "Printer status", "a network printer's status");
            P(5040, "Connected Devices", "Windows Connected Devices Platform (Phone Link, Nearby Sharing)");
            P(5050, "Connected Devices", "Windows Connected Devices Platform (Phone Link, Nearby Sharing)");
            P(4070, "Spotify", "Spotify Connect");
            P(4500, "IPsec NAT-T", "VPN");
            P(5000, "UPnP / dev", "UPnP or a development server");
            P(5037, "ADB", "Android debugging");
            P(5060, "SIP", "internet phone calls");
            P(5061, "SIP-TLS", "internet phone calls (encrypted)");
            P(5173, "Vite", "web development server");
            P(5222, "XMPP", "chat");
            P(5228, "Google push", "Google / Android push notifications");
            P(5353, "mDNS", "finding devices on the local network (Bonjour, Chromecast, printers)");
            P(5355, "LLMNR", "Windows name lookups on the local network");
            P(5357, "WSD", "Web Services for Devices (network discovery)");
            P(5358, "WSD", "Web Services for Devices (secure)");
            P(5432, "PostgreSQL", "PostgreSQL database");
            P(5683, "CoAP", "IoT device messaging");
            P(5900, "VNC", "remote desktop (VNC)");
            P(5938, "TeamViewer", "remote control");
            P(5985, "WinRM", "remote PowerShell (HTTP)");
            P(5986, "WinRM", "remote PowerShell (HTTPS)");
            P(6379, "Redis", "Redis database");
            for (int p = 6881; p <= 6889; p++) P(p, "BitTorrent", "file sharing with other people");
            P(7680, "Delivery Optimization", "sharing Windows updates with other PCs");
            P(8000, "HTTP alt", "web or development server");
            P(8008, "HTTP alt", "web (often Chromecast)");
            P(8009, "Cast", "Chromecast control");
            P(8080, "HTTP alt", "web servers and proxies");
            P(8443, "HTTPS alt", "encrypted web on another port");
            P(8883, "MQTT over TLS", "IoT messaging (encrypted)");
            P(9100, "JetDirect", "raw printing");
            P(9222, "DevTools", "browser remote debugging");
            P(11434, "Ollama", "local AI models");
            for (int p = 27015; p <= 27050; p++) P(p, "Steam", "Steam games and downloads");
            P(27017, "Steam / MongoDB", "Steam games, or a MongoDB database");
            P(41641, "Tailscale", "WireGuard VPN between your devices");
            P(44818, "EtherNet/IP", "industrial devices");
            P(47808, "BACnet", "building automation");
            P(51820, "WireGuard", "VPN");
        }

        // ---- who owns what -------------------------------------------------------------------

        static void Owners()
        {
            O("google.com|googleapis.com|gstatic.com|googleusercontent.com|1e100.net|gvt1.com|gvt2.com|ggpht.com|google|withgoogle.com|gmail.com|android.com|pki.goog|googledomains.com|goog", "Google");
            O("youtube.com|ytimg.com|googlevideo.com|youtu.be", "Google (YouTube)");
            O("doubleclick.net|googlesyndication.com|googleadservices.com|googletagmanager.com|googletagservices.com|google-analytics.com|app-measurement.com", "Google (ads / analytics)");
            O("firebaseio.com|firebase.com|firebaseapp.com|crashlytics.com", "Google (Firebase)");
            O("microsoft.com|windows.com|windows.net|windowsupdate.com|live.com|live.net|msn.com|bing.com|bing.net|office.com|office.net|office365.com|outlook.com|microsoftonline.com|sharepoint.com|onedrive.com|1drv.com|1drv.ms|skype.com|msedge.net|azureedge.net|azurefd.net|azure.com|azure.net|trafficmanager.net|cloudapp.net|msftconnecttest.com|msftncsi.com|xboxlive.com|xbox.com|visualstudio.com|vsassets.io|gfx.ms|s-microsoft.com|aka.ms|msauth.net|msftauth.net|microsoftonline-p.com|windowsazure.com|msecnd.net|teams.microsoft.com|microsoftapp.net|svc.ms|wns.windows.com|linkedin.com|licdn.com|githubcopilot.com", "Microsoft");
            O("data.microsoft.com|vortex.data.microsoft.com|telemetry.microsoft.com", "Microsoft (diagnostic data)");
            O("github.com|githubusercontent.com|githubassets.com|github.io|ghcr.io|githubapp.com", "GitHub");
            O("anthropic.com|claude.ai|claude.com|claudeusercontent.com", "Anthropic");
            O("openai.com|chatgpt.com|oaiusercontent.com|oaistatic.com", "OpenAI");
            O("amazonaws.com|awsstatic.com|amazonwebservices.com", "Amazon Web Services (hosts many companies)");
            O("bc.googleusercontent.com", "Google Cloud (hosts many companies)");
            O("threatlocker.com", "ThreatLocker");
            O("cloudfront.net", "Amazon CloudFront (CDN)");
            O("amazon.com|amazon.co.uk|amazon.de|a2z.com|media-amazon.com|ssl-images-amazon.com|amazontrust.com|amazonvideo.com", "Amazon");
            O("akamai.net|akamaiedge.net|akamaitechnologies.com|akamaihd.net|akamaized.net|edgekey.net|edgesuite.net|akadns.net|akamai.com|akamaitech.net|linode.com|linodeusercontent.com", "Akamai (CDN)");
            O("cloudflare.com|cloudflare.net|cloudflare-dns.com|one.one.one.one|cloudflareinsights.com|workers.dev|pages.dev", "Cloudflare");
            O("fastly.net|fastlylb.net|fastly.com|fastly-edge.com", "Fastly (CDN)");
            O("facebook.com|fbcdn.net|facebook.net|instagram.com|cdninstagram.com|whatsapp.net|whatsapp.com|fb.com|meta.com|fbsbx.com|messenger.com", "Meta");
            O("apple.com|icloud.com|mzstatic.com|apple-dns.net|aaplimg.com|cdn-apple.com|icloud-content.com|me.com", "Apple");
            O("steampowered.com|steamcommunity.com|steamcontent.com|steamserver.net|steamstatic.com|valvesoftware.com|steam-chat.com", "Valve (Steam)");
            O("epicgames.com|unrealengine.com|epicgames.dev|fab.com|ol.epicgames.com", "Epic Games");
            O("discord.com|discord.gg|discordapp.com|discordapp.net|discord.media", "Discord");
            O("spotify.com|scdn.co|spotifycdn.com|spotify.net", "Spotify");
            O("zoom.us|zoom.com|zoomgov.com", "Zoom");
            O("slack.com|slack-edge.com|slack-msgs.com", "Slack");
            O("dropbox.com|dropboxapi.com|dropboxstatic.com", "Dropbox");
            O("nvidia.com|nvidiagrid.net|geforce.com|nvidia.cn", "NVIDIA");
            O("amd.com", "AMD");
            O("intel.com", "Intel");
            O("bitdefender.com|bitdefender.net", "Bitdefender");
            O("adobe.com|adobe.io|adobelogin.com|typekit.net|adobess.com|adobedtm.com", "Adobe");
            O("mozilla.org|mozilla.com|mozilla.net|firefox.com|mozaws.net", "Mozilla");
            O("pypi.org|pythonhosted.org|python.org", "Python Software Foundation (PyPI)");
            O("npmjs.org|npmjs.com", "npm (GitHub)");
            O("docker.com|docker.io", "Docker");
            O("jetbrains.com", "JetBrains");
            O("ubuntu.com|canonical.com|snapcraft.io", "Canonical (Ubuntu)");
            O("twitch.tv|ttvnw.net|jtvnw.net", "Twitch");
            O("netflix.com|nflxvideo.net|nflxso.net|nflxext.com", "Netflix");
            O("reddit.com|redd.it|redditstatic.com|redditmedia.com", "Reddit");
            O("twitter.com|x.com|twimg.com", "X (Twitter)");
            O("tiktok.com|tiktokcdn.com|tiktokv.com|byteoversea.com", "TikTok");
            O("telegram.org|t.me", "Telegram");
            O("signal.org", "Signal");
            O("tailscale.com|tailscale.io", "Tailscale");
            O("lencr.org|letsencrypt.org", "Let's Encrypt (certificate checks)");
            O("digicert.com", "DigiCert (certificate checks)");
            O("sectigo.com|usertrust.com|comodoca.com", "Sectigo (certificate checks)");
            O("globalsign.com|globalsign.net", "GlobalSign (certificate checks)");
            O("unity3d.com|unity.com", "Unity");
            O("logi.com|logitech.com|logitechg.com", "Logitech");
            O("razer.com|razerzone.com", "Razer");
            O("corsair.com", "Corsair");
            O("riotgames.com|riotcdn.net", "Riot Games");
            O("ea.com|origin.com", "Electronic Arts");
            O("blizzard.com|battle.net", "Blizzard");
            O("ubi.com|ubisoft.com", "Ubisoft");
            O("sentry.io", "Sentry (crash reporting)");
            O("datadoghq.com", "Datadog (monitoring)");
            O("segment.io|segment.com", "Segment (analytics)");
            O("mixpanel.com", "Mixpanel (analytics)");
            O("amplitude.com", "Amplitude (analytics)");
            O("statsig.com|statsigapi.net|featuregates.org", "Statsig (feature flags / analytics)");
            O("teamviewer.com", "TeamViewer");
            O("anydesk.com", "AnyDesk");
            O("digitaloceanspaces.com|digitalocean.com", "DigitalOcean (hosting)");
            O("your-server.de|hetzner.com|hetzner.de", "Hetzner (hosting)");
            O("ovh.net|ovh.com", "OVH (hosting)");
            O("oraclecloud.com|oracle.com", "Oracle");

            knownIPs["1.1.1.1"] = knownIPs["1.0.0.1"] = knownIPs["2606:4700:4700::1111"] = knownIPs["2606:4700:4700::1001"] = "Cloudflare DNS";
            knownIPs["8.8.8.8"] = knownIPs["8.8.4.4"] = knownIPs["2001:4860:4860::8888"] = knownIPs["2001:4860:4860::8844"] = "Google Public DNS";
            knownIPs["9.9.9.9"] = knownIPs["149.112.112.112"] = knownIPs["2620:fe::fe"] = "Quad9 DNS";
            knownIPs["208.67.222.222"] = knownIPs["208.67.220.220"] = "Cisco OpenDNS";

            R("173.245.48.0/20|103.21.244.0/22|103.22.200.0/22|103.31.4.0/22|141.101.64.0/18|108.162.192.0/18|190.93.240.0/20|188.114.96.0/20|197.234.240.0/22|198.41.128.0/17|162.158.0.0/15|104.16.0.0/13|104.24.0.0/14|172.64.0.0/13|131.0.72.0/22|2400:cb00::/32|2606:4700::/32|2803:f800::/32|2405:b500::/32|2405:8100::/32|2a06:98c0::/29|2c0f:f248::/32", "Cloudflare (serves many websites)");
            R("142.250.0.0/15|172.217.0.0/16|172.253.0.0/16|216.58.192.0/19|74.125.0.0/16|173.194.0.0/16|209.85.128.0/17|64.233.160.0/19|66.102.0.0/20|108.177.0.0/17|2404:6800::/32|2607:f8b0::/32|2800:3f0::/32|2a00:1450::/32|2c0f:fb50::/32|2001:4860::/32", "Google");
            R("2600:1900::/28|34.64.0.0/10|35.184.0.0/13", "Google Cloud (hosts many companies)");
            R("13.107.0.0/16|204.79.197.0/24|40.64.0.0/10|52.96.0.0/12|2620:1ec::/36|2603:1000::/24", "Microsoft");
            R("20.0.0.0/8", "Microsoft Azure (hosts Microsoft and other companies)");
            R("140.82.112.0/20|185.199.108.0/22|192.30.252.0/22|143.55.64.0/20", "GitHub");
            R("23.0.0.0/12|23.32.0.0/11|23.192.0.0/11|2.16.0.0/13|184.24.0.0/13|104.64.0.0/10|2600:1400::/24", "Akamai (CDN)");
            R("3.0.0.0/9|54.0.0.0/8|18.128.0.0/9|2600:1f00::/24", "Amazon Web Services (hosts many companies)");
            R("13.32.0.0/15|13.224.0.0/14|99.84.0.0/16|2600:9000::/28", "Amazon CloudFront (CDN)");
            R("151.101.0.0/16|199.232.0.0/16|2a04:4e40::/32", "Fastly (CDN)");
            R("157.240.0.0/16|31.13.64.0/18|2a03:2880::/32", "Meta");
            R("17.0.0.0/8", "Apple");
            R("160.79.104.0/24|2607:6bc0::/48", "Anthropic");
            R("155.133.224.0/19|162.254.192.0/21|208.64.200.0/22", "Valve (Steam)");
        }

        // ---- lookups ---------------------------------------------------------------------------

        public static App AppFor(string exe)
        {
            if (exe == null) return null;
            App a;
            if (apps.TryGetValue(exe, out a)) return a;
            foreach (var p in prefixes)
                if (exe.StartsWith(p.Key, StringComparison.OrdinalIgnoreCase)) return p.Value;
            return null;
        }

        public static string ServicePlain(string name)
        {
            if (name == null) return null;
            string s;
            if (services.TryGetValue(name, out s)) return s;
            string bare = userServiceSuffix.Replace(name, "");
            return bare != name && services.TryGetValue(bare, out s) ? s : null;
        }

        public static string TitleFor(Group g)
        {
            if (g.Special == "idle") return "Closed connections";
            if (g.Special == "system") return "Windows kernel (System)";
            if (g.Services.Count > 0 && Collector.IsServiceHost(g.Exe))
            {
                string first = g.Services[0].DisplayName ?? g.Services[0].Name;
                return g.Services.Count > 1 ? first + " + " + (g.Services.Count - 1) + " more" : first;
            }
            App a = AppFor(g.Exe);
            if (a != null) return a.Name;
            if (g.Meta != null)
            {
                if (g.Meta.Description != null && g.Meta.Description.Length > 2) return g.Meta.Description;
                if (g.Meta.Product != null && g.Meta.Product.Length > 2) return g.Meta.Product;
            }
            return Path.GetFileNameWithoutExtension(g.Exe);
        }

        /// <summary>What the program is for, in plain words; null when only the file's own text is known.</summary>
        public static string What(Group g)
        {
            if (g.Special == "idle")
                return "Connections that have already ended. Windows keeps them for up to two minutes (the TIME_WAIT state) but no longer records which program made them. If Service Watch saw them while they were open, they are listed under that program's 'Earlier' section instead.";
            if (g.Services.Count > 0 && Collector.IsServiceHost(g.Exe)) return null;
            App a = AppFor(g.Exe);
            return a == null ? null : a.What;
        }

        /// <summary>A short description for tooltips and the list.</summary>
        public static string Tip(Group g)
        {
            string text = null;
            if (g.Services.Count > 0 && Collector.IsServiceHost(g.Exe))
                text = ServicePlain(g.Services[0].Name) ?? g.Services[0].Description;
            if (text == null) text = What(g);
            if (text == null && g.Meta != null && g.Meta.Description != null)
                text = g.Meta.Description + (g.Company != null ? " (" + g.Company + ")" : "");
            return Fmt.Clip(text ?? g.Exe, 220);
        }

        public static string Fallback(Group g)
        {
            if (g.Meta != null && (g.Meta.Description != null || g.Meta.Company != null))
            {
                string what = g.Meta.Description != null ? "“" + g.Meta.Description + "”" : "a program";
                string who = g.Meta.Company != null ? " from " + g.Meta.Company : "";
                string product = g.Meta.Product != null && g.Meta.Product != g.Meta.Description ? ", part of " + g.Meta.Product : "";
                return "Windows reports this as " + what + who + product + ". Service Watch has no plain-language note for it yet; the signature above confirms who made it.";
            }
            if (g.Path == null) return "Windows doesn't say which file this process runs. That's normal for protected system processes; restarting Service Watch as administrator usually shows it.";
            return "The file carries no description or publisher name. Well-known software almost always has both, so check the signature and the folder it runs from.";
        }

        public static bool ShowsCommandLine(string exe)
        {
            return exe != null && hosts.Contains(exe);
        }

        public static bool InTempOrDownloads(string path)
        {
            if (path == null) return false;
            string p = path.ToLowerInvariant();
            return p.Contains("\\appdata\\local\\temp\\") || p.Contains("\\windows\\temp\\") || p.Contains("\\downloads\\");
        }

        /// <summary>"CDPUserSvc" for the per-user instance "CDPUserSvc_4a3b2".</summary>
        public static string TemplateName(string service)
        {
            return service == null ? null : userServiceSuffix.Replace(service, "");
        }

        static readonly Dictionary<string, string> risks = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        static void Risk(string exes, string why)
        {
            foreach (string exe in exes.Split('|')) risks[exe] = why;
        }

        /// <summary>Why a program is a known risk by its very nature, or null.</summary>
        public static string RiskOf(string exe)
        {
            if (exe == null) return null;
            string why;
            return risks.TryGetValue(exe, out why) ? why : null;
        }

        static void Risks()
        {
            Risk("anydesk.exe|teamviewer.exe|teamviewer_service.exe|tv_w32.exe|tv_x64.exe|rustdesk.exe|screenconnect.clientservice.exe|" +
                 "screenconnect.windowsclient.exe|ultraviewer_desktop.exe|ultraviewer_service.exe|supremo.exe|supremoservice.exe|aa_v3.exe|" +
                 "ammyy_admin.exe|rserver3.exe|winvnc.exe|tvnserver.exe|vncserver.exe|meshagent.exe|dwagsvc.exe|dwagent.exe|srservice.exe|" +
                 "lmiguardiansvc.exe|logmein.exe|remoting_host.exe|ateraagent.exe|ninjarmmagent.exe|parsecd.exe",
                 "Remote-control software: anyone with its ID and password can see and control this PC, and scammers often ask people to install it. Fine if you installed it on purpose and use it; if not, uninstall it.");
            Risk("xmrig.exe|xmrig-notls.exe|nheqminer.exe|nicehashminer.exe|excavator.exe|t-rex.exe|phoenixminer.exe|lolminer.exe|nbminer.exe|" +
                 "teamredminer.exe|ccminer.exe|cgminer.exe|bfgminer.exe|cpuminer.exe|minerd.exe|ethminer.exe|srbminer-multi.exe|nanominer.exe|" +
                 "rigel.exe|bzminer.exe",
                 "Cryptocurrency miner: uses this PC's processor or graphics card to earn money for whoever set it up. Malware often installs these secretly.");
            Risk("mimikatz.exe", "Password-stealing tool (Mimikatz): reads sign-in secrets from memory. Almost always an attack, unless you are a security tester.");
            Risk("lazagne.exe", "Password-harvesting tool (LaZagne): collects passwords saved on this PC.");
            Risk("psexesvc.exe", "PsExec service: someone ran programs on this PC remotely with PsExec. Normal only if an administrator did it on purpose.");
            Risk("nc.exe|nc64.exe|ncat.exe|netcat.exe", "Netcat: a raw network tool attackers use to open backdoors.");
            Risk("ngrok.exe|frpc.exe|chisel.exe", "Tunnel tool: makes a program on this PC reachable from the internet, past your router and firewall.");
            Risk("utorrent.exe|bittorrent.exe", "Flagged as a potentially unwanted app by Microsoft Defender and other antivirus (bundled offers and adware).");
        }

        public static string StartText(string mode)
        {
            if (mode == null) return null;
            switch (mode.ToLowerInvariant())
            {
                case "auto": return "starts automatically with Windows";
                case "manual": return "starts when something needs it";
                case "disabled": return "disabled";
                case "boot": case "system": return "starts with Windows (driver)";
                default: return "starts: " + mode;
            }
        }

        public static string AccountText(string account)
        {
            if (account == null) return null;
            switch (account.ToLowerInvariant())
            {
                case "localsystem": return "runs as Local System (full control of the PC)";
                case "nt authority\\localservice": return "runs as Local Service (limited rights)";
                case "nt authority\\networkservice": return "runs as Network Service (limited rights)";
                default: return "runs as " + account;
            }
        }

        public static bool HasPort(int port) { return ports.ContainsKey(port); }

        /// <summary>"HTTPS (443)", or "port 51234" when the port has no well-known use.</summary>
        public static string PortName(int port, bool tcp)
        {
            if (!tcp && port == 443) return "QUIC (443)";
            string[] p;
            return ports.TryGetValue(port, out p) ? p[0] + " (" + port + ")" : "port " + port;
        }

        /// <summary>"HTTPS - encrypted web traffic", or null.</summary>
        public static string PortLong(int port, bool tcp)
        {
            if (!tcp && port == 443) return "QUIC: HTTP/3 encrypted web traffic";
            string[] p;
            if (!ports.TryGetValue(port, out p)) return null;
            return p[1].IndexOf(p[0], StringComparison.OrdinalIgnoreCase) >= 0 ? p[1] : p[0] + ": " + p[1];
        }

        public static string OrgFor(string host)
        {
            if (string.IsNullOrEmpty(host)) return null;
            string best = null;
            int bestLength = 0;
            foreach (var kv in orgs)
            {
                if (kv.Key.Length <= bestLength) continue;
                if (host.Equals(kv.Key, StringComparison.OrdinalIgnoreCase) || host.EndsWith("." + kv.Key, StringComparison.OrdinalIgnoreCase))
                {
                    best = kv.Value;
                    bestLength = kv.Key.Length;
                }
            }
            return best;
        }

        public static string OrgForIP(IPAddress ip)
        {
            string known;
            if (knownIPs.TryGetValue(Where.Key(ip), out known)) return known;
            byte[] b = ip.GetAddressBytes();
            Range best = null;
            foreach (var r in ranges)
            {
                if (r.Bytes.Length != b.Length || (best != null && r.Bits <= best.Bits)) continue;
                if (Matches(b, r.Bytes, r.Bits)) best = r;
            }
            return best == null ? null : best.Org;
        }

        static bool Matches(byte[] address, byte[] network, int bits)
        {
            int whole = bits / 8, rest = bits % 8;
            for (int i = 0; i < whole; i++) if (address[i] != network[i]) return false;
            if (rest == 0) return true;
            int mask = 0xFF << (8 - rest) & 0xFF;
            return (address[whole] & mask) == (network[whole] & mask);
        }

        /// <summary>"youtube.com" for "rr3---sn-abc.googlevideo.com"-style names: the part people recognise.</summary>
        public static string ShortDomain(string host)
        {
            string[] parts = host.Split('.');
            if (parts.Length <= 2) return host;
            string last = parts[parts.Length - 1], second = parts[parts.Length - 2];
            bool countrySecond = last.Length == 2 && (second == "co" || second == "com" || second == "net" || second == "org"
                || second == "ac" || second == "gov" || second == "edu" || second == "ne" || second == "or");
            int take = countrySecond ? 3 : 2;
            return string.Join(".", parts, parts.Length - take, take);
        }

        /// <summary>"Akamai" for "Akamai (CDN)".</summary>
        public static string ShortOrg(string org)
        {
            int paren = org.IndexOf(" (", StringComparison.Ordinal);
            return paren > 0 ? org.Substring(0, paren) : org;
        }
    }
}
