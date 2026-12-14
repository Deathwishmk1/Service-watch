// Service Watch - rates each program: known safe (green), unknown (grey) or known risk (red).
//
// Green is never given for a name alone: a program is "known safe" only when Windows confirms a valid
// digital signature from Microsoft or a well-known publisher (and, for svchost.exe, when every service
// DLL it runs passes the same test). Otherwise malware called chrome.exe would look safe.
// Red means a concrete warning sign: a broken or revoked signature, a fake Windows file, a program that
// is risky by nature (remote control, crypto mining, attack tools), or an unsigned program running
// from a temporary or downloads folder.
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Xml;

namespace ServiceWatch
{
    internal enum Rating { Unknown, Safe, Risk }

    internal sealed class Verdict
    {
        public Rating Rating;
        public string Headline;                       // e.g. "Part of Windows"
        public readonly List<string> Notes = new List<string>();
    }

    internal static class Safety
    {
        static readonly string WindowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
        static readonly bool admin = Program.IsAdmin();

        static readonly HashSet<string> kernel = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "System", "Registry", "Memory Compression", "Secure System", "vmmem", "vmmemWSL"
        };

        /// <summary>Certificate names (their start) of publishers whose signed programs count as known safe.</summary>
        static readonly string[] publishers =
        {
            "microsoft", "google", "mozilla", "apple", "valve", "epic games", "bitdefender", "anydesk", "teamviewer",
            "discord", "anthropic", "openai", "adobe", "nvidia", "intel", "advanced micro devices", "amd", "realtek",
            "logitech", "corsair", "razer", "spotify", "zoom video", "zoom communications", "slack", "dropbox", "github",
            "docker", "oracle", "jetbrains", "python software foundation", "openjs foundation", "node.js foundation",
            "johannes schindelin", "videolan", "brave software", "opera", "vivaldi", "signal messenger", "telegram",
            "whatsapp", "meta platforms", "electronic arts", "blizzard", "riot games", "ubisoft", "gog", "cd projekt",
            "threatlocker", "malwarebytes", "avast", "avg", "kaspersky", "eset", "gen digital", "norton", "mcafee",
            "sophos", "crowdstrike", "sentinel labs", "acer", "dell", "hp inc", "hewlett", "lenovo", "asustek",
            "samsung", "sony", "canon", "seiko epson", "brother", "western digital", "seagate", "broadcom", "qualcomm",
            "mediatek", "synaptics", "elan microelectronics", "dolby", "waves", "wacom", "tailscale", "wireguard",
            "mullvad", "proton", "nordvpn", "expressvpn", "agilebits", "1password", "bitwarden", "notion labs", "figma",
            "postman", "astral software", "anaconda", "cisco", "citrix", "vmware", "autodesk", "unity technologies",
            "the qt company", "notepad++", "voidtools", "obs project", "rivet networks", "s.c. bitdefender"
        };

        public static bool InWindows(string path)
        {
            return path != null && path.StartsWith(WindowsDir, StringComparison.OrdinalIgnoreCase);
        }

        static bool IsMicrosoft(string signer)
        {
            return signer != null && signer.StartsWith("Microsoft ", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>True when the certificate's name starts with a listed publisher (as a whole word).</summary>
        static bool KnownPublisher(string signer)
        {
            if (signer == null) return false;
            string s = signer.Trim().ToLowerInvariant();
            foreach (string p in publishers)
            {
                if (!s.StartsWith(p, StringComparison.Ordinal)) continue;
                if (s.Length == p.Length || !char.IsLetterOrDigit(s[p.Length])) return true;
            }
            return false;
        }

        static bool Trusted(string status, string signer)
        {
            return status == "Valid" && (IsMicrosoft(signer) || KnownPublisher(signer));
        }

        public static Verdict Rate(Group g)
        {
            var v = new Verdict();
            if (g.Special == "idle")
            {
                v.Headline = "Not a program";
                v.Notes.Add("These connections already ended, and Windows no longer records which program made them.");
                return v;
            }
            if (g.Special == "system" || (g.Path == null && kernel.Contains(g.Exe)))
            {
                v.Rating = Rating.Safe;
                v.Headline = "Part of Windows";
                v.Notes.Add("A part of the Windows kernel itself; it has no program file that could be swapped.");
                return v;
            }

            string status = null, signer = null;
            bool checkedFile = g.Path != null && Lookups.SignatureOf(g.Path, out status, out signer);

            // ---- known risks
            var risks = new List<string>();
            string headline = null;
            if (checkedFile && status == "HashMismatch")
            {
                headline = "Broken signature";
                risks.Add("The file was changed after it was signed. That happens when malware patches a program.");
            }
            if (checkedFile && status == "Revoked")
            {
                headline = headline ?? "Revoked certificate";
                risks.Add("It is signed with a certificate its issuer withdrew, usually because it was stolen or misused.");
            }
            if (g.Path != null && Knowledge.SystemExes.Contains(g.Exe) && !InWindows(g.Path))
            {
                headline = headline ?? "Pretends to be a Windows file";
                risks.Add(g.Exe + " is a Windows system file, but this copy runs from outside the Windows folder. Malware hides this way.");
            }
            string nature = Knowledge.RiskOf(g.Exe);
            if (nature != null)
            {
                headline = headline ?? nature.Substring(0, nature.IndexOf(':') > 0 ? nature.IndexOf(':') : nature.Length);
                risks.Add(nature);
            }
            if (checkedFile && status == "NotSigned" && Knowledge.InTempOrDownloads(g.Path))
            {
                headline = headline ?? "Unsigned program in a temporary folder";
                risks.Add("It isn't signed and runs from a temporary or downloads folder, a common pattern for malware droppers.");
            }
            foreach (var s in g.Services.Where(x => x.Dll != null))
            {
                string ds, dsigner;
                if (Lookups.SignatureOf(s.Dll, out ds, out dsigner) && (ds == "HashMismatch" || ds == "Revoked"))
                {
                    headline = headline ?? "Tampered service DLL";
                    risks.Add("The service " + (s.DisplayName ?? s.Name) + " runs code from " + s.Dll + ", whose signature is broken or revoked.");
                }
            }
            if (risks.Count > 0)
            {
                v.Rating = Rating.Risk;
                v.Headline = headline;
                v.Notes.AddRange(risks);
                return v;
            }

            // ---- known safe, or unknown
            if (g.Path == null)
            {
                v.Headline = "Can't be checked";
                v.Notes.Add(admin
                    ? "Windows doesn't say which file this process runs."
                    : "Windows hides this process's file from programs without administrator rights. Restart as admin to check it.");
                return v;
            }
            if (!checkedFile)
            {
                v.Headline = "Checking…";
                v.Notes.Add("Its digital signature hasn't been checked yet.");
                return v;
            }
            if (status != "Valid")
            {
                // Microsoft Store and built-in app packages: the package is signed, not each file.
                bool systemApp;
                string package = PackagePublisher(g.Path, out systemApp);
                if (!string.IsNullOrEmpty(package))
                {
                    bool known = IsMicrosoft(package) || KnownPublisher(package);
                    v.Rating = known ? Rating.Safe : Rating.Unknown;
                    v.Headline = !known ? "Store app from an unknown publisher"
                        : systemApp ? "Part of Windows"
                        : IsMicrosoft(package) ? "Microsoft Store app" : "Store app from a known publisher";
                    v.Notes.Add("Installed from an app package signed by " + package + ". Windows checked that signature when the app was installed and protects its files from changes.");
                    return v;
                }
            }
            if (Trusted(status, signer))
            {
                string dllProblem = ServiceDllProblem(g);
                if (dllProblem == null)
                {
                    v.Rating = Rating.Safe;
                    v.Headline = IsMicrosoft(signer) && InWindows(g.Path) ? "Part of Windows" : "Known publisher";
                    v.Notes.Add("Signed by " + signer.TrimEnd('.') + ", and the signature is valid" + (IsMicrosoft(signer) && InWindows(g.Path) ? " (a Windows file)." : "."));
                    return v;
                }
                v.Headline = dllProblem.StartsWith("Checking") ? "Checking…" : "Runs code from another publisher";
                v.Notes.Add(dllProblem);
                return v;
            }
            switch (status)
            {
                case "Valid":
                    v.Headline = "Unknown publisher";
                    v.Notes.Add("Signed by " + (signer ?? "an unnamed publisher").TrimEnd('.') + ". The signature is valid, but that publisher isn't on Service Watch's list of well-known ones.");
                    break;
                case "NotSigned":
                    v.Headline = "Not signed";
                    v.Notes.Add("Nothing confirms who made this file. Common for small tools and games, rare for big publishers.");
                    break;
                case "NotTrusted":
                    v.Headline = "Untrusted certificate";
                    v.Notes.Add("Signed by " + (signer ?? "someone") + ", but Windows doesn't trust that certificate.");
                    break;
                case "Expired":
                    v.Headline = "Expired certificate";
                    v.Notes.Add("Signed by " + (signer ?? "someone") + " with a certificate that has expired.");
                    break;
                default:
                    v.Headline = "Signature couldn't be checked";
                    v.Notes.Add("Windows couldn't read or verify this file's signature.");
                    break;
            }
            if (Knowledge.InTempOrDownloads(g.Path)) v.Notes.Add("It runs from a temporary or downloads folder.");
            if (g.Meta != null && g.Meta.Company == null && g.Meta.Description == null) v.Notes.Add("The file carries no publisher name or description.");
            return v;
        }

        static readonly string StoreApps = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles).TrimEnd('\\') + "\\WindowsApps\\";
        static readonly string SystemApps = WindowsDir + "SystemApps\\";
        static readonly ConcurrentDictionary<string, string> packagePublishers = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// For a file inside an installed app package (Program Files\WindowsApps or Windows\SystemApps, both
        /// writable only by Windows itself), the package's publisher from its AppxManifest.xml; else null.
        /// </summary>
        static string PackagePublisher(string path, out bool systemApp)
        {
            systemApp = path.StartsWith(SystemApps, StringComparison.OrdinalIgnoreCase);
            string root = systemApp ? SystemApps : path.StartsWith(StoreApps, StringComparison.OrdinalIgnoreCase) ? StoreApps : null;
            if (root == null) return null;
            int end = path.IndexOf('\\', root.Length);
            if (end < 0) return null;
            return packagePublishers.GetOrAdd(path.Substring(0, end), ReadPublisher);
        }

        static string ReadPublisher(string packageFolder)
        {
            try
            {
                var settings = new XmlReaderSettings
                {
                    DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, IgnoreComments = true,
                    MaxCharactersInDocument = 4 * 1024 * 1024
                };
                using (XmlReader reader = XmlReader.Create(Path.Combine(packageFolder, "AppxManifest.xml"), settings))
                {
                    while (reader.Read())
                        if (reader.NodeType == XmlNodeType.Element && reader.LocalName == "Identity")
                            return CommonName(reader.GetAttribute("Publisher")) ?? "";
                }
            }
            catch (Exception) { } // no readable manifest: not treated as a package
            return "";
        }

        /// <summary>"Microsoft Corporation" from "CN=Microsoft Corporation, O=Microsoft Corporation, ...".</summary>
        static string CommonName(string dn)
        {
            if (dn == null) return null;
            int i = dn.IndexOf("CN=", StringComparison.OrdinalIgnoreCase);
            if (i < 0) return null;
            i += 3;
            if (i < dn.Length && dn[i] == '"')
            {
                int close = dn.IndexOf('"', i + 1);
                return close > i ? dn.Substring(i + 1, close - i - 1) : null;
            }
            int comma = dn.IndexOf(',', i);
            return (comma < 0 ? dn.Substring(i) : dn.Substring(i, comma - i)).Trim();
        }

        /// <summary>Null when every service DLL in the process is trusted; otherwise what's wrong (or "Checking…").</summary>
        static string ServiceDllProblem(Group g)
        {
            foreach (var s in g.Services.Where(x => x.Dll != null))
            {
                string status, signer;
                if (!Lookups.SignatureOf(s.Dll, out status, out signer))
                    return "Checking the DLL of " + (s.DisplayName ?? s.Name) + "…";
                if (Trusted(status, signer)) continue;
                string what = status == "Valid" ? "signed by " + (signer ?? "an unnamed publisher") + ", which isn't on the list of well-known publishers"
                    : status == "NotSigned" ? "not signed" : "signed, but the signature couldn't be confirmed";
                return "The service " + (s.DisplayName ?? s.Name) + " runs its code from " + s.Dll + ", which is " + what + ".";
            }
            return null;
        }

        public static string Label(Rating r)
        {
            return r == Rating.Safe ? "Known safe" : r == Rating.Risk ? "Known risk" : "Unknown";
        }
    }
}
