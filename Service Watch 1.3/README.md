# Service Watch

**See every program and Windows service that's using your network: where it connects, what it
really is, and whether it's safe.**

Service Watch is a small, free desktop widget for Windows 10 and 11. It lists everything on your PC
that talks to the network, gives each one its real name and a plain-English description, checks its
digital signature, and marks it **green** (known safe), **grey** (unknown) or **red** (known risk).

<p align="center">
  <img src="docs/images/network.png" alt="Service Watch showing programs, their connections and safety ratings" width="420">
  &nbsp;
  <img src="docs/images/services.png" alt="Service Watch listing Windows services with plain-English descriptions" width="420">
</p>

- **Who's connecting where**: every program and service with network connections, with the host
  names and the companies behind the addresses (Google, Microsoft, Cloudflare, your router...).
- **What it actually is**: the real name, the publisher, and what it does in plain words, including
  all 140-odd Windows services and which DLL each `svchost.exe` service really runs.
- **Is it safe?** Every program file's digital signature is checked with Windows' own verifier. A
  program is only green when the signature is valid and comes from Microsoft or a well-known
  publisher, so malware that just *calls* itself `chrome.exe` doesn't pass.
- **Open ports**: which programs are waiting for incoming connections, and whether other devices can
  reach them.
- **Lightweight**: about 250 KB, under 1% of one CPU core, around 40 MB of memory. Nothing to configure.
- **Private**: it only reads what Windows already knows. It sends nothing anywhere.

---

## Download and install

### 1. Download

Go to the [**Releases**](../../releases/latest) page and download **`ServiceWatch-Setup-1.3.exe`**.
(It's also in this repository's [`release`](release) folder: open the file and click **Download raw file**.)

<details>
<summary>Optional: check the download hasn't been changed</summary>

Open PowerShell in your Downloads folder and run:

```powershell
Get-FileHash .\ServiceWatch-Setup-1.3.exe -Algorithm SHA256
```

Compare the result with the line for that file in [`release/SHA256SUMS.txt`](release/SHA256SUMS.txt).
They must match exactly.
</details>

### 2. Run the installer

Double-click `ServiceWatch-Setup-1.3.exe`.

> **"Windows protected your PC"?** Service Watch is free and isn't signed with a paid code-signing
> certificate, so Microsoft Defender SmartScreen doesn't recognise it yet. Click **More info**, then
> **Run anyway**. Some antivirus or app-control products may also ask you to allow it.

### 3. Choose your options

1. **Install for me only** (recommended, no administrator password needed) or **Install for all users**
   (needs an administrator; puts it in Program Files).
2. Pick what you want:
   - **Start Service Watch automatically when I sign in to Windows** (ticked by default)
   - **Put a Service Watch shortcut on the desktop** (ticked by default)
3. Click **Install**, then **Finish**. Service Watch opens straight away.

That's it. Service Watch is in your Start menu, and if you kept the first option it starts every time
you sign in.

### Without installing (portable)

Download **`ServiceWatch.exe`** from the same release and double-click it. Nothing is installed; it
keeps its window position in `%APPDATA%\ServiceWatch`.

### Requirements

- Windows 10 or Windows 11.
- .NET Framework 4.8, which is already part of Windows 10 (version 1903 and later) and Windows 11.
  Nothing else to download.

---

## Using it

The window has four views at the top:

| View | Shows |
|---|---|
| **Network** | Programs and services with network connections or open ports. |
| **Services** | Every running Windows service. |
| **Outbound** | Windows services talking to the internet: where each one connects, why it normally would, and checks that help tell a genuine service from a tampered or hijacked one. |
| **All apps** | Every running program. |

**The Outbound view** judges every internet address a service connects to against what that service
normally talks to (Windows Update should talk to Microsoft; Print Spooler shouldn't be online at all)
and against the publisher that signed its code. Each address is marked *expected*, *delivery network*,
*unexpected* or *owner unknown*. Its tamper checks look at the program and service DLL signatures,
a `svchost.exe` running outside System32, a service DLL outside the Windows folder, a running file
that differs from the registered one, unquoted service paths, recently changed files, unusual ports
and connections coming in from the internet. Rows with anything to look at show **look closer**;
search for `look closer` to list only those. Windows records connections per process, so when
several services share one `svchost.exe` the view says so, and an address that fits a neighbouring
service isn't held against the others. Only TCP is judged: Windows doesn't record where UDP goes.

**Each row has two colour signals.**

The **bar and name on the left** tell you if it's safe:

| Colour | Meaning |
|---|---|
| 🟢 **Known safe** | Part of Windows, or signed by a well-known publisher, and Windows confirms the signature. |
| ⚪ **Unknown** | Not signed, signed by a publisher Service Watch doesn't know, or not checked yet. Not necessarily bad, just unverified. |
| 🔴 **Known risk** | A broken or revoked signature, a fake Windows file, an unsigned program in a temporary folder, or software that's risky by nature: remote-control tools (AnyDesk, TeamViewer...), crypto miners, password stealers, tunnelling tools. |

Known risks are always listed first, and the status bar shows how many there are. Click that to see
only them.

The **badge on the right** tells you where it connects: amber = the internet, blue = your local
network, grey = this computer, purple = listening (an open port). Programs that connected in the
last 30 minutes and have since closed stay listed as "ended".

**Click a row** to see the details: the program file, its safety verdict and why, what it does,
every address it's connected to (with the host name and owner), connections it had earlier, and
its open ports.

**Right-click** a row to open its folder, see the file's properties (including its digital signature),
or search the web for it. Right-click an address to copy it or look up who owns it.

**Search** finds programs, services, websites and addresses. Type `risk`, `unknown` or `safe` to filter
by rating.

| Keys | |
|---|---|
| `Ctrl+F` | Search |
| `Esc` | Clear the search |
| `F5` | Refresh now |
| `Ctrl+1` / `2` / `3` / `4` | Network / Services / Outbound / All apps |

The **`...` menu** can save a full text report, change how often it updates, turn **Start with Windows**
on or off, and restart Service Watch as administrator.

### Why is a program red?

Red doesn't always mean malware. Remote-control tools such as AnyDesk and TeamViewer are red because
anyone with their ID and password can control your PC, and scammers often ask people to install
them. If you installed one on purpose and use it, that's fine. If you didn't, uninstall it.

### Why is Service Watch itself grey?

Because it isn't code-signed (that needs a paid certificate). It says so honestly rather than
treating itself as an exception.

---

## Updating

Download the newest `ServiceWatch-Setup-x.y.exe` and run it. It upgrades in place and keeps your
choices. If Service Watch is running, the installer asks you to close it first.

## Uninstalling

**Settings > Apps > Installed apps > Service Watch > Uninstall.** This removes the program, its shortcuts
and the start-up entry. Only a tiny settings file in `%APPDATA%\ServiceWatch` stays behind, and you
can delete it by hand.

---

## Privacy

- Service Watch only reads Windows' own connection tables, process list and service list.
- It sends nothing anywhere and opens no network ports.
- Names for addresses come from your PC's DNS cache and from reverse-DNS lookups sent to the DNS server
  your PC already uses. You can turn the lookups off in the `...` menu.
- Signatures are checked offline.
- "Who owns this address?" (ipinfo.io) and "Search the web" (DuckDuckGo) only open your browser when you
  click them.
- Saved reports and copied details leave out programs' command lines, which can contain passwords.

## Security

- Windows libraries are loaded only from System32, never from the program's own folder.
- Text that comes from other programs or from DNS is cleaned before it's shown.
- Signatures are re-checked when a program's file changes.
- If you use **Restart as administrator** often, choose **Install for all users**, so the copy that runs
  with administrator rights sits in Program Files, where ordinary programs can't change it.

Found a security problem? Please open an issue (without exploit details) or contact the maintainer
privately.

## Limits

- UDP doesn't record where it sends, so voice calls and QUIC (HTTP/3) web traffic appear as "UDP
  temporary ports".
- Connections that open and close faster than the update interval (2 seconds by default) can be missed.
- "Known safe" means the file is genuine, not that everything it does is harmless.
- Service Watch only shows what's happening. It doesn't block or change anything.

---

## Building from source

You only need Windows. The C# compiler that ships with Windows is used, so nothing is downloaded.

```powershell
git clone <this repository's URL>
cd <the folder it created>
powershell -ExecutionPolicy Bypass -File build.ps1
```

That produces `ServiceWatch.exe`. To also build the installer, install
[Inno Setup 6](https://jrsoftware.org/isinfo.php) and run:

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1 -Installer
```

The installer is written to `dist\`. The version number lives in one place, `src\AssemblyInfo.cs`.

| Folder / file | What's in it |
|---|---|
| `src\` | The program (C# 5, WinForms, .NET Framework 4.8) |
| `src\Knowledge.cs` | Plain-English names and descriptions, ports, and who owns which domains |
| `src\Safety.cs` | The green / grey / red rules |
| `installer\ServiceWatch.iss` | The Inno Setup installer script |
| `release\` | Ready-made installer, portable exe and checksums |

Command-line options: `--report FILE` writes a full text report and exits; `--view network|services|outbound|apps`
and `--search TEXT` choose the starting view.

Suggestions for the description tables (a program or service Service Watch doesn't know yet) are very
welcome.

## License

[MIT](LICENSE): free to use, change and share.
