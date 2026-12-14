# Changelog

## 1.3 (2026-12-12)

- New **Outbound** view, between Services and All apps: every Windows service whose process talks to
  the internet, where it connects, why it normally would, and whether it looks genuine.
  - Each internet address is judged against what the service normally talks to and against the
    publisher that signed its code: expected, delivery network / cloud host, peer-to-peer,
    unexpected, or owner unknown. Services that should stay off the internet (Remote Desktop,
    file sharing, printing, RPC and other core services) are flagged when they're online, and so
    is anything connecting in from the internet.
  - Tamper checks: program and service DLL signatures, svchost.exe outside System32, a service
    DLL outside the Windows folder or missing, the running file differing from the registered
    one, unquoted service paths, when the code last changed, unusual ports, and the account it
    runs as.
  - Rows with findings show "look closer" and come first. In shared svchost processes, an address
    that fits another service in the same process isn't held against the others.
  - Saved reports gain a "Services calling out to the internet" section.
- Keyboard shortcuts: Ctrl+3 is now Outbound and Ctrl+4 All apps.
- The window's minimum width grew a little to fit the fourth view.

## 1.2 (2026-11-13): first public release

- Packaged for GitHub: installer, portable exe, SHA-256 checksums, README with install steps.
- The licence file is installed with the program.

## 1.1 (2026-11-13)

- Safety ratings: every program is marked known safe (green), unknown (grey) or known risk (red),
  based on Windows' signature check, the publisher, and a list of risky kinds of software.
  Known risks are listed first and counted in the status bar.
- Services inside `svchost.exe` show (and are checked by) the DLL that holds their code.
- File locations of protected Windows processes are read from the kernel's process list, so they can
  be checked without administrator rights.
- Microsoft Store and built-in Windows apps are checked through their signed app package.
- Security hardening: Windows DLLs load only from System32; text from other programs and DNS is
  cleaned; caches are capped; signatures are re-checked when a file changes; command lines are left
  out of reports.
- The installer can install for all users (Program Files).

## 1.0 (2026-11-13)

- First version: programs and services with their connections, host names and owners, plain-English
  descriptions, digital signature checks, open ports, earlier connections, text reports, and an
  installer with a "start at sign-in" option.
