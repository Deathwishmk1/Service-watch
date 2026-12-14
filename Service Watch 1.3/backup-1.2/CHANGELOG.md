# Changelog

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
