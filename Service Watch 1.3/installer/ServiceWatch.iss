; Service Watch installer (Inno Setup 6). Built by:  build.ps1 -Installer
; Installs for the current user (no administrator prompt, %LOCALAPPDATA%\Programs\Service Watch) or,
; if you choose, for all users (Program Files), and asks whether to start Service Watch at sign-in.
; The start-up entry is the same one the app's own "Start with Windows" menu item uses
; (HKCU\...\Run, value "Service Watch"), so the two always agree.

#ifndef AppVersion
  #define AppVersion "1.0"
#endif
#define AppName "Service Watch"
#define AppExe "ServiceWatch.exe"
#define RunKey "Software\Microsoft\Windows\CurrentVersion\Run"

[Setup]
AppId={{8F3C2A71-5D4E-4B9A-9C61-2E7F0B5A4D13}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
VersionInfoVersion={#AppVersion}
VersionInfoProductName={#AppName}
VersionInfoDescription={#AppName} setup
DefaultDirName={autopf}\{#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
; "Install for all users" puts it in Program Files, where only administrators can change it. Use that
; if you run Service Watch as administrator: a per-user folder can be changed by any program you run.
PrivilegesRequiredOverridesAllowed=dialog
UsedUserAreasWarning=no
MinVersion=10.0
OutputDir=..\dist
OutputBaseFilename=ServiceWatch-Setup-{#AppVersion}
SetupIconFile=..\src\app.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
WizardStyle=modern
Compression=lzma2
SolidCompression=yes
; Setup and Uninstall ask you to close Service Watch while it is running (the app holds this mutex).
AppMutex=ServiceWatch.Running,Global\ServiceWatch.Running
CloseApplications=yes
RestartApplications=no

[Messages]
SelectTasksLabel2=Choose how Service Watch should start, then click Next.

[Tasks]
Name: "startup"; Description: "Start Service Watch automatically when I sign in to Windows"; GroupDescription: "Start-up (you can change this later in Service Watch's ""..."" menu):"
Name: "desktopicon"; Description: "Put a Service Watch shortcut on the desktop"; GroupDescription: "Shortcuts:"

[Files]
Source: "..\ServiceWatch.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"; Comment: "See which programs and services use the network, and where they connect"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Comment: "See which programs and services use the network, and where they connect"; Tasks: desktopicon

[Registry]
; Ticked: start at sign-in (removed again by the uninstaller).
Root: HKCU; Subkey: "{#RunKey}"; ValueType: string; ValueName: "{#AppName}"; ValueData: """{app}\{#AppExe}"""; Flags: uninsdeletevalue; Tasks: startup
; Unticked on a reinstall: take an old start-up entry away.
Root: HKCU; Subkey: "{#RunKey}"; ValueType: none; ValueName: "{#AppName}"; Flags: deletevalue; Tasks: not startup

[Run]
Filename: "{app}\{#AppExe}"; Description: "Open Service Watch now"; Flags: nowait postinstall skipifsilent
