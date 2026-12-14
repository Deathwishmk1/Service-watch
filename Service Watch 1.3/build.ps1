# Builds ServiceWatch.exe with the C# compiler that ships with Windows (.NET Framework 4.8), and with
# -Installer also dist\ServiceWatch-Setup-<version>.exe with Inno Setup 6. Nothing is downloaded.
# Usage:  powershell -ExecutionPolicy Bypass -File build.ps1 [-Installer]
param([switch]$Installer)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe' }
if (-not (Test-Path $csc)) { throw 'The .NET Framework 4 C# compiler was not found.' }

$sources = Get-ChildItem (Join-Path $root 'src') -Filter *.cs | ForEach-Object { $_.FullName }
$out = Join-Path $root 'ServiceWatch.exe'
$icon = Join-Path $root 'src\app.ico'
$options = @(
    '/nologo', '/target:winexe', '/optimize+', '/platform:anycpu', '/warn:4', '/nowarn:1607',
    "/win32manifest:$(Join-Path $root 'src\app.manifest')",
    '/r:System.dll', '/r:System.Core.dll', '/r:System.Drawing.dll',
    '/r:System.Windows.Forms.dll', '/r:System.Management.dll', '/r:System.Xml.dll'
)

if (Test-Path $out) {
    try { [IO.File]::Open($out, 'Open', 'ReadWrite', 'None').Dispose() }
    catch { throw 'ServiceWatch.exe is in use: close Service Watch, then build again.' }
}

function Compile([string[]]$extra) {
    & $csc @options @extra "/out:$out" @sources
    if ($LASTEXITCODE -ne 0) { throw "Compile failed ($LASTEXITCODE)" }
}

if (-not (Test-Path $icon)) {
    # First build: compile once, let the program draw its own icon, then build again with it.
    Compile @()
    Start-Process -FilePath $out -ArgumentList '--write-icon', "`"$icon`"" -Wait
}
Compile @("/win32icon:$icon")
"Built $out ($([math]::Round((Get-Item $out).Length / 1KB)) KB)"

if ($Installer) {
    $iscc = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
        (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe'),
        (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe')
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $iscc) { throw 'Inno Setup 6 was not found (https://jrsoftware.org/isinfo.php).' }
    $info = Get-Content (Join-Path $root 'src\AssemblyInfo.cs') -Raw
    if ($info -notmatch 'AssemblyVersion\("(\d+)\.(\d+)\.(\d+)') { throw 'No AssemblyVersion in src\AssemblyInfo.cs' }
    $version = "$($Matches[1]).$($Matches[2])" + $(if ($Matches[3] -ne '0') { ".$($Matches[3])" } else { '' })
    & $iscc /Qp "/DAppVersion=$version" (Join-Path $root 'installer\ServiceWatch.iss')
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed ($LASTEXITCODE)" }
    $setup = Join-Path $root "dist\ServiceWatch-Setup-$version.exe"
    "Built $setup ($([math]::Round((Get-Item $setup).Length / 1KB)) KB)"
}
