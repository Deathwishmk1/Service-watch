# Builds Service Watch and its installer, then assembles a clean folder ready to upload to GitHub:
# source, docs, the installer, the portable exe and SHA-256 checksums. Build output, this script and
# anything else local stay out. Re-running it refreshes the folder and keeps a .git folder if there is one.
# Usage:  powershell -ExecutionPolicy Bypass -File publish.ps1 [-Out C:\path\to\folder]
param([string]$Out = (Join-Path (Split-Path $PSScriptRoot -Parent) 'ServiceWatch-GitHub'))
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$Out = [IO.Path]::GetFullPath($Out)
if ($Out.TrimEnd('\') -eq $root.TrimEnd('\') -or $Out.StartsWith($root.TrimEnd('\') + '\')) {
    throw 'Choose an output folder outside the project folder.'
}

& (Join-Path $root 'build.ps1') -Installer
if ($LASTEXITCODE) { exit $LASTEXITCODE }

$info = Get-Content (Join-Path $root 'src\AssemblyInfo.cs') -Raw
$null = $info -match 'AssemblyVersion\("(\d+)\.(\d+)\.(\d+)'
$version = "$($Matches[1]).$($Matches[2])" + $(if ($Matches[3] -ne '0') { ".$($Matches[3])" } else { '' })
$setupName = "ServiceWatch-Setup-$version.exe"
if (-not (Select-String -Path (Join-Path $root 'README.md') -SimpleMatch $setupName -Quiet)) {
    Write-Warning "README.md doesn't mention $setupName - update its download steps."
}

# Folders this script owns are emptied and refilled; everything else in $Out (such as .git) is left alone.
New-Item -ItemType Directory -Force $Out | Out-Null
foreach ($dir in 'src', 'installer', 'release', 'docs') {
    $path = Join-Path $Out $dir
    if (Test-Path $path) { Remove-Item $path -Recurse -Force }
}

function Copy-Into([string]$from, [string]$to) {
    $target = Join-Path $Out $to
    New-Item -ItemType Directory -Force (Split-Path $target -Parent) | Out-Null
    Copy-Item (Join-Path $root $from) $target -Force
}

foreach ($file in 'README.md', 'LICENSE', 'CHANGELOG.md', '.gitignore', '.gitattributes', 'build.ps1') { Copy-Into $file $file }
Get-ChildItem (Join-Path $root 'src') -File | Where-Object { $_.Extension -in '.cs', '.manifest', '.ico' } |
    ForEach-Object { Copy-Into "src\$($_.Name)" "src\$($_.Name)" }
Copy-Into 'installer\ServiceWatch.iss' 'installer\ServiceWatch.iss'
Get-ChildItem (Join-Path $root 'docs\images') -File -Filter *.png | ForEach-Object { Copy-Into "docs\images\$($_.Name)" "docs\images\$($_.Name)" }
Copy-Into "dist\$setupName" "release\$setupName"
Copy-Into 'ServiceWatch.exe' 'release\ServiceWatch.exe'

$release = Join-Path $Out 'release'
$sums = Get-ChildItem $release -File -Filter *.exe | Sort-Object Name | ForEach-Object {
    "{0}  {1}" -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), $_.Name
}
[IO.File]::WriteAllLines((Join-Path $release 'SHA256SUMS.txt'), $sums)

"Ready to upload: $Out"
Get-ChildItem $Out -Recurse -File | Where-Object { $_.FullName -notlike '*\.git\*' } |
    ForEach-Object { "  " + $_.FullName.Substring($Out.Length + 1) + "  (" + [math]::Max(1, [math]::Round($_.Length / 1KB)) + " KB)" }
