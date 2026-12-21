<#
.SYNOPSIS
  Installs DPLS for the current Windows user (no administrator rights needed).

.DESCRIPTION
  Run from an unpacked portable package (release\dpls-<version>-win-x64). The script:
    1. checks every file against SHA256SUMS.txt and stops on any mismatch;
    2. copies the package to %LOCALAPPDATA%\Programs\DPLS\<version> (or -Destination);
    3. creates Start-menu shortcuts: DPLS Studio (desktop app, when bundled), Management Studio, DPLS command prompt,
       User guide and Uninstall;
    4. adds the install folder to the user's PATH (so "dpls" works in a new console);
    5. registers DPLS in Settings > Apps for the current user.
  Workspaces, client state folders and device keys are never touched, so an
  upgrade (installing a newer package) keeps all data. Installing the same
  version again replaces the program files.

.PARAMETER Destination   Install folder (default %LOCALAPPDATA%\Programs\DPLS\<version>).
.PARAMETER StartMenu     Shortcut folder (default the user's Start menu\Programs\DPLS).
.PARAMETER NoPath        Do not change the user's PATH.
.PARAMETER NoRegister    Do not register in Settings > Apps.
.PARAMETER Quiet         No messages except errors.
#>
[CmdletBinding()]
param(
  [string]$Destination,
  [string]$StartMenu,
  [switch]$NoPath,
  [switch]$NoRegister,
  [switch]$Quiet
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

function Say([string]$m) { if (-not $Quiet) { Write-Host $m } }

$src = Split-Path -Parent $MyInvocation.MyCommand.Path
$pkgJson = Join-Path $src 'app\package.json'
if (-not (Test-Path (Join-Path $src 'node.exe')) -or -not (Test-Path $pkgJson)) {
  throw "Run install.ps1 from an unpacked DPLS package (node.exe and app\ were not found next to it)."
}
$version = (Get-Content -Raw -Encoding UTF8 $pkgJson | ConvertFrom-Json).version
if (-not $Destination) { $Destination = Join-Path $env:LOCALAPPDATA "Programs\DPLS\$version" }
if (-not $StartMenu) { $StartMenu = Join-Path ([Environment]::GetFolderPath('Programs')) 'DPLS' }
$Destination = [IO.Path]::GetFullPath($Destination)
if ($Destination.TrimEnd('\') -ieq $src.TrimEnd('\')) { throw 'The destination is the package folder itself.' }

# 1. Integrity: every listed file must match, and nothing may be missing.
Say "Checking the package ($src) ..."
$sums = Join-Path $src 'SHA256SUMS.txt'
if (-not (Test-Path $sums)) { throw 'SHA256SUMS.txt is missing: the package is incomplete.' }
$sha = [Security.Cryptography.SHA256]::Create()
$count = 0
foreach ($line in [IO.File]::ReadAllLines($sums)) {
  if (-not $line) { continue }
  if ($line -notmatch '^([0-9a-f]{64})  (.+)$') { throw "SHA256SUMS.txt has a malformed line: $line" }
  $want = $Matches[1]; $rel = $Matches[2]
  if ($rel -match '(^|[\\/])\.\.([\\/]|$)' -or [IO.Path]::IsPathRooted($rel)) { throw "SHA256SUMS.txt names an unsafe path: $rel" }
  $f = Join-Path $src $rel
  if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { throw "Missing file: $rel" }
  $s = [IO.File]::OpenRead($f)
  try { $got = -join ($sha.ComputeHash($s) | ForEach-Object { $_.ToString('x2') }) } finally { $s.Dispose() }
  if ($got -ne $want) { throw "Checksum mismatch: $rel (the package was altered or damaged in transfer)" }
  $count++
}
Say "  $count files verified."

# 2. Copy. A previous copy of the same version is replaced; other versions stay until uninstalled.
Say "Installing DPLS $version to $Destination ..."
if (Test-Path -LiteralPath $Destination) { Remove-Item -LiteralPath $Destination -Recurse -Force }
New-Item -ItemType Directory -Force -Path $Destination | Out-Null
Get-ChildItem -LiteralPath $src -Force | Where-Object { $_.Name -notin @('install.cmd', 'install.ps1') } |
  Copy-Item -Destination $Destination -Recurse -Force
Copy-Item -LiteralPath (Join-Path $src 'uninstall.ps1') -Destination $Destination -Force

# A small manifest the uninstaller reads, so it removes exactly what was added.
$manifest = [ordered]@{ version = $version; destination = $Destination; startMenu = $StartMenu; path = (-not $NoPath); registered = (-not $NoRegister) }
$manifest | ConvertTo-Json | Set-Content -Encoding UTF8 -LiteralPath (Join-Path $Destination 'install.json')

# 3. Shortcuts.
New-Item -ItemType Directory -Force -Path $StartMenu | Out-Null
$shell = New-Object -ComObject WScript.Shell
function Link([string]$name, [string]$target, [string]$arguments, [string]$description) {
  $l = $shell.CreateShortcut((Join-Path $StartMenu "$name.lnk"))
  $l.TargetPath = $target
  $l.Arguments = $arguments
  $l.WorkingDirectory = $Destination
  $l.Description = $description
  $l.IconLocation = (Join-Path $Destination 'node.exe') + ',0'
  $l.Save()
}
$cmd = Join-Path $env:SystemRoot 'System32\cmd.exe'
$studioExe = Join-Path $Destination 'desktop\DPLS Studio.exe'
if (Test-Path -LiteralPath $studioExe) {
  $l = $shell.CreateShortcut((Join-Path $StartMenu 'DPLS Studio.lnk'))
  $l.TargetPath = $studioExe; $l.WorkingDirectory = $Destination; $l.IconLocation = $studioExe + ',0'
  $l.Description = 'DPLS Studio desktop app (choose a workspace, unlock it, and work in the Management Studio)'
  $l.Save()
}
Link 'DPLS Management Studio' (Join-Path $Destination 'start-studio.cmd') '' 'Open the DPLS Management Studio (asks for the workspace folder and vault passphrase)'
Link 'DPLS Command Prompt' $cmd "/k `"set PATH=$Destination;%PATH%&& dpls`"" 'A console where the dpls command is available'
if (Test-Path (Join-Path $Destination 'userguide.pdf')) { Link 'DPLS User Guide' (Join-Path $Destination 'userguide.pdf') '' 'DPLS User Guide (PDF)' }
$psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$uninstallCmd = "-NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $Destination 'uninstall.ps1')`""
Link 'Uninstall DPLS' $psExe $uninstallCmd 'Remove the DPLS program files (workspaces and licences are kept)'

# 4. PATH (user scope, no admin needed). Older DPLS folders are replaced by this one.
# The raw value is edited (not [Environment]::SetEnvironmentVariable, which would
# expand %VARIABLES% in the user's other entries and change the value's type).
if (-not $NoPath) {
  $envKey = Get-Item 'HKCU:\Environment'
  $raw = [string]$envKey.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
  $parts = @(($raw -split ';') | Where-Object { $_ -and ($_ -notmatch '\\Programs\\DPLS\\[^\\]+\\?$') -and ($_.TrimEnd('\') -ine $Destination.TrimEnd('\')) })
  Set-ItemProperty -Path 'HKCU:\Environment' -Name Path -Value (($parts + $Destination) -join ';') -Type $(if ($envKey.GetValueNames() -contains 'Path') { $envKey.GetValueKind('Path') } else { 'ExpandString' })
  # Setting and clearing a variable through .NET tells Explorer that the environment changed.
  [Environment]::SetEnvironmentVariable('DPLS_INSTALL_NOTIFY', '1', 'User')
  [Environment]::SetEnvironmentVariable('DPLS_INSTALL_NOTIFY', $null, 'User')
}

# 5. Settings > Apps entry (HKCU, per user).
if (-not $NoRegister) {
  $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\DPLS'
  New-Item -Path $key -Force | Out-Null
  $values = @{
    DisplayName = 'DPLS - Data Protection and Licensing System'; DisplayVersion = $version; Publisher = 'DPLS'
    InstallLocation = $Destination; DisplayIcon = (Join-Path $Destination 'node.exe')
    UninstallString = "`"$psExe`" $uninstallCmd"; NoModify = 1; NoRepair = 1
  }
  foreach ($k in $values.Keys) {
    $type = if ($values[$k] -is [int]) { 'DWord' } else { 'String' }
    New-ItemProperty -Path $key -Name $k -Value $values[$k] -PropertyType $type -Force | Out-Null
  }
}

Say ''
Say "DPLS $version is installed."
Say "  Start menu: $StartMenu"
if (-not $NoPath) { Say '  Open a new console and run "dpls" for the command line.' }
Say '  Workspaces and licences stay where they are; the uninstaller does not remove them.'
