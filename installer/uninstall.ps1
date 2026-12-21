<#
.SYNOPSIS
  Removes a DPLS installation made by install.ps1 for the current user.

.DESCRIPTION
  Removes exactly what install.ps1 added (read from install.json next to this
  script): the program folder, the Start-menu shortcuts, the PATH entry and the
  Settings > Apps entry. Workspaces, vaults, backups, client state folders,
  licences and device keys are NOT removed: they live outside the program
  folder, and deleting them could destroy keys that cannot be recovered.
  TPM-sealed device keys stay in the TPM; delete them only when the matching
  state folder is no longer needed (see the user guide).

.PARAMETER Quiet  No messages except errors.
#>
[CmdletBinding()]
param([switch]$Quiet)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

function Say([string]$m) { if (-not $Quiet) { Write-Host $m } }

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$mf = Join-Path $here 'install.json'
if (-not (Test-Path $mf)) { throw "install.json was not found in $here; this folder was not installed by install.ps1." }
$m = Get-Content -Raw -Encoding UTF8 $mf | ConvertFrom-Json
if ([IO.Path]::GetFullPath($m.destination).TrimEnd('\') -ine $here.TrimEnd('\')) { throw 'install.json does not describe this folder.' }

# Shortcuts.
foreach ($n in @('DPLS Studio', 'DPLS Management Studio','DPLS Command Prompt', 'DPLS User Guide', 'Uninstall DPLS')) {
  $l = Join-Path $m.startMenu "$n.lnk"
  if (Test-Path -LiteralPath $l) { Remove-Item -LiteralPath $l -Force }
}
if ((Test-Path -LiteralPath $m.startMenu) -and -not (Get-ChildItem -LiteralPath $m.startMenu -Force)) { Remove-Item -LiteralPath $m.startMenu -Force }

# PATH entry.
if ($m.path) {
  $envKey = Get-Item 'HKCU:\Environment'
  $raw = [string]$envKey.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
  $parts = @(($raw -split ';') | Where-Object { $_ -and ($_.TrimEnd('\') -ine $here.TrimEnd('\')) })
  if ($parts.Count) { Set-ItemProperty -Path 'HKCU:\Environment' -Name Path -Value ($parts -join ';') -Type $envKey.GetValueKind('Path') }
  else { Remove-ItemProperty -Path 'HKCU:\Environment' -Name Path -ErrorAction SilentlyContinue }
  [Environment]::SetEnvironmentVariable('DPLS_INSTALL_NOTIFY', '1', 'User')
  [Environment]::SetEnvironmentVariable('DPLS_INSTALL_NOTIFY', $null, 'User')
}

# Settings > Apps entry, only when it points at this installation.
if ($m.registered) {
  $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\DPLS'
  if ((Test-Path $key) -and ((Get-ItemProperty $key).InstallLocation -ieq $m.destination)) { Remove-Item -Path $key -Force }
}

# Program folder. This script runs from inside it, so the folder is removed by a
# short-lived cmd.exe after PowerShell exits.
Set-Location $env:TEMP
$cmd = Join-Path $env:SystemRoot 'System32\cmd.exe'
$parent = Split-Path -Parent $here
$cleanup = "ping -n 3 127.0.0.1 >nul & rmdir /s /q `"$here`" & rmdir `"$parent`" 2>nul"
Start-Process -FilePath $cmd -ArgumentList '/c', $cleanup -WindowStyle Hidden
Say "DPLS $($m.version) was removed. Workspaces, licences and device keys were kept."
