<#
.SYNOPSIS
  Stage everything the NSIS bundle needs besides the Tauri app itself.

  1. Runs scripts\fetch-cores.ps1 (pinned official cores, SHA-256
     verified; hard failure on mismatch) into resources\cores\bin\
     and resources\cores\licenses\.
  2. Verifies the exact file set src-tauri\tauri.conf.json bundles as
     resources (install layout: binaries\<cores>, licenses\<licenses>)
     is present and non-empty, and that every .exe/.dll is a PE image.
  3. Stages the helper as a Tauri externalBin sidecar:
       target\release\Cyber6Helper.exe
         -> src-tauri\binaries\Cyber6Helper-x86_64-pc-windows-msvc.exe
     Tauri installs it beside Cyber6.exe as Cyber6Helper.exe, where
     the NSIS hooks register it as the Cyber6Helper service.
     Override the source with -HelperExe or $env:CYBER6_HELPER_EXE.

  Without -RequireHelper a missing helper is a warning (cores-only
  staging, e.g. before the first helper build). CI and release
  packaging pass -RequireHelper so a bundle can never silently ship
  without the service binary.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\package-cores.ps1
  cargo build --release -p cyber6-helper --locked
  powershell -ExecutionPolicy Bypass -File scripts\package-cores.ps1 -RequireHelper
  npm run tauri -- build --bundles nsis
#>
[CmdletBinding()]
param(
    [switch]$RequireHelper,
    [string]$HelperExe = $env:CYBER6_HELPER_EXE
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$Root = Split-Path -Parent $PSScriptRoot
$BinDir = Join-Path $Root 'resources\cores\bin'
$LicensesDir = Join-Path $Root 'resources\cores\licenses'
$ManifestPath = Join-Path $Root 'resources\cores\manifest.json'
$SidecarDir = Join-Path $Root 'src-tauri\binaries'
$SidecarPath = Join-Path $SidecarDir 'Cyber6Helper-x86_64-pc-windows-msvc.exe'
if (-not $HelperExe) {
    $HelperExe = Join-Path $Root 'target\release\Cyber6Helper.exe'
}

# Must stay in sync with bundle.resources in src-tauri\tauri.conf.json.
$CoreFiles = @(
    'xray.exe', 'sing-box.exe', 'usque.exe', 'hev-socks5-tunnel.exe',
    'wintun.dll', 'libcronet.dll', 'geoip.dat', 'geosite.dat'
)
$LicenseFiles = @(
    'xray-LICENSE.txt', 'sing-box-lx-LICENSE.txt', 'usque-LICENSE.txt',
    'wintun-LICENSE.txt', 'hev-socks5-tunnel-LICENSE.txt'
)

function Assert-BundleFile([string]$Path, [string]$What) {
    if (-not (Test-Path $Path)) {
        throw "$What missing: $Path (fetch-cores did not produce it; refusing to stage an incomplete bundle)"
    }
    $item = Get-Item $Path
    if ($item.Length -eq 0) {
        throw "$What is empty: $Path"
    }
    if ($Path -match '\.(exe|dll)$') {
        $bytes = [IO.File]::ReadAllBytes($Path)
        if ($bytes.Length -lt 2 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
            throw "$What is not a PE image (no MZ header): $Path"
        }
    }
    Write-Host ("  ok {0} ({1:N0} bytes)" -f $Path, $item.Length)
}

Write-Host '== Fetching pinned cores (SHA-256 verified) =='
& (Join-Path $PSScriptRoot 'fetch-cores.ps1')

Write-Host '== Verifying bundle resource set =='
foreach ($file in $CoreFiles) {
    Assert-BundleFile (Join-Path $BinDir $file) "core binaries\$file"
}
foreach ($file in $LicenseFiles) {
    Assert-BundleFile (Join-Path $LicensesDir $file) "license licenses\$file"
}
Assert-BundleFile $ManifestPath 'licenses\cores-manifest.json (resources\cores\manifest.json)'

Write-Host '== Staging Cyber6Helper sidecar =='
if (Test-Path $HelperExe) {
    Assert-BundleFile $HelperExe 'helper source'
    New-Item -ItemType Directory -Force -Path $SidecarDir | Out-Null
    Copy-Item -Force $HelperExe $SidecarPath
    Assert-BundleFile $SidecarPath 'staged sidecar'
    Write-Host "  Cyber6Helper.exe will install beside Cyber6.exe (service binary)."
} elseif ($RequireHelper) {
    throw "Cyber6Helper.exe not found at $HelperExe. Build it first: cargo build --release -p cyber6-helper --locked"
} else {
    Write-Warning "Cyber6Helper.exe not found at $HelperExe; cores staged only. Build the helper and re-run with -RequireHelper before 'tauri build'."
}

Write-Host ''
Write-Host 'Bundle staging ready. Install layout:'
Write-Host '  Cyber6.exe, Cyber6Helper.exe'
Write-Host '  binaries\{xray.exe,sing-box.exe,usque.exe,hev-socks5-tunnel.exe,wintun.dll,libcronet.dll,geoip.dat,geosite.dat}'
Write-Host '  licenses\{*-LICENSE.txt,cores-manifest.json}'
