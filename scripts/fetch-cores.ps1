<#
.SYNOPSIS
  Fetch the pinned official Windows x64 cores (resources/cores/manifest.json),
  verify every archive's SHA-256 (hard failure on mismatch), extract the
  listed binaries to resources/cores/bin/ and copy license files to
  resources/cores/licenses/.

  Archives are cached in resources/cores/archives/ (git-ignored); a cached
  archive whose hash does not match the manifest is a hard failure, never
  silently re-downloaded. Run from anywhere; paths resolve from this script.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$Root = Split-Path -Parent $PSScriptRoot
$CoresDir = Join-Path $Root 'resources\cores'
$ManifestPath = Join-Path $CoresDir 'manifest.json'
$BinDir = Join-Path $CoresDir 'bin'
$LicensesDir = Join-Path $CoresDir 'licenses'
$ArchivesDir = Join-Path $CoresDir 'archives'

if (-not (Test-Path $ManifestPath)) { throw "manifest not found: $ManifestPath" }
$Manifest = Get-Content -Raw $ManifestPath | ConvertFrom-Json

foreach ($dir in @($BinDir, $LicensesDir, $ArchivesDir)) {
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
}

function Get-Sha256Hex([byte[]]$Bytes) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Assert-Hash([byte[]]$Bytes, [string]$Expected, [string]$What) {
    $actual = Get-Sha256Hex $Bytes
    if ($actual -ne $Expected.ToLowerInvariant()) {
        throw "SHA-256 mismatch for $What`n  expected $Expected`n  actual   $actual`n  refusing to continue"
    }
}

function Read-ZipMember([string]$ArchivePath, [string]$Member) {
    # Member names in the manifest use '/'; some upstream zips (hev) store
    # backslash-separated names, so compare normalized.
    $want = $Member.Replace('\', '/')
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($ArchivePath)
    try {
        foreach ($entry in $zip.Entries) {
            if ($entry.FullName.Replace('\', '/') -eq $want) {
                $stream = $entry.Open()
                try {
                    $ms = New-Object System.IO.MemoryStream
                    $stream.CopyTo($ms)
                    return $ms.ToArray()
                } finally { $stream.Dispose() }
            }
        }
    } finally { $zip.Dispose() }
    throw "member '$Member' not found in $ArchivePath"
}

function Write-OutputFile([string]$BaseDir, [string]$Output, [byte[]]$Bytes) {
    if ($Output -match '\.\.' -or [IO.Path]::IsPathRooted($Output)) {
        throw "unsafe output path in manifest: $Output"
    }
    $dest = Join-Path $BaseDir $Output
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dest) | Out-Null
    [IO.File]::WriteAllBytes($dest, $Bytes)
    Write-Host "  -> $dest ($($Bytes.Length) bytes)"
}

foreach ($core in $Manifest.cores) {
    $arc = $core.archive
    $archivePath = Join-Path $ArchivesDir $arc.fileName
    if (-not (Test-Path $archivePath)) {
        Write-Host "downloading $($core.id) $($core.version): $($arc.url)"
        $tmp = "$archivePath.part"
        Invoke-WebRequest -Uri $arc.url -OutFile $tmp
        Move-Item -Force $tmp $archivePath
    }
    Assert-Hash ([IO.File]::ReadAllBytes($archivePath)) $arc.sha256 $arc.fileName
    Write-Host "verified $($arc.fileName) sha256=$($arc.sha256)"

    foreach ($item in $core.extract) {
        $bytes = Read-ZipMember $archivePath $item.member
        Write-Host "  $($item.member)"
        Write-OutputFile $BinDir $item.output $bytes
    }

    $lic = $core.license
    if ($lic.PSObject.Properties.Name -contains 'member') {
        $licBytes = Read-ZipMember $archivePath $lic.member
    } else {
        $tmp = Join-Path $LicensesDir ($lic.output + '.part')
        Invoke-WebRequest -Uri $lic.url -OutFile $tmp
        $licBytes = [IO.File]::ReadAllBytes($tmp)
        Remove-Item $tmp
    }
    Assert-Hash $licBytes $lic.sha256 "license for $($core.id)"
    Write-Host "  license"
    Write-OutputFile $LicensesDir $lic.output $licBytes
}

Write-Host "Windows cores ready in $BinDir"
