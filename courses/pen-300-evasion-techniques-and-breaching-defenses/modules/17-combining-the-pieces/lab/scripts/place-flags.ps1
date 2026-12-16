#requires -Version 5.1
<#
.SYNOPSIS
    Game-master helper for the PEN-300 Module 17 capstone. Plants the Windows objective flags on
    hosts you own, reading locations from flags.manifest. BENIGN: it only writes small text files
    with random tokens into the documented paths. It performs NO attack of any kind.

.DESCRIPTION
    Run this during lab SETUP, as administrator/SYSTEM on each Windows GOAD host (or remotely via your
    lab's admin credentials), to create flag1/2/4/5 where the engagement brief expects them. Each flag
    value is a fresh random token so you cannot memorise it; capture = reading the file through the
    attack chain at the required access level.

    This script is for YOUR OWN lab hosts only. Do not run it anywhere you are not the owner.

.PARAMETER Manifest
    Path to flags.manifest (default: alongside this script).

.PARAMETER HostRole
    Which manifest host-role this machine is (e.g. 'castelblack', 'kingslanding', 'meereen').
    Only flags whose host column contains this string are planted here.

.EXAMPLE
    .\place-flags.ps1 -HostRole castelblack
#>
[CmdletBinding()]
param(
    [string]$Manifest = (Join-Path $PSScriptRoot 'flags.manifest'),
    [Parameter(Mandatory)][string]$HostRole
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Test-Path $Manifest)) { throw "Manifest not found: $Manifest" }

function New-FlagToken {
    # 24 random hex chars; prefixed so it is obviously a lab flag
    "PEN300-M17{" + (-join ((1..24) | ForEach-Object { '{0:x}' -f (Get-Random -Max 16) })) + "}"
}

$planted = 0
Get-Content -LiteralPath $Manifest | ForEach-Object {
    $line = $_.Trim()
    if ($line -eq '' -or $line.StartsWith('#')) { return }

    $cols = $line.Split('|') | ForEach-Object { $_.Trim() }
    if ($cols.Count -lt 4) { return }

    $id      = $cols[0]
    $hostCol = $cols[1]     # note: $host is a reserved automatic variable, do not reuse it
    $path    = $cols[2]

    # only Windows paths, and only for this host role
    if ($path -notmatch '^[A-Za-z]:\\')  { return }
    if ($hostCol -notlike "*$HostRole*") { return }
    if ($path -like '*<SQL data dir>*') {
        Write-Warning "$id uses a SQL data dir placeholder; edit the manifest with your instance's data path, then re-run."
        return
    }

    $dir = Split-Path -Parent $path
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }

    $token = New-FlagToken
    Set-Content -LiteralPath $path -Value $token -Encoding ASCII -Force
    Write-Host "[+] planted $id -> $path"
    $planted++
}

if ($planted -eq 0) {
    Write-Warning "No flags matched host role '$HostRole'. Check the manifest host column."
} else {
    Write-Host "[+] done: $planted flag(s) planted on '$HostRole'. Do not read their values now."
}
