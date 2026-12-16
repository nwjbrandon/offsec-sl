<#
.SYNOPSIS
    Game-master helper for the Module 18 "Trying Harder" mock exam. Plants the Windows objective flags
    described in flags.manifest on the host it is run on. Benign: it only writes small text files
    containing random tokens and tightens their NTFS ACLs so each flag requires its intended access to read.

.DESCRIPTION
    Run this ONCE per Windows host, as a lab administrator, after you have hardened and snapshotted the lab.
    It reads flags.manifest, selects the lines whose 'host' matches this computer's name (or the -Host you
    pass), generates a fresh random token per flag, writes it to the manifest path, and restricts the ACL
    per the 'required_access' column. It does not install software, change defences, or touch the network.

    This is a reference/author script kept deliberately simple and readable. Review it before running it -
    never run a script you have not read, even in your own lab. ACL mapping below is best-effort; confirm
    the resulting permissions match the intent for YOUR build and adjust principals to your domain.

.PARAMETER Manifest
    Path to flags.manifest. Default: .\flags.manifest

.PARAMETER Host
    Override the host match (defaults to $env:COMPUTERNAME). Lets you dry-run another host's lines.

.PARAMETER EntryUser
    The domain user your initial-access lure will run as; substituted for <entry-user> in FLAG1's path.

.PARAMETER SqlServiceAccount
    The MSSQL service account (DOMAIN\svc or 'NT SERVICE\MSSQLSERVER'); used for FLAG3's ACL.

.PARAMETER WhatIf
    Show what would be written without writing anything.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\place-flags.ps1 -Manifest .\flags.manifest `
        -EntryUser 'SEVENKINGDOMS\robert.baratheon' -SqlServiceAccount 'SEVENKINGDOMS\svc_mssql'
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$Manifest = ".\flags.manifest",
    [string]$Host = $env:COMPUTERNAME,
    [string]$EntryUser = "SEVENKINGDOMS\robert.baratheon",
    [string]$SqlServiceAccount = "NT SERVICE\MSSQLSERVER"
)

function New-FlagToken {
    # 32 hex chars; random, so you cannot guess a flag without reading it where it lives.
    -join ((1..16) | ForEach-Object { '{0:x2}' -f (Get-Random -Minimum 0 -Maximum 256) })
}

function Set-FlagAcl {
    param([string]$Path, [string]$RequiredAccess)

    # Map the manifest's required_access to a principal that should be the ONLY non-admin reader.
    # Administrators + SYSTEM always retain access (you are the game master and need to reset).
    $principal = switch ($RequiredAccess) {
        "entry-domain-user" { $EntryUser }
        "local-system"      { "NT AUTHORITY\SYSTEM" }
        "sql-service"       { $SqlServiceAccount }
        "domain-admin"      { "$($env:USERDOMAIN)\Domain Admins" }
        "enterprise-admin"  { "$($env:USERDOMAIN)\Enterprise Admins" }
        "essos-privileged"  { "ESSOS\Domain Admins" }
        default             { $null }
    }

    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl = Get-Acl $Path
    $acl.SetAccessRuleProtection($true, $false)   # break inheritance; explicit ACEs only
    $acl.Access | ForEach-Object { [void]$acl.RemoveAccessRule($_) }

    foreach ($p in @("BUILTIN\Administrators", "NT AUTHORITY\SYSTEM")) {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            $p, "FullControl", "Allow")))
    }
    if ($principal -and $principal -ne "NT AUTHORITY\SYSTEM") {
        try {
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
                $principal, "Read", "Allow")))
        } catch {
            Write-Warning "Could not add read ACE for '$principal' on $Path - add it manually: $_"
        }
    }
    Set-Acl -Path $Path -AclObject $acl
}

if (-not (Test-Path $Manifest)) { throw "Manifest not found: $Manifest" }

$lines = Get-Content $Manifest | Where-Object { $_ -and ($_ -notmatch '^\s*#') -and ($_ -notmatch '^\s*\[') }
$placed = 0

foreach ($line in $lines) {
    $f = $line -split '\s*\|\s*'
    if ($f.Count -lt 6) { continue }
    $id = $f[0]; $os = $f[2]; $host = $f[3]; $path = $f[4]; $access = $f[5]
    if ($os -ne "windows") { continue }
    if ($host -ne $Host)   { continue }

    $path = $path -replace '<entry-user>', ($EntryUser -replace '^[^\\]+\\', '')
    $dir  = Split-Path $path -Parent
    $token = New-FlagToken
    $content = "OSEP-MOCK-${id}:${token}"

    if ($PSCmdlet.ShouldProcess($path, "write $id and restrict ACL ($access)")) {
        if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        Set-Content -Path $path -Value $content -Encoding ASCII -Force
        Set-FlagAcl -Path $path -RequiredAccess $access
        Write-Host "[+] Placed $id at $path (reader: $access)"
        $placed++
    }
}

Write-Host "`nDone. Placed $placed flag(s) on $Host. Do NOT read their contents now - retrieve them through the chain."
Write-Host "Tip: keep a copy of the generated values OFF the lab (e.g. on the host you run this from) so you can self-verify a capture."
