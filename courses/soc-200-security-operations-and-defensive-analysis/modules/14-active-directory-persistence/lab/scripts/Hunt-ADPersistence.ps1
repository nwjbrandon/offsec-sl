<#
.SYNOPSIS
    SOC-200 Module 14 — READ-ONLY Active Directory persistence / dominance hunter.

.DESCRIPTION
    Detection tooling only. This script READS telemetry and flags the indicators taught in content.md
    (rules R1-R9). It performs NO offensive action: it does not forge tickets, run DCSync, change ACLs,
    or modify anything. Two modes:

      -Path <dir>    Parse the synthetic sample logs in lab/samples/ (Track B, no domain needed).
      -Live          Query the LOCAL Domain Controller's Security log via Get-WinEvent (Track A).

    It is intentionally simple string/field matching so you can read and adapt it; it is a teaching
    aid, not a production detection. Treat every hit as a lead to triage, not a verdict.

.EXAMPLE
    .\Hunt-ADPersistence.ps1 -Path ..\samples
.EXAMPLE
    .\Hunt-ADPersistence.ps1 -Live        # run elevated on a lab DC you own
#>
[CmdletBinding(DefaultParameterSetName = 'Path')]
param(
    [Parameter(ParameterSetName = 'Path', Mandatory)]
    [string]$Path,

    [Parameter(ParameterSetName = 'Live', Mandatory)]
    [switch]$Live,

    # Actors that may legitimately produce replication 4662 — allowlist by name/pattern.
    # In production, allowlist by SID, not by name.
    [string[]]$ReplicationAllowList = @('DC01$', 'DC02$', 'MSOL_', 'AAD_', 'ADSync')
)

$replGuids = @{
    '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2' = 'DS-Replication-Get-Changes'
    '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' = 'DS-Replication-Get-Changes-All'
    '89e95b76-444d-4c62-991a-0facbeda640c' = 'DS-Replication-Get-Changes-In-Filtered-Set'
}

function Write-Hit($rule, $tid, $detail) {
    [pscustomobject]@{ Rule = $rule; ATTACK = $tid; Detail = $detail }
}

# ----- Load events as plain text blocks -------------------------------------------------
$blocks = @()
if ($PSCmdlet.ParameterSetName -eq 'Path') {
    Get-ChildItem -Path $Path -Filter '*.log' | ForEach-Object {
        $raw = Get-Content -Raw -LiteralPath $_.FullName
        # split on blank lines into per-event blocks, drop comment-only blocks
        $raw -split "(\r?\n){2,}" | Where-Object { $_ -match 'EID=' } | ForEach-Object { $blocks += $_ }
    }
} else {
    $ids = 4662, 4768, 4769, 5136, 5137, 4742, 4780, 4739, 4673, 4624
    Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = $ids } -ErrorAction SilentlyContinue |
        ForEach-Object { $blocks += ("EID=$($_.Id) " + $_.TimeCreated.ToUniversalTime().ToString('o') + "`n" + $_.Message) }
}

$hits = @()

foreach ($b in $blocks) {

    $eid  = if ($b -match 'EID=(\d+)') { [int]$Matches[1] } else { 0 }
    $user = if ($b -match 'SubjectUserName=([^\s]+)') { $Matches[1] } `
            elseif ($b -match 'TargetUserName=([^\s@]+)') { $Matches[1] } else { '' }

    switch ($eid) {

        # R1 DCSync: 4662 with a replication GUID from a non-allowlisted actor
        4662 {
            $guid = ($replGuids.Keys | Where-Object { $b -match $_ })
            if ($guid) {
                $allowed = $ReplicationAllowList | Where-Object { $user -like "$_*" -or $user -eq $_ }
                if (-not $allowed) {
                    $hits += Write-Hit 'R1 DCSync' 'T1003.006' "4662 replication by non-DC '$user' ($($replGuids[$guid[0]]))"
                }
            }
        }

        # R5/R6/R8 directory-change backdoors
        5136 {
            if ($b -match 'ObjectDN=DC=[^,]+,DC=\w+\s' -and $b -match 'nTSecurityDescriptor' -and ($replGuids.Keys | Where-Object { $b -match $_ })) {
                $hits += Write-Hit 'R5 Replication-right grant' 'T1222 -> T1003.006' "5136 domain-head DACL grants replication right (actor '$user')"
            }
            if ($b -match 'AdminSDHolder' -and $b -match 'nTSecurityDescriptor') {
                $hits += Write-Hit 'R6 AdminSDHolder backdoor' 'T1098.007' "5136 nTSecurityDescriptor on AdminSDHolder (actor '$user')"
            }
            if ($b -match 'groupPolicyContainer') {
                $hits += Write-Hit 'R8 GPO modification' 'T1484.001' "5136 groupPolicyContainer modified (actor '$user')"
            }
        }

        # R7 DCShadow: rogue nTDSDSA object
        5137 {
            if ($b -match 'nTDSDSA') {
                $hits += Write-Hit 'R7 Rogue DC (DCShadow)' 'T1207' "5137 nTDSDSA/server object created (actor '$user')"
            }
        }

        # R7 DCShadow: DRS/GC SPNs on a computer account
        4742 {
            if ($b -match 'E3514235-4B06-11D1-AB04-00C04FC2DCD2' -or $b -match 'ServicePrincipalNames=[\s\S]*GC/') {
                $hits += Write-Hit 'R7 Rogue DC (DCShadow)' 'T1207' "4742 DRS/GC SPNs added to computer '$user'"
            }
        }

        # R2 golden-ticket supporting tell: RC4 TGS
        4769 {
            if ($b -match 'TicketEncryptionType=0x17') {
                $hits += Write-Hit 'R2 Golden ticket (RC4 TGS)' 'T1558.001' "4769 RC4 (0x17) for '$user' — verify a matching 4768 exists"
            }
        }

        # R9 Skeleton Key hint (if Sysmon 10 / 4663 fed in): LSASS access on a DC
        4663 {
            if ($b -match 'lsass\.exe') {
                $hits += Write-Hit 'R9 Skeleton Key (LSASS access on DC)' 'T1556' "LSASS object access by non-system process"
            }
        }
    }
}

# ----- R2/R3 correlation: 4769 with no matching 4768; 4624(Kerberos) with no 4769 ------
$princ4768 = $blocks | Where-Object { $_ -match 'EID=4768' } |
    ForEach-Object { if ($_ -match 'TargetUserName=([^\s@]+)') { $Matches[1].ToLower() } }
$blocks | Where-Object { $_ -match 'EID=4769' } | ForEach-Object {
    if ($_ -match 'TargetUserName=([^\s@]+)') {
        $p = $Matches[1].ToLower()
        if ($p -notin $princ4768) {
            $hits += Write-Hit 'R2 Golden ticket (TGS w/o AS-REQ)' 'T1558.001' "4769 for '$p' has NO preceding 4768 — forged TGT"
        }
    }
}

if ($hits) {
    Write-Host "`n[!] AD persistence / dominance indicators (leads to triage, not verdicts):`n" -ForegroundColor Yellow
    $hits | Sort-Object Rule | Format-Table -AutoSize
    Write-Host "`nNote: R3 silver-ticket (a member-server 4624/Kerberos with NO DC 4769) needs cross-host"
    Write-Host "correlation — compare FS01 4624 logons against DC01 4769 issuance by hand (see Exercise 4)."
} else {
    Write-Host "No indicators matched. Verify audit policy (lab/audit/) and that DC logs are present." -ForegroundColor Green
}
