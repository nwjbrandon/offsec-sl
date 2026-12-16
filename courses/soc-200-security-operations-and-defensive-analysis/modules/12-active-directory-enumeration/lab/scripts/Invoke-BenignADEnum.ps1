<#
.SYNOPSIS
    SOC-200 Module 12 (Active Directory Enumeration, detection) - Track A benign generator.

.DESCRIPTION
    Runs ONLY built-in, READ-ONLY directory queries against a lab domain you OWN, so that the
    same telemetry an attacker's recon produces (4662 on the DC, 5145 on member hosts, 4688 for
    the discovery binaries, LDAP-client / 1644 search records) appears for you to detect. It
    creates nothing, changes nothing, and deletes nothing in the directory. It is NOT an attack
    tool and ships no collector - it is a deliberate, authorised telemetry-generation step.

    Run it on a domain-joined box in your lab AFTER you have:
      1. Enabled 'Audit Directory Service Access' (Success) on the DC(s)  [see README].
      2. Enabled 'Audit Detailed File Share' + 'Audit Process Creation' (with command line).
      3. Placed the honey-object SACL with .\..\sacl\Set-HoneyObject.ps1.

.PARAMETER TargetHosts
    One or more lab member hosts YOU OWN to session/share-enumerate (technique 2/3).

.EXAMPLE
    .\Invoke-BenignADEnum.ps1 -TargetHosts FS01,SQL01,WS02

.NOTES
    Pin: Windows Server 2019/2022 DC + Windows 10/11 client, RSAT AD PowerShell module,
    PowerShell 5.1+. Legal targets only: your own lab (a one-DC lab or the freely licensed GOAD).
#>
[CmdletBinding()]
param(
    [string[]]$TargetHosts = @()
)

$ErrorActionPreference = 'Continue'
function Note($m) { Write-Host "[benign-enum] $m" -ForegroundColor Cyan }

Note "All queries below are READ-ONLY. Watch the DC Security log (4662) and the member hosts (5145)."

# -- Technique 1: LDAP enumeration of users / groups / computers (T1087.002/T1069.002/T1018) --
Note "LDAP: enumerate users, groups, computers (broad subtree reads)"
if (Get-Module -ListAvailable ActiveDirectory) {
    Import-Module ActiveDirectory -ErrorAction SilentlyContinue
    Get-ADUser     -Filter * -Properties memberOf,adminCount,description,servicePrincipalName |
        Select-Object -First 5 sAMAccountName | Out-Host
    Get-ADGroup    -Filter * -Properties member | Select-Object -First 5 Name | Out-Host
    Get-ADComputer -Filter * -Properties operatingSystem | Select-Object -First 5 Name | Out-Host
} else {
    Note "RSAT AD module absent; using built-in dsquery instead"
    dsquery user  -limit 0
    dsquery group -limit 0
}

# -- Technique 2: SAMR account/group enumeration over \samr (T1087/T1069) --
Note "SAMR: domain users and 'Domain Admins' membership (via net.exe / \samr pipe)"
net user /domain
net group "Domain Admins" /domain

# -- Technique 4: SPN scanning (T1046 / Kerberoast prep) - LDAP read only, no ticket request --
Note "SPN scan: setspn -Q (reads servicePrincipalName; will read the honey SPN -> expect a 4662 tripwire)"
setspn -Q */*

# -- Technique 5: domain trust / DC discovery (T1482) --
Note "Trusts: nltest /domain_trusts"
nltest /domain_trusts /all_trusts
nltest /dclist:$env:USERDNSDOMAIN

# -- Technique 3: session / share enumeration against hosts you own (T1033/T1049/T1135) --
foreach ($h in $TargetHosts) {
    Note "Session/share enum against $h (\srvsvc pipe) - expect 4624 type 3 + 5145 on $h"
    try { Get-SmbSession -CimSession $h -ErrorAction Stop | Out-Host } catch { net view "\\$h" /all }
}

Note "Done. Now hunt: on the DC, Get-WinEvent Security 4662 grouped by ClientIP; on each target,"
Note "5145 where RelativeTargetName in {samr,srvsvc,lsarpc}; and confirm the honey-object 4662 fired."
