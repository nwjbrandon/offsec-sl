<#
.SYNOPSIS
    SOC-200 Module 12 - deploy an Active Directory HONEY OBJECT (honeytoken) for recon detection.

.DESCRIPTION
    Turns a decoy account into a high-fidelity tripwire. It:
      1. (optionally) creates a DISABLED decoy service account that looks tempting to an attacker
         (adminCount, a juicy description, a servicePrincipalName so it shows up in SPN scans),
      2. puts a *read* audit ACE (SACL) on it so that ANY directory read of the object emits
         Security event 4662 on the DC.
    Because the account is used NOWHERE and logs on NOWHERE, there is no legitimate reason to read
    it: a single 4662 referencing it is reconnaissance by construction (detection rule R2).

    This is a DEFENSIVE control. The account is created DISABLED with a long random password and is
    never a usable credential. Run on a DC (or a box with RSAT) in a lab domain you OWN, as an
    account that can write the SACL (Domain Admin or delegated).

.PARAMETER Identity
    sAMAccountName of the decoy. Default: svc_backup_decoy (matches the sample logs).

.PARAMETER OUPath
    Distinguished name of the OU to create the decoy in (must already exist).

.PARAMETER CreateAccount
    Also create the disabled decoy account. Omit if the decoy already exists and you only want the SACL.

.EXAMPLE
    .\Set-HoneyObject.ps1 -CreateAccount -OUPath "OU=ServiceAccounts,DC=corp,DC=local"

.NOTES
    Prereqs: 'auditpol /set /subcategory:"Directory Service Access" /success:enable' on all DCs,
    or the matching Advanced Audit Policy GPO. Pin: Windows Server 2019/2022, RSAT AD module.
#>
[CmdletBinding()]
param(
    [string]$Identity = "svc_backup_decoy",
    [string]$OUPath = "OU=ServiceAccounts,DC=corp,DC=local",
    [switch]$CreateAccount
)

Import-Module ActiveDirectory -ErrorAction Stop

if ($CreateAccount -and -not (Get-ADUser -Filter "sAMAccountName -eq '$Identity'" -ErrorAction SilentlyContinue)) {
    $pw = [System.Web.Security.Membership]::GeneratePassword(32, 8) 2>$null
    if (-not $pw) { $pw = -join ((33..126) | Get-Random -Count 32 | ForEach-Object { [char]$_ }) }
    New-ADUser -Name $Identity -SamAccountName $Identity -Path $OUPath `
        -AccountPassword (ConvertTo-SecureString $pw -AsPlainText -Force) `
        -Enabled $false `
        -Description "Service account - nightly backup (do not disable)" `
        -OtherAttributes @{ adminCount = 1; servicePrincipalName = "BACKUP/backup.corp.local" }
    Write-Host "[honey] created DISABLED decoy $Identity (unusable; password discarded)" -ForegroundColor Green
}

# Place the audit (SACL) ACE: audit 'Everyone' for ReadProperty on the decoy -> fires 4662 on any read.
$user = Get-ADUser -Identity $Identity -ErrorAction Stop
$dn = "AD:\" + $user.DistinguishedName
$acl = Get-Acl -Path $dn -Audit
$everyone = New-Object System.Security.Principal.SecurityIdentifier("S-1-1-0")  # Everyone
$ace = New-Object System.DirectoryServices.ActiveDirectoryAuditRule(
    $everyone,
    [System.DirectoryServices.ActiveDirectoryRights]::ReadProperty,
    [System.Security.AccessControl.AuditFlags]::Success,
    [System.DirectoryServices.ActiveDirectorySecurityInheritance]::None
)
$acl.AddAuditRule($ace)
Set-Acl -Path $dn -AclObject $acl
Write-Host "[honey] SACL set on $($user.DistinguishedName)" -ForegroundColor Green
Write-Host "[honey] Verify DS auditing is on:  auditpol /get /subcategory:""Directory Service Access""" -ForegroundColor Yellow
Write-Host "[honey] Now ANY read of $Identity should produce Security 4662 on the DC == tripwire (rule R2)." -ForegroundColor Yellow
