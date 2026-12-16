<#
  Setup-DC.ps1 - provisions DC01 as the domain controller for the lab.local lab domain, then
  seeds the OU / users / groups the exercises use and turns on the lateral-movement audit baseline.
  Idempotent: safe to re-run. Runs under Vagrant's elevated WinRM session. Everything is LOCAL to
  the lab you own - no internet, no external accounts.

  LAB PASSWORDS ARE INTENTIONALLY WEAK AND PUBLIC - this is a throwaway, isolated, host-only lab.
  NEVER reuse these anywhere real.
#>
#Requires -Version 5.1
param(
  [string]$DomainName   = 'lab.local',
  [string]$NetbiosName  = 'LAB',
  [string]$SafeModePw   = 'LabDSRM!2024',
  [string]$LabUserPw    = 'LabPassw0rd!2024'
)
$ErrorActionPreference = 'Stop'
function Log($m){ Write-Host "[Setup-DC] $m" -ForegroundColor Cyan }

# ---- 1. Install AD DS + promote (only if not already a DC) -------------------
if (-not (Get-WindowsFeature AD-Domain-Services).Installed) {
  Log "Installing AD-Domain-Services role..."
  Install-WindowsFeature AD-Domain-Services -IncludeManagementTools | Out-Null
}
$isDC = (Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4
if (-not $isDC) {
  Log "Promoting to domain controller for $DomainName (host will reboot)..."
  Import-Module ADDSDeployment
  Install-ADDSForest -DomainName $DomainName -DomainNetbiosName $NetbiosName `
    -SafeModeAdministratorPassword (ConvertTo-SecureString $SafeModePw -AsPlainText -Force) `
    -InstallDns -Force -NoRebootOnCompletion:$false
  return   # reboot completes the promotion; Vagrant re-runs provisioning after reboot
}

# ---- 2. Seed OU / users / groups (post-promotion) ----------------------------
Import-Module ActiveDirectory
$sec = ConvertTo-SecureString $LabUserPw -AsPlainText -Force
if (-not (Get-ADOrganizationalUnit -Filter "Name -eq 'Lab'" -ErrorAction SilentlyContinue)) {
  New-ADOrganizationalUnit -Name 'Lab' -Path (Get-ADDomain).DistinguishedName
}
$ou = "OU=Lab,$((Get-ADDomain).DistinguishedName)"

# svc-admin: a domain user who is LOCAL ADMIN on the member workstations (added by Setup-Member).
# This is the account you move laterally WITH - never the Domain Admin (tiered-admin discipline).
foreach ($u in @(
    @{Name='svc-admin'; Display='Lab Service Admin'},
    @{Name='alice';     Display='Alice Analyst'},
    @{Name='bob';       Display='Bob Builder'})) {
  if (-not (Get-ADUser -Filter "SamAccountName -eq '$($u.Name)'" -ErrorAction SilentlyContinue)) {
    New-ADUser -Name $u.Display -SamAccountName $u.Name -AccountPassword $sec `
      -Enabled $true -PasswordNeverExpires $true -Path $ou
    Log "Created user $($u.Name)"
  }
}

# ---- 3. Audit baseline on the DC (Kerberos/NTLM + logon events) --------------
Log "Enabling audit baseline (logon, account logon, process creation)..."
auditpol /set /subcategory:"Logon"                 /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Kerberos Authentication Service"   /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Kerberos Service Ticket Operations" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Credential Validation" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Process Creation"      /success:enable | Out-Null

Log "DC provisioning complete. Domain: $DomainName  Lab OU seeded. svc-admin / alice / bob created."
