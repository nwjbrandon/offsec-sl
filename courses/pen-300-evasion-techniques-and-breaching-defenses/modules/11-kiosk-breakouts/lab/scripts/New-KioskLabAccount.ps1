<#
  New-KioskLabAccount.ps1 - create the restricted, standard-user account you will lock down.
  Run as admin on YOUR OWN VM. Creates a local 'KioskUser' in a 'Kiosk' group so policy and
  AppLocker rules can be scoped to the group rather than machine-wide. Idempotent.

  This only provisions the account; Set-AssignedAccessKiosk.ps1 / Harden-Kiosk.ps1 lock it down.
#>
[CmdletBinding()]
param(
    [string]$UserName  = 'KioskUser',
    [string]$GroupName = 'Kiosk',
    [securestring]$Password = (ConvertTo-SecureString 'Kiosk-Lab-Pass1!' -AsPlainText -Force)
)

if (-not (Get-LocalGroup -Name $GroupName -ErrorAction SilentlyContinue)) {
    New-LocalGroup -Name $GroupName -Description 'Restricted kiosk accounts (PEN-300 M11 lab)' | Out-Null
    Write-Host "[+] Created group $GroupName"
}

if (-not (Get-LocalUser -Name $UserName -ErrorAction SilentlyContinue)) {
    New-LocalUser -Name $UserName -Password $Password -FullName 'Kiosk Lab User' `
        -Description 'Standard-user kiosk account (PEN-300 M11 lab)' -PasswordNeverExpires | Out-Null
    Write-Host "[+] Created user $UserName (standard user)"
} else {
    Write-Host "[=] User $UserName already exists"
}

# Standard user ONLY - never add to Administrators. Remove from Users is not needed.
Add-LocalGroupMember -Group $GroupName -Member $UserName -ErrorAction SilentlyContinue
Write-Host "[+] $UserName is a member of $GroupName (standard user, NOT admin)"
Write-Host "[i] Log in as $UserName for the audit exercises. Admin tokens bypass the lockdown."
