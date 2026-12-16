<#
  Reset-Lab.ps1 - elevated. Undoes the lab's changes and returns the VM toward its pre-lab state.
  Restoring your clean snapshot is always the most reliable reset; this script is the manual path.

  It: uninstalls Sysmon; disables the ASR LSASS rule; removes RunAsPPL / Credential Guard registry
  configuration (so LSASS returns to non-PPL on next reboot); re-asserts WDigest=0; and leaves
  auditpol settings in place (they are harmless telemetry - remove manually if you must).

  RunAsPPL / Credential Guard removal only takes effect AFTER REBOOT.

  Usage:  .\Reset-Lab.ps1
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Continue'

Write-Host '[*] Uninstalling Sysmon...' -ForegroundColor Cyan
sysmon -u 2>$null | Out-Null

Write-Host '[*] Disabling ASR LSASS rule...' -ForegroundColor Cyan
try { Add-MpPreference -AttackSurfaceReductionRules_Ids '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' -AttackSurfaceReductionRules_Actions Disabled } catch {}

Write-Host '[*] Removing RunAsPPL (effective after reboot)...' -ForegroundColor Cyan
Remove-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name RunAsPPL -ErrorAction SilentlyContinue
Remove-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name RunAsPPLBoot -ErrorAction SilentlyContinue

Write-Host '[*] Removing Credential Guard / VBS configuration (effective after reboot)...' -ForegroundColor Cyan
Remove-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\CredentialGuard' -Recurse -ErrorAction SilentlyContinue
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard' EnableVirtualizationBasedSecurity 0 -Type DWord -ErrorAction SilentlyContinue

Write-Host '[*] Re-asserting WDigest UseLogonCredential=0 (safe default)...' -ForegroundColor Cyan
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' UseLogonCredential 0 -Type DWord -ErrorAction SilentlyContinue

Write-Host "`n[+] Reset done. REBOOT to drop PPL/Credential Guard. Delete any compiled probe binaries." -ForegroundColor Green
Write-Host "    auditpol settings were left enabled (telemetry only). Restore your clean snapshot for a full reset." -ForegroundColor Green
