<#
  Enable-CredentialProtections.ps1 - elevated. Turns ON this module's detection sources and
  protections on a VM YOU OWN. SNAPSHOT FIRST - RunAsPPL and Credential Guard change boot behaviour
  and can expose driver incompatibilities. Everything here is a documented Microsoft hardening
  setting; nothing offensive runs.

  What it does (idempotent):
    [audit]   enables Process Creation + command line, Handle Manipulation, Registry, File System
              auditing (Security 4688 w/ cmdline, 4656/4663) so hive/LSASS access is logged.
    [wdigest] sets UseLogonCredential=0 (no plaintext passwords cached in LSASS).
    [asr]     enables Defender ASR 'Block credential stealing from LSASS'.
    [ppl]     sets RunAsPPL=1 (LSASS as Protected Process Light). TAKES EFFECT AFTER REBOOT.
    [cg]      (optional -CredentialGuard) configures VBS + Credential Guard via registry.
              TAKES EFFECT AFTER REBOOT and only if the hardware/firmware supports VBS.

  It does NOT read, dump or open any credential store. Use Reset-Lab.ps1 to undo.

  Usage:   .\Enable-CredentialProtections.ps1 [-CredentialGuard]
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
param([switch]$CredentialGuard)
$ErrorActionPreference = 'Stop'

Write-Host '[*] SNAPSHOT the VM before continuing. Ctrl+C now if you have not.' -ForegroundColor Yellow
Start-Sleep -Seconds 2

Write-Host '[audit] enabling object/process/registry auditing...' -ForegroundColor Cyan
auditpol /set /subcategory:"Process Creation"    /success:enable | Out-Null
auditpol /set /subcategory:"Handle Manipulation" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Registry"            /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"File System"         /success:enable /failure:enable | Out-Null
# include the process command line in Security 4688:
New-Item 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Force | Out-Null
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' ProcessCreationIncludeCmdLine_Enabled 1 -Type DWord

Write-Host '[wdigest] disabling plaintext credential caching (UseLogonCredential=0)...' -ForegroundColor Cyan
New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Force | Out-Null
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' UseLogonCredential 0 -Type DWord

Write-Host '[asr] enabling Defender ASR: block credential stealing from LSASS...' -ForegroundColor Cyan
try {
    Add-MpPreference -AttackSurfaceReductionRules_Ids '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' `
                     -AttackSurfaceReductionRules_Actions Enabled
} catch { Write-Warning "ASR set failed (Defender managed by policy?): $_" }

Write-Host '[ppl] setting RunAsPPL=1 (LSASS as PPL) - EFFECTIVE AFTER REBOOT...' -ForegroundColor Cyan
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' RunAsPPL 1 -Type DWord
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' RunAsPPLBoot 1 -Type DWord -ErrorAction SilentlyContinue

if ($CredentialGuard) {
    Write-Host '[cg] configuring VBS + Credential Guard - EFFECTIVE AFTER REBOOT, HARDWARE PERMITTING...' -ForegroundColor Cyan
    New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard' -Force | Out-Null
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard' EnableVirtualizationBasedSecurity 1 -Type DWord
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard' RequirePlatformSecurityFeatures 1 -Type DWord
    New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\CredentialGuard' -Force | Out-Null
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\CredentialGuard' Enabled 1 -Type DWord
    Write-Host '    NOTE: if your VM/firmware does not expose VBS, CG will not start. Verify after reboot.' -ForegroundColor DarkGray
}

Write-Host "`n[+] Done. REBOOT now, then run Get-CredentialTelemetryStatus.ps1 and Get-LsassProtectionStatus.ps1 to verify." -ForegroundColor Green
Write-Host "    RunAsPPL and Credential Guard only take effect after the reboot." -ForegroundColor Green
