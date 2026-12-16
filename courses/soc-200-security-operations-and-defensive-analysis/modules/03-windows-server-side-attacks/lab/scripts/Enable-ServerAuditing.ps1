<#
  Enable-ServerAuditing.ps1  --  SOC-200 Module 03 (DEFENSIVE)

  OPTIONAL "build-your-own-VM" path. On a Windows VM you OWN, turns ON the audit settings the
  module's detections need: logon success+failure, process creation + command line. It does NOT
  install Sysmon or attack anything. Skip this entirely if you use the shipped synthetic samples.

  Usage (ELEVATED, on your own test VM only):  .\Enable-ServerAuditing.ps1

  Reverting: restore your clean VM snapshot, or set the same auditpol subcategories back to
  'no auditing'. Do not run on production hosts.
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
function Log($m){ Write-Host "[audit] $m" -ForegroundColor Cyan }

Log "Enabling Logon auditing (success + failure) -> 4624 / 4625 / 4672 ..."
auditpol /set /subcategory:"Logon"        /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Logoff"       /success:enable                 | Out-Null
auditpol /set /subcategory:"Special Logon" /success:enable                | Out-Null

Log "Enabling Process Creation auditing -> 4688 ..."
auditpol /set /subcategory:"Process Creation" /success:enable | Out-Null

Log "Enabling command-line inclusion in 4688 ..."
$key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null }
New-ItemProperty -Path $key -Name 'ProcessCreationIncludeCmdLine_Enabled' -Value 1 -PropertyType DWord -Force | Out-Null

Log "Done. Install Sysmon separately (sysmon64 -accepteula -i <config>) and verify with Get-TelemetryStatus.ps1."
Log "Reminder: for Scenarios like RDP brute force you may generate failed logons yourself with wrong passwords"
Log "against your OWN VM. No exploit tooling is provided; service-exploitation telemetry is only reproducible"
Log "with the shipped synthetic samples (see lab/README.md 'Honest reproducibility note')."
