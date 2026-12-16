<#
  Enable-PrivescAuditing.ps1  -  SOC-200 Module 05. Run ELEVATED on a Windows VM YOU OWN.
  Turns ON the Security-log audit subcategories whose events this module's detections need, and
  enables command-line capture in Event 4688. It changes LOCAL AUDIT POLICY only; it installs no
  software, opens no network connection, and does not exploit anything.

  Pair with:  sysmon64.exe -accepteula -i ..\configs\sysmon-privesc.xml   (Sysmon v15.15)
  Check with: .\Get-PrivescTelemetryStatus.ps1
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

Write-Host "`n[*] Enabling privilege-escalation audit subcategories (local policy)..." -ForegroundColor Cyan

# Security-log subcategories that carry the artefacts in content.md.
$subs = @(
  'Process Creation',            # 4688
  'Process Termination',         # 4689
  'Sensitive Privilege Use',     # 4672/4673/4674 - SeImpersonate/SeDebug/etc.
  'Non Sensitive Privilege Use', # completeness
  'Security System Extension',   # 4697 - service installed
  'Other Object Access Events',  # 4698/4702 - scheduled task created/updated
  'Logon',                       # 4624
  'Special Logon'                # 4672 context
)
foreach ($s in $subs) {
  try   { auditpol /set /subcategory:"$s" /success:enable /failure:enable | Out-Null;
          Write-Host "    ON  $s" -ForegroundColor Green }
  catch { Write-Host "    ??  $s (name differs on this build)" -ForegroundColor Yellow }
}

Write-Host "[*] Enabling command-line capture in Event 4688..." -ForegroundColor Cyan
$key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item -Path $key -Force | Out-Null
New-ItemProperty -Path $key -Name 'ProcessCreationIncludeCmdLine_Enabled' -Value 1 -PropertyType DWord -Force | Out-Null
Write-Host "    ON  ProcessCreationIncludeCmdLine_Enabled" -ForegroundColor Green

Write-Host "`n[+] Done. Verify with .\Get-PrivescTelemetryStatus.ps1" -ForegroundColor Cyan
Write-Host "    Reminder: install the Sysmon config too (see header). Snapshot the VM first.`n"
