<#
  Enable-LateralAuditing.ps1 - ELEVATED. Turns ON the detection sources this module needs, on the
  host you run it on (run it on every member and the DC). It only ENABLES logging/auditing - it
  performs no attack and reads no secret. Pair with Get-LateralTelemetryStatus.ps1 to verify.

  Enables:
    - Audit policy: Logon/Logoff, Special Logon (4672), Other Logon/Logoff (4648),
      Process Creation (4688 + command line), SCM (4697) and Scheduled Task (4698) object access.
    - 4688 command-line capture.
    - PowerShell Script Block Logging (4104) + Module Logging (4103).
    - The WMI-Activity / WinRM / PowerShell / TaskScheduler operational logs.
  Re-runnable. Run Enable-LateralAuditing.ps1 on each lab host; reboot not required.

  Usage (elevated):  .\Enable-LateralAuditing.ps1
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Continue'
function Log($m){ Write-Host "[audit] $m" -ForegroundColor Cyan }

Log "Audit policy: logon / special-logon / explicit-creds / process / object access ..."
auditpol /set /subcategory:"Logon"                      /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Logoff"                     /success:enable                 | Out-Null
auditpol /set /subcategory:"Special Logon"              /success:enable                 | Out-Null  # 4672
auditpol /set /subcategory:"Other Logon/Logoff Events"  /success:enable /failure:enable | Out-Null  # 4648 context
auditpol /set /subcategory:"Process Creation"           /success:enable                 | Out-Null  # 4688
auditpol /set /subcategory:"Security System Extension"  /success:enable                 | Out-Null  # 7045/service
auditpol /set /subcategory:"Other Object Access Events" /success:enable /failure:enable | Out-Null  # 4697/4698

Log "Enabling command-line capture in 4688 ..."
New-Item -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Force | Out-Null
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' `
  -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord

Log "Enabling PowerShell Script Block (4104) + Module (4103) logging ..."
$sb = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
New-Item -Path $sb -Force | Out-Null
Set-ItemProperty -Path $sb -Name EnableScriptBlockLogging -Value 1 -Type DWord
$ml = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'
New-Item -Path "$ml\ModuleNames" -Force | Out-Null
Set-ItemProperty -Path $ml -Name EnableModuleLogging -Value 1 -Type DWord
Set-ItemProperty -Path "$ml\ModuleNames" -Name '*' -Value '*'

Log "Enabling channel operational logs ..."
foreach ($log in @(
   'Microsoft-Windows-WMI-Activity/Operational',
   'Microsoft-Windows-WinRM/Operational',
   'Microsoft-Windows-TaskScheduler/Operational')) {
  wevtutil sl $log /e:true | Out-Null
}

Log "Done. Verify with Get-LateralTelemetryStatus.ps1 (all sources should read ON)."
