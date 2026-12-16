<#
  Get-LateralTelemetryStatus.ps1 - READ-ONLY. Confirms the detection sources this module relies on
  are actually live, and records versions, BEFORE you trust any result (Exercise 1). Changes nothing.

  Checks: Sysmon driver + config, audit policy for Logon/4648/4672/SCM/Task/Process, the WMI-Activity
  / WinRM / PowerShell operational logs (enabled?), PowerShell Script Block Logging, and host info.

  Usage:  .\Get-LateralTelemetryStatus.ps1
#>
#Requires -Version 5.1
$ErrorActionPreference = 'SilentlyContinue'
function Section($t){ Write-Host "`n=== $t ===" -ForegroundColor Cyan }
function State($name,$ok,$detail){ $c = if($ok){'Green'}else{'Yellow'}; Write-Host ("  {0,-34} {1}  {2}" -f $name, ($(if($ok){'ON '}else{'OFF'})), $detail) -ForegroundColor $c }

Section "Host / versions (record these)"
$os = Get-CimInstance Win32_OperatingSystem
Write-Host "  Host      : $env:COMPUTERNAME   Domain: $((Get-CimInstance Win32_ComputerSystem).Domain)"
Write-Host "  OS        : $($os.Caption) $($os.Version) (build $($os.BuildNumber))"
Write-Host "  PowerShell: $($PSVersionTable.PSVersion)"
$sysmonSvc = Get-Service -Name Sysmon*,SysmonDrv -ErrorAction SilentlyContinue
Write-Host "  Sysmon    : $(if($sysmonSvc){($sysmonSvc.Name -join ',')+' = '+($sysmonSvc.Status -join ',')}else{'NOT INSTALLED'})"

Section "Audit policy (Security log)"
$ap = (auditpol /get /category:* ) 2>$null
foreach ($row in @('Logon','Logoff','Special Logon','Other Logon/Logoff Events',
                    'Process Creation','Other Object Access Events',
                    'Security System Extension')) {
  $line = $ap | Select-String -SimpleMatch $row | Select-Object -First 1
  $on = $line -match 'Success'
  State $row $on ($line -replace '\s{2,}',' ')
}

Section "Operational logs that carry channel-specific artefacts"
foreach ($log in @(
   'Microsoft-Windows-WMI-Activity/Operational',
   'Microsoft-Windows-WinRM/Operational',
   'Microsoft-Windows-PowerShell/Operational',
   'Microsoft-Windows-TaskScheduler/Operational',
   'Microsoft-Windows-DistributedCOM')) {
  $cfg = wevtutil gl $log 2>$null | Select-String 'enabled:'
  $on  = $cfg -match 'true'
  State $log $on ($cfg -replace '\s+',' ')
}

Section "PowerShell Script Block Logging (EID 4104)"
$sbl = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Name EnableScriptBlockLogging -ErrorAction SilentlyContinue).EnableScriptBlockLogging
State "ScriptBlockLogging" ($sbl -eq 1) "value=$sbl (enable in Enable-LateralAuditing.ps1)"

Write-Host "`n(Anything OFF that an exercise needs: run Enable-LateralAuditing.ps1, then re-check here.)" -ForegroundColor DarkGray
