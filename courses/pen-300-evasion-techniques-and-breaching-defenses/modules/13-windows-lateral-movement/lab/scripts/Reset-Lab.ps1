<#
  Reset-Lab.ps1 - teardown / between-run cleanup. Removes the benign lab artefacts so stale
  services/tasks/files do not pollute later detections. Run on each TARGET host. For a full reset,
  restore the clean VM snapshot instead (fastest). Changes only lab-created objects.

  Usage (elevated, on a target host):  .\Reset-Lab.ps1
  Optional:  .\Reset-Lab.ps1 -RemoveSysmon    (also uninstalls Sysmon)
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
param([switch]$RemoveSysmon)
$ErrorActionPreference = 'SilentlyContinue'
function Log($m){ Write-Host "[reset] $m" -ForegroundColor Cyan }

Log "Removing lab services (LabDemo / LabCmd) ..."
foreach ($svc in 'LabDemo','LabCmd') { sc.exe delete $svc | Out-Null }

Log "Removing lab scheduled task (LabDemo) ..."
schtasks /delete /tn LabDemo /f | Out-Null

Log "Removing benign lab output files ..."
Remove-Item 'C:\Windows\Temp\lab-*.txt','C:\Windows\benign.exe' -Force -ErrorAction SilentlyContinue

Log "Clearing any open lab SMB sessions ..."
net use * /delete /y | Out-Null

if ($RemoveSysmon) { Log "Uninstalling Sysmon ..."; sysmon -u 2>$null | Out-Null }

Log "Done. (Audit policy + operational logs are left ON; disable via snapshot restore if desired.)"
