<#
  Reset-Lab.ps1  -  SOC-200 Module 05. Run ELEVATED on your own VM. Removes everything
  New-BenignPrivescTelemetry.ps1 created. It does NOT clear the event logs - the telemetry you just
  generated is the point of the exercise. The surest reset is still a VM snapshot revert.
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
$ErrorActionPreference = 'SilentlyContinue'
$TAG = 'LABSIM-PRIVESC'
Write-Host "`n[*] Reverting LabSim artefacts..." -ForegroundColor Cyan

cmd /c "sc delete labsim_privesc_svc" | Out-Null;                 Write-Host "    removed service labsim_privesc_svc"
cmd /c "schtasks /delete /tn LabSim_Privesc_Task /f" | Out-Null;  Write-Host "    removed task LabSim_Privesc_Task"
Remove-Item -Path "HKCU:\Software\Classes\ms-settings" -Recurse -Force -EA SilentlyContinue; Write-Host "    ensured UAC-hijack key removed"
Remove-Item -Path "$env:TEMP\$TAG.txt" -Force -EA SilentlyContinue; Write-Host "    removed temp output file"

Write-Host "`n[+] Done. For a guaranteed-clean state, revert the VM snapshot.`n" -ForegroundColor Cyan
