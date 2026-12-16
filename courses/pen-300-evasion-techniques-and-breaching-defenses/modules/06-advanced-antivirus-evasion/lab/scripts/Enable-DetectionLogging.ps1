<#
  Enable-DetectionLogging.ps1 - turn ON the detection sources this module needs, so a "nothing
  detected" result actually means something. Run elevated (Exercise 1). Benign: enables logging only.
  SNAPSHOT the VM first. Re-run Get-SecurityTelemetryStatus.ps1 afterwards to confirm.
#>
#Requires -RunAsAdministrator

Write-Host "[*] Enabling PowerShell Script Block Logging (Event 4104)..." -ForegroundColor Cyan
$key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
New-Item -Path $key -Force | Out-Null
New-ItemProperty -Path $key -Name 'EnableScriptBlockLogging' -Value 1 -PropertyType DWord -Force | Out-Null
# Optional, noisier: also log invocation start/stop
New-ItemProperty -Path $key -Name 'EnableScriptBlockInvocationLogging' -Value 1 -PropertyType DWord -Force | Out-Null

Write-Host "[*] Ensuring Defender real-time + behaviour monitoring are ON (detection, not evasion)..." -ForegroundColor Cyan
Set-MpPreference -DisableRealtimeMonitoring $false
Set-MpPreference -DisableBehaviorMonitoring $false

Write-Host "[*] Done. Sysmon is installed separately in Exercise 2:" -ForegroundColor Green
Write-Host "      sysmon -accepteula -i .\configs\sysmon-amsi-mem.xml"
Write-Host "[!] Script Block Logging takes effect in NEW PowerShell sessions. Open a fresh shell." -ForegroundColor Yellow
