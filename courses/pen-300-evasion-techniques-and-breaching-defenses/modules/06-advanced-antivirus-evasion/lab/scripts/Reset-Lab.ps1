<#
  Reset-Lab.ps1 - teardown / reset for the module. Run elevated. Benign: removes the logging and
  Sysmon you added and re-asserts Defender defaults. Prefer restoring your clean VM SNAPSHOT over
  relying on this - this is the quick path when you do not want to roll back.
#>
#Requires -RunAsAdministrator

Write-Host "[*] Removing PowerShell Script Block Logging policy keys..." -ForegroundColor Cyan
Remove-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Recurse -Force -ErrorAction SilentlyContinue

Write-Host "[*] Uninstalling Sysmon (ignore errors if not installed)..." -ForegroundColor Cyan
& sysmon -u 2>$null

Write-Host "[*] Re-asserting Defender real-time + behaviour monitoring ON..." -ForegroundColor Cyan
Set-MpPreference -DisableRealtimeMonitoring $false
Set-MpPreference -DisableBehaviorMonitoring $false

Write-Host "[*] Clearing the lab's quarantine/threat history view (does not delete logs)..." -ForegroundColor Cyan
Write-Host "    (threat history persists in Defender; review with Get-MpThreat if needed)"

Write-Host "[+] Reset complete. Delete any compiled .exe demonstrators from your working folder." -ForegroundColor Green
