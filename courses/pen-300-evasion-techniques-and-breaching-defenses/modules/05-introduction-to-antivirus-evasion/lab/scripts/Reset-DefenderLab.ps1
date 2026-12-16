<#
  Reset-DefenderLab.ps1 - teardown. Re-enable every Defender feature you may have toggled during the
  lab and clear quarantine, so the VM is back to a known-good, fully-protected state. Run elevated.
  The surest reset is still reverting your pre-lab VM snapshot; use this when you want to keep the VM.
#>
Write-Host "[*] Re-enabling Defender protections..."
Set-MpPreference -DisableRealtimeMonitoring   $false
Set-MpPreference -DisableBehaviorMonitoring   $false
Set-MpPreference -DisableIOAVProtection       $false
Set-MpPreference -MAPSReporting               Advanced     # cloud-delivered protection ON
Set-MpPreference -SubmitSamplesConsent        SendSafeSamples

Write-Host "[*] Removing any lab exclusion (edit the path if you used a different one)..."
try { Remove-MpPreference -ExclusionPath 'C:\lab' -ErrorAction Stop } catch { Write-Host "    (no C:\lab exclusion set)" }

Write-Host "[*] Clearing quarantined items and running a quick scan..."
& "$env:ProgramFiles\Windows Defender\MpCmdRun.exe" -Restore -All -ErrorAction SilentlyContinue | Out-Null
& "$env:ProgramFiles\Windows Defender\MpCmdRun.exe" -Scan -ScanType 1 | Out-Null

Write-Host "[*] Current status:"
Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled,BehaviorMonitorEnabled,IsTamperProtected | Format-List
Write-Host "[*] Done. Consider reverting your clean snapshot for a guaranteed baseline."
