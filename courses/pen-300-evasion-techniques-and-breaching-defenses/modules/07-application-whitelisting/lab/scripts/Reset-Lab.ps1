<#
  Reset-Lab.ps1 - teardown / reset for the module. Run elevated. Benign: clears the AppLocker policy you
  applied and leaves the service in its default trigger-start state. Prefer restoring your clean VM
  SNAPSHOT over relying on this - this is the quick path when you do not want to roll back.
#>
#Requires -RunAsAdministrator

Write-Host "[*] Clearing the local AppLocker policy (applies an empty policy = nothing restricted)..." -ForegroundColor Cyan
$empty = [xml]'<AppLockerPolicy Version="1"></AppLockerPolicy>'
$tmp = Join-Path $env:TEMP 'applab-empty.xml'
$empty.Save($tmp)
try { Set-AppLockerPolicy -XmlPolicy $tmp } catch { Write-Host "    ($($_.Exception.Message))" -ForegroundColor Yellow }
Remove-Item $tmp -ErrorAction SilentlyContinue

Write-Host "[*] Returning AppIDSvc to default (Manual / trigger start)..." -ForegroundColor Cyan
try { Set-Service AppIDSvc -StartupType Manual } catch {}
try { Stop-Service AppIDSvc -Force -ErrorAction SilentlyContinue } catch {}

Write-Host "[*] Removing benign lab artefacts (marker files, dropped demonstrators)..." -ForegroundColor Cyan
Remove-Item "$env:TEMP\applab_marker_*.txt" -ErrorAction SilentlyContinue
Remove-Item "$env:WINDIR\Temp\applab_marker_*.txt" -ErrorAction SilentlyContinue
Remove-Item "$env:WINDIR\Temp\BenignMarker.exe" -ErrorAction SilentlyContinue

Write-Host "[+] Reset complete. AppLocker policy is empty and the service is back to default." -ForegroundColor Green
Write-Host "    Verify with Get-AppLockerStatus.ps1. Delete any compiled demonstrators from your working folder." -ForegroundColor Green
