<#
  Enable-AppLockerAudit.ps1 - apply the baseline AUDIT-ONLY policy and start the enforcement service,
  so every launch is LOGGED but nothing is blocked. Run elevated (Exercise 1). SNAPSHOT the VM first.
  Benign: applies a known lab policy and starts a built-in service; blocks nothing (AuditOnly).

  After this, run Get-AppLockerStatus.ps1 to confirm, then open a FRESH shell for later exercises.
#>
#Requires -RunAsAdministrator

$ErrorActionPreference = 'Stop'
$policy = Join-Path $PSScriptRoot '..\configs\AppLocker-Audit-Default.xml'

if (-not (Test-Path $policy)) { throw "Baseline policy not found at $policy" }

Write-Host "[*] Applying baseline AUDIT-ONLY policy: $policy" -ForegroundColor Cyan
Set-AppLockerPolicy -XmlPolicy $policy

Write-Host "[*] Setting AppIDSvc to start and starting it (required for evaluation)..." -ForegroundColor Cyan
# On modern Windows AppIDSvc is trigger-started; 'appidtel start' warms it. Fall back to Start-Service.
try { & "$env:WINDIR\System32\appidtel.exe" start | Out-Null } catch {}
Start-Service AppIDSvc -ErrorAction SilentlyContinue
Get-Service AppIDSvc | Select-Object Name,Status,StartType | Format-Table -AutoSize

Write-Host "[*] Enabling the two AppLocker logs most used here (they are usually on by default)..." -ForegroundColor Cyan
foreach ($ln in 'Microsoft-Windows-AppLocker/EXE and DLL','Microsoft-Windows-AppLocker/MSI and Script') {
    try {
        $cfg = New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration $ln
        if (-not $cfg.IsEnabled) { $cfg.IsEnabled = $true; $cfg.SaveChanges() }
    } catch { Write-Host "    (could not toggle $ln : $($_.Exception.Message))" -ForegroundColor Yellow }
}

Write-Host "[+] Baseline audit policy applied. Nothing is blocked yet - everything is LOGGED." -ForegroundColor Green
Write-Host "    Next: Get-AppLockerStatus.ps1  then open a FRESH PowerShell for the exercises." -ForegroundColor Green
