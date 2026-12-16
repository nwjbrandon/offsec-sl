<#
  Get-AppLockerStatus.ps1 - confirm AppLocker is actually live and record the versions you will cite.
  Run FIRST (Exercise 1) and paste the output into your notes. AppLocker only ENFORCES on Windows
  Enterprise/Education; this script reports the edition so you know whether 8004/8007 blocks are even
  possible on your VM. Benign: reads state only, changes nothing.
#>

Write-Host "=== Windows edition / build (AppLocker enforces only on Enterprise/Education) ===" -ForegroundColor Cyan
$os = Get-CimInstance Win32_OperatingSystem
[pscustomobject]@{
    Caption       = $os.Caption
    Build         = [System.Environment]::OSVersion.Version.ToString()
    DisplayVersion= (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).DisplayVersion
    EnforcesAppLocker = ($os.Caption -match 'Enterprise|Education|Server')
} | Format-List

Write-Host "=== Application Identity service (AppIDSvc) - required for enforcement ===" -ForegroundColor Cyan
$svc = Get-Service AppIDSvc -ErrorAction SilentlyContinue
if ($svc) { $svc | Select-Object Name,Status,StartType | Format-Table -AutoSize }
else { Write-Host "  AppIDSvc not found (unexpected)" -ForegroundColor Yellow }

Write-Host "=== Effective AppLocker policy: enforcement mode per collection ===" -ForegroundColor Cyan
try {
    [xml]$eff = Get-AppLockerPolicy -Effective -Xml
    if ($eff.AppLockerPolicy.RuleCollection) {
        $eff.AppLockerPolicy.RuleCollection | ForEach-Object {
            [pscustomobject]@{
                Collection      = $_.Type
                EnforcementMode = $_.EnforcementMode
                RuleCount       = @($_.ChildNodes | Where-Object { $_.NodeType -eq 'Element' }).Count
            }
        } | Format-Table -AutoSize
    } else {
        Write-Host "  No rule collections configured (policy is empty - nothing is restricted)." -ForegroundColor Yellow
    }
} catch {
    Write-Host "  Could not read effective policy: $($_.Exception.Message)" -ForegroundColor Yellow
}

Write-Host "=== AppLocker operational logs present? ===" -ForegroundColor Cyan
'Microsoft-Windows-AppLocker/EXE and DLL',
'Microsoft-Windows-AppLocker/MSI and Script',
'Microsoft-Windows-AppLocker/Packaged app-Execution',
'Microsoft-Windows-AppLocker/Packaged app-Deployment' | ForEach-Object {
    $log = Get-WinEvent -ListLog $_ -ErrorAction SilentlyContinue
    if ($log) { "  {0,-50} enabled={1} records={2}" -f $_, $log.IsEnabled, $log.RecordCount }
    else      { "  {0,-50} (log not found)" -f $_ }
}

Write-Host "`n[!] If EnforcesAppLocker is False you can author/audit but NOT block. Note this in your report." -ForegroundColor Yellow
