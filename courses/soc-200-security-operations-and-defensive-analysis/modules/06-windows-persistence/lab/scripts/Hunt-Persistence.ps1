#requires -Version 5.1
<#
  Hunt-Persistence.ps1  -  SOC-200 Module 06 (read-only hunting helper)

  READ-ONLY. Enumerates the principal Autostart Extensibility Points (ASEPs) this
  module teaches and prints them so you can compare against a baseline and spot
  the new/anomalous entry. Does NOT modify anything. Think of it as a tiny,
  scriptable stand-in for Autoruns for the exact stores this module covers.

  Usage:
    .\Hunt-Persistence.ps1                 # print current ASEPs
    .\Hunt-Persistence.ps1 -Csv out.csv    # also write a CSV you can diff later
#>
[CmdletBinding()]
param([string]$Csv)

$rows = New-Object System.Collections.Generic.List[object]
function Add-Row($Store, $Name, $Target) {
    $rows.Add([pscustomobject]@{ Store = $Store; Name = $Name; Target = $Target })
}

Write-Host "=== Run / RunOnce keys (T1547.001) ===" -ForegroundColor Cyan
$runPaths = @(
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
  'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
)
foreach ($p in $runPaths) {
    if (Test-Path $p) {
        (Get-Item $p).Property | ForEach-Object {
            $v = (Get-ItemProperty $p).$_
            Write-Host ("  {0,-55} => {1}" -f "$p\$_", $v)
            Add-Row 'Run' "$p\$_" $v
        }
    }
}

Write-Host "`n=== Startup folders (T1547.001) ===" -ForegroundColor Cyan
@([Environment]::GetFolderPath('Startup'),
  (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp')) | ForEach-Object {
    if (Test-Path $_) { Get-ChildItem $_ -File | ForEach-Object {
        Write-Host "  $($_.FullName)"; Add-Row 'Startup' $_.FullName '' } }
}

Write-Host "`n=== Scheduled tasks in root \ (T1053.005) ===" -ForegroundColor Cyan
Get-ScheduledTask | Where-Object { $_.TaskPath -eq '\' } | ForEach-Object {
    $act = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join '; '
    Write-Host ("  {0,-35} => {1}" -f $_.TaskName, $act)
    Add-Row 'Task' $_.TaskName $act
}

Write-Host "`n=== Services with a cmd/powershell/temp ImagePath (T1543.003) ===" -ForegroundColor Cyan
Get-CimInstance Win32_Service | Where-Object {
    $_.PathName -match 'cmd(\.exe)?\s*/c|powershell|\\Temp\\|\\AppData\\' } | ForEach-Object {
    Write-Host ("  {0,-25} => {1}" -f $_.Name, $_.PathName)
    Add-Row 'Service' $_.Name $_.PathName
}

Write-Host "`n=== WMI permanent subscriptions (T1546.003) ===" -ForegroundColor Cyan
Get-CimInstance -Namespace root\subscription -Class __EventFilter -EA SilentlyContinue | ForEach-Object {
    Write-Host "  Filter:   $($_.Name)  [$($_.Query)]"; Add-Row 'WMI-Filter' $_.Name $_.Query }
Get-CimInstance -Namespace root\subscription -Class CommandLineEventConsumer -EA SilentlyContinue | ForEach-Object {
    Write-Host "  Consumer: $($_.Name)  => $($_.CommandLineTemplate)"; Add-Row 'WMI-Consumer' $_.Name $_.CommandLineTemplate }
Get-CimInstance -Namespace root\subscription -Class ActiveScriptEventConsumer -EA SilentlyContinue | ForEach-Object {
    Write-Host "  Consumer: $($_.Name)  (ActiveScript)"; Add-Row 'WMI-Consumer' $_.Name 'ActiveScript' }

Write-Host "`n=== IFEO Debugger values (T1546.012) ===" -ForegroundColor Cyan
$ifeoRoot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
Get-ChildItem $ifeoRoot -EA SilentlyContinue | ForEach-Object {
    $dbg = (Get-ItemProperty $_.PSPath -Name Debugger -EA SilentlyContinue).Debugger
    if ($dbg) { Write-Host "  $($_.PSChildName)  Debugger => $dbg"; Add-Row 'IFEO' $_.PSChildName $dbg }
}

if ($Csv) { $rows | Export-Csv -NoTypeInformation -Path $Csv; Write-Host "`n[*] Wrote $Csv (diff against your baseline)" -ForegroundColor Green }
