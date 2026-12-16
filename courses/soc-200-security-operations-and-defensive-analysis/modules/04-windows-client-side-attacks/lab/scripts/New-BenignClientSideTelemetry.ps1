<#
    New-BenignClientSideTelemetry.ps1  -  SOC-200 Module 04
    Generates BENIGN, representative client-side telemetry on a VM YOU OWN, so
    you can practise detecting the shapes. Every action here is harmless: it
    only launches calc.exe / notepad.exe and writes a dummy file with a
    Mark-of-the-Web stream. NO downloads, NO network, NO payloads.

    Run on the VM you own (after Sysmon + auditing are on):
        .\scripts\New-BenignClientSideTelemetry.ps1 -Scenario All

    Scenarios:
        Lnk      explorer.exe -> powershell -> calc.exe   (LNK shape, R3)
        Motw     write Downloads\lab_lure.txt + Zone.Identifier stream (R6)
        Hosts    wscript benign-dropper.vbs (needs samples\), mshta benign.hta
        All      all of the above
#>
[CmdletBinding()]
param([ValidateSet('Lnk','Motw','Hosts','All')] [string]$Scenario = 'All')

$ErrorActionPreference = 'Stop'
$samples = Join-Path (Split-Path $PSScriptRoot -Parent) 'samples'
$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
Write-Host "=== Generating BENIGN client-side telemetry ($Scenario) ===" -ForegroundColor Cyan

if ($Scenario -in 'Lnk','All') {
    Write-Host "[Lnk] Creating Benign.lnk -> powershell -> calc.exe and launching it..." -ForegroundColor Green
    $lnkPath = Join-Path $env:TEMP "Benign_$stamp.lnk"
    $ws = New-Object -ComObject WScript.Shell
    $sc = $ws.CreateShortcut($lnkPath)
    $sc.TargetPath = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $sc.Arguments  = "-NoProfile -WindowStyle Hidden -Command Start-Process calc.exe"
    $sc.IconLocation = "shell32.dll,1"   # disguise as a document icon (lure shape)
    $sc.Save()
    Start-Process explorer.exe $lnkPath   # explorer becomes the launching ancestor
    Write-Host "      -> look for Sysmon EID 1: ParentImage=explorer.exe, Image=powershell.exe"
}

if ($Scenario -in 'Motw','All') {
    Write-Host "[Motw] Writing a Downloads file with a Zone.Identifier (ZoneId=3) stream..." -ForegroundColor Green
    $dl = Join-Path $env:USERPROFILE 'Downloads'
    if (-not (Test-Path $dl)) { New-Item -ItemType Directory -Path $dl | Out-Null }
    $lure = Join-Path $dl "lab_lure_$stamp.txt"
    Set-Content -Path $lure -Value "benign lab file - SOC-200 M04"
    $zone = "[ZoneTransfer]`r`nZoneId=3`r`nHostUrl=https://files.example-share.test/lab_lure.txt"
    Set-Content -Path $lure -Stream 'Zone.Identifier' -Value $zone
    Write-Host "      -> $lure  (Sysmon EID 11 + EID 15 Zone.Identifier)"
}

if ($Scenario -in 'Hosts','All') {
    Write-Host "[Hosts] Launching benign script-host + HTA shapes (need samples\)..." -ForegroundColor Green
    $vbs = Join-Path $samples 'benign-dropper.vbs'
    $hta = Join-Path $samples 'benign.hta'
    if (Test-Path $vbs) { Start-Process wscript.exe "`"$vbs`""; Write-Host "      -> wscript -> notepad.exe (R2)" }
    else { Write-Warning "  samples\benign-dropper.vbs not found; skipping." }
    if (Test-Path $hta) { Start-Process mshta.exe "`"$hta`""; Write-Host "      -> mshta -> notepad.exe (R4)" }
    else { Write-Warning "  samples\benign.hta not found; skipping." }
}

Write-Host "`nNow read the chain with:  .\scripts\Watch-ClientSideChains.ps1 -Minutes 10" -ForegroundColor Yellow
Write-Host "NOTE: the Office-macro shape (R1) is generated with samples\BenignMacro.vba in Word by hand," -ForegroundColor Yellow
Write-Host "      because modern Office blocks internet macros - see content.md section 7." -ForegroundColor Yellow
