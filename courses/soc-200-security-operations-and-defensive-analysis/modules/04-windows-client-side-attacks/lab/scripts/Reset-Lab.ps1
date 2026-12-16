<#
    Reset-Lab.ps1  -  SOC-200 Module 04
    Removes the BENIGN artefacts New-BenignClientSideTelemetry.ps1 created and
    closes the harmless processes it launched (calc/notepad). Does NOT touch the
    synthetic sample logs in samples\ (those are course-provided, re-usable).
    The cleanest reset is still restoring your "lab-ready" VM snapshot.

        .\scripts\Reset-Lab.ps1
#>
[CmdletBinding()] param()

Write-Host "Closing benign lab processes (calc / notepad)..." -ForegroundColor Cyan
Get-Process calc, win32calc, CalculatorApp, notepad -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

Write-Host "Removing generated lab artefacts (Benign_*.lnk, lab_lure_*.txt)..." -ForegroundColor Cyan
Get-ChildItem $env:TEMP -Filter 'Benign_*.lnk' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
$dl = Join-Path $env:USERPROFILE 'Downloads'
Get-ChildItem $dl -Filter 'lab_lure_*.txt' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue

Write-Host "Done. To reset auditing/Sysmon too, restore your clean snapshot." -ForegroundColor Green
