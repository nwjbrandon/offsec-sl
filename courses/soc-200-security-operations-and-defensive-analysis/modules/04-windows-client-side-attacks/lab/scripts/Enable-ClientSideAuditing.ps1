<#
    Enable-ClientSideAuditing.ps1  -  SOC-200 Module 04
    Turns ON the telemetry this module's detections consume. ELEVATED.
    Run ONLY on a Windows VM you own and can snapshot. Idempotent.

        .\scripts\Enable-ClientSideAuditing.ps1

    Enables: Security 4688 Process Creation + command line, and PowerShell 4104
    script block logging. (Sysmon is installed separately per the README.
    Defender/AMSI is on by default; ASR audit mode is optional, see README Ex 6.)
#>
[CmdletBinding()] param()

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
        ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "Run this in an ELEVATED PowerShell."; return
}

Write-Host "Enabling Security 4688 Process Creation auditing..." -ForegroundColor Cyan
auditpol /set /subcategory:"Process Creation" /success:enable | Out-Null

Write-Host "Enabling command line in 4688 events..." -ForegroundColor Cyan
$k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item -Path $k -Force | Out-Null
New-ItemProperty -Path $k -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -PropertyType DWord -Force | Out-Null

Write-Host "Enabling PowerShell 4104 script block logging..." -ForegroundColor Cyan
$p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
New-Item -Path $p -Force | Out-Null
New-ItemProperty -Path $p -Name EnableScriptBlockLogging -Value 1 -PropertyType DWord -Force | Out-Null

Write-Host "`nDone. Re-run Get-ClientSideTelemetryStatus.ps1 to confirm all sources read ON." -ForegroundColor Green
Write-Host "Note: these are lab toggles via registry/auditpol; in production use GPO/Intune." -ForegroundColor Yellow
