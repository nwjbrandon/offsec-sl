<#
    Get-ClientSideTelemetryStatus.ps1  -  SOC-200 Module 04
    READ-ONLY. Reports whether each telemetry source this module needs is live,
    and records versions for your lab notes. Changes nothing.

    Run in an elevated PowerShell on the VM you own:
        .\scripts\Get-ClientSideTelemetryStatus.ps1
#>
[CmdletBinding()] param()

function Test-LogPresent($name) {
    try { $null = Get-WinEvent -ListLog $name -ErrorAction Stop; $true } catch { $false }
}

Write-Host "=== SOC-200 M04 client-side telemetry status ===" -ForegroundColor Cyan
Write-Host ("Host: {0}   OS: {1}" -f $env:COMPUTERNAME, (Get-CimInstance Win32_OperatingSystem).Caption)

# Sysmon
$sysmon = Get-Service -Name Sysmon*, SysmonDrv -ErrorAction SilentlyContinue
$sysmonLog = Test-LogPresent 'Microsoft-Windows-Sysmon/Operational'
Write-Host ("[{0}] Sysmon service   : {1}" -f ($(if($sysmon){'ON '}else{'OFF'})), (($sysmon.Name) -join ','))
Write-Host ("[{0}] Sysmon log       : Microsoft-Windows-Sysmon/Operational" -f ($(if($sysmonLog){'ON '}else{'OFF'})))

# Security 4688 + command line
$audit = (auditpol /get /subcategory:"Process Creation") 2>$null | Select-String 'Success'
$cmdline = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Name ProcessCreationIncludeCmdLine_Enabled -ErrorAction SilentlyContinue).ProcessCreationIncludeCmdLine_Enabled
Write-Host ("[{0}] Security 4688    : Process Creation auditing" -f ($(if($audit -match 'Success'){'ON '}else{'OFF'})))
Write-Host ("[{0}] 4688 CommandLine : ProcessCreationIncludeCmdLine_Enabled" -f ($(if($cmdline -eq 1){'ON '}else{'OFF'})))

# PowerShell script block logging
$sbl = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Name EnableScriptBlockLogging -ErrorAction SilentlyContinue).EnableScriptBlockLogging
$psLog = Test-LogPresent 'Microsoft-Windows-PowerShell/Operational'
Write-Host ("[{0}] PS 4104 SBL      : EnableScriptBlockLogging" -f ($(if($sbl -eq 1){'ON '}else{'OFF'})))
Write-Host ("[{0}] PS Operational   : log present" -f ($(if($psLog){'ON '}else{'OFF'})))

# Defender / AMSI + ASR
$mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
Write-Host ("[{0}] Defender RTP     : AMSI-backed real-time protection" -f ($(if($mp.RealTimeProtectionEnabled){'ON '}else{'OFF'})))
$asrIds = (Get-MpPreference -ErrorAction SilentlyContinue).AttackSurfaceReductionRules_Ids
Write-Host ("[{0}] ASR rules set    : {1} configured" -f ($(if($asrIds){'ON '}else{'OFF'})), ($asrIds.Count))

Write-Host "`nRecord the OFF items; enable with Enable-ClientSideAuditing.ps1 (except Sysmon, installed per README)." -ForegroundColor Yellow
