#requires -Version 5.1
<#
  Get-DefenderTelemetry.ps1  -  SOC-200 Module 10 (Track A, read-only)

  READ-ONLY. Pulls the antivirus telemetry this module teaches off your own VM and prints
  it in a flat, readable form: Defender detections and config/tamper events, the live
  Defender state, and the on-box detection history. Modifies nothing.

  Usage:
    .\Get-DefenderTelemetry.ps1                 # last 60 minutes
    .\Get-DefenderTelemetry.ps1 -Minutes 15
    .\Get-DefenderTelemetry.ps1 -Minutes 240 -IncludePowerShell   # also show 4104 script blocks
#>
[CmdletBinding()]
param(
    [int]$Minutes = 60,
    [switch]$IncludePowerShell
)

$start = (Get-Date).AddMinutes(-$Minutes)

function Get-Data($evt) {
    $h = @{}
    try { ([xml]$evt.ToXml()).Event.EventData.Data | ForEach-Object { $h[$_.Name] = $_.'#text' } } catch {}
    return $h
}

Write-Host "=== Defender live state (Get-MpComputerStatus) ===" -ForegroundColor Cyan
Get-MpComputerStatus -ErrorAction SilentlyContinue |
    Select-Object RealTimeProtectionEnabled, IsTamperProtected, AMServiceEnabled,
                  AntivirusSignatureVersion, AntivirusEnabled |
    Format-List

Write-Host "=== Configured exclusions / cloud (Get-MpPreference) ===" -ForegroundColor Cyan
Get-MpPreference -ErrorAction SilentlyContinue |
    Select-Object ExclusionPath, ExclusionExtension, ExclusionProcess, MAPSReporting, SubmitSamplesConsent |
    Format-List

Write-Host "=== Detections 1116 / 1117 / 1118 / 1119 ===" -ForegroundColor Cyan
$defLog = 'Microsoft-Windows-Windows Defender/Operational'
Get-WinEvent -FilterHashtable @{LogName=$defLog; Id=1116,1117,1118,1119; StartTime=$start} -ErrorAction SilentlyContinue |
    Sort-Object TimeCreated | ForEach-Object {
        $d = Get-Data $_
        Write-Host ("  [{0:HH:mm:ss}] EID={1}  {2}  src={3}  path={4}  action={5}" -f `
            $_.TimeCreated, $_.Id, $d['Threat Name'], $d['Detection Source'], $d['Path'], ($d['Action Name'] + $d['Status']))
    }

Write-Host "`n=== Config / tamper 5001 / 5004 / 5007 / 5010 / 5012 / 5013 ===" -ForegroundColor Cyan
Get-WinEvent -FilterHashtable @{LogName=$defLog; Id=5001,5004,5007,5010,5012,5013; StartTime=$start} -ErrorAction SilentlyContinue |
    Sort-Object TimeCreated | ForEach-Object {
        $d = Get-Data $_
        $detail = if ($d['New Value']) { "new=$($d['New Value'])" }
                  elseif ($d['Feature Name']) { $d['Feature Name'] }
                  elseif ($d['Blocked Setting']) { "blocked=$($d['Blocked Setting'])" } else { '' }
        Write-Host ("  [{0:HH:mm:ss}] EID={1}  {2}" -f $_.TimeCreated, $_.Id, $detail)
    }

Write-Host "`n=== On-box detection history (Get-MpThreatDetection) ===" -ForegroundColor Cyan
Get-MpThreatDetection -ErrorAction SilentlyContinue |
    Where-Object { $_.InitialDetectionTime -ge $start } |
    Select-Object InitialDetectionTime, ThreatID, @{N='Resources';E={$_.Resources -join '; '}} |
    Format-Table -AutoSize

if ($IncludePowerShell) {
    Write-Host "=== PowerShell Script Block logging 4104 (deobfuscated scripts) ===" -ForegroundColor Cyan
    Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104; StartTime=$start} -ErrorAction SilentlyContinue |
        Sort-Object TimeCreated | ForEach-Object {
            $d = Get-Data $_
            $txt = $d['ScriptBlockText']; if ($txt.Length -gt 120) { $txt = $txt.Substring(0,117) + '...' }
            Write-Host ("  [{0:HH:mm:ss}] {1}" -f $_.TimeCreated, $txt)
        }
}
