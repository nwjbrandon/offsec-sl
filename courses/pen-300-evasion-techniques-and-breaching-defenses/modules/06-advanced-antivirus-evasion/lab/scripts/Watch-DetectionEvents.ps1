<#
  Watch-DetectionEvents.ps1 - pull the most recent detection-relevant events from the four logs this
  module cares about, so you can confirm WHICH surface fired for a given demonstrator. Benign: reads
  event logs only. Run after triggering a demonstrator (Exercises 3-6).

  -Minutes : how far back to look (default 10).
#>
param([int]$Minutes = 10)
$since = (Get-Date).AddMinutes(-$Minutes)

function Show($label, $log, $ids) {
    Write-Host "`n=== $label ===" -ForegroundColor Cyan
    try {
        Get-WinEvent -FilterHashtable @{ LogName = $log; Id = $ids; StartTime = $since } -ErrorAction Stop |
            Select-Object TimeCreated, Id, @{n='Message';e={ ($_.Message -split "`n")[0] }} |
            Format-Table -AutoSize -Wrap
    } catch { Write-Host "  (no matching events / log not present)" -ForegroundColor DarkGray }
}

# AMSI + Defender: 1116/1117 detections, 1006/1015 behaviour, 5001 tamper-with-RTP
Show 'Defender / AMSI (Operational)' 'Microsoft-Windows-Windows Defender/Operational' @(1116,1117,1006,1015,1009,5001,5007)
# PowerShell deobfuscated script block - survives AMSI tampering
Show 'PowerShell Script Block (4104)' 'Microsoft-Windows-PowerShell/Operational' @(4104)
# Sysmon kernel telemetry: 1 proc create, 7 image load, 8 remote thread, 10 proc access, 25 tampering
Show 'Sysmon (kernel telemetry)' 'Microsoft-Windows-Sysmon/Operational' @(1,7,8,10,25)
