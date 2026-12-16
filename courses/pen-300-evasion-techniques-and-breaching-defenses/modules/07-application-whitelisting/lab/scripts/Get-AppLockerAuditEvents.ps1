<#
  Get-AppLockerAuditEvents.ps1 - pull recent AppLocker events from all four operational logs and label
  each ID as Allowed / Audited / Blocked, so you can read your coverage at a glance. Benign: reads logs.

  Event ID map (see content.md "Detection and mitigation"):
    EXE and DLL       : 8002 allowed | 8003 audited(would-block) | 8004 blocked
    MSI and Script    : 8005 allowed | 8006 audited              | 8007 blocked
    Packaged-Execution: 8020 allowed | 8021 audited              | 8022 blocked
    Packaged-Deploy   : 8023 allowed | 8024 audited              | 8025 blocked

  Examples:
    .\Get-AppLockerAuditEvents.ps1                 # last 40 across all logs
    .\Get-AppLockerAuditEvents.ps1 -Outcome Allowed -Max 100
    .\Get-AppLockerAuditEvents.ps1 -Match 'mshta|rundll32|BenignMarker'
#>
param(
    [ValidateSet('All','Allowed','Audited','Blocked')] [string]$Outcome = 'All',
    [string]$Match,
    [int]$Max = 40
)

$label = @{
    8002='Allowed';8003='Audited';8004='Blocked'
    8005='Allowed';8006='Audited';8007='Blocked'
    8020='Allowed';8021='Audited';8022='Blocked'
    8023='Allowed';8024='Audited';8025='Blocked'
}
$logs = 'Microsoft-Windows-AppLocker/EXE and DLL',
        'Microsoft-Windows-AppLocker/MSI and Script',
        'Microsoft-Windows-AppLocker/Packaged app-Execution',
        'Microsoft-Windows-AppLocker/Packaged app-Deployment'

$rows = foreach ($ln in $logs) {
    Get-WinEvent -LogName $ln -MaxEvents 500 -ErrorAction SilentlyContinue |
      Where-Object { $label.ContainsKey($_.Id) } |
      ForEach-Object {
          [pscustomobject]@{
              Time     = $_.TimeCreated
              Log      = ($ln -replace 'Microsoft-Windows-AppLocker/','')
              Id       = $_.Id
              Outcome  = $label[$_.Id]
              Message  = ($_.Message -replace '\s+',' ').Trim()
          }
      }
}

if ($Outcome -ne 'All') { $rows = $rows | Where-Object Outcome -eq $Outcome }
if ($Match)             { $rows = $rows | Where-Object { $_.Message -match $Match } }

$rows | Sort-Object Time -Descending | Select-Object -First $Max |
    Format-Table Time,Log,Id,Outcome,Message -Wrap

Write-Host "`n[i] 8002/8005 = ALLOWED. For a LOLBin or an unsigned exe in a writable path, an 'Allowed'" -ForegroundColor Yellow
Write-Host "    row is a GAP in your policy - that is what you hunt for in Exercises 3-5." -ForegroundColor Yellow
