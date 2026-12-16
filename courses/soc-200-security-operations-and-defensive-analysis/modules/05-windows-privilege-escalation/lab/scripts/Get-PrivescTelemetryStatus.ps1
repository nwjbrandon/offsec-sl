<#
  Get-PrivescTelemetryStatus.ps1  -  SOC-200 Module 05. READ-ONLY. Run elevated on your own VM.
  Reports whether the telemetry this module needs is actually live: the audit subcategories, 4688
  command-line capture, and the Sysmon service. It reads policy and service state only; it changes
  nothing. "NOT-SET" is not "safe" - the escalation simply leaves no trace.
#>
#Requires -Version 5.1
$ErrorActionPreference = 'SilentlyContinue'

function Show($label, $ok, $detail) {
  $c = if ($ok) { 'Green' } else { 'Yellow' }
  $tag = if ($ok) { 'ON ' } else { 'OFF' }
  Write-Host ("  [{0}] {1,-34} {2}" -f $tag, $label, $detail) -ForegroundColor $c
}

Write-Host "`n=== Priv-esc telemetry status (read-only) ===" -ForegroundColor Cyan

$subs = 'Process Creation','Sensitive Privilege Use','Security System Extension',
        'Other Object Access Events','Special Logon','Logon'
foreach ($s in $subs) {
  $line = (auditpol /get /subcategory:"$s") -join "`n"
  $on   = $line -match 'Success'
  Show $s $on ($(if ($on) { 'auditing enabled' } else { 'not auditing - enable it' }))
}

$key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
$cmd = (Get-ItemProperty -Path $key -Name 'ProcessCreationIncludeCmdLine_Enabled' -EA SilentlyContinue).ProcessCreationIncludeCmdLine_Enabled
Show '4688 command-line capture' ($cmd -eq 1) ($(if ($cmd -eq 1) { 'command lines recorded' } else { 'cmdline NOT in 4688' }))

$sysmon = Get-Service -Name 'Sysmon64','Sysmon' -EA SilentlyContinue | Select-Object -First 1
Show 'Sysmon service' ($sysmon.Status -eq 'Running') ($(if ($sysmon) { "$($sysmon.Name): $($sysmon.Status)" } else { 'not installed - see configs\sysmon-privesc.xml' }))

Write-Host ""
