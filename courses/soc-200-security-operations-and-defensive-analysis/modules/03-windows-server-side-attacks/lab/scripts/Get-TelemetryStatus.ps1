<#
  Get-TelemetryStatus.ps1  --  SOC-200 Module 03 (DEFENSIVE)  --  READ-ONLY

  OPTIONAL "build-your-own-VM" path. On a Windows VM you OWN, confirms the telemetry sources
  this module's detections depend on are present and ON, and records versions for your report.
  Changes NOTHING. If you are using the shipped synthetic samples instead, you do not need this.

  Usage (elevated recommended, on your own VM):  .\Get-TelemetryStatus.ps1
#>
#Requires -Version 5.1
$ErrorActionPreference = 'SilentlyContinue'
function Line($name,$state,$detail){ '{0,-26} {1,-5} {2}' -f $name, $state, $detail }

Write-Host "=== SOC-200 M03 telemetry status (read-only) ===" -ForegroundColor Cyan
Write-Host ("Host: {0}   OS: {1}" -f $env:COMPUTERNAME, (Get-CimInstance Win32_OperatingSystem).Caption)
Write-Host ("PowerShell: {0}" -f $PSVersionTable.PSVersion)

# --- audit policy (logon / process creation) ---
$audit = auditpol /get /category:* 2>$null
$logon = ($audit | Select-String 'Logon ' | Select-Object -First 1)
$proc  = ($audit | Select-String 'Process Creation')
Write-Host (Line 'Audit: Logon'           ($(if($logon -match 'Success and Failure|Failure'){'ON'}else{'OFF'})) $logon)
Write-Host (Line 'Audit: Process Creation' ($(if($proc  -match 'Success'){'ON'}else{'OFF'}))                  $proc)

# --- 4688 command-line inclusion ---
$cl = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Name ProcessCreationIncludeCmdLine_Enabled -EA SilentlyContinue).ProcessCreationIncludeCmdLine_Enabled
Write-Host (Line '4688 CommandLine' ($(if($cl -eq 1){'ON'}else{'OFF'})) 'include cmdline in 4688')

# --- Sysmon ---
$sm = Get-Service -Name Sysmon,Sysmon64 -EA SilentlyContinue | Where-Object Status -eq 'Running'
Write-Host (Line 'Sysmon' ($(if($sm){'ON'}else{'OFF'})) ($(if($sm){"driver loaded ($($sm.Name))"}else{'not installed'})))

# --- IIS / W3C logging (web server only) ---
$iis = Get-Service -Name W3SVC -EA SilentlyContinue
if ($iis) { Write-Host (Line 'IIS (W3SVC)' ($(if($iis.Status -eq 'Running'){'ON'}else{'OFF'})) 'check %SystemDrive%\inetpub\logs\LogFiles') }
else      { Write-Host (Line 'IIS (W3SVC)' 'n/a' 'not a web server') }

# --- recent event counts (sanity) ---
$since = (Get-Date).AddHours(-24)
foreach ($id in 4624,4625,4672,7045) {
  $n = (Get-WinEvent -FilterHashtable @{LogName='Security','System';Id=$id;StartTime=$since} -EA SilentlyContinue).Count
  Write-Host (Line "EventID $id (24h)" ($(if($n){'SEEN'}else{'--'})) "count=$([int]$n)")
}
Write-Host "`n[done] Record this table and the version strings in your lab notebook." -ForegroundColor Green
