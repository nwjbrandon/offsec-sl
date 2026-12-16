<#
  Watch-PrivescEvents.ps1  -  SOC-200 Module 05. READ-ONLY. Run elevated on your own VM.
  Pulls the recent Security/System/Sysmon events this module's detections use and decodes the
  fields that matter (integrity level, parent->child chain, privileges, LSASS access mask, pipe
  name, service ImagePath, task run-as). It only READS the event logs and modifies nothing.

  Usage:  .\Watch-PrivescEvents.ps1 -Minutes 30
          .\Watch-PrivescEvents.ps1 -Minutes 60 -OnlyLabSim   # only events tagged LABSIM-PRIVESC
#>
#Requires -Version 5.1
param([int]$Minutes = 30, [switch]$OnlyLabSim)
$ErrorActionPreference = 'SilentlyContinue'
$start = (Get-Date).AddMinutes(-$Minutes)
$tag   = 'LABSIM-PRIVESC'
$sysmonLog = 'Microsoft-Windows-Sysmon/Operational'

function F($xml, $name) { ($xml.Event.EventData.Data | Where-Object { $_.Name -eq $name }).'#text' }
function Hit($text) { -not $OnlyLabSim -or ($text -match $tag) }

Write-Host "`n=== Priv-esc events, last $Minutes min (read-only) ===" -ForegroundColor Cyan

# ---- Security + System log ----
$sec = Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4688,4672,4697,4698,4702; StartTime=$start } -EA SilentlyContinue
foreach ($e in $sec) {
  $x = [xml]$e.ToXml()
  switch ($e.Id) {
    4688 { $cl=F $x 'CommandLine'; $pp=F $x 'ParentProcessName'; $tok=F $x 'TokenElevationType'
           if (Hit "$cl $pp") { Write-Host ("[4688] proc   {0}" -f (F $x 'NewProcessName')) -ForegroundColor White
             Write-Host ("        parent={0}  tokenElev={1}" -f $pp,$tok) -ForegroundColor DarkGray
             Write-Host ("        cmd={0}" -f $cl) -ForegroundColor DarkGray } }
    4672 { $pr=F $x 'PrivilegeList'; if (Hit $pr -or $pr -match 'SeImpersonate|SeDebug|SeTcb|SeLoadDriver') {
             Write-Host ("[4672] privs  {0}  <= {1}" -f ($pr -replace '\s+',' '), (F $x 'SubjectUserName')) -ForegroundColor Yellow } }
    4697 { $ip=F $x 'ServiceFileName'; if (Hit $ip) { Write-Host ("[4697] service installed  binPath={0}" -f $ip) -ForegroundColor Magenta } }
    4698 { $xmltask=F $x 'TaskContent'; if (Hit $xmltask) { Write-Host ("[4698] scheduled task created: {0}" -f (F $x 'TaskName')) -ForegroundColor Magenta
             Write-Host "        (dump run-as + action from TaskContent XML)" -ForegroundColor DarkGray } }
    4702 { Write-Host ("[4702] scheduled task updated: {0}" -f (F $x 'TaskName')) -ForegroundColor Magenta }
  }
}
$sys = Get-WinEvent -FilterHashtable @{ LogName='System'; Id=7045,7040; StartTime=$start } -EA SilentlyContinue
foreach ($e in $sys) { $x=[xml]$e.ToXml(); $ip=F $x 'ImagePath'
  if ($e.Id -eq 7045 -and (Hit "$ip $(F $x 'ServiceName')")) {
    $unq = ($ip -match '\s' -and $ip -notmatch '^\s*"'); $flag = if ($unq) { '  <-- UNQUOTED+SPACES' } else { '' }
    Write-Host ("[7045] new service  {0}  ImagePath={1}{2}" -f (F $x 'ServiceName'),$ip,$flag) -ForegroundColor Magenta }
}

# ---- Sysmon ----
$sm = Get-WinEvent -FilterHashtable @{ LogName=$sysmonLog; Id=1,6,10,11,12,13,17,18; StartTime=$start } -EA SilentlyContinue
foreach ($e in $sm) {
  $x = [xml]$e.ToXml()
  switch ($e.Id) {
    1  { $img=F $x 'Image'; $par=F $x 'ParentImage'; $il=F $x 'IntegrityLevel'; $cl=F $x 'CommandLine'
         if (Hit "$cl $img $par") { $c = if ($il -in 'High','System') { 'Red' } else { 'DarkGray' }
           Write-Host ("[Sm1 ] {0} -> {1}  IL={2}  user={3}" -f (Split-Path $par -Leaf),(Split-Path $img -Leaf),$il,(F $x 'User')) -ForegroundColor $c } }
    6  { Write-Host ("[Sm6 ] driver loaded  {0}  signed={1}" -f (F $x 'ImageLoaded'),(F $x 'Signed')) -ForegroundColor Yellow }
    10 { Write-Host ("[Sm10] LSASS access  src={0}  mask={1}" -f (Split-Path (F $x 'SourceImage') -Leaf),(F $x 'GrantedAccess')) -ForegroundColor Red }
    11 { $t=F $x 'TargetFilename'; if (Hit $t) { Write-Host ("[Sm11] file create  {0}" -f $t) -ForegroundColor DarkCyan } }
    12 { } 13 { $to=F $x 'TargetObject'; Write-Host ("[Sm13] registry set  {0} = {1}" -f $to,(F $x 'Details')) -ForegroundColor Yellow }
    17 { Write-Host ("[Sm17] pipe created   {0}  by {1}" -f (F $x 'PipeName'),(Split-Path (F $x 'Image') -Leaf)) -ForegroundColor Cyan }
    18 { Write-Host ("[Sm18] pipe connected {0}  by {1}" -f (F $x 'PipeName'),(Split-Path (F $x 'Image') -Leaf)) -ForegroundColor Cyan }
  }
}
Write-Host ""
