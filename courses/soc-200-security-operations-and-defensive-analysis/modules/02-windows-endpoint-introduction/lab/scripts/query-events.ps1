<#
  query-events.ps1  -  SOC-200 Module 02
  A thin wrapper over Get-WinEvent that pulls the event IDs this module teaches and
  flattens their EventData fields so you can read the evidence, not just the Message.

  Works two ways:
    * Live channels on this VM (default).
    * A saved .evtx exported from another host:  -Path C:\logs\Security.evtx

  Examples:
    .\query-events.ps1 -Kind Logon   -Minutes 30
    .\query-events.ps1 -Kind Process -Minutes 30
    .\query-events.ps1 -Kind Script  -Minutes 30
    .\query-events.ps1 -Kind Sysmon  -Minutes 30
    .\query-events.ps1 -Kind Logon   -Path C:\logs\Security.evtx

  Note: Script and Sysmon kinds require those channels to exist (PowerShell Script Block
  logging enabled / Sysmon installed). If a channel is missing you get a clear error.
#>

[CmdletBinding()]
param(
  [ValidateSet('Logon','Process','Script','Sysmon')]
  [string]$Kind = 'Process',
  [int]$Minutes = 60,
  [string]$Path
)

function Get-Field($xml, $name) {
  ($xml.Event.EventData.Data | Where-Object { $_.Name -eq $name }).'#text'
}

$since = (Get-Date).AddMinutes(-$Minutes)

switch ($Kind) {
  'Logon'   { $log='Security'; $ids=4624,4625,4634,4647,4648,4672 }
  'Process' { $log='Security'; $ids=4688 }
  'Script'  { $log='Microsoft-Windows-PowerShell/Operational'; $ids=4104,4103 }
  'Sysmon'  { $log='Microsoft-Windows-Sysmon/Operational'; $ids=1,3,11,12,13,22 }
}

$filter = @{ Id = $ids; StartTime = $since }
if ($Path) { $filter['Path'] = $Path } else { $filter['LogName'] = $log }

try {
  $events = Get-WinEvent -FilterHashtable $filter -ErrorAction Stop
} catch {
  Write-Error "Could not read '$log'. Is the channel enabled/installed? ($_)"
  return
}

foreach ($e in $events | Sort-Object TimeCreated) {
  $x = [xml]$e.ToXml()
  $out = [ordered]@{ Time = $e.TimeCreated; Id = $e.Id }
  switch ($e.Id) {
    4624 { $out.Account=Get-Field $x 'TargetUserName'; $out.Type=Get-Field $x 'LogonType'; $out.SrcIp=Get-Field $x 'IpAddress' }
    4625 { $out.Account=Get-Field $x 'TargetUserName'; $out.Type=Get-Field $x 'LogonType'; $out.SrcIp=Get-Field $x 'IpAddress'; $out.SubStatus=Get-Field $x 'SubStatus' }
    4672 { $out.Account=Get-Field $x 'SubjectUserName' }
    4688 { $out.Proc=Get-Field $x 'NewProcessName'; $out.Parent=Get-Field $x 'ParentProcessName'; $out.Cmd=Get-Field $x 'CommandLine' }
    4104 { $out.Script=Get-Field $x 'ScriptBlockText' }
    1    { $out.Image=Get-Field $x 'Image'; $out.Parent=Get-Field $x 'ParentImage'; $out.Cmd=Get-Field $x 'CommandLine'; $out.Guid=Get-Field $x 'ProcessGuid' }
    3    { $out.Image=Get-Field $x 'Image'; $out.Dst=(Get-Field $x 'DestinationIp')+':'+(Get-Field $x 'DestinationPort') }
    11   { $out.Image=Get-Field $x 'Image'; $out.File=Get-Field $x 'TargetFilename' }
    13   { $out.Image=Get-Field $x 'Image'; $out.Key=Get-Field $x 'TargetObject'; $out.Val=Get-Field $x 'Details' }
    22   { $out.Image=Get-Field $x 'Image'; $out.Query=Get-Field $x 'QueryName'; $out.Result=Get-Field $x 'QueryResults' }
    default { $out.Message = ($e.Message -split "`n")[0] }
  }
  [pscustomobject]$out
}
