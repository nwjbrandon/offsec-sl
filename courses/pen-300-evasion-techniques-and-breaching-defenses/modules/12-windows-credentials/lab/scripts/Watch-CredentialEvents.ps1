<#
  Watch-CredentialEvents.ps1 - READ-ONLY. Pulls the recent credential-access telemetry the module
  cares about so you can confirm a detection fired. Reads event logs only; changes nothing.

      Sysmon EID 10  ProcessAccess to lsass.exe  (the headline) - shows SourceImage + GrantedAccess
      Sysmon EID 1   ProcessCreate               - reg.exe / vssadmin / launcher command lines
      Sysmon EID 13  RegistryEvent               - access to SAM / SECURITY hives
      Security 4688  process create (w/ cmdline)
      Security 4656/4663 handle/object access (needs SACL + Handle Manipulation auditing)
      Security 4769  Kerberos service-ticket request (roasting shape)

  Usage:  .\Watch-CredentialEvents.ps1 [-Minutes 10]
#>
#Requires -Version 5.1
param([int]$Minutes = 10)
$ErrorActionPreference = 'SilentlyContinue'
$since = (Get-Date).AddMinutes(-$Minutes)

function Section($t) { Write-Host "`n=== $t ===" -ForegroundColor Cyan }

Section "Sysmon Event 10 - ProcessAccess to lsass.exe  (GrantedAccess masks: 0x1010/0x1410/0x1438 = memory-read = high signal)"
Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-Sysmon/Operational'; Id=10; StartTime=$since } |
    ForEach-Object {
        $x = [xml]$_.ToXml(); $d = @{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
        if ($d.TargetImage -match 'lsass\.exe') {
            [pscustomobject]@{ Time=$_.TimeCreated; Source=$d.SourceImage; GrantedAccess=$d.GrantedAccess; CallTrace=($d.CallTrace -replace '\|.*','...') }
        }
    } | Format-Table -AutoSize

Section "Sysmon Event 1 - ProcessCreate matching reg/vssadmin/wmic/esentutl"
Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-Sysmon/Operational'; Id=1; StartTime=$since } |
    ForEach-Object { $x=[xml]$_.ToXml(); $d=@{}; $x.Event.EventData.Data|ForEach-Object{$d[$_.Name]=$_.'#text'}; [pscustomobject]@{Time=$_.TimeCreated;Cmd=$d.CommandLine} } |
    Where-Object { $_.Cmd -match 'reg(\.exe)?\s+save|vssadmin|wmic.*shadow|esentutl|SAM|SECURITY' } |
    Format-Table -AutoSize -Wrap

Section "Sysmon Event 13 - RegistryEvent on credential hives"
Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-Sysmon/Operational'; Id=13; StartTime=$since } -MaxEvents 20 |
    ForEach-Object { $x=[xml]$_.ToXml(); $d=@{}; $x.Event.EventData.Data|ForEach-Object{$d[$_.Name]=$_.'#text'}; [pscustomobject]@{Time=$_.TimeCreated;Image=$d.Image;Target=$d.TargetObject} } |
    Format-Table -AutoSize -Wrap

Section "Security 4688 - process create with command line"
Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4688; StartTime=$since } -MaxEvents 20 |
    Select-Object TimeCreated, @{n='Msg';e={ ($_.Message -split "`n" | Select-String 'Process Command Line|New Process Name') -join ' ' }} |
    Format-Table -AutoSize -Wrap

Section "Security 4656/4663 - object access (needs SACL + Handle Manipulation auditing)"
Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4656,4663; StartTime=$since } -MaxEvents 20 |
    Select-Object TimeCreated, Id, @{n='Obj';e={ ($_.Message -split "`n" | Select-String 'Object Name|Accesses') -join ' ' }} |
    Format-Table -AutoSize -Wrap

Section "Security 4769 - Kerberos service-ticket requests (roasting: many SPNs / RC4 0x17 from one principal)"
Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4769; StartTime=$since } -MaxEvents 20 |
    Select-Object TimeCreated, @{n='Msg';e={ ($_.Message -split "`n" | Select-String 'Service Name|Ticket Encryption') -join ' ' }} |
    Format-Table -AutoSize -Wrap

Write-Host "`n(No events in a section = that source produced nothing in the window, OR that auditing is off - check Ex.1.)" -ForegroundColor DarkGray
