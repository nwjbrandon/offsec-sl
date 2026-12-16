<#
  Watch-LateralMovement.ps1 - READ-ONLY. Pulls the recent lateral-movement telemetry so you can
  confirm a detection fired. Reads event logs only; changes nothing. Run it ON THE TARGET host
  (for 4624/4672/channel artefacts) and ON THE DC (for 4768/4769/4776).

      Security 4624  logon  (watch Logon Type 3 network / 9 NewCreds / 10 RDP, and the Auth Package)
      Security 4648  explicit-credential logon (SOURCE host) - "A used creds for B to reach C"
      Security 4672  special privileges (admin) assigned to a new logon
      Security 4697/7045  service installed            Security 4698  scheduled task created
      Security 4768/4769/4776  Kerberos TGT/TGS / NTLM validation (DC)
      Sysmon   1     ProcessCreate - the ParentImage tell (services/WmiPrvSE/wsmprovhost/mmc)
      WMI-Activity / WinRM / PowerShell 4104 operational artefacts

  Usage:  .\Watch-LateralMovement.ps1 [-Minutes 10]
#>
#Requires -Version 5.1
param([int]$Minutes = 10)
$ErrorActionPreference = 'SilentlyContinue'
$since = (Get-Date).AddMinutes(-$Minutes)
function Section($t){ Write-Host "`n=== $t ===" -ForegroundColor Cyan }
function Fields($e){ $x=[xml]$e.ToXml(); $d=@{}; $x.Event.EventData.Data|ForEach-Object{$d[$_.Name]=$_.'#text'}; $d }

Section "Security 4624 - logons  (LogonType 3=network 9=newcreds 10=RDP; note AuthenticationPackage)"
Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4624; StartTime=$since } -MaxEvents 40 |
  ForEach-Object { $d=Fields $_; if ($d.LogonType -in '3','9','10') {
    [pscustomobject]@{ Time=$_.TimeCreated; Type=$d.LogonType; Pkg=$d.AuthenticationPackageName;
                       Account="$($d.TargetDomainName)\$($d.TargetUserName)"; From=$d.IpAddress; Proc=$d.ProcessName } } } |
  Format-Table -AutoSize

Section "Security 4648 - explicit-credential logon (run on the SOURCE host)"
Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4648; StartTime=$since } -MaxEvents 20 |
  ForEach-Object { $d=Fields $_; [pscustomobject]@{ Time=$_.TimeCreated;
    Using="$($d.TargetDomainName)\$($d.TargetUserName)"; Target=$d.TargetServerName; Proc=$d.ProcessName } } |
  Format-Table -AutoSize -Wrap

Section "Security 4672 - special privileges (admin) assigned to new logon"
Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4672; StartTime=$since } -MaxEvents 20 |
  ForEach-Object { $d=Fields $_; [pscustomobject]@{ Time=$_.TimeCreated; Account="$($d.SubjectDomainName)\$($d.SubjectUserName)" } } |
  Format-Table -AutoSize

Section "Service install (7045 System / 4697 Security) and Scheduled task (4698)"
Get-WinEvent -FilterHashtable @{ LogName='System'; Id=7045; StartTime=$since } -MaxEvents 10 |
  Select-Object TimeCreated, @{n='Msg';e={($_.Message -split "`n" | Select-String 'Service Name|Service File Name') -join ' '}} | Format-Table -AutoSize -Wrap
Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4697,4698; StartTime=$since } -MaxEvents 10 |
  Select-Object TimeCreated, Id, @{n='Msg';e={($_.Message -split "`n" | Select-String 'Service Name|Task Name|Command') -join ' '}} | Format-Table -AutoSize -Wrap

Section "DC auth view: Kerberos 4768/4769 (watch RC4 etype 0x17) and NTLM 4776"
Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4768,4769,4776; StartTime=$since } -MaxEvents 20 |
  Select-Object TimeCreated, Id, @{n='Msg';e={($_.Message -split "`n" | Select-String 'Account Name|Service Name|Ticket Encryption|Workstation') -join ' '}} | Format-Table -AutoSize -Wrap

Section "Sysmon 1 - ParentImage tell (services/WmiPrvSE/wsmprovhost/mmc/explorer -> cmd/powershell)"
Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-Sysmon/Operational'; Id=1; StartTime=$since } -MaxEvents 40 |
  ForEach-Object { $d=Fields $_; [pscustomobject]@{ Time=$_.TimeCreated; Parent=(Split-Path $d.ParentImage -Leaf); Image=(Split-Path $d.Image -Leaf); Cmd=$d.CommandLine } } |
  Where-Object { $_.Parent -match 'services|WmiPrvSE|wsmprovhost|mmc|explorer|svchost' -and $_.Image -match 'cmd|powershell|whoami|hostname' } |
  Format-Table -AutoSize -Wrap

Section "WinRM / WMI-Activity / PowerShell 4104 (channel-specific)"
Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-WMI-Activity/Operational'; StartTime=$since } -MaxEvents 10 |
  Select-Object TimeCreated, Id, @{n='Msg';e={($_.Message -split "`n")[0]}} | Format-Table -AutoSize -Wrap
Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104; StartTime=$since } -MaxEvents 5 |
  Select-Object TimeCreated, @{n='ScriptBlock';e={($_.Message -split "`n" | Select-Object -First 2) -join ' '}} | Format-Table -AutoSize -Wrap

Write-Host "`n(No events in a section = nothing in the window OR that source/auditing is off - re-check Ex.1.)" -ForegroundColor DarkGray
