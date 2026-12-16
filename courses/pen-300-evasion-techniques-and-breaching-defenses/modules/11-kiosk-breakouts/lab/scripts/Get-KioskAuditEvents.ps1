<#
  Get-KioskAuditEvents.ps1 - pull the events that reveal a breakout attempt, successful or not.
  Run as admin after a breakout check. Read-only. If a log is empty, confirm auditing was enabled
  BEFORE the attempt (Harden-Kiosk.ps1 turns it on).

  High-fidelity signal: a cmd.exe / powershell.exe / explorer.exe whose PARENT is the kiosk app,
  winlogon.exe, utilman.exe or sethc.exe. The last two are the classic accessibility-swap signature.
#>
[CmdletBinding()]
param([int]$MaxEvents = 40)

$suspectChildren = 'cmd.exe','powershell.exe','pwsh.exe','explorer.exe','mmc.exe','wscript.exe','cscript.exe','regedit.exe','taskmgr.exe'
$suspectParents  = 'winlogon.exe','utilman.exe','sethc.exe','osk.exe','narrator.exe','magnify.exe'

"==== 4688 process creation (suspicious children / parents) ===="
try {
    Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4688 } -MaxEvents 400 -ErrorAction Stop |
    ForEach-Object {
        $x = [xml]$_.ToXml()
        $d = @{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
        $newImg = Split-Path $d['NewProcessName'] -Leaf
        $parImg = Split-Path $d['ParentProcessName'] -Leaf
        if (($suspectChildren -contains $newImg) -or ($suspectParents -contains $parImg)) {
            [pscustomobject]@{
                Time    = $_.TimeCreated
                New     = $newImg
                Parent  = $parImg
                CmdLine = $d['CommandLine']
                User    = $d['SubjectUserName']
            }
        }
    } | Select-Object -First $MaxEvents | Format-Table -AutoSize -Wrap
} catch { "  (no Security/4688 events - is 'Audit Process Creation' enabled?)" }

"`n==== 4624/4625 logon / failed logon ===="
try {
    Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4624,4625 } -MaxEvents $MaxEvents -ErrorAction Stop |
    Select-Object TimeCreated, Id, @{n='Msg';e={ ($_.Message -split "`n")[0] }} | Format-Table -AutoSize
} catch { "  (no logon events found)" }

"`n==== AppLocker 8003 (audit) / 8004 (block) ===="
foreach ($log in 'Microsoft-Windows-AppLocker/EXE and DLL','Microsoft-Windows-AppLocker/MSI and Script') {
    try {
        Get-WinEvent -FilterHashtable @{ LogName=$log; Id=8003,8004 } -MaxEvents $MaxEvents -ErrorAction Stop |
        Select-Object TimeCreated, Id, @{n='Msg';e={ ($_.Message -split "`n")[0] }} | Format-Table -AutoSize
    } catch { "  ($log : no events / AppLocker not configured)" }
}

"`n==== Microsoft-Windows-AssignedAccess/Operational ===="
try {
    Get-WinEvent -LogName 'Microsoft-Windows-AssignedAccess/Operational' -MaxEvents $MaxEvents -ErrorAction Stop |
    Select-Object TimeCreated, Id, @{n='Msg';e={ ($_.Message -split "`n")[0] }} | Format-Table -AutoSize
} catch { "  (Assigned Access log empty or not present on this edition)" }
