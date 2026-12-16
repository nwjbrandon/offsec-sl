<#
  Invoke-LabRemoteExec.ps1 - a convenience wrapper that performs ONE built-in lateral-execution
  channel against a lab host you own, using LEGITIMATE lab credentials you supply (Get-Credential).
  Its only purpose is to GENERATE the telemetry you then detect - the "payload" is always benign:
  it writes `whoami` / `hostname` to C:\Windows\Temp\lab-<channel>.txt on the target. Nothing is
  exfiltrated, no secret is read, and NO credential-reuse (hash/ticket) is performed - this uses a
  normal password logon, exactly as an authorised admin would.

  This is a teaching aid. You are encouraged to type the raw commands by hand (they are in
  content.md and answers/README.md) so you understand each channel; this script just makes repeat
  runs consistent for the detection exercises.

  Usage (run on WS01, target WS02):
    .\Invoke-LabRemoteExec.ps1 -Target WS02 -Channel winrm
    .\Invoke-LabRemoteExec.ps1 -Target WS02 -Channel wmi
    .\Invoke-LabRemoteExec.ps1 -Target WS02 -Channel schtask
    .\Invoke-LabRemoteExec.ps1 -Target WS02 -Channel service
    .\Invoke-LabRemoteExec.ps1 -Target WS02 -Channel dcom
  (You will be prompted for lab.local\svc-admin and its lab password.)
#>
#Requires -Version 5.1
param(
  [Parameter(Mandatory)][string]$Target,
  [Parameter(Mandatory)][ValidateSet('wmi','winrm','schtask','service','dcom')][string]$Channel,
  [string]$User = 'lab.local\svc-admin'
)
$ErrorActionPreference = 'Stop'
$out = "C:\Windows\Temp\lab-$Channel.txt"
$cmd = "cmd /c whoami > $out & hostname >> $out"
$cred = Get-Credential -UserName $User -Message "Lab credentials for $Target ($Channel channel)"
Write-Host "[lab] $Channel -> $Target  (benign: writes $out on the target)" -ForegroundColor Cyan

switch ($Channel) {
  'wmi' {
    $s = New-CimSession -ComputerName $Target -Credential $cred
    Invoke-CimMethod -CimSession $s -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cmd }
    Remove-CimSession $s
  }
  'winrm' {
    Invoke-Command -ComputerName $Target -Credential $cred -ScriptBlock {
      whoami | Out-File C:\Windows\Temp\lab-winrm.txt
      hostname | Out-File C:\Windows\Temp\lab-winrm.txt -Append
    }
  }
  'schtask' {
    # schtasks takes the password on the command line; prompt-free for repeatability in the lab.
    $p = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
           [Runtime.InteropServices.Marshal]::SecureStringToBSTR($cred.Password))
    schtasks /create /s $Target /u $cred.UserName /p $p /tn LabDemo /sc once /st 00:00 `
             /tr "$cmd" /ru SYSTEM /f
    schtasks /run    /s $Target /u $cred.UserName /p $p /tn LabDemo
    Start-Sleep 3
    schtasks /delete /s $Target /u $cred.UserName /p $p /tn LabDemo /f
  }
  'service' {
    # NOTE: establish the auth context first; sc.exe uses the current session's SMB connection.
    net use "\\$Target\IPC$" /user:$($cred.UserName) `
      ([Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($cred.Password))) | Out-Null
    sc.exe "\\$Target" create LabCmd binPath= "$cmd" start= demand | Out-Null
    sc.exe "\\$Target" start  LabCmd    # will report start failure - expected; the command already ran
    Start-Sleep 2
    sc.exe "\\$Target" delete LabCmd    | Out-Null
    net use "\\$Target\IPC$" /delete    | Out-Null
  }
  'dcom' {
    $dcom = [activator]::CreateInstance([type]::GetTypeFromProgID('MMC20.Application',$Target))
    $dcom.Document.ActiveView.ExecuteShellCommand('cmd.exe',$null,"/c $cmd",'7')
  }
}
Write-Host "[lab] done. Now read the telemetry with Watch-LateralMovement.ps1 (on the TARGET and DC)." -ForegroundColor Green
