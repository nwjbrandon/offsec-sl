<#
  Get-LsassProtectionStatus.ps1 - READ-ONLY. Reports the protection level of lsass.exe so you can
  verify RunAsPPL actually took effect after reboot (not merely that the registry value is set).
  It queries the process protection level via the documented NtQueryInformationProcess
  (ProcessProtectionInformation) class. It reads a status word only - no memory is read from LSASS.

  Expected after a successful RunAsPPL reboot:  ProtectionLevel = PsProtectedSignerLsa-Light
  Before / if PPL failed to apply:              ProtectionLevel = None

  Usage:  .\Get-LsassProtectionStatus.ps1
#>
#Requires -Version 5.1
$ErrorActionPreference = 'Stop'

$sig = @'
using System;
using System.Runtime.InteropServices;
public static class Prot {
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern IntPtr OpenProcess(int access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool CloseHandle(IntPtr h);
    [StructLayout(LayoutKind.Sequential)]
    public struct PS_PROTECTION { public byte Level; }
    [DllImport("ntdll.dll")]
    public static extern int NtQueryInformationProcess(IntPtr h, int cls, ref PS_PROTECTION info, int len, ref int ret);
}
'@
Add-Type -TypeDefinition $sig -ErrorAction Stop

$PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
$ProcessProtectionInformation      = 61

$lsass = Get-Process lsass
$h = [Prot]::OpenProcess($PROCESS_QUERY_LIMITED_INFORMATION, $false, $lsass.Id)
if ($h -eq [IntPtr]::Zero) { throw "OpenProcess(QUERY_LIMITED) on lsass failed - run elevated." }

$info = New-Object Prot+PS_PROTECTION
$ret  = 0
$status = [Prot]::NtQueryInformationProcess($h, $ProcessProtectionInformation, [ref]$info, 1, [ref]$ret)
[void][Prot]::CloseHandle($h)

if ($status -ne 0) { throw ("NtQueryInformationProcess failed: 0x{0:x}" -f $status) }

# PS_PROTECTION byte: low 3 bits = Type (0 None,1 Light,2 Protected); high 5 bits = Signer.
$type   = $info.Level -band 0x07
$signer = ($info.Level -shr 3) -band 0x1f
$typeName   = @('None','ProtectedLight','Protected')[$type]
$signerName = @{0='None';1='Authenticode';2='CodeGen';3='Antimalware';4='Lsa';5='Windows';6='WinTcb';7='WinSystem'}[$signer]

Write-Host ("LSASS (pid {0}) protection byte = 0x{1:x2}" -f $lsass.Id, $info.Level) -ForegroundColor Cyan
Write-Host ("  Type   = {0}" -f $typeName)
Write-Host ("  Signer = {0}" -f $signerName)
if ($type -eq 1 -and $signer -eq 4) {
    Write-Host "[+] LSASS is running as PsProtectedSignerLsa-Light. RunAsPPL is EFFECTIVE." -ForegroundColor Green
} else {
    Write-Host "[!] LSASS is NOT PPL-protected. If you set RunAsPPL, confirm you REBOOTED and no policy/driver blocked it." -ForegroundColor Yellow
}
