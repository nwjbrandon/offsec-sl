<#
  Invoke-BenignLsassHandleProbe.ps1 - a BENIGN, INERT telemetry generator. It calls OpenProcess on
  lsass.exe to generate a Sysmon Event 10 (ProcessAccess) that you then detect, and to demonstrate
  whether RunAsPPL blocks the handle. IT NEVER READS, COPIES OR DUMPS LSASS MEMORY: there is no
  ReadProcessMemory, no MiniDumpWriteDump, no parsing - it opens a handle, reports the result, and
  closes it immediately.

  Two modes let you see the GrantedAccess distinction the detection relies on:
    (default)      requests PROCESS_QUERY_LIMITED_INFORMATION (0x1000) - a BENIGN mask that even
                   Task Manager uses. Expect success + a LOW-signal Event 10.
    -RequestVmRead requests PROCESS_QUERY_INFORMATION | PROCESS_VM_READ (0x1010) - the mask a dumper
                   WOULD need. On a hardened host this is DOWN-GRANTED or DENIED by RunAsPPL/ASR,
                   which is exactly the protection you are verifying. Still no memory is read.

  Run it, then find the Event 10 with Watch-CredentialEvents.ps1 and read its GrantedAccess field.

  Usage:  .\Invoke-BenignLsassHandleProbe.ps1 [-RequestVmRead]
#>
#Requires -Version 5.1
param([switch]$RequestVmRead)
$ErrorActionPreference = 'Stop'

$sig = @'
using System;
using System.Runtime.InteropServices;
public static class Probe {
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern IntPtr OpenProcess(int access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool CloseHandle(IntPtr h);
}
'@
Add-Type -TypeDefinition $sig -ErrorAction Stop

$PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
$PROCESS_QUERY_INFORMATION         = 0x0400
$PROCESS_VM_READ                   = 0x0010

if ($RequestVmRead) {
    $mask = $PROCESS_QUERY_INFORMATION -bor $PROCESS_VM_READ   # 0x1010 - the "dumper" mask
    $label = 'PROCESS_QUERY_INFORMATION | PROCESS_VM_READ (0x1010) - memory-read rights a dumper needs'
} else {
    $mask = $PROCESS_QUERY_LIMITED_INFORMATION                 # 0x1000 - benign
    $label = 'PROCESS_QUERY_LIMITED_INFORMATION (0x1000) - benign, Task-Manager-style'
}

$lsass = Get-Process lsass
Write-Host "[*] Target: lsass.exe (pid $($lsass.Id))" -ForegroundColor Cyan
Write-Host "[*] Requesting: $label" -ForegroundColor Cyan
Write-Host "[*] This probe NEVER reads LSASS memory. It opens and closes a handle only." -ForegroundColor DarkGray

$h = [Probe]::OpenProcess($mask, $false, $lsass.Id)
if ($h -eq [IntPtr]::Zero) {
    $err = [System.ComponentModel.Win32Exception]::new()
    Write-Host "[BLOCKED] OpenProcess failed: $($err.Message)" -ForegroundColor Green
    Write-Host "          If you requested VM_READ and this was DENIED/DOWN-GRANTED, RunAsPPL/ASR is" -ForegroundColor Green
    Write-Host "          protecting LSASS - a real dumper would fail here too. Protection VERIFIED." -ForegroundColor Green
} else {
    Write-Host "[OPENED]  Handle 0x$($h.ToString('x')) obtained with the requested mask." -ForegroundColor Yellow
    [void][Probe]::CloseHandle($h)
    Write-Host "          Handle closed immediately (no memory read). Now find the Sysmon Event 10:" -ForegroundColor Yellow
    Write-Host "          its GrantedAccess field shows what was ACTUALLY granted (may be down-graded)." -ForegroundColor Yellow
    if ($RequestVmRead) {
        Write-Host "          VM_READ succeeded => LSASS is NOT PPL-protected here. Enable RunAsPPL and retry." -ForegroundColor Yellow
    }
}
