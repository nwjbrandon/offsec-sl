<#
  Find-UnbackedMemory.ps1 - a BENIGN defensive memory scanner. For a given process it walks the
  committed memory regions with VirtualQueryEx and flags the two highest-value in-memory-execution
  heuristics from the module:
      * MEM_PRIVATE regions that are executable (PAGE_EXECUTE*)   -> unbacked executable memory
      * any PAGE_EXECUTE_READWRITE region                         -> RWX
  It READS region metadata only (MEMORY_BASIC_INFORMATION). It does NOT read, write, dump or execute
  any memory contents, and it injects nothing. This is a measurement tool for Exercises 3-5.

  Usage:  .\Find-UnbackedMemory.ps1 -ProcessId <pid>
  Note:   JIT engines (the CLR itself, browsers) legitimately use private RX memory - expect benign
          hits in .NET/PowerShell processes and baseline them. That nuance is the point of the lab.
#>
param([Parameter(Mandatory)][int]$ProcessId)
#Requires -Version 5.1

$sig = @'
using System;
using System.Runtime.InteropServices;
public static class Vq {
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern IntPtr OpenProcess(int access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool CloseHandle(IntPtr h);
    [StructLayout(LayoutKind.Sequential)]
    public struct MBI {
        public IntPtr BaseAddress; public IntPtr AllocationBase; public int AllocationProtect;
        public IntPtr RegionSize;  public int State; public int Protect; public int Type;
    }
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern IntPtr VirtualQueryEx(IntPtr h, IntPtr addr, out MBI mbi, IntPtr len);
}
'@
Add-Type -TypeDefinition $sig -ErrorAction Stop

# PROCESS_QUERY_INFORMATION (0x0400). We only query region metadata - no VM_READ, no VM_WRITE.
$h = [Vq]::OpenProcess(0x0400, $false, $ProcessId)
if ($h -eq [IntPtr]::Zero) { throw "OpenProcess failed (try elevated; PID valid?). Win32=$([ComponentModel.Win32Exception]::new())" }

$MEM_COMMIT  = 0x1000
$MEM_PRIVATE = 0x20000
$MEM_IMAGE   = 0x1000000
$execMask    = 0x10 + 0x20 + 0x40 + 0x80   # EXECUTE | EXECUTE_READ | EXECUTE_READWRITE | EXECUTE_WRITECOPY
$RWX         = 0x40                          # PAGE_EXECUTE_READWRITE

$findings = New-Object System.Collections.Generic.List[object]
$addr = [IntPtr]::Zero
$mbiSize = [IntPtr][System.Runtime.InteropServices.Marshal]::SizeOf([type][Vq+MBI])

while ($true) {
    $mbi = New-Object Vq+MBI
    $r = [Vq]::VirtualQueryEx($h, $addr, [ref]$mbi, $mbiSize)
    if ($r -eq [IntPtr]::Zero) { break }

    $committed  = ($mbi.State -band $MEM_COMMIT) -ne 0
    $executable = ($mbi.Protect -band $execMask) -ne 0
    $private    = ($mbi.Type -band $MEM_PRIVATE) -ne 0
    $image      = ($mbi.Type -band $MEM_IMAGE) -ne 0
    $isRwx      = ($mbi.Protect -band $RWX) -ne 0

    if ($committed -and $executable -and ($private -or $isRwx) -and -not $image) {
        $findings.Add([pscustomobject]@{
            BaseAddress = ('0x{0:x}' -f $mbi.BaseAddress.ToInt64())
            SizeKB      = [math]::Round($mbi.RegionSize.ToInt64()/1KB,1)
            Protect     = ('0x{0:x}' -f $mbi.Protect)
            Finding     = if ($isRwx) { 'RWX (private executable+writable)' } else { 'unbacked executable (MEM_PRIVATE RX)' }
        })
    }
    $next = $mbi.BaseAddress.ToInt64() + $mbi.RegionSize.ToInt64()
    if ($next -le $addr.ToInt64()) { break }
    $addr = [IntPtr]$next
}
[void][Vq]::CloseHandle($h)

if ($findings.Count -eq 0) { Write-Host "[+] No unbacked executable / RWX regions found in PID $ProcessId." -ForegroundColor Green }
else {
    Write-Host "[!] $($findings.Count) suspicious region(s) in PID $ProcessId (baseline JIT hits in .NET/PS):" -ForegroundColor Yellow
    $findings | Format-Table -AutoSize
}
