// RwxDemonstrator.cs - BENIGN and INERT. Its only job is to create the MEMORY ARTEFACT that every
// in-memory-execution technique leaves behind, so you can DETECT it - without being a loader.
//
// It allocates one private PAGE_EXECUTE_READWRITE (RWX) region and fills it with inert filler bytes
// (0x90 NOP, 0xC3 RET). It then waits so a memory scanner can inspect it. It NEVER:
//   * creates a thread, nor calls/jumps into the region (execution is never transferred there),
//   * writes real shellcode (the filler is not a payload),
//   * injects into, opens, reads or writes any OTHER process.
// This is a target for your detectors (Find-UnbackedMemory.ps1, PE-sieve, Moneta) in Exercise 4, not
// a weapon. Removing the "never execute" property would turn it into a loader - do not.
//
// Build:  csc /out:RwxDemonstrator.exe .\src\RwxDemonstrator.cs
// Run:    .\RwxDemonstrator.exe   (prints its PID + the region address, then waits for Enter)
using System;
using System.Runtime.InteropServices;

class RwxDemonstrator
{
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr VirtualAlloc(IntPtr addr, UIntPtr size, uint allocType, uint protect);

    const uint MEM_COMMIT_RESERVE   = 0x1000 | 0x2000;
    const uint PAGE_EXECUTE_READWRITE = 0x40;   // the RWX protection defenders hunt for

    static void Main()
    {
        int size = 4096;
        IntPtr region = VirtualAlloc(IntPtr.Zero, (UIntPtr)size, MEM_COMMIT_RESERVE, PAGE_EXECUTE_READWRITE);
        if (region == IntPtr.Zero) { Console.WriteLine("VirtualAlloc failed."); return; }

        // Inert filler only. 0x90 = NOP, 0xC3 = RET. These are NOT a payload and are never executed.
        byte[] filler = new byte[size];
        for (int i = 0; i < size - 1; i++) filler[i] = 0x90;
        filler[size - 1] = 0xC3;
        Marshal.Copy(filler, 0, region, size);

        Console.WriteLine("PID={0}", System.Diagnostics.Process.GetCurrentProcess().Id);
        Console.WriteLine("RWX region at 0x{0:x} ({1} bytes). INERT - nothing executes here.", region.ToInt64(), size);
        Console.WriteLine("Now scan this PID:  .\\scripts\\Find-UnbackedMemory.ps1 -ProcessId {0}",
                          System.Diagnostics.Process.GetCurrentProcess().Id);
        Console.WriteLine("Then:  pe-sieve64.exe /pid {0}   and   Moneta64.exe --scan --pid {0}",
                          System.Diagnostics.Process.GetCurrentProcess().Id);
        Console.Write("Press Enter to free the region and exit...");
        Console.ReadLine();
    }
}
