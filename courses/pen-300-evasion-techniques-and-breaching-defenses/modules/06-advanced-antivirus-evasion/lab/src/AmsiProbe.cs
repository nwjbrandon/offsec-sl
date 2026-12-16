// AmsiProbe.cs - BENIGN. A defender's tool that only MEASURES whether AMSI is present and functioning
// in this process. It initialises AMSI and scans one harmless string ("hello, defender") to confirm
// the interface and provider respond, then reports the verdict. It does NOT patch, disable, corrupt,
// or bypass AMSI, and it scans nothing malicious. Use it (Exercise 3) to establish that AMSI is live
// before you reason about tampering - you can only detect tampering against a known-good baseline.
//
// Build (Windows, .NET Framework 4.8):
//   csc /out:AmsiProbe.exe .\src\AmsiProbe.cs
//
// Expected: "AMSI present; benign string verdict = AMSI_RESULT_CLEAN (0)".
using System;
using System.Runtime.InteropServices;

class AmsiProbe
{
    [DllImport("amsi.dll", CharSet = CharSet.Unicode)]
    static extern int AmsiInitialize(string appName, out IntPtr amsiContext);
    [DllImport("amsi.dll", CharSet = CharSet.Unicode)]
    static extern int AmsiScanString(IntPtr amsiContext, string str, string contentName,
                                     IntPtr amsiSession, out int result);
    [DllImport("amsi.dll")]
    static extern void AmsiUninitialize(IntPtr amsiContext);

    static void Main()
    {
        IntPtr ctx;
        int hr = AmsiInitialize("AmsiProbe-benign", out ctx);
        if (hr != 0) { Console.WriteLine("AmsiInitialize failed (HRESULT 0x{0:x}). AMSI may be unavailable.", hr); return; }

        int verdict;
        // A deliberately harmless string. We are confirming AMSI RESPONDS, not evading anything.
        int sr = AmsiScanString(ctx, "hello, defender", "AmsiProbe", IntPtr.Zero, out verdict);
        AmsiUninitialize(ctx);

        if (sr != 0) { Console.WriteLine("AmsiScanString failed (HRESULT 0x{0:x}).", sr); return; }

        // 0 = CLEAN, 1 = NOT_DETECTED, 2-31 = BLOCKED_BY_ADMIN range, >=32768 = DETECTED
        string name = verdict >= 32768 ? "AMSI_RESULT_DETECTED" : (verdict == 0 ? "AMSI_RESULT_CLEAN" : "AMSI_RESULT_NOT_DETECTED");
        Console.WriteLine("AMSI present; benign string verdict = {0} ({1}).", name, verdict);
        Console.WriteLine("Interpretation: a CLEAN verdict here means AMSI is live and can be trusted as a baseline.");
    }
}
