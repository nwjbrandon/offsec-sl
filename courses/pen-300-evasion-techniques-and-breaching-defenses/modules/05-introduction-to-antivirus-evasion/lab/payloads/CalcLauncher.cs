// CalcLauncher.cs - a deliberately BENIGN payload: it launches the Windows calculator and exits.
// Defender does not flag calc.exe, which is the point: it gives you a known-benign baseline whose
// ON-DISK HASH and string content you can transform (Exercise 5/6) and measure, without ever
// handling real malware. Compile with:   csc /out:CalcLauncher.exe CalcLauncher.cs
using System.Diagnostics;

class CalcLauncher
{
    static void Main()
    {
        // marker string you can obfuscate to watch a string-based hash/signature change
        string marker = "PEN300-LAB-BENIGN-MARKER";
        System.Console.WriteLine(marker);
        Process.Start("calc.exe");
    }
}
