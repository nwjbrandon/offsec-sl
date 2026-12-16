// BenignMarker.cs - the ONLY "unauthorized" program used in this lab. It is deliberately inert.
//
// All it does is write a small marker file and print one line, then exit. It performs NO injection,
// NO network, NO persistence, NO privilege change. Its entire purpose is to be an UNSIGNED, unknown
// executable so that:
//   - dropped into a user-writable subfolder of an allowed path (Exercise 4), it demonstrates the
//     "writable allowed path" bypass class: the default %WINDIR%\* path rule lets it run, and you see
//     the AppLocker 8002 (allowed) event for it;
//   - after you harden the policy (Exercise 6), the same exe should produce an 8004 (blocked) event.
//
// The marker file proves "code actually executed" without the program doing anything harmful.
//
// Build (on the VM, .NET Framework 4.8):
//   csc /nologo /out:BenignMarker.exe .\src\BenignMarker.cs
// Run:
//   .\BenignMarker.exe
//   .\BenignMarker.exe "C:\Windows\Temp\applab_marker_ex4.txt"   // write marker into a writable allowed path

using System;
using System.IO;

internal static class BenignMarker
{
    private static int Main(string[] args)
    {
        string path = (args.Length > 0 && !string.IsNullOrWhiteSpace(args[0]))
            ? args[0]
            : Path.Combine(Path.GetTempPath(), "applab_marker_" + DateTime.Now.ToString("HHmmss") + ".txt");

        string line = string.Format(
            "BenignMarker ran at {0:o} as {1}\\{2} from {3}{4}",
            DateTime.Now,
            Environment.UserDomainName,
            Environment.UserName,
            AppDomain.CurrentDomain.BaseDirectory,
            Environment.NewLine);

        try
        {
            File.AppendAllText(path, line);
            Console.WriteLine("[BenignMarker] wrote marker -> " + path);
        }
        catch (Exception ex)
        {
            Console.WriteLine("[BenignMarker] could not write marker: " + ex.Message);
            // Still prove execution: the console line above/below is itself the evidence.
        }

        Console.WriteLine("[BenignMarker] this process executed. That is the entire point. Exiting 0.");
        return 0;
    }
}
