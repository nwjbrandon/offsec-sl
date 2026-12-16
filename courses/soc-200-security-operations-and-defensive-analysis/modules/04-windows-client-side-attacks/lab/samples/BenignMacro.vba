' BenignMacro.vba  -  SOC-200 Module 04  (DEFENSIVE / TELEMETRY GENERATOR)
' ---------------------------------------------------------------------------
' PURPOSE: produce the *telemetry shape* of a macro-bearing document on a
' Windows VM YOU OWN, so you can practise detecting it. It is deliberately
' BENIGN: its entire effect is to launch the Calculator. There is no download,
' no network, no payload, no obfuscation. This is NOT a weaponised document.
'
' USE (on your own VM only):
'   1. Create a new Word document, Developer tab -> Visual Basic.
'   2. Double-click "ThisDocument", paste this code.
'   3. Save as a macro-enabled document (.docm).
'   4. Close, reopen, and click "Enable Content".
'   -> calc.exe launches; Sysmon logs WINWORD.EXE as the PARENT of calc.exe.
'
' A REAL malicious macro would, in place of "calc.exe", launch
' powershell/cmd with a download cradle. You never write that version. The
' detection (content.md R1) fires on the EDGE -- Office app spawning any
' interpreter -- regardless of the harmless payload here.
' ---------------------------------------------------------------------------

Private Sub Document_Open()
    ' Runs automatically when the document is opened (after Enable Content).
    Shell "calc.exe", vbNormalFocus
End Sub

Sub AutoOpen()
    ' Alternate auto-run entry point used by older/Word hosts.
    Shell "calc.exe", vbNormalFocus
End Sub
