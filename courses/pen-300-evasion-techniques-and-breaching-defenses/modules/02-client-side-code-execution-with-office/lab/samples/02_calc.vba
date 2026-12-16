' sample 02 - benign but "malicious-shaped": on-open plus process execution.
' Launches the calculator. The payload is harmless; the STRUCTURE
' (runs on open AND spawns a child process) is what a detector flags.
' This is the WINWORD.EXE -> child-process relationship from content.md.

Attribute VB_Name = "Module1"

Sub AutoOpen()
    Dim sh As Object
    Set sh = CreateObject("WScript.Shell")
    sh.Run "calc.exe", 0, False
End Sub

' legacy alias so it also fires in older Word
Sub Auto_Open()
    AutoOpen
End Sub
