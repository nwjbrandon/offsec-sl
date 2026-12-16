' sample 01 - benign on-open macro, no OS interaction
' Represents a macro that runs when the document opens but only shows a
' message box. Triage question: is "runs on open" alone enough to flag it?

Attribute VB_Name = "ThisDocument"

Private Sub Document_Open()
    MsgBox "Macro executed as: " & Environ("USERNAME"), vbInformation, "lab"
End Sub
