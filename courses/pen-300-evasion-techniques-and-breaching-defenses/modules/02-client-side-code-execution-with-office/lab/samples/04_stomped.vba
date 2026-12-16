' sample 04 - SIMULATED "VBA stomping".
'
' In a real stomped document the compressed SOURCE stream is blanked or
' replaced while the compiled P-CODE still runs. A tool that reads only the
' source sees nothing; Office executes the p-code. We cannot ship a real
' OLE2 p-code blob as plain text, so this lab SIMULATES the split:
'
'   * this .vba file is the (blanked) SOURCE a naive analyst would read
'   * 04_stomped.pcode.txt is the decompiled P-CODE that actually runs
'
' detect.py models the mismatch: source looks clean, p-code is hostile.
' Lesson: "no indicators in the source" is NOT a clean verdict.

Attribute VB_Name = "Module1"

Private Sub Document_Open()
    ' (source cache blanked by stomping - nothing to see here)
End Sub
