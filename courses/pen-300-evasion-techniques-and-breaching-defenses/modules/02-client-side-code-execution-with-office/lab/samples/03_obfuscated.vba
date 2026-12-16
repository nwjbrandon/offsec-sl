' sample 03 - benign payload, obfuscated to hide a string from grep/signatures.
' The macro builds a hidden marker tag at runtime from Chr() codes and
' StrReverse, so the literal never appears in the source. Your job in
' Exercise 3 is to RECOVER that hidden string by hand or with detect.py.
' Nothing here launches a real payload - it only assembles and shows a tag.

Attribute VB_Name = "Module2"

Private Sub Document_Open()
    Dim s As String
    ' characters are reversed, each emitted via Chr() to defeat string matching
    s = Chr(114) & Chr(101) & Chr(107) & Chr(114) & Chr(97) & Chr(109) & _
        Chr(45) & Chr(100) & Chr(101) & Chr(103) & Chr(97) & Chr(116) & _
        Chr(115) & Chr(45) & Chr(50) & Chr(48) & Chr(109) & Chr(45) & _
        Chr(112) & Chr(101) & Chr(115) & Chr(111)
    s = StrReverse(s)
    ' in real malware 's' would be a URL, command, or key; here it is just a tag
    MsgBox s, vbInformation, "decoded"
End Sub
