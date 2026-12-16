' benign-dropper.vbs  -  SOC-200 Module 04  (DEFENSIVE / TELEMETRY GENERATOR)
' ---------------------------------------------------------------------------
' Produces the telemetry SHAPE of a script-host dropper on a VM YOU OWN.
' BENIGN: its only effect is to open Notepad. No download, no network, no
' payload. A real dropper would .Run a PowerShell download cradle here; you
' never write that. Detection (content.md R2) keys on wscript/cscript being
' the parent of an interpreter and/or running from a user-writable path.
'
' USE (your own VM): double-click, or run:  wscript benign-dropper.vbs
' ---------------------------------------------------------------------------
Dim sh
Set sh = CreateObject("WScript.Shell")
sh.Run "notepad.exe", 1, False
