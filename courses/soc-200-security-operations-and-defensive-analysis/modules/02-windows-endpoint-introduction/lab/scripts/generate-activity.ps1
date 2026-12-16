<#
  generate-activity.ps1  -  SOC-200 Module 02
  Benign activity generator for YOUR OWN Windows VM. Run it AFTER you have enabled the
  three telemetry switches (see lab README step 2). It produces harmless events that
  mirror the sample scenario so you can find and read them in your real logs.

  Nothing here is malicious: it starts/stops a notepad, runs whoami, does one DNS lookup
  and one loopback TCP connect, writes then deletes a file in %TEMP%, and sets then
  REMOVES a HKCU Run value. It also runs one benign -EncodedCommand so you get a real
  4104 to decode. Everything is cleaned up at the end.

  Usage (elevated PowerShell on the VM you own):
      .\generate-activity.ps1
  Then read the results with query-events.ps1 or Event Viewer.

  DO NOT run this on a production machine. It is for a disposable lab VM.
#>

[CmdletBinding()]
param()

Write-Host "[*] SOC-200 M02 benign activity generator" -ForegroundColor Cyan
$marker = "soc200_" + (Get-Date -Format "HHmmss")

# 1) Process creation (4688 / Sysmon 1): a benign parent->child you can find later.
Write-Host "[*] Spawning notepad (process-create telemetry)..."
$np = Start-Process notepad.exe -PassThru
Start-Sleep -Seconds 1
Stop-Process -Id $np.Id -ErrorAction SilentlyContinue

Write-Host "[*] Running whoami (command-line capture)..."
cmd.exe /c "whoami > `$null" | Out-Null

# 2) A benign -EncodedCommand so you get a real 4104 to decode.
Write-Host "[*] Running a benign encoded command (Script Block log 4104)..."
$inner = "Write-Output '$marker script block'"
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($inner))
powershell.exe -NoProfile -EncodedCommand $enc | Out-Null
Write-Host "    encoded blob was: $enc"

# 3) DNS query + loopback TCP connect (Sysmon 22 / 3) from powershell.
Write-Host "[*] DNS lookup + loopback connect (network telemetry)..."
try { Resolve-DnsName -Name "localhost" -ErrorAction SilentlyContinue | Out-Null } catch {}
try { (New-Object Net.Sockets.TcpClient).Connect("127.0.0.1", 135) } catch {}

# 4) File create in %TEMP% (Sysmon 11), then clean up.
$drop = Join-Path $env:TEMP "$marker.ps1"
Write-Host "[*] Writing then deleting $drop (file-create telemetry)..."
Set-Content -Path $drop -Value "# $marker benign" -Force
Remove-Item $drop -Force -ErrorAction SilentlyContinue

# 5) HKCU Run value (Sysmon 13 / registry), then REMOVE it (no real persistence).
$runKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
Write-Host "[*] Setting then removing a Run value '$marker' (registry telemetry)..."
New-ItemProperty -Path $runKey -Name $marker -Value "notepad.exe" -PropertyType String -Force | Out-Null
Remove-ItemProperty -Path $runKey -Name $marker -ErrorAction SilentlyContinue

Write-Host "[+] Done. Marker string for grepping your logs: $marker" -ForegroundColor Green
Write-Host "    Now read the telemetry with:  .\query-events.ps1 -Minutes 10"
