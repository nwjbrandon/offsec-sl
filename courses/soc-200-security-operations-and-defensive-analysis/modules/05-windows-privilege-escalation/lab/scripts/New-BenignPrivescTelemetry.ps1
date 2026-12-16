<#
  New-BenignPrivescTelemetry.ps1  -  SOC-200 Module 05. Run ELEVATED on a WINDOWS VM YOU OWN and
  have SNAPSHOTTED. Generates BENIGN telemetry that has the SAME SHAPE as the escalation families in
  content.md, so you can practise detecting them. It is NOT an exploit and performs NO privilege
  escalation:
     * it creates a throwaway service whose binPath is UNQUOTED-WITH-SPACES, but the binary is just
       whoami.exe and the service is NEVER STARTED, then deleted (7045/4697 shape);
     * it registers a scheduled task that runs whoami as SYSTEM, then deletes it (4698 shape);
     * it WRITES AND IMMEDIATELY DELETES a harmless value under a UAC-hijack registry key WITHOUT
       launching any auto-elevate binary - you get the registry PLANT artefact (Sysmon 13) with no
       actual bypass;
     * it creates and connects to a named pipe for a moment (Sysmon 17/18 shape);
     * optionally (-Elevate) it relaunches whoami via a CONSENTED UAC prompt to show a legitimate
       Medium->High integrity jump (Sysmon 1) for contrast.
  Every artefact carries the marker string LABSIM-PRIVESC so you can find exactly what you created.
  Nothing here reaches the network; nothing is uploaded. Undo with Reset-Lab.ps1.
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
param([switch]$Elevate)
$ErrorActionPreference = 'Continue'
$TAG = 'LABSIM-PRIVESC'
Write-Host "`n[*] Generating BENIGN priv-esc-shaped telemetry (marker: $TAG)..." -ForegroundColor Cyan

# 1) Service misconfig shape: unquoted path WITH SPACES, binary is harmless, service never started.
$svc = "labsim_privesc_svc"
$unquoted = "C:\Program Files\LabSim $TAG\whoami.exe"   # intentionally unquoted + spaced
Write-Host "[1] service (unquoted spaced binPath, never started): $svc" -ForegroundColor White
cmd /c "sc create $svc binPath= $unquoted start= demand DisplayName= `"$TAG svc`"" | Out-Null
#   -> System 7045 + Security 4697 with an UNQUOTED+SPACES ImagePath. We do NOT start it.

# 2) Scheduled-task shape: runs whoami as SYSTEM.
$task = "LabSim_Privesc_Task"
Write-Host "[2] scheduled task (run-as SYSTEM): $task" -ForegroundColor White
cmd /c "schtasks /create /tn $task /tr `"cmd.exe /c whoami > %TEMP%\$TAG.txt`" /sc once /st 23:59 /ru SYSTEM /rl HIGHEST /f" | Out-Null
#   -> Security 4698 whose TaskContent XML shows the SYSTEM principal + the action.

# 3) UAC-bypass registry PLANT only (no auto-elevate binary launched -> NOT a bypass).
$uacKey = "HKCU:\Software\Classes\ms-settings\shell\open\command"
Write-Host "[3] UAC-hijack registry PLANT (planted + removed, no elevation): $uacKey" -ForegroundColor White
New-Item -Path $uacKey -Force | Out-Null
New-ItemProperty -Path $uacKey -Name '(default)' -Value "cmd.exe /c echo $TAG" -Force | Out-Null
New-ItemProperty -Path $uacKey -Name 'DelegateExecute' -Value '' -Force | Out-Null
#   -> Sysmon 13 registry-set on the hijack key. Remove it right away:
Remove-Item -Path "HKCU:\Software\Classes\ms-settings" -Recurse -Force -EA SilentlyContinue

# 4) Named-pipe shape (potato-style tell): create + connect to a labelled pipe briefly.
$pipe = "LabSim_$TAG"
Write-Host "[4] named pipe (create + connect): \\.\pipe\$pipe" -ForegroundColor White
try {
  $server = New-Object System.IO.Pipes.NamedPipeServerStream($pipe,[System.IO.Pipes.PipeDirection]::InOut)
  $client = New-Object System.IO.Pipes.NamedPipeClientStream('.',$pipe,[System.IO.Pipes.PipeDirection]::InOut)
  $client.Connect(1500); Start-Sleep -Milliseconds 200
  $client.Dispose(); $server.Dispose()
} catch { Write-Host "    (pipe demo skipped: $_)" -ForegroundColor DarkGray }
#   -> Sysmon 17 (pipe created) + 18 (pipe connected) with the labelled pipe name.

# 5) Optional: a CONSENTED, legitimate elevation to show a Medium->High integrity jump for contrast.
if ($Elevate) {
  Write-Host "[5] consented UAC elevation (click Yes): whoami at High integrity" -ForegroundColor White
  Start-Process -FilePath 'cmd.exe' -ArgumentList "/c whoami /all & echo $TAG & timeout 2" -Verb RunAs
  #   -> Sysmon 1 child at IntegrityLevel=High + Security 4672. This is a NORMAL elevation (with a
  #      consent.exe prompt in the lineage) - the contrast case for the bypass detection.
}

Start-Sleep -Seconds 2
Write-Host "`n[+] Done. Now triage with:  .\Watch-PrivescEvents.ps1 -Minutes 15 -OnlyLabSim" -ForegroundColor Cyan
Write-Host "    Clean up with:            .\Reset-Lab.ps1`n" -ForegroundColor Cyan
