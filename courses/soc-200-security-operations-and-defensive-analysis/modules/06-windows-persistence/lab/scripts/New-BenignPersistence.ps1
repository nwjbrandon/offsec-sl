#requires -Version 5.1
<#
  New-BenignPersistence.ps1  -  SOC-200 Module 06 (Windows Persistence, DEFENSIVE)

  Establishes BENIGN persistence on a Windows VM YOU OWN so you can practice
  DETECTING it. Every "payload" is harmless: calc.exe, notepad.exe, or a text
  marker. Nothing is downloaded, nothing malicious runs. Run inside a disposable
  lab VM, never on a production or shared machine.

  Six techniques (matching content.md):
    1  HKCU Run key            -> calc.exe              (no admin)
    2  Startup-folder .lnk      -> notepad.exe           (no admin)
    3  Scheduled task           -> notepad.exe           (admin for SYSTEM; user-ctx otherwise)
    4  Windows service (stopped)-> cmd /c exit           (ADMIN)
    5  WMI permanent subscription -> text marker          (ADMIN)
    6  IFEO Debugger on a FAKE target (winterdemo.exe)   (ADMIN, hijacks nothing)

  Items 4-6 need an elevated prompt. Run Remove-BenignPersistence.ps1 to undo
  everything. A -Tag string is stamped into each entry so teardown and hunting
  can find them.
#>
[CmdletBinding()]
param(
    [string]$Tag = 'SOC200M06'
)

$ErrorActionPreference = 'Stop'
function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}
$isAdmin = Test-Admin
Write-Host "[*] Building benign persistence (tag=$Tag). Admin=$isAdmin" -ForegroundColor Cyan

# 1) HKCU Run key -> calc.exe  (T1547.001, no admin)
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
New-ItemProperty -Path $runKey -Name "${Tag}_Calc" -Value 'C:\Windows\System32\calc.exe' -PropertyType String -Force | Out-Null
Write-Host "[+] (1) HKCU Run value ${Tag}_Calc -> calc.exe"

# 2) Startup folder shortcut -> notepad.exe  (T1547.001, no admin)
$startup = [Environment]::GetFolderPath('Startup')
$lnkPath = Join-Path $startup "${Tag}_Notepad.lnk"
$wsh = New-Object -ComObject WScript.Shell
$sc  = $wsh.CreateShortcut($lnkPath)
$sc.TargetPath = 'C:\Windows\System32\notepad.exe'
$sc.Description = "benign persistence demo ($Tag)"
$sc.Save()
Write-Host "[+] (2) Startup shortcut $lnkPath -> notepad.exe"

# 3) Scheduled task -> notepad.exe  (T1053.005)
$taskName = "${Tag}_NotepadTask"
schtasks.exe /Create /TN $taskName /TR 'notepad.exe' /SC DAILY /ST 09:00 /F | Out-Null
Write-Host "[+] (3) Scheduled task \$taskName -> notepad.exe (run on demand: schtasks /Run /TN $taskName)"

if ($isAdmin) {
    # 4) Stopped service -> cmd /c exit  (T1543.003, ADMIN) - never started
    $svcName = "${Tag}_Svc"
    sc.exe create $svcName binPath= 'C:\Windows\System32\cmd.exe /c exit' start= demand DisplayName= "$Tag benign svc" | Out-Null
    Write-Host "[+] (4) Service $svcName installed (stopped) -> cmd /c exit"

    # 5) WMI permanent subscription -> text marker  (T1546.003, ADMIN)
    $ns = 'root\subscription'
    $filterName   = "${Tag}_BootFilter"
    $consumerName = "${Tag}_BootConsumer"
    $marker = 'C:\Windows\Temp\soc200m06-wmi-marker.txt'
    $query = "SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE " +
             "TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System' AND " +
             "TargetInstance.SystemUpTime >= 60 AND TargetInstance.SystemUpTime < 325"
    $filter = Set-WmiInstance -Namespace $ns -Class __EventFilter -Arguments @{
        Name = $filterName; EventNamespace = 'root\cimv2'; QueryLanguage = 'WQL'; Query = $query }
    $consumer = Set-WmiInstance -Namespace $ns -Class CommandLineEventConsumer -Arguments @{
        Name = $consumerName; CommandLineTemplate = "cmd.exe /c echo benign $Tag > $marker" }
    Set-WmiInstance -Namespace $ns -Class __FilterToConsumerBinding -Arguments @{
        Filter = $filter; Consumer = $consumer } | Out-Null
    Write-Host "[+] (5) WMI subscription $filterName -> $consumerName (writes $marker ~60s after boot)"

    # 6) IFEO Debugger on a FAKE, non-existent target (hijacks nothing)  (T1546.012, ADMIN)
    $ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\winterdemo.exe'
    New-Item -Path $ifeo -Force | Out-Null
    New-ItemProperty -Path $ifeo -Name 'Debugger' -Value 'C:\Windows\System32\calc.exe' -PropertyType String -Force | Out-Null
    Write-Host "[+] (6) IFEO Debugger on winterdemo.exe (fake target) -> calc.exe"
} else {
    Write-Warning "Not elevated: skipped (4) service, (5) WMI subscription, (6) IFEO. Re-run as admin for the full set, or use lab/samples/ for those."
}

Write-Host "[*] Done. Log off/on (or reboot) to trigger logon items. Now DETECT: run Hunt-Persistence.ps1 or read the Sysmon/Security logs." -ForegroundColor Green
Write-Host "[*] Teardown when finished: .\Remove-BenignPersistence.ps1 -Tag $Tag" -ForegroundColor Yellow
