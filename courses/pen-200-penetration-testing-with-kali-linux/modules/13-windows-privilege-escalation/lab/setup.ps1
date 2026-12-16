<#
    setup.ps1 - PEN-200 Module 13 (Windows Privilege Escalation) lab builder
    ---------------------------------------------------------------------------
    Introduces a known, bounded set of LOCAL privilege-escalation misconfigurations
    on a Windows VM YOU OWN, so you can practise enumerating and escalating to SYSTEM.

    LEGAL / SCOPE: run this ONLY on a disposable local VM you control. It weakens the
    machine on purpose. Snapshot the VM "clean" BEFORE running, and revert (or run
    teardown.ps1) when finished. Never run on a production or shared system.

    USAGE (elevated PowerShell, as Administrator):
        Set-ExecutionPolicy -Scope Process Bypass -Force
        .\setup.ps1

    Creates:
      - low-priv user  : student / Student123!      (your foothold)
      - local admin    : labadmin / Adm!nLab2026    (target hash to recover offline)
      - autologon user : svc_backup / Backup#2026Winter!  (plaintext in registry)
    and the misconfigs for exercises 2-6. The protected objective is C:\PrivEsc\flag.txt.
#>

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
function Note($m){ Write-Host "[*] $m" -ForegroundColor Cyan }
function Warn($m){ Write-Host "[!] $m" -ForegroundColor Yellow }

if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
        ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script from an ELEVATED PowerShell (Administrator)."
}

# ---------------------------------------------------------------------------
# 0. Accounts
# ---------------------------------------------------------------------------
Note "Creating accounts (student, labadmin, svc_backup)"
cmd /c 'net user student Student123! /add'       2>$null | Out-Null
cmd /c 'net user labadmin Adm!nLab2026 /add'     2>$null | Out-Null
cmd /c 'net localgroup Administrators labadmin /add' 2>$null | Out-Null
cmd /c 'net user svc_backup Backup#2026Winter! /add' 2>$null | Out-Null
# student stays an ordinary member of Users (no admin rights) - that is the point.

$studentSid = (New-Object System.Security.Principal.NTAccount('student')).Translate(
                [System.Security.Principal.SecurityIdentifier]).Value
Note "student SID = $studentSid"

# ---------------------------------------------------------------------------
# 1. Protected objective flag (SYSTEM / Administrators only)
# ---------------------------------------------------------------------------
Note "Planting protected flag C:\PrivEsc\flag.txt"
New-Item -ItemType Directory -Force -Path 'C:\PrivEsc' | Out-Null
'PRIVESC-SYSTEM-FLAG-3f2a9c71d5e84b06af18c2d4e6b7a901' |
    Out-File -Encoding ascii 'C:\PrivEsc\flag.txt'
cmd /c 'icacls C:\PrivEsc\flag.txt /inheritance:r /grant "SYSTEM:(F)" /grant "Administrators:(F)"' | Out-Null
# student has NO access - confirm later with:  type C:\PrivEsc\flag.txt  (Access is denied)

# ---------------------------------------------------------------------------
# 2. Unquoted service path (VulnUpdater) with a writable interception directory
# ---------------------------------------------------------------------------
Note "Service VulnUpdater: unquoted path + writable 'C:\Program Files\Vuln Updater'"
$vdir = 'C:\Program Files\Vuln Updater\updater service'
New-Item -ItemType Directory -Force -Path $vdir | Out-Null
Copy-Item 'C:\Windows\System32\cmd.exe' (Join-Path $vdir 'update.exe') -Force  # stand-in "real" binary
cmd /c 'sc.exe create VulnUpdater binPath= "C:\Program Files\Vuln Updater\updater service\update.exe" start= demand DisplayName= "Vuln Updater Service"' | Out-Null
# Writable intermediate dir -> interception point C:\Program Files\Vuln Updater\updater.exe
cmd /c 'icacls "C:\Program Files\Vuln Updater" /grant "student:(OI)(CI)(M)"' | Out-Null
# Allow Users to start/stop so the service can be restarted (RPWP added to default SDDL)
cmd /c 'sc.exe sdset VulnUpdater "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)(A;;RPWP;;;BU)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)"' | Out-Null

# ---------------------------------------------------------------------------
# 3. Weak service permissions (HealthMonitor): Users get SERVICE_CHANGE_CONFIG
# ---------------------------------------------------------------------------
Note "Service HealthMonitor: Users granted SERVICE_CHANGE_CONFIG + start/stop"
New-Item -ItemType Directory -Force -Path 'C:\HealthMonitor' | Out-Null
Copy-Item 'C:\Windows\System32\cmd.exe' 'C:\HealthMonitor\monitor.exe' -Force
cmd /c 'sc.exe create HealthMonitor binPath= "C:\HealthMonitor\monitor.exe" start= demand DisplayName= "Health Monitor"' | Out-Null
# DC = SERVICE_CHANGE_CONFIG granted to Users (BU) along with query/start/stop
cmd /c 'sc.exe sdset HealthMonitor "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)(A;;CCDCLCSWRPWPDTLOCRRC;;;BU)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)"' | Out-Null

# ---------------------------------------------------------------------------
# 4a. AlwaysInstallElevated (HKLM now; HKCU seeded via the Default user hive so
#     student's profile inherits it on first logon)
# ---------------------------------------------------------------------------
Note "AlwaysInstallElevated = 1 (HKLM + Default user hive so student inherits HKCU)"
New-Item -Path 'HKLM:\Software\Policies\Microsoft\Windows\Installer' -Force | Out-Null
New-ItemProperty -Path 'HKLM:\Software\Policies\Microsoft\Windows\Installer' `
    -Name AlwaysInstallElevated -Value 1 -PropertyType DWord -Force | Out-Null
try {
    reg load HKU\DefTmp C:\Users\Default\NTUSER.DAT | Out-Null
    reg add  'HKU\DefTmp\Software\Policies\Microsoft\Windows\Installer' /v AlwaysInstallElevated /t REG_DWORD /d 1 /f | Out-Null
    [gc]::Collect(); Start-Sleep 1
    reg unload HKU\DefTmp | Out-Null
    Note "Seeded HKCU AlwaysInstallElevated in the Default hive."
} catch {
    Warn "Could not seed Default hive. If student has already logged in, set HKCU manually:"
    Warn '  (as student)  reg add "HKCU\Software\Policies\Microsoft\Windows\Installer" /v AlwaysInstallElevated /t REG_DWORD /d 1 /f'
}

# ---------------------------------------------------------------------------
# 4b. Scheduled task running a student-writable script as SYSTEM
# ---------------------------------------------------------------------------
Note "Scheduled task SysMaintenance -> C:\Scripts\maintenance.ps1 (writable by student) as SYSTEM"
New-Item -ItemType Directory -Force -Path 'C:\Scripts' | Out-Null
'# routine maintenance placeholder' | Out-File -Encoding ascii 'C:\Scripts\maintenance.ps1'
cmd /c 'icacls C:\Scripts\maintenance.ps1 /grant "student:(M)"' | Out-Null
cmd /c 'schtasks /create /tn SysMaintenance /tr "powershell -ep bypass -NonInteractive -f C:\Scripts\maintenance.ps1" /sc minute /mo 1 /ru SYSTEM /f' | Out-Null

# ---------------------------------------------------------------------------
# 5. Credential harvesting: autologon registry password + readable hive backups + answer file
# ---------------------------------------------------------------------------
Note "Autologon credentials in Winlogon registry (plaintext, readable by all)"
$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Set-ItemProperty -Path $wl -Name DefaultUserName -Value 'svc_backup'
Set-ItemProperty -Path $wl -Name DefaultPassword -Value 'Backup#2026Winter!'
Set-ItemProperty -Path $wl -Name AutoAdminLogon  -Value '0'   # value present, logon not actually enabled

Note "Readable SAM + SYSTEM hive backups under C:\Backups (offline secretsdump target)"
New-Item -ItemType Directory -Force -Path 'C:\Backups' | Out-Null
reg save HKLM\SAM    C:\Backups\SAM    /y | Out-Null
reg save HKLM\SYSTEM C:\Backups\SYSTEM /y | Out-Null
cmd /c 'icacls C:\Backups /grant "student:(OI)(CI)(R)"' | Out-Null

Note "Answer file C:\Windows\Panther\Unattend.xml with an embedded admin password"
New-Item -ItemType Directory -Force -Path 'C:\Windows\Panther' | Out-Null
@'
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup">
      <UserAccounts>
        <AdministratorPassword>
          <Value>QWRtaW5MYWIyMDI2</Value>        <!-- base64("AdminLab2026") -->
          <PlainText>false</PlainText>
        </AdministratorPassword>
      </UserAccounts>
    </component>
  </settings>
</unattend>
'@ | Out-File -Encoding ascii 'C:\Windows\Panther\Unattend.xml'

# ---------------------------------------------------------------------------
# 6. DLL hijack target: SYSTEM-run program loads a missing DLL from a writable dir
# ---------------------------------------------------------------------------
Note "DLL-hijack target C:\ReportTool (writable); scheduled task runs reporter.exe as SYSTEM"
New-Item -ItemType Directory -Force -Path 'C:\ReportTool' | Out-Null
cmd /c 'icacls C:\ReportTool /grant "student:(OI)(CI)(M)"' | Out-Null
cmd /c 'schtasks /create /tn ReportGen /tr "C:\ReportTool\reporter.exe" /sc minute /mo 2 /ru SYSTEM /f' | Out-Null
Warn "Copy the compiled reporter.exe (from lab/vuln-src/) into C:\ReportTool before Exercise 6."
Warn "reporter.exe loads hijackme.dll by name; C:\ReportTool is writable by student."

Write-Host ""
Note "Setup complete. Snapshot is recommended. Protected flag: C:\PrivEsc\flag.txt"
Note "Log in as 'student' (Student123!) to begin, or get a student shell from your foothold."
