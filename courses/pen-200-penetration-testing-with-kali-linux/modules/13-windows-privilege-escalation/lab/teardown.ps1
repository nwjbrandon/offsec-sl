<#
    teardown.ps1 - remove the PEN-200 Module 13 lab misconfigurations.

    The CLEANEST teardown is to revert the VM to the "clean" snapshot you took
    before running setup.ps1. This script is a best-effort removal for when you
    did not snapshot. Run from an ELEVATED PowerShell.

        Set-ExecutionPolicy -Scope Process Bypass -Force
        .\teardown.ps1
#>
[CmdletBinding()] param()
$ErrorActionPreference = 'SilentlyContinue'
function Note($m){ Write-Host "[*] $m" -ForegroundColor Cyan }

Note "Deleting services"
cmd /c 'sc.exe stop VulnUpdater'   | Out-Null
cmd /c 'sc.exe delete VulnUpdater' | Out-Null
cmd /c 'sc.exe stop HealthMonitor' | Out-Null
cmd /c 'sc.exe delete HealthMonitor' | Out-Null

Note "Deleting scheduled tasks"
cmd /c 'schtasks /delete /tn SysMaintenance /f' | Out-Null
cmd /c 'schtasks /delete /tn ReportGen /f'      | Out-Null

Note "Removing directories and planted files"
Remove-Item -Recurse -Force 'C:\PrivEsc','C:\Scripts','C:\ReportTool','C:\HealthMonitor','C:\Backups' 2>$null
Remove-Item -Recurse -Force 'C:\Program Files\Vuln Updater' 2>$null
Remove-Item -Force 'C:\Windows\Panther\Unattend.xml' 2>$null
Remove-Item -Force 'C:\Users\Public\proof_*.txt','C:\Users\Public\winpeas.txt' 2>$null

Note "Removing AlwaysInstallElevated policy (HKLM + Default hive)"
Remove-ItemProperty -Path 'HKLM:\Software\Policies\Microsoft\Windows\Installer' -Name AlwaysInstallElevated -ErrorAction SilentlyContinue
try {
    reg load HKU\DefTmp C:\Users\Default\NTUSER.DAT | Out-Null
    reg delete 'HKU\DefTmp\Software\Policies\Microsoft\Windows\Installer' /v AlwaysInstallElevated /f | Out-Null
    [gc]::Collect(); Start-Sleep 1; reg unload HKU\DefTmp | Out-Null
} catch {}

Note "Removing autologon registry values"
$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Remove-ItemProperty -Path $wl -Name DefaultPassword -ErrorAction SilentlyContinue
Remove-ItemProperty -Path $wl -Name DefaultUserName -ErrorAction SilentlyContinue
Remove-ItemProperty -Path $wl -Name AutoAdminLogon  -ErrorAction SilentlyContinue

Note "Deleting lab accounts (student, labadmin, svc_backup)"
cmd /c 'net user student /delete'    | Out-Null
cmd /c 'net user labadmin /delete'   | Out-Null
cmd /c 'net user svc_backup /delete' | Out-Null

Note "Teardown complete. Reverting to the clean snapshot is still the surest reset."
