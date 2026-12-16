<#
  Harden-Kiosk.ps1 - apply the policy lockdown that closes breakout classes 1 and 3 (partly) for
  the kiosk user, and enable the audit pipeline. Run as admin on YOUR OWN VM after snapshotting.

  By default it writes the policy to the CURRENT user hive - so RUN IT WHILE LOGGED IN AS KioskUser
  (or load the KioskUser hive and point -HivePrefix at it). Machine-wide items (auditing, keyboard
  filter note) are applied regardless. This closes Classes 1 and 3; Class 2/5 need AppLocker
  (see README), Class 4 needs the accessibility + BitLocker steps (see README).

  Honest scope: this applies registry-backed policy equivalents so it also works on Windows Home.
  On Pro+ you would normally push the same settings through Group Policy scoped to the Kiosk group.
#>
[CmdletBinding()]
param([string]$HivePrefix = 'HKCU:')

function Set-Pol($sub, $name, $value, $type='DWord') {
    $path = "$HivePrefix\$sub"
    if (-not (Test-Path $path)) { New-Item -Path $path -Force | Out-Null }
    New-ItemProperty -Path $path -Name $name -Value $value -PropertyType $type -Force | Out-Null
    Write-Host "    $sub\$name = $value"
}

Write-Host "[*] Class 1 - common-dialog / file-browser lockdown"
Set-Pol 'Software\Microsoft\Windows\CurrentVersion\Policies\Comdlg32' 'NoPlacesBar' 1
Set-Pol 'Software\Microsoft\Windows\CurrentVersion\Policies\Comdlg32' 'NoBackButton' 1
Set-Pol 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'  'NoViewContextMenu' 1
Set-Pol 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'  'NoFileMenu' 1
Set-Pol 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'  'NoDrives'   67108863   # hide A-Z
Set-Pol 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'  'NoViewOnDrive' 67108863 # block access A-Z
Set-Pol 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'  'NoNetConnectDisconnect' 1
Set-Pol 'Software\Policies\Microsoft\Windows\System'                   'DisableCMD' 2           # block cmd + scripts
Set-Pol 'Software\Microsoft\Windows\CurrentVersion\Policies\System'    'DisableRegistryTools' 1

Write-Host "[*] Class 3 - keyboard / shell hotkeys (policy subset; use Keyboard Filter for full cover)"
Set-Pol 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'  'NoWinKeys' 1
Set-Pol 'Software\Microsoft\Windows\CurrentVersion\Policies\System'    'DisableTaskMgr' 1
Set-Pol 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'  'NoRun' 1
Set-Pol 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'  'NoControlPanel' 1

Write-Host "[*] Class 4 - accessibility hotkeys off for this user"
Set-Pol 'Control Panel\Accessibility\StickyKeys'      'Flags' '506' 'String'   # 506 = off, hotkey off
Set-Pol 'Control Panel\Accessibility\ToggleKeys'      'Flags' '58'  'String'
Set-Pol 'Control Panel\Accessibility\Keyboard Response' 'Flags' '122' 'String'

Write-Host "[*] Machine-wide - audit pipeline (run once as admin)"
try {
    auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable | Out-Null
    auditpol /set /subcategory:"Logon" /success:enable /failure:enable | Out-Null
    # include the command line in Event 4688
    $sysAudit = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
    if (-not (Test-Path $sysAudit)) { New-Item -Path $sysAudit -Force | Out-Null }
    New-ItemProperty -Path $sysAudit -Name 'ProcessCreationIncludeCmdLine_Enabled' -Value 1 -PropertyType DWord -Force | Out-Null
    Write-Host "    4688 process creation (with command line) + 4624/4625 logon auditing enabled"
} catch { Write-Warning "auditpol step needs an elevated prompt: $($_.Exception.Message)" }

Write-Host "`n[!] Still to do by hand (see README): enable Client-KeyboardFilter, apply AppLocker"
Write-Host "    allow-list to the Kiosk group (Classes 2 & 5), enable BitLocker + Tamper Protection"
Write-Host "    (Class 4 offline-swap), and lock the browser/document viewer policy."
Write-Host "[i] Log off and back on as KioskUser for the per-user policy to take effect, then re-run"
Write-Host "    Invoke-BreakoutAudit.ps1 and repeat the manual checks."
