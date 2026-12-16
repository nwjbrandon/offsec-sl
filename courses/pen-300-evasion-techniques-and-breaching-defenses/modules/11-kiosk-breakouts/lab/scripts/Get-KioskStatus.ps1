<#
  Get-KioskStatus.ps1 - record how the kiosk is built and which lockdowns are present.
  Run in Exercise 1 (as admin) and paste the output into your notes; Windows build and edition
  decide which kiosk mechanisms you can use, so capture them. Read-only: changes nothing.
#>
$os = Get-CimInstance Win32_OperatingSystem
$edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID

function Get-RegOrNull($path, $name) {
    try { (Get-ItemProperty -Path $path -Name $name -ErrorAction Stop).$name } catch { $null }
}

# Custom shell (Shell Launcher / per-user Winlogon shell)
$winlogonShell = Get-RegOrNull 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'Shell'

# IFEO debugger values on the accessibility binaries (the classic sethc/utilman swap)
$atBins = 'sethc.exe','utilman.exe','osk.exe','narrator.exe','magnify.exe'
$ifeo = foreach ($b in $atBins) {
    $dbg = Get-RegOrNull "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$b" 'Debugger'
    [pscustomobject]@{ Binary = $b; Debugger = if ($dbg) { $dbg } else { '(none)' } }
}

# AppLocker + audit posture
$appLocker = try { (Get-AppLockerPolicy -Local).RuleCollections.Count } catch { 'module/service unavailable' }
$procAudit = (auditpol /get /subcategory:"Process Creation") 2>$null | Select-String 'Process Creation'
$cmdLineAudit = Get-RegOrNull 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled'

[pscustomobject]@{
    WindowsCaption        = $os.Caption
    WindowsBuild          = [Environment]::OSVersion.Version.ToString()
    EditionID             = $edition                      # Home has NO Assigned Access / Shell Launcher
    WinlogonShell         = $winlogonShell                # 'explorer.exe' normally; custom = Shell Launcher
    AppLockerRuleColls    = $appLocker
    ProcessCreationAudit  = ($procAudit -join '; ')
    CmdLineInEvent4688    = switch ($cmdLineAudit) { 1 {'Enabled'} default {'Disabled / not set'} }
    KeyboardFilterFeature = (Get-WindowsOptionalFeature -Online -FeatureName Client-KeyboardFilter -ErrorAction SilentlyContinue).State
} | Format-List

"`n-- Accessibility IFEO debugger values (any non-'(none)' is the sethc/utilman swap) --"
$ifeo | Format-Table -AutoSize

"`n-- Assigned Access configuration (if any) --"
try { Get-CimInstance -Namespace root\cimv2\mdm\dmmap -ClassName MDM_AssignedAccess -ErrorAction Stop |
        Select-Object Configuration | Format-List }
catch { "No Assigned Access profile found, or namespace unavailable on this edition." }
