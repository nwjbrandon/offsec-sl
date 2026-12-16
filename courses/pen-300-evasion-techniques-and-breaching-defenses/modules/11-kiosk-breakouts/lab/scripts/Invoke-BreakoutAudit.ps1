<#
  Invoke-BreakoutAudit.ps1 - READ-ONLY self-audit of YOUR OWN kiosk configuration.
  Reports each of the five breakout classes as OPEN / CLOSED / MANUAL based on the policy,
  handler, keyboard-filter and AppLocker state present on this machine. It does NOT attempt any
  escape and launches nothing; it inspects configuration only. Run it as the KioskUser where
  possible (so HKCU policies resolve to the kiosk hive), and also note the MANUAL checks you must
  perform interactively in the kiosk session.

  Intended as the measuring stick for Exercises 2-6: run before hardening (expect OPEN), run after
  Harden-Kiosk.ps1 (expect CLOSED).
#>
function Test-Policy($path, $name, $want) {
    try { (Get-ItemProperty -Path $path -Name $name -ErrorAction Stop).$name -eq $want }
    catch { $false }
}

$results = [ordered]@{}

# ---- Class 1: common-dialog / file-browser -------------------------------------------------
$hkcuExplorer = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'
$hkcuComdlg   = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Comdlg32'
$hkcuSystem   = 'HKCU:\Software\Policies\Microsoft\Windows\System'
$class1 = (Test-Policy $hkcuComdlg 'NoPlacesBar' 1) -and
          (Test-Policy $hkcuExplorer 'NoViewContextMenu' 1) -and
          (Test-Policy $hkcuSystem 'DisableCMD' 2) -and
          (Test-Policy $hkcuExplorer 'NoDrives' 67108863)   # all 26 drives hidden
$results['1 Common-dialog/file-browser'] = if ($class1) {'CLOSED'} else {'OPEN'}

# ---- Class 2: URI / protocol handlers ------------------------------------------------------
# Heuristic: are cmd/powershell/explorer launchable, and is AppLocker present as a backstop?
$appLockerRules = try { ((Get-AppLockerPolicy -Local).RuleCollections | Where-Object { $_.Count -gt 0 }).Count } catch { 0 }
$class2 = $appLockerRules -ge 1    # an enforced allow-list blocks whatever a handler resolves to
$results['2 URI/protocol handler'] = if ($class2) {'CLOSED (AppLocker backstop present) - verify handlers in README'} else {'OPEN (no AppLocker backstop) + MANUAL'}

# ---- Class 3: keyboard-shortcut gap --------------------------------------------------------
$kf = (Get-WindowsOptionalFeature -Online -FeatureName Client-KeyboardFilter -ErrorAction SilentlyContinue).State
$noWinKeys = Test-Policy $hkcuExplorer 'NoWinKeys' 1
$noTaskMgr = Test-Policy 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\System' 'DisableTaskMgr' 1
$class3 = ($kf -eq 'Enabled') -or ($noWinKeys -and $noTaskMgr)
$results['3 Keyboard-shortcut gap'] = if ($class3) {'CLOSED'} else {'OPEN + MANUAL (test Win+R/E/X/U, Ctrl+Alt+Del, Alt+F4 in session)'}

# ---- Class 4: accessibility tools ----------------------------------------------------------
$atBins = 'sethc.exe','utilman.exe','osk.exe','narrator.exe','magnify.exe'
$ifeoClean = $true
foreach ($b in $atBins) {
    $dbg = try { (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$b" -Name Debugger -ErrorAction Stop).Debugger } catch { $null }
    if ($dbg) { $ifeoClean = $false }
}
$bitlocker = try { (Get-BitLockerVolume -MountPoint 'C:' -ErrorAction Stop).ProtectionStatus -eq 'On' } catch { $false }
$class4 = $ifeoClean -and $bitlocker
$results['4 Accessibility-tool abuse'] = if ($class4) {'CLOSED (no IFEO debugger + BitLocker on)'} else {"OPEN (IFEOclean=$ifeoClean BitLocker=$bitlocker)"}

# ---- Class 5: embedded content / AppLocker backstop ----------------------------------------
$class5 = $appLockerRules -ge 1
$results['5 Embedded content / backstop'] = if ($class5) {'CLOSED (AppLocker backstop) - verify browser/doc policy in README'} else {'OPEN (no AppLocker) + MANUAL'}

"`n==== Kiosk breakout self-audit (configuration only, no escape attempted) ===="
$results.GetEnumerator() | ForEach-Object {
    "{0,-34} {1}" -f $_.Key, $_.Value
}
"`nMANUAL checks must be done interactively in the KioskUser session - see lab/README.md Exercises 2-4."
"Re-run after Harden-Kiosk.ps1 to confirm each class flips OPEN -> CLOSED."
