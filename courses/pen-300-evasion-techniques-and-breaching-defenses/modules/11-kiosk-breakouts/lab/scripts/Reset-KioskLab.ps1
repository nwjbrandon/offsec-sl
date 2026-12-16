<#
  Reset-KioskLab.ps1 - teardown. Clears Assigned Access, removes the per-user policy lockdown,
  and optionally deletes the lab account. Run as admin. For a guaranteed clean state, revert the
  pre-lab VM snapshot instead - this script is a best-effort reset.
#>
[CmdletBinding()]
param(
    [string]$UserName = 'KioskUser',
    [string]$GroupName = 'Kiosk',
    [switch]$RemoveAccount,
    [string]$HivePrefix = 'HKCU:'   # run as KioskUser to clear its hive, or point at a loaded hive
)

Write-Host "[*] Clearing Assigned Access (if set)"
try { Clear-AssignedAccess -ErrorAction Stop; Write-Host "    cleared" } catch { Write-Host "    none / unavailable" }

Write-Host "[*] Removing per-user policy keys from $HivePrefix"
$keys = @(
    'Software\Microsoft\Windows\CurrentVersion\Policies\Comdlg32',
    'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer',
    'Software\Microsoft\Windows\CurrentVersion\Policies\System',
    'Software\Policies\Microsoft\Windows\System'
)
foreach ($k in $keys) {
    $p = "$HivePrefix\$k"
    if (Test-Path $p) { Remove-Item -Path $p -Recurse -Force; Write-Host "    removed $k" }
}

Write-Host "[*] Re-enabling accessibility hotkeys for this user (defaults)"
try {
    Set-ItemProperty "$HivePrefix\Control Panel\Accessibility\StickyKeys" -Name Flags -Value '510' -ErrorAction SilentlyContinue
} catch {}

Write-Host "[i] Audit policy (4688/4624) left ENABLED on purpose - it is good hygiene. Disable with"
Write-Host "    auditpol /set /subcategory:'Process Creation' /success:disable  if you must."

if ($RemoveAccount) {
    Write-Host "[*] Removing lab account and group"
    Remove-LocalGroupMember -Group $GroupName -Member $UserName -ErrorAction SilentlyContinue
    Remove-LocalUser  -Name $UserName  -ErrorAction SilentlyContinue
    Remove-LocalGroup -Name $GroupName -ErrorAction SilentlyContinue
    Write-Host "    removed $UserName and group $GroupName"
}

Write-Host "`n[+] Reset complete. For a pristine baseline, revert the pre-lab VM snapshot."
