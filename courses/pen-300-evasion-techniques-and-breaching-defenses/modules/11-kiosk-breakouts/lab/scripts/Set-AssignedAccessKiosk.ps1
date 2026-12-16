<#
  Set-AssignedAccessKiosk.ps1 - apply (or clear) a single-app Assigned Access kiosk for the lab user.
  Run as admin. Requires Windows 10/11 PRO, Enterprise or Education (NOT Home).

  SNAPSHOT THE VM FIRST. A misconfigured kiosk can leave you with only the kiosk app at logon.

  Default binds the kiosk to Microsoft Edge in kiosk mode as a concrete single-app target you can
  actually reach on a clean VM. Swap -AppUserModelId / -AppName for your own UWP or Win32 app.
#>
[CmdletBinding(DefaultParameterSetName='Set')]
param(
    [Parameter(ParameterSetName='Set')] [string]$UserName = 'KioskUser',
    # Edge single-app kiosk is the most reproducible target on a stock Pro/Enterprise VM:
    [Parameter(ParameterSetName='Set')] [string]$EdgeKioskUrl = 'https://example.com',
    [Parameter(ParameterSetName='Clear')] [switch]$Clear
)

if ($Clear) {
    try {
        Clear-AssignedAccess
        Write-Host "[+] Assigned Access cleared."
    } catch { Write-Warning "Clear-AssignedAccess failed: $($_.Exception.Message)" }
    return
}

$edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID
if ($edition -match 'Home') {
    Write-Warning "EditionID=$edition. Assigned Access is NOT available on Home."
    Write-Warning "Use the registry-shell substitute described in lab/README.md instead."
    return
}

# Single-app Edge kiosk via the built-in cmdlet (available on Pro+ with the AssignedAccess feature).
try {
    Set-AssignedAccess -UserName $UserName `
        -AppUserModelId 'MSEdge' `
        -ErrorAction Stop
    Write-Host "[+] Assigned Access single-app kiosk set for $UserName."
    Write-Host "[i] For a browser kiosk, also set Edge kiosk policy to lock the URL to $EdgeKioskUrl."
    Write-Host "[i] For a multi-app profile, apply lab/configs/AssignedAccess-MultiApp.xml via the AssignedAccess CSP."
} catch {
    Write-Warning "Set-AssignedAccess failed: $($_.Exception.Message)"
    Write-Warning "Apply lab/configs/AssignedAccess-MultiApp.xml via the AssignedAccess CSP (see README) instead."
}
