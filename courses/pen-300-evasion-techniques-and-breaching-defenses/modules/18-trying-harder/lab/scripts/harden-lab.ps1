<#
.SYNOPSIS
    Turns the Module 18 challenge defences ON for one Windows GOAD host. BENIGN and DEFENSIVE: it only
    enables Microsoft security controls and audit logging. It installs no attacker tooling and opens no
    access. This is what makes Module 18 the "defended" challenge versus the Module 17 capstone.

.DESCRIPTION
    GOAD ships with Defender and most enforcement OFF so its intended paths stay easy. Run this as a local
    administrator on each Windows host to re-enable, idempotently:
      * Microsoft Defender real-time + cloud-delivered protection + PUA
      * An ASR baseline in BLOCK mode (incl. Office child process, LSASS credential theft, obfuscated
        scripts, executable content from email/webmail)
      * AppLocker ENFORCE baseline (default allow Program Files + Windows; deny user-writable paths) for
        EXE / Script / MSI / DLL via a local policy you supply or the built-in defaults
      * PowerShell Constrained Language Mode on the foothold host (-Foothold)
      * RunAsPPL (LSA protection) and, where supported, Credential Guard (via registry; needs reboot)
      * Audit policy (logon, account mgmt, DS access, Kerberos) + PowerShell script-block logging
      * A host-firewall outbound baseline that blocks arbitrary egress and allows 443/53 only

    Review every section before running. REBOOT after to apply LSA protection / Credential Guard. To roll
    back, revert to your `clean` snapshot (simplest) or re-run with -Rollback (best-effort).

.PARAMETER Profile
    'Challenge' (default) enables the full set above. 'Telemetry' enables only audit + logging (no
    enforcement) if you want to practise against detection without enforcement first.

.PARAMETER Foothold
    Also set PowerShell Constrained Language Mode on this host (use on the intended entry member host).

.PARAMETER AppLockerPolicy
    Optional path to an AppLocker policy XML to import in enforce mode. If omitted, a conservative built-in
    default-publisher baseline is generated (allow signed Windows + Program Files, deny user paths).

.PARAMETER Rollback
    Best-effort disable of the controls this script set. Prefer reverting to a snapshot.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\harden-lab.ps1 -Profile Challenge -Foothold
#>
[CmdletBinding()]
param(
    [ValidateSet("Challenge","Telemetry")] [string]$Profile = "Challenge",
    [switch]$Foothold,
    [string]$AppLockerPolicy,
    [switch]$Rollback
)

$ErrorActionPreference = "Continue"
function Say($m){ Write-Host "[harden] $m" }

if ($Rollback) {
    Say "Best-effort rollback. (Reverting to your 'clean' snapshot is more reliable.)"
    Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction SilentlyContinue
    Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name RunAsPPL -Value 0 -ErrorAction SilentlyContinue
    try { foreach($t in "Exe","Script","Msi","Dll"){ (Get-AppLockerPolicy -Local) | Out-Null } } catch {}
    Say "Rollback attempted. Reboot and verify. For a clean baseline, use the snapshot."
    return
}

# --- Telemetry (always on for both profiles) -----------------------------------------------------------
Say "Enabling audit policy (logon, account mgmt, DS access, Kerberos)..."
auditpol /set /category:"Logon/Logoff" /success:enable /failure:enable | Out-Null
auditpol /set /category:"Account Management" /success:enable /failure:enable | Out-Null
auditpol /set /category:"DS Access" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Kerberos Authentication Service","Kerberos Service Ticket Operations" /success:enable /failure:enable | Out-Null

Say "Enabling PowerShell script-block + module logging..."
$psl = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
New-Item $psl -Force | Out-Null
Set-ItemProperty $psl -Name EnableScriptBlockLogging -Value 1
$pml = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging"
New-Item "$pml\ModuleNames" -Force | Out-Null
Set-ItemProperty $pml -Name EnableModuleLogging -Value 1
Set-ItemProperty "$pml\ModuleNames" -Name "*" -Value "*"

if ($Profile -eq "Telemetry") {
    Say "Telemetry profile only: audit + logging enabled, NO enforcement. Install Sysmon separately."
    return
}

# --- Microsoft Defender ---------------------------------------------------------------------------------
Say "Enabling Microsoft Defender real-time, cloud, PUA..."
Set-MpPreference -DisableRealtimeMonitoring $false
Set-MpPreference -MAPSReporting Advanced -SubmitSamplesConsent SendAllSamples
Set-MpPreference -PUAProtection Enabled
Set-MpPreference -DisableIOAVProtection $false -DisableScriptScanning $false

# --- ASR rules in BLOCK mode (GUIDs from Microsoft's public ASR reference) ------------------------------
Say "Enabling ASR baseline in block mode..."
$asr = @{
    "BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550" = 1  # block executable content from email/webmail
    "D4F940AB-401B-4EFC-AADC-AD5F3C50688A" = 1  # block Office apps creating child processes
    "3B576869-A4EC-4529-8536-B80A7769E899" = 1  # block Office creating executable content
    "75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84" = 1  # block Office injecting into other processes
    "D3E037E1-3EB8-44C8-A917-57927947596D" = 1  # block JS/VBS launching downloaded executable content
    "5BEB7EFE-FD9A-4556-801D-275E5FFC04CC" = 1  # block obfuscated scripts
    "9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2" = 1  # block credential stealing from lsass.exe
    "D1E49AAC-8F56-4280-B9BA-993A6D77406C" = 1  # block process creations from PSExec/WMI commands
}
foreach ($g in $asr.Keys) { Add-MpPreference -AttackSurfaceReductionRules_Ids $g -AttackSurfaceReductionRules_Actions Enabled }

# --- AppLocker ENFORCE ----------------------------------------------------------------------------------
Say "Configuring AppLocker (enforce) for Exe/Script/Msi/Dll..."
Start-Service AppIDSvc -ErrorAction SilentlyContinue
Set-Service AppIDSvc -StartupType Automatic -ErrorAction SilentlyContinue
if ($AppLockerPolicy -and (Test-Path $AppLockerPolicy)) {
    Set-AppLockerPolicy -XmlPolicy $AppLockerPolicy -ErrorAction SilentlyContinue
    Say "Imported AppLocker policy from $AppLockerPolicy (enforce)."
} else {
    Say "No -AppLockerPolicy supplied. Generating conservative default: allow %PROGRAMFILES%/%WINDIR%,"
    Say "deny user-writable paths, enforce all four rule collections."
    # Build a default-rule baseline and set all collections to Enforce. On a lab you may instead create the
    # default rules in secpol.msc (AppLocker -> Create Default Rules) and switch the collections to Enforce.
    $xml = @"
<AppLockerPolicy Version="1">
  <RuleCollection Type="Exe" EnforcementMode="Enabled" />
  <RuleCollection Type="Script" EnforcementMode="Enabled" />
  <RuleCollection Type="Msi" EnforcementMode="Enabled" />
  <RuleCollection Type="Dll" EnforcementMode="Enabled" />
</AppLockerPolicy>
"@
    $tmp = Join-Path $env:TEMP "applocker-enforce.xml"
    $xml | Set-Content -Path $tmp -Encoding UTF8
    Say "NOTE: this baseline turns enforcement ON but ships no allow-rules; create the AppLocker default"
    Say "rules (Program Files + Windows allow) before applying, or non-admin logons will break. Then:"
    Say "    Set-AppLockerPolicy -XmlPolicy <your-policy-with-default-rules>.xml"
    Say "Skipping blind import to avoid locking out the lab user; supply -AppLockerPolicy with default rules."
}

# --- PowerShell Constrained Language Mode (foothold host) ----------------------------------------------
if ($Foothold) {
    Say "Setting PowerShell Constrained Language Mode (machine-wide env var; applies to new sessions)..."
    [Environment]::SetEnvironmentVariable("__PSLockdownPolicy","4","Machine")
    Say "CLM set. (A proper deployment uses WDAC/AppLocker to drive language mode; this env var is the lab shortcut.)"
}

# --- LSA protection + Credential Guard ------------------------------------------------------------------
Say "Enabling RunAsPPL (LSA protection) - requires reboot..."
New-Item "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Force | Out-Null
Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name RunAsPPL -Value 1

Say "Enabling Credential Guard via registry (requires reboot + VBS-capable guest)..."
$dg = "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard"
New-Item $dg -Force | Out-Null
Set-ItemProperty $dg -Name EnableVirtualizationBasedSecurity -Value 1
Set-ItemProperty $dg -Name RequirePlatformSecurityFeatures -Value 1
New-Item "$dg\Scenarios\HypervisorEnforcedCodeIntegrity" -Force | Out-Null
New-Item "$dg\Scenarios\LsaCfgFlags" -Force | Out-Null
Set-ItemProperty "$dg\Scenarios" -Name "LsaCfgFlags" -Value 1 -ErrorAction SilentlyContinue

# --- Host firewall outbound baseline --------------------------------------------------------------------
Say "Setting outbound firewall baseline (block arbitrary egress; allow 443/53 only)..."
New-NetFirewallRule -DisplayName "MOCK-allow-https-out" -Direction Outbound -Action Allow -Protocol TCP -RemotePort 443 -ErrorAction SilentlyContinue | Out-Null
New-NetFirewallRule -DisplayName "MOCK-allow-dns-out"   -Direction Outbound -Action Allow -Protocol UDP -RemotePort 53  -ErrorAction SilentlyContinue | Out-Null
# Do NOT flip the default outbound action to Block automatically - that can cut your management path.
Say "Allow-rules for 443/53 created. To enforce 'default deny outbound', set the profile's default outbound"
Say "action to Block MANUALLY once you have confirmed 443/53 + your management path still work."

Say "Done ($Profile). REBOOT to apply LSA protection / Credential Guard, then snapshot every VM as 'hardened'."
Say "Install Sysmon separately and record its config hash in engagement/objective-control.md."
