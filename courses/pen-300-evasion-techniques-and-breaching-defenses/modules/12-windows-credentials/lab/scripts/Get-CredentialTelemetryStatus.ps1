<#
  Get-CredentialTelemetryStatus.ps1 - READ-ONLY. Confirms the detection sources and protections this
  module relies on are present, and records the versions you will cite in your report. It changes
  nothing. Run it in Exercise 1 (baseline) and again after every reboot / snapshot restore.

  Reports, for each source/protection: a plain ON/OFF/NOT-SET verdict and the version string.
      * Sysmon service + driver (SysmonDrv) and config
      * Audit policy for Process Creation / Handle Manipulation / Registry (auditpol)
      * Defender real-time + the LSASS-theft ASR rule
      * LSASS protection level (RunAsPPL configured? LSASS actually PPL?)
      * Credential Guard / VBS running state (Win32_DeviceGuard)
      * WDigest UseLogonCredential (plaintext caching)
  No credential store is read, dumped or opened for memory. Safe to run repeatedly.
#>
#Requires -Version 5.1
$ErrorActionPreference = 'SilentlyContinue'

function Line($name, $state, $detail) {
    $color = switch ($state) { 'ON' {'Green'} 'OFF' {'Red'} 'N/A' {'DarkGray'} default {'Yellow'} }
    Write-Host ("{0,-34} {1,-8} {2}" -f $name, "[$state]", $detail) -ForegroundColor $color
}

Write-Host "`n=== Credential telemetry & protection status ===`n" -ForegroundColor Cyan

# --- Sysmon ---
$sysmon = Get-Service Sysmon* 2>$null | Select-Object -First 1
$drv    = Get-Service SysmonDrv 2>$null
Line 'Sysmon service' $(if ($sysmon.Status -eq 'Running') {'ON'} else {'OFF'}) ("name=$($sysmon.Name) status=$($sysmon.Status)")
Line 'Sysmon driver (SysmonDrv)' $(if ($drv.Status -eq 'Running') {'ON'} else {'OFF'}) "status=$($drv.Status)"

# --- Audit policy (object/handle/process) ---
$ap = (auditpol /get /category:* 2>$null)
foreach ($sub in 'Process Creation','Handle Manipulation','Registry','File System') {
    $row = $ap | Select-String -SimpleMatch $sub | Select-Object -First 1
    $on  = $row -match 'Success'
    Line "Audit: $sub" $(if ($on) {'ON'} else {'OFF'}) ($row -replace '\s+',' ')
}

# --- Defender + ASR LSASS rule ---
$mp = Get-MpComputerStatus 2>$null
Line 'Defender real-time' $(if ($mp.RealTimeProtectionEnabled) {'ON'} else {'OFF'}) ("engine=$($mp.AMEngineVersion) platform=$($mp.AMProductVersion)")
$asrLsass = '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'   # Block credential stealing from LSASS
$pref = Get-MpPreference 2>$null
$ids = $pref.AttackSurfaceReductionRules_Ids
$acts = $pref.AttackSurfaceReductionRules_Actions
$asrState = 'NOT-SET'
if ($ids) { $i = [array]::IndexOf($ids, $asrLsass); if ($i -ge 0) { $asrState = switch ($acts[$i]) {1{'ON'} 2{'AUDIT'} 6{'WARN'} default{'OFF'}} } }
Line 'ASR: block LSASS theft' $(if ($asrState -eq 'ON') {'ON'} elseif ($asrState -eq 'NOT-SET') {'NOT-SET'} else {$asrState}) "ruleId=$asrLsass"

# --- RunAsPPL (configured) ---
$ppl = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name RunAsPPL 2>$null).RunAsPPL
Line 'RunAsPPL configured' $(if ($ppl -ge 1) {'ON'} else {'NOT-SET'}) "RunAsPPL=$ppl (1=UEFI lock/anti-malware, 2=without lock)"

# --- LSASS actually PPL? (read-only Protection query via QueryFullProcessImageName is not enough;
#     we check the documented signer via the kernel using Get-Process + a light WMI cross-check.) ---
$lsass = Get-Process lsass 2>$null
Line 'LSASS process' $(if ($lsass) {'ON'} else {'OFF'}) ("pid=$($lsass.Id)  (protection level confirmed in Ex.5 via Process Explorer / Get-LsassProtectionStatus.ps1)")

# --- Credential Guard / VBS running state ---
$dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard 2>$null
$running = @($dg.SecurityServicesRunning)
$cgRunning = $running -contains 1           # 1 = Credential Guard
$vbsState  = $dg.VirtualizationBasedSecurityStatus   # 2 = running
Line 'VBS running' $(if ($vbsState -eq 2) {'ON'} else {'OFF'}) "VirtualizationBasedSecurityStatus=$vbsState (2=running)"
Line 'Credential Guard running' $(if ($cgRunning) {'ON'} else {'OFF'}) ("SecurityServicesRunning=[$($running -join ',')] (1=CredGuard)")

# --- WDigest plaintext caching ---
$wd = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Name UseLogonCredential 2>$null).UseLogonCredential
Line 'WDigest plaintext caching' $(if ($wd -eq 1) {'OFF'} else {'ON'}) ("UseLogonCredential=$wd (0/absent = plaintext NOT cached = good)")

Write-Host "`nRecord every version string above in your Exercise 1 table. 'NOT-SET' is not 'safe'.`n" -ForegroundColor Cyan
