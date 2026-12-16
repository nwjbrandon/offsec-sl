<#
  Get-SecurityTelemetryStatus.ps1 - confirm the DETECTION sources this module relies on are live,
  and record the versions you are testing against. Run first (Exercise 1) and paste into your notes.
  You cannot trust a "nothing detected" result if the telemetry was off. Benign: reads state only.
#>

Write-Host "=== Windows / Defender ===" -ForegroundColor Cyan
$s = Get-MpComputerStatus
[pscustomobject]@{
    WindowsCaption            = (Get-CimInstance Win32_OperatingSystem).Caption
    WindowsBuild              = [System.Environment]::OSVersion.Version.ToString()
    AMProductVersion          = $s.AMProductVersion
    AMEngineVersion           = $s.AMEngineVersion
    AntivirusSignatureVersion = $s.AntivirusSignatureVersion
    RealTimeProtection        = $s.RealTimeProtectionEnabled
    BehaviorMonitor           = $s.BehaviorMonitorEnabled
    TamperProtection          = $s.IsTamperProtected
} | Format-List

Write-Host "=== AMSI provider present? ===" -ForegroundColor Cyan
# A registered AMSI provider shows up under this CLSID hive. We only READ it.
$amsiProviders = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers' -ErrorAction SilentlyContinue
if ($amsiProviders) { $amsiProviders.PSChildName | ForEach-Object { "  provider CLSID: $_" } }
else { Write-Host "  (no AMSI providers registered - unexpected on a Defender box)" -ForegroundColor Yellow }

Write-Host "=== PowerShell Script Block Logging (Event 4104) ===" -ForegroundColor Cyan
$sbl = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -ErrorAction SilentlyContinue
[pscustomobject]@{
    ScriptBlockLoggingEnabled = if ($sbl) { $sbl.EnableScriptBlockLogging } else { 'NOT SET (run Enable-DetectionLogging.ps1)' }
    PSVersion                 = $PSVersionTable.PSVersion.ToString()
} | Format-List

Write-Host "=== Sysmon driver / service ===" -ForegroundColor Cyan
$sysmon = Get-Service -Name 'Sysmon*','SysmonDrv' -ErrorAction SilentlyContinue
if ($sysmon) { $sysmon | Select-Object Name,Status | Format-Table -AutoSize }
else { Write-Host "  Sysmon not installed (Exercise 2 installs it)" -ForegroundColor Yellow }

Write-Host "=== Hardware/hypervisor integrity (report what the VM exposes) ===" -ForegroundColor Cyan
$dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace 'root\Microsoft\Windows\DeviceGuard' -ErrorAction SilentlyContinue
[pscustomobject]@{
    HVCI_Running              = if ($dg) { $dg.SecurityServicesRunning -contains 2 } else { 'unknown' }
    VBS_Status                = if ($dg) { $dg.VirtualizationBasedSecurityStatus } else { 'unknown' }  # 2 = running
    CET_Note                  = 'Hardware-enforced stack protection depends on CPU + nested-virt exposure; record separately.'
} | Format-List
