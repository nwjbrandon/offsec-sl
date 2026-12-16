<#
  Setup-Member.ps1 - joins a Windows 11 member (WS01/WS02) to lab.local, points DNS at the DC,
  makes the lab's svc-admin a LOCAL administrator (so you can move laterally with a non-DA account),
  and makes sure the remote-management services the exercises use are reachable on the private net.
  Idempotent; runs under Vagrant's elevated WinRM session. Local lab only.

  Usage (Vagrant passes these):  Setup-Member.ps1 <DC-IP> <DomainName>
#>
#Requires -Version 5.1
param(
  [Parameter(Mandatory)][string]$DcIp,
  [string]$DomainName = 'lab.local',
  [string]$JoinUser   = 'LAB\Administrator',
  [string]$JoinPw     = 'vagrant',              # gusztavvargadr box default; change for eval-ISO build
  [string]$LabAdmin   = 'LAB\svc-admin'
)
$ErrorActionPreference = 'Stop'
function Log($m){ Write-Host "[Setup-Member] $m" -ForegroundColor Cyan }

# ---- 1. Point DNS at the DC so the domain can be resolved --------------------
$nic = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -First 1
Log "Setting DNS on $($nic.Name) -> $DcIp"
Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses $DcIp

# ---- 2. Join the domain if not already a member ------------------------------
if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) {
  Log "Already domain-joined ($((Get-CimInstance Win32_ComputerSystem).Domain))."
} else {
  Log "Joining $DomainName (host will reboot)..."
  $cred = New-Object System.Management.Automation.PSCredential(
            $JoinUser, (ConvertTo-SecureString $JoinPw -AsPlainText -Force))
  Add-Computer -DomainName $DomainName -Credential $cred -Force
  return   # reboot; Vagrant re-runs provisioning afterwards
}

# ---- 3. Make the lab admin a LOCAL administrator on this host ----------------
if (-not (Get-LocalGroupMember -Group 'Administrators' -Member $LabAdmin -ErrorAction SilentlyContinue)) {
  Add-LocalGroupMember -Group 'Administrators' -Member $LabAdmin
  Log "Added $LabAdmin to local Administrators."
}

# ---- 4. Ensure the lateral channels are listening on the private network -----
Log "Enabling PSRemoting/WinRM and opening lateral ports on the (lab-private) profile..."
Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null
Set-Service -Name Winmgmt  -StartupType Automatic              # WMI
Enable-NetFirewallRule -DisplayGroup 'Windows Management Instrumentation (WMI)'      -ErrorAction SilentlyContinue
Enable-NetFirewallRule -DisplayGroup 'File and Printer Sharing'                      -ErrorAction SilentlyContinue
Enable-NetFirewallRule -DisplayGroup 'Remote Service Management'                     -ErrorAction SilentlyContinue
Enable-NetFirewallRule -DisplayGroup 'Remote Scheduled Tasks Management'             -ErrorAction SilentlyContinue

Log "Member provisioning complete. Run scripts/Enable-LateralAuditing.ps1 next (Exercise 1)."
