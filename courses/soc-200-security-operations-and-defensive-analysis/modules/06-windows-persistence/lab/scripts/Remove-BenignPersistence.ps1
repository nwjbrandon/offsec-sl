#requires -Version 5.1
<#
  Remove-BenignPersistence.ps1  -  SOC-200 Module 06 teardown

  Removes everything New-BenignPersistence.ps1 created for the given -Tag.
  Safe to run multiple times; missing items are ignored. Run elevated to also
  remove the service, WMI subscription and IFEO key.
#>
[CmdletBinding()]
param(
    [string]$Tag = 'SOC200M06'
)
$ErrorActionPreference = 'SilentlyContinue'
Write-Host "[*] Removing benign persistence (tag=$Tag)" -ForegroundColor Cyan

# 1) HKCU Run value
Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name "${Tag}_Calc"
Write-Host "[-] (1) HKCU Run value removed"

# 2) Startup shortcut
Remove-Item (Join-Path ([Environment]::GetFolderPath('Startup')) "${Tag}_Notepad.lnk") -Force
Write-Host "[-] (2) Startup shortcut removed"

# 3) Scheduled task
schtasks.exe /Delete /TN "${Tag}_NotepadTask" /F 2>$null | Out-Null
Write-Host "[-] (3) Scheduled task removed"

# 4) Service
sc.exe stop   "${Tag}_Svc" 2>$null | Out-Null
sc.exe delete "${Tag}_Svc" 2>$null | Out-Null
Write-Host "[-] (4) Service removed (if present)"

# 5) WMI subscription (filter, consumer, binding)
$ns = 'root\subscription'
Get-WmiObject -Namespace $ns -Class __FilterToConsumerBinding | Where-Object { $_.Filter -like "*${Tag}*" -or $_.Consumer -like "*${Tag}*" } | Remove-WmiObject
Get-WmiObject -Namespace $ns -Class __EventFilter            | Where-Object { $_.Name -like "${Tag}*" } | Remove-WmiObject
Get-WmiObject -Namespace $ns -Class CommandLineEventConsumer | Where-Object { $_.Name -like "${Tag}*" } | Remove-WmiObject
Remove-Item 'C:\Windows\Temp\soc200m06-wmi-marker.txt' -Force
Write-Host "[-] (5) WMI subscription + marker removed (if present)"

# 6) IFEO key
Remove-Item 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\winterdemo.exe' -Recurse -Force
Write-Host "[-] (6) IFEO key removed (if present)"

Write-Host "[*] Teardown complete." -ForegroundColor Green
