<#
    Watch-ClientSideChains.ps1  -  SOC-200 Module 04
    READ-ONLY hunting/detection over client-side process telemetry. Applies the
    content.md rules R1-R6 and prints each hit with the rule, the chain, and the
    fields that matched. Changes nothing.

    TWO MODES:
      Live  (Windows + Sysmon):   .\scripts\Watch-ClientSideChains.ps1 -Minutes 60
      File  (anywhere, incl. PS Core on Linux/mac, no VM needed):
            .\scripts\Watch-ClientSideChains.ps1 -SamplePath ..\samples\sysmon-clientside.jsonl

    The File mode is what makes this module reproducible without a Windows VM:
    it reads the synthetic Sysmon JSONL sample logs shipped in samples\.
#>
[CmdletBinding()]
param(
    [int]$Minutes = 60,
    [string]$SamplePath
)

# Interpreters / LOLBins a client-side chain hands off to.
$interp = 'cmd.exe|powershell.exe|pwsh.exe|wscript.exe|cscript.exe|mshta.exe|regsvr32.exe|rundll32.exe|bitsadmin.exe|certutil.exe|schtasks.exe|wmic.exe|installutil.exe|msbuild.exe'
$office = 'WINWORD.EXE|EXCEL.EXE|POWERPNT.EXE|OUTLOOK.EXE|MSPUB.EXE|MSACCESS.EXE'
$cradle = '(?i)(-enc |-e |-encodedcommand|frombase64string|downloadstring|downloadfile|invoke-expression|\biex\b|net\.webclient|-w hidden|-nop|-windowstyle hidden|bitstransfer|-ep bypass|http)'

function Get-Events {
    if ($SamplePath) {
        if (-not (Test-Path $SamplePath)) { throw "Sample file not found: $SamplePath" }
        Get-Content -Path $SamplePath | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json }
    } else {
        $start = (Get-Date).AddMinutes(-$Minutes)
        Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1; StartTime=$start} -ErrorAction SilentlyContinue |
            ForEach-Object {
                $x=[xml]$_.ToXml(); $d=@{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name]=$_.'#text' }
                [pscustomobject]@{ EventID=1; UtcTime=$d.UtcTime; Image=$d.Image; CommandLine=$d.CommandLine
                    ParentImage=$d.ParentImage; ParentCommandLine=$d.ParentCommandLine; User=$d.User
                    ProcessGuid=$d.ProcessGuid; ParentProcessGuid=$d.ParentProcessGuid }
            }
    }
}

function Hit($rule, $sev, $e, $why) {
    $color = @{High='Red';Medium='Yellow';Low='DarkYellow'}[$sev]
    Write-Host ("[{0}] {1}  ({2})" -f $rule, $sev, $why) -ForegroundColor $color
    Write-Host ("      time   : {0}   user: {1}" -f $e.UtcTime, $e.User)
    Write-Host ("      parent : {0}" -f $e.ParentImage)
    Write-Host ("      image  : {0}" -f $e.Image)
    Write-Host ("      cmdline: {0}" -f $e.CommandLine)
    if ($e.ProcessGuid) { Write-Host ("      guid   : {0}  <- parent {1}" -f $e.ProcessGuid, $e.ParentProcessGuid) }
    Write-Host ""
}

$events = @(Get-Events)
$proc   = @($events | Where-Object { $_.EventID -eq 1 })
$streams= @($events | Where-Object { $_.EventID -eq 15 })

Write-Host ("=== Watch-ClientSideChains : {0} process events, {1} MOTW streams ===" -f $proc.Count, $streams.Count) -ForegroundColor Cyan
Write-Host ""
$fired = 0

foreach ($e in $proc) {
    $img = ($e.Image -split '\\')[-1]
    $par = ($e.ParentImage -split '\\')[-1]

    # R1  Office app spawns interpreter/LOLBin  (HIGH)
    if ($par -match "^($office)$" -and $img -match "^($interp)$") {
        Hit 'R1' 'High' $e "Office app '$par' is the PARENT of interpreter '$img'"; $fired++; continue }

    # R2  Script host with child interpreter, or running from a staging path  (HIGH/MED)
    if ($par -match '^(wscript\.exe|cscript\.exe)$' -and $img -match 'powershell\.exe|cmd\.exe|pwsh\.exe') {
        Hit 'R2' 'High' $e "script host '$par' is the PARENT of '$img'"; $fired++; continue }
    if ($img -match '^(wscript\.exe|cscript\.exe)$' -and $e.CommandLine -match '(?i)\\(Temp|AppData|Downloads)\\|\.zip\\') {
        Hit 'R2' 'Medium' $e "script host running a script from a user-writable/container path"; $fired++; continue }

    # R4  mshta misuse  (HIGH)
    if ($img -eq 'mshta.exe' -and $e.CommandLine -match '(?i)http|https|javascript:|vbscript:') {
        Hit 'R4' 'High' $e "mshta.exe with URL/script: scheme"; $fired++; continue }
    if ($par -eq 'mshta.exe' -and $img -match "^($interp)$") {
        Hit 'R4' 'High' $e "mshta.exe is the PARENT of interpreter '$img'"; $fired++; continue }

    # R3  explorer.exe launches interpreter with hostile cmdline  (MED - LNK)
    if ($par -eq 'explorer.exe' -and $img -match 'powershell\.exe|cmd\.exe|pwsh\.exe' -and $e.CommandLine -match $cradle) {
        Hit 'R3' 'Medium' $e "explorer.exe launched '$img' with download-cradle / hidden-window flags (LNK shape)"; $fired++; continue }

    # R5  Encoded / download-cradle PowerShell, any parent  (MED)
    if ($img -match 'powershell\.exe|pwsh\.exe' -and $e.CommandLine -match $cradle) {
        Hit 'R5' 'Medium' $e "PowerShell with encoded/cradle indicators (confirm intent in 4104/AMSI)"; $fired++; continue }
}

# R6  MOTW (ZoneId=3) present -> flag delivery context to correlate with the above
foreach ($s in $streams) {
    if ($s.Contents -match 'ZoneId=3') {
        Write-Host ("[R6] Low  (delivery context: Mark-of-the-Web ZoneId=3)") -ForegroundColor DarkYellow
        Write-Host ("      file   : {0}" -f $s.TargetFilename)
        Write-Host ("      origin : {0}" -f (($s.Contents -split 'HostUrl=')[-1]))
        Write-Host "      -> correlate this downloaded file with any R1-R5 chain that followed it`n"
        $fired++
    }
}

Write-Host ("=== {0} detection(s) fired ===" -f $fired) -ForegroundColor Cyan
if ($fired -eq 0) { Write-Host "No client-side chains matched in this window/sample." -ForegroundColor Green }
