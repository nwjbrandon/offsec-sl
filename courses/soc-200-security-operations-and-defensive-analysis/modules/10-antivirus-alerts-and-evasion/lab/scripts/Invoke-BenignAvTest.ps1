#requires -Version 5.1
<#
  Invoke-BenignAvTest.ps1  -  SOC-200 Module 10 (Track A, your OWN Windows VM only)

  Produces REAL Microsoft Defender / AMSI telemetry using ONLY benign, industry-standard
  test artifacts, so you can read genuine 1116/1117 and tamper events. It ships NO malware
  and performs NO evasion. Everything it does is reversible.

  Why the test strings are reconstructed from fragments at runtime: the literal EICAR and
  AMSI test strings are signatures Defender will quarantine on sight, so they are never
  stored verbatim in this repo (otherwise cloning the repo onto a Defender box would delete
  this script). Assembling them in memory is a convenience, NOT an evasion technique.

  SAFETY:
    - Run on a disposable Windows VM you own. Snapshot first.
    - Do NOT upload anything produced here to any online/third-party scanner.
    - -TamperDemo only toggles a harmless exclusion and restores it; if Tamper Protection
      is ON the change is refused (that is the point - you get a 5013 instead).

  Usage:
    .\Invoke-BenignAvTest.ps1 -Eicar        # write EICAR test file -> Defender 1116/1117
    .\Invoke-BenignAvTest.ps1 -Amsi         # run Microsoft's AMSI test sample -> AMSI 1116
    .\Invoke-BenignAvTest.ps1 -TamperDemo   # add+remove a benign exclusion -> 5007 (or 5013)
    .\Invoke-BenignAvTest.ps1 -All
#>
[CmdletBinding()]
param(
    [switch]$Eicar,
    [switch]$Amsi,
    [switch]$TamperDemo,
    [switch]$All
)

if ($All) { $Eicar = $Amsi = $TamperDemo = $true }
if (-not ($Eicar -or $Amsi -or $TamperDemo)) {
    Write-Host "Specify -Eicar, -Amsi, -TamperDemo, or -All. See Get-Help .\Invoke-BenignAvTest.ps1" -ForegroundColor Yellow
    return
}

Write-Host "[*] Benign AV test. Run ONLY on a VM you own. Do not upload results anywhere." -ForegroundColor Cyan

if ($Eicar) {
    Write-Host "`n[*] EICAR: writing the standard anti-malware test file to Downloads ..." -ForegroundColor Cyan
    # EICAR string assembled from fragments (see header for why it is not stored verbatim).
    $p1 = 'X5O!P%@AP[4\PZX54(P^)7CC)7}'
    $p2 = '$EICAR-STANDARD-ANTIVIRUS-'
    $p3 = 'TEST-FILE!$H+H*'
    $eicar = $p1 + $p2 + $p3
    $dest  = Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Downloads\eicar.com'
    try {
        Set-Content -Path $dest -Value $eicar -Encoding ascii -NoNewline -ErrorAction Stop
        Write-Host "    wrote $dest (Defender real-time protection should quarantine it within ~1s)"
    } catch {
        Write-Host "    write blocked - Defender likely caught it at creation time (expected)." -ForegroundColor Green
    }
    Write-Host "    -> read it: Microsoft-Windows-Windows Defender/Operational EID 1116 then 1117"
    Write-Host "       expected Threat Name: Virus:DOS/EICAR_Test_File   Detection Source: Real-Time Protection"
}

if ($Amsi) {
    Write-Host "`n[*] AMSI: running Microsoft's published benign AMSI test sample ..." -ForegroundColor Cyan
    # Microsoft documents a benign test string (an 'AMSI Test Sample:' marker + a fixed GUID)
    # specifically so you can confirm AMSI is live. Reconstructed from fragments here.
    $marker = 'AMSI Test ' + 'Sample: '
    $guid   = '7e72c3ce-861b-4339' + '-8740-' + '0ac1484c1386'
    $sample = $marker + $guid
    try {
        # Hand the string to the engine so the AMSI provider scans it in memory.
        $null = Invoke-Expression "`"$sample`""
        Write-Host "    the sample ran without an AMSI detection - is Defender/AMSI enabled? (Get-MpComputerStatus)" -ForegroundColor Yellow
    } catch {
        Write-Host "    AMSI blocked execution (expected)." -ForegroundColor Green
    }
    Write-Host "    -> read it: Defender 1116 with Detection Source = AMSI and Path starting 'amsi:'"
    Write-Host "       and, if Script Block logging is on (Module 02), the matching PowerShell 4104."
}

if ($TamperDemo) {
    Write-Host "`n[*] Tamper demo: add then remove a benign Defender exclusion (generates 5007) ..." -ForegroundColor Cyan
    $benignPath = 'C:\SOC200-Lab-Benign'
    $status = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if ($status -and $status.IsTamperProtected) {
        Write-Host "    Tamper Protection is ON - the change will be refused and logged as EID 5013." -ForegroundColor Yellow
    }
    try {
        Add-MpPreference -ExclusionPath $benignPath -ErrorAction Stop
        Write-Host "    added exclusion $benignPath  (-> Defender EID 5007, new ExclusionPath)"
        Start-Sleep -Seconds 2
        Remove-MpPreference -ExclusionPath $benignPath -ErrorAction Stop
        Write-Host "    removed exclusion $benignPath  (-> a second EID 5007 restoring state)"
    } catch {
        Write-Host "    change refused (Tamper Protection or lack of admin) - look for EID 5013." -ForegroundColor Green
    }
    Write-Host "    -> read it: Defender 5007 (config changed, old/new value) or 5013 (blocked)."
    Write-Host "       In the real world, a NEW exclusion just before execution is T1562.001."
}

Write-Host "`n[*] Done. Inspect with .\Get-DefenderTelemetry.ps1 -Minutes 15" -ForegroundColor Cyan
Write-Host "    Teardown: quarantined test files can be removed with Defender; the exclusion is already removed." -ForegroundColor DarkGray
