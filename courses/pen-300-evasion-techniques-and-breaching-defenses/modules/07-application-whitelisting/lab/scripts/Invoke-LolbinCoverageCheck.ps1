<#
  Invoke-LolbinCoverageCheck.ps1 - for each well-known LOLBin, ask the EFFECTIVE AppLocker policy what
  it WOULD do, WITHOUT running anything. This is the safe, reproducible way to see which trusted
  proxy binaries your policy fails to stop (bypass class 1). It calls Test-AppLockerPolicy, which
  predicts Allowed / Denied / AuditOnly per file + user. Benign: predicts only, executes no LOLBin.

  Usage (elevated or standard):
    .\Invoke-LolbinCoverageCheck.ps1                 # predict for 'Everyone'
    .\Invoke-LolbinCoverageCheck.ps1 -User S-1-1-0

  To ALSO see a real audit event, Exercise 3 has you run ONE benign demonstrator by hand (a marker
  stub) and read its 8002/8005 with Get-AppLockerAuditEvents.ps1 - that is deliberately manual so you
  decide what runs on your VM.
#>
param([string]$User = 'Everyone')

# LOLBin -> MITRE ATT&CK technique. All ship signed in System32 and are allowed by the %WINDIR%\*
# default path rule. We only ask the policy about them; we do not invoke them.
$lolbins = [ordered]@{
    'rundll32.exe'     = 'T1218.011 Rundll32'
    'regsvr32.exe'     = 'T1218.010 Regsvr32'
    'mshta.exe'        = 'T1218.005 Mshta'
    'msiexec.exe'      = 'T1218.007 Msiexec'
    'installutil.exe'  = 'T1218.004 InstallUtil (.NET)'
    'regasm.exe'       = 'T1218.009 Regasm (.NET)'
    'regsvcs.exe'      = 'T1218.009 Regsvcs (.NET)'
    'cmstp.exe'        = 'T1218.003 CMSTP'
    'odbcconf.exe'     = 'T1218.008 Odbcconf'
    'verclsid.exe'     = 'T1218.012 Verclsid'
    'mavinject.exe'    = 'T1218.013 Mavinject'
    'msbuild.exe'      = 'T1127.001 MSBuild'
}

# Resolve each binary's path (System32, SysWOW64, or the .NET Framework dir for installutil/regasm/msbuild).
function Resolve-Lolbin([string]$name) {
    $candidates = @(
        (Join-Path $env:WINDIR "System32\$name"),
        (Join-Path $env:WINDIR "SysWOW64\$name")
    )
    $candidates += Get-ChildItem "$env:WINDIR\Microsoft.NET\Framework*\" -Recurse -Filter $name -ErrorAction SilentlyContinue |
                   Select-Object -ExpandProperty FullName
    $candidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
}

Write-Host "Predicting effective-policy outcome for each LOLBin (user: $User). No binary is executed.`n" -ForegroundColor Cyan

$results = foreach ($name in $lolbins.Keys) {
    $path = Resolve-Lolbin $name
    $verdict = 'not-found'
    if ($path) {
        try {
            $t = Test-AppLockerPolicy -XmlPolicy (Get-AppLockerPolicy -Effective -Xml) -Path $path -User $User -ErrorAction Stop
            $verdict = ($t | Select-Object -First 1).PolicyDecision   # Allowed | Denied | AllowedByDefault ...
        } catch { $verdict = "error: $($_.Exception.Message)" }
    }
    [pscustomobject]@{
        LOLBin    = $name
        Technique = $lolbins[$name]
        Path      = $path
        Prediction= $verdict
    }
}

$results | Format-Table LOLBin,Technique,Prediction,Path -AutoSize

$allowed = @($results | Where-Object { $_.Prediction -like 'Allowed*' })
Write-Host ("`n[i] {0} of {1} LOLBins are ALLOWED by the current policy - each is an uncovered proxy" -f $allowed.Count, $results.Count) -ForegroundColor Yellow
Write-Host "    execution path (bypass class 1). Harden with deny rules + Microsoft recommended block rules," -ForegroundColor Yellow
Write-Host "    then re-run this script: the ones you deny should flip to 'Denied'." -ForegroundColor Yellow
