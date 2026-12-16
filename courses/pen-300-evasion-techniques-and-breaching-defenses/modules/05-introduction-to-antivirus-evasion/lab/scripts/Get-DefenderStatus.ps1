<#
  Get-DefenderStatus.ps1 - record the engine versions and feature state you are testing against.
  Run this in Exercise 1 and paste the output into your notes. Signature versions update daily, so
  your detection NAMES and exact behaviour may differ from the walkthrough - that is expected.
  Benign: reads status only, changes nothing.
#>
$s = Get-MpComputerStatus
[pscustomobject]@{
    WindowsVersion            = (Get-CimInstance Win32_OperatingSystem).Caption
    WindowsBuild              = [System.Environment]::OSVersion.Version.ToString()
    AMProductVersion          = $s.AMProductVersion        # Defender platform, e.g. 4.18.xxxxx
    AMEngineVersion           = $s.AMEngineVersion         # mpengine.dll
    AntivirusSignatureVersion = $s.AntivirusSignatureVersion
    RealTimeProtection        = $s.RealTimeProtectionEnabled
    BehaviorMonitor           = $s.BehaviorMonitorEnabled
    OnAccessProtection        = $s.OnAccessProtectionEnabled
    CloudProtection_MAPS      = (Get-MpPreference).MAPSReporting      # 0=Off 1=Basic 2=Advanced
    SampleSubmission          = (Get-MpPreference).SubmitSamplesConsent
    TamperProtection          = $s.IsTamperProtected
} | Format-List
