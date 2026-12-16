<#
  Invoke-AmsiTest.ps1 - exercise the IN-MEMORY / AMSI scan surface with Microsoft's documented benign
  AMSI test sample. Passing the whole sample string through an AMSI host (PowerShell) causes Defender
  to flag it in memory - no file is written. This is the in-memory counterpart to the EICAR file.

  Two modes:
    (default)  build the sample as one contiguous literal -> AMSI should DETECT and block it.
    -Evade     build the SAME sample from fragments at runtime so the flagged token is never
               contiguous in the scanned buffer -> content evasion; AMSI should return CLEAN.

  Benign either way: the sample does nothing but exist as a string. See Exercise 3/4.
#>
param([switch]$Evade)

if ($Evade) {
    # assemble char-by-char so no contiguous flagged token sits in the buffer AMSI scans
    $amsi   = -join ([char[]](0x41,0x4d,0x53,0x49))            # "AMSI"
    $sample = "$amsi Test Sample: " + ('7e72c3ce-861b-4339' + '-8740-' + '0ac1484c1386')
    Write-Host "[*] Evasive build. If AMSI stayed CLEAN, this line and the sample print:"
    Write-Output $sample
} else {
    # the contiguous sample -> expect: "This script contains malicious content and has been blocked"
    # and Event ID 1116 in the Defender Operational log.
    $sample = 'AMSI Test Sample: 7e72c3ce-861b-4339-8740-0ac1484c1386'
    Write-Host "[*] Non-evasive build. Expect AMSI to block the next line:"
    Invoke-Expression ('Write-Output ' + '"' + $sample + '"')
}
