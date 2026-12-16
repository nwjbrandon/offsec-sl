<#
  New-EicarFile.ps1 - assemble the standard EICAR anti-malware TEST string from fragments and write
  it to the path you give. EICAR is NOT a virus: it is a 68-byte printable string that every AV
  vendor flags on purpose so you can test the on-disk signature path safely.

  The string is split here so that THIS repo file contains no contiguous, matchable signature; it is
  only ever whole for the instant PowerShell concatenates it in memory and writes the target file.
  Expect that target file to be quarantined within milliseconds when real-time protection is on.

  Usage:  .\New-EicarFile.ps1 -Path C:\lab\eicar.com
          .\New-EicarFile.ps1 -Path C:\lab\split.txt -Split   # write a BROKEN form that survives
#>
param(
    [Parameter(Mandatory)] [string]$Path,
    [switch]$Split   # if set, inserts a separator so the signature does NOT match (Exercise 2)
)

# fragments - no single fragment is the EICAR signature
$a = 'X5O!P%@AP[4\PZX54(P^)7CC)7}' + '$' + 'EICAR'
$b = '-STANDARD-ANTIVIRUS-TEST-FILE!' + '$' + 'H+H*'

if ($Split) {
    # a deliberately broken form: the real string never appears contiguously -> scanner passes it
    Set-Content -Path $Path -Value ($a + '|BROKEN|' + $b) -NoNewline -Encoding ascii
    Write-Host "[*] Wrote BROKEN EICAR to $Path (should survive on disk)."
} else {
    # the real test string -> should be detected as Virus:DOS/EICAR_Test_File (name may vary)
    Set-Content -Path $Path -Value ($a + $b) -NoNewline -Encoding ascii
    Write-Host "[*] Wrote real EICAR to $Path (should be quarantined if real-time protection is on)."
}
