<#
  Get-Entropy.ps1 - measure the Shannon entropy (bits/byte, 0-8) and SHA-256 of a file. Use it to see
  how encoding vs encryption vs packing change a file's randomness and hash. High entropy (~7.5-8.0)
  is itself a heuristic signal: packed/encrypted bodies look like this, plain code/text does not.
  Benign: reads the file only.

  Usage:  .\Get-Entropy.ps1 -Path C:\lab\CalcLauncher.exe
#>
param([Parameter(Mandatory)] [string]$Path)

$bytes = [System.IO.File]::ReadAllBytes($Path)
if ($bytes.Length -eq 0) { Write-Error "empty file"; return }

$counts = New-Object 'int[]' 256
foreach ($b in $bytes) { $counts[$b]++ }

$entropy = 0.0
foreach ($c in $counts) {
    if ($c -gt 0) {
        $p = $c / $bytes.Length
        $entropy += -$p * [math]::Log($p, 2)
    }
}

[pscustomobject]@{
    Path        = $Path
    Bytes       = $bytes.Length
    EntropyBits = [math]::Round($entropy, 4)   # 0..8 ; >7.5 ~ encrypted/packed
    SHA256      = (Get-FileHash -Path $Path -Algorithm SHA256).Hash
} | Format-List
