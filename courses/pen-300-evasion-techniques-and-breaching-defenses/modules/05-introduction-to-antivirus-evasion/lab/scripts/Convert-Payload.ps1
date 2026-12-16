<#
  Convert-Payload.ps1 - a small, generic STRING transform demonstrator for the encoding-vs-encryption
  exercise. It takes benign text (the lab marker, or a reconstructed EICAR string you pass in) and
  shows it as base64, XOR-with-a-fixed-key, and AES, plus the entropy of each form. This is a teaching
  utility to make "the bytes changed / entropy changed" measurable - it performs NO code execution and
  loads nothing; it only prints transformed representations of the input text.

  Usage:  .\Convert-Payload.ps1 -Text "PEN300-LAB-BENIGN-MARKER"
#>
param([Parameter(Mandatory)] [string]$Text)

function Get-Entropy([byte[]]$b){
    if($b.Length -eq 0){return 0}
    $c=New-Object 'int[]' 256; foreach($x in $b){$c[$x]++}
    $e=0.0; foreach($n in $c){ if($n){ $p=$n/$b.Length; $e += -$p*[math]::Log($p,2) } }
    [math]::Round($e,3)
}

$raw = [System.Text.Encoding]::UTF8.GetBytes($Text)

# 1. base64 (encoding - reversible by anyone, lowers entropy)
$b64 = [Convert]::ToBase64String($raw)

# 2. XOR with a fixed one-byte key (weak "encoding": the key is trivially recoverable)
$key = 0x5A
$xor = [byte[]]($raw | ForEach-Object { $_ -bxor $key })

# 3. AES (real encryption: needs the key at runtime; ciphertext is high-entropy)
$aes = [System.Security.Cryptography.Aes]::Create()
$aes.Key = (1..32 | ForEach-Object { [byte]$_ })   # demo key; do not reuse for anything real
$aes.IV  = (1..16 | ForEach-Object { [byte]$_ })
$enc = $aes.CreateEncryptor().TransformFinalBlock($raw,0,$raw.Length)

[pscustomobject]@{ Form='plaintext'; Repr=$Text;                         Entropy=(Get-Entropy $raw) }
[pscustomobject]@{ Form='base64';    Repr=$b64;                          Entropy=(Get-Entropy ([Text.Encoding]::ASCII.GetBytes($b64))) }
[pscustomobject]@{ Form='xor(0x5A)'; Repr=([Convert]::ToBase64String($xor)); Entropy=(Get-Entropy $xor) }
[pscustomobject]@{ Form='aes';       Repr=([Convert]::ToBase64String($enc)); Entropy=(Get-Entropy $enc) }
