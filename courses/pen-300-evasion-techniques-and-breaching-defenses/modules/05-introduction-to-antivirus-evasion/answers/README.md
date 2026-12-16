# Answers: Introduction to Antivirus Evasion

Course: PEN-300, Module 05 — worked solutions

One validated path per exercise, not the only one. **Detection names and exact behaviour depend on the
Defender signature version installed on your VM** (record it in Exercise 1); where this matters it is
called out. All work is benign and local — EICAR and the AMSI test sample are vendor-sanctioned test
artefacts, the C# payload only launches calc, and nothing is uploaded anywhere. Run every Defender
cmdlet from an elevated PowerShell.

## Exercise 1 — Baseline the engine and the two scan surfaces

```powershell
cd C:\lab
.\Get-DefenderStatus.ps1
```

Expected shape (versions will differ):

```
WindowsVersion            : Microsoft Windows 11 ...
AMProductVersion          : 4.18.24xxx.x       # Defender platform
AMEngineVersion           : 1.1.24xxx.x        # mpengine.dll
AntivirusSignatureVersion : 1.4xx.xxxx.x
RealTimeProtection        : True   <-- must be True
BehaviorMonitor           : True
CloudProtection_MAPS      : 2      # Advanced
TamperProtection          : True
```

On disk:

```powershell
.\New-EicarFile.ps1 -Path C:\lab\eicar.com
Get-ChildItem C:\lab\eicar.com      # gone
Get-MpThreat | Select-Object ThreatName, @{n='when';e={$_.InitialDetectionTime}}
# ThreatName: Virus:DOS/EICAR_Test_File   (family name varies by signature set)
```

In memory:

```powershell
powershell -ep bypass -f C:\lab\Invoke-AmsiTest.ps1
# "This script contains malicious content and has been blocked by your antivirus software."
Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 5 |
    Where-Object Id -in 1116,1117 | Format-List Id,TimeCreated,Message
```

**Decision point.** The EICAR file is caught at *write* time by the file scanner (on-disk, mechanism
1). The AMSI sample is caught at *run* time in memory with no file involved (AMSI-fed mechanism 1).
Same detection mechanism, two different surfaces — that is the whole mental model for the module.

## Exercise 2 — Defeat the on-disk signature by transformation

```powershell
.\New-EicarFile.ps1 -Path C:\lab\split.txt -Split
Test-Path C:\lab\split.txt                              # True - it survived
& "$env:ProgramFiles\Windows Defender\MpCmdRun.exe" -Scan -ScanType 3 -File C:\lab\split.txt
# "Scan finished. ... found no threats."
```

Prove it was signature-specific — reconstruct the real string and watch it die:

```powershell
.\New-EicarFile.ps1 -Path C:\lab\real2.com                 # whole string -> quarantined again
```

**Answer.** You defeated **mechanism 1 (signature)** only: the literal 68-byte pattern is not
contiguous in `split.txt`, so nothing matches. You touched nothing else — had this been real malware,
behavioural/AMSI/cloud would all still apply at runtime. The reconstruction test is the point: evasion
is per-mechanism and per-pattern, not a general cloak.

## Exercise 3 — Why encoding alone does not beat AMSI

```powershell
$cmd = 'Write-Output "AMSI Test Sample: 7e72c3ce-861b-4339-8740-0ac1484c1386"'
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
powershell -EncodedCommand $enc
# STILL blocked: "contains malicious content"; Event 1116 again
```

**Answer.** `-EncodedCommand` is decoded by `powershell.exe` *before* execution, and AMSI scans the
*decoded* buffer. So the base64 defeated the on-disk/command-line signature view but the contiguous
flagged string was present in the buffer AMSI actually inspected. Encoding hides from the file/
command-line scanner, not from AMSI — because AMSI, by design, sees what the host runs. Confirm with
Script Block Logging:

```powershell
Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -MaxEvents 5 |
    Where-Object Id -eq 4104 | Select-Object -First 1 -ExpandProperty Message
# the DECODED script block is logged in plaintext
```

## Exercise 4 — Defeat the in-memory signature by content evasion

```powershell
powershell -ep bypass -f C:\lab\Invoke-AmsiTest.ps1 -Evade
# [*] Evasive build. ... AMSI Test Sample: 7e72c3ce-861b-4339-8740-0ac1484c1386
# -> prints; NO 1116 event
```

**Answer.** The evasive build assembles the flagged token from code points at runtime, so the buffer
AMSI scans never contains the contiguous string — mechanism 1 (through AMSI) has nothing to match and
returns `CLEAN`. This is a **content/signature evasion, not an AMSI bypass**: `amsi.dll` is untouched
and fully live; you merely fed it a clean-looking buffer. A defender still has leverage:

- a new signature for *your* obfuscation pattern re-catches it (the signature arms race), and
- **Script Block Logging (Event 4104)** records the *deobfuscated* text regardless of AMSI's verdict,
  so the hunt team still sees what ran.

Contrast this with Module 06's AMSI tampering, which patches the interface and produces its own loud
telemetry.

## Exercise 5 — Encoding vs encryption, measured

```powershell
csc /out:C:\lab\CalcLauncher.exe C:\lab\CalcLauncher.cs
C:\lab\CalcLauncher.exe          # prints marker, opens calc -> benign baseline
.\Convert-Payload.ps1 -Text "PEN300-LAB-BENIGN-MARKER"
```

Representative entropy (your exact numbers vary slightly with input length):

| Form | Reversible without secret? | Entropy (bits/byte) | Note |
|------|---------------------------|---------------------|------|
| plaintext | n/a | ~3.9 | matchable by signature |
| base64 | yes (anyone, incl. emulator) | ~3.9–4.5 | beats signature; emulator often re-decodes & re-scans |
| XOR (0x5A) | yes (trivial key) | ~3.9 | weak "encoding"; Defender brute-forces common keys |
| AES | no (needs key) | ~7.6+ | beats static plaintext; high entropy is a heuristic tell |

**Answer.** base64 and single-byte XOR are *encodings*: no secret is needed to reverse them, and
Defender's static emulator can base64-decode and XOR-brute common keys, then re-scan — so they beat a
naive signature but not always the emulator. AES is real *encryption*: the engine will not guess the
key, so the plaintext is genuinely absent statically — but the ciphertext's ~7.6+ entropy plus a
decrypt routine is exactly the pattern mechanism 2 (heuristics) flags as "packed/encrypted". You traded
a signature risk for a heuristic risk, and you left the key in your own binary.

## Exercise 6 — Packing and its heuristic cost

```powershell
.\Get-Entropy.ps1 -Path C:\lab\CalcLauncher.exe       # note EntropyBits + SHA256
upx -9 C:\lab\CalcLauncher.exe
.\Get-Entropy.ps1 -Path C:\lab\CalcLauncher.exe       # entropy up, hash changed
```

Expected: SHA-256 changes completely; entropy rises (often from ~5 toward ~7+); file shrinks; section
count drops and a UPX stub/strings appear (inspect with any PE viewer).

**Answer.** Packing removes the original code's bytes from disk, so **mechanism 1** signatures keyed to
the original miss (good for the attacker). But the UPX stub, the handful of sections, the high-entropy
packed body and UPX's own signatures are precisely what **mechanism 2** hunts — so packing *raises*
heuristic suspicion, and at runtime the unpacked code is still exposed to **mechanism 3**. "Just UPX
it" makes a modern engine *more* interested, not less. (Defender frequently flags UPX-packed unknown
binaries generically even when the payload is benign in behaviour.)

## Exercise 7 — Stage an encrypted payload off disk (benign)

Store only ciphertext; decrypt in memory; print. Example PowerShell stager:

```powershell
# ciphertext of the marker, from Convert-Payload.ps1's AES form:
$ct  = [Convert]::FromBase64String('<paste the AES base64 here>')
$aes = [System.Security.Cryptography.Aes]::Create()
$aes.Key = (1..32 | ForEach-Object {[byte]$_}); $aes.IV = (1..16 | ForEach-Object {[byte]$_})
$pt  = $aes.CreateDecryptor().TransformFinalBlock($ct,0,$ct.Length)
[Text.Encoding]::UTF8.GetString($pt)        # marker appears ONLY here, in memory
```

Verify the plaintext is absent on disk:

```powershell
Select-String -Path C:\lab\*.* -Pattern 'PEN300-LAB-BENIGN-MARKER' -ErrorAction SilentlyContinue
# no match against the ciphertext file or the stager source (the marker literal isn't in them)
```

**Answer.** The on-disk artefacts hold only ciphertext and a decrypt routine, so the *file scanner*
(on-disk surface) has no plaintext to match. The plaintext exists only in the process's memory at
runtime. The honest caveat: if this were a real payload, that runtime moment is exactly where **AMSI**
(for .NET/scripts), **behavioural monitoring** and **cloud** would still get their look — off-disk
staging moves you past the file scanner, not past the in-memory eyes. That is the two-surface model in
one exercise.

## Exercise 8 — Build-then-detect matrix (capstone)

Toggle cloud with `Set-MpPreference -MAPSReporting Disabled` / `Advanced` and re-run each build. A
representative filled matrix (your detection names/versions vary):

| Build | Surface | Signature | Heuristic | Behaviour | Cloud OFF | Cloud ON | Mechanism that owned it |
|-------|---------|-----------|-----------|-----------|-----------|----------|-------------------------|
| a EICAR real | disk | yes | — | — | blocked | blocked | signature (local) |
| b EICAR broken | disk | no | no | — | allowed | allowed | none (evaded signature) |
| c AMSI sample (plain) | memory | yes | — | — | blocked | blocked | signature via AMSI |
| d AMSI sample (evasive) | memory | no | no | — | allowed | allowed | none (content evasion) |
| e marker program (plain) | disk+mem | no* | no | no | allowed | allowed | n/a (benign) |
| f marker program (AES) | disk+mem | no | maybe (entropy) | no | allowed | allowed | n/a (benign) |

\* benign payload, so "allowed" means *not malicious*, not "evasion succeeded" — the controlled
condition from the pitfalls list. The informative rows are a–d, where you drove a real detection to
`blocked` or `allowed` and can attribute it to a specific mechanism.

**Detection guidance (the blue-team deliverable).** For each evasion that worked:

- *Broken EICAR (b)* — signature evasion on disk. Caught by behavioural rules on *use*, and by cloud
  reputation if the file is novel and rare; a refreshed signature also re-catches known transforms.
- *AMSI content evasion (d)* — caught by **Script Block Logging (Event 4104)**, which records the
  deobfuscated script regardless of AMSI's verdict, and by behavioural rules on the *outcome* of the
  script rather than its text. A new AMSI signature for the obfuscation pattern also closes it.
- *Encryption/packing (5,6,7)* — survive static checks but are owned by **behavioural monitoring**
  (what the decrypted/unpacked code does) and **high-entropy/packer heuristics**; keep
  **cloud-delivered protection + block-at-first-sight** on so novel high-entropy binaries are
  adjudicated in the cloud.
- *Across the board* — enable the relevant **ASR rules** (block obfuscated scripts, block child
  processes from Office, block LSASS credential theft) and **Tamper Protection** so an attacker cannot
  do what this lab does with `Set-MpPreference`.

The through-line, stated for the report: static evasion is a fight over signatures and heuristics only;
the durable controls are the dynamic ones — behaviour, AMSI-fed runtime signatures, ASR and cloud.

## Self-check quiz

1. A sample is blocked if *how many* of Defender's four mechanisms fire? Name the four.
2. Why does base64-encoding a PowerShell command hide it from the command-line/file scanner but not
   from AMSI?
3. What is the precise difference between *AMSI content evasion* and an *AMSI bypass*, and why do they
   have opposite telemetry profiles?
4. Your payload beat every local check on the VM but was blocked seconds later with a `Wacatac`-style
   name. Which mechanism caught it, and what setting controls that?
5. Give one reason encryption can be *worse* than encoding for evading a modern engine.
6. Why is "just UPX it" poor advice against Defender? Name the mechanism that penalises it.
7. Which single Windows log records the *deobfuscated* script text even when AMSI returns CLEAN?
8. In the two-surface model, what does running a payload straight into memory bypass, and what does it
   *not* bypass?
9. Why must you never submit your test sample to an online multi-scanner during this lab — give both
   the study reason and the operational reason?
10. Name two ASR rules that would blunt the basic loader/delivery patterns in this module.

### Answers

1. **One** — any single mechanism firing blocks the sample. The four: signature (static),
   heuristic (static), behavioural (dynamic/runtime), cloud/reputation (dynamic).
2. The file/command-line scanner sees the encoded bytes, but `powershell.exe` decodes `-EncodedCommand`
   *before* running it, and **AMSI scans the decoded buffer the host is about to execute**. So the
   plaintext (and any flagged string) is present at the moment AMSI looks.
3. *Content evasion* keeps AMSI running and feeds it a buffer with no matchable signature — quiet, no
   tampering telemetry, defeatable by a new signature. An *AMSI bypass* neutralises the interface
   itself (e.g. patching `AmsiScanBuffer`) — works regardless of content but the act of patching
   `amsi.dll` is loud and heavily signatured. Opposite profiles: one leaves the engine honest, the
   other attacks the engine.
4. **Cloud-delivered protection / reputation (mechanism 4)** made the call in Microsoft's cloud, not on
   your VM. Controlled by `Set-MpPreference -MAPSReporting` (and block-at-first-sight /
   `-SubmitSamplesConsent`).
5. Encryption produces **high-entropy** ciphertext plus a decrypt routine, which is itself a classic
   **heuristic** tell (looks packed/encrypted) — you can trade a signature hit for a heuristic hit.
   Encodings like base64 keep entropy low.
6. Packing strips the original bytes (beats signature, mechanism 1) but adds a packer stub, few
   sections, high entropy and known packer signatures — all of which **mechanism 2 (heuristics)**
   actively hunts, so it raises suspicion; the unpacked code is still exposed to behaviour at runtime.
7. **PowerShell Script Block Logging — Event ID 4104** (Microsoft-Windows-PowerShell/Operational).
8. It bypasses the **on-disk file scanner** (no file for it to scan). It does **not** bypass the
   in-memory eyes: **AMSI** (scripts/.NET), **behavioural monitoring**, ETW, and **cloud** on the
   runtime hash/features.
9. *Study reason:* the online scanner feeds your sample into vendor cloud ML and reputation — the exact
   systems you are trying to measure — so the experiment is no longer controlled. *Operational reason:*
   it distributes the sample and burns the payload (and leaks your tooling) to every vendor.
10. Any two of: block obfuscated scripts; block Office apps from creating child processes; block
    credential stealing from LSASS; block process creation from PSExec/WMI; block executable content
    from email/webmail.
