# Introduction to Antivirus Evasion

Course: PEN-300, Module 05 · Level 300 · Builds on Module 01 (OS and programming theory), Module 04
(process injection and migration), and assumes you can already read and write C#, PowerShell and a
little Win32.

Antivirus evasion is usually taught backwards: a list of tricks ("concat your strings", "base64 your
payload", "pack it") with no model of *what you are hiding from*. At the 300 level that is useless,
because the moment a trick stops working you have no idea why. So this module is built the other way
round. First we take apart the AV engine — the four detection mechanisms, the two scan surfaces
(on-disk and in-memory), and the Antimalware Scan Interface (AMSI) that bridges them — and only then
do we derive evasion as the logical consequence of a gap in one mechanism. Every technique here is
paired with the exact detection it defeats and the detection it does *not*, so you can reason about a
real engine instead of cargo-culting a cheat sheet.

This is also the defensive half of the story. For each evasion you will see how a defender catches
it, which is the lens PEN-300 wants you to carry into a real engagement: a finding is only useful if
it tells the blue team which control to turn on. The module ends with that detection-and-mitigation
section in full.

**Everything in this module runs against Microsoft Defender Antivirus on a Windows virtual machine
that you own, using benign test payloads you write yourself.** We never distribute real malware,
never touch a third-party or cloud scanner, and never upload a sample anywhere (no VirusTotal — see
"Common pitfalls" for why that matters operationally, not just legally).

## Learning objectives

By the end of this module you should be able to:

1. Describe the four detection mechanisms an AV engine uses — signature, heuristic, behavioural, and
   cloud/reputation — and state, for any given sample, which mechanism is most likely to catch it and
   at what moment (write, read, scan, execute).
2. Distinguish **on-disk** scanning from **in-memory** scanning, explain why running a payload
   straight into memory bypasses the file scanner, and explain what AMSI does to close that gap for
   scripting and .NET.
3. Defeat a **static signature** on disk by encoding, encrypting or obfuscating the bytes the
   scanner matches, and prove the defeat is specific to the signature by showing the reconstructed
   payload is still detected.
4. Defeat an **in-memory script signature** by obfuscating the content AMSI inspects (string
   splitting, encoding, reflection), and explain why this is a signature evasion and not an AMSI
   *bypass*.
5. Compare encoding versus encryption versus packing as anti-static techniques, reason about the
   entropy and heuristic cost of each, and predict which still falls to behavioural or cloud
   detection.
6. For every technique above, name the specific defender control that catches it — AMSI,
   behavioural/AMSI runtime, Attack Surface Reduction (ASR) rules, cloud-delivered protection — and
   write it up as actionable detection guidance.

## Background

### An AV engine is four mechanisms, not one

"Antivirus" is a marketing word for a stack of independent detectors. Microsoft Defender Antivirus —
the engine we test against — runs all four of the following, and a sample is blocked if *any* of them
fires. You evade by finding the one gap none of them covers for your specific payload.

```
          ┌──────────────────────────────────────────────────────────────┐
          │                    DEFENDER DETECTION STACK                     │
          │                                                                 │
  bytes ─►│  1. SIGNATURE      exact/fuzzy byte & string patterns           │  "I have seen
          │     (static)        from the .vdm definition files              │   this exact
          │                                                                 │   thing before"
          │  2. HEURISTIC      static structural rules: suspicious imports,  │  "this looks
          │     (static)        high entropy, packer stubs, PE anomalies,    │   like the
          │                     API-name constants, emulated execution       │   kind of
          │                                                                 │   thing that..."
          │  3. BEHAVIOURAL    runtime monitoring: API call sequences,      │  "...is doing
          │     (dynamic)       injection, LSASS access, child processes     │   the thing
          │                     — fed partly by AMSI & ETW                   │   right now"
          │                                                                 │
          │  4. CLOUD /        hash & feature lookup against Microsoft's     │  "the world
          │     REPUTATION      cloud; metadata, prevalence, ML verdict;     │   has/​hasn't
          │     (dynamic)       can request & detonate the sample            │   seen this"
          └──────────────────────────────────────────────────────────────┘
```

| # | Mechanism | When it runs | What beats it | What it still catches |
|---|-----------|--------------|---------------|-----------------------|
| 1 | Signature | On every file write/read and on scan | Change the matched bytes (encode/encrypt/obfuscate) | Anything with a known, unchanged pattern |
| 2 | Heuristic | Static, pre-execution (incl. a lightweight emulator) | Look un-suspicious: low entropy, benign imports, no packer stub | Structural tells: packers, weird PE, API-name strings |
| 3 | Behavioural | At and after execution | Do less, or do it the way a benign program would | *What the code does*, regardless of how the bytes look |
| 4 | Cloud/reputation | Within seconds of a first-seen file, when connected | Stay off the wire; be low-signal; don't be novel-and-rare | Novel samples, rare hashes, suspicious metadata |

The single most important consequence of this table: **evasion is per-mechanism.** Base64-encoding a
payload changes the bytes, so it defeats mechanism 1 and maybe 2 — and does *nothing* to mechanisms 3
and 4, because the decoded payload still behaves identically and still has the same runtime hash once
it hits memory. A learner who "encrypts everything" and still gets caught is being caught by a
mechanism encryption was never going to touch. Keep the four-box picture in your head for every
technique below.

### On-disk versus in-memory: the two scan surfaces

There are two moments Defender gets to look at your code, and they are inspected by different parts of
the engine.

```
   ON DISK                                      IN MEMORY
   ───────                                      ─────────
   file written to NTFS                         bytes already decoded in a process's
        │                                       address space (never touched disk)
        ▼                                             │
   minifilter driver (WdFilter) intercepts            │  the file scanner NEVER sees this
   the I/O ──► real-time signature + heuristic         ▼
        │     scan of the file's bytes             AMSI (scripts/.NET) + behavioural
        ▼                                          monitoring + ETW are the only eyes here
   verdict: allow / quarantine / block
```

The file scanner (driven by the `WdFilter` minifilter) sees bytes the instant they are written to or
read from disk. That is why dropping a known-bad `.exe` is caught before it ever runs. But a huge
class of tradecraft never writes the final payload to disk at all: reflective loading, `VirtualAlloc`
+ copy + `CreateThread`, .NET `Assembly.Load(byte[])`, PowerShell `Invoke-Expression` of a decoded
string. The malicious bytes exist only in RAM, so the *file* scanner has nothing to scan.

This gap is exactly why Microsoft built AMSI.

### AMSI: closing the in-memory gap for scripts and .NET

The **Antimalware Scan Interface** (`amsi.dll`) is a thin API that lets a scriptable or managed host
hand its *about-to-run* content to the registered AV for a verdict, *after* the host has deobfuscated
it but *before* it executes. It is the bridge from the in-memory world back to the signature engine.

```
   PowerShell / WScript / .NET / Office VBA / etc.  (an "AMSI provider/host")
        │  caller deobfuscates:  $x = base64decode(...)  ->  real script text
        ▼
   AmsiScanBuffer(context, buffer=<the REAL, decoded script>, ...)
        │                                              ┌──────────────────────┐
        ├──────────────────────────────────────────► │  Defender (the AMSI    │
        │                                              │  provider) scans the   │
        ▼                                              │  decoded buffer         │
   AMSI_RESULT_CLEAN      → host runs it               └──────────┬─────────────┘
   AMSI_RESULT_DETECTED   → host refuses, logs Event 1116          │  signature match
                                                                   ▼
                                                        "This script contains
                                                         malicious content..."
```

The critical property: **AMSI sees the content the host actually runs, not the obfuscated form on
disk.** So base64-encoding a PowerShell command to hide it from the file scanner does nothing against
AMSI — the host decodes it and the decoded text is what gets scanned. AMSI is instrumented into
PowerShell (v5+), the Windows Script Host (`wscript`/`cscript`), the .NET CLR (`Assembly.Load` of
in-memory assemblies on recent runtimes), JavaScript/VBScript, Office VBA macros, and more.

There are two independent ways to deal with AMSI, and PEN-300 is careful to separate them because they
have completely different detection profiles:

- **Content evasion (this module).** Keep AMSI running, but shape the buffer it scans so no signature
  matches — split the flagged strings, encode them, build them by reflection. You are defeating
  *mechanism 1 as seen through AMSI*. This is quiet: AMSI returns `CLEAN` and logs nothing.
- **AMSI bypass/tampering (Module 06).** Neutralise the interface itself — patch `AmsiScanBuffer` in
  your process to always return clean, corrupt the context, force an init error. This defeats the
  *whole* interface regardless of content, but the act of patching `amsi.dll` is itself a loud,
  heavily-signatured behaviour. We name it here and leave the technique to the advanced module.

### Cloud-delivered protection and reputation

When connected and enabled (MAPS / "cloud-delivered protection"), Defender does far more than local
scanning: on first sight of a file it sends metadata, and if the local verdict is uncertain it can
request the sample itself and run it through cloud ML and detonation. This is why a never-before-seen
loader that beats every *local* check can still be blocked seconds later with a verdict family like
`Trojan:Win32/Wacatac` or a `Behavior:` / `Trojan:Script/*` name — the cloud, not your VM, made the
call. Two consequences for the lab: (1) you must be able to toggle cloud protection to see which layer
caught you, and (2) uploading your sample anywhere (VirusTotal included) hands it straight to the
reputation systems you are trying to study. We never do that.

## Technique walkthroughs

Each technique states **what** it does, **why it works** (which mechanism it defeats), the commands,
and — the 300-level part — **what it does not defeat.** The lab is where you measure each claim
against the real engine.

### 1. Baseline — make the engine fire on purpose

You cannot measure evasion without a known-positive to evade. We use two industry-standard, fully
**benign** test artefacts that AV vendors ship detections for precisely so people can test safely:

- **EICAR** — a 68-byte printable ASCII string that every AV flags as `Virus:DOS/EICAR_Test_File` (or
  similar). It is not a virus and does nothing; it exists to test the *on-disk signature* path.
- **The AMSI test sample** — Microsoft's documented benign string
  (`AMSI Test Sample: 7e72c3ce-861b-4339-8740-0ac1484c1386`) that Defender flags when it passes
  through AMSI. It exists to test the *in-memory/AMSI* path.

Because these are live signatures, the lab ships *generators* that assemble the strings from
fragments at runtime (`lab/scripts/New-EicarFile.ps1`, `lab/payloads/Invoke-AmsiTest.ps1`) so the
repository itself contains no matchable signature. Writing the full EICAR string to a file gets it
quarantined within milliseconds; passing the AMSI sample to `Invoke-Expression` gets it blocked in
memory. That is your two-surface baseline.

Expected (names/versions vary with the installed definitions):

```
# on disk
Set-Content eicar.txt $eicar   ->  file vanishes; Get-MpThreat shows Virus:DOS/EICAR_Test_File
# in memory
Invoke-Expression $amsiSample  ->  "This script contains malicious content and has been blocked
                                    by your antivirus software."  + Event ID 1116
```

### 2. Defeating an on-disk signature by transformation

**What.** Change the bytes the signature matches while keeping the payload recoverable at runtime.

**Why it works.** Mechanism 1 matches a literal pattern. The EICAR signature keys on that exact
68-byte string. If the bytes on disk are a base64 blob, an XOR'd buffer, or the string split across
concatenated pieces, the pattern is not present and the file scanner passes it.

```powershell
# split/concatenation: the literal never appears contiguously in the file
$p1 = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR'
$p2 = '-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
Set-Content payload.txt ($p1 + '|' + $p2)   # scanner: nothing to match -> file survives
```

**What it does NOT defeat.** The instant you *reconstruct* the real string and write it out, the file
scanner matches again — proving your evasion was signature-specific, not magic. And if the recovered
bytes were real shellcode, running them would still face behavioural + AMSI. Encoding is an
anti-mechanism-1 move only.

### 3. Defeating an in-memory script signature (AMSI content evasion)

**What.** Run content that AMSI would flag, but shaped so the decoded buffer carries no matched
string.

**Why it works.** AMSI scans the buffer the host is about to execute. If the flagged token
(`AmsiUtils`, the AMSI test sample, a known cmdlet pattern) is never present as a contiguous string in
that buffer — because you build it at runtime from characters, a reversed string, a format
expression, or reflection — there is nothing for mechanism 1 to match *through* AMSI.

```powershell
# the flagged sample never exists as one literal; it is assembled char-by-char at runtime
$s = -join ([char[]](0x41,0x4d,0x53,0x49) )           # "AMSI" built from code points
$sample = "$s Test Sample: " + '7e72c3ce-861b-4339-8740-0ac1484c1386'
Write-Output $sample   # AMSI scans the assembled buffer; if your build hides the token, CLEAN
```

**Why this is NOT an "AMSI bypass."** AMSI is still running and still scanning every buffer; you
simply gave it a buffer with no signature in it. You have not touched `amsi.dll`. That distinction
matters for detection: content evasion produces no "AMSI tampering" telemetry, whereas a real bypass
(Module 06) does. It also means a *new* signature for your obfuscation pattern would catch you again —
you are in a signature arms race, not above it.

### 4. Encoding versus encryption

Both hide static content; they differ in key management and in what they cost you with the heuristic
and entropy detectors.

| | Encoding (base64, XOR-with-fixed-key, hex) | Encryption (AES/RC4 with a real key) |
|---|---|---|
| Reversible without a secret? | Yes — anyone, including the emulator, can decode | No — needs the key at runtime |
| Beats static signature? | Yes | Yes |
| Beats the heuristic emulator? | Often **no** — Defender can base64-decode and XOR-brute common keys, then re-scan | More likely yes — it will not guess an AES key |
| Entropy cost | base64 lowers entropy (safe); XOR keeps it | Ciphertext is high-entropy → itself a heuristic flag |
| Weak point | trivial key | the key and the decryption routine are *in your binary* |

**Why it works.** Encryption denies the static engine the plaintext because the key is not present in
a form it will try. **What it does not defeat:** the payload must be decrypted in memory to run, so
behavioural monitoring, AMSI (for scripts/.NET), and cloud still see the real thing at runtime. Worse,
a high-entropy encrypted blob plus a decrypt loop is a classic *heuristic* tell — you can trade a
signature hit for a heuristic hit. The lab has you measure the entropy of each form with
`lab/scripts/Get-Entropy.ps1` so this stops being abstract.

### 5. Basic obfuscation

Obfuscation targets signatures and the *human/analyst* readability that signatures encode: rename
symbols, break up strings, reorder independent statements, insert junk, resolve API names at runtime
instead of as string constants. For a benign C# calc-launcher (`lab/payloads/CalcLauncher.cs`) the
point is not that Defender flags `calc.exe` — it does not — but to practise the mechanics and *measure
that the on-disk hash and any string-based signature change* while behaviour is identical. The honest
lesson: obfuscation moves you around mechanism 1 and 2 and leaves mechanism 3 untouched.

### 6. Packing

**What.** A packer (e.g. UPX) compresses/encrypts the original executable and prepends a small stub
that unpacks it into memory at launch.

**Why it works.** The original code's bytes are no longer present on disk, so signatures and
import-table heuristics keyed to the original miss. **What it does not defeat — and this is the
300-level point:** packing is *itself* one of the loudest heuristic signals there is. The stub, the
tiny number of sections, the high entropy of the packed body, and well-known packer signatures (UPX's
own strings) are all things mechanism 2 looks for. You often trade a specific signature for a generic
`packed/suspicious` heuristic *and* a behavioural view of the unpacked code at runtime. Packing alone
makes a payload *more* suspicious to a modern engine, not less; it is included here so you understand
why "just UPX it" is 2005 advice.

```
# observe the structural change, then the heuristic cost
upx -9 CalcLauncher.exe            # entropy up, sections down, hash changed
Get-FileHash / Get-Entropy.ps1     # measure before/after
```

### 7. Putting it together — staging an encrypted payload off disk

The capstone combines the surface and the mechanisms without ever handling real malware. You take the
benign `CalcLauncher`, encrypt its **marker string** (the stand-in "payload") with AES, store only the
ciphertext on disk, and have the program decrypt it into memory and print it at runtime. The *plaintext
marker never touches disk* — only the ciphertext and the decrypt routine do. Conceptually this is the
shape every basic stager shares, and it lets you reason about the surfaces honestly:

```
   on disk:   [ obfuscated program ] + [ AES blob ]   <- file scanner sees no plaintext marker
   at run:    decrypt in memory -> use in memory        <- plaintext exists only in RAM
   but:       AMSI (for .NET/scripts) + behavioural monitor + cloud  <- STILL see the runtime reality
```

Because the payload here is a benign string and the program only launches calc, there is nothing for
Defender to block — which is the controlled condition you want. The *measurable* deliverable is the
build-then-detect matrix: for each build (plaintext marker / base64 / AES-in-memory, and your EICAR and
AMSI baselines from Exercises 1–4), record which mechanism fired and with cloud protection OFF versus
ON. That matrix is exactly what a real report hands the blue team: it says which control owns which
evasion.

## Tools reference

All of these are built into Windows / the .NET SDK or are standard, freely-licensed utilities. Pin
the versions you test with (record them in Exercise 1).

| Tool | Purpose | One-line example |
|------|---------|------------------|
| `Get-MpComputerStatus` | Read Defender engine/platform/signature versions and feature state | `Get-MpComputerStatus | Select AMEngineVersion,AMProductVersion,AntivirusSignatureVersion` |
| `Set-MpPreference` | Toggle Defender features for testing (real-time, cloud, sample submission) | `Set-MpPreference -DisableRealtimeMonitoring $true` |
| `Get-MpThreat` / `Get-MpThreatDetection` | List what Defender detected and when | `Get-MpThreat | Select ThreatName,@{n='t';e={$_.InitialDetectionTime}}` |
| `Add-MpPreference -ExclusionPath` | Carve a safe working folder so builds are not scanned mid-write | `Add-MpPreference -ExclusionPath C:\lab` |
| `MpCmdRun.exe -Scan` | Trigger an on-demand scan of a path | `& "$env:ProgramFiles\Windows Defender\MpCmdRun.exe" -Scan -ScanType 3 -File C:\lab\x` |
| `csc.exe` (.NET SDK / Framework) | Compile the C# payloads | `csc /out:Calc.exe CalcLauncher.cs` |
| `powershell.exe` v5.1 | AMSI-instrumented host for the in-memory exercises | `powershell -ep bypass -f Invoke-AmsiTest.ps1` |
| `Get-FileHash` | Prove the on-disk bytes changed after a transform | `Get-FileHash .\x.exe -Algorithm SHA256` |
| UPX | Packing exercise (download the official release to the VM) | `upx -9 Calc.exe` |
| Event Viewer / `Get-WinEvent` | Read AMSI (1116) and Defender operational events | `Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 20` |

## Common pitfalls

- **Testing with real-time protection accidentally off.** If your working folder is excluded or
  real-time is disabled, *nothing* is being tested. Exercise 1 makes you verify features are ON before
  claiming an evasion; re-check after every reboot.
- **Confusing "not detected" with "evaded."** A benign calc-launcher is "not detected" because it is
  benign, not because your obfuscation worked. Always baseline against a known-positive (EICAR/AMSI
  sample) so a `CLEAN` result means something.
- **Forgetting cloud protection moved the goalposts.** You beat every local check, then got blocked
  anyway — because cloud was on. Record the cloud state with every single result or your matrix is
  meaningless.
- **Uploading samples to multi-scanner sites.** Submitting to VirusTotal (or any online scanner) feeds
  your sample straight into vendor reputation and cloud ML — the exact systems you are trying to
  measure. Operationally it burns the payload for everyone; for study it invalidates the experiment.
  Keep everything on your VM.
- **Treating content evasion as an AMSI bypass.** If you did not patch/neutralise `amsi.dll`, AMSI is
  still live and a definition update can re-flag your obfuscation tomorrow. Know which one you did.
- **Entropy blindness.** "I encrypted it so it's stealthier" — then the high-entropy blob + decrypt
  stub trips the heuristic you forgot about. Measure entropy; it is a detector input.
- **Not snapshotting.** You will quarantine files, change Defender settings, and occasionally wedge
  the VM. Snapshot before you start and after setup.

## Detection and mitigation

For every technique above, here is how the blue team catches it — written the way you would hand it to
them in a report.

- **AMSI (script & .NET content).** Keep AMSI enabled and *log its verdicts*. Content evasion
  (Techniques 3–4) wins the signature race but is defeated by better signatures and by behavioural
  rules on the *outcome* (e.g. PowerShell spawning network/injection activity). Monitor AMSI Event ID
  1116/1117 and PowerShell Script Block Logging (Event 4104), which records the **deobfuscated** script
  block — the single highest-value log against obfuscation, because it captures what AMSI saw, not what
  was on disk.
- **Behavioural monitoring (mechanism 3).** This is the control that survives all of encoding,
  encryption and packing, because it watches *what the code does* — `VirtualAlloc`/`WriteProcessMemory`
  into another process, `CreateRemoteThread`, LSASS handle requests, unusual parent/child process
  trees. Encourage defenders to alert on behaviour, not bytes; it is the evasion-resistant layer.
- **Attack Surface Reduction (ASR) rules.** Freely available in Defender and devastating against the
  basic loader patterns in this module. Key rules: *block Office apps from creating child processes*,
  *block credential stealing from LSASS*, *block process creations from PSExec/WMI commands*, *block
  execution of potentially obfuscated scripts*, and *block executable content from email/webmail*.
  Enable in audit mode first, then block. These catch the *delivery and execution shape* regardless of
  how well the bytes are hidden.
- **Cloud-delivered protection + automatic sample submission (mechanism 4).** The layer that caught the
  loader in Exercise 7 when local checks passed. For defenders: keep MAPS/cloud protection on at "high"
  or higher and keep block-at-first-sight enabled, so novel, rare, high-entropy samples are held and
  adjudicated in the cloud rather than trusted locally.
- **Entropy & packer heuristics (mechanism 2).** Alert on high-entropy sections, UPX/known-packer
  signatures, tiny section counts and import tables stripped to `LoadLibrary`/`GetProcAddress`. Packing
  raises, not lowers, this signal.
- **Tamper protection & hardening.** Enable Defender **Tamper Protection** so an attacker cannot do
  what *you* do in the lab (disable real-time/cloud via `Set-MpPreference`). Constrain PowerShell with
  Constrained Language Mode and application control (WDAC/AppLocker — Module 07) so unsigned loaders do
  not run in the first place.

The recurring theme: static evasion (encode/encrypt/pack/obfuscate) is a fight over mechanisms 1 and 2
only. The durable defences are the dynamic ones — behavioural monitoring, AMSI-fed runtime signatures,
ASR, and cloud reputation — because they judge the payload by what it *does* and how *rare* it is, not
by how its bytes happen to look on disk.

## Key takeaways

- An AV engine is four independent detectors (signature, heuristic, behavioural, cloud). A sample is
  blocked if any one fires, so **evasion is per-mechanism** — know which one you are fighting.
- There are two scan surfaces. The file scanner owns **on-disk**; AMSI + behavioural + ETW own
  **in-memory**. Running straight into memory bypasses the file scanner but not the in-memory eyes.
- **AMSI** scans the *decoded* content a host is about to run, so encoding to hide from the file
  scanner does nothing against it. Content evasion (shape the buffer) is not an AMSI bypass (neutralise
  the interface) — they have opposite detection profiles.
- Encoding beats static signatures cheaply but is often reversed by the emulator; encryption is
  stronger but adds a high-entropy heuristic cost and leaves the key in your binary.
- Packing defeats original-byte signatures and simultaneously *raises* heuristic suspicion — it is
  not a stealth win on a modern engine.
- No static technique touches behaviour or reputation. The defender's durable controls are the dynamic
  ones; your report should point them there.

## Further reading

- Microsoft, *Antimalware Scan Interface (AMSI)* — API reference and provider model:
  https://learn.microsoft.com/windows/win32/amsi/antimalware-scan-interface-portal
- Microsoft, *Attack Surface Reduction (ASR) rules reference*:
  https://learn.microsoft.com/microsoft-365/security/defender-endpoint/attack-surface-reduction-rules-reference
- Microsoft, *Cloud-delivered protection and block at first sight*:
  https://learn.microsoft.com/microsoft-365/security/defender-endpoint/cloud-protection-microsoft-defender-antivirus
- Microsoft, *Use PowerShell cmdlets to manage Microsoft Defender Antivirus* (`Set-MpPreference`,
  `Get-MpComputerStatus`, `Get-MpThreat`):
  https://learn.microsoft.com/microsoft-365/security/defender-endpoint/use-powershell-cmdlets-microsoft-defender-antivirus
- Microsoft, *About PowerShell Script Block Logging*:
  https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_logging_windows
- EICAR, *The Anti-Malware Testfile* (what it is and why it is safe):
  https://www.eicar.org/download-anti-malware-testfile/
- MITRE ATT&CK: T1027 *Obfuscated Files or Information* (incl. T1027.002 Software Packing, T1027.013
  Encrypted/Encoded File), T1140 *Deobfuscate/Decode Files or Information*, T1562.001 *Impair Defenses:
  Disable or Modify Tools*, T1055 *Process Injection*. https://attack.mitre.org/
