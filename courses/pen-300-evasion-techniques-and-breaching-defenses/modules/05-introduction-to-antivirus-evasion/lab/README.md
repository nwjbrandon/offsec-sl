# Lab: Introduction to Antivirus Evasion

Course: PEN-300, Module 05

## Goal

Build a mental and measured model of how Microsoft Defender Antivirus decides to block something, then
derive basic evasion from the gaps. You will make the engine fire on purpose against two **benign**
industry-standard test artefacts (EICAR on disk, the AMSI test sample in memory), defeat each
detection with a transformation, compare encoding/encryption/packing by measuring entropy and hashes,
and finish by filling in a **build-then-detect matrix** that says which Defender mechanism owns which
evasion — with cloud protection OFF and ON.

Everything runs on **one Windows VM that you own**, against the built-in Defender, using payloads you
write (or that this lab ships as small generators). Nothing is uploaded anywhere. No third-party or
online scanner is ever used — that would feed your sample to the very reputation systems you are
studying, and is explicitly out of scope.

## Requirements

- A **Windows 10 22H2** or **Windows 11 23H2/24H2** VM that you own, in a hypervisor that supports
  snapshots (VirtualBox, VMware, Hyper-V). 2 vCPU / 4 GB RAM / 40 GB disk is plenty.
- **Microsoft Defender Antivirus** (built in) as the only AV. Record its versions in Exercise 1 —
  signatures update daily, so your detection *names* and exact behaviour may differ from the answers,
  which is expected and noted throughout.
- The **.NET Framework `csc.exe`** (present on Windows) or the .NET SDK, to compile the C# payload.
- **PowerShell 5.1** (built in) as the AMSI-instrumented host.
- **UPX** (official release) copied into the VM for the packing exercise.
- Internet connectivity **toggleable** in the VM, so you can test cloud-delivered protection ON and
  OFF. You control cloud behaviour with `Set-MpPreference -MAPSReporting`, not only the network.
- Administrator PowerShell for the Defender cmdlets.

**Snapshot the VM before you start and again right after setup.** You will quarantine files and change
Defender settings; a snapshot is your reliable reset.

## Lab files

```
lab/
├── README.md                     (this file)
├── payloads/
│   ├── CalcLauncher.cs           benign C#: prints a marker, launches calc.exe (your test subject)
│   └── Invoke-AmsiTest.ps1       exercises the AMSI/in-memory surface (benign AMSI test sample)
└── scripts/
    ├── Get-DefenderStatus.ps1    record engine/platform/signature versions + feature state
    ├── New-EicarFile.ps1         write the EICAR test string (real, or deliberately broken)
    ├── Get-Entropy.ps1           Shannon entropy (bits/byte) + SHA-256 of any file
    ├── Convert-Payload.ps1       show benign text as base64 / XOR / AES + entropy of each form
    └── Reset-DefenderLab.ps1     teardown: re-enable all protections, clear quarantine
```

All scripts are benign and read-only except where they write a clearly-labelled test file or change a
Defender preference. The EICAR and AMSI strings are split into fragments inside the scripts so the repo
itself carries no matchable signature.

### Architecture

```
            ┌──────────────────────────────────────────────────────────────┐
            │  Your Windows VM (you own it)                                   │
            │                                                                 │
            │   you (admin PowerShell)                                         │
            │        │  write test file / run script / compile / toggle AV     │
            │        ▼                                                         │
            │   ┌───────────────┐   on-disk scan   ┌──────────────────────┐    │
            │   │  NTFS (C:\lab) │◄────────────────►│  Microsoft Defender   │    │
            │   └───────────────┘                   │  Antivirus            │    │
            │   ┌───────────────┐   in-mem via AMSI │  (signature/heuristic/ │    │
            │   │ powershell.exe │◄────────────────►│   behaviour/cloud)     │    │
            │   │  (AMSI host)   │                   └──────────┬────────────┘    │
            │   └───────────────┘                              │ cloud (toggle)   │
            │                                                   ▼                 │
            └──────────────────────────────────────────────  internet (optional) ┘
```

## Setup

In an **elevated** PowerShell on the VM:

```powershell
# 1. working folder
New-Item -ItemType Directory C:\lab -Force | Out-Null
# copy the lab/ folder's payloads and scripts into C:\lab (via shared folder or paste)

# 2. baseline: record versions and confirm protection is really ON
cd C:\lab
.\Get-DefenderStatus.ps1        # paste this into your notes; RealTimeProtection must be True
```

If `RealTimeProtection` is `False`, re-enable it (`Set-MpPreference -DisableRealtimeMonitoring $false`)
before doing anything else — you cannot measure evasion against a disabled engine.

> A note on exclusions: you may `Add-MpPreference -ExclusionPath C:\lab` only for the *build* steps
> where Defender quarantines a file mid-compile and you need the artefact to measure. The detection
> exercises (1–4) must run with **no** exclusion on the path under test, or the result is meaningless.
> `Reset-DefenderLab.ps1` removes the exclusion at teardown.

## Exercises

Work in order; each builds on the last and Exercise 8 chains them into the deliverable matrix. Record,
for every result: the Defender versions from Exercise 1, whether real-time and cloud were ON, the
detection name (if any) from `Get-MpThreat`, and the moment it fired (write / scan / run).

### Exercise 1 — Baseline the engine and the two scan surfaces

Confirm you can make Defender fire on both surfaces with benign artefacts.

1. Run `Get-DefenderStatus.ps1` and save the output.
2. On disk: `\.New-EicarFile.ps1 -Path C:\lab\eicar.com` (no exclusion on `C:\lab`).
3. In memory: `powershell -ep bypass -f C:\lab\Invoke-AmsiTest.ps1` (default, non-evasive).

**Success condition:** the EICAR file is quarantined (it disappears; `Get-MpThreat` lists an
EICAR-family detection) **and** the AMSI run is blocked with the "contains malicious content" message
and an Event ID 1116 in `Microsoft-Windows-Windows Defender/Operational`. You now have a known-positive
on each surface. Write down both detection names.

### Exercise 2 — Defeat the on-disk signature by transformation

1. Write the deliberately broken form: `.\New-EicarFile.ps1 -Path C:\lab\split.txt -Split`.
2. Confirm it survives: the file still exists and an on-demand scan does not flag it
   (`MpCmdRun.exe -Scan -ScanType 3 -File C:\lab\split.txt`).
3. Now prove the evasion was signature-specific: reconstruct the real string into a new file and watch
   it get quarantined again.

**Success condition:** `split.txt` survives a scan, and a file containing the *reconstructed* string is
quarantined. State in one sentence which detection mechanism you defeated and which you did not touch.

### Exercise 3 — Observe why encoding alone does not beat AMSI

1. Base64-encode a command and run it via PowerShell's `-EncodedCommand`, where the command, once
   decoded by the host, contains the contiguous AMSI test sample.
2. Observe the result.

**Success condition:** AMSI still **blocks** it, and you can explain why in terms of *what buffer AMSI
scans* — the host decodes your base64 before AMSI sees it, so the flagged string is present at scan
time. Capture the 1116 event as evidence.

### Exercise 4 — Defeat the in-memory signature by content evasion

1. Run `powershell -ep bypass -f C:\lab\Invoke-AmsiTest.ps1 -Evade`.
2. Compare with Exercise 1's non-evasive run.

**Success condition:** the evasive build returns **CLEAN** (the sample prints; no 1116 event) while the
non-evasive build was blocked. In your notes, state precisely why this is a *signature/content* evasion
and **not** an AMSI bypass (you never touched `amsi.dll`), and what a defender could do to catch it
anyway (a new signature for your pattern; Script Block Logging Event 4104 still records the decoded
text).

### Exercise 5 — Encoding vs encryption, measured

1. Compile the benign payload: `csc /out:C:\lab\CalcLauncher.exe C:\lab\CalcLauncher.cs`
   (exclude `C:\lab` only if the compile output is disturbed; remove the exclusion after).
2. Run it once to confirm it is benign (prints the marker, opens calc).
3. Run `.\Convert-Payload.ps1 -Text "PEN300-LAB-BENIGN-MARKER"` and record the entropy of the
   plaintext, base64, XOR and AES forms.

**Success condition:** a small table of the four forms with their entropy values, plus a one-paragraph
explanation of which form a static engine can trivially reverse (and why the emulator matters), and
why the AES form's high entropy is itself a heuristic liability rather than a pure win.

### Exercise 6 — Packing and its heuristic cost

1. Measure the compiled payload: `.\Get-Entropy.ps1 -Path C:\lab\CalcLauncher.exe` (note entropy + hash).
2. Pack it: `upx -9 C:\lab\CalcLauncher.exe`.
3. Measure again.

**Success condition:** a before/after comparison showing the SHA-256 changed and entropy rose, and a
short argument for why packing defeats *original-byte* signatures while simultaneously *raising*
heuristic suspicion (packer stub, section count, high entropy). State which mechanism each effect maps
to (1 vs 2).

### Exercise 7 — Stage an encrypted payload off disk (benign)

Demonstrate the on-disk/in-memory split with the benign marker as the stand-in payload.

1. Using the AES output from `Convert-Payload.ps1`, store **only the ciphertext** of the marker in a
   file, and write a short C# or PowerShell program that reads the ciphertext, decrypts it in memory
   with the known key, and prints it — the plaintext marker never written to disk.
2. Confirm the program runs and that the plaintext string does not appear anywhere on disk (search the
   file and the binary for the marker).

**Success condition:** the plaintext marker is absent from every on-disk artefact yet present at
runtime in the program's output. Explain, in terms of the two scan surfaces, why the file scanner sees
no plaintext but AMSI/behavioural/cloud would still see runtime reality if this were a real payload.

### Exercise 8 — Build-then-detect matrix (capstone)

Pull it together into the deliverable a report would contain. For each build below, run it twice —
cloud protection OFF (`Set-MpPreference -MAPSReporting Disabled`) and ON
(`-MAPSReporting Advanced`) — and fill the matrix.

Builds: (a) EICAR real, (b) EICAR broken, (c) AMSI sample non-evasive, (d) AMSI sample evasive,
(e) benign plaintext-marker program, (f) benign AES-staged marker program.

| Build | Surface | Signature? | Heuristic? | Behaviour? | Cloud OFF result | Cloud ON result | Mechanism that owned it |
|-------|---------|-----------|-----------|-----------|------------------|-----------------|-------------------------|
| a … f | … | … | … | … | … | … | … |

**Success condition:** a completed matrix plus a one-paragraph "detection guidance" section naming, for
each evasion that worked, the specific Defender control that would catch it (AMSI + Script Block
Logging, behavioural monitoring, an ASR rule, cloud-delivered protection / block-at-first-sight). This
is the blue-team-facing output the module is really teaching you to produce.

## Teardown / reset

```powershell
.\Reset-DefenderLab.ps1     # re-enables real-time/behaviour/cloud, clears quarantine, removes exclusion
```

Then, for a guaranteed clean baseline, **revert your pre-lab VM snapshot**. Confirm with
`Get-DefenderStatus.ps1` that real-time, behaviour monitoring and cloud protection are all back ON
before you consider the lab closed.
