# Antivirus Evasion

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 11 · Level 200 (OSCP)

> **Framing.** This module teaches antivirus (AV) and endpoint detection & response (EDR) evasion
> from the **detection engineer's seat**. The goal is to understand *how detection decides a file or
> a running process is malicious*, and therefore *why* a given transformation to a payload does or
> does not change that decision. A penetration tester who understands the detection stack chooses
> techniques deliberately instead of guessing; a defender who understands the same stack knows where
> coverage is thin.
>
> Everything here uses **inert artifacts only**: the industry-standard **EICAR** test string and
> **benign markers you generate yourself**. This module contains **no working recipe against any
> shipping security product and no operational malware.** The lab is a local, open-source detection
> stack (ClamAV + YARA) and the measurable outcome is *detection firing* and *you writing detection*,
> never defeating a production AV.

This module builds directly on **Module 09 (Locating Public Exploits)** and **Module 10 (Fixing
Exploits)**: you now have a payload or exploit that works functionally, and you need to understand
whether, and why, an endpoint control will stop it before it runs.

## Learning objectives

By the end of this module you will be able to:

1. **Describe the layers of a modern endpoint detection stack** — static signatures, hashing, logical
   / heuristic rules, in-memory / runtime scanning (AMSI), and behavioural / EDR telemetry — and say
   which layer each catches which artifact.
2. **Observe a real signature fire** by scanning the EICAR test file with ClamAV and reading the
   reported signature name.
3. **Explain the difference between hash-based and content-based detection** by demonstrating that
   changing a file's bytes changes its hash but may not change a content signature's verdict.
4. **Author detection yourself** — write YARA rules and custom ClamAV signatures that generalise
   across a *family* of related samples rather than a single hash.
5. **Reason about evasion correctly** — predict which transformations (encoding, packing, encryption,
   obfuscation, in-memory execution) move bytes past a *static* layer, and name the *runtime* layer
   that still has a chance to catch them.
6. **Recommend layered mitigations** mapped to MITRE ATT&CK, so that evasion of one layer does not
   mean evasion of the system.

## Background

### What "antivirus" actually is in 2025

"Antivirus" is shorthand for a stack of independent detection engines that each answer the question
"is this malicious?" in a different way and at a different moment. A payload is only "undetected" if
it gets past **every** layer that is watching. Thinking of AV as a single signature database is the
single biggest misconception a tester brings to this topic.

```
   ON DISK (before anything runs)                 AT RUNTIME (as it executes)
   ┌───────────────────────────────┐             ┌────────────────────────────────┐
   │ 1. Hash / signature matching   │             │ 4. In-memory & script scanning  │
   │    - exact file hashes (MD5…)  │             │    (AMSI on Windows: PowerShell, │
   │    - byte / pattern signatures │             │     .NET, VBA, JScript buffers)  │
   │ 2. Logical / heuristic rules   │   ──run──▶   │ 5. Behavioural / EDR telemetry   │
   │    - structural (PE anomalies) │             │    - process tree, injected mem, │
   │    - emulation / sandbox       │             │      API/syscall sequences,      │
   │ 3. Reputation / cloud lookup   │             │      network, parent-child       │
   │    - prevalence, signer, age   │             │ 6. Response: block / kill / alert│
   └───────────────────────────────┘             └────────────────────────────────┘
```

The crucial consequence: **transformations that only change bytes on disk** (encoders, packers,
crypters, string obfuscation) attack layers 1–3. They do *nothing* to layers 4–6, because at runtime
the payload must *decode itself back into recognisable, malicious behaviour* in memory, where AMSI and
EDR are watching. This is why "it was FUD last week" and "my obfuscated payload still got caught" are
both true at once: it evaded the static layer and tripped the runtime layer.

### Layer 1 — exact hashes

The cheapest check is a cryptographic hash of the file (historically MD5/SHA-1, now SHA-256) compared
against a blocklist of known-bad hashes. It is exact and brittle: **flip one byte and the hash
changes completely.** Hash-only detection is defeated by any modification whatsoever, which is why no
serious product relies on it alone — but it is fast and false-positive-free, so it remains the first
gate and the backbone of threat-intel sharing (VirusTotal, MISP).

### Layer 1b — content / pattern signatures

Instead of hashing the whole file, a signature describes a *distinctive sequence of bytes* that the
malicious file contains — a mutex name, an embedded URL, a decryption stub, a unique string. ClamAV's
`.ndb` (hex pattern) and `.ldb` (logical, multi-condition) signatures and essentially all of YARA
work this way. A content signature survives changes to *unrelated* parts of the file: appending bytes,
changing a filename, or editing a comment does not help the attacker if the signed bytes are
untouched. Evasion here means removing or altering **the specific bytes the signature keys on** — which
requires knowing (or guessing) what those bytes are.

### Layer 2 — heuristics, structure, and emulation

Heuristic engines score *suspiciousness* rather than match an exact pattern: a tiny PE with a huge
high-entropy section (packed), an executable whose entry point jumps into a writable section, a
document that contains a macro which spawns `powershell.exe`. Many engines also **emulate**: they run
the sample in a lightweight sandbox for a few hundred milliseconds and inspect what it unpacks itself
into. This is why packing a payload can *increase* detection — high entropy plus a known unpacking
stub is itself a signal.

### Layer 3 — reputation and cloud

Modern consumer and enterprise AV asks a cloud service about a file's *prevalence*, *age*, and *code
signer*. A never-before-seen unsigned binary that appeared five minutes ago on one machine is treated
with suspicion regardless of its contents. This is why "signing with a stolen cert" and "aging" a
sample are real-world evasion concerns — and why defenders value application allowlisting (only *known*
binaries run at all).

### Layers 4–6 — the runtime, where obfuscation runs out

- **In-memory / script scanning (AMSI).** On Windows, the Antimalware Scan Interface lets PowerShell,
  the .NET CLR, VBA, and the Windows Script Host hand the *content they are about to execute* — after
  it has been decoded in memory — to the registered AV for a verdict. This is the layer that catches
  the "base64-encoded PowerShell one-liner": the encoding defeats the on-disk signature, but the host
  dutifully decodes it and shows AMSI the plaintext before running it.
- **Behavioural / EDR telemetry.** EDR agents instrument process creation, memory allocation
  (`VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread` is a classic injection fingerprint),
  module loads, registry, file, and network activity, and increasingly syscalls. Detection here keys on
  *what the payload does*, not what it looks like. You can obfuscate a binary perfectly and still be
  killed the instant it injects into `lsass.exe` or spawns `cmd.exe` from a Word document.

### Why naive obfuscation does or does not work — the one-paragraph model

> A transformation helps only against the layer whose *input* it changes. Re-encoding changes the
> *bytes on disk* → it can beat exact hashes (layer 1) and byte signatures that key on the changed
> bytes (layer 1b). It does **not** change the *decoded content in memory* → AMSI (layer 4) is
> unaffected. It does **not** change *behaviour* → EDR (layer 5) is unaffected. Therefore the mark of
> a competent operator — and the thing a defender must assume — is that evasion is *layer-specific*,
> and the lab's whole point is to make that visible by watching ClamAV and YARA (static layers)
> succeed and then fail on the same artifact after a transformation.

### The evasion families, named (concept only)

So the terminology is grounded, here are the standard transformation families and the layer each one
targets. **None of these is demonstrated against a real product in this module**; they are defined so
you can reason about coverage.

| Family | What it does | Primarily beats | Does nothing to |
|---|---|---|---|
| Re-compilation / byte tweak | Changes incidental bytes | Exact hash (L1) | Content sigs, runtime |
| String/content obfuscation | Hides keyed-on strings | Byte signatures (L1b) | Heuristics, runtime |
| Encoding (base64/hex) | Transforms bytes, decoded later | On-disk sigs (L1/L1b) | AMSI (L4), behaviour (L5) |
| Packing / compression | High-entropy wrapper + stub | Simple sigs; *raises* heuristics | Emulation, runtime |
| Encryption / "crypter" | Encrypted body + decryption stub | On-disk sigs; emulation if stub is novel | AMSI after decrypt, behaviour |
| In-memory / fileless execution | Never writes payload to disk | On-disk layers entirely | AMSI, EDR behaviour |

The right-hand column is the module's thesis.

## Technique walkthroughs

Every command below runs against **the local lab** (ClamAV + YARA containers, inert samples). Stand
the lab up first: `cd lab && ./setup.sh`.

### 1. Watch a static signature fire (ClamAV + EICAR)

**What.** Scan the EICAR test file and read the signature name ClamAV reports.
**Why it works.** ClamAV ships a signature for the EICAR string so that *every* AV can be verified
safely. This is layer 1b (content signature) in action.

```bash
docker exec pen200-m11-clamav clamscan /scan/eicar.com.txt
# expected (signature name may vary slightly by DB version):
# /scan/eicar.com.txt: Win.Test.EICAR_HDB-1 FOUND
# ----------- SCAN SUMMARY -----------
# Infected files: 1
```

The verdict is not "this file is dangerous" — EICAR is harmless. The verdict is "this file *matches a
known pattern*." That distinction is the entire mental model for static detection.

### 2. Hash vs content: change bytes, keep the verdict

**What.** Show that a file's hash changes when you append bytes, but the content signature still fires.
**Why it works.** The EICAR signature keys on the 68-byte EICAR string, not on the whole-file hash, so
unrelated trailing bytes do not move it.

```bash
# hashes differ...
docker exec pen200-m11-clamav sha256sum /scan/eicar.com.txt /scan/eicar_appended.txt
# ...but both still match the content signature:
docker exec pen200-m11-clamav clamscan /scan/eicar.com.txt /scan/eicar_appended.txt
# both report ...EICAR... FOUND
```

Lesson: if you were relying on a *hash* blocklist, `eicar_appended.txt` would sail through. Content
signatures are more robust precisely because they ignore the parts of the file the attacker can freely
change. Conversely, an attacker who alters **the signed bytes themselves** would defeat it — which is
what the rest of the module is about understanding.

### 3. Write your first YARA content rule

**What.** Author a YARA rule that detects the EICAR string by content and run it over all samples.
**Why it works.** YARA is the lingua franca of detection engineering: you declare `strings` and a
boolean `condition`. This is you *becoming* layer 1b.

```yara
// rules/eicar.yar
rule EICAR_Test_String
{
    meta:
        author = "lab-student"
        description = "Detects the standard EICAR antivirus test string"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"
    strings:
        $eicar = "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}
```

```bash
docker exec pen200-m11-yara yara /rules/eicar.yar /scan
# expected: matches on eicar.com.txt and eicar_appended.txt, nothing else:
# EICAR_Test_String /scan/eicar.com.txt
# EICAR_Test_String /scan/eicar_appended.txt
```

Run with `-s` to print *which bytes* matched (`yara -s /rules/eicar.yar /scan`). Seeing the offset and
the matched substring is how you confirm your rule keys on what you think it does.

### 4. Detect a *family*, not a hash

**What.** Write one rule that catches all three `marker_*` family members but not `clean_decoy.txt`.
**Why it works.** Good detection generalises. The three family members differ in format (text, JSON,
binary) and therefore in hash, but they share the token `M4RK3R-FAMILY-ALPHA`. A single string
condition captures the family; the decoy carries a different token and stays clean.

```yara
// rules/markerfam.yar
rule Marker_Family_Alpha
{
    meta:
        description = "Benign marker family used to practise family-level detection"
    strings:
        $tok = "M4RK3R-FAMILY-ALPHA" ascii
    condition:
        $tok
}
```

```bash
docker exec pen200-m11-yara yara /rules/markerfam.yar /scan
# expected: marker_a.txt, marker_b.json, marker_c.bin match; clean_decoy.txt does NOT.
```

This is exactly how real detection engineers write rules for malware families: pick the invariant the
whole family shares (a unique mutex, a config format, a hardcoded key) rather than a hash per sample.

### 5. Watch naive obfuscation slip past the static rule — and name what still catches it

**What.** Scan the base64-wrapped marker with your family rule and watch it *miss*; then reason about
the runtime layer.
**Why it works (and then doesn't).** `marker_a.b64` no longer contains the bytes `M4RK3R-FAMILY-ALPHA`
anywhere — base64 has transformed them. Your content rule has nothing to match. This is encoding
beating layer 1b, in miniature.

```bash
docker exec pen200-m11-yara yara /rules/markerfam.yar /scan/marker_a.b64
# expected: NO output (no match). The token was encoded away.

# prove the content is still "there", just transformed:
docker exec pen200-m11-yara sh -c 'base64 -d /scan/marker_a.b64 | grep M4RK3R'
# -> token=M4RK3R-FAMILY-ALPHA   (it reappears once decoded)
```

The defender's two honest options, both of which you should be able to articulate:

1. **Add a rule for the encoded form** (e.g. detect the base64 of the token) — a losing arms race,
   because there are infinitely many encodings and the attacker picks.
2. **Move detection to the layer the attacker cannot avoid.** The payload must decode itself back to
   the real token *to be useful* — in a real Windows attack, that decode happens in a PowerShell/.NET/
   VBA buffer that **AMSI scans in plaintext**, and the resulting behaviour is what **EDR** records.
   Encoding bought the attacker a pass on disk and nothing at runtime.

Write that conclusion down — it is the single most important sentence in the module.

### 6. Author a custom ClamAV signature (become the vendor)

**What.** Create a custom ClamAV content signature for the marker family and scan with it.
**Why it works.** ClamAV lets you supply your own signature database. An `.ndb` entry is
`SignatureName:TargetType:Offset:HexSignature`. We encode the token as hex and match it anywhere
(`*` offset, target type `0` = any file).

```bash
# turn the token into a hex signature inside the yara container, then save to ./rules:
docker exec pen200-m11-yara sh -c \
  'printf "%s" "M4RK3R-FAMILY-ALPHA" | xxd -p | tr -d "\n" \
   | sed "s/^/Marker.Family.Alpha:0:*:/" > /rules/marker.ndb; cat /rules/marker.ndb'
# -> Marker.Family.Alpha:0:*:4d34524b33522d46414d494c592d414c504841

# scan ONLY with your custom DB (the ./rules dir is /custom in the ClamAV container):
docker exec pen200-m11-clamav clamscan -d /custom/marker.ndb -r /scan
# expected: marker_a.txt, marker_b.json, marker_c.bin -> Marker.Family.Alpha.UNOFFICIAL FOUND
#           clean_decoy.txt and marker_a.b64 -> OK (clean)
```

You have now implemented the same primitive ClamAV uses for EICAR, for your own family. Notice the
`.b64` sample is clean here too — the static engine has the same blind spot you observed in step 5,
regardless of vendor.

## Tools reference

| Tool | Role | One-line example |
|---|---|---|
| `clamscan` | ClamAV on-demand scanner | `clamscan -r /scan` |
| `clamscan -d` | scan with a *custom* signature DB | `clamscan -d /custom/marker.ndb /scan` |
| `freshclam` | update ClamAV's signature database | `freshclam` |
| `sigtool` | inspect/convert ClamAV signatures | `sigtool --find-sigs=Eicar` |
| `yara` | run YARA rules over files/dirs | `yara -s rule.yar /scan` |
| `yarac` | compile YARA rules to a binary ruleset | `yarac rule.yar rule.yarc` |
| `sha256sum` | show a file hash (layer-1 view) | `sha256sum /scan/*` |
| `xxd` / `xxd -p` | hex dump / hex-encode (build `.ndb` sigs) | `printf x | xxd -p` |
| `base64` | encode/decode (model naive obfuscation) | `base64 -d file.b64` |

Windows-side tools you should *know of* for this topic (not used in the local lab, which is
cross-platform and legal-by-construction): **AMSI** (the Antimalware Scan Interface), **Sysmon** and
the **ETW**/EDR telemetry you met in Module 08, and signing/reputation tooling. Shellter is named in
the PEN-200 overview as a dynamic PE infector; study what it *is* (it embeds a payload into a legit PE
and uses dynamic execution to dodge static signatures) and, per this module's framing, which detection
layer that targets (static, on-disk) and which it cannot (AMSI/EDR at runtime).

## Common pitfalls

- **Treating AV as one thing.** "My payload is undetected" is meaningless without naming the layer.
  Undetected *on disk* is not undetected *at runtime*.
- **Confusing a changed hash with evasion.** Appending a byte changes the hash and defeats a hash
  blocklist, but content signatures, AMSI, and EDR are untouched (see Exercises 1–2).
- **Keying a detection rule on something incidental.** A YARA rule that matches a common library
  string or a timestamp will false-positive everywhere. Key on the *family invariant* (Exercise 4).
- **Assuming encoding = evasion.** Encoding only moves bytes; the payload must decode itself to run,
  and that is where the runtime layers wait (Exercise 5).
- **Testing evasion by uploading to a public multi-scanner.** Submitting real samples to online
  scanners *distributes* them to vendors (and to anyone watching), can burn an engagement, and may be
  illegal with real malware. Build a *local* detection lab — which is exactly what this module does.
- **Packing to hide.** High entropy plus a known unpacking stub often *raises* a heuristic score. More
  obfuscation is not monotonically more stealth.
- **Forgetting the authorisation boundary.** Evasion is only ever practised against systems you own or
  are explicitly scoped to test. This lab never touches a third party.

## Detection and mitigation

This is the heart of the module. Evasion is layer-specific, so defence must be **layered**: the system
holds even when any single layer is bypassed. For each layer below: what it catches, how an attacker
tries to get past it, and what the defender should actually deploy.

### Layer 1/1b — hashes and content signatures
- **Catches:** known-bad files; known family invariants.
- **Bypassed by:** any byte change (hashes), altering the signed bytes (content sigs), encoding/
  encryption (nothing recognisable on disk).
- **Deploy:** keep AV signatures auto-updating; *author your own* YARA/ClamAV rules for threats seen in
  your environment, keyed on family invariants not per-sample hashes (Exercises 4 & 6); feed and
  consume threat intel so a hash seen anywhere is blocked everywhere. Treat signatures as a cheap first
  filter, never the whole defence.

### Layer 2/3 — heuristics, emulation, reputation
- **Catches:** packed/high-entropy binaries, structural anomalies, brand-new unsigned rare files.
- **Bypassed by:** living-off-the-land (abusing signed, trusted binaries — LOLBins), aging and signing.
- **Deploy:** **application control / allowlisting** (WDAC, AppLocker) so only known-good binaries and
  scripts run — this neutralises the "rare unsigned binary" problem by inverting it to deny-by-default;
  block or constrain known LOLBins; alert on high-entropy executables from user-writable paths.

### Layer 4 — in-memory / script scanning (AMSI)
- **Catches:** the *decoded* content of PowerShell, .NET, VBA, and WSH right before execution — the
  exact thing on-disk encoding was supposed to hide (Exercise 5's conclusion).
- **Bypassed by:** AMSI-tampering techniques (patching the scan function, abusing older runtimes).
- **Deploy:** keep AMSI enabled and current; enable **PowerShell Script Block Logging** and
  **Constrained Language Mode**; prefer PowerShell 5.1+/7 with logging; alert on AMSI being disabled or
  on `amsi.dll` being tampered with — the *act of bypassing AMSI* is itself a high-fidelity signal.

### Layer 5/6 — behavioural / EDR telemetry and response
- **Catches:** *what the payload does* regardless of how its bytes look — process-injection API
  sequences, suspicious parent/child (`winword.exe → powershell.exe`), credential access against LSASS,
  anomalous outbound beacons, module loads.
- **Bypassed by:** mimicking benign behaviour, direct/indirect syscalls, sleeping/jittering beacons —
  all *expensive and noisy to get right*, which is the point of making this the backbone of defence.
- **Deploy:** an EDR or, at minimum, **Sysmon** (the telemetry you generated in Module 08) feeding a
  SIEM; detections on injection patterns, Office-spawns-shell, LSASS access, and beacon periodicity;
  automated **response** (isolate host, kill tree). Behaviour-based detection is the layer obfuscation
  cannot touch, because the payload must *act* to achieve anything.

### Attack-surface reduction — deny the technique, not just the file
- Block macros from the internet and set Office/VBA to signed-macros-only (Mark-of-the-Web + ASR
  rules); this kills the Module 08 delivery vector regardless of payload obfuscation.
- Microsoft Defender **ASR rules**, controlled folder access, and network protection remove whole
  classes of execution rather than chasing individual samples.
- Least privilege and network segmentation limit what an evaded payload can reach even after it runs.

### MITRE ATT&CK mapping
- **T1027 Obfuscated Files or Information** (and T1027.013 Encrypted/Encoded File) — the on-disk
  transformations in Exercise 5.
- **T1140 Deobfuscate/Decode Files or Information** — the moment the payload decodes itself at runtime,
  i.e. where AMSI gets its chance.
- **T1562.001 Impair Defenses: Disable or Modify Tools** — AMSI/EDR tampering; detect the tampering
  itself.
- **T1218 System Binary Proxy Execution / LOLBins** — how attackers dodge reputation and allowlists.
- Detection-engineering references: **D3FEND** (`File Analysis`, `Process Analysis`) is the defensive
  counterpart to the above.

**The synthesis:** a single-layer defence is defeated by a single-layer evasion. A tester's job is to
find the thin layer; a defender's job is to make sure no single layer is load-bearing. Signatures catch
the cheap and the known, AMSI catches the decoded, EDR catches the behaviour — and only the union of
all three is hard to evade.

## Key takeaways

- "Antivirus" is a **stack** of static + runtime layers; a payload is only evasive if it beats *every*
  watching layer.
- **Hashes are brittle; content signatures are robust-but-specific; runtime layers watch decoded
  content and behaviour** — which is why obfuscation is layer-specific and runs out at execution time.
- You can *be* the detection engine: writing YARA rules and ClamAV signatures keyed on **family
  invariants** is a core, transferable skill for both red and blue teams.
- Naive encoding/encryption moves bytes past on-disk scanning and **does nothing to AMSI or EDR**,
  because the payload must decode and act to be useful.
- Defence is **layered + attack-surface reduction + application control + behavioural telemetry**,
  mapped to ATT&CK, so evading one control is not evading the system.

## Further reading

- EICAR — Anti-Malware Test File: https://www.eicar.org/download-anti-malware-testfile/
- ClamAV Signature Formats (Signatures.md, `.ndb`/`.ldb`/`.hdb`): https://docs.clamav.net/manual/Signatures.html
- YARA documentation: https://yara.readthedocs.io/
- Microsoft — Antimalware Scan Interface (AMSI) overview: https://learn.microsoft.com/windows/win32/amsi/antimalware-scan-interface-portal
- Microsoft — Attack Surface Reduction (ASR) rules reference: https://learn.microsoft.com/defender-endpoint/attack-surface-reduction-rules-reference
- Microsoft — Windows Defender Application Control (WDAC): https://learn.microsoft.com/windows/security/application-security/application-control/
- Sysmon (System Monitor): https://learn.microsoft.com/sysinternals/downloads/sysmon
- MITRE ATT&CK — T1027 Obfuscated Files or Information: https://attack.mitre.org/techniques/T1027/
- MITRE ATT&CK — T1140 Deobfuscate/Decode Files or Information: https://attack.mitre.org/techniques/T1140/
- MITRE ATT&CK — T1562.001 Impair Defenses: Disable or Modify Tools: https://attack.mitre.org/techniques/T1562/001/
- MITRE D3FEND (defensive countermeasures knowledge base): https://d3fend.mitre.org/
