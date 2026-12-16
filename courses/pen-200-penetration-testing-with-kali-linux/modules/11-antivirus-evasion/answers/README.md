# Answers: Antivirus Evasion — worked solutions and quiz

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 11 · Level 200 (OSCP)

These are full worked solutions for `lab/README.md`. Signature names and version strings may differ
slightly with your ClamAV database version; the *reasoning* is what matters. Stand the lab up first
with `cd lab && ./setup.sh`.

> Reminder of the framing: every exercise is about *observing and authoring detection*, never defeating
> a shipping product. The only "malicious" file is the harmless EICAR string.

## Exercise 1 — Watch a static signature fire

```bash
docker exec pen200-m11-clamav clamscan /scan/eicar.com.txt
```

Expected output (name may vary by DB version):

```
/scan/eicar.com.txt: Win.Test.EICAR_HDB-1 FOUND

----------- SCAN SUMMARY -----------
Infected files: 1
Time: 0.0xx sec
```

**What to write in `avlab.md`.** The signature name is an `...EICAR...` string (commonly
`Win.Test.EICAR_HDB-1` or `Eicar-Signature`). The verdict means **"this file's bytes match a pattern in
the signature database"** — it does *not* mean the file is dangerous. EICAR is a harmless 68-byte ASCII
string that vendors agree to detect so scanners can be verified without real malware. This is the core
mental model for static detection: it answers "does this match something known?", not "is this
behaviour harmful?".

Reasoning: scanning a single known file is the "hello world" of AV. If this fails, your engine or DB is
broken and nothing later in the lab will make sense — which is exactly why EICAR exists.

## Exercise 2 — Hash vs content

```bash
docker exec pen200-m11-clamav sha256sum /scan/eicar.com.txt /scan/eicar_appended.txt
```

The two hashes are **completely different** (a single appended byte cascades through SHA-256):

```
275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f  /scan/eicar.com.txt
<a different 64-hex-char digest>                                   /scan/eicar_appended.txt
```

(The first digest is the well-known SHA-256 of the canonical 68-byte EICAR file; yours will match it if
`eicar.com.txt` is exactly the standard string. The appended file's digest is whatever the extra bytes
produce.)

Now scan both:

```bash
docker exec pen200-m11-clamav clamscan /scan/eicar.com.txt /scan/eicar_appended.txt
# /scan/eicar.com.txt: ...EICAR... FOUND
# /scan/eicar_appended.txt: ...EICAR... FOUND
```

**What to write.** Both hashes differ, yet both files are detected, because ClamAV's EICAR signature is
a **content signature** keyed on the EICAR byte sequence — not a whole-file hash. Appending bytes
changes the hash and would defeat a pure **hash blocklist** (layer 1), but leaves the signed bytes
intact, so the **content signature** (layer 1b) still fires. Lesson: hash detection is exact and
brittle; content detection ignores the parts of the file an attacker can freely change and is therefore
more robust — but only against changes *outside* the signed region.

Dead end worth knowing: learners sometimes try to "evade" by renaming the file or changing its
extension. Neither touches the bytes, so neither changes any verdict.

## Exercise 3 — Become layer 1b: write a YARA content rule

Create `lab/rules/eicar.yar`:

```yara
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

Run it:

```bash
docker exec pen200-m11-yara yara /rules/eicar.yar /scan
# EICAR_Test_String /scan/eicar.com.txt
# EICAR_Test_String /scan/eicar_appended.txt

docker exec pen200-m11-yara yara -s /rules/eicar.yar /scan
# ...
# 0x22:$eicar: $EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*
```

**Why this string.** We key on the second half of EICAR (`$EICAR-STANDARD-...!$H+H*`) because it is the
unique, human-recognisable invariant. The full EICAR string contains characters like `\` and `%` that
are literal in a YARA double-quoted string, so copy it exactly; if you prefer, match a hex sub-sequence
instead. The two EICAR files match and nothing else does — the markers and decoy do not contain this
string. The `-s` output proves the rule matched at the expected offset.

Common mistake: using too short or too common a substring (e.g. just `EICAR`) can be fine here, but in
real rules an over-short string causes false positives. Prefer the longest reliably invariant string.

## Exercise 4 — Detect a family, not a hash

The three members share the token `M4RK3R-FAMILY-ALPHA` across text, JSON, and binary formats. Create
`lab/rules/markerfam.yar`:

```yara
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
# Marker_Family_Alpha /scan/marker_a.txt
# Marker_Family_Alpha /scan/marker_b.json
# Marker_Family_Alpha /scan/marker_c.bin
```

`clean_decoy.txt` (token `UNRELATED-TOKEN-ZULU`) and `marker_a.b64` (encoded) do **not** match.

**What to write.** The family invariant is the shared token, embedded identically in all three members
regardless of file format or surrounding bytes. Keying on the invariant generalises to any future
family member that carries the same token, which is exactly how detection engineers write rules for
real malware families (shared mutex, config schema, hardcoded key/C2 string) instead of one hash per
sample. A hash-per-sample approach would need three entries today and a new one for every variant.

## Exercise 5 — Watch naive obfuscation slip past — then name what still catches it

```bash
docker exec pen200-m11-yara yara /rules/markerfam.yar /scan/marker_a.b64
# (no output -> no match)

docker exec pen200-m11-yara sh -c 'base64 -d /scan/marker_a.b64 | grep M4RK3R'
# token=M4RK3R-FAMILY-ALPHA
```

The rule misses `marker_a.b64` because base64 has transformed the token's bytes — the literal string
`M4RK3R-FAMILY-ALPHA` does not appear anywhere in the encoded file, so the content rule has nothing to
match. Decoding restores it, proving the content is merely *transformed*, not gone.

**Model answer for `avlab.md`.** Encoding defeats the **static, on-disk** layer (hashes and content
signatures) because it changes the bytes at rest. It does **nothing** to the **runtime** layers. In a
real Windows attack the payload must *decode itself back to its real form to do anything useful*, and
that decode happens inside a PowerShell / .NET / VBA / script buffer that **AMSI (the Antimalware Scan
Interface) scans in plaintext** immediately before execution — so the decoded token/behaviour is
visible to AV at runtime. Even if AMSI is evaded, the payload's **behaviour** (process injection,
suspicious parent/child, network beacon) is recorded by **behavioural EDR telemetry (Sysmon/EDR)**. The
attacker cannot avoid the runtime layers because *usefulness requires action*, and action is exactly
what those layers observe. Chasing the encoded form with more static rules is a losing arms race;
moving detection to the runtime layer is the durable answer.

## Exercise 6 — Capstone: ship a detection rule-set + write the defender's report

**1. YARA rule** — reuse `markerfam.yar` from Exercise 4.

**2. Custom ClamAV `.ndb` signature:**

```bash
docker exec pen200-m11-yara sh -c \
  'printf "%s" "M4RK3R-FAMILY-ALPHA" | xxd -p | tr -d "\n" \
   | sed "s/^/Marker.Family.Alpha:0:*:/" > /rules/marker.ndb; cat /rules/marker.ndb'
# Marker.Family.Alpha:0:*:4d34524b33522d46414d494c592d414c504841
```

Format is `Name:TargetType:Offset:HexSignature` — target type `0` (any file), offset `*` (anywhere),
and the hex is the token. Scan with only this DB:

```bash
docker exec pen200-m11-clamav clamscan -d /custom/marker.ndb -r /scan
# /scan/marker_a.txt:  Marker.Family.Alpha.UNOFFICIAL FOUND
# /scan/marker_b.json: Marker.Family.Alpha.UNOFFICIAL FOUND
# /scan/marker_c.bin:  Marker.Family.Alpha.UNOFFICIAL FOUND
# /scan/clean_decoy.txt: OK
# /scan/marker_a.b64:    OK
```

(`.UNOFFICIAL` is appended by ClamAV to signatures from a user-supplied database — expected.)

Both engines now agree: the three family members are caught by content; `clean_decoy.txt` and the
encoded `marker_a.b64` are clean in both — the shared static blind spot.

**Model detection report for `avlab.md`:**

| Artifact | Caught by | Mechanism | Missed by |
|---|---|---|---|
| `eicar.com.txt` | ClamAV + your YARA | vendor + custom **content signature** on the EICAR bytes | hash-only blocklist of a *variant* |
| `eicar_appended.txt` | ClamAV + your YARA | content signature (hash changed, signed bytes intact) | hash-only blocklist |
| `marker_a.txt` / `_b.json` / `_c.bin` | your YARA + ClamAV `.ndb` | **family-invariant content signature** | per-sample hash list |
| `marker_a.b64` | **nothing static** | encoding moved the token out of plaintext | all on-disk layers; would be caught at **runtime (AMSI/EDR)** once decoded |
| `clean_decoy.txt` | nothing (correct) | different token → true negative | — |

**ATT&CK mapping.** The encoding of `marker_a.b64` models **T1027 Obfuscated Files or Information**; the
`base64 -d` step the payload must perform to run is **T1140 Deobfuscate/Decode Files or Information**
(the moment AMSI gets its look); evading the runtime scanner itself is **T1562.001 Impair Defenses:
Disable or Modify Tools**, and abusing a signed interpreter to run the decoded content is **T1218 System
Binary Proxy Execution**.

**Layered-mitigation paragraph (model).** No single control is load-bearing. Keep auto-updating
signatures and author environment-specific YARA/ClamAV rules keyed on family invariants as a cheap first
filter; deploy **application control / allowlisting** (WDAC/AppLocker) so unknown binaries and scripts
cannot run at all; keep **AMSI** enabled with PowerShell script-block logging and Constrained Language
Mode so decoded content is scanned at runtime; and feed **Sysmon/EDR** behavioural telemetry to a SIEM
with detections for injection patterns, Office-spawns-shell, LSASS access, and beacon periodicity.
Static evasion (the `.b64` file) then still faces the runtime layers, because a payload must decode and
act to achieve anything — and that is exactly what AMSI and EDR observe.

## Self-check quiz

1. A payload's SHA-256 is on a blocklist. You append one null byte. Which detection layers are now
   bypassed, and which are not?
2. Why can appending bytes defeat a *hash* signature but not a *content* signature for the same file?
3. In YARA, what are the two mandatory parts of a rule, and what does the `condition` do?
4. You wrote a YARA rule for a malware family keyed on a timestamp string found in one sample. Why is
   this a bad rule, and what should you key on instead?
5. A base64-encoded PowerShell payload has zero detections on disk but is killed the moment it runs.
   Name the layer responsible and explain *why encoding did not help there*.
6. What is AMSI, and at what exact moment does it get to inspect a script's content?
7. Why can packing a binary sometimes *increase* its detection rate?
8. Give the ClamAV `.ndb` field order and say what target type `0` and offset `*` mean.
9. Map these to ATT&CK: (a) XOR-encrypting a payload body on disk; (b) the payload decrypting itself in
   memory at runtime; (c) patching `amsi.dll` to stop scanning.
10. Your client asks, "we have antivirus, aren't we covered against evasion?" Give the one-paragraph
    answer this module teaches.

### Answers

1. **Bypassed:** the exact-hash blocklist (layer 1) — the hash is now different. **Not bypassed:**
   content/byte signatures that key on unchanged bytes (1b), heuristics (2), reputation if still rare
   (3), and all runtime layers — AMSI (4) and behavioural EDR (5) see the decoded content and behaviour
   regardless of the appended byte.
2. A hash is computed over the *entire file*, so any change anywhere changes it completely. A content
   signature matches a *specific byte subsequence*; bytes outside that region are irrelevant, so
   appending leaves the match intact.
3. A `strings` section (the patterns to look for — optional in principle but needed to match anything
   useful) and a `condition` (a boolean expression over those strings / file properties). The
   `condition` decides whether the rule fires; e.g. `$a and $b`, `any of them`, `#a > 3`.
4. A timestamp is incidental and sample-specific: it will not appear in other family members (missed
   detections) and may appear in unrelated files (false positives). Key on a **family invariant** — a
   shared mutex, config schema, hardcoded key, or unique C2 string — present in all members and rare
   elsewhere.
5. The **runtime in-memory / script-scanning layer (AMSI)**, backed by behavioural EDR. Encoding only
   changes bytes at rest; to execute, the host must decode the payload back to its real form in memory,
   and AMSI scans that decoded buffer in plaintext before it runs. Encoding bought a pass on disk and
   nothing at runtime.
6. AMSI (Antimalware Scan Interface) is a Windows API that lets scripting hosts (PowerShell, VBA, JScript,
   the .NET CLR) submit content to the registered AV for a verdict. It inspects the content **after it
   has been decoded/assembled in memory and immediately before execution** — defeating on-disk
   obfuscation.
7. Packing produces a small, high-**entropy** section plus a recognisable unpacking **stub**. High
   entropy and known stubs are themselves heuristic signals, and emulation may unpack the sample and
   match the original — so packing can raise, not lower, the score.
8. `Name:TargetType:Offset:HexSignature`. Target type `0` = any file type; offset `*` = match anywhere
   in the file (no fixed offset).
9. (a) **T1027** Obfuscated Files or Information (and T1027.013 Encrypted/Encoded File); (b) **T1140**
   Deobfuscate/Decode Files or Information; (c) **T1562.001** Impair Defenses: Disable or Modify Tools.
10. Antivirus is a *stack* of layers — static signatures and hashes, in-memory/AMSI scanning, and
    behavioural EDR. Obfuscation is layer-specific: encoding and crypters beat the on-disk signatures
    but do nothing to AMSI or EDR, because the payload must decode itself and act to be useful, and that
    is exactly what the runtime layers watch. "We have antivirus" is coverage only if the signature
    engine is backed by application control, AMSI/script logging, and behavioural telemetry, so that
    evading one layer is not evading the system. A single-layer defence is defeated by a single-layer
    evasion.
