# Lab: Antivirus Evasion — observing detection from the defender's seat (local & legal only)

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 11 · Level 200 (OSCP)

## Goal

Stand up a **local, open-source detection stack** (ClamAV + YARA) on hardware you own and use it to
**understand how antivirus decides a file is malicious**. You will watch a static signature fire on
the inert **EICAR** test file, prove the difference between hash-based and content-based detection,
**write your own** YARA rules and custom ClamAV signatures that generalise across a *family* of benign
markers, and then **observe** a naive obfuscation slip past the static layer — and explain which
detection *layer* would still catch it at runtime.

This lab is deliberately **not** an evasion recipe. There is no malware and nothing to evade in
production. You are becoming the detection engine so that, as a tester, you understand exactly what a
payload is up against, and as a defender, you know where coverage is thin.

> **Legal / safety boundary.** Everything runs in local containers against artifacts you generate
> yourself. The only "malicious-looking" file is the standard, harmless **EICAR** string, which exists
> precisely so AV can be tested safely. You never scan, submit, or point anything at a system, service,
> mailbox, or public scanner you do not own. Do not upload lab samples to any online multi-scanner.

## Requirements

- **Docker** (Docker Desktop or Docker Engine) with `docker compose`. ~2 GB free disk, ~2 GB RAM.
- **Outbound HTTPS once** to pull the pinned images (`clamav/clamav:1.4.2`, `debian:bookworm-slim`),
  build the YARA image, and update ClamAV signatures. After that the lab runs offline.
- A text editor on your host for your deliverable, **`avlab.md`**, and for writing rules under
  `lab/rules/`.
- No Windows and no VMs are needed — the whole lab is cross-platform and legal by construction.

> **Note on scope.** ClamAV and YARA represent the **static, on-disk** detection layers (hashes,
> content signatures, logical rules). The **runtime** layers — AMSI (in-memory/script scanning) and
> behavioural EDR telemetry — require a Windows endpoint and are covered conceptually in `content.md`
> and revisited with Sysmon in Module 08's lab. This lab makes the *static* layers concrete and has you
> reason about the runtime layers in writing. That split is intentional and honest.

## Setup

```bash
cd lab
./setup.sh          # generates inert samples, builds YARA image, starts ClamAV + YARA, updates sigs
```

What this gives you:

```
   Your host (Docker)
   +-------------------------------------------------------------------+
   |  private bridge: pen200-m11-avlab   (no host/LAN ports exposed)   |
   |                                                                   |
   |   +------------------------+        +-------------------------+   |
   |   |  pen200-m11-clamav     |        |  pen200-m11-yara        |   |
   |   |  ClamAV engine         |        |  YARA + python3 + xxd   |   |
   |   |  /scan  (samples, ro)  |        |  /scan  (samples, ro)   |   |
   |   |  /custom (rules, rw)   |        |  /rules (rules, rw)     |   |
   |   +------------------------+        +-------------------------+   |
   +-------------------------------------------------------------------+
        ^ ./samples (generated, inert)      ^ ./rules (YOU author these)
```

Samples generated into `./samples` (all inert):

| File | What it is | Expected static verdict |
|---|---|---|
| `eicar.com.txt` | standard EICAR test string | **detected** by ClamAV |
| `eicar_appended.txt` | EICAR + extra trailing bytes (different hash) | **detected** by ClamAV |
| `marker_a.txt` / `marker_b.json` / `marker_c.bin` | benign "marker family", shared token, 3 formats | clean until *you* write a rule |
| `marker_a.b64` | base64 of `marker_a.txt` (naive obfuscation) | **not** matched by a plaintext rule |
| `clean_decoy.txt` | unrelated benign file, different token | must stay a non-match |

Quick confidence check before Exercise 1:

```bash
docker exec pen200-m11-clamav clamscan /scan/eicar.com.txt   # should say ...EICAR... FOUND
docker exec -it pen200-m11-yara yara --version               # should print a 4.x version
```

## Exercises

Work in order; each builds on the last. Write every finding into `avlab.md`. **Do not read
`answers/` until you have attempted all six.** "Success condition" is how you know you are done.

### Exercise 1 — Watch a static signature fire

- Scan `eicar.com.txt` with ClamAV and read the output carefully.
- In `avlab.md`, record the **exact signature name** ClamAV reports and write one sentence explaining
  what the verdict *does* and *does not* mean (hint: EICAR is harmless).
- **Success condition:** `avlab.md` contains the reported signature name (an `...EICAR...` string) and
  your statement that the verdict means "matched a known pattern", not "is dangerous".

### Exercise 2 — Hash vs content

- Compute the SHA-256 of both `eicar.com.txt` and `eicar_appended.txt`. Then scan both with ClamAV.
- Explain in `avlab.md` why the two hashes differ but both files are still detected.
- **Success condition:** `avlab.md` shows the two *different* hashes, shows that *both* files are
  reported FOUND, and states that the signature keys on the EICAR bytes, not the whole-file hash — so a
  hash-only blocklist would miss `eicar_appended.txt`.

### Exercise 3 — Become layer 1b: write a YARA content rule

- In `lab/rules/eicar.yar`, write a YARA rule that detects the EICAR string by content.
- Run it over the whole `/scan` directory, and again with `-s` to see the matched bytes.
- **Success condition:** `yara /rules/eicar.yar /scan` matches **both** EICAR files and **no** other
  sample; `avlab.md` includes the `-s` output showing the offset/bytes your rule matched.

### Exercise 4 — Detect a family, not a hash

- The three `marker_*` members share one token but differ in format and hash. Write **one** rule in
  `lab/rules/markerfam.yar` that matches all three and **not** `clean_decoy.txt`.
- **Success condition:** `yara /rules/markerfam.yar /scan` lists `marker_a.txt`, `marker_b.json`, and
  `marker_c.bin` as matches with **zero** matches on `clean_decoy.txt` (and none on `marker_a.b64`);
  `avlab.md` names the family invariant you keyed on and why it generalises.

### Exercise 5 — Watch naive obfuscation slip past — then name what still catches it

- Run your Exercise-4 rule against `marker_a.b64`. Observe that it does **not** match.
- Prove the content is still "there" by decoding the file (`base64 -d`) and finding the token.
- In `avlab.md`, answer: *which detection layer would still catch this in a real Windows attack, and
  why can the attacker not avoid it?* (Think about where the payload must decode itself to run.)
- **Success condition:** `avlab.md` shows the rule producing **no match** on `marker_a.b64`, shows the
  token reappearing after `base64 -d`, and contains a 2–4 sentence explanation naming the **runtime
  layer (AMSI / in-memory scanning, and/or behavioural EDR)** and why obfuscation does not touch it.

### Exercise 6 — Capstone: ship a small detection rule-set + write the defender's report

- Author **both** detections for the marker family:
  1. a **YARA** rule (you have it from Exercise 4), and
  2. a **custom ClamAV `.ndb` signature** in `lab/rules/marker.ndb` (hex-encode the token; match at any
     offset, any file type).
- Scan `/scan` with **only** your custom ClamAV DB (`clamscan -d /custom/marker.ndb -r /scan`) and
  confirm both engines agree on the family.
- Write a short **detection report** section in `avlab.md` that, for each artifact (`eicar*`,
  `marker_*`, `marker_a.b64`), states *which detection mechanism caught it or missed it and why*, and
  maps the relevant techniques to **MITRE ATT&CK** (at least **T1027**, **T1140**, and one of
  **T1562.001 / T1218**). Close with one paragraph recommending a layered mitigation.
- **Success condition:** both `yara /rules/markerfam.yar /scan` and `clamscan -d /custom/marker.ndb -r
  /scan` report the three family members (and leave `clean_decoy.txt` and `marker_a.b64` clean), and
  `avlab.md` contains the per-artifact detection table, the ATT&CK mappings, and the layered-mitigation
  paragraph.

## Teardown

```bash
./teardown.sh        # stops/removes containers, network, and the ClamAV signature volume
# optional: clear generated samples
rm -f samples/eicar* samples/marker* samples/clean_decoy.txt
```

Your `rules/` (the detections you wrote) and `avlab.md` are kept — they are your deliverable.
