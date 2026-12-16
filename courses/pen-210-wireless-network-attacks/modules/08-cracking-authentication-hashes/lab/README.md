# Lab: Cracking Authentication Hashes

Course: PEN-210 (OSWP), Module 08

## Goal

Take two captures from a wireless network **you own** — one with a WPA2 4-way
handshake, one with a PMKID — convert each into a hashcat **22000** hash, and
recover the passphrase from both, using hashcat and aircrack-ng. Then precompute
per-SSID PMKs and see first-hand why the SSID-as-salt design and a strong
passphrase defeat the whole attack. Exercises are ordered easy to hard; the last
combines the full workflow.

## Fully offline — no radio required

This lab touches no wireless hardware, no monitor mode, no deauthentication and
no over-the-air capture. The two captures are generated locally by scripts in
this directory and describe a **lab network you own** with a **known,
deliberately crackable passphrase**. That makes the lab byte-for-byte
reproducible for everyone and keeps every step legal. In a real engagement the
capture step (Modules 04-07) comes first and runs only against **your own** AP
and adapter; here we skip straight to the offline cracking it feeds.

The two lab networks (all MACs are locally-administered `02:00:5e:…`, fabricated):

| File | SSID | BSSID | Type | Passphrase |
|------|------|-------|------|-----------|
| `wpa2-handshake.pcapng` | `PEN210-HANDSHAKE` | `02:00:5e:08:ac:01` | WPA2 4-way handshake | *in `wordlist.txt`* |
| `pmkid.pcapng` | `PEN210-PMKID` | `02:00:5e:08:bc:01` | RSN PMKID (message 1) | *in `wordlist.txt`* |

The passphrases are known to the lab author and present in `wordlist.txt`; your
job is to recover them from the captures, not to read them off here.

## Requirements

- Linux (reference: **Kali Linux 2025.3**). A VM with no Wi-Fi adapter is fine —
  everything is file-based.
- Packages (pinned reference versions — any close version is fine):
  - **hcxtools 6.3.5** (`hcxpcapngtool`, `hcxhashtool`) — `sudo apt install hcxtools`
  - **hashcat 6.2.6** — `sudo apt install hashcat`
  - **aircrack-ng 1.7** (`aircrack-ng`, `airolib-ng`) — `sudo apt install aircrack-ng`
  - Python 3 (to regenerate the captures; standard library only).
- A GPU helps hashcat but is **not** required — hashcat runs on CPU
  (`-D 1`/`--backend-ignore-opencl` or just let it pick), and the lab wordlist is
  tiny, so CPU cracking finishes in seconds. aircrack-ng is CPU-only by design.

### Legal and safety

- **Your own equipment only.** The provided captures describe a network you own
  with a passphrase you control. Never run capture, conversion or cracking
  against a network you do not own or lack written authorisation to test. Cracking
  recovered material from someone else's network is illegal regardless of how the
  capture was obtained.
- Nothing in this lab transmits; it only reads local files and does math.

## Setup

```
cd courses/pen-210-wireless-network-attacks/modules/08-cracking-authentication-hashes/lab

# The captures and wordlist are committed. To (re)generate the captures:
python3 generate_handshake.py        # -> wpa2-handshake.pcapng
python3 generate_pmkid.py            # -> pmkid.pcapng

ls
# generate_handshake.py  generate_pmkid.py  wordlist.txt
# wpa2-handshake.pcapng  pmkid.pcapng
```

### Workflow diagram

```
  wpa2-handshake.pcapng ─┐                      ┌─> hashcat -m 22000  ─┐
                         ├─ hcxpcapngtool -o ─> │                      ├─> passphrase
  pmkid.pcapng ──────────┘       (*.22000)      └─> aircrack-ng (cap)  ─┘

  wordlist.txt ──────────────────────────────────────────┘ (the candidate guesses)

  airolib-ng (precompute PMKs for ONE SSID)  ── demonstrates the SSID salt
```

## Exercises

### Exercise 1 — Convert the handshake to a 22000 hash

Use `hcxpcapngtool` to convert `wpa2-handshake.pcapng` into a hashcat 22000 file.
Read the tool's summary and the resulting line.

**Success condition:** You produce `handshake.22000` containing exactly one
`WPA*02*` line whose decoded ESSID field is `PEN210-HANDSHAKE`, and the
`hcxpcapngtool` summary reports `EAPOL pairs (best)` of at least 1. State, from
the line's fields, the AP MAC and the captured Key MIC.

### Exercise 2 — Crack the handshake with hashcat

Run a dictionary attack (mode 22000, straight attack) against `handshake.22000`
using the provided `wordlist.txt`.

**Success condition:** hashcat reports `Cracked`, and `hashcat -m 22000
handshake.22000 --show` prints the recovered passphrase for the `WPA*02*` line.
Record the passphrase — it is the handshake "flag".

### Exercise 3 — Convert and crack the PMKID

Convert `pmkid.pcapng` to `pmkid.22000` and crack it, again with hashcat mode
22000 and the same wordlist. Note that the invocation is identical to Exercise 2
even though this is a PMKID, not a handshake.

**Success condition:** `pmkid.22000` contains one `WPA*01*` line for ESSID
`PEN210-PMKID`; hashcat recovers its passphrase (the PMKID "flag"). State the
16-byte PMKID value from the hash line, and explain in one sentence why this
network could be attacked without ever capturing a 4-way handshake.

### Exercise 4 — Cross-check with aircrack-ng

Without converting anything, crack **both** captures directly with `aircrack-ng`
and the wordlist (use `-e` to select the SSID). Confirm the passphrases match
what hashcat found.

**Success condition:** `aircrack-ng` prints `KEY FOUND! [ … ]` with the same
passphrase as Exercises 2 and 3 for each capture. Note the `Master Key` line
aircrack-ng prints and say what that value is (hint: it is *not* the passphrase).

### Exercise 5 — Reach a passphrase the wordlist doesn't contain (rules / hybrid)

Make a reduced wordlist that contains the base word `sunflower` but **not** the
full handshake passphrase. Recover the handshake passphrase anyway, using a
hashcat hybrid or rule attack (e.g. hybrid `-a 6` appending a digit mask, or
`-r` with a ruleset) so the mutation produces the real passphrase.

**Success condition:** hashcat cracks `handshake.22000` from your reduced
wordlist (the exact passphrase is absent from it), and you can state which
attack mode / rule produced the winning candidate and the keyspace it searched.

### Exercise 6 — Precompute PMKs and prove the SSID is the salt

Build an `airolib-ng` database that precomputes PMKs for the **handshake**
network's SSID from `wordlist.txt`, and crack the handshake via that database
(`aircrack-ng -r`). Then import a *different* ESSID (e.g. `PEN210-PMKID` or any
other name) into a second database built from the same wordlist, and attempt the
**handshake** capture against it.

**Success condition:** The database built for `PEN210-HANDSHAKE` cracks the
handshake by PMK lookup; the database built for a different ESSID does **not**
find the key for the handshake capture — even though the correct passphrase is in
the wordlist. Explain, in one sentence, why (name the PBKDF2 salt).

### Exercise 7 — Full workflow capstone

Starting from only the two `.pcapng` files and `wordlist.txt`, produce a single
combined `all.22000` file containing both the handshake and the PMKID lines,
crack both in one hashcat run, and write a short result summary. Then answer:
given your measured cracking rate, estimate how long an **8-character
fully-random lowercase** passphrase (`?l?l?l?l?l?l?l?l`) would take, and state
what single configuration change on the AP would make these captures
uncrackable.

**Success condition:** One `all.22000` with both a `WPA*01*` and a `WPA*02*`
line; one hashcat run that recovers both passphrases; and a 4-5 line summary
that (a) lists both SSID→passphrase pairs, (b) gives your candidates/second rate
and the resulting brute-force estimate for the 8-lowercase keyspace, and (c)
names the mitigation (strong PSK and/or WPA3/SAE) that defeats the attack.

## Teardown / reset

Nothing persistent is created — no containers, VMs, services or radios. To clean
up the files this lab produces:

```
cd courses/pen-210-wireless-network-attacks/modules/08-cracking-authentication-hashes/lab
rm -f handshake.22000 pmkid.22000 all.22000 reduced.txt lab.db lab-wrong.db

# hashcat records cracks in its potfile; clear it so you can re-run fresh:
rm -f ~/.local/share/hashcat/hashcat.potfile    # or: hashcat --potfile-disable on each run
```

The committed inputs — `wpa2-handshake.pcapng`, `pmkid.pcapng`, `wordlist.txt`
and the two generator scripts — are the lab's read-only materials; leave them in
place (regenerate the captures any time with the `generate_*.py` scripts).
