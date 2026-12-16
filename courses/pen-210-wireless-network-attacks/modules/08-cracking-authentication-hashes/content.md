# Cracking Authentication Hashes

Course: PEN-210 (OSWP), Module 08 · Level 200

> By now you can put an adapter in monitor mode (Module 04), read 802.11 frames
> (Modules 05-06), and capture a WPA2 4-way handshake or a PMKID with the
> aircrack-ng suite (Module 07). This module is about the **offline** half of the
> attack: taking that capture, turning it into a hash the cracking tools
> understand, and recovering the WPA/WPA2 pre-shared key (PSK) from it. The over-
> the-air work is already done; nothing here touches a radio. The whole exercise
> is a bet that the network's passphrase is in your wordlist — so the module ends
> by explaining exactly why a strong passphrase (and WPA3/SAE) turns that bet
> into a loss.

## Learning objectives

By the end of this module you will be able to:

1. Explain what secret the WPA/WPA2-Personal 4-way handshake and the PMKID each
   expose, and what the attacker is actually cracking (the **passphrase**, via
   the **PMK**, not the PMK itself).
2. Convert a `.pcap`/`.pcapng`/`.cap` capture into a hashcat **22000** hash file
   with `hcxpcapngtool`, and read the resulting `WPA*01*` (PMKID) and `WPA*02*`
   (EAPOL) lines field by field.
3. Run dictionary, rule-based and mask attacks against a 22000 hash with
   **hashcat** (`-m 22000`), and crack the same material with **aircrack-ng**.
4. Explain why the PMK is **PSK- and SSID-specific**, how that enables
   precomputed-PMK attacks, and why those tables do not generalise across SSIDs.
5. Quantify why passphrase strength defeats dictionary cracking, and state the
   mitigations (strong PSK, WPA3/SAE, PMF) that remove the attack surface.

## Background

### What a handshake capture actually contains

WPA/WPA2-Personal authentication was covered in Modules 03 and 07; the one fact
that matters for cracking is the **key hierarchy**:

```
  passphrase (8-63 ASCII chars)  +  SSID
            |
            |  PBKDF2-HMAC-SHA1(passphrase, SSID, 4096 iterations, 256 bits)
            v
          PMK  (Pairwise Master Key, 256 bits)            <-- what we must find
            |
            |  PRF-512(PMK, "Pairwise key expansion",
            |          min/max of AP & STA MACs, min/max of ANonce & SNonce)
            v
          PTK  (Pairwise Transient Key)
            |  first 128 bits = KCK (Key Confirmation Key)
            v
   KCK signs the EAPOL-Key frames (the Key MIC in messages 2, 3, 4)
```

The 4-way handshake never sends the passphrase or the PMK. What crosses the air,
and what your capture holds, is:

- The **AP MAC** (BSSID) and the **STA MAC** (client) — the two addresses.
- **ANonce** (from the AP in message 1) and **SNonce** (from the STA in message 2).
- A **Key MIC** on messages 2/3/4 — an HMAC over the EAPOL frame, keyed by the
  KCK. This MIC is the verifier.

Because everything except the PMK is public, an offline attacker can take a
candidate passphrase, run it all the way down the hierarchy (PBKDF2 → PMK →
PTK → KCK), recompute the MIC over the captured EAPOL frame, and compare it to
the captured MIC. A match means the candidate passphrase is correct. That loop —
**guess → derive → recompute MIC → compare** — is the entire WPA2 crack. There
is no weakness in the crypto being exploited; only the human-chosen passphrase.

### PMKID: cracking without a handshake

Many APs volunteer a **PMKID** in **message 1** of the handshake, inside an RSN
PMKID key-data element. It is computed as:

```
  PMKID = HMAC-SHA1(PMK, "PMK Name" || AP_MAC || STA_MAC)   truncated to 128 bits
```

The PMKID depends only on the PMK and the two MACs — all of which a single
message 1 reveals. So if an AP returns a PMKID, an attacker needs **no connected
client and no full 4-way handshake**: one association attempt yields everything.
Offline, the crack loop is identical (guess → PMK → recompute PMKID → compare).
This is the "clientless" PMKID attack (Steube, 2018). Not every AP or driver
includes a PMKID, so it is an opportunistic shortcut, not a guarantee — you still
fall back to the 4-way handshake when no PMKID appears.

### Why the PMK is SSID- and PSK-specific

The PMK is `PBKDF2(passphrase, SSID, 4096, 32)`. The **SSID is the PBKDF2 salt**.
Two consequences drive everything in this module:

- The **same passphrase on two different SSIDs produces two different PMKs.** A
  PMK (or a table of PMKs) precomputed for `linksys` is useless against `NETGEAR`.
- **Precomputation is possible but SSID-bound.** You can precompute PMKs for a
  wordlist against a *specific* SSID (hashcat `-m 2500`/`22000` with a hash of
  that SSID, or the classic `airolib-ng` database, or legacy "rainbow tables"
  built for common SSIDs). That shifts the expensive PBKDF2 work to before you
  have the capture — but only for the exact SSID you targeted. There is no
  SSID-independent WPA rainbow table, by design; the salt is the defence.

The 4096-iteration PBKDF2 is also a deliberate **work factor**: every candidate
costs 4096 SHA-1 HMACs, which is why WPA cracking is far slower per guess than,
say, an unsalted MD5. GPUs still manage hundreds of thousands of candidates per
second — fast against weak passphrases, hopeless against strong ones.

### The hashcat 22000 format

Modern tooling standardises on the **hashcat 22000** mode ("WPA-PBKDF2-PMKID+
EAPOL"), which supersedes the older split of 2500 (EAPOL) and 16800 (PMKID). A
22000 file is one line per crackable item, pipe-delimited, with two variants:

```
PMKID line:
  WPA*01*PMKID*MAC_AP*MAC_STA*ESSID*...   (fields after ESSID empty for PMKID)
   |    |   |    |      |       |
   |    |   |    |      |       +-- ESSID in hex
   |    |   |    |      +-- client MAC (hex, no colons)
   |    |   |    +-- AP MAC / BSSID (hex, no colons)
   |    |   +-- the 128-bit PMKID (hex)
   |    +-- 01 = PMKID type
   +-- signature

EAPOL line:
  WPA*02*MIC*MAC_AP*MAC_STA*ESSID*ANONCE*EAPOL*MESSAGEPAIR
         |                          |      |     |
         |                          |      |     +-- which M-pair + flags (e.g. 00/01/02)
         |                          |      +-- the EAPOL frame bytes (MIC zeroed)
         |                          +-- ANonce (hex)
         +-- the captured Key MIC (hex);  02 = EAPOL type
```

You almost never hand-build these — `hcxpcapngtool` extracts them from a capture
— but you must be able to read them: the ESSID field tells you *which network*
a line is for, and the `WPA*01*` vs `WPA*02*` prefix tells you whether you are
cracking a PMKID or an EAPOL handshake.

## Technique walkthroughs

Reference environment: **Kali Linux 2025.3**, with **hcxtools 6.3.5**
(`hcxpcapngtool`), **hashcat 6.2.6**, and **aircrack-ng 1.7**. Install the
converter with `sudo apt install hcxtools`. Exact point versions are not
critical, but the 22000 format and the flags below have been stable across these
releases. All captures below are files you generated for a network **you own**
(see the lab); nothing here requires a radio.

### Technique 1 — Convert a capture to a 22000 hash

`hcxpcapngtool` reads `.pcapng`, `.pcap` and `.cap` and writes 22000 lines for
every handshake and PMKID it can reconstruct:

```
$ hcxpcapngtool -o handshake.22000 wpa2-handshake.pcapng
...
summary capture file
--------------------
file name................: wpa2-handshake.pcapng
...
EAPOL messages (total)...........: 4
EAPOL pairs (best).................: 1
...
$ cat handshake.22000
WPA*02*1a98c0ae808d4161f0dca259da98f176*02005e08ac01*02005e08ac02*50454e3231...*aaaa...*0203007602...*02
```

For a PMKID capture:

```
$ hcxpcapngtool -o pmkid.22000 pmkid.pcapng
...
PMKID (total)......................: 1
PMKID (best).......................: 1
$ cat pmkid.22000
WPA*01*7fab0540c7bd586744146827ebe4165b*02005e08bc01*02005e08bc02*50454e3231302d504d4b4944***
```

Read the output summary: "EAPOL pairs (best)" or "PMKID (best)" greater than
zero means you have something crackable. A capture with a beacon but zero best
pairs/PMKID is not crackable — you did not catch enough of the exchange (go back
to the capture step in Module 07). `hcxpcapngtool` also deduplicates and can
filter by ESSID/BSSID; by default it emits every network it found, so inspect
the ESSID field (decode the hex) and keep only the line for your target.

> Legacy note: you may still meet `.cap` files and `cap2hccapx`/`hccapx` (hashcat
> mode 2500) in older write-ups. 22000 is the current format; use it. If you have
> only aircrack-ng's older tooling, `aircrack-ng` itself can crack the `.cap`
> directly (Technique 4).

### Technique 2 — Dictionary attack with hashcat

The core attack. Mode **22000** auto-detects PMKID vs EAPOL lines in the file:

```
$ hashcat -m 22000 handshake.22000 wordlist.txt
...
WPA*02*...:sunflower2026
...
Status...........: Cracked
```

Show the recovered key explicitly with `--show`:

```
$ hashcat -m 22000 handshake.22000 --show
...*02:sunflower2026
```

Key flags:

- `-m 22000` — the WPA mode.
- `-a 0` — straight (dictionary) attack; the default.
- `-w 3` — workload profile (higher = more GPU, less responsive desktop).
- `--status --status-timer 10` — periodic progress for long runs.
- `-o cracked.txt` — write results to a file.
- `--potfile-path` — hashcat records cracked hashes in its potfile; a second run
  will say "All hashes found in potfile" and `--show` the result. Use
  `--potfile-disable` to force a fresh run during practice.

The very same file and mode crack a PMKID line — no change in invocation:

```
$ hashcat -m 22000 pmkid.22000 wordlist.txt --potfile-disable
WPA*01*...:copperlizard7
```

### Technique 3 — Rules and masks: widening the search

A raw wordlist only ever tries words you already have. Two ways to reach
passwords that are *close* to a word:

**Rule-based (`-r`)** mutates each wordlist entry with a rule file (leetspeak,
appended digits, capitalisation). Kali ships rule sets under
`/usr/share/hashcat/rules/`:

```
$ hashcat -m 22000 handshake.22000 wordlist.txt -r /usr/share/hashcat/rules/best64.rule
```

`best64.rule` turns `sunflower` into `sunflower1`, `Sunflower`, `sunflow3r`,
`sunflower!`, etc. — cheap, high-yield, the first thing to try after a plain
dictionary run fails.

**Mask / brute-force (`-a 3`)** enumerates a defined keyspace with placeholders
(`?l` lower, `?u` upper, `?d` digit, `?s` symbol, `?a` all). WPA PSKs are at
least 8 characters, so pure brute force is usually hopeless — but masks shine
when you *know the pattern* (vendor default formats, a phone number, a known
prefix):

```
# eight lowercase letters: 26^8 ~ 2.1e11 candidates
$ hashcat -m 22000 handshake.22000 -a 3 ?l?l?l?l?l?l?l?l

# known prefix "wifi" + four digits:
$ hashcat -m 22000 handshake.22000 -a 3 wifi?d?d?d?d
```

Combine a wordlist with a mask using hybrid modes `-a 6` (word+mask) and `-a 7`
(mask+word), e.g. `wordlist.txt ?d?d` to append two digits to every word.

### Technique 4 — Cracking with aircrack-ng

aircrack-ng cracks the capture directly (no conversion), CPU-only, which is handy
when you have no GPU or only the suite installed. It handles both a 4-way
handshake and a PMKID in a `.cap`/`.pcap`/`.pcapng`:

```
$ aircrack-ng -w wordlist.txt -e PEN210-HANDSHAKE wpa2-handshake.pcapng
...
                 KEY FOUND! [ sunflower2026 ]

   Master Key     : 58 67 D8 9E A5 04 63 A6 94 67 32 30 B2 D2 87 8A
                    E7 C5 5A D1 0F 56 84 E3 2F 80 0D F1 94 A2 A4 91
```

- `-w` — wordlist(s), comma-separated, or `-` to read candidates on stdin (lets
  you pipe from a generator: `crunch ... | aircrack-ng -w - ...`).
- `-e <ESSID>` — target by SSID (or `-b <BSSID>` by MAC) when the capture holds
  more than one network.
- The printed **Master Key** is the PMK; aircrack-ng reports it as a by-product,
  but the recoverable secret is the passphrase on the `KEY FOUND!` line.

aircrack-ng is simpler and dependency-free, but CPU PBKDF2 is orders of magnitude
slower than hashcat on a GPU. Use aircrack-ng for quick checks and small
wordlists; use hashcat for anything rules- or mask-heavy.

### Technique 5 — Precomputing PMKs (PSK/SSID-specific)

Because the PMK depends only on passphrase + SSID, you can pay the PBKDF2 cost
*once per SSID* and reuse it. The classic aircrack-ng tool is `airolib-ng`:

```
$ echo "PEN210-HANDSHAKE" > essids.txt
$ airolib-ng lab.db --import essid essids.txt
$ airolib-ng lab.db --import passwd wordlist.txt
$ airolib-ng lab.db --batch            # precompute PMKs for that ESSID
$ aircrack-ng -r lab.db wpa2-handshake.pcapng
```

Now every capture for `PEN210-HANDSHAKE` cracks at lookup speed instead of
re-running PBKDF2. hashcat offers the same idea per-mode and can export PMKs.
The point to internalise: **the table is bound to that one SSID.** Rename the
network and the table is worthless — the SSID-as-salt design is exactly what
stops attackers from shipping a universal WPA rainbow table, and it is why
common/default SSIDs (which *do* have prebuilt tables online) are riskier than
unique ones. Precomputation trades disk and up-front compute for speed; it never
weakens a strong passphrase, which simply will not be in the wordlist.

## Tools reference

| Tool (version) | Purpose | Key flags | One-line example |
|----------------|---------|-----------|------------------|
| `hcxpcapngtool` (hcxtools 6.3.5) | Capture → 22000 hash | `-o <file>`, `--all`, `-E` (wordlist of seen strings) | `hcxpcapngtool -o h.22000 cap.pcapng` |
| `hashcat` (6.2.6) | GPU cracking | `-m 22000`, `-a 0\|3\|6\|7`, `-r`, `-w`, `--show`, `--potfile-disable` | `hashcat -m 22000 h.22000 wl.txt -r best64.rule` |
| `aircrack-ng` (1.7) | CPU cracking from capture | `-w`, `-e`, `-b`, `-r <db>` | `aircrack-ng -w wl.txt -e MyAP cap.pcapng` |
| `airolib-ng` (1.7) | Precompute per-SSID PMKs | `--import essid\|passwd`, `--batch` | `airolib-ng db --batch` |
| `hcxhashtool` (hcxtools) | Filter/inspect 22000 files | `--essid-list`, `--mac-ap`, `-i`/`-o` | `hcxhashtool -i h.22000 --essid=MyAP -o only.22000` |
| `hashcat --stdout` | Preview a rule/mask keyspace | (with `-r` or `-a 3`) | `hashcat --stdout wl.txt -r best64.rule` |

## Common pitfalls

- **Capture has no crackable pair.** `hcxpcapngtool` prints "EAPOL pairs (best):
  0" and "PMKID (best): 0". A beacon alone is not enough; you need M1+M2 (or
  M2+M3) for the handshake, or an M1 that actually carried a PMKID. Re-capture.
- **Cracking the wrong network.** A capture can hold several SSIDs. `hashcat`
  will try every line; make sure the line you care about is present and filter
  with `hcxhashtool --essid` or `aircrack-ng -e`/`-b`. Decode the hex ESSID field
  to confirm.
- **Forgetting the SSID is the salt.** Reusing a PMK/airolib-ng table against a
  different SSID silently fails to find anything — not because the passphrase is
  wrong, but because the PMK was computed for the wrong salt.
- **The potfile "lies".** A second hashcat run says "All hashes found in potfile"
  and seems instant — it is just recalling an earlier crack. Use `--show`, or
  `--potfile-disable` when you want a genuine fresh run (e.g. timing practice).
- **Expecting brute force to beat a strong PSK.** An 8+ character
  mixed-class passphrase (or a passphrase not in any wordlist) is not going to
  fall to `-a 3`. Know when to stop; cracking is a wordlist bet, not a
  cryptographic break.
- **Wrong hashcat mode.** Old guides say `-m 2500` (hccapx) or `-m 16800`
  (PMKID). Those still exist but 22000 unifies both — convert with
  `hcxpcapngtool`, not the retired `cap2hccapx`.
- **PBKDF2 is slow on CPU.** A big rules/mask run under aircrack-ng can take days
  where hashcat on a GPU takes minutes. Match the tool to the job.

## Detection and mitigation

The crack itself is **offline and silent** — once the attacker has the capture,
nothing you do on the network can detect the guessing. Defence therefore has to
make the capture worthless or stop it being usable:

- **Passphrase strength is the whole game.** The attack only ever recovers a
  passphrase that is in the attacker's wordlist (possibly after rules). A
  **long, random, non-dictionary PSK** (a 20+ character passphrase, or a random
  string) is effectively uncrackable by dictionary/rule attacks, and pure brute
  force against PBKDF2-4096 at WPA's 8-char minimum is infeasible. This is the
  single most effective control. Avoid default/ISP-assigned PSKs with known
  formats, and avoid common SSIDs for which precomputed tables exist.
- **WPA3-Personal / SAE** replaces the PSK handshake with **Simultaneous
  Authentication of Equals** (a dragonfly PAKE). SAE is a *balanced* exchange:
  no PMK-derived verifier is sent that can be taken offline, so a passive capture
  (or a PMKID) no longer yields anything to crack. SAE also forces an online,
  interactive guess per attempt, defeating the whole offline model. This is the
  structural fix; the handshake/PMKID attack simply does not apply to SAE.
- **Disable PMKID where it is not needed.** Many APs expose a setting to stop
  advertising the PMKID (or to disable 802.11r/roaming caching that leaks it).
  Removing the PMKID closes the clientless shortcut, though it does not protect
  the 4-way handshake itself.
- **Protected Management Frames (802.11w / PMF)** — mandatory under WPA3 — block
  the forged deauthentication that attackers use to *force* a client to
  reconnect and so produce a fresh handshake to capture (Module 07). PMF does not
  stop a patient attacker from catching a natural handshake, but it removes the
  easy on-demand capture.
- **WIDS/WIPS signals point upstream, not at the crack.** A monitoring system can
  catch the *capture-enabling* activity — deauth floods, repeated association
  attempts to pull PMKIDs, rogue/evil-twin APs (later modules) — even though the
  offline cracking is invisible. Alert on deauth storms and anomalous
  association churn.

Operator's summary: you are not breaking WPA2's crypto, you are guessing a human
secret. Every mitigation above either makes that secret unguessable (strong PSK),
removes the guessable material from the air (SAE/WPA3, disable PMKID), or raises
the cost of obtaining a capture (PMF).

## Key takeaways

- The handshake/PMKID crack recovers the **passphrase**, via the key hierarchy
  `passphrase+SSID → PBKDF2 → PMK → PTK → KCK → MIC`. Only the human passphrase
  is weak; the crypto is not being broken.
- A capture exposes the MACs, nonces and a MIC (handshake) or a PMKID. The
  offline loop is **guess → derive PMK → recompute MIC/PMKID → compare**.
- **PMKID** needs no client and no full handshake — one message 1 can be enough.
- Standardise on **hashcat mode 22000**; produce it with `hcxpcapngtool -o`.
  `aircrack-ng` cracks captures directly, CPU-only.
- The PMK is **SSID-salted**, so precomputation (`airolib-ng`, tables) is
  per-SSID and never universal; unique SSIDs and strong PSKs defeat it.
- Structural defence is **WPA3/SAE** (no offline-crackable material) plus a
  strong passphrase; **PMF** removes easy on-demand handshake capture.

## Further reading

- hashcat wiki: *cracking WPA/WPA2*, mode 22000, hcxtools workflow —
  https://hashcat.net/wiki/doku.php?id=cracking_wpawpa2
- hcxtools / hcxdumptool project (hcxpcapngtool usage) —
  https://github.com/ZerBea/hcxtools
- J. Steube, "New attack on WPA/WPA2 using PMKID" (hashcat forums, 2018) —
  https://hashcat.net/forum/thread-7717.html
- aircrack-ng documentation: *aircrack-ng*, *airolib-ng* —
  https://www.aircrack-ng.org/documentation.html
- IEEE Std 802.11-2020 §12.7 (4-way handshake, PTK/PMK derivation), §12.4 (SAE),
  §12.6 (PMF) — https://standards.ieee.org/
- RFC 2898 (PBKDF2) — https://www.rfc-editor.org/rfc/rfc2898
- Wi-Fi Alliance, *WPA3 Specification* — https://www.wi-fi.org/
- MITRE ATT&CK: T1110 (Brute Force), T1557.004 (AiTM: Evil Twin),
  T1040 (Network Sniffing) — https://attack.mitre.org/
