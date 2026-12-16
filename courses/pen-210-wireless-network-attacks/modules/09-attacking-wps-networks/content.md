# Attacking WPS Networks

Course: PEN-210 (OSWP), Module 09 · Level 200

> You can already survey an air space and read 802.11 management frames
> (Modules 05-06), and you know that WPA/WPA2-Personal ultimately rests on a
> human-chosen passphrase that you attack **offline** (Module 08). This module is
> about a different door into the same network: **Wi-Fi Protected Setup (WPS)**, a
> convenience feature bolted onto WPA/WPA2 that, in its external-registrar PIN
> form, can hand out the WPA passphrase after only ~11,000 guesses — regardless of
> how strong that passphrase is. The point of the module is to understand *why*
> that is true (the keyspace math and the entropy failures), to **recognise
> WPS-enabled APs from their beacons**, and to **shut the feature off**. The
> hands-on work is deliberately offline enumeration and defence, not a brute-force
> cookbook.

## Learning objectives

By the end of this module you will be able to:

1. Explain what WPS is, the problem it was meant to solve, and its four
   registration methods (PIN, PBC, NFC, USB) and which of them is dangerous.
2. Derive the external-registrar PIN **keyspace collapse** from first principles —
   why an 8-digit PIN is not a 10^8 secret but at most **11,000** online guesses —
   and explain why this defeats even a strong WPA2 passphrase.
3. Explain, at a conceptual level, why the offline **"Pixie-Dust"** weakness works
   (weak or predictable `E-S1`/`E-S2` nonce entropy from poor RNG in some vendor
   implementations) without treating it as a step-by-step attack recipe.
4. Identify WPS-enabled APs from captured beacon frames by reading the **WPS
   information element** — Version, Wi-Fi Protected Setup State, Config Methods,
   and AP Setup Locked — and distinguish PIN-exposed, locked, and PBC-only APs.
5. Name the standard tools a learner will read about (`wash`, `reaver`, `bully`),
   state what each does, and — the real goal — **detect and disable WPS** and
   choose structural mitigations (WPA3/SAE, firmware updates).

## Background

### What WPS is and why it exists

**Wi-Fi Protected Setup (WPS)** is a Wi-Fi Alliance feature (2006/2007; the
underlying spec is "Wi-Fi Simple Configuration", WSC) designed to let
non-technical users join a device to a WPA/WPA2-Personal network *without typing
the passphrase*. The idea: press a button or enter a short PIN, and the device
and AP run a short **Registration Protocol** that transfers the real network
credential (the WPA PSK) automatically.

WPS does not replace WPA/WPA2 — it sits **on top** of it. The network is still a
normal WPA2-PSK network with its own passphrase; WPS is just an alternate,
"easier" way to obtain that passphrase. That is exactly why WPS is dangerous:
**a weakness in WPS leaks the WPA2 passphrase itself**, and from then on the
attacker simply associates as a normal client. The strength of your passphrase is
irrelevant if WPS hands it out.

In WPS terms there are three roles:

- **Enrollee** — the device that wants to join (laptop, printer, camera).
- **Registrar** — the entity that holds the credential and can issue it. An
  **internal registrar** is the AP itself; an **external registrar** is a
  separate device (classically a Windows "Connect to a network" dialog) that
  authenticates to the AP with the PIN and is then *given* the network settings.
- **AP (Authenticator)** — the access point.

### The four registration methods

| Method | How it works | Risk |
|--------|--------------|------|
| **PIN (external registrar)** | An 8-digit PIN authenticates a registrar to the AP; the AP returns the network config. The PIN may be on a label, a display, or typed on a keypad. | **The dangerous one.** Remotely guessable; the whole module is about this. |
| **PIN (internal registrar)** | The enrollee's PIN is typed into the AP's admin page. | Lower exposure (requires AP access) but same PIN weaknesses. |
| **PBC (Push-Button Configuration)** | User presses a physical/virtual button on both devices; a ~120-second window allows one enrollee to join. No PIN. | Limited: a short physical-presence window, no remotely guessable secret. "Push-button race" is the only real concern. |
| **NFC** | Credential transferred by tapping an NFC token/device. | Requires physical proximity; little remote exposure. |
| **USB (out-of-band)** | Credential written to a USB flash drive and carried over (deprecated/rare). | Physical only. |

The exam-relevant takeaway: **the external-registrar PIN method is the attack
surface.** PBC, NFC and USB require physical presence or a button press and do not
expose a remotely brute-forceable secret. When this module (and the tools) talk
about "attacking WPS", they almost always mean the external-registrar PIN.

### The design flaw: how the 8-digit PIN collapses

This is the core OSWP learning point, published by Stefan Viehböck in December
2011. An 8-digit decimal PIN *looks* like it has 10^8 = 100,000,000 values. Two
design decisions destroy that:

**1. The last digit is a checksum.** The 8th digit is a function (a mod-10
Luhn-style checksum) of the first seven. It carries **no independent entropy**, so
there are only 10^7 = 10,000,000 real PINs.

**2. The PIN is verified in two independent halves.** During the Registration
Protocol, the AP checks the first half of the PIN and the second half **at
different steps**, and tells the enrollee whether the *first half* was correct
before the second half is ever validated:

```
   Enrollee (acting as external registrar)            AP (internal registrar)
   ------------------------------------               -----------------------
   ... EAP-WSC M1 / M2 (nonces, DH) ...
   M3  ---- proves knowledge of 1st half (digits 1-4) ---->
                              <---- M4  (AP: 1st half OK)    OR  NACK (1st half wrong)
   M5  ---- proves knowledge of 2nd half (digits 5-8) ---->
                              <---- M6  (AP: 2nd half OK)    OR  NACK (2nd half wrong)
   M7  ---- AP releases network credential (the WPA PSK) -->
```

Because a **NACK after M4 vs after M6** tells the attacker which half was wrong,
the two halves can be guessed **independently and added, not multiplied**:

```
   first half  : 4 digits                      -> 10^4 = 10,000 guesses (worst case)
   second half : 3 digits + 1 checksum digit   -> 10^3 =  1,000 guesses (worst case)
   ------------------------------------------------------------------------
   worst-case total                            -> 10,000 + 1,000 = 11,000 guesses
```

So the real keyspace is at most **11,000** online attempts — roughly **9,000x
smaller** than 10^8. On an AP that does not rate-limit or lock out, 11,000 WPS
exchanges take hours, not years, and the AP then hands back the actual WPA2
passphrase. *This is why WPS can defeat an otherwise uncrackable PSK.* (You will
reproduce this calculation by hand and with a script in the lab — Exercise 3.)

### The offline "Pixie-Dust" weakness (conceptual)

Even 11,000 online guesses can be slowed by AP lockouts. **Pixie-Dust** (Dominique
Bongard, 2014) is worse: in vulnerable implementations the PIN can be recovered
from a **single** WPS exchange — essentially offline — making lockouts moot.

Why it works, at a conceptual level: during M1-M3 the AP commits to two secret
nonces, **E-S1** and **E-S2**, by sending hashes (`E-Hash1`, `E-Hash2`) that bind
those nonces to the two PIN halves and to Diffie-Hellman public keys. The security
of the scheme assumes `E-S1` and `E-S2` are **unpredictable** (high-entropy random
values). In several vendor chipsets they were not:

- some implementations generated `E-S1`/`E-S2` from a **weak PRNG** (e.g. a
  linear-congruential generator) seeded from an easily guessed value such as boot
  time, or
- some set `E-S1 = E-S2 = 0`, or derived them from the same seed already revealed
  in the exchange.

When the nonces are predictable, an attacker who captures one M1-M3 exchange can
reconstruct `E-S1`/`E-S2` offline and then solve the two hashes for the two PIN
halves — recovering the PIN (and hence the PSK) **without any online guessing and
without tripping any lockout**. The root cause is a **random-number-generation
failure**, not a flaw in the hash functions. That is the whole conceptual lesson:
WPS's security leaned on nonce entropy that specific implementations failed to
provide. (We deliberately do not walk through the algebra as an attack recipe —
the defensive point is that affected chipsets need firmware updates or WPS
disabled.)

### Spotting WPS in the air: the WPS information element

WPS announces itself in **beacon** and **probe-response** frames via a
**vendor-specific information element** (element ID **221**) with:

- **OUI** `00:50:F2` and **OUI type** `0x04` (this pair *is* the WPS/WSC marker),
  followed by a series of **TLV attributes** (2-byte big-endian type, 2-byte
  big-endian length, value).

The attributes you care about for enumeration:

| Attribute (type) | Meaning | Values you will read |
|------------------|---------|----------------------|
| **Version** (`0x104A`) | WPS version | `0x10` = 1.0, `0x20` = 2.0 (2.0 also carries a "Version2" sub-element) |
| **Wi-Fi Protected Setup State** (`0x1044`) | Is the AP configured? | `0x01` Not Configured, `0x02` Configured |
| **AP Setup Locked** (`0x1057`) | Has the AP locked out external-registrar PIN? | present + `0x01` = **locked** (often omitted when unlocked) |
| **Config Methods** (`0x1008`) | Which methods the AP offers (bitmask) | see below |
| **Selected Registrar** (`0x1041`) | Is a registrar currently active? | bool |
| **Device Password ID** (`0x1012`) | Which credential is in use | `0x0000` = PIN, `0x0004` = PBC |

**Config Methods** is a 16-bit bitmask. The bits that tell you a **PIN** method is
exposed:

```
   0x0001 USBA           0x0010 External NFC      0x0080 Push-Button (PBC)
   0x0002 Ethernet       0x0020 Internal NFC      0x0100 Keypad   <- PIN
   0x0004 Label  <- PIN  0x0040 NFC interface
   0x0008 Display <- PIN
```

A value like `0x018c` = `0x0004 | 0x0008 | 0x0080 | 0x0100` means Label + Display +
Push-Button + **Keypad** — i.e. the PIN (external-registrar) method is on. A value
of `0x0080` is **Push-Button only** — far lower risk. Reading these three fields —
**is there a WPS IE at all? is it locked? does Config Methods include a PIN
method?** — is exactly how `wash` classifies an AP, and it is what you will do by
hand with `tshark` in the lab.

```
   Beacon frame
     IE 0  (SSID)        "PEN210-WPS-OPEN"
     IE 1  (Rates)
     IE 3  (DS/channel)  6
     IE 48 (RSN)         WPA2-PSK / CCMP
     IE 221 (Vendor)     OUI 00:50:F2 type 04  <-- WPS IE
                           Version            0x10
                           WPS State          0x02 (Configured)
                           Config Methods     0x018c (... Keypad -> PIN exposed)
                           (no AP Setup Locked attribute -> not locked)
```

## Technique walkthroughs

Reference environment: **Kali Linux 2025.3**, with **Wireshark/tshark 4.2.x**,
**scapy 2.6.1** (for the offline capture generator), and the **reaver 1.6.6**
package (which provides `wash` and `reaver`) and **bully 1.4** available to read
about. Every command below runs against a capture **file** you generated for
networks **you own** (see the lab) — nothing here transmits, de-authenticates, or
touches a real AP. Live-radio equivalents are flagged and gated.

### Technique 1 — Enumerate WPS from a capture with tshark

The hardware-free way to find WPS APs is to read the WPS IE straight out of a
capture. A beacon that advertises WPS matches the display filter `wps` (on some
tshark builds use the always-present field `wps.version` instead of the bare
protocol name):

```
$ tshark -r wps-survey.pcap -Y wps.version \
         -T fields -e wlan.ssid -e wlan.bssid \
         -e wps.wifi_protected_setup_state \
         -e wps.ap_setup_locked -e wps.config_methods | sort -u
50454e3231302d5750532d4f50454e      02:00:5e:09:a0:01            0x018c
50454e3231302d5750532d4c4f434b4544  02:00:5e:09:a0:02  0x01      0x018c
50454e3231302d5750532d504243        02:00:5e:09:a0:03            0x0080
```

Read it off: the SSID field comes back as hex (decode it:
`50454e3231302d5750532d4f50454e` = `PEN210-WPS-OPEN`). The first AP advertises
WPS, has **no** `ap_setup_locked` value (unlocked), and Config Methods `0x018c`
include the keypad — **PIN exposed**. The second is the same but `ap_setup_locked =
0x01` — **locked**. The third is `0x0080` — **push-button only**. Any AP *not*
listed by the `wps` filter (here, `PEN210-NO-WPS`) has no WPS IE at all — WPS is
off. Use `tshark -V` on a single frame to see every WPS attribute named in full.

### Technique 2 — The same enumeration with `wash` (reading a file)

`wash` (shipped with reaver) is the standard WPS scanner. Normally it listens on a
monitor-mode interface, but it will also **read a pcap** with `-f`, which keeps the
whole exercise offline:

```
$ wash -f wps-survey.pcap
BSSID              Ch  dBm  WPS  Lck  Vendor    ESSID
02:00:5e:09:a0:01   6  -42  1.0  No   ...       PEN210-WPS-OPEN
02:00:5e:09:a0:02   1  -55  1.0  Yes  ...       PEN210-WPS-LOCKED
02:00:5e:09:a0:03  11  -61  1.0  No   ...       PEN210-WPS-PBC
```

`wash` lists only WPS-advertising APs; the **Lck** column is the AP Setup Locked
flag you also read by hand in Technique 1. (On a live radio you would run
`sudo wash -i wlan0mon`; the `-f` file mode is the offline substitute used in the
lab. If `wash` is not packaged on your system, Technique 1 with `tshark` gives you
the same information.)

### Technique 3 — Reading the keyspace: why 11,000, not 10^8

This is an analysis technique, not a tool run. Given a WPS-PIN-exposed AP, the
number that matters is **how many online guesses** the external-registrar method
requires. The lab ships `wps_keyspace.py`, which just prints the derivation from
Background:

```
$ python3 wps_keyspace.py
...
  first half  (4 digits)           : 10^4 =       10,000
  second half (3 digits + checksum): 10^3 =        1,000
  worst-case total                 :              11,000
Reduction vs naive 10^8            : 9,091x smaller
ANSWER - worst-case PIN attempts   : 11000
```

Internalise the three steps — **10^8 → 10^7 (checksum) → 11,000 (two halves)** —
because being able to explain *why* WPS is weak (not just that a tool exists) is
the assessable skill here.

### Technique 4 — What `reaver` and `bully` do (read, don't run)

You will read about these in every WPS write-up. Understand what they are for;
the lab does **not** run them against any network.

- **`reaver`** automates the external-registrar **online PIN brute force**: it
  associates to the AP, walks the Registration Protocol, submits PIN halves, reads
  the M4/M6-vs-NACK responses to confirm each half, and on success prints the
  recovered WPS PIN **and the WPA PSK**. It also implements **Pixie-Dust**
  (`reaver -K 1` / via the bundled `pixiewps`) to attempt the offline nonce-based
  recovery against vulnerable chipsets.
- **`bully`** is an independent re-implementation of the same online PIN attack,
  often more robust against flaky APs and lockouts; same goal, same output.
- **`pixiewps`** takes the nonce/hash values from a single captured exchange and
  attempts the offline Pixie-Dust PIN recovery.

The key operational facts for the defender: a running PIN attack is **noisy and
online** — it generates a stream of WPS EAP exchanges and repeated M4/M6 **NACKs**
and registrar associations from one MAC. That is precisely the telemetry you will
learn to detect and rate-limit in *Detection and mitigation*. (A live PIN attack
against your own isolated AP is described in the lab only as an **optional,
hardware-gated** exercise with no turnkey walkthrough.)

## Tools reference

| Tool (version) | Purpose | Key flags | One-line example |
|----------------|---------|-----------|------------------|
| `tshark` (4.2.x) | Read WPS IE fields from a capture | `-Y wps`, `-T fields -e wps.*`, `-V` | `tshark -r cap.pcap -Y wps -T fields -e wlan.bssid -e wps.config_methods` |
| `wash` (reaver 1.6.6) | List WPS APs (live or from file) | `-i <mon>`, `-f <pcap>`, `-a` (all), `-j` | `wash -f wps-survey.pcap` |
| `wps_keyspace.py` (lab) | Derive the 11,000 keyspace | (none) | `python3 wps_keyspace.py` |
| `generate_wps_capture.py` (lab, scapy 2.6.1) | Build the offline WPS beacon capture | `[outfile]` | `python3 generate_wps_capture.py` |
| `reaver` (1.6.6) | *(read-only in this module)* online PIN brute force + Pixie-Dust | `-i`, `-b`, `-K` | — (not run against any network here) |
| `bully` (1.4) | *(read-only)* alternative online PIN brute force | `-b`, `-c` | — |
| `pixiewps` (1.4.x) | *(read-only)* offline Pixie-Dust PIN recovery | `-e -r -s -z -a -n` | — |

## Common pitfalls

- **Thinking a strong PSK protects you.** WPS-PIN bypasses the passphrase entirely:
  it *returns* the PSK after ~11,000 guesses. A 30-character random PSK with WPS-PIN
  enabled is still exposed. WPS, not the PSK, is the weak link.
- **Confusing WPS state with WPS presence.** `Wi-Fi Protected Setup State =
  Configured (0x02)` does **not** mean "secure" — it just means the AP has a
  credential set. The thing that matters for attack surface is whether a **WPS IE
  exists at all** and whether **Config Methods include a PIN method** while **AP
  Setup Locked** is absent/clear.
- **Reading "Locked = Yes" as "safe".** AP Setup Locked slows the *online* PIN
  attack, but many lockouts are temporary (auto-clearing after a timeout) or can be
  reset by a forced reboot, and **Pixie-Dust may not need online guessing at all**.
  Locked is a mitigation, not a fix.
- **Assuming PBC is the same risk as PIN.** Push-Button-only (`Config Methods =
  0x0080`, no keypad/label/display) has no remotely guessable secret. Treat
  PIN-exposed and PBC-only APs differently.
- **Expecting the SSID in plain text from `-T fields -e wlan.ssid`.** tshark emits
  it as hex; decode it. Or filter per-SSID with a display filter.
- **Believing every chipset is Pixie-Dust-vulnerable.** It is implementation-
  specific (a vendor RNG failure). Some APs are immune; others were fixed by
  firmware. You cannot tell from the beacon alone — which is the argument for just
  disabling WPS.

## Detection and mitigation

WPS is one of the rare cases where the mitigation is blunt and effective:
**turn it off.** The feature's security depends on properties (short-PIN entropy,
two-half secrecy, nonce randomness) that it structurally fails to provide.

**Disable WPS entirely — the primary control.**
- In the AP admin UI, disable **all** WPS methods (PIN *and* PBC). On many
  consumer APs "disabling the PIN" still leaves PBC or the external registrar
  partially active, so confirm with a survey: after disabling, re-capture and
  verify there is **no WPS IE (element 221, OUI 00:50:F2 type 04)** in your
  beacons — `wash -f` / the `wps` tshark filter should return nothing for your AP.
- Audit this across *every* AP you own; the lab's Exercise 4 is exactly this
  inventory step. Enterprise WLAN controllers have a global toggle — use it.

**If WPS is genuinely required, allow only PBC.**
- Push-Button Configuration has no remotely guessable secret; its only risk is the
  ~120-second push-button window (a "PBC race" where an attacker holding a button
  nearby could join). Confirm Config Methods advertise **only** `0x0080`
  (push-button) with **no** Label/Display/Keypad bits, and never enable the
  external registrar.

**AP lockout / rate-limiting — understand its limits.**
- WPS 2.0 mandated a **lockout** after repeated failed PIN attempts (the
  **AP Setup Locked** flag). This slows `reaver`/`bully` but is **not** a cure:
  lockouts are often temporary, some implementations reset on reboot, lockout
  thresholds vary wildly, and — crucially — **Pixie-Dust can recover the PIN from a
  single exchange**, never triggering a lockout at all. Rate-limiting is defence in
  depth, not the fix.

**Prefer WPA3-Personal / SAE.**
- WPA3-Personal replaces the PSK handshake with **SAE** (Simultaneous
  Authentication of Equals), a balanced PAKE that removes the offline-crackable
  material targeted in Module 08. WPS was designed for the WPA2-PSK world; moving to
  WPA3-SAE (and the transition modes) both removes the PSK-cracking exposure and is
  the natural moment to drop legacy WPS. Pair with **PMF (802.11w)**, mandatory
  under WPA3, to block the forced de-authentication attackers use to pull clients
  and exchanges.

**Patch Pixie-Dust-vulnerable chipsets.**
- Pixie-Dust is a per-vendor RNG failure. Apply AP/firmware updates — many vendors
  shipped fixes that either hardened the `E-S1`/`E-S2` nonce generation or removed
  the external-registrar PIN method. If no fix exists for a device, disabling WPS is
  the only safe option; if the device cannot disable WPS at all, replace it.

**Monitor for WPS brute-force activity.**
- A WIDS/WIPS (or Kismet, Module 14) can flag the signature of an online PIN
  attack: a single client MAC driving a **stream of WPS EAP (EAP-WSC)
  registration attempts**, repeated **M4/M6 failures / NACKs**, and repeated
  external-**registrar association attempts** against one BSSID. Alert on
  repeated WPS EAPOL-WSC failures from one source, and on any WPS registrar
  activity on APs where WPS should be disabled (there should be none). Note the
  blind spot: **Pixie-Dust is largely offline** — the attacker may capture one
  exchange and leave — so monitoring complements, but does not replace, disabling
  WPS.

Operator's summary: WPS-PIN turns a strong WPA2 passphrase into an ~11,000-guess
(or, with Pixie-Dust, single-capture) problem, independent of passphrase strength.
There is no configuration that makes external-registrar PIN safe. Disable WPS,
verify from a survey that the WPS IE is gone, allow only PBC if you truly must,
move to WPA3/SAE, and keep firmware current.

## Key takeaways

- **WPS sits on top of WPA/WPA2** and can leak the **WPA PSK itself**, so a strong
  passphrase does not protect a WPS-PIN-enabled AP.
- Only the **external-registrar PIN** method is remotely dangerous; **PBC, NFC and
  USB** require physical presence or a button press.
- The PIN keyspace collapses **10^8 → 10^7 (checksum) → 11,000** because the AP
  validates the PIN in **two independently confirmable halves**. 11,000 online
  guesses is hours of work against an unprotected AP.
- **Pixie-Dust** can recover the PIN from a **single** exchange when a vendor's
  `E-S1`/`E-S2` nonces are predictable (a **PRNG/entropy failure**), bypassing
  lockouts entirely.
- Enumerate WPS from beacons via the **WPS IE** (element 221, OUI `00:50:F2` type
  `0x04`): read **Version**, **WPS State**, **Config Methods** (PIN bits), and **AP
  Setup Locked**. `wash` and `tshark` both do this; `reaver`/`bully` are the
  (read-only here) attack tools.
- The fix is to **disable WPS** and verify the IE is gone; lockout/rate-limiting
  has real limits; **WPA3/SAE** and current **firmware** are the structural
  controls.

## Further reading

- S. Viehböck, *Brute forcing Wi-Fi Protected Setup* (2011) — the original
  keyspace-collapse paper — https://sviehb.files.wordpress.com/2011/12/viehboeck_wps.pdf
- US-CERT/CISA Vulnerability Note **VU#723755** — WiFi Protected Setup PIN brute
  force — https://www.kb.cert.org/vuls/id/723755
- D. Bongard, *Offline bruteforce attack on WiFi Protected Setup* (Pixie-Dust,
  Passwordscon 2014) — overview at https://en.wikipedia.org/wiki/Wi-Fi_Protected_Setup#Offline_brute-force_attack
- Wi-Fi Alliance, *Wi-Fi Simple Configuration (WSC) Technical Specification* —
  https://www.wi-fi.org/ (WPS/WSC attribute and element definitions)
- reaver-wps-fork-t6x (wash / reaver / pixiewps) —
  https://github.com/t6x/reaver-wps-fork-t6x
- IEEE Std 802.11-2020 §9.4.2 (information elements), §12.4 (SAE), §12.6 (PMF) —
  https://standards.ieee.org/
- MITRE ATT&CK: T1110 (Brute Force), T1557.004 (Adversary-in-the-Middle: Evil
  Twin) — https://attack.mitre.org/
