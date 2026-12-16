# Answers: Cracking Authentication Hashes

Course: PEN-210 (OSWP), Module 08

Worked solutions for every exercise, then a self-check quiz. Commands assume the
pinned reference environment (Kali 2025.3, hcxtools 6.3.5, hashcat 6.2.6,
aircrack-ng 1.7). The two captures are deterministic, so the hash values below
are exactly what your conversion will produce.

**The two flags (do not peek before you crack):**

- `PEN210-HANDSHAKE` (4-way handshake) → passphrase **`sunflower2026`**
- `PEN210-PMKID` (PMKID) → passphrase **`copperlizard7`**

---

## Exercise 1 — Convert the handshake to a 22000 hash

```
$ hcxpcapngtool -o handshake.22000 wpa2-handshake.pcapng
...
EAPOL messages (total)...........: 4
EAPOL pairs (best).................: 1
...
$ cat handshake.22000
WPA*02*1a98c0ae808d4161f0dca259da98f176*02005e08ac01*02005e08ac02*50454e3231302d48414e445348414b45*aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa*<eapol-bytes>*<mp>
```

Reading the fields of the `WPA*02*` line:

| Field | Value | Meaning |
|-------|-------|---------|
| signature | `WPA` | hashcat 22000 |
| type | `02` | EAPOL (4-way handshake) |
| MIC | `1a98c0ae808d4161f0dca259da98f176` | captured Key MIC |
| MAC_AP | `02005e08ac01` | AP / BSSID |
| MAC_STA | `02005e08ac02` | client |
| ESSID | `50454e3231302d48414e445348414b45` | hex for `PEN210-HANDSHAKE` |
| ANONCE | `aaaa…aa` (32 bytes) | AP nonce from message 1 |
| EAPOL | *tool-generated* | the EAPOL frame bytes, MIC zeroed |
| MESSAGEPAIR | `00`/`01`/`02` | which M-pair + flags |

Decode the ESSID to confirm the target: `printf 50454e3231302d48414e445348414b45 |
xxd -r -p ; echo` → `PEN210-HANDSHAKE`.

**Pass check:** one `WPA*02*` line, ESSID decodes to `PEN210-HANDSHAKE`, best
pairs ≥ 1. AP MAC `02:00:5e:08:ac:01`, MIC `1a98c0ae808d4161f0dca259da98f176`.

## Exercise 2 — Crack the handshake with hashcat

```
$ hashcat -m 22000 handshake.22000 wordlist.txt --potfile-disable
...
WPA*02*1a98c0ae...:sunflower2026
Status...........: Cracked

$ hashcat -m 22000 handshake.22000 --show
WPA*02*1a98c0ae...:sunflower2026
```

The passphrase appears after the final `:`. Flag: **`sunflower2026`**.

On a CPU-only VM this finishes in under a second for a 40-word list; add
`-w 3 --status` for real runs. If hashcat says "All hashes found in potfile" and
prints nothing new, that is a previous crack being recalled — use `--show` to
read it, or `--potfile-disable` to force a fresh run.

**Pass check:** `Cracked`, `--show` prints `sunflower2026`.

## Exercise 3 — Convert and crack the PMKID

```
$ hcxpcapngtool -o pmkid.22000 pmkid.pcapng
...
PMKID (total)......................: 1
PMKID (best).......................: 1
$ cat pmkid.22000
WPA*01*7fab0540c7bd586744146827ebe4165b*02005e08bc01*02005e08bc02*50454e3231302d504d4b4944***

$ hashcat -m 22000 pmkid.22000 wordlist.txt --potfile-disable
WPA*01*7fab0540...:copperlizard7
```

Field read of the `WPA*01*` line: type `01` = PMKID;
PMKID = **`7fab0540c7bd586744146827ebe4165b`**; AP `02005e08bc01`; STA
`02005e08bc02`; ESSID `50454e3231302d504d4b4944` = `PEN210-PMKID`; the three
trailing empty fields (`***`) are the ANONCE/EAPOL/messagepair slots that a PMKID
line does not use.

**Why no handshake was needed:** the PMKID is
`HMAC-SHA1(PMK, "PMK Name" || AP_MAC || STA_MAC)` and the AP volunteers it in
**message 1**, before any client finishes authenticating — so a single
association attempt (no connected client, no 4-way handshake) yields everything
needed for an offline attack. Flag: **`copperlizard7`**.

**Pass check:** one `WPA*01*` line for `PEN210-PMKID`, PMKID value as above,
hashcat recovers `copperlizard7`. Note the invocation was identical to Ex. 2 —
mode 22000 handles both line types.

## Exercise 4 — Cross-check with aircrack-ng

```
$ aircrack-ng -w wordlist.txt -e PEN210-HANDSHAKE wpa2-handshake.pcapng
...
                 KEY FOUND! [ sunflower2026 ]
   Master Key     : 58 67 D8 9E A5 04 63 A6 94 67 32 30 B2 D2 87 8A
                    E7 C5 5A D1 0F 56 84 E3 2F 80 0D F1 94 A2 A4 91

$ aircrack-ng -w wordlist.txt -e PEN210-PMKID pmkid.pcapng
...
                 KEY FOUND! [ copperlizard7 ]
   Master Key     : 68 ED EF DE 42 EC AB 4E E7 6E 3A C1 6D 70 97 5C ...
```

Both match the hashcat results. The **Master Key** aircrack-ng prints is the
**PMK** = `PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 32)` — a derived 256-bit
value, *not* the passphrase. It is the intermediate the crack confirmed; the
recoverable secret is the passphrase on the `KEY FOUND!` line.

(aircrack-ng cracks the `.pcapng` directly, no conversion — slower on CPU than
hashcat on a GPU, but handy when you only have the suite.)

**Pass check:** `KEY FOUND!` with `sunflower2026` and `copperlizard7`
respectively; you identified the Master Key as the PMK.

## Exercise 5 — Reach a passphrase the wordlist doesn't contain

Build a reduced wordlist with the base word but not the full passphrase:

```
$ printf 'sunflower\npassword\nqwertyuiop\n' > reduced.txt
$ grep -qx sunflower2026 reduced.txt && echo PRESENT || echo "absent (good)"
absent (good)
```

The real passphrase is `sunflower` + `2026`. Two clean ways to generate it:

**Hybrid (`-a 6`, word + mask) — targeted and fast:**

```
$ hashcat -m 22000 handshake.22000 -a 6 reduced.txt ?d?d?d?d --potfile-disable
WPA*02*...:sunflower2026
```

`-a 6 reduced.txt ?d?d?d?d` appends every 4-digit string to each word:
`sunflower0000` … `sunflower9999` (10^4 = 10,000 candidates per word). `2026`
is one of them, so `sunflower2026` is tried and cracks.

**Rule-based (`-r`) — broader:**

```
$ hashcat -m 22000 handshake.22000 reduced.txt -r /usr/share/hashcat/rules/best64.rule --potfile-disable
```

`best64.rule` applies common mutations (append digits/years, capitalise,
leetspeak). Whether it reaches `sunflower2026` depends on the ruleset; the hybrid
mask is the reliable, explainable choice here because we know the pattern
(word + 4 digits).

**Pass check:** `sunflower2026` recovered from a wordlist that does not contain
it; you can state the mode (`-a 6`), the mask (`?d?d?d?d`), and the keyspace
(10,000 appends per base word).

## Exercise 6 — Precompute PMKs and prove the SSID is the salt

**Correct SSID — cracks by lookup:**

```
$ echo "PEN210-HANDSHAKE" > essids.txt
$ airolib-ng lab.db --import essid essids.txt
$ airolib-ng lab.db --import passwd wordlist.txt
$ airolib-ng lab.db --batch
... computing PMKs for PEN210-HANDSHAKE ...
$ airolib-ng lab.db --stats
$ aircrack-ng -r lab.db wpa2-handshake.pcapng
                 KEY FOUND! [ sunflower2026 ]
```

**Wrong SSID — same wordlist, no key found:**

```
$ echo "PEN210-PMKID" > essids-wrong.txt
$ airolib-ng lab-wrong.db --import essid essids-wrong.txt
$ airolib-ng lab-wrong.db --import passwd wordlist.txt
$ airolib-ng lab-wrong.db --batch
$ aircrack-ng -r lab-wrong.db wpa2-handshake.pcapng
                 KEY NOT FOUND
```

**Why:** the PMK is `PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 32)` and **the
SSID is the salt**. The second database precomputed PMKs for `PEN210-PMKID`, so
even though `sunflower2026` is in the wordlist, the PMK it stored for that word
is the wrong one for the `PEN210-HANDSHAKE` capture — a different salt gives a
different PMK and the MIC never matches. This is exactly why there is no
universal WPA rainbow table: tables and precomputed PMKs are bound to one SSID,
and unique SSIDs defeat the public precomputed tables that exist for common
default SSIDs.

**Pass check:** `lab.db` (correct SSID) → `KEY FOUND! [ sunflower2026 ]`;
`lab-wrong.db` → `KEY NOT FOUND`; you named PBKDF2 / the SSID salt as the reason.

## Exercise 7 — Full workflow capstone

```
$ hcxpcapngtool -o hs.22000 wpa2-handshake.pcapng
$ hcxpcapngtool -o pm.22000 pmkid.pcapng
$ cat hs.22000 pm.22000 > all.22000
$ wc -l all.22000
2 all.22000
$ hashcat -m 22000 all.22000 wordlist.txt --potfile-disable --status
...
$ hashcat -m 22000 all.22000 --show
WPA*02*1a98c0ae...*...*50454e3231302d48414e445348414b45*...:sunflower2026
WPA*01*7fab0540...*...*50454e3231302d504d4b4944***:copperlizard7
```

Example result summary (your rate will differ):

```
Recovered:
  PEN210-HANDSHAKE (EAPOL)  -> sunflower2026
  PEN210-PMKID     (PMKID)  -> copperlizard7
Rate observed            : ~0.5 MH/s (CPU, this VM)  [GPUs: tens of kH/s to >1 MH/s]
8-char random lowercase  : 26^8 = 208,827,064,576 candidates
  at 0.5 MH/s            : 208.8e9 / 0.5e6 s ~ 417,654 s ~ 4.8 days (worst case)
  add one upper + digit  : jumps into years; add a symbol/length -> infeasible
Mitigation that defeats both captures:
  a long random PSK (not in any wordlist) OR WPA3-Personal / SAE, which sends
  no offline-crackable PMK verifier at all.
```

The estimate is the teaching point: `sunflower2026` and `copperlizard7` fall
instantly because they are weak and wordlist-reachable. A genuinely random 8+
character PSK pushes brute force from "days" to "longer than you will wait," and
a 20-character passphrase or WPA3/SAE removes the attack entirely.

**Pass check:** `all.22000` holds a `WPA*01*` and a `WPA*02*` line; one hashcat
run recovers both passphrases; summary gives both SSID→passphrase pairs, a
measured rate with the `26^8` brute-force estimate, and names the strong-PSK /
WPA3-SAE mitigation.

---

## Self-check quiz

1. In a WPA2-Personal crack, what secret are you actually recovering, and what is
   the full key chain from it down to the value that verifies a guess?
2. The SSID plays a specific role in `PBKDF2-HMAC-SHA1(passphrase, SSID, 4096,
   32)`. What is that role, and what single practical consequence does it have
   for precomputed attacks?
3. How is a PMKID computed, and why does its availability mean you can attack a
   network without ever capturing a 4-way handshake?
4. Which hashcat mode cracks modern WPA material, which tool produces its input
   file, and what are the two line prefixes you will see in that file?
5. You convert a capture and `hcxpcapngtool` reports `EAPOL pairs (best): 0` and
   `PMKID (best): 0`. What does that tell you, and what do you do about it?
6. Give the hashcat command to append two digits to every word in `wl.txt`
   against `h.22000`, and say how many candidates that generates per word.
7. aircrack-ng prints a `Master Key` on a successful crack. Is that the
   passphrase? If not, what is it?
8. Why is there no universal "WPA rainbow table" that works across all networks,
   and when *do* precomputed tables help an attacker?
9. Name three defensive measures that reduce or remove this attack surface, and
   say which one is the structural fix and why.
10. A colleague reuses an `airolib-ng` database they built for SSID `HomeWiFi`
    against a capture from SSID `CoffeeShop`, with the correct passphrase in the
    wordlist, and gets "KEY NOT FOUND." Explain exactly why.

### Quiz answers

1. You recover the **passphrase** (PSK). Chain:
   `passphrase + SSID → PBKDF2-HMAC-SHA1(4096, 256-bit) → PMK → PRF-512 → PTK →
   first 128 bits = KCK`, and the **KCK** keys the HMAC **Key MIC** on the EAPOL
   frames. The crack loop recomputes that MIC (or the PMKID) per guess and
   compares it to the captured value.
2. The SSID is the **PBKDF2 salt**. Consequence: the same passphrase yields a
   different PMK on a different SSID, so precomputation (tables, `airolib-ng`) is
   **bound to one specific SSID** and never transfers between networks.
3. `PMKID = HMAC-SHA1(PMK, "PMK Name" || AP_MAC || STA_MAC)` truncated to 128
   bits, and the AP includes it in **message 1** of the handshake. Since message
   1 alone gives the PMKID and both MACs, an attacker needs no connected client
   and no full 4-way handshake — one association attempt is enough ("clientless"
   PMKID attack).
4. Mode **22000**; input produced by **`hcxpcapngtool`** (`-o file.22000`); the
   line prefixes are **`WPA*01*`** (PMKID) and **`WPA*02*`** (EAPOL handshake).
5. The capture does not contain a crackable item — no usable M1+M2/M2+M3 pair
   and no PMKID. You cannot crack it; go back and **re-capture** a complete
   handshake or a message 1 carrying a PMKID (Module 07).
6. `hashcat -m 22000 h.22000 -a 6 wl.txt ?d?d` — hybrid word+mask, appending two
   digits. That is `10 * 10 = 100` candidates per word.
7. **No.** The `Master Key` is the **PMK**, the 256-bit value derived from
   passphrase + SSID via PBKDF2. It is an intermediate; the passphrase is on the
   `KEY FOUND!` line.
8. Because the PMK is salted with the **SSID**, so a table would have to be
   recomputed for every possible SSID — infeasible as a universal table.
   Precomputed tables/PMKs help only when built **for the exact SSID** you are
   attacking (which is why common default SSIDs with public tables are riskier).
9. (a) **Strong, non-dictionary passphrase** — makes the only weak element
   unguessable. (b) **WPA3-Personal / SAE** — the structural fix: SAE is a
   balanced PAKE that sends no offline-crackable PMK verifier, so a captured
   handshake/PMKID yields nothing and each guess must be made online. (c)
   **Disable PMKID advertisement / enable PMF (802.11w)** — closes the clientless
   shortcut and blocks forced-deauth capture. WPA3/SAE is structural because it
   removes the offline-attackable material rather than just making it harder.
10. The PMK is `PBKDF2(passphrase, SSID, 4096, 32)` with the **SSID as salt**.
    The database stored PMKs computed with salt `HomeWiFi`; the `CoffeeShop`
    capture needs PMKs computed with salt `CoffeeShop`. Same passphrase, wrong
    salt → wrong PMK → the MIC never matches, so "KEY NOT FOUND" despite the
    passphrase being in the wordlist. Rebuild the database with the correct SSID.
