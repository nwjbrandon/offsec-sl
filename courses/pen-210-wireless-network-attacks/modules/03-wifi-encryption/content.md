# WiFi Encryption

Course: PEN-210 (OSWP), Module 03 · Level 200

This module covers the encryption that protects 802.11 data frames: WEP, WPA/WPA2
(TKIP and CCMP), and WPA3/SAE at a high level. The goal is not just to *run* a
cracker but to understand the cryptographic internals well enough to explain **why**
WEP and WPA2-PSK are attackable, and why WPA3 raises the bar. Modules 01-02 covered
the 802.11 standard, frame types, and infrastructure/ad-hoc architectures; this
module assumes you can already read a beacon, an authentication/association exchange,
and tell a management frame from a data frame.

## Learning objectives

By the end of this module you should be able to:

1. Describe the RC4 keystream construction in WEP and explain how IV reuse and the
   FMS/KoreK/PTW weaknesses let an attacker recover the key from ciphertext alone.
2. Distinguish TKIP from CCMP, and WPA from WPA2, by the cipher and integrity
   mechanism each uses, and read the RSN information element in a beacon to tell
   which a network offers.
3. Walk through the WPA2-PSK key hierarchy: PSK -> PMK (PBKDF2) -> PTK
   (PRF-512 over the nonces and MACs) -> KCK/KEK/TK, and the 4-way handshake that
   derives and confirms the PTK.
4. Explain precisely why a captured 4-way handshake enables an **offline** dictionary
   attack on the PSK, and what makes one passphrase resistant where another falls.
5. Locate the handshake frames in a capture, identify each of the four EAPOL-Key
   messages, and recover a weak PSK with aircrack-ng and hashcat.
6. State the high-level design of WPA3-SAE (Dragonfly) and why it removes the offline
   dictionary attack that WPA2-PSK permits.

## Background

### What wireless encryption has to do

A wired attacker needs physical access to the medium. On Wi-Fi the medium is the air,
so anyone in range receives every frame. Link-layer encryption exists to give the
over-the-air frames the confidentiality and integrity that a switched cable gives for
free. Three generations have tried:

| Scheme | Year | Cipher | Integrity | Key setup | Status |
|--------|------|--------|-----------|-----------|--------|
| WEP | 1997 | RC4 | CRC-32 (ICV) | static 40/104-bit key | broken |
| WPA (TKIP) | 2003 | RC4 + per-packet key mixing | Michael (MIC) | 4-way handshake | deprecated |
| WPA2 (CCMP) | 2004 | AES-CCM | AES-CBC-MAC | 4-way handshake | PSK dictionary-attackable |
| WPA3 (SAE) | 2018 | AES-CCM/GCM | AES-based | SAE / Dragonfly | current |

The RSN information element (element ID 48) in a beacon or probe response tells you
which group cipher, pairwise cipher(s) and authentication/key-management (AKM) suite
an AP offers. Cipher suite `00-0F-AC-04` is CCMP (AES), `00-0F-AC-02` is TKIP,
`00-0F-AC-01` is WEP-40, `00-0F-AC-05` is WEP-104; AKM `00-0F-AC-02` is PSK and
`00-0F-AC-01` is 802.1X (Enterprise). WEP has no RSN element at all: it is signalled
only by the Privacy bit in the capability field with no RSN/WPA tag.

### WEP and why RC4 betrays it

WEP encrypts each frame with RC4. RC4 is a stream cipher: it turns a key into a
pseudo-random keystream that is XORed with the plaintext.

```
 per-frame key = IV (24 bits, sent in clear) || WEP key (40 or 104 bits)
 keystream     = RC4(per-frame key)
 ciphertext    = (plaintext || CRC32(plaintext)) XOR keystream
```

Three design errors stack up:

1. **The IV is only 24 bits and travels in cleartext.** There are just 2^24 (~16.7M)
   IVs. On a busy network they repeat within hours. Because the WEP key is constant,
   two frames sharing an IV share the same keystream: XOR the two ciphertexts and the
   keystream cancels, leaking `P1 XOR P2`. This is the classic "two-time pad" failure
   of any stream cipher whose key/IV repeats.

2. **The integrity check is a linear CRC.** CRC-32 is not keyed and is linear over
   XOR, so an attacker can flip a ciphertext bit and fix the ICV to match without
   knowing the key - no forgery protection.

3. **RC4's key schedule leaks the key.** The FMS attack (Fluhrer, Mantin, Shamir,
   2001) showed that certain "weak" IVs leak information about the key bytes in the
   first keystream byte. KoreK extended the statistical biases, and the PTW attack
   (Pyshkin, Tews, Weinmann, 2007) made recovery dramatically more efficient: with a
   few tens of thousands of captured data frames carrying distinct IVs, the 104-bit
   key falls in seconds. ARP replay is used to *generate* traffic and harvest IVs
   quickly. The key recovery is passive maths on captured ciphertext - no passphrase
   guessing is involved. That is why WEP is not "weak", it is unusable.

### WPA/WPA2: the key hierarchy

WPA2 replaced the static WEP key with a per-session key hierarchy. In the Personal
(PSK) mode every station shares one secret - the passphrase - but each association
derives a *fresh* set of keys. The hierarchy (for WPA2-PSK):

```
passphrase (8-63 ASCII)  +  SSID
        |  PBKDF2-HMAC-SHA1, 4096 iterations, 256-bit output
        v
PMK  (Pairwise Master Key, 256 bits)          <-- same for every session on this net
        |  PRF-512( PMK, "Pairwise key expansion",
        |           min(AA,SPA)||max(AA,SPA)||min(ANonce,SNonce)||max(ANonce,SNonce) )
        v
PTK  (Pairwise Transient Key, 512 bits for CCMP)   <-- unique per association
        |
        +-- KCK  bytes  0..15   Key Confirmation Key (signs EAPOL MICs)
        +-- KEK  bytes 16..31   Key Encryption Key   (wraps the GTK in message 3)
        +-- TK   bytes 32..47   Temporal Key         (encrypts user data)
```

Two facts matter for the attack:

- The PMK depends **only** on the passphrase and the SSID. Nothing secret or
  session-specific feeds it. So the PMK for `("radiowave42","PEN210-LAB-NET")` is a
  fixed 256-bit value an attacker can precompute (this is what rainbow-table/PMKID
  tooling exploits).
- Everything else (PTK, KCK, ...) is derived from the PMK plus values that are sent
  **in the clear** during the handshake: the two MAC addresses and the two nonces.

### The 4-way handshake

After open-system auth and association, the AP (authenticator) and station
(supplicant) run the EAPOL-Key 4-way handshake to prove both hold the same PMK and to
install the PTK/GTK. These are 802.1X EAPOL-Key frames carried in ordinary data
frames (Ethertype 0x888E).

```
        Authenticator (AP)                         Supplicant (STA)
  1.  ANonce ----------------------------------->            (picks SNonce, derives PTK)
                                                             computes MIC with KCK
  2.  <------------------------------- SNonce + MIC
      (now has SNonce; derives PTK, checks MIC)
  3.  ANonce + MIC + GTK(wrapped) -------------->            (checks MIC, installs keys)
  4.  <--------------------------------------- MIC (ack)
```

- **Message 1** carries the AP's nonce (ANonce). Key Info has the version and the
  Pairwise + ACK bits set, but **no MIC** (the STA cannot yet have derived the PTK -
  it is about to).
- **Message 2** carries the STA's nonce (SNonce) and the first **MIC**, computed with
  the KCK over the whole EAPOL frame (MIC field zeroed during computation).
- **Message 3** repeats the ANonce, carries a MIC, sets the Install and Secure bits,
  and delivers the group key (GTK) encrypted under the KEK.
- **Message 4** is the STA's MIC-protected acknowledgement.

The Key Information field (2 bytes) is how you tell the messages apart in a capture.
Typical WPA2/CCMP values: M1 `0x008a`, M2 `0x010a`, M3 `0x13ca`, M4 `0x030a`. The
low 3 bits are the key descriptor version (2 = HMAC-SHA1 MIC + AES key wrap, i.e.
CCMP); bit 8 (`0x0100`) is the MIC-present bit, which is why M1 lacks it and M2-M4
have it. The replay counter is equal in M1/M2 and incremented for M3/M4.

### Why a captured handshake cracks offline

Suppose you capture message 1 and message 2. You now know, in cleartext: the SSID
(from the beacon), both MAC addresses, the ANonce, the SNonce, and the MIC that the
STA put on message 2. The MIC was computed as:

```
  PMK  = PBKDF2(candidate_passphrase, SSID, 4096, 32)
  PTK  = PRF-512(PMK, "Pairwise key expansion", MACs||nonces)
  KCK  = PTK[0:16]
  MIC  = HMAC-SHA1(KCK, EAPOL_frame_with_MIC_zeroed)[0:16]   # CCMP / version 2
```

Every input except the passphrase is in the capture. So an attacker guesses a
passphrase, runs it through PBKDF2 + PRF + HMAC, and checks whether the resulting MIC
equals the captured one. A match means the guess is correct. **No interaction with
the AP is needed** - this is a fully offline attack, bounded only by how fast you can
test candidates and whether the real passphrase is in your wordlist. That is the
entire basis of aircrack-ng and hashcat mode 22000 against WPA2-PSK.

What makes WPA2-PSK survivable, then, is not the cipher (AES-CCMP is sound) but the
*passphrase*: PBKDF2 with 4096 iterations slows each guess, but a dictionary word, a
phone number, or `CompanyName2024` falls in minutes. A random 16+ character passphrase
makes the search space astronomically large. WPA2-PSK's weakness is a key-management
weakness, not a cipher weakness.

(TKIP/WPA uses key descriptor version 1: the MIC is HMAC-MD5 and key data is RC4-
wrapped, but the offline-dictionary logic against the handshake is identical. TKIP
also has the separate Beck-Tews/Michael chopchop class of attacks on individual
frames, which is why TKIP is deprecated even apart from PSK guessing.)

### WPA3 and SAE, briefly

WPA3-Personal replaces the PSK-based PMK derivation with **SAE** (Simultaneous
Authentication of Equals), a password-authenticated key exchange based on the
Dragonfly handshake. Instead of hashing the passphrase into a PMK that can be tested
offline, both sides run a commit/confirm exchange over a finite-field or elliptic-
curve group where the password is used to derive a password element (PE). An
eavesdropper who records the exchange cannot test passphrase guesses offline: each
guess would require a fresh interaction with the AP (so guessing becomes online and
rate-limitable), and a captured session yields no verifier to grind against. SAE also
provides forward secrecy - compromising the password later does not decrypt
previously captured sessions. The known weaknesses are side-channel/implementation
issues (the Dragonblood class, 2019) and the WPA3-transition mode that still offers
WPA2 for compatibility and so reintroduces the handshake attack. At OSWP level the
point to carry forward is: SAE removes the offline dictionary attack that this module
exploits against WPA2-PSK.

## Technique walkthroughs

The lab is fully offline. You generate (or use the provided) capture of a WPA2-PSK
handshake for a network **you own**, then locate and crack it. Never point any of this
at a network you do not own.

### 1. Read the RSN element and classify the network

**What:** before attacking, determine the encryption from a beacon.
**Why it works:** the AP advertises its ciphers in cleartext in the RSN IE.

```bash
# List APs, their encryption and cipher as aircrack-ng's tooling sees them:
tshark -r handshake-lab.pcap -Y "wlan.fc.type_subtype == 0x08" \
       -T fields -e wlan.ssid -e wlan.rsn.akms.type -e wlan.rsn.pcs.type
```

Expected: SSID `PEN210-LAB-NET`, AKM type `2` (PSK), pairwise cipher `4` (CCMP). A
network showing cipher `1`/`5` with no RSN IE would be WEP; cipher `2` would be TKIP.

### 2. Locate the 4-way handshake

**What:** find the EAPOL-Key frames and identify each message.
**Why it works:** EAPOL-Key frames use Ethertype 0x888E; the Key Information field
distinguishes M1-M4.

```bash
tshark -r handshake-lab.pcap -Y "eapol" \
  -T fields -e frame.number -e wlan.sa -e wlan.da \
            -e wlan_rsna_eapol.keydes.key_info -e eapol.keydes.replay_counter
```

Expected: four frames. Key Info `0x008a` (M1, from AP, no MIC), `0x010a` (M2, from
STA, MIC present), `0x13ca` (M3), `0x030a` (M4). The crackable minimum is M1 (ANonce)
+ M2 (SNonce + MIC).

### 3. Crack the PSK with aircrack-ng

**What:** dictionary attack on the captured handshake.
**Why it works:** aircrack recomputes the MIC for each candidate passphrase (section
"Why a captured handshake cracks offline") and compares it to the captured MIC.

```bash
aircrack-ng -w wordlist.txt -e PEN210-LAB-NET handshake-lab.pcap
```

Expected: `KEY FOUND! [ radiowave42 ]`. aircrack prints the derived Master Key (PMK),
Transient Key and EAPOL MIC it matched on.

### 4. Crack the same handshake with hashcat (mode 22000)

**What:** convert the pcap to the hashcat 22000 format and crack on the GPU/CPU.
**Why it works:** hashcat mode 22000 covers both the EAPOL-handshake (`WPA-EAPOL-PBKDF2`)
and PMKID cases; the maths is identical to aircrack's.

```bash
hcxpcapngtool -o handshake.22000 handshake-lab.pcap
hashcat -m 22000 handshake.22000 wordlist.txt
hashcat -m 22000 handshake.22000 --show        # recovered passphrase
```

Expected: the cracked line ends in `:radiowave42`.

### 5. Confirm the maths yourself

**What:** independently derive the PMK to prove the attack is deterministic.
**Why it works:** the PMK is just PBKDF2 of the passphrase and SSID.

```bash
python3 -c 'import hashlib;print(hashlib.pbkdf2_hmac("sha1",b"radiowave42",b"PEN210-LAB-NET",4096,32).hex())'
```

Expected: this equals the Master Key aircrack-ng reported - the same value for anyone,
anywhere, because it depends only on the passphrase and SSID.

## Tools reference

| Tool | Pinned version | Purpose | Key flags | One-line example |
|------|----------------|---------|-----------|------------------|
| scapy | 2.6.1 | build/inspect the capture offline | - | `python3 generate_handshake.py out.pcap` |
| aircrack-ng | 1.7 | dictionary attack on WEP/WPA handshakes | `-w` wordlist, `-e` ESSID, `-b` BSSID | `aircrack-ng -w wordlist.txt -e PEN210-LAB-NET handshake-lab.pcap` |
| hashcat | 6.2.6 | GPU/CPU cracker, WPA mode 22000 | `-m 22000`, `--show` | `hashcat -m 22000 handshake.22000 wordlist.txt` |
| hcxpcapngtool (hcxtools) | 6.3.1 | convert pcap -> hashcat 22000 | `-o` output | `hcxpcapngtool -o hs.22000 handshake-lab.pcap` |
| tshark / Wireshark | 4.2.x | dissect frames, read RSN IE and EAPOL | `-Y` display filter, `-T fields` | `tshark -r handshake-lab.pcap -Y eapol` |

Useful Wireshark display filters for this module: `wlan.rsn.akms.type`,
`wlan_rsna_eapol.keydes.key_info`, `eapol`, `wlan.fc.type_subtype == 0x08` (beacons).

## Common pitfalls

- **No handshake in the capture.** aircrack reports `No valid WPA handshakes found` if
  the capture lacks the right EAPOL messages (at minimum M1 + M2 with matching replay
  counters) or if the ESSID was never seen in a beacon/probe. In live captures you
  must catch all needed frames; a partial handshake will not verify.
- **Wrong ESSID.** The SSID is an input to PBKDF2. Cracking the handshake of SSID
  `MyNet` with a wordlist but the wrong `-e` value silently fails to match. The SSID
  comes from the beacon; `-e` is only needed to disambiguate.
- **Confusing "cannot crack" with "wrong wordlist".** A valid handshake that will not
  crack almost always means the passphrase is not in your wordlist, not that the
  capture is bad. Verify the handshake is present first, then widen the wordlist.
- **Assuming WEP and WPA are cracked the same way.** WEP is a *statistical* key
  recovery from captured ciphertext (IV weaknesses); WPA/WPA2-PSK is a *passphrase
  guessing* attack against a captured handshake. Different maths, different tooling
  modes, different success conditions.
- **Treating slow PBKDF2 as safety.** 4096 iterations slow each guess but do nothing
  against a passphrase already in a wordlist. Iteration count buys time, not immunity.
- **Expecting to crack WPA3-SAE offline.** A captured SAE exchange yields no offline
  verifier; the same wordlist approach does not apply. Watch for transition-mode
  networks that still expose WPA2.

## Detection and mitigation

**Detection.**

- WEP in use is itself the finding: any network advertising WEP (Privacy bit set, no
  RSN/WPA IE, or RSN cipher 1/5) should be flagged in a wireless assessment. A WIDS
  (e.g. Kismet) that sees a sudden flood of same-source ARP-sized frames and rapidly
  incrementing IVs is watching an active WEP IV-harvesting/replay attack.
- Offline WPA2-PSK cracking is, by construction, invisible to the network - the
  attacker never touches the AP after capturing the handshake. What *is* detectable is
  the step that usually precedes capture: **deauthentication floods** used to force a
  client to re-handshake. A WIDS/WIPS that alerts on bursts of deauth/disassoc
  management frames (especially spoofed from the AP's BSSID) catches that stage.
  Management Frame Protection (802.11w / PMF) makes forced-deauth capture much harder.
- Enterprise logging: repeated association/4-way-handshake restarts for one client,
  or associations from unexpected vendor OUIs, are worth correlating.

**Mitigation.**

- **Retire WEP and TKIP entirely.** Use WPA2-CCMP at minimum; prefer WPA3-SAE, and
  avoid WPA3 transition mode where WPA2 is not required.
- **Make the PSK un-guessable.** The only defence against the offline handshake attack
  in PSK mode is passphrase entropy: long (16+ chars), random, not a dictionary word
  or a predictable `Name+Year` pattern, and unique per SSID (the SSID is salted into
  the PMK, so two networks sharing a passphrase still each need their own crack, but
  reusing passphrases across your own networks remains poor practice).
- **Move to WPA3-SAE or WPA2-Enterprise (802.1X/EAP)** for anything sensitive. SAE
  removes the offline dictionary attack; Enterprise removes the shared secret and the
  handshake-grindable PMK (that attack surface is the subject of module 11).
- **Enable 802.11w (PMF)** to protect management frames and blunt the deauth-driven
  handshake capture.
- Reduce exposure: unique, non-descriptive SSIDs (so precomputed PMK tables for common
  SSIDs do not apply), and client isolation where appropriate.

## Key takeaways

- WEP fails because RC4 + a 24-bit cleartext IV + a static key + a linear CRC together
  leak the key from captured ciphertext; recovery is statistical and needs no password
  guessing.
- WPA2-PSK derives a fresh per-session PTK from a PMK, but the PMK is only
  `PBKDF2(passphrase, SSID)` - no secret session input - so a captured 4-way handshake
  lets an attacker test passphrases entirely offline.
- The 4-way handshake's EAPOL-Key messages are told apart by the Key Information
  field; M1 carries the ANonce with no MIC, M2 carries the SNonce and the first MIC,
  and M1 + M2 are the minimum needed to crack.
- WPA2-PSK's security rests on passphrase entropy, not on AES. A weak passphrase is
  the whole vulnerability.
- WPA3-SAE removes the offline dictionary attack by making every guess require a fresh,
  rate-limitable interaction with the AP, and adds forward secrecy.

## Further reading

- IEEE Std 802.11-2020, clause 12 (Security) - RSNA key hierarchy and the 4-way
  handshake.
- RFC 2898 - PBKDF2 (used to derive the PMK from the passphrase and SSID).
- Fluhrer, Mantin, Shamir, "Weaknesses in the Key Scheduling Algorithm of RC4" (2001).
- Tews, Weinmann, Pyshkin, "Breaking 104-bit WEP in less than 60 seconds" (PTW, 2007).
- Tews, Beck, "Practical attacks against WEP and WPA" (TKIP/Michael, 2009).
- Vanhoef, Ronen, "Dragonblood: Analyzing the Dragonfly Handshake of WPA3 and EAP-pwd"
  (2019).
- Wi-Fi Alliance, "WPA3 Specification" (SAE/Dragonfly overview).
- hashcat wiki, "cracking WPA/WPA2" and mode 22000 documentation.
- MITRE ATT&CK: T1557 (Adversary-in-the-Middle), T1040 (Network Sniffing),
  T1110 (Brute Force).
