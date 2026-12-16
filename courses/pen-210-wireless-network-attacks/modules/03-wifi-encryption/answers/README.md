# Answers: WiFi Encryption

Course: PEN-210 (OSWP), Module 03

Worked solutions to the lab. Values shown are for the provided `handshake-lab.pcap`
(SSID `PEN210-LAB-NET`, PSK `radiowave42`). Frame numbers are 1-based as the file
ships (10 frames: 2 beacons, auth x2, assoc req/resp, then M1-M4). If you regenerate
the pcap the values are identical because the generator fixes every input.

A no-external-tools cracker, `crack_psk.py`, is included. It performs the exact
computation aircrack-ng/hashcat do and recovers the passphrase using only
`scapy==2.6.1`; use it if those tools are not installed, or to see the attack in code.

---

## Exercise 1 - Classify the network from its beacon

```bash
tshark -r handshake-lab.pcap -Y "wlan.fc.type_subtype == 0x08" \
       -T fields -e wlan.ssid -e wlan.rsn.akms.type -e wlan.rsn.pcs.type
```

Output (both beacons):

```
PEN210-LAB-NET   2   4
```

Reasoning: the RSN information element (element ID 48) is present, which rules out
WEP (WEP shows only the Privacy capability bit and no RSN/WPA tag). Within the RSN IE,
AKM suite type `2` is PSK (not `1` = 802.1X/Enterprise), and pairwise cipher suite
type `4` is CCMP (AES); `2` would be TKIP, `1`/`5` WEP. So this is **WPA2-Personal
using CCMP/AES**. You can see the same in Wireshark by expanding a beacon ->
Tagged parameters -> RSN Information -> "Auth Key Management: PSK", "Pairwise Cipher
Suite: AES (CCM)".

**Success check:** SSID `PEN210-LAB-NET`, AKM = PSK, pairwise = CCMP, conclusion
WPA2-Personal. Met.

---

## Exercise 2 - Locate and label the 4-way handshake

```bash
tshark -r handshake-lab.pcap -Y "eapol" \
  -T fields -e frame.number -e wlan.sa -e wlan.da \
            -e wlan_rsna_eapol.keydes.key_info -e eapol.keydes.replay_counter
```

Output:

```
7   02:00:5e:11:00:aa  02:00:5e:22:00:bb  0x008a  1
8   02:00:5e:22:00:bb  02:00:5e:11:00:aa  0x010a  1
9   02:00:5e:11:00:aa  02:00:5e:22:00:bb  0x13ca  2
10  02:00:5e:22:00:bb  02:00:5e:11:00:aa  0x030a  2
```

Mapping:

| Frame | From | Key Info | MIC present? | Replay | Message |
|-------|------|----------|--------------|--------|---------|
| 7 | AP (`...00:aa`) | `0x008a` | no | 1 | **M1** - ANonce |
| 8 | STA (`...00:bb`) | `0x010a` | yes | 1 | **M2** - SNonce + MIC |
| 9 | AP | `0x13ca` | yes | 2 | **M3** - ANonce + MIC + GTK |
| 10 | STA | `0x030a` | yes | 2 | **M4** - MIC ack |

What distinguishes M1: the **Key MIC Present** bit (`0x0100`) of the Key Information
field is clear in M1 and set in M2-M4. M1 cannot carry a MIC because the STA has not
yet derived the PTK (it needs the ANonce from M1 to do so). The low three bits of
Key Info are the key descriptor version `2` (= HMAC-SHA1 MIC and AES key wrap, i.e.
CCMP). The Install bit and encrypted key data (the wrapped GTK) appear only in M3,
which is why its value `0x13ca` is distinct.

Crackable minimum: **M1 + M2**. M1 supplies the ANonce and the AP MAC; M2 supplies
the SNonce, the STA MAC, and the MIC that the attacker recomputes per candidate
passphrase. (aircrack can also use M2+M3 or M3+M4 pairs, but M1+M2 is the canonical
minimum.)

**Success check:** four EAPOL frames found, Key Info values match, M1-M4 labelled,
MIC-present bit named, M1+M2 identified as the minimum. Met.

---

## Exercise 3 - Record the handshake inputs

From the dissection (Wireshark: expand the EAPOL-Key frame -> WPA Key Nonce / WPA
Key MIC), or with tshark:

```bash
tshark -r handshake-lab.pcap -Y "eapol" \
  -T fields -e frame.number -e wlan_rsna_eapol.keydes.nonce -e wlan_rsna_eapol.keydes.mic
```

| Value | Source | Result |
|-------|--------|--------|
| AP MAC (AA) | beacon / M1 addr2 | `02:00:5e:11:00:aa` |
| STA MAC (SPA) | M2 addr2 | `02:00:5e:22:00:bb` |
| ANonce | M1 nonce | `1111111111111111111111111111111111111111111111111111111111111111` |
| SNonce | M2 nonce | `2222222222222222222222222222222222222222222222222222222222222222` |
| M2 MIC | M2 key MIC | 16 bytes (e.g. shown by the dissector / `crack_psk.py`) |

These five values, plus the SSID, are precisely the inputs to the MIC recomputation.
Everything here is cleartext in the capture - only the passphrase is unknown.

**Success check:** both MACs, the `1111...` ANonce, the `2222...` SNonce and the M2
MIC recorded. Met.

---

## Exercise 4 - Crack the PSK with aircrack-ng

```bash
aircrack-ng -w wordlist.txt -e PEN210-LAB-NET handshake-lab.pcap
```

Expected (abridged):

```
                 Aircrack-ng 1.7

      [00:00:00] 21/25 keys tested ...

                 KEY FOUND! [ radiowave42 ]

   Master Key : 19 BF 74 BD 41 E1 9B 01 DA 58 D2 1E E2 26 3C B3
                F2 8F 27 CC 3D 6B 7C 6C DB 7B 78 F2 85 DC E1 67
   Transient Key : ...
   EAPOL HMAC : ...
```

Reasoning: aircrack reads the beacon to learn the ESSID (here also forced with `-e`),
finds the M1+M2 pair, and for each wordlist entry derives PMK -> PTK -> KCK and checks
the recomputed MIC against M2's. `radiowave42` is line 21 of the 25-line wordlist, so
it is found quickly. The **Master Key** it prints is the PMK; note it for exercise 6.

Dead end worth knowing: if you omit a beacon or the handshake frames (e.g. you carved
only M3/M4 out), aircrack reports `No valid WPA handshakes found`. The provided pcap
contains a complete handshake, so this does not arise here; in live captures it is the
single most common reason a "crack" never starts.

No-tools equivalent:

```bash
python3 ../answers/crack_psk.py handshake-lab.pcap wordlist.txt
# [+] KEY FOUND: radiowave42
# [+] PMK (Master Key) = 19bf74bd41e19b01da58d21ee2263cb3f28f27cc3d6b7c6cdb7b78f285dce167
```

**Success check:** `KEY FOUND! [ radiowave42 ]`. Met.

---

## Exercise 5 - Crack the same handshake with hashcat (mode 22000)

```bash
hcxpcapngtool -o handshake.22000 handshake-lab.pcap
hashcat -m 22000 handshake.22000 wordlist.txt
hashcat -m 22000 handshake.22000 --show
```

`hcxpcapngtool` reports it extracted an EAPOL message pair for ESSID `PEN210-LAB-NET`
and writes a `WPA*02*...` line (type `02` = EAPOL/PBKDF2 handshake; type `01` would be
a PMKID). hashcat then grinds the wordlist and `--show` prints:

```
WPA*02*<mic>*<macap>*<macsta>*<essid-hex>*<anonce>*<eapol>*...:radiowave42
```

Reasoning: mode 22000 is the unified WPA-PBKDF2-PMKID/EAPOL format; the maths is the
same PBKDF2 -> PRF -> HMAC MIC check as aircrack-ng, so the two tools must agree on the
recovered passphrase. If `hcxpcapngtool` says "no handshake/PMKID found", the capture
lacks a usable pair - not the case for the provided pcap.

**Success check:** cracked line ends `:radiowave42`. Met.

---

## Exercise 6 - Prove it is deterministic (and optional live capture)

Part 1 - offline proof:

```bash
python3 -c 'import hashlib; print(hashlib.pbkdf2_hmac("sha1", b"radiowave42", b"PEN210-LAB-NET", 4096, 32).hex())'
```

Output:

```
19bf74bd41e19b01da58d21ee2263cb3f28f27cc3d6b7c6cdb7b78f285dce167
```

This equals, byte for byte, the Master Key aircrack-ng printed in exercise 4 and the
PMK `crack_psk.py` reported. That is the whole point: the PMK is
`PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 32)` and nothing else - no nonce, no MAC, no
session secret - so it is identical for everyone who uses this passphrase and SSID, and
fully precomputable by an attacker.

Why a 20-character random passphrase defeats `wordlist.txt`: the capture, the nonces,
the MACs and the four EAPOL frames would be exactly the same - the handshake is public
regardless of the passphrase. The attack still works *in principle*: recompute the MIC
for each guess. But a 20-character random passphrase is not in any wordlist and the
brute-force space (roughly 94^20 for printable ASCII) is astronomically larger than
anything crackable in human time, especially with PBKDF2's 4096 iterations slowing
each guess. So WPA2-PSK's security is entirely the passphrase's entropy; AES-CCMP is
not the thing being attacked.

Part 2 (optional, your own hardware only): with a monitor-mode adapter and an AP you
own set to a known weak WPA2 passphrase, `airodump-ng -c <ch> --bssid <your-bssid>
-w cap <iface>mon` captures beacons; a client reconnect (or a deauth you send to *your
own* client) produces the 4-way handshake; then exercises 4-5 crack `cap-01.cap`
identically. Do this only on your own network.

**Success check (part 1, required):** PBKDF2 hex equals aircrack-ng's Master Key, and
the entropy argument is articulated. Met.

---

## Self-check quiz

1. Why does WEP's 24-bit IV lead to key recovery even though the IV is meant to be
   public?
2. WEP uses CRC-32 as its integrity check. Why is that inadequate, and what class of
   attack does it enable?
3. In WPA2-PSK, what two inputs - and only those two - determine the PMK? What is the
   security consequence of that fact?
4. List, in order, the key-derivation chain from passphrase to the key that encrypts
   user data.
5. Which EAPOL-Key message carries the ANonce, and why can it not contain a MIC?
6. What is the minimum set of handshake frames needed to mount an offline dictionary
   attack, and what does each contribute?
7. A colleague captures a complete 4-way handshake and runs aircrack-ng for a day with
   a 1-billion-word list and gets nothing. Give two distinct possible explanations.
8. What is the practical difference between "cracking WEP" and "cracking WPA2-PSK" in
   terms of what the attacker does?
9. Why can an attacker who records a WPA3-SAE exchange not run the same offline
   dictionary attack used against WPA2-PSK?
10. Name two mitigations that reduce the handshake-capture-and-crack risk without
    changing the passphrase.

### Answers

1. There are only 2^24 IVs and the WEP key is static, so IVs (and therefore the
   per-frame keystream) repeat on busy networks. Frames sharing an IV share a
   keystream, giving a two-time-pad leak; combined with RC4 key-scheduling biases
   (FMS/KoreK/PTW), the key bytes are recovered statistically from enough captured
   IVs.
2. CRC-32 is unkeyed and linear over XOR, so an attacker can modify ciphertext and
   recompute a matching ICV without the key. It provides error detection, not
   authentication, enabling bit-flipping/forgery and injection attacks.
3. The passphrase and the SSID (`PMK = PBKDF2(passphrase, SSID, 4096, 32)`). Because
   no secret or session-specific value is involved, the PMK is constant for a given
   passphrase/SSID and can be precomputed, and a captured handshake can be tested
   against guesses entirely offline.
4. passphrase (+SSID) -> PMK via PBKDF2 -> PTK via PRF-512 over the MACs and nonces ->
   split into KCK (confirms EAPOL MICs), KEK (wraps the GTK), and TK (encrypts user
   data).
5. Message 1, sent by the AP. It cannot carry a MIC because the supplicant has not yet
   derived the PTK/KCK - it needs the ANonce from M1 to do so; the MIC-present bit is
   therefore clear in M1 and set in M2-M4.
6. M1 and M2. M1 provides the ANonce (and AP MAC); M2 provides the SNonce, the STA
   MAC, and the MIC that is recomputed and compared for each candidate passphrase.
7. Either the real passphrase is simply not in the wordlist (entropy too high), or the
   "handshake" is incomplete/mismatched (e.g. missing M1 or mismatched replay counters,
   or the wrong ESSID is being used as the PBKDF2 salt) so no candidate can ever match.
8. WEP cracking is passive statistical key recovery from captured ciphertext/IVs - no
   passphrase guessing. WPA2-PSK cracking is offline guessing of the passphrase against
   a captured handshake's MIC - no key is leaked by the ciphertext.
9. SAE is a password-authenticated key exchange (Dragonfly): a recorded exchange yields
   no offline-testable verifier, so each guess requires a fresh, rate-limitable
   interaction with the AP; it also provides forward secrecy.
10. Any two of: deploy WPA3-SAE (or WPA2-Enterprise/802.1X); enable 802.11w/PMF to
    protect management frames and blunt forced-deauth capture; use a non-descriptive
    unique SSID so precomputed PMK tables do not apply; monitor for deauth floods with
    a WIDS/WIPS.
