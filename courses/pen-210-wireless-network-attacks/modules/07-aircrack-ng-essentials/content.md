# Aircrack-ng Essentials

Course: PEN-210 (Wireless Network Attacks) · Module 07 · Level 200 (OSWP)

> Aircrack-ng is not one tool but a small pipeline of them, and the pipeline *is* the methodology:
> put the radio into monitor mode (`airmon-ng`), survey the air and record frames to a file
> (`airodump-ng`), nudge a client so it re-keys (`aireplay-ng`), then work offline against the file to
> recover the key (`aircrack-ng`) and, with the key, read the traffic (`airdecap-ng`). Only the first
> three stages touch a radio; the last two are pure file analysis. This module builds the whole
> workflow, but the hands-on lab runs entirely on a provided capture so you can recover a WPA2
> passphrase **without any wireless hardware**.

## Learning objectives

By the end of this module you can:

1. Name each tool in the aircrack-ng suite (`airmon-ng`, `airodump-ng`, `aireplay-ng`, `aircrack-ng`,
   `airdecap-ng`) and place it in the capture → crack → decrypt workflow.
2. Explain why WPA2-Personal is attacked **offline** against a captured 4-way handshake, and exactly
   which fields of that handshake a cracker needs (BSSID, ESSID, ANonce, SNonce, two MICs).
3. Read an existing capture to identify the target network's **BSSID, ESSID and channel** and confirm a
   usable handshake is present — with no radio, using `aircrack-ng` and `tshark`.
4. Run `aircrack-ng` with a wordlist against a WPA2 handshake capture and recover the passphrase.
5. Use `airdecap-ng` to strip/decrypt WPA2 traffic once the PSK is known, and state what input it needs.
6. Describe the live-RF stages (`airmon-ng`, `airodump-ng -w`, `aireplay-ng --deauth`/injection test) and
   their offline substitutes, and apply the legal/ethical constraint that every stage runs only against
   equipment you own.

## Background

### The attack is offline, not online

WPA2-Personal (WPA2-PSK) never sends the passphrase over the air. Instead, both sides derive the same
256-bit **Pairwise Master Key (PMK)** from the passphrase and the network name:

```
PMK = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096 iterations, 32 bytes)
```

When a station joins, the AP and station run the **4-way handshake** to prove each side knows the PMK and
to derive fresh session keys (the **PTK**). The handshake exchanges two random nonces (the AP's **ANonce**
and the station's **SNonce**) and protects messages 2, 3 and 4 with a **Message Integrity Code (MIC)**
computed from a key (the KCK) derived from the PMK. Crucially, **all the inputs to that MIC are visible on
the air** except the passphrase itself.

That is the whole vulnerability. An attacker captures the handshake, then offline tries candidate
passphrases: for each guess, derive PMK → PTK → KCK, recompute the MIC over a handshake message, and
compare it to the captured MIC. A match means the guess is the passphrase. No further contact with the AP
is needed — you can grind millions of guesses on your own hardware, as fast as your CPU/GPU allows. This is
why WPA2-PSK security reduces almost entirely to **passphrase strength**: a long, random passphrase makes
the offline search infeasible; `password1` or a dictionary word falls in seconds.

```
   On the air (captured once)                 Offline, repeated per guess
 +-----------------------------+            +-----------------------------------+
 |  ESSID, BSSID (beacon)      |            | PMK  = PBKDF2(guess, ESSID,4096)  |
 |  ANonce      (msg 1)        |  ------->  | PTK  = PRF(PMK, MACs, nonces)     |
 |  SNonce      (msg 2)        |            | KCK  = PTK[0:16]                  |
 |  MIC(s)      (msg 2/3/4)    |            | MIC' = HMAC(KCK, eapol frame)     |
 |  MAC addresses              |            | MIC' == captured MIC ? -> FOUND   |
 +-----------------------------+            +-----------------------------------+
```

### What a "complete" handshake means

aircrack-ng needs enough of the 4-way handshake to recompute a MIC. In practice you need the ANonce (from
message 1), the SNonce (from message 2), and at least one message that carries a MIC (message 2, 3 or 4),
all for the same AP/station pair and replay counter. aircrack-ng/`airodump-ng` report this as
`(1 handshake)` next to the network. A capture with only beacons and probes, or with a torn/partial
exchange, cannot be cracked — recognising a *usable* handshake is a core skill.

WPA3-SAE (Dragonfly) is specifically designed to defeat this offline model: it is a password-authenticated
key exchange where a captured exchange does not let you grind guesses offline. The aircrack-ng PSK attack
in this module targets WPA/WPA2-Personal, not WPA3-SAE.

### The suite as a pipeline

```
  [ your Wi-Fi adapter ]
          |
   (1) airmon-ng start wlanX        -> monitor-mode interface (wlanXmon)   [LIVE, needs HW]
          |
   (2) airodump-ng --bssid B -c N -w cap wlanXmon   -> writes cap-01.cap   [LIVE, needs HW]
          |         ^
          |         | (optional, to speed handshake capture)
   (3) aireplay-ng --deauth -a B -c STA wlanXmon     -> forces re-key       [LIVE, needs HW]
          |
   ======= from here on it is a FILE, no radio needed =======
          |
   (4) aircrack-ng -w wordlist -b B cap-01.cap       -> recovers passphrase [OFFLINE]
          |
   (5) airdecap-ng -e ESSID -p pass cap-01.cap       -> decrypts traffic    [OFFLINE]
```

Stages 1–3 are the only ones that require a monitor-mode-capable adapter and physical proximity to *your
own* AP. Stages 4–5 are ordinary file processing. This module's lab ships the `cap` file from stage 2, so
you perform stages 4–5 (and the offline parts of identification) with no hardware at all.

### airmon-ng: monitor mode

A normal ("managed") interface only ever surfaces data frames, already stripped of their 802.11 header —
you cannot see beacons, handshakes or other management/control frames. `airmon-ng` puts the radio into
**monitor mode**, where it hands the full raw 802.11 frame to the capture stack. It also runs
`airmon-ng check kill` to stop `NetworkManager`/`wpa_supplicant` processes that would otherwise keep
retuning the card. Monitor mode is a property of the *driver/chipset*, not of aircrack-ng; choosing an
adapter whose driver supports it (and packet injection) is the subject of a later module.

### airodump-ng: survey and capture

`airodump-ng` is the reconnaissance and capture tool. Pointed at a monitor interface it channel-hops and
lists every AP it hears (BSSID, channel `CH`, encryption `ENC`/`CIPHER`/`AUTH`, ESSID) and every client
(`STATION`). Locked to one BSSID and channel with `-c` and `--bssid`, and writing with `-w`, it records
frames to `name-01.cap` and flashes **`WPA handshake: <BSSID>`** in the top-right the moment it captures a
complete 4-way handshake. **`airodump-ng` captures from an interface; it has no "read a pcap" mode** — so
offline, the equivalent "what networks and handshakes are in this file?" question is answered by running
`aircrack-ng <file>` (which prints the same network table and flags `(1 handshake)`) or by `tshark`.

### aireplay-ng: injection and the deauthentication nudge

Waiting for a client to join naturally can take a long time. `aireplay-ng --deauth` injects spoofed
**deauthentication** frames (unprotected management frames, unless 802.11w/PMF is on) that appear to come
from the AP, knocking a client off; when it reconnects, it performs a fresh 4-way handshake that
`airodump-ng` captures. `aireplay-ng --test` (a.k.a. injection test, `-9`) checks whether your adapter can
inject at all. Deauthentication is noisy and disruptive — it is a denial of service against whoever you
aim it at — so it is **only** ever run against your own client and your own AP in this course.

### aircrack-ng: the cracker

`aircrack-ng` is the offline engine. Given a capture containing a handshake and a wordlist, it performs the
PMK→PTK→KCK→MIC loop above for every candidate and reports `KEY FOUND! [ <passphrase> ]` on a match, along
with the **Master Key (PMK)** and Transient Key it derived. It also doubles as a quick offline survey tool:
run it on a capture with no wordlist and it prints the network table and tells you which networks have a
usable handshake. (For WEP it implements statistical/PTW attacks on captured IVs, a legacy capability we
note but do not dwell on, since WEP is obsolete.)

### airdecap-ng: using the key

Once you know the PSK, `airdecap-ng -e <ESSID> -p <passphrase> capture.cap` decrypts the WPA2 **data**
frames in the capture and writes a cleartext `capture-dec.cap` you can open in Wireshark to read the actual
traffic (DNS, HTTP, etc.). It needs the handshake (to derive the session key for each client) *and* encrypted
data frames to decrypt — a handshake-only capture yields `Number of decrypted WPA packets: 0`, which is
expected. `airdecap-ng` can also strip the 802.11 header off an open capture (`-b <bssid>`), handy before
feeding traffic to tools that expect Ethernet.

## Technique walkthroughs

The offline walkthroughs below use the lab capture `lab/handshake-lab.pcap`, a synthetic WPA2-PSK capture
for a network you "own" (`PEN210-AIRLAB`, BSSID `02:00:5e:07:ac:01`, channel 6). You can regenerate an
identical copy with `lab/generate_handshake.py` (`scapy==2.6.1`). All MACs are locally administered and
fabricated; no real network is involved. Pinned toolchain: **aircrack-ng 1.7**, **tshark/Wireshark 4.2.x**.

### 1. Identify the target and confirm a handshake (offline, no radio)

**What:** read the file to learn the BSSID, ESSID, channel, cipher, and whether a crackable handshake is
present.
**Why it works:** the beacon carries ESSID/BSSID/channel/RSN in clear; aircrack-ng parses the EAPOL frames
and reports `(1 handshake)` when the exchange is complete.

```bash
# aircrack-ng as an offline "airodump" — lists networks and handshake status
aircrack-ng handshake-lab.pcap

# channel + ESSID + BSSID straight from the beacon
tshark -r handshake-lab.pcap -Y "wlan.fc.type_subtype==0x08" \
       -T fields -e wlan.bssid -e wlan.ssid -e wlan.ds.current_channel | head -1
```

Expected: one network, `02:00:5E:07:AC:01  PEN210-AIRLAB  WPA (1 handshake)`, channel 6. The four EAPOL
frames are visible with `tshark -r handshake-lab.pcap -Y eapol`.

### 2. Recover the WPA2 passphrase with aircrack-ng (offline)

**What:** run a dictionary attack against the captured handshake.
**Why it works:** for each word, aircrack-ng derives the PMK and recomputes the handshake MIC; the word
whose MIC matches is the passphrase.

```bash
aircrack-ng -w wordlist.txt -b 02:00:5e:07:ac:01 handshake-lab.pcap
```

Expected output (abridged):

```
                 Aircrack-ng 1.7

      [00:00:00] 21/30 keys tested ...
      KEY FOUND! [ skyhammer77 ]

      Master Key     : 79 CE A8 69 2A 71 55 BA 47 F5 55 42 21 17 A5 97
                       F6 6F 35 C4 F4 3F 5C 15 BD 48 A5 F1 B7 2D 2A FA
      Transient Key  : ...
      EAPOL HMAC     : ...
```

`-b` pins the BSSID so aircrack-ng does not stop to ask which network to attack. The recovered passphrase is
the lab flag.

### 3. Decrypt traffic with the recovered key (offline)

**What:** use the PSK to decrypt the capture's data frames.
**Why it works:** with the passphrase and ESSID, `airdecap-ng` re-derives each client's session key from
the captured handshake and decrypts CCMP data.

```bash
airdecap-ng -e PEN210-AIRLAB -p skyhammer77 handshake-lab.pcap
# writes handshake-lab-dec.pcap and prints a summary
```

Expected: the summary reports the stations/packets seen. Because the shipped capture is **handshake-only**
(it contains no post-join data frames), `Number of decrypted WPA packets` is `0` — that is correct and is
the teaching point: `airdecap-ng` can only decrypt data frames that were actually captured. On a real
capture of your own browsing traffic the `-dec.cap` would contain readable packets.

### 4. (Hardware-dependent, your own gear) Monitor mode and live capture

**What:** reproduce stage 1–2 off the air against your own AP.
**Why it works:** monitor mode exposes raw 802.11; `airodump-ng -w` records to the same `.cap` format the
offline steps consume.

> **Hardware and legality.** These steps need a monitor-mode-capable adapter on Linux and must target
> **only your own AP and your own client**. Capturing, deauthing or injecting against any network you do not
> own is illegal in most jurisdictions. With no suitable adapter, the shipped `handshake-lab.pcap` is the
> full substitute: every lab success condition is met from the file alone.

```bash
# Example only — run against YOUR OWN AP/adapter.
sudo airmon-ng check kill                       # stop NetworkManager/wpa_supplicant
sudo airmon-ng start wlan0                       # -> wlan0mon in monitor mode
sudo airodump-ng wlan0mon                        # survey: note YOUR AP's BSSID + channel, Ctrl-C
sudo airodump-ng --bssid <your-bssid> -c <ch> -w mycap wlan0mon   # lock + record
```

### 5. (Hardware-dependent) Force a handshake with aireplay-ng

**What:** speed up handshake capture by deauthenticating your own client.
**Why it works:** a deauth forces the client to reconnect, producing a fresh 4-way handshake for
`airodump-ng` to record.

```bash
# In a second terminal while airodump-ng (step 4) is capturing on the same channel.
sudo aireplay-ng --test wlan0mon                            # -9 injection capability test
sudo aireplay-ng --deauth 3 -a <your-bssid> -c <your-sta> wlan0mon   # 3 deauths at YOUR client
# airodump-ng should then flash: WPA handshake: <your-bssid>
sudo airmon-ng stop wlan0mon                                # restore managed mode when done
```

Then feed `mycap-01.cap` to the offline steps 1–3 exactly as with the shipped file.

## Tools reference

| Tool | Purpose | Key flags | One-line example |
|------|---------|-----------|------------------|
| `airmon-ng` | enable/disable monitor mode (live, own HW) | `check kill`, `start`/`stop <iface>` | `sudo airmon-ng start wlan0` |
| `airodump-ng` | survey + capture to file (live, own HW) | `--bssid`, `-c <ch>`, `-w <name>` | `sudo airodump-ng --bssid B -c 6 -w cap wlan0mon` |
| `aireplay-ng` | injection / deauth (live, own HW) | `--test`(-9), `--deauth N`, `-a <bssid>`, `-c <sta>` | `sudo aireplay-ng --deauth 3 -a B -c STA wlan0mon` |
| `aircrack-ng` | offline WPA/WEP cracking + capture survey | `-w <wordlist>`, `-b <bssid>` | `aircrack-ng -w wordlist.txt -b B cap-01.cap` |
| `airdecap-ng` | decrypt/strip captured traffic (offline) | `-e <essid>`, `-p <pass>`, `-b <bssid>` | `airdecap-ng -e ESSID -p pass cap-01.cap` |
| `tshark` | offline frame dissection | `-r`, `-Y`, `-T fields -e` | `tshark -r cap.pcap -Y eapol` |
| `python3 generate_handshake.py` | rebuild the synthetic capture | positional output path | `python3 generate_handshake.py out.pcap` (needs `scapy==2.6.1`) |

## Common pitfalls

- **Expecting `airodump-ng` to read a pcap.** It captures from an interface only. To inspect an existing
  file offline, use `aircrack-ng <file>` (it prints the network/handshake table) or `tshark`.
- **"No valid WPA handshakes found."** The capture lacks a complete exchange. Confirm all four EAPOL frames
  (or at least msg 1+2 with a MIC) are present and share one replay/BSSID/STA; re-capture (deauth to force
  a reconnect) if it is partial. aircrack-ng/airodump-ng show `(1 handshake)` only when it is usable.
- **Cracking against the wrong ESSID.** The PMK is salted with the **SSID string**. If you crack a renamed
  copy of the capture or mistype the ESSID into `airdecap-ng`, every guess fails even with the right word.
- **Weak wordlist = no result ≠ strong key.** aircrack-ng only finds a passphrase that is *in your
  wordlist*. "Not found" means your list missed it, not that the key is uncrackable. This is why the attack
  is really a test of passphrase strength and wordlist quality.
- **Forgetting `airmon-ng check kill`.** Leaving `NetworkManager`/`wpa_supplicant` running lets them retune
  or reset the card mid-capture, so you silently miss frames.
- **Running live steps against anything you don't own.** Deauth and capture against third-party networks is
  illegal and out of scope. The offline lab exists precisely so you never have to.
- **Assuming WPA3 is crackable this way.** WPA3-SAE resists offline dictionary attacks by design; this
  workflow is for WPA/WPA2-Personal.

## Detection and mitigation

- **Passphrase strength is the control.** Because the attack is a pure offline guess against the handshake,
  a long (15+ character), high-entropy, non-dictionary passphrase pushes the search space beyond practical
  GPU cracking. Dictionary words, names, dates and keyboard walks fall quickly. Rotate PSKs after staff
  changes. For anything sensitive, move to **WPA2/3-Enterprise (802.1X/EAP)** so there is no shared PSK to
  capture-and-crack, or to **WPA3-SAE**, which is not vulnerable to offline dictionary attacks.
- **Management Frame Protection (802.11w / PMF).** Signs deauth/disassoc frames so `aireplay-ng --deauth`
  cannot forge them, removing the attacker's fast path to a fresh handshake. Mandatory in WPA3, available in
  WPA2; enable "PMF required" on your own APs and verify it in the RSN capabilities of your beacons.
- **Detect the capture setup, not the crack.** The offline crack is invisible (it happens on the attacker's
  machine). What is detectable is the *live* precursor: a **deauthentication/disassociation storm** — many
  deauths in a tight window, often with reused sequence numbers and a single reason code — followed by
  reconnections. A WIDS/WIPS (e.g. Kismet, covered later) baselines management-frame rates and alarms on
  these bursts, on rogue BSSIDs claiming your SSID, and on injection signatures.
- **Reduce handshake availability.** You cannot stop a 4-way handshake from occurring, but PMF stops forced
  re-keys, and client isolation plus monitoring limits how useful decrypted traffic is even if a weak PSK is
  recovered.
- **Maps to MITRE ATT&CK:** T1040 (Network Sniffing) for the capture, T1110.002 (Brute Force: Password
  Cracking) for the offline aircrack-ng step, and T1498/T1499 (Network/Endpoint Denial of Service) for the
  deauthentication used to trigger a handshake.

## Key takeaways

- The aircrack-ng suite is a pipeline: `airmon-ng` (monitor) → `airodump-ng` (capture) →
  `aireplay-ng` (deauth to force a handshake) → `aircrack-ng` (offline crack) → `airdecap-ng` (decrypt).
  Only the first three touch a radio.
- WPA2-PSK is attacked **offline** against a captured 4-way handshake. The crack recomputes a MIC from each
  candidate passphrase; a match reveals the key. Security therefore reduces to passphrase strength.
- A *usable* handshake needs ANonce, SNonce and at least one MIC for the same AP/STA/replay. Tools report
  `(1 handshake)` when it is crackable; recognising that is half the job.
- `airodump-ng` captures from an interface and cannot read a pcap — offline, `aircrack-ng <file>` and
  `tshark` do the "what's in this capture?" work. `aircrack-ng -w -b` cracks; `airdecap-ng -e -p` decrypts.
- You can learn and practise the entire crack/decrypt half with zero hardware, from a provided capture. The
  live half runs **only** against your own AP and client; deauth/injection against others is illegal.

## Further reading

- Aircrack-ng documentation and tutorials: https://www.aircrack-ng.org/documentation.html
  (per-tool pages for `airmon-ng`, `airodump-ng`, `aireplay-ng`, `aircrack-ng`, `airdecap-ng`).
- IEEE Std 802.11-2020, clauses on RSNA key management and the 4-way handshake (PMK/PTK derivation, EAPOL-Key).
- IEEE Std 802.11i-2004 (original RSN/WPA2 amendment) and 802.11w-2009 (Management Frame Protection).
- Wi-Fi Alliance, WPA3 Specification (SAE / Dragonfly) — why the offline dictionary model no longer applies.
- RFC 2898 (PBKDF2) — the key-derivation function salted with the SSID.
- Hashcat wiki, mode 22000 (WPA-PBKDF2-PMKID+EAPOL) — the GPU counterpart to aircrack-ng, covered next module.
- MITRE ATT&CK: T1040, T1110.002, T1498, T1499.
