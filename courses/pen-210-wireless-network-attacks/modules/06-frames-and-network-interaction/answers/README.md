# Answers: Frames and Network Interaction

Course: PEN-210 (Wireless Network Attacks) · Module 06 · Level 200 (OSWP)

Worked solutions to `lab/README.md`. Generate the capture first:

```bash
cd ../lab && python3 generate_capture.py     # writes frames-lab.pcap (51 frames)
```

All commands below assume you run them from the `lab/` directory (or point `-r` at the pcap). Output
is deterministic, so your numbers should match these exactly.

**Flag:** `OSWP210{d3auth_f0rces_a_fresh_4way}`

---

## Exercise 1 — Profile the capture

Census by subtype:

```bash
tshark -r frames-lab.pcap -T fields -e wlan.fc.type_subtype | sort | uniq -c
```

```
   2 0x0000   # Association Request
   2 0x0001   # Association Response
   1 0x0004   # Probe Request
   1 0x0005   # Probe Response
   2 0x0008   # Beacon
   1 0x000a   # Disassociation
   4 0x000b   # Authentication
   3 0x000c   # Deauthentication
   1 0x001b   # RTS
   1 0x001c   # CTS
  22 0x001d   # ACK
   8 0x0020   # Data (carrying EAPOL)
   3 0x0028   # QoS Data (user traffic)
```

By type:

```bash
for t in 0 1 2; do echo -n "type $t: "; tshark -r frames-lab.pcap -Y "wlan.fc.type==$t" 2>/dev/null | wc -l; done
```

| Type | Count | Breakdown |
|------|-------|-----------|
| Management (0) | 16 | 2 beacon + 1 probe req + 1 probe resp + 4 auth + 2 assoc req + 2 assoc resp + 3 deauth + 1 disassoc |
| Control (1) | 24 | 22 ACK + 1 RTS + 1 CTS |
| Data (2) | 11 | 8 EAPOL-carrying + 3 QoS Data |
| **Total** | **51** | |

**Answers:** (a) 51 frames. (b) 16 management, 24 control, 11 data. (c) The most common subtype is the
**ACK (`0x001d`), 22 of them**. ACKs dominate because 802.11 is a reliable, half-duplex MAC: the
receiver must acknowledge *every* successfully received unicast frame. Each auth/assoc/EAPOL/data
frame in the capture draws its own ACK, so ACKs roughly track the number of unicast frames.

## Exercise 2 — Identify the network and its security

Read the beacons:

```bash
tshark -r frames-lab.pcap -Y 'wlan.fc.type_subtype==0x08' \
  -T fields -e wlan.ssid -e wlan.ds.current_channel \
  -e wlan.rsn.akms.type -e wlan.rsn.pcs.type
```

```
50454e3231302d4c41422d57504132   6   2   4
```

`-T fields` prints the SSID as raw hex; decode it (or just read it in the Wireshark GUI, which shows
ASCII): `printf '50454e3231302d4c41422d57504132' | xxd -r -p` → `PEN210-LAB-WPA2`.

- SSID = **PEN210-LAB-WPA2**, channel **6**.
- RSN present → not open, not WEP. AKM type **2 = PSK**, pairwise cipher type **4 = CCMP (AES)** →
  **WPA2-Personal (WPA2-PSK)**. (Enterprise would be AKM type 1 = 802.1X.)

PMF check — read the RSN capabilities field:

```bash
tshark -r frames-lab.pcap -Y 'wlan.fc.type_subtype==0x08' -T fields -e wlan.rsn.capabilities
# 0x0000  -> MFPC (bit 7) = 0 and MFPR (bit 6) = 0  -> PMF is OFF
```

Or read it in the Wireshark detail pane: *IEEE 802.11 wireless management → Tagged parameters → RSN
Information → RSN Capabilities → Management Frame Protection Capable / Required = False*.

**Answer:** SSID `PEN210-LAB-WPA2`, channel 6, **WPA2-PSK / CCMP**, **PMF disabled** (RSN capabilities
`0x0000`, MFPC=MFPR=0). PMF being off is exactly why the deauth attack in later exercises works.

## Exercise 3 — Narrate the first connection lifecycle

List everything except ACKs and stop at the first handshake:

```bash
tshark -r frames-lab.pcap -Y 'wlan.fc.type_subtype != 0x1d && frame.number <= 22' \
  -T fields -e frame.number -e wlan.fc.type_subtype -e wlan.sa -e wlan.da
```

Ordered lifecycle (ACK frames noted in parentheses but omitted from the filter):

| # | Subtype | Frame | Role |
|---|---------|-------|------|
| 1 | 0x08 | Beacon | Discovery (passive) — AP advertises the BSS |
| 2 | 0x08 | Beacon | Discovery (passive) |
| 3 | 0x04 | Probe Request (STA→bcast) | Discovery (active) |
| (4) | 0x1d | ACK | — |
| 5 | 0x05 | Probe Response (AP→STA) | Discovery |
| (6) | 0x1d | ACK | — |
| 7 | 0x0b | Authentication (STA→AP, seq 1) | 802.11 open-system auth — request |
| (8) | 0x1d | ACK | — |
| 9 | 0x0b | Authentication (AP→STA, seq 2) | 802.11 open-system auth — response |
| (10) | 0x1d | ACK | — |
| 11 | 0x00 | Association Request (STA→AP, RSN IE) | Association — request |
| (12) | 0x1d | ACK | — |
| 13 | 0x01 | Association Response (AP→STA, AID) | Association — response |
| (14) | 0x1d | ACK | — |
| 15 | 0x20 | EAPOL **M1** (AP→STA, ANonce) | 4-way handshake |
| 17 | 0x20 | EAPOL **M2** (STA→AP, SNonce + MIC) | 4-way handshake |
| 19 | 0x20 | EAPOL **M3** (AP→STA, install + MIC) | 4-way handshake |
| 21 | 0x20 | EAPOL **M4** (STA→AP, ack) | 4-way handshake — keys installed |

Confirm the EAPOL message numbers from the Key Information field:

```bash
tshark -r frames-lab.pcap -Y 'eapol && frame.number <= 22' \
  -T fields -e frame.number -e wlan_rsna_eapol.keydes.key_info
# 15 0x008a (M1)   17 0x010a (M2)   19 0x13ca (M3)   21 0x030a (M4)
```

**Where is the passphrase verified?** *Not* at the authentication frames (7, 9). Open-system
authentication always succeeds and carries no credential. The passphrase is proven during the **4-way
handshake** (frames 15-21): both sides derive the PTK from the PSK + nonces + MACs, and the **MIC** on
M2/M3/M4 proves each side holds the correct key — without the passphrase ever being transmitted.

## Exercise 4 — Find the eviction and read its intent

```bash
tshark -r frames-lab.pcap -Y 'wlan.fc.type_subtype==0x0c || wlan.fc.type_subtype==0x0a' \
  -T fields -e frame.number -e wlan.fc.type_subtype -e wlan.sa -e wlan.da -e wlan.fixed.reason_code
```

```
29  0x0c  02:00:5e:11:06:aa  02:00:5e:22:06:07  7    # Deauth  (AP -> client)
30  0x0c  02:00:5e:11:06:aa  02:00:5e:22:06:07  7    # Deauth  (AP -> client)
31  0x0c  02:00:5e:11:06:aa  02:00:5e:22:06:07  7    # Deauth  (AP -> client)
50  0x0a  02:00:5e:22:06:07  02:00:5e:11:06:aa  3    # Disassoc (client -> AP)
```

**Analysis:**

- Frames 29-31 are a **burst of three identical deauthentication frames**, all claiming source =
  the AP BSSID (`02:00:5e:11:06:aa`), all aimed at the client, all **reason 7** ("Class 3 frame
  received from nonassociated STA"). A tight burst of identical deauths *toward* one client, with the
  AP's address as source, on a network with no PMF, is the fingerprint of a **forced/spoofed
  eviction** — the source address in a management frame is unauthenticated and trivially forged.
- Frame 50 is a single **disassociation** sent *by the client* (source = client MAC) to the AP with
  **reason 3** ("STA is leaving"). That is a station **gracefully signing off**, not an attack.

The direction (who is the source), the count (burst vs. single), and the reason code together
distinguish the two.

## Exercise 5 — Prove the deauth forced a re-handshake, then capture the flag

List all EAPOL frames — there are two groups of four:

```bash
tshark -r frames-lab.pcap -Y eapol \
  -T fields -e frame.number -e wlan_rsna_eapol.keydes.key_info
```

```
15 0x008a   17 0x010a   19 0x13ca   21 0x030a    <- handshake #1 (before deauth)
40 0x008a   42 0x010a   44 0x13ca   46 0x030a    <- handshake #2 (after deauth)
```

The deauth burst is frames **29-31**, which sit between handshake #1 (15-21) and handshake #2
(40-46). So the sequence is: client joins (handshake #1) → deauth burst evicts it → client
auto-reconnects (auth 32/34, assoc 36/38) → **fresh handshake #2**. An attacker passively listening
would harvest **handshake #2** — the one the deauth *caused*. (Had a client been connected the whole
time, the attacker would see no handshake at all without forcing one.)

Immediately after handshake #2, a data frame carries the flag:

```bash
tshark -r frames-lab.pcap -Y 'wlan.fc.type_subtype==0x28' -T fields -e frame.number
# 25  27  48      -> frame 48 is the one after the second handshake

# Decode the payload bytes. Do NOT use `-x | grep`: the hex dump wraps its ASCII
# column at 16 bytes, so the 35-char flag spans lines and grep misses it.
tshark -r frames-lab.pcap -Y 'frame.number==48' -T fields -e data.data | tr -d ':' | xxd -r -p
# OSWP210{d3auth_f0rces_a_fresh_4way}

# Or, simplest, scan the whole file (the string is contiguous on disk):
strings frames-lab.pcap | grep OSWP210
# OSWP210{d3auth_f0rces_a_fresh_4way}
```

**Flag:** `OSWP210{d3auth_f0rces_a_fresh_4way}`

## Exercise 6 — (OPTIONAL, hardware-dependent) Live equivalent

Only against your own AP and client. Reference walkthrough:

```bash
sudo airmon-ng start wlan0                                   # -> wlan0mon (monitor mode)
sudo airodump-ng -c 6 --bssid <YOUR_AP_BSSID> -w mycap wlan0mon
# in another terminal, reconnect your own client; watch auth/assoc/EAPOL appear.
sudo aireplay-ng --deauth 3 -a <YOUR_AP_BSSID> -c <YOUR_CLIENT_MAC> wlan0mon
# airodump-ng top-right shows: WPA handshake: <YOUR_AP_BSSID>
sudo airmon-ng stop wlan0mon                                 # restore managed mode
```

**Expected:** the live `.cap` shows the same beacon → auth → assoc → 4-way handshake sequence you
traced offline, and `airodump-ng` confirms a captured handshake after the forced reconnect. If you
have no hardware, the generated `frames-lab.pcap` is the exact substitute — you have already done the
analysis in Exercises 1-5.

---

## Self-check quiz

1. In the Frame Control field, which 2-bit **type** values correspond to management, control, and
   data frames?
2. Why do **ACK** frames dominate a real 802.11 capture?
3. On a WPA2-PSK network, is the passphrase verified during the 802.11 **authentication** frames or
   during the **4-way handshake**? Explain.
4. Which two EAPOL messages must an attacker capture to attempt an offline passphrase crack, and what
   does each provide?
5. A deauthentication frame's source address is the AP's BSSID. Does that prove the AP sent it? Why or
   why not?
6. What does deauth **reason code 7** mean, and why is a *burst* of reason-7 deauths toward one client
   a red flag?
7. In the lab capture, how many complete 4-way handshakes are there, and what event sits between them?
8. Which 802.11 amendment mitigates forged deauthentication, how does it do so, and which RSN field
   tells you whether it is enabled?
9. What is the difference, in intent and in the capture, between the deauthentication burst (frames
   29-31) and the disassociation (frame 50)?
10. Give one detection method for a deauth flood that works even when PMF is not deployed.

### Quiz answers

1. Management = `00`, control = `01`, data = `10` (`11` is reserved). Combined with the 4-bit subtype,
   this is `wlan.fc.type_subtype`.
2. Because 802.11 is a reliable, half-duplex MAC: the receiver acknowledges **every** successfully
   received unicast frame, so ACKs roughly equal the number of unicast frames (22 in the lab capture,
   the single most common subtype).
3. During the **4-way handshake**. Open-system authentication (subtype 0x0b) always succeeds and
   carries no credential; the passphrase is proven by the MIC in the EAPOL handshake, derived from the
   PSK, the nonces and both MACs — the passphrase itself is never transmitted.
4. **M1 and M2.** M1 carries the AP's **ANonce**; M2 carries the client's **SNonce** plus a **MIC**.
   With both nonces, both MACs and the SSID, an attacker can guess a passphrase offline, derive the
   PTK, recompute the MIC over M2, and check for a match.
5. **No.** Classic 802.11 management frames are unauthenticated, so the source address is trivially
   forged. An attacker sets the source to the AP's BSSID precisely so the frame looks legitimate; the
   address field proves nothing about the real sender.
6. Reason 7 = "Class 3 frame received from nonassociated STA." A *burst* of identical reason-7 deauths
   aimed at one client, sourced from the AP on a network without PMF, is the signature of a forged
   eviction rather than normal network housekeeping.
7. **Two** complete handshakes (frames 15-21 and 40-46). The **deauthentication burst (frames 29-31)**
   sits between them — it evicted the client, which auto-reconnected and produced the second handshake.
8. **802.11w — Protected Management Frames (PMF/MFP)**, mandatory in WPA3. It cryptographically
   protects robust management frames (including deauth/disassoc) with keys from the handshake, so a
   client ignores any deauth not protected by the correct key. The **RSN Capabilities** field's MFPC
   (capable) and MFPR (required) bits show whether it is enabled; the lab capture has `0x0000` = off.
9. Frames 29-31 are an **attack**: a burst of three identical deauths, source = AP BSSID, aimed *at*
   the client, reason 7 — a forced eviction. Frame 50 is a **client leaving normally**: a single
   disassociation, source = the client, sent *to* the AP, reason 3 ("STA is leaving").
10. Any of: a wireless IDS (e.g. Kismet) alarming on an abnormal rate/burst of deauth/disassoc frames;
    802.11 sequence-number analysis exposing injected frames that break the AP's smooth increment;
    RF/signal-strength mismatch between the forged frames and the real AP; or a simple baseline deauth-
    rate alarm.
