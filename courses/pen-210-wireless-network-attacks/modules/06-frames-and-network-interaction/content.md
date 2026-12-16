# Frames and Network Interaction

Course: PEN-210 (Wireless Network Attacks) · Module 06 · Level 200 (OSWP)

> Official description: *Gain insights into wireless frame structure, network interactions, and
> protocols to understand the inner workings of wireless communications.*

Modules 01-05 built the foundation: the 802.11 standards and amendments (01), network architectures
(02), the WEP/WPA/WPA2 encryption story (03), the Linux wireless stack and monitor mode (04), and how
to drive Wireshark (05). This module is where those threads meet. You already know *how* to capture
802.11 traffic; now you learn to **read** it frame by frame — to look at a capture and narrate exactly
what two radios are saying to each other, in order, from the first beacon to the moment a client is
kicked off the network.

That skill is the backbone of everything later in the course. Aircrack-ng (07) and hash cracking (08)
both depend on recognising a WPA2 **4-way handshake** in a capture and knowing how to make a client
produce one on demand. The tool that forces it — the **deauthentication frame** — is the single most
important frame in offensive Wi-Fi, and understanding *why it works* (and why modern networks can stop
it) is the heart of this module.

Everything here is practised **offline**, against a capture you generate yourself with a pinned
script (see `lab/`), describing an access point **you own**. No radio, no monitor mode, and no third
party's traffic is required to complete the core exercises. A clearly marked optional section shows
the live equivalent against your own AP and client, for learners who have the hardware.

## Learning objectives

By the end of this module you should be able to:

1. **Classify any 802.11 frame** by type (management / control / data) and subtype, reading the Frame
   Control field directly and with Wireshark/`tshark` display filters.
2. **Narrate the connection lifecycle** of an infrastructure client — beacon/probe discovery, open-
   system authentication, association, the WPA2 4-way handshake, data exchange, and teardown — and
   point to each stage in a capture.
3. **Explain why the 4-way handshake matters to an attacker** and how capturing it enables an offline
   password attack, without the attacker ever touching the key.
4. **Identify deauthentication and disassociation frames**, read their reason codes, and tell a
   spoofed eviction from a legitimate one.
5. **Trace a deauth-driven re-handshake**: find the deauth burst in a capture and the fresh 4-way
   handshake the victim produces when it re-joins.
6. **Describe the defences** — 802.11w Protected Management Frames (PMF/MFP), and the monitoring that
   detects a deauth flood — and explain their limits.

## Background

### Packets versus frames, one more time

A **packet** (IP) is layer 3; a **frame** is layer 2. On Ethernet the layer-2 frame is simple. On
802.11 it is not: the medium is shared, lossy, and half-duplex, so the MAC layer has to do work that
Ethernet gets from the wire itself — medium reservation, acknowledgement, association state, power
management. All of that is carried in 802.11 **frames** that never contain an IP packet at all. This
module is almost entirely about those layer-2-only frames.

### The Frame Control field: how every frame announces what it is

Every 802.11 frame starts with a 2-byte **Frame Control** field. Two sub-fields decide everything:

- **Type** (2 bits): `00` management, `01` control, `10` data, `11` reserved.
- **Subtype** (4 bits): the specific frame within that type.

Wireshark collapses these into one hex value, `wlan.fc.type_subtype`, which is the filter you will use
constantly. The ones that matter in this module:

```
Type        Subtype  type_subtype  Frame
----------  -------  ------------  -----------------------------
Management  0000     0x00          Association Request
Management  0001     0x01          Association Response
Management  0100     0x04          Probe Request
Management  0101     0x05          Probe Response
Management  1000     0x08          Beacon
Management  1010     0x0a          Disassociation
Management  1011     0x0b          Authentication
Management  1100     0x0c          Deauthentication
Control     1011     0x1b          Request To Send (RTS)
Control     1100     0x1c          Clear To Send (CTS)
Control     1101     0x1d          Acknowledgement (ACK)
Data        0000     0x20          Data (here: carries EAPOL / 4-way handshake)
Data        1000     0x28          QoS Data (normal user traffic)
```

Frame Control also carries the **To DS / From DS** bits, which say whether a data frame is going
*to* the distribution system (client → AP → wired side) or *from* it. Those two bits decide how to
read the three or four MAC address fields in the frame, and they are how you tell uplink from downlink
in a capture.

### The three frame types

**Management frames** build and tear down the relationship between a station (STA) and an access point
(AP). They are *not* encrypted by WPA2's data encryption — a beacon has to be readable by anyone, and
historically auth/assoc/deauth were sent in the clear too. That design choice is exactly what makes
deauthentication attacks possible, and what 802.11w was created to fix.

**Control frames** manage access to the shared medium and confirm delivery. They are tiny and carry
no upper-layer payload:

- **ACK** — sent by the receiver after *every* successfully received unicast frame. This is why a
  real capture is dominated by ACKs; in the lab capture they are the single most common subtype.
- **RTS / CTS** — an optional reservation handshake. A sender asks "Request To Send"; the receiver
  grants "Clear To Send". Every other station hears the exchange and holds off (the virtual carrier
  sense / NAV), which avoids collisions from hidden nodes.

**Data frames** carry the actual payload. Most are QoS Data (subtype 0x28) once 802.11e is in play.
One special case is crucial here: the **EAPOL** frames of the WPA2 4-way handshake are carried inside
*data* frames (subtype 0x00 in the lab, LLC/SNAP ethertype `0x888e`), even though they are part of
setting up the connection.

### The connection lifecycle

An infrastructure client joins a WPA2-PSK network in a fixed sequence. Keep this diagram in your head;
the whole lab is about recognising each arrow in a capture.

```
   STA (client)                                  AP (PEN210-LAB-WPA2)
      |                                                  |
      |          <----------- Beacon ------------------- |   discovery (passive)
      | -- Probe Request ------------------------------> |   discovery (active)
      |          <----------- Probe Response ----------- |
      |                                                  |
      | == Open-System Auth (seq 1) ===================> |   802.11 authentication
      |          <===== Open-System Auth (seq 2) ======= |   (NOT the password step)
      |                                                  |
      | -- Association Request (with RSN IE) ----------> |   association
      |          <----------- Association Response ----- |   (AP assigns an AID)
      |                                                  |
      | <===== EAPOL M1 (ANonce) ======================= |  \
      | ====== EAPOL M2 (SNonce, MIC) ================>  |   |  WPA2 4-way
      | <===== EAPOL M3 (install, MIC) ================= |   |  handshake
      | ====== EAPOL M4 (ack) ========================>  |  /   -> keys installed
      |                                                  |
      | <==== encrypted data (QoS Data) ============>    |   normal traffic
```

A subtle but exam-relevant point: **"authentication" in 802.11 is not where the password is checked.**
Open-System authentication is a vestigial two-frame exchange that always succeeds. On a WPA2-PSK
network, proof that the client knows the passphrase happens later, during the **4-way handshake**,
where both sides derive and confirm a Pairwise Transient Key (PTK) from the pre-shared key plus two
random nonces. Nobody ever sends the passphrase.

### Why the 4-way handshake is the attacker's prize

During the handshake the AP sends its random **ANonce** (M1) and the client sends its **SNonce**
(M2). Both sides now have everything needed to compute the PTK: `PMK` (derived from the SSID +
passphrase), both MACs, and both nonces. M2, M3 and M4 each carry a **MIC** — a keyed checksum proving
the sender holds the right PTK.

An eavesdropper who captures M1 and M2 has the two nonces, both MACs and the SSID. They are missing
only the PMK, which depends on the passphrase. So they can **guess a passphrase offline**, derive a
candidate PMK and PTK, recompute the MIC over M2, and compare it to the captured MIC. A match means
the guess was right. This is the entire basis of modules 07 and 08 — and note what it does *not*
require: the attacker never associates, never contacts the AP, and never sees the real key. They just
need to have been listening when a client joined.

Which raises the obvious question: *what if no client joins while you are listening?*

### Deauthentication: forcing a re-handshake

That is what the **deauthentication frame** (subtype 0x0c) solves. It is a management frame that says
"this association is over." Because classic 802.11 management frames are unauthenticated, an attacker
in monitor+inject mode can **forge** a deauth that appears to come from the AP (source address = the
AP's BSSID) and send it to an associated client. The client's driver honours it, drops the link, and
— because most devices are configured to reconnect automatically — immediately re-runs the whole
lifecycle: auth, assoc, and a **fresh 4-way handshake**. The attacker, still passively listening,
captures that handshake.

```
   attacker                 AP                      victim STA
      |                      |                           |
      |  (passively listening on the AP's channel)       |
      | --- forged Deauth (src = AP BSSID) ------------>  |   victim is kicked off
      |                      |                           |
      |                      | <== Auth / Assoc ======>  |   victim re-joins
      |                      | <== 4-way handshake ====> |   <-- attacker captures this
      |  now has M1+M2 -> offline password attack         |
```

A **disassociation** frame (subtype 0x0a) is the close cousin: it ends an association but leaves the
station authenticated. In practice deauth is preferred for attacks because it resets more state, but
both are unauthenticated management frames and both can be forged on a network without PMF.

Reason codes tell you *why* a deauth/disassoc was sent (`wlan.fixed.reason_code`). A few worth
recognising:

```
1   Unspecified reason
3   Deauthenticated because sending STA is leaving (graceful, e.g. client powering off)
7   Class 3 frame received from nonassociated STA   <- common in forged/attack floods
15  4-way handshake timeout
```

A legitimate "leaving" disassociation (reason 3) sent *by the client* looks very different from a
burst of reason-7 deauths aimed *at* the client with the AP's address spoofed as the source — and
telling those apart from a capture is a core defensive skill.

## Technique walkthroughs

All commands below run against the **offline** capture you build in `lab/` (`frames-lab.pcap`). They
need only `tshark`; nothing touches a radio. These are the exact techniques the lab exercises use, so
read them as the methodology, not as answers to copy.

### 1. Count and classify every frame by subtype

The fastest way to understand an unknown capture is to profile it. Group every frame by its
`type_subtype`:

```bash
tshark -r frames-lab.pcap -T fields -e wlan.fc.type_subtype | sort | uniq -c
```

Expected shape (the busiest subtype by far is the ACK, `0x001d`):

```
   2 0x0008   # Beacon
   1 0x0004   # Probe Request
   1 0x0005   # Probe Response
   4 0x000b   # Authentication
   2 0x0000   # Association Request
   2 0x0001   # Association Response
   3 0x000c   # Deauthentication
   1 0x000a   # Disassociation
  22 0x001d   # ACK
   ...
```

To tally by *type* rather than subtype, filter on `wlan.fc.type`:

```bash
tshark -r frames-lab.pcap -Y 'wlan.fc.type==0' | wc -l   # management
tshark -r frames-lab.pcap -Y 'wlan.fc.type==1' | wc -l   # control
tshark -r frames-lab.pcap -Y 'wlan.fc.type==2' | wc -l   # data
```

### 2. Walk the first connection in order

List the management and data frames (drop the ACK noise) with a one-line summary each:

```bash
tshark -r frames-lab.pcap \
  -Y 'wlan.fc.type_subtype != 0x1d' \
  -T fields -e frame.number -e wlan.fc.type_subtype -e wlan.sa -e wlan.da
```

Reading top to bottom you should see the lifecycle: beacon → probe request/response → two auth frames
→ association request/response → four EAPOL frames → data. Confirm the network is WPA2-PSK by reading
the RSN information element from a beacon:

```bash
tshark -r frames-lab.pcap -Y 'wlan.fc.type_subtype==0x08' \
  -T fields -e wlan.rsn.akms.type -e wlan.rsn.pcs.type
# akms.type 2 = PSK, pcs.type 4 = CCMP (AES)  ->  WPA2-Personal
```

### 3. Isolate the 4-way handshake and read the message numbers

EAPOL frames are the handshake. Wireshark labels each one from its Key Information field:

```bash
tshark -r frames-lab.pcap -Y eapol \
  -T fields -e frame.number -e wlan_rsna_eapol.keydes.key_info
```

The Key Information values identify the message (standard RSN/AES values): `0x008a` = M1,
`0x010a` = M2, `0x13ca` = M3, `0x030a` = M4. Seeing all four, in order, between the same STA and AP
means a complete handshake — the thing modules 07-08 need.

### 4. Find the deauth burst and tell spoofed from legitimate

Filter for deauthentication frames and read who they claim to be from, who they target, and why:

```bash
tshark -r frames-lab.pcap -Y 'wlan.fc.type_subtype==0x0c' \
  -T fields -e frame.number -e wlan.sa -e wlan.da -e wlan.fixed.reason_code
```

Three frames in a tight burst, source = the AP's BSSID, aimed at the client, reason 7: that pattern —
a *burst* of identical deauths from the AP toward one client — is the fingerprint of a forced
eviction rather than one orderly management frame. Contrast it with the single disassociation
(`0x0a`) at the end of the capture, sent *by the client* with reason 3 ("leaving"): that is a station
politely signing off.

### 5. Prove the deauth caused a re-handshake, then extract the flag

This is the payoff. After the deauth burst, the client re-joins and produces a **second** complete
handshake. You already listed EAPOL frames in step 3 — note there are two groups of four, split by the
deauth. The second group is the handshake an attacker would have harvested. Immediately after it, a
data frame carries the lab flag:

```bash
tshark -r frames-lab.pcap -Y 'wlan.fc.type_subtype==0x28' -T fields -e frame.number
# decode the payload bytes of the last data frame (do not `-x | grep` - the hex
# dump wraps the ASCII column, so a multi-line string will not match):
tshark -r frames-lab.pcap -Y 'frame.number==48' -T fields -e data.data | tr -d ':' | xxd -r -p
# simplest of all, across the whole file:
strings frames-lab.pcap | grep OSWP210
```

Finding the flag means you have traced the whole story: lifecycle → eviction → re-handshake → the
frame that follows it.

### 6. (Hardware-dependent, OPTIONAL) The live equivalent against your own AP

> **This section requires hardware and is not needed for the lab's success conditions.** Run it only
> against an access point and a client device that **you own and control**, on a channel you have set,
> in an RF-isolated space if possible. Deauthenticating other people's devices is illegal in most
> jurisdictions. The offline substitute for everything below is the generated capture — it contains
> the identical frame sequence.

With a monitor-mode-capable adapter you can observe (and, for your own gear, produce) the same frames
live. The capture half is passive and benign:

```bash
sudo airmon-ng start wlan0                 # aircrack-ng 1.7: adapter -> monitor mode (wlan0mon)
sudo airodump-ng -c 6 --bssid <YOUR_AP_BSSID> -w mycap wlan0mon
```

Watching the airodump-ng screen, reconnect your own client to your own AP and you will see the same
auth/assoc/EAPOL sequence scroll by; `WPA handshake: <BSSID>` appears when all four EAPOL frames are
captured. The injection half — forcing your own client to re-handshake — is the deauth:

```bash
# targeted deauth of YOUR OWN client from YOUR OWN AP (hardware + legal ownership required)
sudo aireplay-ng --deauth 3 -a <YOUR_AP_BSSID> -c <YOUR_CLIENT_MAC> wlan0mon
sudo airmon-ng stop wlan0mon               # teardown: restore managed mode
```

If you do not have the hardware, you have already done the analytically important part offline. The
live tools are covered in depth in Module 07.

## Tools reference

Pin these versions for reproducibility.

| Tool | Version | Role in this module | One-line example |
|------|---------|---------------------|------------------|
| Python | 3.11+ | runs the capture generator | `python3 generate_capture.py` |
| scapy | `2.6.1` | builds the synthetic `.pcap` offline | `pip install scapy==2.6.1` |
| Wireshark | `4.4.x` | GUI frame dissection | open `frames-lab.pcap`, filter `wlan.fc.type_subtype==0x0c` |
| tshark | `4.4.x` | CLI dissection / scripting | `tshark -r frames-lab.pcap -Y eapol` |
| aircrack-ng suite | `1.7` | *optional* live capture/inject on your own gear | `aireplay-ng --deauth 3 -a <AP> -c <STA> wlan0mon` |

Display filters you will reuse constantly:

| Filter | Shows |
|--------|-------|
| `wlan.fc.type==0` / `==1` / `==2` | management / control / data |
| `wlan.fc.type_subtype==0x08` | beacons |
| `wlan.fc.type_subtype==0x0b` | authentication frames |
| `wlan.fc.type_subtype==0x0c` | deauthentication frames |
| `wlan.fc.type_subtype==0x0a` | disassociation frames |
| `eapol` | the 4-way handshake |
| `wlan.fixed.reason_code==7` | reason-code-7 deauth/disassoc |
| `wlan.sa==<mac>` / `wlan.da==<mac>` | frames from / to a MAC |

## Common pitfalls

- **Confusing 802.11 authentication with the password check.** Open-system auth (subtype 0x0b) always
  succeeds and proves nothing. The passphrase is validated by the 4-way handshake. If you see auth +
  assoc but no EAPOL, you captured a join on an *open* network, not a WPA2 one.
- **Drowning in ACKs.** Control frames, especially ACKs, dominate real captures. Filter them out
  (`wlan.fc.type_subtype != 0x1d`) when you are trying to read the story, or you will lose it.
- **Expecting a full handshake from M1 alone.** One EAPOL frame is not a handshake. An offline attack
  needs at least M1 and M2 (for the nonces and the M2 MIC). A capture with only M1 — common right
  after a deauth if the client wandered off — is useless for cracking; you deauth again.
- **Trusting the source address of a deauth.** The source MAC of a forged deauth is the AP's BSSID by
  design. The address field does not tell you who really sent it; the *pattern* (bursts, timing,
  reason codes) and the lack of PMF do.
- **Deauthing on the wrong channel.** Live, a deauth only reaches a client if your radio is on the
  AP's channel. Lock the channel (`airodump-ng -c`) before injecting; channel hopping will make the
  attack look like it "doesn't work."
- **Assuming a missing handshake means a strong network.** It usually just means no client joined
  during your capture window — which is precisely the gap the deauth closes.

## Detection and mitigation

The root cause of the deauth/disassoc attack is that classic 802.11 **management frames are
unauthenticated**: a receiver cannot tell a forged deauth from a real one. Two layers address it.

**802.11w — Protected Management Frames (PMF / MFP).** This amendment (folded into WPA2 and
*mandatory* in WPA3) cryptographically protects a subset of robust management frames — including
deauthentication and disassociation — using keys from the handshake. With PMF enabled, a client
simply ignores a deauth that is not protected by the correct key, so a forged one has no effect. In
the RSN information element this shows up as the **MFPC** (capable) and **MFPR** (required) bits; the
lab capture deliberately advertises PMF **off** (RSN capabilities `0x0000`) so the attack works.
Enabling PMF-required on your own AP is the single most effective mitigation, and WPA3 makes it the
default. Its limit: PMF protects the *post-association* management frames, not the initial
unauthenticated ones, and a pre-association client can still be disrupted by other means; it also does
not stop raw RF jamming.

**Monitoring and detection.** Even where PMF is not deployed, the attack is noisy and detectable:

- A **wireless IDS** (e.g. Kismet, covered in Module 14) flags a surge of deauth/disassoc frames,
  especially bursts of identical reason-7 frames aimed at one client, or deauths whose source is the
  AP but whose RF characteristics (signal strength, sequence-number gaps) do not match the real AP.
- **Sequence-number analysis**: a real AP increments its 802.11 sequence number smoothly; injected
  frames often break that pattern.
- **Baseline deauth rate**: healthy networks emit few deauths. A rate alarm catches floods cheaply.
- Pair detection with the fix: an alert plus PMF-required turns a working attack into a logged,
  failed one.

MITRE ATT&CK mappings: forged deauth as a Wi-Fi denial-of-service / eviction aligns with **Network
Denial of Service (T1498)**; using the forced re-handshake to then crack the PSK offline is the
adversary objective behind **Brute Force (T1110)** against the captured material.

## Key takeaways

- Every 802.11 frame declares itself in the 2-byte Frame Control field; **type + subtype**
  (`wlan.fc.type_subtype`) is the master key to reading a capture.
- The connection lifecycle is fixed: **beacon/probe → auth → assoc → 4-way handshake → data →
  teardown.** 802.11 "authentication" is not the password step; the 4-way handshake is.
- The **4-way handshake** is what an attacker harvests: M1+M2 give the nonces and a MIC, enabling an
  **offline** passphrase guess that never touches the AP or the real key.
- **Deauthentication** (and disassociation) frames are unauthenticated management frames; forging one
  with the AP's source address evicts a client, which auto-reconnects and emits a **fresh handshake**.
- Spoofed evictions are recognisable: bursts, reason code 7, source = AP BSSID. A graceful client
  disassociation (reason 3) looks nothing like them.
- **802.11w PMF** (required in WPA3) is the fix — clients ignore unprotected deauths — and a wireless
  IDS detects the flood regardless.

## Further reading

- IEEE Std 802.11-2020 — clauses on frame formats (§9), the MAC management service (§11), and
  Protected Management Frames (§12). <https://standards.ieee.org/standard/802_11-2020.html>
- IEEE Std 802.11w-2009 — Protected Management Frames amendment (now part of 802.11-2020).
- Wi-Fi Alliance, *WPA3 Specification* — PMF made mandatory. <https://www.wi-fi.org/discover-wi-fi/security>
- Wireshark Wiki, *IEEE 802.11* capture and dissection notes. <https://wiki.wireshark.org/Wi-Fi>
- Scapy documentation, 802.11 layers (`Dot11`, `Dot11Beacon`, `Dot11Deauth`, `EAPOL`).
  <https://scapy.readthedocs.io/>
- Aircrack-ng documentation, `airodump-ng` and `aireplay-ng --deauth`. <https://www.aircrack-ng.org/>
- MITRE ATT&CK: Network Denial of Service (T1498), Brute Force (T1110).
  <https://attack.mitre.org/techniques/T1498/>
