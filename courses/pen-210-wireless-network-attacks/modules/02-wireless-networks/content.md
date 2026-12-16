# Wireless Networks

Course: PEN-210, Module 02 · Level 200 (OSWP)

Module 01 covered the IEEE 802.11 standard itself: the amendments (a/b/g/n/ac/ax),
the PHY, channels, and the shape of a frame. This module is about how real devices
are *organized* into networks on top of that standard: the service sets (BSS, ESS,
IBSS), the identifiers that name them (SSID, BSSID), the management frames that
advertise and discover them (beacons, probes), and the authentication/association
state machine a client walks through before it can pass data. These are the
primitives every later attack in PEN-210 manipulates, so read a capture fluently
first.

## Learning objectives

By the end of this module you should be able to:

1. Distinguish infrastructure mode from ad-hoc mode and explain the role of the
   distribution system (DS) in each.
2. Define BSS, ESS and IBSS, and map BSSID and SSID onto the frames that carry them.
3. Read a beacon and a probe request/response pair to extract a network's SSID,
   BSSID, channel and capabilities (open vs privacy, ESS vs IBSS).
4. Trace the authentication -> association state machine across captured frames,
   including reassociation (roaming) and failure/deauthentication cases.
5. Reveal a hidden (cloaked) SSID from an active probe exchange, and explain why
   cloaking is not a security control.
6. Enumerate the access points and client stations present in an offline capture
   and summarise the environment (who is talking to whom, on what channel).

## Background

### Infrastructure vs ad-hoc

802.11 defines two ways to build a network.

- **Infrastructure mode.** Every client (a *station*, or STA) talks through a
  central **access point** (AP). The AP bridges the wireless medium onto a wired
  **distribution system** (DS) — usually Ethernet to the rest of the LAN. Clients do
  not talk to each other directly; frames go STA -> AP -> STA. This is what almost
  every home and office Wi-Fi network uses.
- **Ad-hoc mode.** Stations talk **peer-to-peer** with no AP and no DS. There is no
  bridge to a wired network. 802.11 calls an ad-hoc cell an **IBSS** (see below).
  Ad-hoc is rare in practice but still shows up in direct device links, some IoT,
  and legacy gear — and it looks different on the wire, so you must recognise it.

```
Infrastructure (BSS)                 Ad-hoc (IBSS)

   STA-A                                STA-A ----- STA-B
      \                                     \       /
       \                                     \     /
        AP === DS (wired LAN)                 STA-C
       /
      /
   STA-B
```

### Service sets: BSS, ESS, IBSS

A **service set** is a group of devices that share the same wireless network.

- **BSS (Basic Service Set)** — one AP and the stations associated to it. The BSS is
  identified by the **BSSID**, which in infrastructure mode is the AP radio's MAC
  address.
- **ESS (Extended Service Set)** — several BSSes glued together by the DS so they
  present a single logical network. Every AP advertises the *same SSID* but each has
  its *own BSSID* and often a different channel. Roaming between them is how your
  phone stays on "CORP-WiFi" as you walk across a building.
- **IBSS (Independent BSS)** — an ad-hoc cell. There is no AP, so the BSSID is a
  *randomly generated, locally-administered* value shared by the peers rather than
  any device's real MAC. Beacons in an IBSS are sent by whichever peer wins a small
  contention each interval.

```
      ESS "CORP"  (one SSID, two BSSIDs, two channels)
   ┌─────────────────────────────┐
   │  BSS 1                BSS 2  │
   │  BSSID ..c0:00:01     BSSID ..c0:00:02
   │  ch 1                 ch 11  │
   │  SSID "PEN210-CORP"   SSID "PEN210-CORP"
   └──────────────┬──── DS ───┬───┘
                  client roams across
```

### Identifiers: SSID vs BSSID

- **SSID (Service Set Identifier)** — the human-readable *network name*, up to 32
  bytes. Carried in an information element (IE) inside beacons, probe requests and
  probe responses. Multiple APs can share one SSID (that is exactly what an ESS is),
  so an SSID is *not* unique.
- **BSSID (Basic Service Set Identifier)** — a 48-bit MAC-format value that uniquely
  names one BSS. In infrastructure mode it is the AP's radio MAC; in an IBSS it is a
  random locally-administered MAC. The BSSID is what distinguishes two APs that share
  a name.

Rule of thumb: **SSID answers "which network is this?"; BSSID answers "which radio?"**

### Management frames: beacons and probes

Everything you discover about a network before you join it travels in **management
frames** (802.11 type 0). Three subtypes matter here:

- **Beacon (subtype 8).** Broadcast by the AP ~10 times a second (every ~102.4 ms by
  default: a *beacon interval* of 100 time units). It announces the network's SSID,
  supported rates, the current channel (DS Parameter Set IE), and a **capabilities**
  field whose bits tell you ESS vs IBSS and whether *privacy* (encryption) is on.
  Beacons are how passive scanners find networks without transmitting.
- **Probe request (subtype 4).** Sent by a client that is actively looking. A
  *directed* probe names a specific SSID ("is PEN210-CORP here?"); a *wildcard* probe
  carries a zero-length SSID ("any network, please respond"). Probe requests leak the
  names of networks a device has previously joined — useful for reconnaissance.
- **Probe response (subtype 5).** The AP's unicast reply to a probe request. It
  carries the same descriptive IEs a beacon does. Crucially, a **hidden** network
  that omits its name from beacons will still return it in a probe response.

### Hidden (cloaked) SSIDs

An AP can be configured to "hide" its SSID by sending beacons whose SSID IE is
present but **zero-length** (or filled with null bytes). This stops the name from
appearing in a passive scan. It is *not* a security control:

- The BSSID, channel and capabilities are still broadcast in every beacon.
- When a legitimate client connects, its directed probe request *and* the AP's probe
  response both contain the real SSID in cleartext. Capture one association and the
  name is yours.

Treat SSID cloaking as obscurity, not protection.

### The authentication / association state machine

Before a station can send data through an AP it must climb through three states.
802.11 (open-system) uses a short handshake:

```
   State 1: Unauthenticated, Unassociated
        │   client -> AP : Authentication (seq 1)
        │   AP -> client : Authentication (seq 2, status 0 = success)
        ▼
   State 2: Authenticated, Unassociated
        │   client -> AP : Association Request   (subtype 0)
        │   AP -> client : Association Response   (subtype 1, status 0, AID assigned)
        ▼
   State 3: Authenticated, Associated   <-- can now pass data frames
        │
        │   roaming within an ESS: client -> new AP Reassociation Request (subtype 2)
        │   leaving / evicted:     Deauthentication (subtype 12) or Disassociation (10)
        ▼
   back to State 1
```

Key points for reading captures:

- **Open-system authentication** (the default for WPA/WPA2-PSK and open networks) is
  just a two-frame formality — it proves nothing. The *encryption* handshake (the
  WPA 4-way handshake) happens *after* association and is covered in Module 03.
  Legacy WEP shared-key auth is the only variant that actually challenges here.
- The **Association Response** carries a **status code** (0 = success; non-zero =
  refused, e.g. 17 = "AP cannot handle additional stations") and, on success, an
  **Association ID (AID)** that the AP uses to address the client.
- **Reassociation (subtype 2)** is used when a client roams to another AP *in the
  same ESS*; a fresh join to an unrelated AP uses an ordinary Association Request.
- **Deauthentication (subtype 12)** carries a reason code and drops the client back
  to State 1. Because these frames are unauthenticated in WPA2, a forged deauth is
  the basis of the deauthentication attack you will meet in Module 07.

### Network discovery concepts

Two complementary methods find networks:

- **Passive scanning** — the adapter sits on a channel and just listens for beacons.
  Silent (you transmit nothing) but slow, because you must dwell on each channel long
  enough to catch a beacon, and you will miss cloaked SSIDs.
- **Active scanning** — the adapter transmits probe requests and reads the responses.
  Faster and it reveals hidden SSIDs, but it makes your radio detectable.

On Linux these happen on an interface in **monitor mode**, which hands raw 802.11
frames (with a RadioTap header of PHY metadata) up to tools like `airodump-ng`,
Kismet and Wireshark. This module works on a *pre-captured* file so you can practise
the reading without any of that hardware — the capture format is identical.

## Technique walkthroughs

The walkthroughs below operate on the offline capture `lab/wireless-networks.pcap`
(generated by `lab/generate_capture.py`, pinned to `scapy==2.6.1`). Every address is
a fabricated locally-administered MAC and every SSID is a `PEN210-*` lab name; no real
network is involved. Tool versions used below: **Wireshark/tshark 4.2.x**,
**aircrack-ng 1.7**, **scapy 2.6.1**.

### 1. Inventory every network from beacons

**What.** List the BSSes in range and their SSID / BSSID / channel / privacy.

**Why it works.** Each AP (and each IBSS) emits beacons carrying an SSID IE, a DS
Parameter Set IE (the channel), and a capabilities field. Filtering for the beacon
subtype and reading those fields reconstructs the environment.

```bash
# Beacon subtype only (type 0 / subtype 8), one line per frame:
tshark -r lab/wireless-networks.pcap \
  -Y 'wlan.fc.type_subtype == 0x08' \
  -T fields -e wlan.bssid -e wlan.ssid \
  -e wlan_radio.channel -e wlan.ds.current_channel \
  -e wlan.fixed.capabilities.privacy -e wlan.fixed.capabilities.ibss
```

Expected (SSID shown as hex bytes by tshark; decode with `-o ...` or read in the GUI):

```
02:00:5e:c0:00:01   PEN210-CORP    1    privacy=1  ibss=0
02:00:5e:c0:00:02   PEN210-CORP    11   privacy=1  ibss=0   <- same SSID, 2nd BSS = ESS
02:00:5e:60:00:06   PEN210-GUEST   6    privacy=0  ibss=0   <- open network
02:00:5e:11:dd:e0   <empty>        6    privacy=1  ibss=0   <- cloaked SSID
02:ad:0c:13:37:00   PEN210-ADHOC   1    privacy=0  ibss=1   <- ad-hoc IBSS
```

The two rows sharing `PEN210-CORP` on different BSSIDs/channels are the giveaway
that you are looking at a single ESS. The `ibss=1` row is an ad-hoc cell, and its
BSSID (`02:ad:...`) is a random locally-administered value, not a device MAC.

In the Wireshark GUI, `Wireless -> WLAN Traffic` gives the same inventory as a table.

### 2. Reveal the hidden SSID from the probe exchange

**What.** Recover the name of the cloaked BSS `02:00:5e:11:dd:e0`.

**Why it works.** The beacon hides the name, but the AP answers a *directed* probe
request with a probe response that contains the SSID in cleartext.

```bash
# Probe responses from the cloaked BSSID carry the real name:
tshark -r lab/wireless-networks.pcap \
  -Y 'wlan.fc.type_subtype == 0x05 && wlan.bssid == 02:00:5e:11:dd:e0' \
  -T fields -e wlan.ssid
# -> 50:45:4e:32:31:30:2d:53:45:43:52:45:54   ("PEN210-SECRET")
```

You can also work from the client side: the laptop's directed probe *request* names
the SSID it is hunting for, before any AP answers.

### 3. Trace the authentication/association handshake

**What.** Follow station `02:00:5e:aa:00:07` from unauthenticated to associated on
CORP AP1.

**Why it works.** The four management subtypes appear in strict order. Filtering for
them in time order reconstructs the state machine.

```bash
tshark -r lab/wireless-networks.pcap \
  -Y 'wlan.fc.type_subtype in {0x0b 0x00 0x01 0x02}' \
  -T fields -e frame.number -e wlan.fc.type_subtype \
  -e wlan.sa -e wlan.da -e wlan.fixed.status_code -e wlan.fixed.aid
```

You should see, for the laptop + CORP AP1:

```
Auth (0x0b) STA -> AP            # seq 1 request
Auth (0x0b) AP  -> STA status 0  # seq 2 success  -> State 2
Assoc Req (0x00) STA -> AP
Assoc Resp (0x01) AP -> STA status 0 aid 0x002A    # success -> State 3
```

The AID in that association response (`0x002A`) is the flag for exercise 3. Later in
the file the same laptop performs a **Reassociation Request (0x02)** to CORP AP2 —
that is the roam across the ESS, and the AP2 response assigns a *different* AID.

### 4. Find the rejected association and the eviction

**What.** Identify a failed join and a deauthentication.

**Why it works.** A non-zero status code in an association response means refusal;
a deauth frame (subtype 12) carries a reason code.

```bash
# Any association response with a non-zero status = rejection:
tshark -r lab/wireless-networks.pcap \
  -Y 'wlan.fc.type_subtype == 0x01 && wlan.fixed.status_code != 0' \
  -T fields -e wlan.sa -e wlan.da -e wlan.fixed.status_code
# -> GUEST AP refuses the phone with status 17 ("cannot handle more STAs")

# Deauthentication and its reason code:
tshark -r lab/wireless-networks.pcap \
  -Y 'wlan.fc.type_subtype == 0x0c' \
  -T fields -e wlan.sa -e wlan.da -e wlan.fixed.reason_code
# -> CORP AP1 deauths the laptop with reason 2 ("previous auth no longer valid")
```

### 5. Enumerate access points and client stations

**What.** Produce the full list of APs (BSSIDs seen in beacons) and clients (source
addresses of probe requests / data frames that are not a BSSID).

**Why it works.** APs announce themselves in beacons; clients reveal themselves by
sending probe requests, auth/assoc requests and uplink data frames. Subtracting the
BSSID set from the transmitter set leaves the stations.

```bash
# BSSIDs that beacon (the APs / IBSS):
tshark -r lab/wireless-networks.pcap -Y 'wlan.fc.type_subtype==0x08' \
  -T fields -e wlan.bssid | sort -u

# Transmitter addresses of probe requests (the clients actively scanning):
tshark -r lab/wireless-networks.pcap -Y 'wlan.fc.type_subtype==0x04' \
  -T fields -e wlan.sa | sort -u
```

Clients you should find: the laptop `02:00:5e:aa:00:07`, the phone
`02:00:5e:aa:00:42`, and the two ad-hoc peers `02:00:5e:ad:00:0a` /
`02:00:5e:ad:00:0b` that appear only in IBSS data frames.

### Live-RF substitute (optional, your own equipment only)

The capture above is the primary, hardware-free path. If you own a Wi-Fi adapter
that supports monitor mode and your own AP, you can reproduce the same reading
against live RF — **only on a network you own and control, never a third party's**:

```bash
# Put YOUR adapter into monitor mode (device name will differ):
sudo airmon-ng start wlan0                 # aircrack-ng 1.7
# Discover YOUR networks passively, write a capture:
sudo airodump-ng --write mycap --output-format pcap wlan0mon
# Stop with Ctrl-C, then read mycap-01.cap exactly as the .pcap above.
```

What live capture adds that the synthetic file cannot: real signal strength (RSSI),
real timing/jitter, retries, and real driver/RadioTap quirks. What it costs: legal
and privacy exposure if you are near any network that is not yours, and the need for
compatible hardware. When in doubt, stay on the offline file — the frame structure
you are learning to read is identical.

## Tools reference

| Tool | Version | Purpose | One-line example |
|------|---------|---------|------------------|
| `tshark` | 4.2.x | CLI frame dissection & field extraction | `tshark -r f.pcap -Y 'wlan.fc.type_subtype==0x08' -T fields -e wlan.ssid` |
| Wireshark | 4.2.x | GUI dissection; `Wireless -> WLAN Traffic` summary | open `f.pcap`, apply display filter `wlan.fc.type_subtype==0x05` |
| `airodump-ng` | aircrack-ng 1.7 | Live AP/client discovery (own gear) | `sudo airodump-ng wlan0mon` |
| `airmon-ng` | aircrack-ng 1.7 | Enable monitor mode on your adapter | `sudo airmon-ng start wlan0` |
| `scapy` | 2.6.1 | Generate/inspect the synthetic capture | `python3 generate_capture.py` |

Useful tshark display filters for this module:

| Goal | Filter |
|------|--------|
| Beacons | `wlan.fc.type_subtype == 0x08` |
| Probe requests | `wlan.fc.type_subtype == 0x04` |
| Probe responses | `wlan.fc.type_subtype == 0x05` |
| Authentication | `wlan.fc.type_subtype == 0x0b` |
| Association request / response | `wlan.fc.type_subtype == 0x00` / `0x01` |
| Reassociation request | `wlan.fc.type_subtype == 0x02` |
| Deauth / disassoc | `wlan.fc.type_subtype == 0x0c` / `0x0a` |
| Traffic for one BSS | `wlan.bssid == 02:00:5e:c0:00:01` |
| Privacy (encryption) on | `wlan.fixed.capabilities.privacy == 1` |
| Ad-hoc (IBSS) | `wlan.fixed.capabilities.ibss == 1` |

## Common pitfalls

- **Confusing SSID with BSSID.** Two APs with the same SSID are normal (an ESS). Use
  the BSSID to tell radios apart, and the channel to tell which one a client is on.
- **Assuming the beacon shows everything.** Cloaked networks omit the SSID from
  beacons; you must read the probe exchange. Conversely, a probe *request* can name a
  network that is not even present (it is the client's saved-network memory leaking).
- **Treating open-system auth as "security".** The two auth frames are a formality.
  Encryption is negotiated *after* association (Module 03); auth success says nothing
  about whether traffic is protected.
- **Reading addresses off the wrong field.** 802.11 has up to four address fields;
  which one is the transmitter/receiver/BSSID depends on the ToDS/FromDS bits. In
  tshark prefer the resolved fields `wlan.sa`, `wlan.da`, `wlan.ta`, `wlan.ra` and
  `wlan.bssid` rather than `wlan.addr1..4`.
- **Expecting ad-hoc BSSIDs to be a device MAC.** An IBSS BSSID is random and
  locally-administered; don't try to look it up as a vendor OUI.
- **Forgetting the channel when scanning live.** A single adapter hears one channel at
  a time. If you only ever see networks on channel 6, your card never hopped — the
  offline file sidesteps this, but it bites on real hardware.

## Detection and mitigation

Reconnaissance of this kind is mostly passive, so detection focuses on the *active*
and *abusive* parts, and mitigation on reducing what an attacker can learn or forge.

**Detection (defensive / blue-team).**

- A **wireless IDS (WIDS)** — e.g. Kismet (Module 14) or a vendor WIPS — flags
  anomalies: a BSSID advertising a known SSID that is not an authorised AP (an
  *evil twin* / rogue AP, Module 10), a flood of deauthentication/disassociation
  frames, or association storms.
- **Deauth/disassoc floods** stand out as a burst of subtype 0x0c/0x0a frames,
  often with a spoofed AP source. Alert on rate and on reason-code patterns.
- **Rogue-AP detection** compares observed (SSID, BSSID, channel) tuples against an
  inventory of sanctioned APs; any new BSSID claiming your SSID is suspect.
- **Mapping probe requests to devices** lets defenders spot scanning/tracking, which
  is also why clients now randomise their MAC in probe requests.

**Mitigation (hardening the network you own).**

- Deploy **802.11w (Protected Management Frames, PMF)**. It authenticates
  deauth/disassoc frames so they can no longer be trivially forged — the single most
  effective fix for the deauth attack. Require it where clients support it (WPA3
  mandates it).
- Do **not** rely on SSID cloaking or MAC filtering as security; both are trivially
  defeated (cloaking via the probe exchange above, MAC filters via spoofing a seen
  client address). Use strong WPA2/WPA3 authentication instead (Modules 03, 08, 11).
- Maintain an **authorised-AP inventory** and run continuous rogue-AP monitoring so an
  evil twin on your SSID is caught quickly.
- Prefer **infrastructure mode with managed APs** over ad-hoc links, which bypass
  central policy and logging entirely.

## Key takeaways

- Infrastructure mode routes everything through an AP and a distribution system;
  ad-hoc mode is peer-to-peer with no AP (an IBSS, random BSSID).
- A **BSS** is one AP; an **ESS** is several BSSes sharing one SSID (different BSSIDs,
  usually different channels) joined by the DS; an **IBSS** is an ad-hoc cell.
- **SSID** is the (non-unique) network name; **BSSID** uniquely names a radio/BSS.
- Beacons advertise a network passively; probe request/response pairs discover it
  actively and *reveal cloaked SSIDs*. Cloaking is obscurity, not security.
- A client joins via **auth -> association**, moving through three states; the assoc
  response carries a status code and an AID. Roaming within an ESS uses reassociation;
  leaving uses deauth/disassoc.
- You can read all of this from a capture file without any radio — the frame
  structure is identical to live monitor-mode capture.

## Further reading

- IEEE Std 802.11-2020 — base standard: service sets, management frames, the
  authentication/association state machine (clauses 4, 9 and 11).
- IEEE Std 802.11w-2009 — Protected Management Frames (folded into 802.11-2020).
- Wireshark documentation — IEEE 802.11 dissector and `wlan.*` display-field
  reference: <https://www.wireshark.org/docs/dfref/w/wlan.html>.
- aircrack-ng documentation — `airodump-ng` and `airmon-ng`:
  <https://www.aircrack-ng.org/documentation.html>.
- MITRE ATT&CK — T1040 Network Sniffing; T1595 Active Scanning; T1557 Adversary-in-
  the-Middle (rogue AP / evil twin context).
