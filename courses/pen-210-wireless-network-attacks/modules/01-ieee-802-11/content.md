# IEEE 802.11

Course: PEN-210 (Wireless Network Attacks) · Module 01 · Level 200 (OSWP)

> The whole course rests on one idea: Wi-Fi is just Ethernet-like framing carried over radio, governed
> by a public standard you can read. If you can name a frame's type and read its fields, every later
> attack — deauth floods, handshake capture, rogue APs, WPS — becomes "make the right frame appear, or
> read the right frame off the air." This module builds that literacy against a capture you generate
> yourself, so no radio hardware is required to start.

## Learning objectives

By the end of this module you can:

1. Place 802.11 in the ISO/OSI model and explain the split between the PHY and the MAC sublayer.
2. Describe the 2.4 GHz and 5 GHz bands, how channels and channel width map to frequency, and why 2.4 GHz
   channels 1/6/11 are the non-overlapping set.
3. Classify any 802.11 frame as **management**, **control**, or **data** from its Type/Subtype bits.
4. Read the MAC header field by field: Frame Control, Duration/ID, the address fields (and how To-DS/From-DS
   decide what each address means), and the Sequence Control field.
5. Walk the discovery -> authentication -> association -> data -> deauthentication lifecycle at the frame
   level, naming the exact subtype used at each step.
6. Extract concrete values (BSSID, SSID, sequence number, reason code) from a capture with Wireshark/tshark.

## Background

### Where 802.11 lives in the stack

IEEE 802.11 is a family of standards for wireless local area networks (WLANs). It defines only the bottom
two OSI layers. Everything above (IP, TCP, your HTTP request) rides inside the data frames unchanged, which
is why a laptop behaves the same on Wi-Fi as on a cable once it has joined.

```
   OSI layer                802 model
 +-----------------+     +--------------------------+
 | ... upper layers|     |  (carried as payload)    |
 +-----------------+     +--------------------------+
 | 2  Data Link    | <-> | 802.11 MAC sublayer      |  addressing, framing, access control
 |                 |     | (LLC 802.2 above it)     |
 +-----------------+     +--------------------------+
 | 1  Physical     | <-> | 802.11 PHY               |  modulation, bands, channels, rates
 +-----------------+     +--------------------------+
```

- **PHY (physical layer):** turns bits into radio symbols. Different amendments define different PHYs:
  802.11b (DSSS, 2.4 GHz, up to 11 Mbps), 802.11a (OFDM, 5 GHz), 802.11g (OFDM, 2.4 GHz), 802.11n (HT,
  both bands, MIMO), 802.11ac (VHT, 5 GHz), 802.11ax / Wi-Fi 6 (HE, both bands). The letters are
  **amendments** to the one base standard, not separate standards.
- **MAC (medium access control) sublayer:** decides *who transmits when* and wraps the payload in an
  802.11 frame with addresses and control bits. Because radios are half-duplex and cannot detect
  collisions while transmitting, 802.11 uses **CSMA/CA** (carrier sense multiple access with collision
  *avoidance*) plus positive acknowledgements, rather than Ethernet's CSMA/CD.

### Packet vs. frame

A course objective is to tell these apart. A **frame** is the layer-2 unit on the wire/air — the 802.11
MAC header plus its payload. A **packet** is the layer-3 unit (e.g. an IP packet) that travels *inside* a
data frame's payload. Management and control frames carry no IP packet at all: a beacon or an ACK is a
frame with no packet in it. When you capture in monitor mode you see frames; when you capture on a normal
managed interface the driver has already stripped the 802.11 header and handed you Ethernet-looking frames,
so you never see management/control traffic. That is why wireless assessment needs monitor mode (or, here,
a pre-made capture).

### Bands and channels

Wi-Fi operates mainly in two unlicensed bands:

| Band | Typical channels | Channel spacing | Notes |
|------|------------------|-----------------|-------|
| 2.4 GHz | 1–13 (14 in Japan) | 5 MHz centre-to-centre | A 20 MHz channel is wider than the spacing, so neighbours overlap |
| 5 GHz | 36, 40, 44, 48, 52 … 165 | 20 MHz | Many channels, little overlap; some require DFS (radar avoidance) |

In 2.4 GHz a standard channel is ~20–22 MHz wide but centres sit only 5 MHz apart, so channel 1 bleeds into
2, 3, 4, 5. **1, 6, and 11** are the only three 20 MHz channels that do not overlap each other, which is why
surveys and attacks so often hop just across {1,6,11}. 802.11n/ac can bond channels (40/80/160 MHz) for more
throughput at the cost of using more spectrum. For an attacker the practical point is simple: your monitor
interface only hears one channel at a time, so you must know (or hop across) the target's channel. The
DS Parameter Set element inside a beacon tells you the AP's channel.

### The 802.11 MAC frame

Every 802.11 frame starts with a MAC header. The general (data) header looks like this:

```
 bytes:  2         2        6        6        6        2        6        2        0..n      4
       +---------+--------+--------+--------+--------+--------+--------+--------+---------+------+
       | Frame   |Duration| Addr 1 | Addr 2 | Addr 3 | Seq    | Addr 4 | QoS    | Frame   | FCS  |
       | Control | / ID   |        |        |        | Ctrl   |(opt)   | Ctrl   | Body    |      |
       +---------+--------+--------+--------+--------+--------+--------+--------+---------+------+
```

Not every frame has all fields. Control frames are tiny (an ACK is just Frame Control + Duration + one
address + FCS). Address 4 appears only in WDS/mesh (both To-DS and From-DS set). QoS Control appears only in
QoS data frames (802.11e and later). Let's take the header apart.

#### Frame Control (2 bytes)

This is the field that classifies the frame. The bits you care about:

```
 bits:  2        2       4        1      1      1      1       1      1       1       1
      +--------+-------+--------+------+------+------+-------+------+-------+-------+------+
      |Protocol| Type  |Subtype |To DS |FromDS| More |Retry  |Power |More   |Protec-|Order |
      |Version |       |        |      |      | Frag |       | Mgmt |Data   |ted    |      |
      +--------+-------+--------+------+------+------+-------+------+-------+-------+------+
```

- **Type (2 bits):** `00` = Management, `01` = Control, `10` = Data, `11` = Extension (rare).
- **Subtype (4 bits):** which management/control/data frame it is (table below).
- **To DS / From DS:** whether the frame is going to / coming from the distribution system (the wired side).
  Their combination decides what Address 1/2/3 mean:

  | To DS | From DS | Scenario | Addr1 (RX) | Addr2 (TX) | Addr3 |
  |------:|--------:|----------|------------|------------|-------|
  | 0 | 0 | Management/control, or IBSS data | DA | SA | BSSID |
  | 0 | 1 | AP -> station (downlink) | DA | BSSID | SA |
  | 1 | 0 | Station -> AP (uplink) | BSSID | SA | DA |
  | 1 | 1 | AP -> AP (WDS/mesh) | RA | TA | DA (Addr4 = SA) |

  Address 1 is *always* the immediate receiver (the ACK is sent to Addr2). Reading To-DS/From-DS first,
  then the address table, tells you who really sent and who really should get the frame.

- **Protected (a.k.a. WEP/Protected Frame bit):** set when the body is encrypted (WEP/TKIP/CCMP). Management
  frames are protected only when 802.11w (Management Frame Protection) is in use — which is exactly why
  classic deauthentication attacks work: the deauth is an *unprotected* management frame anyone can forge.

#### Duration/ID (2 bytes)

Usually a microsecond value that updates every receiver's Network Allocation Vector (NAV) — a virtual
carrier-sense timer that reserves the medium (part of CSMA/CA and the RTS/CTS handshake).

#### Address fields (6 bytes each)

48-bit MAC addresses. The **BSSID** identifies the basic service set; in infrastructure mode it is the AP's
radio MAC. A locally-administered address has bit 0x02 set in the first octet — every address in this
module's lab capture (`02:00:5e:...`) is locally administered and fabricated on purpose.

#### Sequence Control (2 bytes)

Split into a 4-bit **Fragment Number** and a 12-bit **Sequence Number** (0–4095, wrapping). The transmitter
increments the sequence number per frame so the receiver can detect duplicates (a retransmitted frame keeps
its sequence number and sets the Retry bit). Sequence numbers are a cheap tell in analysis: a flood of
forged frames often reuses or jumps sequence numbers in a way real traffic does not.

### The three frame classes and their subtypes

```
                         802.11 frame
         +------------------+------------------+----------------+
         |  Management (00) |   Control (01)   |    Data (10)   |
         +------------------+------------------+----------------+
          Beacon (8)          RTS (11)           Data (0)
          Probe Req (4)       CTS (12)           Null (4)
          Probe Resp (5)      ACK (13)           QoS Data (8)
          Auth (11)           Block Ack (9)      QoS Null (12)
          Deauth (12)         PS-Poll (10)
          Assoc Req (0)
          Assoc Resp (1)
          Reassoc Req (2)
          Reassoc Resp (3)
          Disassoc (10)
          Action (13)
```

- **Management** frames build and tear down the relationship between a station and an AP: advertising a
  network (beacon), discovering it (probe), proving identity (auth), joining (assoc), and leaving
  (disassoc/deauth). They carry **information elements (IEs)** — tagged TLV fields such as SSID, Supported
  Rates, DS Parameter Set (channel), RSN (WPA2/3 crypto) and vendor-specific tags (WPS lives here).
- **Control** frames keep the medium orderly: RTS/CTS reserve it, ACK confirms receipt, Block Ack confirms a
  burst. They are header-only and carry no body.
- **Data** frames carry the actual upper-layer packets. QoS data frames add a QoS Control field.

### The association lifecycle, frame by frame

This is the sequence you will trace in the lab. In infrastructure (BSS) mode a station joins an AP like so:

```
 STA                                   AP (BSSID)
  |                                       |
  |   <--------- Beacon (subtype 8) ------|   AP advertises SSID, channel, rates, security (broadcast)
  |                                       |
  |---- Probe Request (subtype 4) ------->|   STA asks "is SSID X here?"  (reveals hidden SSIDs)
  |   <------ Probe Response (subtype 5)--|   AP answers with its capabilities
  |                                       |
  |---- Authentication seq 1 (st 11) ---->|   Open System: "I'd like to authenticate"
  |   <-- Authentication seq 2 (st 11) ---|   AP: status 0 = success  (Open System auths everyone)
  |                                       |
  |---- Association Request (st 0) ------>|   STA: "join me, here are my rates/SSID"
  |   <-- Association Response (st 1) ----|   AP: status 0, assigns an Association ID (AID)
  |                                       |
  |======== Data frames (type 2) ========|   now packets flow; 802.1X/4-way handshake if WPA2/3
  |                                       |
  |   <----- Deauthentication (st 12) ----|   either side ends the session; carries a reason code
```

Two subtleties that matter for attacks:

- **Open System authentication is not security.** It is a two-frame formality that returns status 0 for
  everyone; the real access control in WPA2/3-Personal happens *after* association, in the 4-way handshake
  (covered in the encryption modules). "802.11 authentication" and "network authentication" are different
  things.
- **Deauth/disassoc are notifications, not requests.** Because they are unprotected management frames (unless
  802.11w is on), an attacker can spoof them from the AP's BSSID to kick a client off — the basis of the
  deauthentication attack and of handshake-capture setups. Each carries a **reason code** (e.g. 1 =
  unspecified, 7 = "class 3 frame received from nonassociated station"), useful for fingerprinting what
  happened.

## Technique walkthroughs

The walkthroughs below use the module's synthetic capture, `lab/80211-lab.pcap`. Generate your own identical
copy with `lab/generate_capture.py` (pinned to `scapy==2.6.1`) so you understand exactly what each frame is.
Commands assume `tshark`/`wireshark` and are read-only — they open a file, they do not touch any radio.

### 1. Classify frames by Type/Subtype

**What:** split a capture into management/control/data and name each subtype.
**Why it works:** the Type and Subtype bits in Frame Control fully determine the frame class; Wireshark
exposes them as `wlan.fc.type` and `wlan.fc.subtype` and as the readable `wlan.fc.type_subtype`.

```bash
# Count frames by the combined type/subtype code (0x08 = beacon, 0x0b = auth, ...)
tshark -r 80211-lab.pcap -T fields -e wlan.fc.type_subtype | sort | uniq -c
```

Expected: a handful of distinct codes — beacons, probe req/resp, auth, assoc req/resp, ACK, RTS, QoS data,
deauth. In the Wireshark GUI the same split is visible in the Info column and under
`IEEE 802.11 ... > Frame Control Field`.

### 2. Read the MAC header of a beacon

**What:** pull the BSSID, SSID and channel an AP advertises.
**Why it works:** a beacon's Addr2/Addr3 are the BSSID; the SSID and DS Parameter Set are information
elements in the body (`wlan.ssid`, `wlan.ds.current_channel`).

```bash
tshark -r 80211-lab.pcap -Y "wlan.fc.type_subtype == 0x08" \
       -T fields -e wlan.bssid -e wlan.ssid -e wlan.ds.current_channel
```

Expected: one beacon advertises `PEN210-OPEN` on channel 6; another advertises an **empty** SSID
(a cloaked/hidden network) on channel 11. The empty SSID is the whole point of the next step.

### 3. Reveal a hidden SSID from a probe response

**What:** recover a cloaked network's name.
**Why it works:** hiding an SSID only blanks it in beacons. A station that already knows the name probes for
it by name, and the AP answers with a probe **response** that contains the SSID in clear. Capturing that one
exchange defeats SSID cloaking entirely.

```bash
tshark -r 80211-lab.pcap -Y "wlan.fc.type_subtype == 0x05" \
       -T fields -e wlan.sa -e wlan.ssid
```

Expected: the probe response from the hidden AP carries `PEN210-HIDDEN`. (On live gear you would wait for a
legitimate client to probe, or send a deauth to force a reconnect — against your own AP only.)

### 4. Trace the authentication/association handshake and read the sequence number

**What:** follow the join sequence and extract a specific frame's sequence number.
**Why it works:** filtering on the management subtypes in order shows auth(1) -> auth(2) -> assoc req ->
assoc resp; `wlan.seq` exposes the 12-bit Sequence Number.

```bash
# The ordered join between the station and PEN210-OPEN
tshark -r 80211-lab.pcap \
  -Y "wlan.fc.type_subtype in {0x0b 0x00 0x01}" \
  -T fields -e frame.number -e wlan.fc.type_subtype -e wlan.sa -e wlan.da -e wlan.seq

# The association RESPONSE's sequence number on its own
tshark -r 80211-lab.pcap -Y "wlan.fc.type_subtype == 0x01" -T fields -e wlan.seq
```

Expected: the open-system auth completes (status 0 both ways) and the association **response** carries a
distinctive sequence number. The status code lives in `wlan_mgt.fixed.status_code`; the assigned AID in
`wlan_mgt.fixed.aid`.

### 5. Read a deauthentication reason code

**What:** identify why a session was torn down (and spot a likely spoof).
**Why it works:** deauth frames (subtype 12) carry a fixed 2-byte reason code, `wlan.fixed.reason_code`
(shown as `wlan_mgt.fixed.reason_code` on some builds).

```bash
tshark -r 80211-lab.pcap -Y "wlan.fc.type_subtype == 0x0c" \
       -T fields -e wlan.sa -e wlan.da -e wlan.fixed.reason_code
```

Expected: a deauth sourced from the AP's BSSID toward the station with a specific reason code. In a real
assessment, a burst of deauths with identical reason codes, reused sequence numbers, and perfect timing is
the signature of an aircrack-ng–style deauth attack rather than a genuine disconnect.

### 6. (Optional, needs your own hardware) Capture live frames in monitor mode

**What:** reproduce the capture off the air instead of from the file.
**Why it works:** a monitor-mode interface hands the raw 802.11 header (management/control/data) to the
capture stack; a managed interface does not.

> **Hardware and legality.** This step needs a Wi-Fi adapter whose driver supports monitor mode (many
> Atheros `ath9k`, Ralink/MediaTek `rt2800usb`, and Realtek adapters do) on a Linux host — the course later
> covers choosing one. Point it **only at your own AP and your own client**. Capturing, deauthing, or probing
> any network you do not own is illegal in most jurisdictions. If you have no suitable adapter, the offline
> `80211-lab.pcap` is the full substitute and every lab success condition is met from the file alone.

```bash
# Example only — run against YOUR OWN AP/adapter, on the AP's channel.
sudo airmon-ng start wlan0                 # creates wlan0mon (puts the radio in monitor mode)
sudo iw dev wlan0mon set channel 6         # match your AP's channel
sudo tcpdump -i wlan0mon -w my-capture.pcap # Ctrl-C to stop; open the same way as the lab file
sudo airmon-ng stop wlan0mon               # restore managed mode when done
```

## Tools reference

| Tool | Purpose | Key flags | One-line example |
|------|---------|-----------|------------------|
| `tshark` | CLI frame dissection | `-r` read file, `-Y` display filter, `-T fields -e` extract fields | `tshark -r cap.pcap -Y "wlan.fc.type_subtype==0x08" -T fields -e wlan.ssid` |
| `wireshark` | GUI dissection | File > Open; filter bar; "Decode As" | open `80211-lab.pcap` and type `wlan.fc.type_subtype==0x0c` |
| `capinfos` | capture summary | `-c` frame count | `capinfos -c 80211-lab.pcap` |
| `python3 generate_capture.py` | build the synthetic capture | positional output path | `python3 generate_capture.py my.pcap` (needs `scapy==2.6.1`) |
| `airmon-ng` | enable monitor mode (live, own HW) | `start`/`stop <iface>` | `sudo airmon-ng start wlan0` |
| `iw` | configure the radio | `dev <if> set channel N` | `sudo iw dev wlan0mon set channel 6` |

Handy Wireshark display filters: `wlan.fc.type==0` (management), `wlan.fc.type==1` (control),
`wlan.fc.type==2` (data), `wlan.fc.type_subtype==0x08` (beacon), `wlan.addr==02:00:5e:10:00:01` (one device),
`wlan.ssid=="PEN210-OPEN"`, `wlan.seq==1337`.

## Common pitfalls

- **Capturing on a managed interface and seeing no management frames.** Normal mode hides the 802.11 header.
  You need monitor mode (or this lab's file). "I don't see any beacons" almost always means the interface
  isn't in monitor mode.
- **Confusing 802.11 Open System authentication with network security.** Status 0 from an auth frame means
  the *link-layer* auth succeeded; it says nothing about WPA2/3, which happens after association.
- **Reading addresses without checking To-DS/From-DS first.** Addr1/2/3 change meaning with those two bits.
  Decide direction, then map the address table — otherwise you will mislabel sender and receiver.
- **Assuming a seen channel from the radio.** Monitor mode hears one channel at a time; if you did not set
  the channel (or hop), you simply miss everything elsewhere. Read the DS Parameter Set from a beacon.
- **Filter field name drift.** Across Wireshark versions some fields are `wlan.fixed.reason_code` vs
  `wlan_mgt.fixed.reason_code`, `wlan.ssid` vs `wlan_mgt.ssid`. If a filter returns nothing, check the field
  name in the detail pane (right-click > Apply as Filter).
- **2.4 GHz "I'll just use channel 3."** Channels overlap; interference analysis assumes {1,6,11}. Picking a
  middle channel quietly steps on two neighbours.

## Detection and mitigation

Even though this is a foundations module, the frame literacy above maps directly onto defence:

- **Management Frame Protection (802.11w / PMF):** signs/encrypts deauth, disassoc and action frames so they
  cannot be trivially forged. Mandatory in WPA3 and available in WPA2. This is the single biggest mitigation
  against the deauth/disassoc attacks the frame format otherwise allows. Detect gaps by checking whether your
  own APs advertise PMF-required in their RSN information element.
- **Wireless IDS (WIDS) baselining on frame metadata:** a sensor (e.g. Kismet, later in the course) flags
  deauth/disassoc storms, reason-code anomalies, sequence-number resets, and beacons claiming your SSID from
  an unexpected BSSID (rogue AP / evil twin). The fields you learned to read here — `wlan.fc.type_subtype`,
  `wlan.seq`, `wlan.fixed.reason_code`, `wlan.bssid`, `wlan.ssid` — are exactly the features a WIDS keys on.
- **SSID cloaking is not a control.** Because a probe response reveals the name, treat hidden SSIDs as
  obscurity only; rely on strong WPA2/3 keys or 802.1X instead.
- **Minimise beaconed detail / rotate where appropriate:** vendor and capability IEs in beacons leak device
  models; enterprise environments monitor for unknown BSSIDs advertising known SSIDs.
- **Maps to MITRE ATT&CK:** Network Sniffing (T1040) and, for the forged-deauth family, Network Denial of
  Service (T1498) and Endpoint DoS (T1499). Detection logic lives in the WIDS/telemetry, not the endpoint.

## Key takeaways

- 802.11 defines only PHY and MAC; upper-layer packets ride unchanged inside **data** frames, while
  **management** and **control** frames carry no IP packet.
- Three frame classes (management/control/data) are set by the Type bits; the Subtype names the exact frame.
  Learn the common subtypes (beacon 8, probe 4/5, auth 11, assoc 0/1, deauth 12, RTS/CTS/ACK 11/12/13).
- The MAC header's To-DS/From-DS bits redefine the three address fields; always read direction before
  addresses. Sequence Control gives a 12-bit per-frame counter useful for spotting forgeries.
- Joining a network is a fixed frame dance: beacon -> probe -> open-system auth -> association -> data, with
  deauth/disassoc to leave. Unprotected management frames are why deauth attacks exist; 802.11w fixes that.
- You can learn all of this with zero hardware by dissecting a self-made capture; monitor mode on your own
  adapter only becomes necessary when you need to make or read *live* frames, against equipment you own.

## Further reading

- IEEE Std 802.11-2020, "Wireless LAN Medium Access Control (MAC) and Physical Layer (PHY) Specifications"
  (clause on MAC frame formats). The base standard is freely available via the IEEE GET program.
- IEEE Std 802.11w-2009, Management Frame Protection (folded into 802.11-2012 and later).
- Gast, M., *802.11 Wireless Networks: The Definitive Guide* (O'Reilly) — frame-format chapters.
- Wireshark 802.11 wiki and display-filter reference: https://wiki.wireshark.org/CaptureSetup/WLAN and
  https://www.wireshark.org/docs/dfref/w/wlan.html
- Linux `mac80211` / `cfg80211` documentation (kernel.org) for how Linux exposes monitor mode.
- MITRE ATT&CK: T1040 (Network Sniffing), T1498 (Network Denial of Service), T1499 (Endpoint DoS).
