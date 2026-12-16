# Answers: IEEE 802.11 — worked solutions

Course: PEN-210 (Wireless Network Attacks) · Module 01 · Level 200 (OSWP)

These are full worked solutions for `lab/README.md`, against the shipped `lab/80211-lab.pcap`. Run every
command from the `lab/` directory. The capture is deterministic (built by `generate_capture.py`,
`scapy==2.6.1`), so your field values will match exactly.

### Flag summary

| Flag | Value | Where it comes from |
|------|-------|---------------------|
| FLAG 1 | `02:00:5e:10:00:01` | BSSID of the beacon advertising SSID `PEN210-OPEN` |
| FLAG 2 | `PEN210-HIDDEN` | SSID revealed in the probe response from the cloaked AP |
| FLAG 3 | `1337` | `wlan.seq` of the association response frame |
| FLAG 4 | `7` | `wlan.fixed.reason_code` of the deauthentication frame |

(Field names can vary slightly by Wireshark build — e.g. `wlan.fixed.reason_code` vs
`wlan_mgt.fixed.reason_code`. If one returns nothing, right-click the field in the detail pane and choose
"Apply as Filter" to learn the exact name your build uses.)

---

## Exercise 1 — Inventory the capture by frame class

Count by top-level type, then by subtype:

```bash
$ capinfos -c 80211-lab.pcap
Number of packets:   14

$ tshark -r 80211-lab.pcap -T fields -e wlan.fc.type | sort | uniq -c
   9 0            # management
   3 1            # control
   2 2            # data

$ tshark -r 80211-lab.pcap -T fields -e wlan.fc.type_subtype | sort | uniq -c
   1 0x0000       # association request
   1 0x0001       # association response
   1 0x0004       # probe request
   1 0x0005       # probe response
   2 0x0008       # beacon
   2 0x000b       # control RTS (0x001b) OR management auth (0x000b) -- see note
   ...
```

> **Note on the combined code.** `wlan.fc.type_subtype` packs type into the high bits and subtype into the
> low bits, so authentication (type 0, subtype 11) shows as `0x0b` while RTS (type 1, subtype 11) shows as
> `0x1b`. If your build prints decimal, auth = 11, assoc req = 0, assoc resp = 1, probe req = 4,
> probe resp = 5, beacon = 8, deauth = 12; RTS = 27, ACK = 29, QoS data = 40. Reading them together with
> `-e wlan.fc.type` removes any ambiguity.

Cleaner breakdown:

```bash
$ tshark -r 80211-lab.pcap -T fields -e frame.number -e wlan.fc.type -e wlan.fc.type_subtype \
         -e wlan.sa -e wlan.da
```

The 14 frames are: 2 beacons, 1 probe request, 1 probe response, 2 authentication, 1 association request,
1 association response, 1 deauthentication (9 management); 2 ACKs + 1 RTS (3 control); 2 QoS data (2 data).

**Result:** management = 9, control = 3, data = 2, total 14. At least five subtypes present (beacon, probe
req/resp, auth, assoc req/resp, deauth, RTS, ACK, QoS data). Success condition met.

---

## Exercise 2 — Read a beacon's MAC header (FLAG 1)

```bash
$ tshark -r 80211-lab.pcap -Y "wlan.fc.type_subtype == 0x08" \
         -T fields -e wlan.bssid -e wlan.ssid -e wlan.ds.current_channel
02:00:5e:10:00:01   PEN210-OPEN
02:00:5e:10:00:02                 11
```

The first beacon advertises `PEN210-OPEN`; its BSSID (Addr2/Addr3) is `02:00:5e:10:00:01` and the DS
Parameter Set shows channel 6 (visible in the detail pane / `wlan.ds.current_channel` for that frame). The
second beacon has a blank SSID on channel 11 — that is Exercise 3's cloaked AP.

In the GUI: select the `PEN210-OPEN` beacon, expand **IEEE 802.11 Beacon frame > ... Transmitter address /
BSS Id**, then **IEEE 802.11 wireless management > Tagged parameters > SSID parameter set** and **DS Parameter
set**.

**FLAG 1 = `02:00:5e:10:00:01`** (channel 6). Success condition met.

---

## Exercise 3 — Defeat SSID cloaking (FLAG 2)

First, confirm the second beacon is cloaked (zero-length SSID). The SSID tag is present but empty:

```bash
$ tshark -r 80211-lab.pcap -Y "wlan.fc.type_subtype == 0x08" \
         -T fields -e wlan.bssid -e wlan.ssid_len -e wlan.ssid
02:00:5e:10:00:01   11   PEN210-OPEN
02:00:5e:10:00:02    0
```

`ssid_len == 0` for BSSID `02:00:5e:10:00:02` — the network name is hidden from beacons. Now read the probe
**response**, which carries the SSID in clear:

```bash
$ tshark -r 80211-lab.pcap -Y "wlan.fc.type_subtype == 0x05" \
         -T fields -e wlan.sa -e wlan.da -e wlan.ssid
02:00:5e:10:00:02   02:00:5e:aa:00:07   PEN210-HIDDEN
```

The AP that beaconed blank (`02:00:5e:10:00:02`) answers a directed probe with its real name. This is the key
point: **cloaking only blanks the beacon** — any client that knows the name probes for it, and the response
discloses it. (The matching probe *request*, `0x04`, sent by the station also contains `PEN210-HIDDEN`; either
frame reveals it.)

**FLAG 2 = `PEN210-HIDDEN`.** Success condition met.

---

## Exercise 4 — Follow the join handshake (FLAG 3)

List the join in order and show direction:

```bash
$ tshark -r 80211-lab.pcap -Y "wlan.fc.type_subtype in {0x0b 0x00 0x01}" \
         -T fields -e frame.number -e wlan.fc.type_subtype -e wlan.sa -e wlan.da -e wlan.seq
5    0x000b   02:00:5e:aa:00:07   02:00:5e:10:00:01   11      # auth seq 1  STA -> AP
7    0x000b   02:00:5e:10:00:01   02:00:5e:aa:00:07   101     # auth seq 2  AP  -> STA
8    0x0000   02:00:5e:aa:00:07   02:00:5e:10:00:01   12      # assoc req   STA -> AP
9    0x0001   02:00:5e:10:00:01   02:00:5e:aa:00:07   1337    # assoc resp  AP  -> STA
```

Confirm the fixed fields reported success and that an AID was assigned:

```bash
# Open System authentication: algorithm 0, both frames status 0 (success)
$ tshark -r 80211-lab.pcap -Y "wlan.fc.type_subtype == 0x0b" \
         -T fields -e wlan_mgt.fixed.auth.alg -e wlan_mgt.fixed.auth_seq -e wlan_mgt.fixed.status_code
0   1   0
0   2   0

# Association response: status 0 (success) and the assigned Association ID
$ tshark -r 80211-lab.pcap -Y "wlan.fc.type_subtype == 0x01" \
         -T fields -e wlan_mgt.fixed.status_code -e wlan_mgt.fixed.aid
0   0xc001
```

Reading it as a story: the station `02:00:5e:aa:00:07` sends Open System auth seq 1; the AP
`02:00:5e:10:00:01` replies auth seq 2 with status 0 (Open System authenticates everyone — this is *not*
network security). The station then sends an association request; the AP replies with an association response,
status 0, and assigns AID `0xc001`. Only now may data flow.

The sequence number of the association response is the 12-bit `wlan.seq` value:

```bash
$ tshark -r 80211-lab.pcap -Y "wlan.fc.type_subtype == 0x01" -T fields -e wlan.seq
1337
```

**FLAG 3 = `1337`.** Success condition met.

**Dead end worth knowing:** do not report `frame.number` (which is 9) as the sequence number. The frame number
is Wireshark's index into the file; the 802.11 Sequence Number is a protocol field inside Sequence Control
(`wlan.seq`), independent of capture order.

---

## Exercise 5 — Explain the control frames

```bash
$ tshark -r 80211-lab.pcap -Y "wlan.fc.type == 1" \
         -T fields -e frame.number -e wlan.fc.type_subtype -e wlan.ra -e wlan.ta
6    0x001d   02:00:5e:aa:00:07                      # ACK  (only RA present)
10   0x001d   02:00:5e:10:00:01                      # ACK
11   0x001b   02:00:5e:10:00:01   02:00:5e:aa:00:07  # RTS  (RA + TA)
```

Explanation to give:

- **ACK (subtype 13):** a positive acknowledgement. In CSMA/CA the receiver must confirm every unicast frame;
  the sender retransmits if no ACK arrives. The ACK is header-only — it carries **only Address 1 (the
  receiver = the original sender it is acknowledging)**, a Duration, and the FCS. No Addr2/Addr3, no payload,
  because the context is implicit from timing (it follows a SIFS after the acked frame).
- **RTS (subtype 11):** Request To Send, the first half of the optional RTS/CTS handshake used to reserve the
  medium and combat the hidden-node problem. It carries RA and TA and a Duration that sets everyone else's
  NAV so they stay quiet for the upcoming exchange.

Contrast with a data frame (Exercise has 3 addresses + Sequence Control + QoS Control + body). Control frames
are deliberately minimal because they exist only to keep the medium orderly, not to move user data.

**Result:** frames 6 and 10 are ACKs, frame 11 is an RTS; ACK carries only the receiver address and no
payload. Success condition met.

---

## Exercise 6 — Read the eviction (FLAG 4) and reason about spoofing

```bash
$ tshark -r 80211-lab.pcap -Y "wlan.fc.type_subtype == 0x0c" \
         -T fields -e wlan.sa -e wlan.da -e wlan.bssid -e wlan.fixed.reason_code
02:00:5e:10:00:01   02:00:5e:aa:00:07   02:00:5e:10:00:01   7
```

The deauthentication claims to come from `02:00:5e:10:00:01` (the AP's BSSID) and is addressed to the station,
with **reason code 7** — "Class 3 frame received from nonassociated STA".

Why this *could* be a forged deauth: the frame is an unprotected management frame. Its source address is just
a value in the header, which anyone within range can set to the AP's BSSID; there is no cryptographic
signature binding it to the real AP (unless 802.11w / Management Frame Protection is enabled). An attacker
running an aircrack-ng–style deauth injects exactly this frame to knock clients off — often to force a
reconnection so the WPA handshake can be captured, or as a denial of service. Tell-tales of a forged burst
(not all visible in this single-frame sample): many identical deauths in a tight time window, reused or
non-incrementing sequence numbers, and reason codes that do not match any real client state.

**FLAG 4 = `7`.** Success condition met.

---

## Exercise 7 — Capstone: one-line extraction of all four flags

One command per flag, each printing only its value:

```bash
# FLAG 1 - BSSID advertising PEN210-OPEN
$ tshark -r 80211-lab.pcap -Y 'wlan.fc.type_subtype==0x08 && wlan.ssid=="PEN210-OPEN"' -T fields -e wlan.bssid
02:00:5e:10:00:01

# FLAG 2 - hidden SSID from the probe response
$ tshark -r 80211-lab.pcap -Y 'wlan.fc.type_subtype==0x05' -T fields -e wlan.ssid
PEN210-HIDDEN

# FLAG 3 - sequence number of the association response
$ tshark -r 80211-lab.pcap -Y 'wlan.fc.type_subtype==0x01' -T fields -e wlan.seq
1337

# FLAG 4 - deauthentication reason code
$ tshark -r 80211-lab.pcap -Y 'wlan.fc.type_subtype==0x0c' -T fields -e wlan.fixed.reason_code
7
```

Model lifecycle summary:

> The station `02:00:5e:aa:00:07` first hears **beacons** (subtype 8): `PEN210-OPEN` on channel 6 and a
> cloaked network on channel 11. It sends a directed **probe request** (subtype 4) for the hidden name and
> the AP answers with a **probe response** (subtype 5) that discloses `PEN210-HIDDEN`, defeating cloaking.
> It then joins `PEN210-OPEN`: **Open System authentication** (subtype 11, two frames, status 0 each way),
> followed by an **association request** (subtype 0) and **association response** (subtype 1, status 0,
> AID 0xc001). Control frames — **RTS** (subtype 11) and **ACK** (subtype 13) — reserve the medium and
> confirm receipt around the **QoS data** frames (type 2, subtype 8) that carry the actual payload. Finally
> the AP sends a **deauthentication** (subtype 12) with reason code 7, ending the session. The unprotected
> nature of that last frame is why deauth attacks are possible without 802.11w.

Success condition met: four single-value commands plus an ordered lifecycle (beacon -> probe -> auth ->
assoc -> data -> deauth).

---

## Self-check quiz

1. Which two OSI layers does IEEE 802.11 define, and where does an IP packet live in a Wi-Fi frame?
2. What is the difference between a *frame* and a *packet*, and which 802.11 frame classes contain no packet?
3. In 2.4 GHz, why are channels 1, 6 and 11 the usual choice?
4. A frame has Type bits `10` and Subtype `1000`. What is it?
5. If To-DS = 1 and From-DS = 0 in a data frame, what do Address 1, 2 and 3 mean?
6. How many bits is the 802.11 Sequence Number, what is its maximum value, and what is it used for?
7. Why does hiding an SSID fail to keep the network name secret?
8. What does Open System authentication actually prove, and where does WPA2/3 access control happen instead?
9. Why can an attacker forge a deauthentication frame, and which amendment fixes this?
10. You capture on a normal (managed) interface and see no beacons or ACKs. Why, and what do you change?

### Answers

1. The **Physical (PHY)** layer and the **Data Link** layer — specifically the MAC sublayer (with 802.2 LLC
   above). The IP packet travels inside the **frame body of a data frame**.
2. A **frame** is the layer-2 unit (802.11 MAC header + payload) on the air; a **packet** is the layer-3 unit
   (e.g. IP) carried *inside* a data frame. **Management and control** frames contain no packet.
3. A 20 MHz channel is wider than the 5 MHz channel spacing, so adjacent channels overlap. 1, 6 and 11 are
   spaced far enough apart to be the three non-overlapping 20 MHz channels in that band.
4. Type `10` = **data**, subtype `1000` (8) = **QoS data** frame.
5. To-DS=1/From-DS=0 is a station-to-AP (uplink) data frame: **Addr1 = BSSID** (receiver = AP),
   **Addr2 = source address** (the station), **Addr3 = destination address** (the final recipient on the DS).
6. **12 bits**, maximum **4095** (then it wraps to 0). It numbers frames per transmitter so the receiver can
   detect and discard duplicates (a retransmission keeps the number and sets the Retry bit).
7. Cloaking only blanks the SSID in **beacons**. A client that knows the name sends a directed **probe
   request**, and the AP's **probe response** carries the SSID in clear, so a passive capture of one
   connection reveals it.
8. Open System authentication proves nothing — it returns status 0 for every station; it is a link-layer
   formality. Real access control in WPA2/3-Personal happens **after association, in the 4-way handshake**
   (and in WPA-Enterprise via 802.1X/EAP).
9. Classic deauth/disassoc are **unprotected management frames**: the source address is just a header value,
   so anyone in range can set it to the AP's BSSID and inject it. **802.11w (Management Frame Protection /
   PMF)** signs these frames and prevents the forgery; it is mandatory in WPA3.
10. A **managed** interface strips the 802.11 header and only surfaces data as Ethernet-like frames, hiding
    management/control traffic. Put the adapter into **monitor mode** (e.g. `airmon-ng start wlan0`) on your
    own hardware and set the right channel — or, as in this lab, analyse a capture taken in monitor mode.
