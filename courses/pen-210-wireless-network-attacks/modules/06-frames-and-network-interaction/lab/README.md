# Lab: Frames and Network Interaction

Course: PEN-210 (Wireless Network Attacks) · Module 06 · Level 200 (OSWP)

## Goal

Read one 802.11 capture end to end. You will classify every frame by type and subtype, narrate a full
WPA2-PSK connection lifecycle, locate a forced **deauthentication** burst, prove that it caused the
victim to produce a **fresh 4-way handshake**, and extract a flag from the frame that follows. The
whole core lab is **offline** — you generate the capture yourself with a pinned script describing an
access point you own, so it is 100% reproducible with no radio, no monitor mode, and no third-party
traffic.

Everything in the capture is fabricated locally (locally-administered MAC addresses in the
`02:00:5e:...` range, the SSID `PEN210-LAB-WPA2`, fake nonces/MICs). Nothing is ever transmitted.

## Requirements

- Linux (Kali is ideal, but any distro works) or macOS.
- **Python 3.11+** and **scapy `2.6.1`**: `pip install scapy==2.6.1`
- **Wireshark / tshark `4.4.x`** for analysis.
- Optional (Exercise 6 only, hardware-dependent): a monitor-mode Wi-Fi adapter, the **aircrack-ng
  `1.7`** suite, and an access point + client **that you own**.

Verify your toolchain:

```bash
python3 --version          # 3.11 or newer
python3 -c "import scapy; print(scapy.__version__)"   # 2.6.1
tshark --version | head -1  # 4.4.x
```

## Setup

From this `lab/` directory, generate the capture:

```bash
python3 generate_capture.py          # writes frames-lab.pcap (51 frames)
```

You should see `[+] wrote 51 frames to frames-lab.pcap`. Open it in Wireshark
(`wireshark frames-lab.pcap`) or analyse it with `tshark`. The script is short and readable — you may
read it, but try the exercises before you do, since it narrates the answers.

> Tip: add the display column `wlan.fc.type_subtype` in Wireshark (Edit → Preferences → Columns) to
> see every frame's subtype at a glance.

## Scenario / topology

A single access point you own and one client, both on channel 6. The capture records the client
joining, exchanging a little data, being knocked off by a deauthentication burst, automatically
re-joining, and finally leaving gracefully.

```
   PEN210-LAB-WPA2 (WPA2-PSK, CCMP)                    your client
   AP BSSID 02:00:5e:11:06:aa  ch 6  <--- 802.11 --->  STA 02:00:5e:22:06:07

   timeline captured in frames-lab.pcap:
     discovery -> auth -> assoc -> handshake #1 -> data
       -> DEAUTH burst -> auth -> assoc -> handshake #2 -> data(FLAG) -> disassoc
```

The flag has the form `OSWP210{...}`.

## Exercises

Work in order; each builds on the last. Record your answers as you go — the self-check quiz in
`answers/` refers back to them. Do **not** read `answers/` until you are done.

### Exercise 1 — Profile the capture (frame census)

Group every frame in `frames-lab.pcap` by its `wlan.fc.type_subtype` and by its top-level type
(management / control / data).

**Success condition:** you can state (a) the total number of frames, (b) the count of management,
control, and data frames, and (c) which single subtype is the most common, and explain *why* that
subtype dominates.

### Exercise 2 — Identify the network and its security

Using only the beacon frames, determine the SSID, the channel, and whether the network is open, WEP,
WPA2-Personal, or WPA2-Enterprise. Then decide, from the RSN information element, whether **Protected
Management Frames (PMF/802.11w)** are enabled.

**Success condition:** you correctly name the SSID, channel and security (`WPA2-PSK / CCMP`), and state
whether PMF is on or off — with the field you read to decide.

### Exercise 3 — Narrate the first connection lifecycle

List the management and data frames of the **first** time the client joins (ignore ACKs). Put the
stages in order and label each frame with its role: discovery, authentication, association, and the
4-way handshake.

**Success condition:** you produce an ordered list from the first beacon through the end of the first
4-way handshake, correctly labelling the two authentication frames, the two association frames, and
the four EAPOL messages (M1-M4). You can also state *where in the sequence the passphrase is actually
verified* and justify it.

### Exercise 4 — Find the eviction and read its intent

Locate every deauthentication and disassociation frame in the capture. For each, record the source,
the destination, and the reason code.

**Success condition:** you identify the deauthentication burst (how many frames, which reason code,
claimed source and target) and the single graceful disassociation, and you can explain which one looks
like a forced/spoofed eviction and which looks like a client leaving normally — citing the specific
evidence (count, direction, reason code).

### Exercise 5 — Prove the deauth forced a re-handshake, then capture the flag

Show that the capture contains **two** complete 4-way handshakes and that the deauth burst sits
between them. Identify which handshake an attacker would have harvested, then find and read the flag.

**Success condition:** you can point to both handshakes (frame numbers of M1-M4 in each), confirm the
deauth burst falls between them, and extract the flag `OSWP210{...}` from the data frame that follows
the **second** handshake. Paste the flag.

### Exercise 6 — (OPTIONAL, hardware-dependent) Observe the live equivalent

> **Legal + hardware gate.** Do this *only* with an access point and a client device **you own**, on a
> channel you control, ideally RF-isolated. Deauthenticating equipment you do not own is illegal in
> most jurisdictions. If you lack the hardware, skip this exercise — Exercises 1-5 already cover the
> analysis that matters, and the generated capture is the exact offline substitute.

Put your own adapter into monitor mode, capture your own AP's channel with `airodump-ng`, reconnect
your own client (watch the auth/assoc/EAPOL sequence appear), then send a small targeted
`aireplay-ng --deauth` burst at your own client and watch it reconnect and produce a new handshake.

**Success condition:** `airodump-ng` reports `WPA handshake: <your BSSID>` after you force your own
client to reconnect, and your live capture shows the same lifecycle you traced offline. Restore the
adapter to managed mode afterwards.

## Teardown / reset

The lab writes only files; nothing persists in the system.

```bash
rm -f frames-lab.pcap mycap*.cap mycap*.csv     # remove generated captures
# If you did Exercise 6, restore your adapter:
sudo airmon-ng stop wlan0mon                     # back to managed mode
```

To start over, just re-run `python3 generate_capture.py` — the output is deterministic, so you get an
identical capture every time.
