# Lab: WiFi Security

Course: SEC-100 (Cybersecurity Essentials) · Module 30 · Level 100 (OSCC-SEC)

## Goal

Read one synthetic 802.11 capture end to end, using **Wireshark / `tshark` only**, and come away able
to do what a wireless analyst (and a WIDS) does first: **map the radio environment**. You will:

1. census the frames (management / control / data);
2. **enumerate every network** — SSID, BSSID, channel;
3. **classify each network's security** from its beacon — Open / WEP / WPA2-Personal /
   WPA2-Enterprise / WPA3-SAE;
4. **spot a rogue / evil-twin AP** — a second access point beaconing a legitimate SSID on a different
   BSSID with weaker security;
5. find the **4-way handshake** and understand why it is the attacker's prize; and
6. **extract a planted marker** from a cleartext data frame, seeing first-hand why open Wi-Fi leaks.

The whole core lab is **offline and reproducible**: you generate the capture yourself with a pinned
script that describes networks and a client **you own**. There is **no radio, no monitor mode, and no
capture of anyone's real traffic.** Nothing in this lab attacks any network.

> Everything in the capture is fabricated locally: locally-administered MAC/BSSID addresses in the
> `02:00:5e:...` range, lab SSIDs beginning `SEC100-`, and fake nonces/MICs in the handshake. Nothing
> is ever transmitted.

## Requirements

- Linux (Kali is ideal, but any distro works) or macOS.
- **Python 3** (3.8+) and **scapy `2.6.1`**, only to generate the capture:
  `pip install -r requirements.txt`
- **Wireshark / `tshark` 4.x or newer** for analysis.
- No network access, no special hardware, and **no root** are needed for the core lab.

Verify your toolchain:

```bash
python3 -c "import scapy; print(scapy.__version__)"   # 2.6.1
tshark --version | head -1                            # 4.x or newer
```

> Optional, Exercise 6 only (hardware-dependent, own-equipment-only): a Wi-Fi adapter that supports
> monitor mode, plus an access point **you own**.

## Files in this lab

| File                        | What it is                                                              |
|-----------------------------|-------------------------------------------------------------------------|
| `generate_wifi_capture.py`  | The pinned **scapy 2.6.1** generator for the synthetic capture          |
| `requirements.txt`          | Pins `scapy==2.6.1`                                                      |
| `wifi-lab.pcap`             | The capture you create by running the generator (not checked in)        |

The generator is short and readable, but it **narrates the answers** — try the exercises before you
read it, and do not read `answers/` until you are done.

## Setup

From this `lab/` directory, create a virtualenv and generate the capture:

```bash
python3 -m venv venv && . venv/bin/activate
pip install -r requirements.txt
python3 generate_wifi_capture.py          # writes wifi-lab.pcap
```

You should see `[+] wrote 38 frames to wifi-lab.pcap`. Open it in Wireshark (`wireshark
wifi-lab.pcap`) or analyse it with `tshark`.

> Tip: in Wireshark, add the column `wlan.fc.type_subtype` (Edit → Preferences → Columns) to see every
> frame's role at a glance. A few filters worth knowing: `wlan.fc.type_subtype==0x08` (beacons),
> `eapol` (the handshake), `wlan.fc.type==2` (data).

## Scenario / topology

You switched a spare adapter into monitor mode on your own test bench and let it sweep the channels
for a minute. The capture shows a small neighbourhood of access points beaconing, your own client
probing and making one normal connection to your home AP, and one data frame on the open guest
network. Somewhere in there is an access point that should not be — an **evil twin** of a network you
trust.

```
   Access points beaconing in range            your client
   -------------------------------             -----------
   SEC100-HOME     (ch 6)   BSSID ...00:00:01   STA 02:00:5e:22:00:07
   SEC100-GUEST    (ch 1)   BSSID ...00:00:02
   SEC100-LEGACY   (ch 1)   BSSID ...00:00:03   The client probes for "SEC100-HOME",
   SEC100-CORP     (ch 36)  BSSID ...00:00:04   connects once (auth -> assoc -> 4-way
   SEC100-SECURE   (ch 149) BSSID ...00:00:05   handshake -> data), and one cleartext
   SEC100-HOME (?) (ch 11)  BSSID ...de:ad:11   data frame appears on the open guest net.
```

The planted marker has the form `SEC100{...}`. Record your findings as you go — the quiz in
`answers/` refers back to them.

## Exercises

Work in order; each builds on the last. Do **not** open `answers/` until you have finished.

### Exercise 1 — Frame census

Group every frame in `wifi-lab.pcap` by its top-level 802.11 **type** (management, control, data) and
get a feel for what each type is for.

**Success condition:** you can state the total frame count and the number of management, control and
data frames, and explain in one sentence what management frames are for (versus data frames).

### Exercise 2 — Enumerate the networks (SSID, BSSID, channel)

Using the **beacon** frames only, build a table of every *distinct access point* in range: its SSID,
its BSSID, and the channel it operates on.

**Success condition:** you produce a table listing each distinct BSSID with its SSID and channel, and
you can state how many *distinct access points* are beaconing — being careful to count by BSSID, not
by SSID.

### Exercise 3 — Classify each network's security

For every network from Exercise 2, decide whether it is **Open, WEP, WPA2-Personal (PSK),
WPA2-Enterprise (802.1X), or WPA3-SAE**. Read it from the beacon: the **Privacy** capability bit and
the **RSN element** (its **AKM suite**, and for WPA3 the PMF-required bit).

**Success condition:** for each BSSID you name the security type *and* the field(s) you read to decide
(e.g. "Privacy set, no RSN element → WEP"; "RSN AKM = 8 → WPA3-SAE"). You can also state which network
is WPA3 and confirm, from the RSN capabilities, that it requires Protected Management Frames.

### Exercise 4 — Find the rogue / evil-twin AP

One SSID in your table is being advertised by **two different BSSIDs**. Identify that pair, compare
them (channel and security), and decide which looks legitimate and which looks like an evil twin.

**Success condition:** you name the duplicated SSID, give both BSSIDs and their channels, state which
BSSID is the likely evil twin, and justify it with specific evidence (same name, different BSSID,
different channel, *weaker* security than the legitimate AP).

### Exercise 5 — Find the handshake and the connection it belongs to

Locate the WPA2 **4-way handshake** in the capture (the EAPOL-Key frames). Identify which network and
client it belongs to, and the management frames that lead up to it (authentication, association).

**Success condition:** you give the frame numbers of the four EAPOL messages (M1–M4), state which
SSID/BSSID and client station they belong to, and explain in one sentence *why an attacker would want
to capture this handshake* (what it enables offline) — without attempting to crack anything.

### Exercise 6 — Extract the marker (and see why open Wi-Fi leaks)

There is exactly one **cleartext data frame** in the capture carrying a human-readable marker of the
form `SEC100{...}`. Find it, read the marker, and note which network (which BSSID / security type) it
was sent over.

**Success condition:** you paste the marker string, and you can state which network it travelled over
and *why it was readable* (what about that network's security made the payload cleartext). Contrast
this with the data frame on the WPA2 network, whose payload you could still see here only because this
synthetic capture is unencrypted for teaching — on a real WPA2 link it would be ciphertext.

### Exercise 7 — (OPTIONAL, hardware-dependent, own-equipment-only) Observe the live equivalent

> **Legal + hardware gate.** Do this *only* with an access point **you own** and an adapter you
> control. Capturing or attacking any network you do not own is illegal in most jurisdictions. If you
> do not have your own AP and a monitor-mode adapter, **skip this exercise** — the offline capture above
> is the primary, required path. This course does **not** teach deauth or cracking; for that, do
> PEN-210 on your own gear.

On your **own** network only, and read-only: put your adapter into monitor mode and capture *beacons*
for a few seconds, then confirm that the same fields you read offline (SSID, BSSID, channel, the RSN
element and its AKM suite) appear for your real AP. Stop the capture; do not deauthenticate anything
and do not touch any other network.

**Success condition:** from a short beacon-only capture of **your own** AP, you identify its SSID,
BSSID, channel and security type using the same filters as Exercise 3 — matching what your router's
admin page reports. (No handshake capture, no deauth, no cracking.)

## Teardown / reset

The lab touches nothing outside this directory and opens no network connections. To reset:

```bash
deactivate 2>/dev/null || true       # leave the virtualenv
rm -f wifi-lab.pcap                  # delete the generated capture (re-create any time)
rm -rf venv                          # remove the virtualenv
```

If you did the optional Exercise 7, return your adapter to managed mode (e.g. restart the network
service or `airmon-ng stop <iface>`), and delete any live capture you made of your own AP.
