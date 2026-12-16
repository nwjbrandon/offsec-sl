# Lab: Wireless Networks

Course: PEN-210, Module 02 · Level 200 (OSWP)

## Goal

Read an offline 802.11 capture like an analyst: inventory every network, classify
each as infrastructure/BSS, an ESS, a cloaked network, or an ad-hoc IBSS; recover a
hidden SSID; follow a client through the authentication/association state machine;
and enumerate the access points and client stations present. Each exercise ends in a
**measurable success condition** — a value you extract from the capture (a *flag*).

This lab is **primarily offline**. The provided capture is 100% synthetic: every MAC
is a fabricated locally-administered address and every SSID is a `PEN210-*` lab name.
No wireless hardware, monitor mode, or third-party traffic is involved. An optional
live-RF variant is described at the end — it runs **only on your own AP and adapter**.

## Requirements

- Linux (a Kali VM is ideal, but any Linux works for the offline part).
- **Wireshark / tshark 4.2.x** (`sudo apt install wireshark tshark`).
- **Python 3.11+** and **scapy 2.6.1** — only needed if you want to regenerate the
  capture: `python3 -m venv venv && ./venv/bin/pip install scapy==2.6.1`.
- Optional live variant only: a Wi-Fi adapter that supports monitor mode,
  **aircrack-ng 1.7**, and an AP you own.

No elevated privileges are needed to read the provided `.pcap`.

## Files

| File | Purpose |
|------|---------|
| `wireless-networks.pcap` | The capture to analyse (provided, pre-generated). |
| `generate_capture.py` | Rebuilds the capture with `scapy==2.6.1` (optional). |

If `wireless-networks.pcap` is missing or you want to confirm it is untampered:

```bash
python3 -m venv venv && ./venv/bin/pip install scapy==2.6.1
./venv/bin/python generate_capture.py        # writes wireless-networks.pcap
```

## Network diagram (what the capture contains)

```
  ESS "PEN210-CORP"                         Open BSS            Cloaked BSS
  ┌───────────────────────────┐          "PEN210-GUEST"       (hidden SSID)
  │ AP1 BSSID ..c0:00:01 ch 1 │          BSSID ..60:00:06     BSSID ..11:dd:e0
  │ AP2 BSSID ..c0:00:02 ch 11│          ch 6, open           ch 6, privacy on
  └───────────────────────────┘
        ▲        ▲
        │ join   │ roam (reassoc)          Ad-hoc IBSS "PEN210-ADHOC" ch 1
        └── laptop ..aa:00:07 ──┘          BSSID ..ad:0c:13:37:00 (random LA)
                                             peerA ..ad:00:0a <-> peerB ..ad:00:0b
   phone ..aa:00:42  --wildcard probe-->  (assoc to GUEST is REFUSED)
```

## Setup

```bash
cd courses/pen-210-wireless-network-attacks/modules/02-wireless-networks/lab
ls wireless-networks.pcap            # confirm the capture is present
tshark -r wireless-networks.pcap | head   # sanity check: ~33 frames, 802.11
```

Open it in Wireshark (`wireshark wireless-networks.pcap`) if you prefer the GUI;
`Wireless -> WLAN Traffic` gives a per-BSSID summary table.

> Tip: tshark prints SSIDs as hex. To see ASCII, pipe through
> `xxd -r -p` per field, read the GUI, or use
> `tshark ... -e wlan.ssid -o 'gui.column.format:"SSID","%Cus:wlan.ssid"'`.
> The answers show the decoded values.

---

## Exercises

Work top to bottom; each builds on the last, and the final one ties them together.
Record each flag — the answers key lists every expected value.

### Exercise 1 — Count and name the networks (beacons)

Filter the capture to beacon frames only and build an inventory.

**Success condition:**
- State how many **distinct BSSIDs** beacon in the capture.
- State how many **distinct SSIDs** are advertised (an empty/cloaked SSID counts
  separately), and give the name of the **open** (no-privacy) network.

### Exercise 2 — Spot the Extended Service Set (ESS)

Two beaconing BSSIDs belong to the same logical network.

**Success condition:** Give the **SSID** shared by two BSSes, both **BSSIDs**, and the
**channel** each is on. State in one line why these two rows are one ESS and not two
separate networks.

### Exercise 3 — Identify the ad-hoc network

One beaconing entry is not an AP at all.

**Success condition:** Give the **BSSID** and **SSID** of the **ad-hoc (IBSS)**
network, name the capability bit that identifies it, and explain in one line why its
BSSID is not a device's MAC address.

### Exercise 4 — Reveal the hidden SSID

One BSS beacons with an empty SSID. Recover its real name from the active probe
exchange (directed probe request and/or the probe response).

**Success condition:** Give the **BSSID** of the cloaked network and its **real SSID**
(the decoded ASCII string). State which frame subtype leaked it.

### Exercise 5 — Trace the join (auth -> association) and read the AID

Follow the laptop station `02:00:5e:aa:00:07` as it joins CORP AP1. List the four
management frames in order and read the association result.

**Success condition:** Give, in time order, the subtypes of the four handshake frames;
the **status code** of the association response; and the **Association ID (AID)** the
AP assigned (as a hex value). This AID is the exercise flag.

### Exercise 6 — Find the roam, the rejection, and the eviction

Three "control-plane" events happen besides the clean join above:
a client roams within the ESS, another client is refused, and one client is kicked off.

**Success condition:**
- Name the frame **subtype** used to roam to CORP AP2 (and the AID AP2 assigned).
- Give the **status code** in the association response that **refused** the phone
  `02:00:5e:aa:00:42`, and translate it to plain English.
- Give the **reason code** in the deauthentication frame, and say which device sent it.

### Exercise 7 — Full environment report (capstone)

Combine everything into a short analyst summary of the capture.

**Success condition:** Produce a table listing **every network** with SSID
(or `<hidden>`), BSSID, channel, type (open BSS / ESS member / cloaked / IBSS), and
privacy on/off; **plus** a list of every **client station** (non-BSSID transmitter)
with which network(s) it was seen interacting. Your table must account for all five
beaconing BSSIDs and all client stations, including the two ad-hoc peers that never
beacon.

---

## Optional live-RF variant (your own equipment only)

Reproduce Exercises 1–5 against live traffic from **an AP you own**. Do this only on
your own network; capturing others' Wi-Fi management/data frames may be illegal.

```bash
sudo airmon-ng start wlan0                  # aircrack-ng 1.7; your device name differs
sudo airodump-ng --write mycap --output-format pcap wlan0mon
# Ctrl-C to stop, then analyse mycap-01.cap with the same tshark filters.
sudo airmon-ng stop wlan0mon                # restore managed mode when done
```

The offline capture is the graded path; the live variant only adds real RSSI, timing
and driver quirks. If you cannot do it safely and legally, skip it — you lose no
required learning.

## Teardown

Nothing persistent is created by the offline lab. To clean up:

```bash
# Remove the regenerated capture / venv if you created them:
rm -f wireless-networks.pcap            # only if you want to force a regenerate
rm -rf venv

# If you ran the live variant, restore your adapter to managed mode:
sudo airmon-ng stop wlan0mon 2>/dev/null
sudo systemctl restart NetworkManager 2>/dev/null
```

The committed `wireless-networks.pcap` can be restored at any time with
`./venv/bin/python generate_capture.py`.
