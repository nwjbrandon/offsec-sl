# Lab: IEEE 802.11 — dissecting the frames of a Wi-Fi session

Course: PEN-210 (Wireless Network Attacks) · Module 01 · Level 200 (OSWP)

## Goal

Read an 802.11 session off a capture the way an analyst does: classify every frame as
management/control/data, read the MAC header, follow a station joining an access point, and pull out
specific field values as flags. You finish holding four values recovered purely from frame analysis:

```
FLAG 1  BSSID advertising the open network   (a MAC address)      -> wlan.bssid of the PEN210-OPEN beacon
FLAG 2  the hidden network's real name        (an SSID string)     -> revealed in a probe response
FLAG 3  sequence number of the assoc response  (a number 0-4095)    -> wlan.seq of the association response
FLAG 4  deauthentication reason code           (a small integer)    -> wlan.fixed.reason_code of the deauth
```

**This lab is fully offline and needs no wireless hardware.** You analyse a small, synthetic capture
(`80211-lab.pcap`) that you can regenerate yourself. Every MAC address in it is locally administered and
fabricated (`02:00:5e:...`) and every SSID is a lab name (`PEN210-*`); no real network, device, or person is
represented. **Never** point any live-capture or attack tool at a network you do not own.

## Requirements

- Linux (Kali or any distro) or macOS with:
  - **Wireshark** and the bundled CLI tools `tshark` and `capinfos`
    (Kali: `sudo apt-get install -y wireshark tshark`).
  - **Python 3** and, only if you want to regenerate the capture, `scapy==2.6.1`
    (`python3 -m pip install scapy==2.6.1`, ideally in a virtualenv).
- About 5 MB disk and no special privileges — you are reading a file, not touching a radio.
- The two files shipped beside this README:
  - `80211-lab.pcap` — the capture you analyse (14 frames).
  - `generate_capture.py` — the deterministic generator that produced it.

The optional live-capture exercise additionally needs a monitor-mode-capable Wi-Fi adapter **and your own
access point**; an offline substitute is given so the lab is complete without any hardware.

## Setup

From this `lab/` directory:

```bash
# 1. Confirm the capture is present and readable (14 frames expected).
capinfos -c 80211-lab.pcap

# 2. (Optional) Regenerate an identical capture yourself to see how each frame is built.
python3 -m venv venv && . venv/bin/activate
pip install scapy==2.6.1
python3 generate_capture.py regenerated.pcap
#   Compare: it should contain the same 14 frames as the shipped file.

# 3. Open the capture in the GUI if you prefer it to the CLI.
wireshark 80211-lab.pcap &
```

Nothing here starts a service or a radio. If `tshark` reports an interface/permission message, you are
trying to capture live — re-check that you passed `-r 80211-lab.pcap`.

## Network diagram (the scenario recorded in the capture)

```
          PEN210-OPEN (ch 6)                 PEN210-HIDDEN (cloaked, ch 11)
          BSSID 02:00:5e:10:00:01            BSSID 02:00:5e:10:00:02
                 [ AP1 ]                            [ AP2 ]
                    ^                                  ^
                    | beacon / auth / assoc / data     | hidden beacon + probe resp
                    |                                  |
                    +------------- [ STA ] -------------+
                             02:00:5e:aa:00:07
            The station probes AP2, then authenticates+associates to AP1,
            exchanges data, and is finally deauthenticated by AP1.
```

## Exercises

Work in order; each builds frame-reading skill the next one assumes. Record the exact command and its output
for every success condition. Hints point at fields, never at answers.

### Exercise 1 — Inventory the capture by frame class

**Scenario.** Before analysing anything, know what you are holding. Produce a count of frames broken down into
management, control and data, and separately a count by type/subtype.

**Success condition.** You can state how many frames are management (type 0), control (type 1) and data
(type 2), and the total is 14. You can name at least five distinct subtypes present.

*Hints:* `wlan.fc.type` splits the three classes; `wlan.fc.type_subtype` names each frame. `sort | uniq -c`
turns a field dump into counts.

### Exercise 2 — Read a beacon's MAC header (FLAG 1)

**Scenario.** One beacon advertises an open lab network called `PEN210-OPEN`. Read the beacon's header and
information elements to find which BSSID is transmitting it and on what channel.

**Success condition.**
- **FLAG 1** = the BSSID (MAC address) of the AP whose beacon advertises SSID `PEN210-OPEN`.
- You can also state the channel that beacon advertises.

*Hints:* filter to beacons only (`wlan.fc.type_subtype == 0x08`). The advertised name is `wlan.ssid`; the AP
identity is `wlan.bssid`; the channel is in the DS Parameter Set (`wlan.ds.current_channel`).

### Exercise 3 — Defeat SSID cloaking (FLAG 2)

**Scenario.** A second beacon advertises a network but leaves the SSID blank — it is cloaked. Somewhere in the
capture the station probes for that network by name and the AP answers. Recover the hidden network's real
name without ever touching a radio.

**Success condition.**
- You can show that the second beacon's SSID element is zero-length (i.e. hidden).
- **FLAG 2** = the SSID string revealed for that network, recovered from a **probe response** frame.

*Hints:* hidden beacons have an empty `wlan.ssid`. Probe responses are `wlan.fc.type_subtype == 0x05`; they
carry the SSID in clear. The revealing AP's BSSID is the one whose beacon was blank.

### Exercise 4 — Follow the join handshake (FLAG 3)

**Scenario.** The station joins `PEN210-OPEN`. Reconstruct the ordered exchange — the two Open System
authentication frames, then the association request and response — and confirm each step reported success.

**Success condition.**
- You can list, in order, the four management frames that make up the join and show the direction of each
  (which address is the station, which is the AP).
- You can state that the authentication used Open System and returned a success status, and that the
  association response returned a success status and assigned an Association ID (AID).
- **FLAG 3** = the Sequence Number (`wlan.seq`) carried in the **association response** frame.

*Hints:* the relevant subtypes are auth `0x0b`, assoc request `0x00`, assoc response `0x01`. Status codes are
`wlan_mgt.fixed.status_code` (0 = success); the AID is `wlan_mgt.fixed.aid`. The sequence number is the 12-bit
`wlan.seq` field, not the frame number.

### Exercise 5 — Explain the control frames

**Scenario.** The capture contains control frames interleaved with the data exchange. Identify them and
explain, in one or two sentences each, what role RTS and ACK play in CSMA/CA and why they carry fewer address
fields than a data frame.

**Success condition.** You can point to each control frame in the capture (by frame number), name its subtype
(RTS / ACK), and correctly state that an ACK carries only the receiver address (Addr1) and no payload.

*Hints:* filter with `wlan.fc.type == 1`. Compare the field list of an ACK to that of a data frame in the
detail pane.

### Exercise 6 — Read the eviction (FLAG 4) and reason about spoofing

**Scenario.** The session ends with a deauthentication frame. Read its reason code and decide, from the frame
alone, whether this *could* be a forged deauth as used in a deauth attack.

**Success condition.**
- **FLAG 4** = the deauthentication **reason code** (`wlan.fixed.reason_code`).
- You can state which address the deauth claims to come from and explain why such a frame is trivially
  spoofable in the absence of 802.11w (Management Frame Protection).

*Hints:* deauth is `wlan.fc.type_subtype == 0x0c`. The source claiming to be the AP is `wlan.sa`/`wlan.ta`;
the reason code is a fixed field in the body.

### Exercise 7 — Capstone: one-line extraction of all four flags

**Scenario.** Prove you can get to each value directly. Write, for each flag, a **single** `tshark` command
(using `-Y` and `-T fields -e`) that prints *only* that flag's value from `80211-lab.pcap`. Then summarise, in
your own words (6–10 lines), the full lifecycle you observed: discovery, hidden-SSID disclosure, the join, the
data exchange, and the eviction — naming the frame subtype used at each step.

**Success condition.** Four commands, each emitting exactly one value (FLAG 1–4), plus a short written
lifecycle summary that correctly orders the subtypes (beacon -> probe -> auth -> assoc -> data -> deauth).

*Hints:* combine the filters from Exercises 2, 3, 4 and 6 with the matching `-e` field. If a command prints
extra blank lines, tighten the display filter so it matches only the one target frame.

## Teardown / reset

Nothing persistent was created. To clean up:

```bash
# Remove any files you generated while experimenting.
rm -f regenerated.pcap my-capture.pcap
# If you made a virtualenv for scapy:
deactivate 2>/dev/null; rm -rf venv
# If you did the OPTIONAL live-capture step on your own hardware, restore managed mode:
sudo airmon-ng stop wlan0mon 2>/dev/null || true
```

The shipped `80211-lab.pcap` and `generate_capture.py` are the lab inputs — leave them in place. If you ever
doubt the capture's integrity, regenerate it with `generate_capture.py`; the 14 frames are deterministic.
