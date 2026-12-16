# Lab: Wireshark Essentials

Course: PEN-210 (OSWP), Module 05

## Goal

Analyse a WPA2-PSK 802.11 capture entirely **offline**: write the right display filters,
dissect the management frames and the 4-way handshake, then **decrypt** the encrypted data
frames in Wireshark/`tshark` using the provided passphrase and recover a hidden flag.

No radio, monitor mode, or third-party traffic is involved. You generate the capture yourself
from a small, auditable script, so the whole lab is byte-for-byte reproducible. The same
workflow applies unchanged to a capture you take later from **your own** AP and adapter.

## Requirements

- **Wireshark / TShark 3.6 or newer** (built and verified on 5.0.0). `tshark` is sufficient for
  every exercise; the GUI is optional.
- **Python 3.10+** with a virtual environment, to (re)generate the capture:
  - `scapy==2.6.1`
  - `cryptography==43.0.1`
- Roughly 50 MB of disk and no network access.

A pre-built `wpa2-lab.pcap` is included so you can start immediately. Regenerating it is optional
and documented below.

## Lab facts (you are given these, as you would be on an engagement with the PSK)

| Item | Value |
|------|-------|
| SSID | `PEN210-LAB` |
| Passphrase (PSK) | `Highland-Marmot-2026` |
| AP / BSSID | `02:00:5e:20:00:01` (channel 6) |
| Station (STA) | `02:00:5e:aa:00:42` |
| Encryption | WPA2-Personal, CCMP (AES) |

All identities are fabricated and locally administered; nothing here corresponds to a real device
or network.

## Setup

```bash
cd courses/pen-210-wireless-network-attacks/modules/05-wireshark-essentials/lab

# Option A - use the included capture (no setup needed)
capinfos wpa2-lab.pcap        # sanity-check: ~11 frames, Ethernet/radiotap

# Option B - regenerate it yourself (optional, for the curious)
python3 -m venv venv
./venv/bin/pip install 'scapy==2.6.1' 'cryptography==43.0.1'
./venv/bin/python generate_wpa2_capture.py wpa2-lab.pcap
```

`generate_wpa2_capture.py` is short and commented; read it to see exactly how the PMK, PTK and
CCMP frames are built. It contacts no network and only writes a file.

## Capture contents (network diagram)

```
   AP  "PEN210-LAB"  (02:00:5e:20:00:01, ch 6, WPA2-PSK/CCMP)
    |
    |   beacon
    |---------------------------------------------> (broadcast)
    |
    |   STA  02:00:5e:aa:00:42
    |<--- auth / assoc ------------------------------>|
    |<===== 4-way EAPOL handshake (M1..M4) ==========>|
    |                                                 |
    |   CCMP data (STA -> AP)  "GET /flag ..."  ------>|   (encrypted)
    |   CCMP data (AP -> STA)  "200 OK FLAG{...}" <----|   (encrypted)
```

11 frames total: 1 beacon, 2 authentication, association request/response, 4 EAPOL handshake
frames, and 2 CCMP-encrypted data frames (one each direction).

## Exercises

Work in order; each builds on the last. Record the exact display filter and the answer for each.

### Exercise 1 - Inventory the capture (warm-up)

Open the capture and produce a complete frame list.

- **Success condition:** you can state the total number of frames and name the frame type of
  each (beacon, authentication, association, EAPOL, data). Report the `wlan.fc.type_subtype`
  value of the beacon.

### Exercise 2 - Management-frame triage with display filters

Using display filters only, isolate (a) all management frames, then (b) just the beacon.

- **Success condition:** two display filters that return (a) every management frame and (b)
  exactly one frame, the beacon. From the beacon, report the advertised **SSID**, the
  **channel**, and - from the RSN element - the **pairwise cipher** and **AKM suite**.

### Exercise 3 - Radiotap vs 802.11

Pick any frame and separate what the **radiotap** header contributed from what is part of the
over-the-air **802.11** frame.

- **Success condition:** list two fields that come from radiotap (not the 802.11 frame itself),
  and give the display-filter field name for the frame's BSSID.

### Exercise 4 - Relate the join and isolate the handshake

Filter to everything involving the station, then narrow to the EAPOL 4-way handshake.

- **Success condition:** a display filter that returns exactly the four EAPOL frames. State which
  message carries the **ANonce** and which carries the **SNonce**, and give the value of the
  ANonce (first 8 bytes is enough).

### Exercise 5 - Prove the data is encrypted

Before configuring any key, look at the two data frames.

- **Success condition:** show that each data frame stops dissecting at the 802.11 layer with a
  `CCMP parameters` header and an undecrypted payload. Report the CCMP **PN / Ext IV** value of
  the AP-to-STA data frame, and explain in one sentence why Wireshark cannot yet read the payload.

### Exercise 6 - Decrypt with the passphrase

Configure the WPA2 PSK and enable decryption, then re-examine the two data frames.

- **Success condition:** after adding the `wpa-pwd` key `Highland-Marmot-2026:PEN210-LAB` and
  enabling decryption, both data frames dissect through to **UDP**
  (`...:wlan:llc:ip:udp:data`). Report the source/destination **IP addresses and UDP ports** of
  the decrypted conversation.

### Exercise 7 - Extract the flag (capstone)

Recover the application payload from the decrypted AP-to-STA (From-DS) data frame.

- **Success condition:** report the exact `FLAG{...}` string carried in the decrypted downlink
  UDP payload. Bonus: show the equivalent extraction with a single `tshark` command and with
  *Follow -> UDP Stream* in the GUI, and state what the uplink (STA-to-AP) frame requested.

## Teardown

Nothing to reset - the lab is a single file and touches no system state.

```bash
# optional: remove the Python environment and any regenerated capture
rm -rf venv
# the committed wpa2-lab.pcap can be left in place or restored with:
#   git checkout -- wpa2-lab.pcap
```

Solutions, commands and the quiz are in `../answers/README.md`. Try every exercise before reading
it.
