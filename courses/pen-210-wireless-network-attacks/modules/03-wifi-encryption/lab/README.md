# Lab: WiFi Encryption

Course: PEN-210 (OSWP), Module 03

## Goal

Work entirely offline with a capture of a WPA2-PSK (CCMP/AES) 4-way handshake for a
network **you own**. You will classify the network's encryption from its beacon,
locate and identify the four EAPOL-Key handshake messages, and recover the pre-shared
key with aircrack-ng and hashcat. You will finish by proving to yourself that the
attack is deterministic by deriving the PMK by hand.

Success for the module is: you can point to the handshake in the capture **and** you
recover the passphrase flag `radiowave42`.

## Ethics and scope

Everything in this lab targets a synthetic capture of a network the lab author owns.
The MAC addresses are locally administered (`02:00:5e:...`), the SSID is a lab name,
and no radio is ever keyed. **Never** run capture, deauthentication, or cracking
against any network you do not own and have written authorization to test. Real
wireless practice (monitor mode, `airodump-ng`, deauth) belongs on **your own AP and
your own adapters** only - this module deliberately avoids live RF so it is
reproducible for everyone, including learners with no wireless hardware.

> **Honest note on live RF.** Capturing a real handshake needs a monitor-mode adapter,
> an AP you own, and usually a deauth to force a client to re-associate - none of which
> can be reproduced identically across learners or inside a container. So this lab
> ships the *result* of that capture as a byte-for-byte reproducible pcap you generate
> locally. The cracking half of the workflow (exercises 1-5) is exactly what you would
> run against a real capture; only the capture step is substituted. Exercise 6 points
> you at doing the capture half on your own equipment, optionally.

## Requirements

- Linux (Kali recommended) or any host with Python 3.
- `python3` with `scapy==2.6.1` (only needed if you want to regenerate the pcap):
  `pip install scapy==2.6.1`
- `aircrack-ng` 1.7
- `hashcat` 6.2.6 and `hcxpcapngtool` from hcxtools 6.3.1
- `tshark`/Wireshark 4.2.x (to dissect frames)

On Kali: `sudo apt install aircrack-ng hashcat hcxtools tshark`.

Files provided in this directory:

| File | Purpose |
|------|---------|
| `handshake-lab.pcap` | pre-built capture: WPA2-PSK/CCMP 4-way handshake for `PEN210-LAB-NET` |
| `generate_handshake.py` | scapy generator that rebuilds the identical pcap (optional) |
| `wordlist.txt` | 25-entry tiny wordlist; the real PSK is one of the lines |

If you want to rebuild the capture yourself (identical output, no hardware):

```bash
python3 generate_handshake.py handshake-lab.pcap
```

## Network diagram

```
          (all offline, inside one capture file - nothing is on the air)

   AP  "PEN210-LAB-NET"                         STA (client you own)
   BSSID 02:00:5e:11:00:aa                      02:00:5e:22:00:bb
   WPA2-PSK / CCMP (AES)                         |
         |   beacon (RSN: PSK, CCMP) ----------> |
         |   <----- auth / assoc ----------------|
         |                                       |
         |===== 4-way handshake (EAPOL-Key) =====|
         |  M1  ANonce ------------------------->  |
         |  <-------------------- M2  SNonce+MIC   |   <-- M1+M2 are enough to crack
         |  M3  ANonce+MIC+GTK ----------------->  |
         |  <-------------------------- M4  MIC    |
                         |
                         v
        handshake-lab.pcap   --->   aircrack-ng / hashcat   --->   PSK
```

## Exercises

Do these in order. Each has a measurable success condition. No solutions here - see
`../answers/README.md` after you have tried.

### Exercise 1 - Classify the network from its beacon

Using `tshark` (or Wireshark), inspect the beacon frames in `handshake-lab.pcap`.

- Report the SSID, the AKM (authentication key management) suite, and the pairwise
  cipher suite.
- State in one sentence whether this network is WEP, WPA-TKIP, WPA2-CCMP, or WPA3, and
  how the RSN element told you.

**Success:** you state SSID = `PEN210-LAB-NET`, AKM = PSK, pairwise cipher = CCMP, and
conclude WPA2-Personal (CCMP/AES).

### Exercise 2 - Locate and label the 4-way handshake

Filter the capture to the EAPOL-Key frames.

- List the frame number, source, destination, Key Information value, and replay
  counter of each of the four handshake frames.
- Label each frame M1, M2, M3 or M4, and state which field distinguishes M1 from the
  others.
- Identify which single pair of frames is the minimum an attacker needs to crack the
  PSK, and why.

**Success:** you identify four EAPOL frames with Key Info `0x008a`, `0x010a`, `0x13ca`,
`0x030a`, correctly map them to M1-M4, name the MIC-present bit as what separates M1
from M2-M4, and name M1 + M2 as the crackable minimum.

### Exercise 3 - Record the handshake inputs

From the capture, extract the raw values that feed the offline attack:

- the two MAC addresses (AP and STA),
- the ANonce (from M1) and the SNonce (from M2),
- the MIC carried in M2.

**Success:** you have written down the BSSID `02:00:5e:11:00:aa`, the STA
`02:00:5e:22:00:bb`, an ANonce beginning `1111...`, an SNonce beginning `2222...`, and
the 16-byte M2 MIC. (These are exactly the values aircrack-ng uses internally.)

### Exercise 4 - Crack the PSK with aircrack-ng

Run a dictionary attack with the provided `wordlist.txt`.

**Success:** aircrack-ng prints `KEY FOUND! [ radiowave42 ]`. Record the "Master Key"
(PMK) hex it displays - you will need it in exercise 6.

### Exercise 5 - Crack the same handshake with hashcat (mode 22000)

Convert the pcap with `hcxpcapngtool`, then crack with hashcat mode 22000 and the same
wordlist.

**Success:** `hashcat -m 22000 ... --show` prints a line ending in `:radiowave42`,
confirming the two independent tools agree.

### Exercise 6 - Prove it is deterministic, then (optionally) capture your own

Two parts:

1. **Offline proof.** Derive the PMK yourself from the recovered passphrase and the
   SSID using a single PBKDF2 call, and show it equals the Master Key aircrack-ng
   reported in exercise 4. Then, in two or three sentences, explain why changing the
   passphrase to a 20-character random string would make `wordlist.txt` useless while
   leaving the capture and the handshake frames completely unchanged.

2. **Your own equipment (optional, live RF).** On an AP and adapter **you own**, set a
   known weak WPA2 passphrase, put your adapter in monitor mode, capture a real 4-way
   handshake with `airodump-ng`, and crack it with the same aircrack-ng/hashcat
   commands from exercises 4-5. This is the only part that needs hardware; skip it if
   you have none. Do this **only** on your own network.

**Success (part 1, required):** your PBKDF2 output in hex equals aircrack-ng's Master
Key for `radiowave42` / `PEN210-LAB-NET`, and you can articulate why passphrase entropy
- not the cipher - is the whole defence.

## Teardown / reset

No services or containers are started, so there is nothing to stop. To reset:

```bash
# remove generated artifacts (keep the committed pcap and wordlist)
rm -f handshake.22000 handshake.hccapx *.pcap.tmp
# regenerate the capture from scratch if you edited or deleted it
python3 generate_handshake.py handshake-lab.pcap
```

If you did the optional part 6.2 on real hardware, return your adapter to managed mode
(`sudo airmon-ng stop <iface>mon`) and restore your AP's passphrase.
