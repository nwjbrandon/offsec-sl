# Lab: Aircrack-ng Essentials — recover a WPA2 passphrase offline

Course: PEN-210 (Wireless Network Attacks) · Module 07 · Level 200 (OSWP)

## Goal

Drive the aircrack-ng capture-to-crack workflow against a provided WPA2-PSK capture of a network you
"own", and recover its passphrase without any wireless hardware. You finish holding three values pulled
purely from the capture:

```
FLAG 1  target BSSID + channel   -> BSSID and channel the AP beacons on
FLAG 2  target ESSID             -> the network name (the PMK salt)
FLAG 3  the WPA2 passphrase       -> recovered with aircrack-ng + the provided wordlist  (the main flag)
```

**Exercises 1–5 are fully offline and need no wireless hardware.** You analyse and crack a small, synthetic
capture (`handshake-lab.pcap`) that you can regenerate yourself. Every MAC address in it is locally
administered and fabricated (`02:00:5e:...`) and the SSID is a lab name (`PEN210-AIRLAB`); no real network,
device or person is represented. **Never** point any live-capture or attack tool at a network you do not
own. Exercises 6–7 are OPTIONAL and hardware-dependent — they run **only** against your own AP and client.

## Requirements

- Linux (Kali recommended) or macOS with:
  - **aircrack-ng 1.7** suite — provides `aircrack-ng`, `airodump-ng`, `aireplay-ng`, `airdecap-ng`,
    `airmon-ng` (Kali: `sudo apt-get install -y aircrack-ng`; macOS: `brew install aircrack-ng`).
  - **Wireshark / tshark 4.2.x** for offline inspection
    (Kali: `sudo apt-get install -y tshark`).
  - **Python 3** and, only if you want to regenerate the capture, `scapy==2.6.1`
    (`python3 -m pip install scapy==2.6.1`, ideally in a virtualenv).
- A few MB of disk and no special privileges for the offline exercises — you are processing a file, not
  touching a radio.
- The files shipped beside this README:
  - `handshake-lab.pcap` — the capture you analyse and crack (11 frames, one complete 4-way handshake).
  - `wordlist.txt` — a tiny dictionary (30 candidate passphrases) that contains the correct one.
  - `generate_handshake.py` — the deterministic generator that produced the capture.

The optional live exercises additionally need a monitor-mode-capable Wi-Fi adapter **and your own access
point and client**; an offline substitute is given so the lab is complete without any hardware.

## Setup

From this `lab/` directory:

```bash
# 1. Confirm the capture and wordlist are present and readable.
ls -l handshake-lab.pcap wordlist.txt
aircrack-ng handshake-lab.pcap        # should list one WPA network with (1 handshake)

# 2. (Optional) Regenerate an identical capture yourself to see how the handshake is built.
python3 -m venv venv && . venv/bin/activate
pip install scapy==2.6.1
python3 generate_handshake.py regenerated.pcap
#   It should contain the same 11 frames (3 beacons, auth x2, assoc req/resp, 4 EAPOL).
```

Nothing here starts a service or a radio. If a tool reports an interface/permission message, you are trying
to capture live — re-check that you passed the capture **file** as the last argument.

## Network diagram (the scenario recorded in the capture)

```
          PEN210-AIRLAB  (WPA2-PSK / CCMP, channel 6)
          BSSID 02:00:5e:07:ac:01
                 [ AP you own ]
                       ^
                       |  beacon -> open-system auth -> association
                       |  -> 4-way handshake (EAPOL msg 1..4)
                       |
                 [ STA you own ]
                 02:00:5e:07:ac:02

   The station joins the AP; the capture records the beacons, the join, and the
   complete WPA2 4-way handshake. The passphrase is NOT in the capture — you must
   recover it offline from the handshake using a wordlist.
```

## Exercises

Work in order; each builds on the last. Record the exact command and its output for every success
condition. Hints point at tools and fields, never at answers.

### Exercise 1 — Inventory the capture

**Scenario.** Before attacking anything, know what you are holding. Determine how many frames the capture
contains and what kinds they are (management/control/data, and the EAPOL handshake frames).

**Success condition.** You can state the total frame count and show that the capture contains a beacon, the
join frames, and **four** EAPOL (802.1X) frames making up one 4-way handshake.

*Hints:* `aircrack-ng handshake-lab.pcap` summarises the capture; `tshark -r handshake-lab.pcap` lists every
frame; `tshark -r handshake-lab.pcap -Y eapol` isolates the handshake.

### Exercise 2 — Identify the target (FLAG 1 and FLAG 2)

**Scenario.** Identify the network you are going to attack the way `airodump-ng` would on the air — but from
the file. Find its BSSID, the channel it beacons on, the ESSID, and its encryption/cipher.

**Success condition.**
- **FLAG 1** = the AP's BSSID and the channel it advertises.
- **FLAG 2** = the ESSID (network name).
- You can state the encryption as WPA2-PSK with the CCMP cipher.

*Hints:* `aircrack-ng handshake-lab.pcap` prints BSSID, ESSID and encryption. The channel lives in the
beacon's DS Parameter Set — `tshark -r handshake-lab.pcap -Y "wlan.fc.type_subtype==0x08" -T fields -e
wlan.bssid -e wlan.ssid -e wlan.ds.current_channel`.

### Exercise 3 — Confirm a crackable handshake

**Scenario.** A capture can contain EAPOL frames yet still be uncrackable if the exchange is incomplete.
Confirm that this capture holds a **complete, usable** 4-way handshake for the target BSSID.

**Success condition.** You can show the tool reporting `(1 handshake)` (or `WPA handshake`) for the target
BSSID, and you can point to the four EAPOL messages and explain which fields the cracker needs (ANonce,
SNonce, and at least one MIC).

*Hints:* the network table from `aircrack-ng handshake-lab.pcap` annotates the network with its handshake
status. Use `tshark -r handshake-lab.pcap -Y eapol -T fields -e frame.number -e eapol.keydes.key_info` to
see the four messages.

### Exercise 4 — Recover the passphrase (FLAG 3, the main flag)

**Scenario.** Run the offline dictionary attack. Using the provided wordlist, recover the WPA2 passphrase
for the target network.

**Success condition.**
- **FLAG 3** = the passphrase aircrack-ng reports with `KEY FOUND! [ ... ]`.
- You can also record the **Master Key (PMK)** aircrack-ng derived for that passphrase.

*Hints:* `aircrack-ng -w wordlist.txt -b <bssid> handshake-lab.pcap`. Pinning `-b` to the BSSID from
Exercise 2 stops aircrack-ng from pausing to ask which network to attack.

### Exercise 5 — Decrypt with the key and reason about the result

**Scenario.** Use the recovered passphrase with `airdecap-ng` to attempt to decrypt the capture's traffic,
and explain the result you get.

**Success condition.** You run `airdecap-ng` with the correct ESSID and passphrase, it completes without
error and writes `handshake-lab-dec.pcap`, and you can explain *why* `Number of decrypted WPA packets` is
`0` for this particular capture (i.e. what additional frames would be needed to see decrypted traffic).

*Hints:* `airdecap-ng -e <essid> -p <passphrase> handshake-lab.pcap`. Think about what `airdecap-ng`
actually decrypts — the handshake, or the data frames that follow it.

### Exercise 6 — (OPTIONAL, your own hardware) Live capture against your own AP

**Scenario.** Reproduce the capture off the air, against **your own** access point and client. Put your
adapter in monitor mode, survey to find your AP's BSSID and channel, then lock on and record until you see a
handshake.

**Success condition.** `airodump-ng` flashes `WPA handshake: <your-bssid>` and writes a `.cap` file that,
when fed to `aircrack-ng`, reports `(1 handshake)`.

> **Legality.** Run this **only** against equipment you own. Capturing or attacking any third-party network
> is illegal. If you have no monitor-mode adapter, skip this exercise — Exercises 1–5 already satisfy every
> required success condition from the shipped file.

*Hints:* `sudo airmon-ng check kill`, `sudo airmon-ng start wlan0`, `sudo airodump-ng wlan0mon` to survey,
then `sudo airodump-ng --bssid <your-bssid> -c <ch> -w mycap wlan0mon`.

### Exercise 7 — (OPTIONAL, your own hardware) Capstone: force and crack your own handshake

**Scenario.** While Exercise 6's capture runs, speed up handshake collection by deauthenticating **your
own** client, then crack the resulting capture end-to-end with your own wordlist.

**Success condition.** After an injection test succeeds, a short deauth of your own client produces a fresh
handshake in `mycap-01.cap`; `aircrack-ng -w <your-wordlist> -b <your-bssid> mycap-01.cap` recovers the
passphrase you set on your own AP. Write a 4–6 line summary mapping each command you ran to its stage in the
airmon → airodump → aireplay → aircrack → airdecap pipeline.

> **Legality.** Deauthentication is a denial of service. Aim it **only** at your own client MAC against your
> own AP. Never run `aireplay-ng --deauth` against anyone else.

*Hints:* `sudo aireplay-ng --test wlan0mon` (injection capability), then
`sudo aireplay-ng --deauth 3 -a <your-bssid> -c <your-sta> wlan0mon` in a second terminal while
`airodump-ng` is locked on the same channel.

## Teardown / reset

Nothing persistent was created by the offline exercises. To clean up:

```bash
# Remove files you generated while experimenting.
rm -f handshake-lab-dec.pcap regenerated.pcap mycap-*.cap replay_*.cap
# If you made a virtualenv for scapy:
deactivate 2>/dev/null; rm -rf venv
# If you did the OPTIONAL live steps on your own hardware, restore managed mode:
sudo airmon-ng stop wlan0mon 2>/dev/null || true
sudo systemctl start NetworkManager 2>/dev/null || true
```

The shipped `handshake-lab.pcap`, `wordlist.txt` and `generate_handshake.py` are the lab inputs — leave them
in place. If you ever doubt the capture's integrity, regenerate it with `generate_handshake.py`; the 11
frames (and the recoverable passphrase) are deterministic.
