# Lab: Rogue Access Points

Course: PEN-210 (Wireless Network Attacks) · Module 10 · Level 200 (OSWP)

## Goal

You are the defender. Given a passive **survey** of the air around an office, find the **rogue
evil-twin access point** hiding among legitimate networks, name every anomaly that exposes it, and
write a detection heuristic a WIDS could apply. The whole core lab is **offline and defensive** — you
generate the survey capture yourself with a pinned script describing access points you own, so it is
100% reproducible with no radio, no monitor mode, no attack tooling, and no third-party traffic.

Everything in the capture is fabricated locally (lab SSIDs `PEN210-*`, fabricated MACs, the rogue in
the locally-administered `02:...` space on purpose). Nothing is ever transmitted.

## What you are told up front

- The **known-good corporate AP** is SSID `PEN210-CORP`, BSSID `24:a4:3c:10:20:30`, operating on
  **channel 6** with **PMF (802.11w) required**. This is your baseline / allow-list of one.
- A legitimate neighbour, `PEN210-GUEST`, is also on air.
- Somewhere in the survey is a **rogue evil twin** of `PEN210-CORP`. Its details are **not** given —
  finding them is the exercise.

## Requirements

- Linux (Kali is ideal, but any distro works) or macOS.
- **Python 3.11+** and **scapy `2.6.1`**: `pip install scapy==2.6.1`
- **Wireshark / tshark `4.4.x` or newer** for analysis.
- Optional (Exercise 6 only, hardware-dependent): a monitor-mode Wi-Fi adapter, the **aircrack-ng
  `1.7`** suite, and **access points you own** if you want to reproduce the survey live.

Verify your toolchain:

```bash
python3 --version                                     # 3.11 or newer
python3 -c "import scapy; print(scapy.__version__)"   # 2.6.1
tshark --version | head -1                            # 4.4.x or newer
```

## Setup

From this `lab/` directory, generate the survey capture:

```bash
python3 generate_rogue_ap_capture.py          # writes rogue-ap-lab.pcap (14 frames)
```

You should see `[+] wrote 14 frames to rogue-ap-lab.pcap`. Open it in Wireshark
(`wireshark rogue-ap-lab.pcap`) or analyse it with `tshark`. The script is short and readable, but try
the exercises before you read it, since it narrates the answers.

> Tip: in Wireshark add a column for `wlan.ssid` (as text), `wlan.bssid`, `wlan.ds.current_channel`
> and `radiotap.dbm_antsignal` so each beacon's identity is visible at a glance.

## Scenario / topology

A passive survey across channels captured beacons from three access points and the probe exchange of
one client. One `PEN210-CORP` is the real corporate AP; the other is an impostor.

```
   (survey = passive capture of beacons + probes across channels)

   PEN210-CORP    BSSID 24:a4:3c:10:20:30   ch 6   WPA2-PSK, PMF REQUIRED   ~ -45 dBm steady   <- known-good
   PEN210-GUEST   BSSID 24:a4:3c:10:20:31   ch 1   WPA2-PSK, PMF required   ~ -58 dBm          <- legit neighbour
   PEN210-CORP    BSSID ??:??:??:??:??:??    ch ?   WPA2-PSK, PMF ???        ~ ???              <- ROGUE evil twin (find it)

   client 02:00:5e:c1:1e:07  actively probes for "PEN210-CORP" ... and gets TWO answers
```

The lab flag has the form `OSWP210{...}` and is planted only in the rogue AP's beacon, so recovering
it proves you isolated the correct BSSID.

## Exercises

Work in order; each builds on the last. Record your answers as you go — the self-check quiz in
`answers/` refers back to them. Do **not** read `answers/` until you are done.

### Exercise 1 — Census the survey

List every beacon in `rogue-ap-lab.pcap` and group it by the SSID it advertises and the BSSID that
sent it.

**Success condition:** you produce a deduplicated list of `(SSID, BSSID)` pairs and can state which
single SSID is advertised by **more than one BSSID**, and which BSSIDs those are. Name the one that
matches the known-good corporate AP and the one that does not.

### Exercise 2 — Identify the candidate rogue by attribute comparison

For the two BSSIDs advertising `PEN210-CORP`, pull and compare their **channel**, **PMF
(802.11w) required/capable** bits, and **signal strength (dBm)**.

**Success condition:** you present a side-by-side comparison of the known-good BSSID and the candidate,
and list at least **three** attributes on which they differ (expected: channel, PMF/security, and
signal level/stability).

### Exercise 3 — Inspect the OUI and the U/L bit

Examine the first octet of each `PEN210-CORP` BSSID and determine whether the address is
**globally administered** (real vendor OUI) or **locally administered** (U/L bit `0x02` set — typical
of software APs, randomised or spoofed MACs).

**Success condition:** you correctly classify both BSSIDs (known-good = globally administered;
candidate = locally administered) and explain *why a locally-administered BSSID advertising a
corporate SSID is suspicious*. State the single bit you tested and how.

### Exercise 4 — Catch the client being lured

Find the probe request(s) from the client and every probe response that answered them.

**Success condition:** you show that the client sent a directed probe for `PEN210-CORP` and that
**both** the real AP and the rogue answered it, citing the frame numbers and the source BSSID of each
response. Explain in one or two sentences why this is the moment of client risk.

### Exercise 5 — Confirm the rogue and recover the flag

Confirm which BSSID is the rogue and retrieve the lab flag that is planted only in its beacon.

**Success condition:** you name the rogue BSSID, show the evidence that confirms it (e.g. the vendor-
specific element it alone broadcasts), and paste the flag `OSWP210{...}`.

### Exercise 6 — Write a detection heuristic (the deliverable)

Turn your findings into a reusable rule. Express it (a) in plain English as a WIDS policy, and (b) as a
concrete `tshark` display filter that returns **only** the rogue's beacons from this capture and would
not fire on the legitimate `PEN210-CORP` or `PEN210-GUEST`.

**Success condition:** your English rule references an **authorised-BSSID allow-list** and at least one
corroborating anomaly (locally-administered BSSID, unexpected channel, or security downgrade); your
`tshark` filter, run against `rogue-ap-lab.pcap`, returns exactly the rogue's beacon frames and nothing
else. Paste the filter and its output.

### Exercise 7 — (OPTIONAL, hardware-dependent) Live passive survey of your OWN lab

> **Legal + hardware gate. This is a PASSIVE survey of access points you own — not an attack.** Only
> survey networks you operate. Do **not** stand up an evil twin of any SSID you do not own, or that
> real third-party clients could join; that is illegal in most jurisdictions. If you lack the
> hardware, skip this — Exercises 1-6 cover the detection that matters, and the generated capture is
> the exact offline substitute.

Put your own adapter into monitor mode and survey your own lab's air with `airodump-ng`. If you have
intentionally configured **two of your own APs** with the same SSID (a legitimate way to study the
pattern), observe the "one SSID, two BSSIDs" census live, with real vendor OUIs.

**Success condition:** `airodump-ng` lists each of your own APs as a BSSID row with its channel, `PWR`
and ESSID, and you can point to the census pattern you detected offline. Restore the adapter to managed
mode afterwards.

## Teardown / reset

The lab writes only files; nothing persists in the system.

```bash
rm -f rogue-ap-lab.pcap survey*.cap survey*.csv     # remove generated captures
# If you did Exercise 7, restore your adapter:
sudo airmon-ng stop wlan0mon                         # back to managed mode
```

To start over, just re-run `python3 generate_rogue_ap_capture.py` — the output is deterministic, so
you get an identical survey every time.
