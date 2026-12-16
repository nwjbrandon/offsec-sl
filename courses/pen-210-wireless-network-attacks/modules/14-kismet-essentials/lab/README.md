# Lab: Kismet Essentials

Course: PEN-210 (OSWP), Module 14

## Goal

Use **Kismet** as a passive sensor against a survey capture of a wireless air
space **you own**, and learn the whole Kismet workflow from the log side:
enumerate the access points and clients, de-cloak a hidden SSID, read a client's
leaked preferred-network list, query the **kismetdb** with both the Kismet log
tools and raw SQL, find a WIDS **alert** that fired, and export one network's
frames to recover a flag from a vendor-specific element. Exercises are ordered
easy to hard; the last one combines the full survey → kismetdb → export → inspect
chain.

## Fully offline — no radio required

This lab touches no wireless hardware, no monitor mode, no channel hopping and no
over-the-air capture. Kismet accepts a **capture file as a datasource**
(`type=pcapfile`), so the server, trackers, logging and alert engine all run
exactly as they would on a live radio — just fed from a file. The capture is
generated locally by `generate_kismet_capture.py` and describes a **lab air space
you own**, so the lab is byte-for-byte reproducible for everyone and every step is
legal.

In a real survey the capture comes from Kismet on **your own** monitor-mode
adapter (`sudo kismet -c wlan0`); that step is **hardware-dependent** and is noted
as the live extension in Exercise 1. Everything else in this lab is identical
whether the frames came from the air or from the file.

The air space in the capture (all fabricated, all locally-administered `02:00:5e:…`
MACs, all yours):

| Kind | SSID | BSSID | Channel | Note |
|------|------|-------|---------|------|
| AP | `PEN210-LAB-24` | `02:00:5e:14:00:01` | 6 | WPA2; **strongest** signal; carries the flag |
| AP | `PEN210-LAB-5G` | `02:00:5e:14:00:02` | 36 | WPA2 (5 GHz) |
| AP | *(hidden)* | `02:00:5e:14:00:03` | 11 | WPA2; real name revealed only in a probe response |
| Client | — | `02:00:5e:14:0c:01` | — | probes for `PEN210-LAB-24` and leaks another SSID |
| Client | — | `02:00:5e:14:0c:02` | — | associated to `PEN210-LAB-24`; some data traffic |
| Client | — | `02:00:5e:14:0c:03` | — | probes for the hidden AP's real name |

The capture also contains a short burst of spoofed **deauthentication** frames
aimed at your own lab AP's broadcast address — crafted so that Kismet's defensive
WIDS alert has something to fire on (Exercise 5). Nothing was ever transmitted;
the deauth frames are fabricated bytes in the file.

The hidden AP's real name and the flag are **not** written here — recovering them
is the exercise.

## Requirements

- Linux (reference: **Kali Linux 2025.3**). A VM with no Wi-Fi adapter is fine —
  everything is file-based.
- **Kismet 2023-07-R1** and its log tools (`kismetdb_dump_devices`,
  `kismetdb_statistics`, `kismetdb_to_pcap`). Two pinned options:
  - **Kali / Debian:** `sudo apt install kismet` then confirm `kismet --version`.
  - **Docker (recommended for reproducibility):** build the pinned image from the
    `Dockerfile` in this directory — see *Setup*. It bundles Kismet, the log
    tools, `tshark`, `sqlite3` and `jq`, and runs unprivileged (file datasource
    needs no capabilities).
- `tshark` 4.x, `sqlite3`, `jq` (bundled in the Docker image; on Kali:
  `sudo apt install tshark sqlite3 jq`).
- Python 3 with **scapy==2.6.1** only if you want to **regenerate** the capture
  (it is committed, so this is optional).

### Legal and safety

- **Your own equipment only.** The provided capture describes an air space you own.
  Never run Kismet (live or against a capture) over networks or devices you do not
  own or lack written authorisation to assess. Passive surveying is still
  interception.
- Nothing in this lab transmits. The `pcapfile` datasource and every log tool only
  read local files. The live `kismet -c wlan0` command is shown for reference only;
  run it solely against your own adapter and networks.

## Setup

```
cd courses/pen-210-wireless-network-attacks/modules/14-kismet-essentials/lab

# The capture is committed. To (re)generate it (optional; needs scapy==2.6.1):
python3 -m venv venv && . venv/bin/activate && pip install scapy==2.6.1
python3 generate_kismet_capture.py        # -> kismet-lab.pcap
deactivate

ls
# Dockerfile  generate_kismet_capture.py  kismet-lab.pcap  README.md
```

Pick ONE runtime:

```
# Option A - Docker (pinned, self-contained):
docker build -t pen210-kismet:2023-07-R1 .
docker run --rm -it -v "$PWD":/lab -w /lab pen210-kismet:2023-07-R1 bash
#   ...then run the exercises inside the container shell.

# Option B - Kali/Debian host with kismet installed:
kismet --version    # confirm 2023-07-R1
```

> Tip: work in a clean directory. Each Kismet run writes a new
> `Kismet-<date>-<n>.kismet` log; delete old ones between runs so your glob matches
> only the log you just made.

### Workflow diagram

```
  kismet-lab.pcap ──(datasource: type=pcapfile)──> kismet (server)
                                                      │ trackers + alert engine
                                                      ▼
                                           Kismet-<date>-1.kismet   (the kismetdb)
                                                      │
           ┌──────────────────────┬───────────────────┼───────────────────────┐
           ▼                      ▼                    ▼                       ▼
  kismetdb_statistics   kismetdb_dump_devices   sqlite3 (SQL on       kismetdb_to_pcap
     (overview)          + jq (SSID/probes)      flat columns)        ──> tshark (IEs)
```

## Exercises

### Exercise 1 — Run Kismet against the capture and produce a kismetdb

Start Kismet with the capture as a `pcapfile` datasource, headless, let it process
the file, then stop it cleanly so the log is finalised.

**Success condition:** A new `Kismet-*.kismet` log exists, and
`kismetdb_statistics --in Kismet-*.kismet` reports **66 packets**, **6 devices**,
and **1 datasource**. State, in one line, how this invocation would differ if the
frames came from your own adapter instead of a file (the live, hardware-dependent
form).

### Exercise 2 — Enumerate the access points

From the log (not from the pcap), list every **access point**: its BSSID, the SSID
it advertises, its channel, and its strongest signal.

**Success condition:** You list the two **named** APs with the correct SSID → BSSID
→ channel mapping (`PEN210-LAB-24` / ch 6 and `PEN210-LAB-5G` / ch 36), and you
identify the third BSSID (`02:00:5e:14:00:03`, ch 11) as an AP whose SSID is
**hidden/empty** at this point. Name which tool/query you used.

### Exercise 3 — De-cloak the hidden SSID and read a client's probe list

Recover the **real SSID** of the hidden AP (`02:00:5e:14:00:03`) from the Kismet
model, and list the SSIDs each **client** has probed for.

**Success condition:** You state the hidden AP's real SSID (it begins
`PEN210-LAB-…`), and you explain in one sentence *which frame* let Kismet de-cloak
it. You also list the **leaked preferred-network SSID** that client
`02:00:5e:14:0c:01` probed for in addition to `PEN210-LAB-24` — that leaked SSID
string is a lab "value to retrieve". Say why this leak is a privacy problem.

### Exercise 4 — Query the kismetdb directly with SQL

Without the JSON tools, use `sqlite3` on the `.kismet` file to find the
**single strongest-signal device** in the whole survey, and to count devices by
type.

**Success condition:** Your SQL returns the AP with the strongest signal
(`02:00:5e:14:00:01`, `strongest_signal = -42`) as the top row, and a
device-count-by-type breakdown that sums to 6. State the exact `SELECT` you ran and
why ordering by `strongest_signal DESC` surfaces the nearest/loudest device.

### Exercise 5 — Find the WIDS alert that fired

Locate the attack alert Kismet raised while processing the capture, and identify
which BSSID it concerns.

**Success condition:** You find a **deauthentication-flood** alert
(`DEAUTHFLOOD`, or `BCASTDISCON` for the broadcast variant) in the log's `alerts`
table, and from its record you name the **BSSID being spoofed** in the flood
(`02:00:5e:14:00:01`, your `PEN210-LAB-24`). State where you read it (the
`alerts` table, or the UI/eventbus). If no alert fired, state what in
`kismet_alerts.conf` you would check and why (hint: alerts are rate-based).

### Exercise 6 — Full workflow capstone: export a network and recover the flag

Isolate the `PEN210-LAB-24` AP (`02:00:5e:14:00:01`), export **only its frames**
from the kismetdb to a pcap, and read the **vendor-specific (tag 221)**
information element in its beacon to recover the flag.

**Success condition:** Using `kismetdb_to_pcap` (device-filtered) and then `tshark`
on the exported file, you recover the ASCII flag
`OSWP210{…}` carried in the tag-221 element's payload (it follows the 3-byte OUI
`de:ad:be`). Write a 4-5 line summary that (a) lists the three APs with
SSID/BSSID/channel, (b) gives the hidden AP's real name and the leaked client SSID
from Exercises 2-3, (c) names the alert and the BSSID it targeted from Exercise 5,
and (d) states the flag.

## Teardown / reset

Nothing persistent is created — no live services, no radios, no host changes. To
clean up:

```
cd courses/pen-210-wireless-network-attacks/modules/14-kismet-essentials/lab

# Kismet logs and your analysis outputs:
rm -f Kismet-*.kismet Kismet-*.pcapng devices.json all.pcapng lab24.pcapng

# If you built the venv to regenerate the capture:
rm -rf venv

# If you used Docker, the container was --rm (auto-removed). To drop the image:
docker rmi pen210-kismet:2023-07-R1
```

The committed inputs — `kismet-lab.pcap`, `generate_kismet_capture.py` and the
`Dockerfile` — are the lab's read-only materials; leave them in place (regenerate
the capture any time with the generator and scapy==2.6.1).
