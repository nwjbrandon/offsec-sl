# Answers: Kismet Essentials

Course: PEN-210 (OSWP), Module 14

These are full worked solutions for `lab/README.md`. Commands assume you are in
the lab directory (or the Docker shell mounted there) with **Kismet 2023-07-R1**,
its log tools, `tshark`, `sqlite3` and `jq`. Exact JSON key paths in
`kismetdb_dump_devices` output are stable across recent Kismet builds but can shift
slightly between major versions; if a `jq` path returns nothing, dump one device
in full (`jq '.[0]' devices.json | less`) and adjust the key name.

Ground truth for this capture (so you can check your work):

| Kind | SSID | BSSID / MAC | Channel | Signal |
|------|------|-------------|---------|--------|
| AP | `PEN210-LAB-24` | `02:00:5e:14:00:01` | 6 | ~ -42 dBm (strongest) |
| AP | `PEN210-LAB-5G` | `02:00:5e:14:00:02` | 36 | ~ -67 dBm |
| AP | `PEN210-LAB-IOT` *(hidden)* | `02:00:5e:14:00:03` | 11 | ~ -55 dBm |
| Client | probes `PEN210-LAB-24`, leaks `PEN210-HOME-9823` | `02:00:5e:14:0c:01` | — | — |
| Client | associated to `PEN210-LAB-24` | `02:00:5e:14:0c:02` | — | — |
| Client | probes `PEN210-LAB-IOT` | `02:00:5e:14:0c:03` | — | — |

Flag (Exercise 6): `OSWP210{k1smet_v3ndor_1e_recon}`

---

## Exercise 1 — Run Kismet and produce a kismetdb

```
$ rm -f Kismet-*.kismet              # start clean so the glob is unambiguous
$ kismet -c kismet-lab.pcap:type=pcapfile --no-ncurses
INFO - Starting Kismet 2023-07-R1 ...
INFO - Opened datasource 'kismet-lab.pcap' type pcapfile
INFO - Detected new 802.11 Wi-Fi access point 02:00:5E:14:00:01
INFO - Detected new 802.11 Wi-Fi access point 02:00:5E:14:00:02
INFO - Detected new 802.11 Wi-Fi access point 02:00:5E:14:00:03
INFO - Detected new 802.11 Wi-Fi client 02:00:5E:14:0C:01
...
INFO - WIDS alert DEAUTHFLOOD ...
```

The file is drained in well under a second; the server then sits idle waiting for
more data. Once the INFO lines stop, press **Ctrl-C** for a clean shutdown so the
log is finalised. Then:

```
$ ls Kismet-*.kismet
Kismet-20261216-10-42-05-1.kismet

$ kismetdb_statistics --in Kismet-*.kismet
...
 - Packets: 66
 - Devices: 6
 - Datasources: 1
 - Devices by phy: IEEE802.11: 6
```

**Success check:** 66 packets, 6 devices, 1 datasource. ✔

**Live difference (one line):** replace the file datasource with a monitor-capable
interface — `sudo kismet -c wlan0` — which Kismet puts into monitor mode and
channel-hops; the frames then come from the air (with hopping gaps) instead of from
the file, and everything downstream is identical. This step is hardware-dependent
and must run only against your own adapter/networks.

**Why it works:** a datasource is just "where frames come from". `type=pcapfile`
makes a file a first-class datasource, so the trackers, logger and alert engine run
unchanged.

---

## Exercise 2 — Enumerate the access points

Dump the device model and shape it with `jq`:

```
$ kismetdb_dump_devices --in Kismet-*.kismet --out devices.json

$ jq -r '.[] | select(.["kismet.device.base_type"]=="Wi-Fi AP")
         | [ .["kismet.device.base_macaddr"],
             .["kismet.device.base_channel"],
             .["kismet.device.base_signal"]["kismet.common.signal.max_signal"],
             ( .["dot11.device"]["dot11.device.advertised_ssid_map"][]?
               .["dot11.advertisedssid.ssid"] ) ] | @tsv' devices.json
02:00:5E:14:00:01   6    -42   PEN210-LAB-24
02:00:5E:14:00:02   36   -67   PEN210-LAB-5G
02:00:5E:14:00:03   11   -55
```

The third AP prints an **empty** SSID (or Kismet shows it as `<Hidden SSID>` in the
UI) — it beacons with a zero-length SSID element. Its channel (11) and BSSID are
still known because Kismet reads the DS Parameter Set element regardless.

**Success check:** `PEN210-LAB-24` → `02:00:5e:14:00:01` → ch 6, and
`PEN210-LAB-5G` → `02:00:5e:14:00:02` → ch 36; the third AP
(`02:00:5e:14:00:03`, ch 11) has no SSID yet. ✔ Tool used:
`kismetdb_dump_devices` + `jq`.

**Why it works:** Kismet already folded every beacon for a BSSID into one AP
device with SSID, channel, crypto and signal attached — you read a correlated
model, not raw frames.

---

## Exercise 3 — De-cloak the hidden SSID and read probe lists

The hidden AP answered a client's directed probe with a **probe response** that
carries the real SSID, so Kismet de-cloaks it. Read every AP's advertised SSID,
including the one it only learned from the probe response:

```
$ jq -r '.[] | select(.["kismet.device.base_type"]=="Wi-Fi AP")
         | .["kismet.device.base_macaddr"] as $m
         | .["dot11.device"]["dot11.device.advertised_ssid_map"][]?
         | [$m, .["dot11.advertisedssid.ssid"]] | @tsv' devices.json
02:00:5E:14:00:01   PEN210-LAB-24
02:00:5E:14:00:02   PEN210-LAB-5G
02:00:5E:14:00:03   PEN210-LAB-IOT
```

The hidden AP's real SSID is **`PEN210-LAB-IOT`**. Kismet learned it from the
**probe response** that `02:00:5e:14:00:03` sent to client `02:00:5e:14:0c:03`
(an association request/response would work too); the beacon alone never carried
the name.

Client probed-network lists:

```
$ jq -r '.[] | select(.["kismet.device.base_type"]=="Wi-Fi Client")
         | .["kismet.device.base_macaddr"] as $m
         | .["dot11.device"]["dot11.device.probed_ssid_map"][]?
         | [$m, .["dot11.probedssid.ssid"]] | @tsv' devices.json
02:00:5E:14:0C:01   PEN210-LAB-24
02:00:5E:14:0C:01   PEN210-HOME-9823
02:00:5E:14:0C:03   PEN210-LAB-IOT
```

**Success check:** hidden SSID = `PEN210-LAB-IOT`, de-cloaked from a probe
response; the leaked preferred-network SSID from `02:00:5e:14:0c:01` is
**`PEN210-HOME-9823`**. ✔

**Why the leak matters:** a client in its directed probes names networks from its
saved list wherever it roams. An attacker (evil twin, Module 10) can spin up an AP
with that exact name and the client may auto-join — so the PNL is a tracking and
luring surface. This is why modern clients randomise MACs and probe passively.

---

## Exercise 4 — Query the kismetdb directly with SQL

The `.kismet` file is plain SQLite; the flat columns are not compressed:

```
$ sqlite3 Kismet-*.kismet \
    "SELECT devmac, type, strongest_signal FROM devices ORDER BY strongest_signal DESC;"
02:00:5E:14:00:01|Wi-Fi AP|-42
02:00:5E:14:0C:02|Wi-Fi Client|-44
02:00:5E:14:00:03|Wi-Fi AP|-55
02:00:5E:14:0C:01|Wi-Fi Client|-48
02:00:5E:14:00:02|Wi-Fi AP|-67
02:00:5E:14:0C:03|Wi-Fi Client|-58

$ sqlite3 Kismet-*.kismet "SELECT type, COUNT(*) FROM devices GROUP BY type;"
Wi-Fi AP|3
Wi-Fi Client|3
```

(Exact client ordering may vary a dBm or two with the signal jitter in the
generator, but `02:00:5e:14:00:01` at `-42` is always the single strongest device.)

**Success check:** strongest device = `02:00:5e:14:00:01` at `-42`; counts sum to 6
(3 APs + 3 clients). ✔

**Why order by `strongest_signal DESC`:** signal is in dBm, a negative number
closer to 0 is stronger, so descending order puts the nearest/loudest radio first —
a one-line "what is closest to me" query over an entire survey. The deep
per-device detail (SSIDs, probes, crypto) is *not* here — it is in the compressed
`device` JSON column, which is why Exercises 2-3 used `kismetdb_dump_devices`.

---

## Exercise 5 — Find the WIDS alert

The capture's 40-frame deauth burst (spoofed from `02:00:5e:14:00:01` to the
broadcast address, ~40 frames in under a second) trips Kismet's deauth-flood alert:

```
$ sqlite3 Kismet-*.kismet \
    "SELECT datetime(ts_sec,'unixepoch'), header FROM alerts;"
2023-11-14 22:13:25|DEAUTHFLOOD

$ sqlite3 Kismet-*.kismet "SELECT json FROM alerts LIMIT 1;" | jq .
{
  "kismet.alert.header": "DEAUTHFLOOD",
  "kismet.alert.text": "Deauthenticate/Disassociate flood ...",
  "kismet.alert.source_mac": "02:00:5E:14:00:01",
  "kismet.alert.dest_mac": "FF:FF:FF:FF:FF:FF",
  ...
}
```

Because the target address is broadcast, some builds classify it as `BCASTDISCON`
(disconnect-everyone) rather than `DEAUTHFLOOD`; either is correct. The
`source_mac` is the spoofed BSSID — **`02:00:5e:14:00:01`**, your `PEN210-LAB-24`.

**Success check:** a deauth-flood alert (`DEAUTHFLOOD`/`BCASTDISCON`) is present,
and the spoofed BSSID is `02:00:5e:14:00:01`. ✔ Read from the `alerts` table (also
visible in the UI's alerts panel / on the eventbus).

**If no alert fired:** the burst may be under the configured rate. Check
`/etc/kismet/kismet_alerts.conf` for the `DEAUTHFLOOD` line
(`alert=DEAUTHFLOOD,<rate>,<burst>,...`) and lower the rate, or confirm the
`dot11` alerts are enabled. Alerts are **rate-based**, not per-frame, so a
threshold above the burst simply means no alert — not that the frames were missed.

---

## Exercise 6 — Capstone: export the network and recover the flag

Filter the kismetdb to the one BSSID and export its frames, then read the
vendor-specific element:

```
$ kismetdb_to_pcap --in Kismet-*.kismet --out lab24.pcapng \
      --device-filter 02:00:5E:14:00:01
* Processed ... packets, wrote ... to lab24.pcapng

$ tshark -r lab24.pcapng -Y "wlan.tag.number==221" -c1 -x | grep -i "de ad be"
0060  22 de ad be 4f 53 57 50 32 31 30 7b 6b 31 73 6d   "...OSWP210{k1sm
0070  65 74 5f 76 33 6e 64 6f 72 5f 31 65 5f 72 65 63   et_v3ndor_1e_rec
0080  6f 6e 7d ...                                       on}
```

The tag-221 element body is `de ad be` (the 3-byte OUI) followed immediately by
the ASCII flag — read it from the ASCII column of the `-x` hex dump above. The
cleanest one-liner to print just the flag string:

```
$ strings lab24.pcapng | grep -o 'OSWP210{[^}]*}'
OSWP210{k1smet_v3ndor_1e_recon}
```

(Beware `tshark -T fields -e wlan.tag.vendor.data`: tshark parses the first byte
after the OUI as a vendor *type* subfield, so that field drops the leading `O` and
returns `SWP210{...}`. Read the `-x` ASCII column or use `strings` to get the whole
flag.)

**Flag:** `OSWP210{k1smet_v3ndor_1e_recon}` ✔

**Example capstone summary:**

> Survey of my lab air space (`kismet-lab.pcap`, 66 frames, 6 devices):
> - APs: `PEN210-LAB-24` `02:00:5e:14:00:01` ch6 (strongest, -42 dBm);
>   `PEN210-LAB-5G` `02:00:5e:14:00:02` ch36; hidden `02:00:5e:14:00:03` ch11.
> - Hidden AP de-cloaked to `PEN210-LAB-IOT` via its probe response; client
>   `02:00:5e:14:0c:01` leaked preferred-network SSID `PEN210-HOME-9823`.
> - WIDS: `DEAUTHFLOOD` alert fired for spoofed BSSID `02:00:5e:14:00:01`.
> - Flag (tag-221 IE on `PEN210-LAB-24`): `OSWP210{k1smet_v3ndor_1e_recon}`.

---

## Self-check quiz

1. What is the difference between a Kismet **datasource** and the Kismet
   **server**, and why can a `.pcap` file be a datasource?
2. On a **live** radio datasource, why is discovery "statistical"? What does
   **channel hopping** have to do with it, and how would you reliably watch one
   specific network?
3. When you run Kismet against a `pcapfile`, the process does not exit after the
   file ends. Why, and what should you do before reading the log?
4. Where in the kismetdb do you find a device's **MAC and type** versus its
   **advertised/probed SSIDs**? Which tool reads each?
5. How does Kismet **de-cloak** a hidden SSID — what kind of frame must the capture
   contain?
6. A client's `probed_ssid_map` contains `PEN210-HOME-9823`. What has the device
   leaked, and what attack does that enable?
7. You ran `SELECT devmac, strongest_signal FROM devices ORDER BY strongest_signal
   DESC`. Which device is on top and why — recall that signal is in dBm.
8. What does a `DEAUTHFLOOD` alert indicate, which table records it, and why might
   a genuine flood produce **no** alert?
9. Name the four-step chain used in the capstone to go from "Kismet saw a network"
   to "here is the exact byte in its beacon".
10. Give two client-side and one AP-side control that reduce what a passive Kismet
    survey can learn about a network and its users.

### Answers

1. The **server** (`kismet`) is the long-running process that owns the trackers,
   REST/eventbus API, alert engine and loggers; a **datasource** is *where frames
   come from* — a radio or a file. Kismet abstracts capture behind the datasource
   interface, so a `pcapfile` feeds the exact same pipeline as a radio
   (`-c file.pcap:type=pcapfile`).
2. A radio can only be on one channel at a time, so to cover a band Kismet steps
   through a channel list a few times a second (**channel hopping**), dwelling
   briefly on each. Frequent frames (beacons every ~100 ms) are almost always
   seen; a rare frame on a channel you were not dwelling on can be missed — hence
   statistical. To watch one network reliably, **lock** the datasource to its
   channel (`channel_hop=false`, `channel=<n>`) or dedicate an adapter to it.
3. Kismet is a server and expects a datasource to keep delivering data, so it
   waits after the file is drained rather than exiting. Let the INFO lines settle,
   then **Ctrl-C** for a clean shutdown so the kismetdb is finalised before you
   query it.
4. `devmac` and `type` are **flat columns** in the `devices` table — read them with
   `sqlite3`. The **advertised/probed SSIDs** (and crypto, associations) live in
   the gzip-compressed `device` JSON blob — read them with
   `kismetdb_dump_devices` (then `jq`), not raw SQL.
5. Kismet de-cloaks a hidden SSID only when some frame actually carries the name —
   a **probe response**, **association request/response**, or reassociation.
   A beacon with an empty SSID element alone leaves it hidden.
6. The device leaked a **saved/preferred network name** (its PNL) in a directed
   probe request. An attacker can stand up an **evil twin** AP advertising exactly
   that SSID; the client may auto-connect, enabling an adversary-in-the-middle.
7. `02:00:5e:14:00:01` (the `PEN210-LAB-24` AP, `-42` dBm). Signal is in dBm —
   negative, closer to 0 = stronger — so descending order puts the
   nearest/loudest device first.
8. A flood of deauthentication/disassociation frames — the Module 07 deauth attack,
   used to force reconnects (handshake capture) or herd clients to a rogue AP. It
   is recorded in the kismetdb **`alerts`** table (and shown in the UI/eventbus).
   Alerts are **rate-based**: if the flood is below the configured
   rate/burst in `kismet_alerts.conf`, no alert fires even though the frames were
   recorded.
9. **Survey → kismetdb → export → inspect:** run Kismet to log the survey, filter
   the one BSSID and `kismetdb_to_pcap` its frames, then read the information
   element with `tshark`.
10. Client-side: **MAC randomisation** and **probe-request suppression / passive
    scanning** (don't broadcast the PNL). AP-side: **Protected Management Frames
    (802.11w / PMF)** to defeat the forged deauth/disassoc that drives
    `DEAUTHFLOOD`/evil-twin herding. (Not relying on **hidden SSIDs** as security
    also counts — they make clients shout the name in directed probes.)
