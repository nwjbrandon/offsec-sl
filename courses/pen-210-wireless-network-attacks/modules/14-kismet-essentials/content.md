# Kismet Essentials

Course: PEN-210 (Wireless Network Attacks) · Module 14 · Level 200 (OSWP)

> Where `airodump-ng` (Module 07) gives you a live, channel-at-a-time table that
> vanishes when you quit, **Kismet** is a long-running passive sensor: it listens,
> correlates every frame into a persistent model of *devices* and *networks*, logs
> everything to a database you can query later, and raises **alerts** when it sees
> attack patterns. It is the surveying and detection tool of the suite — you point
> it at the air (or at a capture file), walk away, and read the results. This
> module builds Kismet's mental model (server, datasources, UI), then the passive
> workflow: discovery, device/SSID tracking, channel hopping, logging to the
> **kismetdb**, alerts, and reading the logs. The hands-on lab runs **entirely on a
> provided capture file**, so you learn the full Kismet workflow and its log tools
> with **no wireless hardware**; live capture on your own adapter is described as
> the hardware-dependent extension.

## Learning objectives

By the end of this module you can:

1. Describe Kismet's architecture — the **server**, **datasources**, the **web
   UI**, and the **kismetdb** log — and explain why Kismet tracks *devices* and
   *networks* rather than just printing frames.
2. Run Kismet as a **passive** sensor against a datasource that is a **capture
   file** (`pcapfile`), and explain the difference between that and a live radio
   datasource, including **channel hopping**.
3. Enumerate access points and clients from the model: SSIDs, BSSIDs, channels,
   encryption, signal — and **de-cloak a hidden SSID** and read a client's
   **probed-network list**.
4. Understand Kismet **logging**: the `kismetdb` (SQLite) schema and the
   `.pcapng` log, and use `kismetdb_dump_devices`, `kismetdb_statistics`,
   `kismetdb_to_pcap` and `sqlite3` to read and query a log after the fact.
5. Explain Kismet **alerts** (WIDS) — what a deauth-flood / spoof alert means and
   where it is recorded — and find a fired alert in a log.
6. State where Kismet fits defensively (rogue-AP and attack detection) and the
   privacy/legal boundary: survey only equipment you own or are authorised to test.

## Background

### What problem Kismet solves

`airodump-ng` is a *viewer*: it shows the networks on the channel it is sitting on
right now, and when you press `q` the picture is gone (unless you wrote a capture).
Kismet is a *sensor and datastore*. It consumes raw 802.11 frames and maintains a
living, correlated model:

- Every unique radio it hears becomes a tracked **device**, keyed by MAC, with a
  first-seen/last-seen time, signal history, the channel(s) it used, and a
  per-protocol ("phy") record. For Wi-Fi that record (`dot11.device`) holds the
  advertised SSIDs (if the device is an AP), the SSIDs the device has *probed for*
  (if it is a client), its associations, encryption, and counters.
- Every **network** (an AP's BSSID plus the SSID it advertises) is tracked and,
  crucially, **correlated** across frame types — a beacon, a probe response and an
  association request for the same BSSID all fold into one picture, which is how
  Kismet **de-cloaks hidden SSIDs** and attributes clients to APs.
- Everything is **logged** so you can answer questions hours later: "which devices
  did I see on channel 6?", "what networks did this client probe for?", "did any
  attack alert fire, and when?".

Kismet is phy-agnostic (Wi-Fi, Bluetooth, nRF, SDR, etc. via datasources), but in
PEN-210 we use it purely for 802.11.

### Architecture: server, datasources, UI, logs

```
            +-------------------------------------------------------------+
            |                      kismet (server)                        |
            |                                                             |
 datasource |  +-----------+     +-----------------+     +-------------+  |
   (radio   |  | capture   | --> | packet / device | --> |  kismetdb   |  |  logs
  or file) ===>| handler   |     |   trackers      |     |  + pcapng   | ====> *.kismet
            |  +-----------+     +-----------------+     +-------------+  |      *.pcapng
            |         |                   |                              |
            +---------|-------------------|------------------------------+
                      |                   |  REST/eventbus (JSON + WebSocket)
                      v                   v
             channel control        Web UI  (http://localhost:2501)
             (hop / lock)           + REST API  +  CLI log tools
```

- **Server (`kismet`)** — the long-running process. It owns the trackers, the
  REST/eventbus API, the alert engine, and the loggers. Configured by
  `/etc/kismet/kismet*.conf` (and `~/.kismet/kismet_httpd.conf` for the UI login).
- **Datasource** — *where frames come from*. A datasource is a radio
  (`-c wlan0`, which Kismet puts into monitor mode for you) **or a file**
  (`-c capture.pcap:type=pcapfile`). This is the key fact for offline study:
  **Kismet treats a pcap as a datasource**, so the whole pipeline — trackers,
  logs, alerts — runs identically against a file. You can run many datasources at
  once (several adapters, or several files).
- **Web UI** — a browser front-end served on `:2501` (first run prompts you to set
  a username/password). It is a *view* of the server's REST API; everything it
  shows is also reachable via `curl` to the API or, after the fact, in the logs.
- **Logs** — by default Kismet writes a combined log named
  `Kismet-<date>-<n>.kismet`. That file is a **SQLite database (the kismetdb)**
  holding devices, packets, data summaries, datasources, alerts and messages.
  Kismet can also log a plain `.pcapng` of the frames. The log is the deliverable
  you analyse offline.

### Passive discovery and channel hopping

Kismet is **passive**: by default it transmits nothing — it only listens. (It can
be told to do active probing, but the OSWP use and this module are passive.)

A radio can only be tuned to one channel at a time. To survey a whole band, a live
Kismet datasource **channel-hops**: it steps the adapter through a channel list
(e.g. 1→6→11→… in 2.4 GHz, plus 5 GHz channels on a capable card) a few times per
second, dwelling briefly on each. Consequences you must internalise:

- Discovery is **statistical**. A beacon every ~100 ms means an AP is almost
  always seen; a single probe request during a channel you were not dwelling on can
  be **missed**. Longer surveys and multiple adapters (one locked per band) catch
  more.
- You can **lock** a datasource to one channel (`channel_hop=false`,
  `channel=6`) when you want to watch a specific network continuously — the
  surveying-vs-monitoring trade-off.
- Kismet learns each network's channel from the **DS Parameter Set** element (and
  HT/VHT elements) in its frames, *independently* of what channel the radio was
  tuned to when it heard it — so the model's "channel" is the network's real
  channel.

**For a `pcapfile` datasource there is no hopping**: the file already contains the
frames from every channel the original capture saw, and Kismet just reads them in
order. That is exactly why a file is the clean, reproducible way to learn the rest
of Kismet — the discovery, correlation, logging and alerting are identical, minus
the RF luck.

### The kismetdb, briefly

The `.kismet` file is a normal SQLite database. The tables you will touch:

| Table | What it holds |
|-------|---------------|
| `devices` | one row per tracked device: `devmac`, `phyname`, `type`, `first_time`, `last_time`, `strongest_signal`, `bytes_data`, and a **`device`** column — the full per-device JSON (gzip-compressed) |
| `packets` | per-packet metadata (time, source, signal, frequency) and the raw frame |
| `data` | non-packet data summaries |
| `alerts` | every WIDS alert that fired: time, type/header, the devices involved, text |
| `datasources` | the datasources used for this run |
| `KISMET` | the db/version metadata |

You rarely parse the compressed `device` blob by hand — the **`kismetdb_*` CLI
tools** do it for you — but plain columns like `devmac`, `type` and
`strongest_signal` are queryable directly with `sqlite3`, which makes the kismetdb
a genuine analysis artifact, not just a replay file.

## Technique walkthroughs

Reference environment: **Kali Linux 2025.3** (or the pinned Docker image in the
lab) with **Kismet 2023-07-R1**, its **kismetdb log tools**
(`kismetdb_dump_devices`, `kismetdb_statistics`, `kismetdb_to_pcap`), **tshark
4.x**, `sqlite3` and `jq`. Install on Kali with `sudo apt install kismet`;
confirm the build with `kismet --version`. Every command below runs against a
**capture file you generated for a network you own** (see the lab) — nothing needs
a radio.

### Technique 1 — Run Kismet against a capture file (pcapfile datasource)

Point Kismet at the file as a datasource and run it headless (no ncurses UI):

```
$ kismet -c kismet-lab.pcap:type=pcapfile --no-ncurses
INFO - Starting Kismet web server on port 2501
INFO - Data source 'kismet-lab.pcap' ... processing packets
INFO - Detected new 802.11 Wi-Fi access point 02:00:5E:14:00:01 ...
INFO - Detected new 802.11 Wi-Fi device 02:00:5E:14:0C:01 ...
...
```

Kismet autodetects a pcap, but naming `type=pcapfile` is explicit and avoids
guessing. It keeps running after the file is exhausted (a server waits for more
data); once the log line activity stops, stop it with **Ctrl-C** for a clean
shutdown so the log is finalised. Kismet writes its log in the current directory:

```
$ ls Kismet-*.kismet
Kismet-20261216-10-42-05-1.kismet
```

> **Headless by design.** `--no-ncurses` keeps Kismet out of the terminal UI; you
> read results from the log (below) or the web UI at `http://localhost:2501`. For a
> reproducible, scriptable lab, the log tools are the way.

Live-radio equivalent (**hardware-dependent — your own adapter only**):

```
# Replaces the file datasource with a monitor-capable interface. Kismet enables
# monitor mode itself; it will channel-hop 2.4/5 GHz by default.
$ sudo kismet -c wlan0
```

Everything downstream — trackers, logs, alerts — is identical; the only difference
is the frames come from the air (with channel-hopping gaps) instead of a file.

### Technique 2 — Enumerate devices and networks from the log

The quickest overview is `kismetdb_statistics`:

```
$ kismetdb_statistics --in Kismet-*.kismet
 - Packets: 66
 - Devices: 6
 - Datasources: 1 ...
 - Devices by phy: IEEE802.11: 6
```

Dump the full device model to JSON and shape it with `jq`. Every device carries a
`kismet.device.base_macaddr`, a `kismet.device.base_type` ("Wi-Fi AP",
"Wi-Fi Client", "Wi-Fi Device"), and for APs a `dot11.device` record:

```
$ kismetdb_dump_devices --in Kismet-*.kismet --out devices.json

# List every tracked device: MAC, type, strongest signal, channel
$ jq -r '.[] | [.["kismet.device.base_macaddr"],
                 .["kismet.device.base_type"],
                 .["kismet.device.base_signal"]["kismet.common.signal.max_signal"],
                 .["kismet.device.base_channel"]] | @tsv' devices.json
02:00:5E:14:00:01   Wi-Fi AP       -42   6
02:00:5E:14:00:02   Wi-Fi AP       -67   36
02:00:5E:14:00:03   Wi-Fi AP       -55   11
02:00:5E:14:0C:01   Wi-Fi Client   -48   6
...
```

For the APs specifically, the advertised SSID lives under the device's
`dot11.device.advertised_ssid_map`:

```
$ jq -r '.[] | select(.["kismet.device.base_type"]=="Wi-Fi AP")
         | .["dot11.device"]["dot11.device.advertised_ssid_map"][]?
         | .["dot11.advertisedssid.ssid"]' devices.json
PEN210-LAB-24
PEN210-LAB-5G
...
```

This is the heart of Kismet: you did not grep frames — you read a *correlated
model* where each AP already has its SSID, channel, crypto and signal gathered.

### Technique 3 — De-cloak a hidden SSID and read a client's probe list

A **hidden (cloaked) network** beacons with an empty SSID element. Kismet still
tracks the BSSID as an AP, but learns the real name only when some frame carries it
— a **probe response**, an **association request/response**, or a reassociation. If
your capture contains such a frame, Kismet folds it in and the formerly "Hidden
SSID" network shows its true name. You read it the same way as Technique 2; the
hidden AP simply had no SSID until the correlating frame appeared.

A **client's probed-network list** (its Preferred Network List, leaked by directed
probe requests) is tracked under `dot11.device.probed_ssid_map`:

```
$ jq -r '.[] | select(.["kismet.device.base_type"]=="Wi-Fi Client")
         | .["kismet.device.base_macaddr"] as $m
         | .["dot11.device"]["dot11.device.probed_ssid_map"][]?
         | [$m, .["dot11.probedssid.ssid"]] | @tsv' devices.json
02:00:5E:14:0C:01   PEN210-LAB-24
02:00:5E:14:0C:01   PEN210-HOME-9823
...
```

That second line is the privacy lesson: a laptop looking for its home SSID
broadcasts that name wherever it goes. Kismet makes the leak obvious — useful for
defence (find devices leaking your corporate SSID) and the reason modern clients
randomise MACs and suppress directed probes.

### Technique 4 — Query the kismetdb directly with SQL

Because the kismetdb is plain SQLite, you can answer questions without the JSON
tools at all. The flat columns are not compressed:

```
$ sqlite3 Kismet-*.kismet "SELECT devmac, type, strongest_signal
                           FROM devices ORDER BY strongest_signal DESC;"
02:00:5E:14:00:01|Wi-Fi AP|-42
02:00:5E:14:0C:02|Wi-Fi Client|-44
02:00:5E:14:00:03|Wi-Fi AP|-55
...
```

`ORDER BY strongest_signal DESC` puts the closest/loudest device first — a fast way
to find the nearest AP in a survey. Other useful ones:

```
# count devices by type
$ sqlite3 Kismet-*.kismet "SELECT type, COUNT(*) FROM devices GROUP BY type;"
# how many packets, and over what time span
$ sqlite3 Kismet-*.kismet "SELECT COUNT(*), MIN(ts_sec), MAX(ts_sec) FROM packets;"
```

The full per-device detail (SSID maps, crypto, associations) is in the
gzip-compressed `device` column — decompress it with the `kismetdb_dump_devices`
tool rather than by hand. Mixing both — SQL for the flat columns, the dump tool for
the deep JSON — is the practical analysis style.

### Technique 5 — Export frames back to a pcap and read them

Kismet is a datastore; sometimes you want the raw frames of one network back out as
a pcap to open in Wireshark/`tshark` (e.g. to read a specific information element).
`kismetdb_to_pcap` does this, with optional filtering:

```
# export everything the db recorded
$ kismetdb_to_pcap --in Kismet-*.kismet --out all.pcapng

# export only frames involving one BSSID
$ kismetdb_to_pcap --in Kismet-*.kismet --out lab24.pcapng \
      --device-filter 02:00:5E:14:00:01
```

Then read an element with `tshark` — for example a vendor-specific (tag 221) IE:

```
$ tshark -r lab24.pcapng -Y "wlan.tag.number==221" -c1 -x | grep -i "de ad be"
0060  22 de ad be 4f 53 57 50 32 31 30 7b ...   "...OSWP210{ ...
```

The payload after the 3-byte OUI (`de:ad:be`) is ASCII. This round-trip —
**survey → kismetdb → export → inspect** — is how you go from "Kismet saw a
network" to "here is the exact byte in its beacon".

### Technique 6 — Alerts (the WIDS angle)

Kismet's alert engine watches for attack signatures and records each hit in the
`alerts` table (and shows it in the UI / eventbus). Alerts relevant to this course:

| Alert | Fires on |
|-------|----------|
| `DEAUTHFLOOD` | a flood of deauthentication/disassociation frames (the Module 07 deauth attack) |
| `BCASTDISCON` | broadcast deauth/disassoc (disconnect-everyone) |
| `APSPOOF` | a beacon/probe-resp for one of *your* SSIDs from an unexpected BSSID (evil twin — Module 10), when you configure the expected SSID/BSSID |
| `CRYPTODROP` | a network seen advertising weaker crypto than before (downgrade) |
| `PROBENOJOIN` | a client probing heavily but never associating |

Thresholds live in `/etc/kismet/kismet_alerts.conf` (e.g.
`alert=DEAUTHFLOOD,10/min,...`). Read fired alerts straight from the log:

```
$ sqlite3 Kismet-*.kismet "SELECT datetime(ts_sec,'unixepoch'), header, SUBSTR(json,1,80)
                           FROM alerts;"
2023-11-14 22:13:25|DEAUTHFLOOD|{"kismet.alert.header":"DEAUTHFLOOD", ...
```

`header` is the alert type; the `json` column names the source/dest devices
involved — in a deauth flood, the BSSID being spoofed and the victim. An alert is
a *hypothesis*, not proof: confirm by exporting and reading the frames (Technique
5). This is the defensive payoff of running Kismet continuously.

## Tools reference

| Tool (version) | Purpose | Key flags | One-line example |
|----------------|---------|-----------|------------------|
| `kismet` (2023-07-R1) | the server; takes datasources, logs, alerts | `-c <src>[:type=pcapfile]`, `--no-ncurses`, `-t <title>`, `--override <cfg>` | `kismet -c cap.pcap:type=pcapfile --no-ncurses` |
| `kismetdb_statistics` | summary of a `.kismet` log | `--in <db>` | `kismetdb_statistics --in Kismet-*.kismet` |
| `kismetdb_dump_devices` | export the device model to JSON | `--in`, `--out`, `--skip-clean` | `kismetdb_dump_devices --in d.kismet --out dev.json` |
| `kismetdb_to_pcap` | export recorded frames to pcap(ng) | `--in`, `--out`, `--device-filter`, `--data-only` | `kismetdb_to_pcap --in d.kismet --out all.pcapng` |
| `sqlite3` | direct SQL over the kismetdb | — | `sqlite3 d.kismet "SELECT devmac,type FROM devices;"` |
| `jq` | shape the dumped device JSON | `-r`, `.[]`, `select()` | `jq -r '.[].["kismet.device.base_macaddr"]' dev.json` |
| `tshark` (4.x) | read exported frames / IEs | `-r`, `-Y`, `-T fields -e`, `-x` | `tshark -r all.pcapng -Y "wlan.tag.number==221" -x` |

## Common pitfalls

- **Expecting Kismet to quit when the file ends.** A server keeps running after a
  `pcapfile` is drained, waiting for more data. Watch the log lines settle, then
  Ctrl-C for a clean shutdown — otherwise the kismetdb may not be finalised.
- **Running two Kismets / stale logs.** Each run writes a *new* `Kismet-*.kismet`.
  A glob like `Kismet-*.kismet` can match several; point the tools at the exact
  file you just made, or clean the directory first.
- **Hunting the SSID map in the wrong column.** The flat `devices.type`/`devmac`
  columns are plain text, but SSIDs, probes and crypto live in the **compressed
  `device` JSON** — use `kismetdb_dump_devices`, not a raw SELECT, for those.
- **Assuming a hidden network stays nameless.** Kismet de-cloaks only when a frame
  carries the real SSID (probe response, (re)assoc). No such frame in the capture =
  the name stays hidden; that is a capture limitation, not a Kismet failure.
- **Treating file analysis as if it hopped.** A `pcapfile` has whatever the
  original capture caught; there is no hopping and no second chance. On a **live**
  run, a short survey misses rare frames — hop longer or lock a channel/band.
- **Alert thresholds.** If a deauth flood does not raise `DEAUTHFLOOD`, the burst
  may be below the configured rate — check/lower the threshold in
  `kismet_alerts.conf`; alerts are rate-based, not per-frame.
- **UI login confusion.** First launch prompts for a web username/password
  (`~/.kismet/kismet_httpd.conf`). Headless log analysis needs none of it — you are
  reading files, not the UI.

## Detection and mitigation

Kismet is itself primarily a **detection** tool, so this section is about using it
defensively and about reducing what a hostile Kismet/`airodump` survey can learn
from you.

**Using Kismet as a WIDS (what to run and watch):**

- Run Kismet continuously on a monitor-mode sensor (ideally one adapter locked per
  band) and watch the `alerts` table / eventbus for `DEAUTHFLOOD`, `BCASTDISCON`
  (deauth/disassoc attacks that precede handshake capture or evil-twin herding) and
  `APSPOOF`. For `APSPOOF` to be useful, **configure your legitimate SSIDs/BSSIDs**
  in `kismet_alerts.conf` so a same-SSID/different-BSSID beacon (an **evil twin**,
  Module 10) trips it.
- Use the device model for **rogue-AP detection**: Kismet surfaces every BSSID
  advertising each SSID, its channel, its OUI and whether it uses a
  locally-administered MAC — all the signals that distinguish a rogue from your kit.
  Periodically diff the surveyed AP list against your known inventory.
- Watch clients leaking SSIDs via `probed_ssid_map`; a device probing your
  corporate SSID in the wild is a liability (it can be lured by an evil twin).
- Alerts are **leads, not verdicts** — always confirm by exporting the frames
  (`kismetdb_to_pcap`) and reading them. Keep the kismetdb logs: they are your
  forensic record of when an attack signature appeared and which BSSIDs/clients it
  touched.

**Reducing what passive surveillance learns from you (hardening against Kismet):**

- **Protected Management Frames (802.11w / PMF)** — mandatory under WPA3 — stop the
  forged deauth/disassoc that drives `DEAUTHFLOOD`/`BCASTDISCON` scenarios.
- **Client-side MAC randomisation and probe-request suppression** (modern iOS /
  Android / Windows) blunt device tracking and PNL leakage; prefer clients that
  randomise per-SSID and probe passively.
- **Do not rely on hidden SSIDs as security.** Cloaking only removes the SSID from
  beacons; Kismet (and any client that connects) de-cloaks it from probe/assoc
  frames. Hidden SSIDs mainly make clients *shout* the name in directed probes —
  often worse for privacy.
- Remember the legal/ethical boundary: passive surveying is still interception.
  Run Kismet only against **your own** networks and devices, or a scope you are
  explicitly authorised to assess. The lab's capture is a network you own.

## Key takeaways

- Kismet is a **passive sensor + datastore**, not a live viewer: it correlates
  frames into tracked **devices** and **networks**, logs them to a **kismetdb**,
  and raises **alerts**.
- Its architecture is **server + datasources + UI/API + logs**. A datasource can be
  a **radio** (channel-hopping, monitor mode) or a **capture file**
  (`type=pcapfile`) — the file path is what makes the whole workflow reproducible
  offline.
- **Channel hopping** makes live discovery statistical (rare frames can be missed);
  Kismet still records each network's *real* channel from its frames. A pcapfile has
  no hopping.
- Read a log with `kismetdb_statistics`, `kismetdb_dump_devices` + `jq`, direct
  `sqlite3` on the flat columns, and `kismetdb_to_pcap` to export frames for
  `tshark`. The deep per-device detail (SSIDs, probes, crypto) is in the compressed
  `device` JSON.
- Kismet **de-cloaks hidden SSIDs** (from probe/assoc frames) and exposes client
  **probed-network lists** — a tracking/privacy lesson in both directions.
- Defensively, Kismet is a **WIDS**: `DEAUTHFLOOD`/`BCASTDISCON`, `APSPOOF`
  (configure your SSIDs) and rogue-AP diffing. Treat alerts as leads and confirm
  from the frames. Harden with PMF, client MAC randomisation, and scope discipline.

## Further reading

- Kismet documentation — server, datasources, logging, alerts, and the kismetdb/
  log-tool reference — https://www.kismetwireless.net/docs/
- Kismet README and release notes (version 2023-07-R1) —
  https://www.kismetwireless.net/docs/readme/
- Kismet REST / eventbus API (what the UI and log tools consume) —
  https://www.kismetwireless.net/docs/devel/webui_rest/
- IEEE Std 802.11-2020 — §9 frame formats (beacon, probe, deauth), §12.6 (PMF) —
  https://standards.ieee.org/
- MITRE ATT&CK: T1040 (Network Sniffing), T1595 (Active Scanning / reconnaissance),
  T1557.004 (Adversary-in-the-Middle: Evil Twin) — https://attack.mitre.org/
- Wi-Fi Alliance, WPA3 / PMF overview — https://www.wi-fi.org/
