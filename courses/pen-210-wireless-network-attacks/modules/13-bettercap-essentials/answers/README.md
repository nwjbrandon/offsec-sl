# Answers: bettercap Essentials — worked solutions

Course: PEN-210 (Wireless Network Attacks) · Module 13 · Level 200 (OSWP)

Full worked solutions for `lab/README.md`, against the shipped `lab/docker-compose.yml`,
`lab/recon.cap` and `lab/wifi-recon.cap`. Run every `docker compose` command from the `lab/`
directory. The toolchain is pinned to **bettercap 2.32.0** (`bettercap/bettercap:v2.32.0`); the IPs,
the web host's MAC/vendor and the token are deterministic, so your values match exactly.

### Flag summary

| Flag | Value | Where it comes from |
|------|-------|---------------------|
| FLAG 1 | hosts `172.30.0.10`, `172.30.0.20`, `172.30.0.30` | `net.show` after `net.recon on` + `net.probe on` |
| FLAG 2 | MAC `b8:27:eb:a1:b2:c3` → vendor **Raspberry Pi Foundation** | OUI `b8:27:eb` resolved by bettercap's bundled OUI DB |
| FLAG 3 | open port **8080/tcp**; token **`OSWP-RECON-7F3A9C`** | `syn.scan` + `net.show`; token at `http://172.30.0.10:8080/token.txt` |
| TASK | line-by-line explanation of `wifi-recon.cap` | Exercise 5 below |

Setup used for all exercises:

```bash
mkdir -p loot
docker compose up -d web alpha beta
```

---

## Exercise 1 — Launch and survey the modules

```bash
$ docker compose run --rm bettercap -iface eth0
172.30.0.100 > help
  Module          State
  events.stream > running
  net.recon     > not running
  net.probe     > not running
  syn.scan      > not running
  ticker        > not running
  api.rest      > not running
  wifi          > not running
  ...
172.30.0.100 > help net.probe
  net.probe.throttle, net.probe.nbns, net.probe.mdns, net.probe.upnp, ...
```

The prompt `172.30.0.100 > ` confirms bettercap bound to the lab bridge (interface `eth0`, IP
`172.30.0.100`). **`events.stream` is the module running by default**; `net.recon`, `net.probe`,
`syn.scan`, `ticker` (and the rest) are `not running` until you enable them. `help <module>` lists a
module's parameters. Success condition met.

---

## Exercise 2 — Enumerate the hosts (FLAG 1)

```bash
172.30.0.100 > net.recon on
172.30.0.100 > net.probe on
172.30.0.100 > net.show
```

```
┌────────────────┬───────────────────┬──────┬──────────────────────────┬─────────┐
│ IP             │ MAC               │ Name │ Vendor                    │ ...     │
├────────────────┼───────────────────┼──────┼──────────────────────────┼─────────┤
│ 172.30.0.1     │ 02:42:..:..:..:01 │      │                           │ gateway │
│ 172.30.0.10    │ b8:27:eb:a1:b2:c3 │      │ Raspberry Pi Foundation   │         │
│ 172.30.0.20    │ 02:42:ac:1e:00:14 │      │                           │         │
│ 172.30.0.30    │ 02:42:ac:1e:00:1e │      │                           │         │
│ 172.30.0.100   │ 02:42:ac:1e:00:64 │      │                           │ this    │
└────────────────┴───────────────────┴──────┴──────────────────────────┴─────────┘
```

**FLAG 1 = the three live hosts `172.30.0.10`, `172.30.0.20`, `172.30.0.30`.** (`172.30.0.1` is the
bridge gateway; `172.30.0.100` is bettercap itself.)

Why both modules: `net.recon` is **passive** — it only reports hosts the kernel already knows about
(its ARP cache / sniffed traffic), so idle containers nobody has talked to stay invisible. `net.probe`
is **active** — it sends ARP who-has (and mDNS/NBNS name probes) to every address in `172.30.0.0/24`,
forcing each host to reply, which populates the table `net.recon` then shows. With only `net.recon`
you would typically see just the gateway. Success condition met.

---

## Exercise 3 — Fingerprint the odd host out (FLAG 2)

```bash
172.30.0.100 > set net.show.meta true
172.30.0.100 > net.show
```

Look at the `Vendor` column:

- `172.30.0.10` → MAC `b8:27:eb:a1:b2:c3`. The OUI (first three octets) `b8:27:eb` is registered to
  **Raspberry Pi Foundation**, which bettercap resolves from its bundled IEEE OUI database.
- `172.30.0.20` / `.30` → MACs `02:42:...`. The second-least-significant bit of the first octet
  (`02`) is the **locally-administered** bit, so these are not real vendor-assigned addresses (Docker
  generates them); there is no OUI to look up, hence a blank vendor.

**FLAG 2 = MAC `b8:27:eb:a1:b2:c3`, vendor Raspberry Pi Foundation.** The vendor is a value you
extracted purely from bettercap's MAC-to-OUI lookup — exactly how you would flag an unexpected device
(a Pi, a camera, a rogue AP) on a real LAN. Success condition met.

---

## Exercise 4 — Find the service and pull the token (FLAG 3)

```bash
172.30.0.100 > syn.scan 172.30.0.10 1 10000
[sys.log] [inf] syn.scan starting SYN scan of 172.30.0.10 ...
[sys.log] [inf] syn.scan found open port 8080 for 172.30.0.10
172.30.0.100 > net.show 172.30.0.10
```

```
│ 172.30.0.10  │ b8:27:eb:a1:b2:c3 │ Raspberry Pi Foundation │ :8080 │
```

The open port is attached to the host row. Retrieve the served value with an ordinary HTTP client —
bettercap's job was discovery (host + open port), not fetching bodies:

```bash
# from the Docker host:
$ curl -s http://172.30.0.10:8080/token.txt
OSWP-RECON-7F3A9C

# or from inside the lab network, no host curl needed:
$ docker exec m13-alpha wget -qO- http://172.30.0.10:8080/token.txt
OSWP-RECON-7F3A9C
```

**FLAG 3 = open port `8080/tcp`; token `OSWP-RECON-7F3A9C`.** Success condition met.

**Dead end worth knowing:** scanning a wide range (`1 10000`) is fine on this tiny lab, but on a real
/24 you would scan targeted port lists — a full-range SYN scan of many hosts is slow and extremely
loud (see Detection and mitigation in `content.md`).

---

## Exercise 5 — Read and explain the Wi-Fi recon caplet (main deliverable)

Reading `lab/wifi-recon.cap` line by line (comments omitted):

| Line | What it does | Passive/active |
|------|--------------|----------------|
| `set events.stream.output /root/loot/wifi-events.log` | Tees every event to a log file for your report. | passive |
| `set wifi.handshakes.file /root/loot/handshakes.pcap` | Any observed WPA/WPA2 4-way handshake is written to this pcap for **offline** cracking (modules 07-08). | passive (capture only) |
| `set wifi.handshakes.aggregate true` | Append all captured handshakes into the one growing pcap rather than one file per AP. | passive |
| `set events.stream.filter wifi.ap.new,wifi.ap.lost,wifi.client.new,wifi.client.handshake` | Only these event types PRINT to the console (all are still logged); cuts noise. | passive |
| `set wifi.recon.channel 1,6,11` | Hop only across 2.4 GHz channels 1/6/11 instead of sweeping every channel — faster dwell on the channels your AP uses. | passive |
| `wifi.recon on` | Start 802.11 discovery: put the adapter in monitor mode and **listen** for beacons, probe requests/responses and handshakes. Transmits nothing. | passive |
| `set wifi.show.sort rssi desc` | Sort the `wifi.show` table by signal strength, strongest first. | passive |
| `set ticker.period 10` / `set ticker.commands "clear; wifi.show"` / `ticker on` | Every 10 s, clear the screen and reprint the discovered APs/clients. | passive |

**Is it safe to run on an engagement?** The caplet is entirely **passive observation**: it listens,
logs and captures handshakes, but it never transmits deauth/disassoc frames, never associates, and
never intercepts or alters traffic. The one thing to respect is **scope** — passive sniffing of
802.11 can still be regulated, so run it only against networks you are authorised to assess (in this
course, only your own AP/clients).

**The single line that would make it active/offensive:** adding a deauthentication command, e.g.

```
wifi.deauth <BSSID-or-client-MAC>
```

`wifi.deauth` **transmits** forged deauthentication frames to knock a client off the AP so it
re-handshakes (speeding handshake capture). That is a denial of service and, against anything you do
not own, illegal — so **we do not add it in this course**. (Other active lines you would likewise
avoid: `arp.spoof`, `dns.spoof`, enabling an `http(s).proxy` sniffer.) Success condition met.

---

## Exercise 6 — Replay the recon as a caplet

```bash
$ docker compose run --rm bettercap -iface eth0 -caplet /caplets/recon.cap
[sys.log] [inf] net.recon started
[sys.log] [inf] net.probe started
# ... every 5s the ticker clears the screen and reprints:
┌────────────────┬───────────────────┬──────────────────────────┬───────┐
│ 172.30.0.10    │ b8:27:eb:a1:b2:c3 │ Raspberry Pi Foundation   │       │
│ 172.30.0.20    │ 02:42:ac:1e:00:14 │                           │       │
│ 172.30.0.30    │ 02:42:ac:1e:00:1e │                           │       │
└────────────────┴───────────────────┴──────────────────────────┴───────┘
```

Let it run ~15 s (two ticker cycles), then `Ctrl-C` / `quit`. Confirm the log on your host:

```bash
$ cat loot/recon-events.log
... endpoint.new   172.30.0.10  detected as b8:27:eb:a1:b2:c3 (Raspberry Pi Foundation)
... endpoint.new   172.30.0.20  detected as 02:42:ac:1e:00:14
... endpoint.new   172.30.0.30  detected as 02:42:ac:1e:00:1e
```

Which lines of `recon.cap` do what:

- `net.recon on` + `net.probe on` → populate/maintain the host table (same as Exercise 2).
- `set net.probe.nbns true` / `set net.probe.mdns true` → add NetBIOS/mDNS name probes.
- `set net.show.meta true` → show the vendor/meta columns.
- `set events.stream.output /root/loot/recon-events.log` → the persistent log file (FLAG-6 evidence).
- `set events.stream.filter endpoint.new,endpoint.lost` → keep the console to host arrivals/departures.
- `set ticker.period 5` + `set ticker.commands "clear; net.show"` + `ticker on` → reprint the table
  every 5 seconds.

The caplet reproduces the manual recon of Exercises 2–4 in one command, and `loot/recon-events.log`
contains the `endpoint.new` events. Success condition met.

---

## Exercise 7 — (OPTIONAL, your own hardware) Passive Wi-Fi recon on your own AP

Example run against **your own** adapter/AP (illustrative):

```bash
$ sudo bettercap -iface wlan0 -caplet wifi-recon.cap
wlan0 > [wifi.ap.new] wifi access point MyHomeAP (-52 dBm) detected as aa:bb:cc:dd:ee:ff (Vendor)
wlan0 > wifi.show
  # your AP appears, sorted by signal; if a client reconnects:
wlan0 > [wifi.client.handshake] captured MyHomeAP 4-way handshake to loot/handshakes.pcap
```

**Success condition met** when `wifi.show` lists **your own** AP (and, if a client reconnects,
`wifi.client.handshake` fires and `loot/handshakes.pcap` is written). Cracking that pcap is the
aircrack-ng/hashcat workflow from modules 07-08 and is out of scope here.

**Legality reminder:** every command above targets equipment you own, and the caplet is passive. Do
not add `wifi.deauth`/`arp.spoof`/`dns.spoof`. If you have no monitor-mode adapter, this exercise is
optional; Exercises 1–6 already satisfied every required flag and the caplet-analysis deliverable.

---

## Self-check quiz

1. In bettercap, what is the relationship between a **module**, the **event stream** and a **caplet**?
2. You launch `bettercap -iface eth0` and nothing happens — it just sits at a prompt. Why, and what
   two ways let you run a fixed workflow without typing commands interactively?
3. `net.recon on` shows only the gateway. What single additional module do you enable to discover the
   idle hosts, and why is it needed?
4. How does bettercap turn a MAC address into a vendor name, and why do the `02:42:...` hosts show no
   vendor while `b8:27:eb:...` resolves to Raspberry Pi Foundation?
5. Which module finds open TCP ports, and where do its results show up?
6. What is the bettercap web UI, really, and what is the default security posture of the module
   behind it?
7. Name two **passive/observational** bettercap modules and two **active/offensive** ones, and say
   which group this module's lab stays in.
8. In `wifi-recon.cap`, what does `wifi.recon on` actually do, and does it transmit anything? What one
   line would turn the caplet into an active attack?
9. bettercap captured a WPA2 handshake to `handshakes.pcap`. Does that mean it recovered the Wi-Fi
   password? What tool/module chain does the rest?
10. Give one network-level control that detects bettercap's `net.probe`/`syn.scan` recon, and one that
    defeats its `arp.spoof` MITM.

### Answers

1. A **module** is a feature you turn on/off (`net.recon`, `wifi.recon`, `syn.scan`...). Whatever a
   running module observes is published as a typed **event** on the shared **event stream**
   (`endpoint.new`, `wifi.client.handshake`...). A **caplet** is a text file of session commands
   (module toggles, `set`s, helpers) you can replay with `-caplet` — automation over the same session.
2. bettercap is an **interactive session (REPL)**; with no caplet/`-eval` it waits for you to type
   commands. To run a fixed workflow non-interactively: pass a **caplet** (`-caplet file.cap`) or an
   inline **`-eval "cmd; cmd; ..."`** string.
3. `net.probe`. `net.recon` is passive and only reports hosts already in the kernel's ARP cache;
   `net.probe` actively sends ARP who-has (and mDNS/NBNS probes) to every address in the subnet so
   idle hosts reply and become visible.
4. bettercap looks up the MAC's **OUI** (first three octets) in its bundled IEEE OUI/vendor database.
   `b8:27:eb` is registered to Raspberry Pi Foundation, so it resolves. `02:42:...` has the
   **locally-administered** bit set (Docker-generated), is not a registered OUI, and so has no vendor.
5. `syn.scan` (a TCP SYN port scan of an IP or range); the open ports it finds are attached to the
   host and appear in the `net.show` row for that host (e.g. `:8080`).
6. The web UI is the **`api.rest` module** (a REST + websocket API) plus a static front-end, launched
   via the `http-ui`/`https-ui` caplet — a thin client over the same session. By default it binds to
   **localhost with a username/password**, because the API is full remote control of the tool; it
   must not be exposed on an untrusted network.
7. Passive: `net.recon`, `net.probe`, `syn.scan`, `wifi.recon`, `events.stream` (any two). Active:
   `arp.spoof`, `dns.spoof`, `wifi.deauth`, `wifi.assoc`, `http(s).proxy` sniffers (any two). This
   module's lab stays entirely in the **passive/observational** group.
8. `wifi.recon on` puts the adapter into monitor mode and **listens** for 802.11 beacons, probe
   frames and handshakes (channel-hopping over the configured channels) — it **transmits nothing**.
   Adding `wifi.deauth <target>` (which transmits forged deauth frames) would make it active/offensive
   — a denial of service we never run against anything we don't own.
9. No. bettercap only **captured** the handshake to a pcap. Recovering the passphrase is the
   **offline** crack with **aircrack-ng** or **hashcat** (mode 22000) against that pcap — the modules
   07-08 workflow.
10. **Detect recon:** a WIDS/NIDS, `arpwatch`, or host firewalls flag the ARP-who-has burst from
    `net.probe` and the SYN sweep from `syn.scan` (baseline + alert on bursts). **Defeat MITM:**
    **Dynamic ARP Inspection + DHCP snooping** (or static ARP entries) drop the forged ARP replies
    `arp.spoof` relies on; end-to-end encryption (HTTPS/HSTS, DNSSEC) makes any interception useless.
