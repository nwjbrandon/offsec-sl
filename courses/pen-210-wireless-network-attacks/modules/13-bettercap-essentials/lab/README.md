# Lab: bettercap Essentials — local recon and caplet analysis

Course: PEN-210 (Wireless Network Attacks) · Module 13 · Level 200 (OSWP)

## Goal

Drive bettercap's recon workflow against a **local Docker network you own**, then read a provided
Wi-Fi recon caplet and explain exactly what it does. You finish holding three values pulled with
bettercap, plus a written explanation of a caplet:

```
FLAG 1  host inventory   -> the three live host IPs bettercap enumerates on 172.30.0.0/24
FLAG 2  device fingerprint -> the web host's MAC and the VENDOR bettercap resolves from its OUI
FLAG 3  service + token   -> the open TCP port syn.scan finds on the web host, and the token it serves
TASK    caplet analysis  -> a line-by-line explanation of lab/wifi-recon.cap (the main deliverable)
```

**Exercises 1–6 are fully local and need no wireless hardware** — bettercap runs in a container on a
private Docker bridge with three target containers you own. Every target is yours; **never** point
bettercap at a network, host or AP you do not own. Exercise 7 is OPTIONAL and hardware-dependent (your
own adapter and your own AP only). This lab stays on the **observational** side of bettercap: no ARP
spoofing, DNS spoofing, deauth or credential interception.

## Requirements

- **Docker** with the Compose plugin (`docker compose version` ≥ v2). The lab pulls:
  - `bettercap/bettercap:v2.32.0` (pinned), `python:3.12-alpine`, `alpine:3.20`.
- Ability to run containers with `NET_ADMIN`/`NET_RAW` (the default Docker daemon allows `cap_add`).
- A few hundred MB of disk for images; no wireless hardware for Exercises 1–6.
- An HTTP client (`curl` or `wget`) on the host to confirm FLAG 3.
- Files shipped beside this README:
  - `docker-compose.yml` — the isolated lab network and four containers.
  - `recon.cap` — a LOCAL host-discovery caplet you run and read (Exercise 6).
  - `wifi-recon.cap` — a PASSIVE Wi-Fi recon caplet you read and explain (Exercise 5); it is
    hardware-dependent and is **not** required to be run.

The optional live exercise additionally needs a monitor-mode-capable Wi-Fi adapter **and your own
access point and client**. An offline substitute (reading the caplet) is provided, so the lab is
complete without any radio.

## Setup

From this `lab/` directory:

```bash
mkdir -p loot                                   # event logs / output land here
docker compose up -d web alpha beta             # start the three target hosts only
docker compose ps                               # confirm web/alpha/beta are Up
```

Drop into an interactive bettercap session on the lab bridge (interface `eth0` inside the container):

```bash
docker compose run --rm bettercap -iface eth0
#   172.30.0.100 > help          # you are now in the session
#   172.30.0.100 > quit          # leave it
```

Nothing here touches a real network: the `172.30.0.0/24` bridge is private to these containers. If
bettercap shows an empty host table, confirm you bound `eth0` (`ip addr` inside the container) and
that the targets are `Up`.

## Network diagram

```
        Docker bridge  labnet   172.30.0.0/24   (gateway 172.30.0.1)
        +---------------------------------------------------------------+
        |                                                               |
        |  web (m13-web)        alpha (m13-alpha)    beta (m13-beta)     |
        |  172.30.0.10          172.30.0.20          172.30.0.30         |
        |  MAC b8:27:eb:...     MAC 02:42:..          MAC 02:42:..        |
        |  HTTP :8080 /token.txt  (idle, ARP only)   (idle, ARP only)    |
        |        ^                                                       |
        |        |  ARP probes / SYN scan                                |
        |  bettercap (m13-bettercap)  172.30.0.100                       |
        +---------------------------------------------------------------+

   bettercap sits on the SAME bridge as the targets, so net.probe/net.recon and
   syn.scan enumerate them exactly as on a real LAN -- all machines you own.
```

## Exercises

Work in order; each builds on the last. Record the exact command and its output for every success
condition. Hints point at modules and fields, never at answers.

### Exercise 1 — Launch and survey the modules

**Scenario.** Before using any feature, know the tool's state. Launch bettercap on the lab interface,
list its modules, and identify which are running by default and which you must enable.

**Success condition.** You can show the session prompt (`172.30.0.100 > `), the `help` module table,
and name at least three modules that are `not running` and the one (`events.stream`) that is running
by default.

*Hints:* `docker compose run --rm bettercap -iface eth0`, then `help`, then `help net.probe` to see a
module's parameters.

### Exercise 2 — Enumerate the hosts (FLAG 1)

**Scenario.** Map the subnet. Turn on passive and active discovery and read the host table.

**Success condition.** **FLAG 1** = the three live lab host IPs that appear in `net.show`
(`172.30.0.10`, `172.30.0.20`, `172.30.0.30`). You can also explain why `net.recon` alone is not
enough and what `net.probe` adds.

*Hints:* enable **both** `net.recon on` and `net.probe on`, wait a few seconds, then `net.show`. The
gateway and `this device` also appear — identify which rows are the targets.

### Exercise 3 — Fingerprint the odd host out (FLAG 2)

**Scenario.** One host's NIC is not a generic Docker interface. Use the host table's MAC and
vendor/OUI columns to single it out.

**Success condition.** **FLAG 2** = the MAC address of the web host and the **vendor** bettercap
resolves from its OUI. You can explain how bettercap derives the vendor and why the other two hosts
show no vendor.

*Hints:* ensure `set net.show.meta true`, then read the `Vendor` column of `net.show`. Compare the
OUI (first three MAC octets) of `172.30.0.10` against the `02:42:...` of the idle hosts.

### Exercise 4 — Find the service and pull the token (FLAG 3)

**Scenario.** Discovery is not complete until you know what a host offers. SYN-scan the web host for
listening services, then retrieve the value it serves.

**Success condition.** **FLAG 3** = the open TCP port `syn.scan` reports on `172.30.0.10` (shown in
`net.show`), **and** the token string served at `http://172.30.0.10:<port>/token.txt`.

*Hints:* `syn.scan 172.30.0.10 1 10000`, then `net.show 172.30.0.10` to see the open port attached to
the host. Fetch the token with any HTTP client, e.g. `curl -s http://172.30.0.10:8080/token.txt` from
your host, or `docker exec m13-alpha wget -qO- http://172.30.0.10:8080/token.txt`.

### Exercise 5 — Read and explain the Wi-Fi recon caplet (main deliverable)

**Scenario.** You are handed `wifi-recon.cap` and must decide whether it is safe to run on an
engagement. Read it and explain, line by line, what each command does and whether it is passive or
active.

**Success condition.** A written explanation (one line per command) covering: where events and
captured handshakes are written, how `events.stream.filter` changes the console, what
`wifi.recon.channel 1,6,11` does, what `wifi.recon on` starts, and what the `ticker` does. You can
also state (a) that the caplet is **passive** — it never deauths, associates or intercepts — and
(b) which *single* line you would need to add for it to become active/offensive, and why you would
**not** add it in this course.

*Hints:* open `wifi-recon.cap`; cross-reference each `set`/command with `help <module>` semantics
from `content.md`. Think about `wifi.recon` vs `wifi.deauth`.

### Exercise 6 — Replay the recon as a caplet

**Scenario.** Turn the manual recon from Exercises 2–4 into a one-command, repeatable run, and
confirm it produces the same inventory plus a persistent event log.

**Success condition.** `docker compose run --rm bettercap -iface eth0 -caplet /caplets/recon.cap`
reprints a `net.show` table (via the ticker) containing the three hosts, and `lab/loot/recon-events.log`
exists and contains `endpoint.new` events. You can point to the lines in `recon.cap` that produce the
host table and the log file.

*Hints:* the caplet is `recon.cap` beside this README (mounted at `/caplets/recon.cap` in the
container). Let it run ~15 seconds (two ticker cycles), then `Ctrl-C` / `quit` and inspect
`lab/loot/recon-events.log` on your host.

### Exercise 7 — (OPTIONAL, your own hardware) Passive Wi-Fi recon on your own AP

**Scenario.** On a monitor-mode adapter, run the passive `wifi-recon.cap` against **your own** access
point and client and confirm bettercap discovers your AP (and, if your client reconnects, captures a
handshake pcap for offline analysis).

**Success condition.** `wifi.show` lists **your own** AP; if a client reconnects, `wifi.client.handshake`
appears and `loot/handshakes.pcap` is written. (Cracking it is the module 07-08 workflow and is out of
scope here.)

> **Legality.** Run this **only** against equipment you own. Sniffing, deauthing or injecting against
> any network you do not own is illegal and out of scope. If you have no adapter, skip this — Exercises
> 1–6 already satisfy every required success condition.

*Hints:* `sudo bettercap -iface wlan0 -caplet wifi-recon.cap`. Edit `wifi.recon.channel` to match your
AP's channel. Do **not** add any `wifi.deauth`/`arp.spoof`/`dns.spoof` lines.

## Teardown / reset

```bash
# Stop and remove the lab containers and the private bridge network.
docker compose down

# Remove output you generated.
rm -rf loot

# If you did the OPTIONAL live step, restore your adapter to managed mode, e.g.:
#   sudo systemctl restart NetworkManager
```

The shipped `docker-compose.yml`, `recon.cap` and `wifi-recon.cap` are the lab inputs — leave them in
place. Re-running `docker compose up -d web alpha beta` rebuilds an identical network; all IPs, the
web host's MAC/vendor and the token are deterministic.
