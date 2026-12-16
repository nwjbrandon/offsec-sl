# bettercap Essentials

Course: PEN-210 (Wireless Network Attacks) · Module 13 · Level 200 (OSWP)

> bettercap is a single Go binary that replaces a drawer full of recon and MITM tools behind one
> **interactive session**. Everything it does is a **module** you turn on or off (`net.recon`,
> `wifi.recon`, `syn.scan`, `events.stream`, ...); everything a module observes becomes an **event**
> on a shared stream; and any sequence of session commands can be frozen into a **caplet** (`.cap`)
> and replayed. This module teaches that architecture and the recon half of the toolkit. The
> hands-on lab runs bettercap against a **local Docker network you own** so the host-discovery
> exercises are fully reproducible **without any wireless hardware**; the Wi-Fi module is covered
> and demonstrated as read-and-explain, because it needs a monitor-mode adapter and your own AP.
> We deliberately do **not** build a turnkey credential-interception MITM caplet — the goal here is
> to understand the tool and to recognise and defend against it.

## Learning objectives

By the end of this module you can:

1. Describe bettercap's architecture — the interactive **session**, **modules**, the **event
   stream**, **caplets**, and the REST API / web UI — and explain how they fit together.
2. Install and launch a **pinned** bettercap (2.32.0) on an interface, read the prompt/`help`
   output, and turn modules on and off from the session.
3. Enumerate live hosts on a network **you own** with `net.probe` + `net.recon`, read the `net.show`
   table (IP, MAC, vendor/OUI, name), and extract a specific value (a host's vendor, an open port).
4. Use the **event stream** (`events.stream`, filters, `events.show`) and the **ticker** to observe
   and log what the recon modules discover.
5. Read a **caplet** and explain, line by line, what each command does — including a passive
   `wifi.recon` caplet — and run a provided local recon caplet non-interactively.
6. State which bettercap capabilities are passive/observational versus active/offensive, why the
   Wi-Fi and MITM features must only ever run against your own equipment, and how to **detect and
   mitigate** bettercap recon and MITM on a network you defend.

## Background

### One binary, one session

Older wireless/LAN assessments stitched together `arp-scan`, `nmap`, `ettercap`, `airodump-ng`,
`tcpdump` and a pile of shell glue. bettercap collapses most of that into a single statically-linked
Go binary that you drive from an **interactive session** (a REPL with a prompt). You pick the
network interface at launch and then type commands:

```
sudo bettercap -iface eth0
172.30.0.100 > help
172.30.0.100 > net.probe on
172.30.0.100 > net.show
```

The prompt shows the IP of the interface bettercap is bound to. `help` lists every module and its
on/off state; `help <module>` (e.g. `help net.recon`) lists that module's parameters.

### The four moving parts

```
        +-----------------------------------------------------------+
        |                    bettercap session (REPL)               |
        |                                                           |
        |   modules  --------------->  parameters (set/get)         |
        |   net.recon  net.probe                                    |
        |   syn.scan   wifi.recon      caplets (.cap)               |
        |   events.stream  ticker      = saved command sequences    |
        |   api.rest (web UI)          run with -caplet / "name"     |
        |        |                                                   |
        |        v                                                  |
        |   ========== shared EVENT STREAM ==========               |
        |   endpoint.new  endpoint.lost  wifi.ap.new                |
        |   wifi.client.handshake  mod.started  ...                 |
        +-----------------------------------------------------------+
```

- **Session** — the interactive shell. Commands either control a module (`net.recon on`), read/write
  a parameter (`set net.probe.throttle 10`, `get net.probe.throttle`), or run a helper
  (`net.show`, `clear`, `quit`).
- **Modules** — self-contained features you enable individually. A module is *off* until you turn it
  *on*; several can run at once. Examples used in this module: `net.recon` (watch the ARP
  table/hosts), `net.probe` (actively probe the subnet), `syn.scan` (TCP SYN port scan),
  `events.stream` (print/log events), `ticker` (run commands on a timer), `wifi.recon` (802.11
  discovery), `api.rest` (REST API that backs the web UI).
- **Event stream** — every module reports what it sees as a typed **event** (`endpoint.new`,
  `wifi.ap.new`, `wifi.client.handshake`, `mod.started`...). `events.stream` prints them live;
  `events.show` replays recent ones; `events.stream.filter` limits which types print;
  `events.stream.output` tees them to a file.
- **Caplets** — a caplet is just a text file of session commands with a `.cap` extension. Running one
  is identical to typing those lines. Caplets are how you make bettercap repeatable and scriptable;
  `caplets.show`/`caplets.paths` list the built-in ones and the search path.

### The web UI is a module, not a separate program

bettercap ships a browser UI, but it is simply the `api.rest` module (a REST + websocket API) plus a
static web front-end, usually launched via the bundled `http-ui`/`https-ui` caplet. The UI is a thin
client over the same session you can drive from the prompt — anything the UI does is a session
command underneath. Because the API exposes full control of the tool, it is bound to localhost with
a username/password by default; never expose it on an untrusted network.

```
  browser  <--HTTPS/WSS-->  api.rest module  <-->  same session/modules/events
```

### Passive vs active — and where the line is

bettercap spans a wide range, and knowing which side of the line a command sits on is a
professional and legal necessity:

| Observational (used in this module)            | Active / offensive (named, **not** demonstrated here)        |
|------------------------------------------------|---------------------------------------------------------------|
| `net.recon` (read hosts), `net.show`           | `arp.spoof` (ARP cache poisoning / MITM)                      |
| `net.probe` (ARP/name probes)                  | `dns.spoof` (forge DNS answers)                               |
| `syn.scan` (port discovery)                    | `wifi.deauth`, `wifi.assoc` (disruptive 802.11 frames)       |
| `wifi.recon` (listen for beacons/handshakes)   | `net.sniff` + parsers / `http(s).proxy` (credential capture) |
| `events.stream`, `ticker`                      | `set.gateway`/`ip.forward` manipulation for interception     |

This module deliberately stays in the left column. The right column exists so you can **recognise
and defend** against it; this course never points it at anything you do not own, and we do not ship
a ready-to-run MITM/credential-stealing caplet.

### Why the Wi-Fi part is hardware-dependent

`net.recon`/`net.probe` work over any ordinary interface — including a Docker bridge — because they
speak ARP and IP, so they are fully reproducible in the lab. `wifi.recon` needs a **monitor-mode
capable adapter** and talks raw 802.11, which cannot be emulated in Docker. So the Wi-Fi module is
taught and demonstrated by reading a caplet (`lab/wifi-recon.cap`); running it is an optional step on
**your own adapter and your own AP** only.

## Technique walkthroughs

The LOCAL walkthroughs use the lab's Docker network (`lab/docker-compose.yml`): three target hosts
(`172.30.0.10`, `.20`, `.30`) on an isolated `172.30.0.0/24` bridge, and bettercap attached to the
same bridge at `172.30.0.100`. Pinned tool: **bettercap 2.32.0** (`bettercap/bettercap:v2.32.0`).
Every host is one you own; no real or third-party network is involved.

### 1. Launch a session and inspect modules

**What:** start bettercap on the lab interface and read the module list.
**Why it works:** `-iface` binds the session to an interface; `help` enumerates modules and state.

```bash
mkdir -p lab/loot
docker compose -f lab/docker-compose.yml up -d web alpha beta
docker compose -f lab/docker-compose.yml run --rm bettercap -iface eth0
```

```
172.30.0.100 > help
  net.recon   > not running
  net.probe   > not running
  syn.scan    > not running
  events.stream > running
  ...
172.30.0.100 > help net.probe        # list this module's parameters
```

Expected: a prompt showing `172.30.0.100`, and a module table where most modules read
`not running`. `events.stream` runs by default.

### 2. Enumerate hosts with net.probe + net.recon (offline, no radio)

**What:** discover every live host on the subnet and read the host table.
**Why it works:** `net.recon` passively maintains a table from the ARP cache and sniffed traffic;
`net.probe` actively sends ARP who-has (plus mDNS/NBNS name probes) to every address in the subnet,
so even idle hosts answer and populate the table.

```
172.30.0.100 > net.recon on
172.30.0.100 > net.probe on
172.30.0.100 > net.show
```

Expected (abridged) — the three lab hosts, plus the gateway and bettercap itself:

```
 IP             MAC                 Name   Vendor                      ...
 172.30.0.1     02:42:..:..:..:01          (gateway)
 172.30.0.10    b8:27:eb:a1:b2:c3          Raspberry Pi Foundation
 172.30.0.20    02:42:ac:1e:00:14
 172.30.0.30    02:42:ac:1e:00:1e
 172.30.0.100   02:42:ac:1e:00:64          (this device)
```

The host at `.10` stands out: its MAC OUI `b8:27:eb` resolves (via bettercap's bundled OUI database)
to **Raspberry Pi Foundation**, while the idle hosts use locally-administered `02:42:...` docker MACs
with no vendor. Reading a device's vendor from its MAC is a core recon skill — it is a value you
extract purely from bettercap's output.

### 3. Find open services with syn.scan (offline, no radio)

**What:** TCP SYN-scan the interesting host to find listening services.
**Why it works:** `syn.scan` sends SYN probes and records which ports answer SYN/ACK; results are
attached to the host and shown in `net.show`.

```
172.30.0.100 > syn.scan 172.30.0.10 1 10000
172.30.0.100 > net.show 172.30.0.10
```

Expected: the scan reports `172.30.0.10` with an open port, and `net.show` lists it:

```
 172.30.0.10   b8:27:eb:a1:b2:c3   Raspberry Pi Foundation   :8080
```

Port `8080/tcp` is open — the lab web host. In a real assessment you would then interact with that
service. Here it serves a token at `/token.txt`; confirm with an ordinary HTTP client (from the
Docker host, or `docker exec m13-alpha wget -qO- http://172.30.0.10:8080/token.txt`):

```bash
curl -s http://172.30.0.10:8080/token.txt      # -> OSWP-RECON-7F3A9C
```

bettercap itself focuses on discovery (host + open port); fetching the body is a one-liner with any
HTTP client.

### 4. Watch and log the event stream

**What:** see each discovery as an event, filter the noise, and tee everything to a file.
**Why it works:** every module publishes typed events; `events.stream` renders them, its filter
selects types, and `events.stream.output` writes a copy to disk for your report.

```
172.30.0.100 > set events.stream.output /root/loot/events.log
172.30.0.100 > set events.stream.filter endpoint.new,endpoint.lost
172.30.0.100 > events.clear
172.30.0.100 > net.probe on
...
172.30.0.100 > events.show 20          # replay the last 20 events
```

Expected: `endpoint.new` lines appear as each host is discovered, and `/root/loot/events.log`
(visible on your host at `lab/loot/events.log`) accumulates them. Filtering to `endpoint.new`/
`endpoint.lost` hides the chatter from other modules.

### 5. Run and read a caplet

**What:** replay a saved recon workflow non-interactively, then read it to understand each line.
**Why it works:** a caplet is literally the commands from steps 2 and 4, saved to a file; `-caplet`
runs them in order.

```bash
docker compose -f lab/docker-compose.yml run --rm bettercap \
    -iface eth0 -caplet /caplets/recon.cap
```

`lab/recon.cap` enables `net.recon`/`net.probe`, sets name-probing and the OUI/meta columns, filters
and logs events, and uses the **ticker** to reprint `net.show` every 5 seconds. Read it top to bottom
and you can predict exactly what the console will do — that is the whole point of caplets: repeatable,
reviewable automation.

### 6. (Hardware-dependent, your own gear) Passive Wi-Fi recon

**What:** read, and optionally run on **your own** adapter/AP, the passive Wi-Fi recon caplet.
**Why it works:** `wifi.recon` puts the adapter into monitor mode and listens for 802.11 management
frames; it logs APs/clients and can save a 4-way handshake to a pcap for the **offline** crack you
learned in modules 07-08. It transmits nothing in this caplet — no deauth, no association flood.

> **Hardware and legality.** `wifi.recon` needs a monitor-mode-capable adapter and must target
> **only your own AP and your own clients**. Sniffing, deauthing or injecting against any network you
> do not own is illegal in most jurisdictions and is out of scope. If you have no adapter, you can
> still meet this module's success condition by reading `lab/wifi-recon.cap` and explaining each line.

```bash
# Example only -- run against YOUR OWN adapter and AP.
sudo bettercap -iface wlan0 -caplet lab/wifi-recon.cap
> wifi.show            # APs/clients discovered, sorted by signal
```

Read the caplet (reproduced and dissected in `answers/`): it sets an event log and a handshakes pcap,
filters events to `wifi.ap.new`/`wifi.client.handshake` and friends, restricts channel hopping to
`1,6,11`, starts `wifi.recon`, and tickers `wifi.show`. Any captured handshake goes to the pcap for
offline cracking — bettercap does the *capture*; aircrack-ng/hashcat do the *crack*.

## Tools reference

| Command / module | Purpose | Key params / args | One-line example |
|------------------|---------|-------------------|------------------|
| `bettercap -iface <if>` | launch session bound to an interface | `-caplet <file>`, `-eval "<cmds>"` | `sudo bettercap -iface eth0` |
| `help` / `help <mod>` | list modules & state / a module's params | — | `help net.probe` |
| `set` / `get` | write / read a parameter | `set <name> <val>` | `set net.probe.throttle 10` |
| `net.recon` | passively maintain the host table | (on/off) | `net.recon on` |
| `net.probe` | actively probe the subnet (ARP/mDNS/NBNS) | `net.probe.throttle`, `.mdns`, `.nbns` | `net.probe on` |
| `net.show` | print discovered hosts (IP/MAC/vendor/ports) | `net.show.meta`, `[IP]` | `net.show 172.30.0.10` |
| `syn.scan` | TCP SYN port scan a host/range | `IP [START] [END]` | `syn.scan 172.30.0.10 1 10000` |
| `events.stream` | print events (runs by default) | `events.stream.filter`, `.output` | `set events.stream.filter endpoint.new` |
| `events.show` / `events.clear` | replay / clear the event buffer | `events.show [N]` | `events.show 20` |
| `ticker` | run commands on a timer | `ticker.period`, `ticker.commands` | `set ticker.commands "clear; net.show"` |
| `wifi.recon` | 802.11 discovery (own HW, monitor mode) | `wifi.recon.channel`, `wifi.handshakes.file` | `wifi.recon on` |
| `wifi.show` | print discovered APs/clients | `wifi.show.sort` | `wifi.show` |
| `api.rest` + `https-ui` caplet | REST API / web UI over the session | `api.rest.username/password/address` | `https-ui` |
| `caplets.show` | list available caplets & search path | — | `caplets.show` |

## Common pitfalls

- **Forgetting bettercap is interactive.** `bettercap -iface eth0` drops you at a prompt and waits.
  For non-interactive runs use `-caplet file.cap` or `-eval "net.probe on; sleep 5; net.show; q"`.
- **Expecting net.recon to find hosts by itself.** `net.recon` only *reads* what the kernel already
  knows; idle hosts that nobody has talked to stay invisible until `net.probe` actively ARP-probes
  them. Turn **both** on.
- **No privileges / wrong caps.** Raw ARP and SYN scanning need `CAP_NET_RAW`/`CAP_NET_ADMIN` (hence
  `sudo`, or the `cap_add` in the lab compose). Without them, modules fail to start or see nothing.
- **Wrong interface.** Inside the lab container the bridge interface is `eth0`, not `wlan0`/`en0`.
  Binding the wrong interface gives an empty host table. Check with `ip addr` in the container.
- **Treating the web UI as privileged-safe.** `api.rest` is full remote control of the tool; it is
  localhost + credentials by default for good reason. Don't bind it to `0.0.0.0` on a real network.
- **Confusing capture with cracking (Wi-Fi).** `wifi.recon` *captures* a handshake to a pcap; it does
  not recover the passphrase. The offline crack is aircrack-ng/hashcat (modules 07-08).
- **Running active modules out of scope.** `arp.spoof`, `dns.spoof`, `wifi.deauth` and sniffing
  proxies are disruptive and, against anything you don't own, illegal. This module stays on the
  observational side for exactly that reason.

## Detection and mitigation

bettercap is loud when you know its signatures. Defending a network you own means detecting both its
**recon** and, more importantly, its **MITM** phases, and removing the conditions they rely on.

- **Detect the recon.** `net.probe` sprays ARP who-has at *every* address in the subnet in a short
  window — an easy signature for a WIDS/NIDS or even `arpwatch`: a single MAC ARPing the whole range,
  often with mDNS/NBNS name probes alongside. `syn.scan` is a classic SYN sweep (many half-open
  connects from one source) that IDS rules and host firewalls flag readily. Baseline normal ARP/scan
  rates and alert on bursts. Maps to **T1595** (Active Scanning) and **T1046** (Network Service
  Discovery); passive Wi-Fi listening maps to **T1040** (Network Sniffing).
- **Detect and stop the MITM.** bettercap's `arp.spoof` is **ARP cache poisoning** (**T1557.002**).
  Defences: **Dynamic ARP Inspection (DAI)** with **DHCP snooping** on managed switches drops forged
  ARP replies; **static ARP entries** for critical hosts; endpoint tools / `arpwatch` that alarm when
  a gateway's MAC suddenly changes. Encrypt end-to-end so interception yields nothing useful —
  **HTTPS everywhere + HSTS (preload)** defeats `http.proxy`/SSL-strip downgrades, and **DNSSEC /
  DoH/DoT** limits `dns.spoof`.
- **Switch/segmentation hygiene.** Port security (limit MACs per port), 802.1X network access
  control, and client isolation reduce the blast radius of a host that starts spoofing. VLAN
  segmentation keeps a compromised segment from reaching sensitive hosts.
- **Wi-Fi side.** `wifi.recon` is passive and hard to detect, but its *active* cousins are not:
  `wifi.deauth` produces a **deauthentication storm** a WIDS/WIPS (e.g. Kismet, next module) alarms
  on. Enable **802.11w / Management Frame Protection (PMF)** so deauth/disassoc frames can't be
  forged (mandatory in WPA3), use **WPA2/3-Enterprise (802.1X)** to remove a shared PSK, and ensure
  any captured handshake is useless by enforcing a long, high-entropy passphrase.
- **Protect the tool's own surface.** If you run bettercap defensively, keep `api.rest` on localhost
  with strong credentials; never expose the web UI to an untrusted network.

## Key takeaways

- bettercap is one binary driven from an interactive **session**; its features are **modules** you
  turn on/off, everything they see flows onto a shared **event stream**, and any command sequence can
  be saved as a **caplet** (`.cap`). The web UI is just the `api.rest` module.
- Host discovery is `net.recon` (passive, reads the table) **plus** `net.probe` (active ARP/name
  probes); `net.show` renders IP/MAC/**vendor (OUI)**/name, and `syn.scan` adds open ports — all
  reproducible on a local network you own, with no radio.
- The event stream + `ticker` turn bettercap into a continuous monitor; filters and
  `events.stream.output` keep it readable and produce evidence for a report.
- Caplets make bettercap repeatable and reviewable — reading one tells you exactly what it will do,
  which is also how you audit a caplet before trusting it.
- `wifi.recon` (passive 802.11 discovery + handshake *capture* for offline cracking) needs a
  monitor-mode adapter and runs **only** against your own AP/clients; the offensive modules
  (`arp.spoof`, `dns.spoof`, `wifi.deauth`, sniffing proxies) are named so you can **detect and
  mitigate** them, not so you aim them at others.

## Further reading

- bettercap official documentation (modules, caplets, REST API): https://www.bettercap.org/
- bettercap source and release notes (pin 2.32.0): https://github.com/bettercap/bettercap
- bettercap caplets repository (study the stock `.cap` files): https://github.com/bettercap/caplets
- IEEE Std 802.11-2020 — management frames and RSNA key management (why handshakes are capturable).
- IEEE Std 802.11w-2009 — Management Frame Protection (PMF), the control against forged deauths.
- Cisco, Dynamic ARP Inspection and DHCP Snooping configuration guides (ARP-spoofing mitigation).
- IETF RFC 6797 (HTTP Strict Transport Security) — mitigates SSL-strip style MITM.
- MITRE ATT&CK: T1595 (Active Scanning), T1046 (Network Service Discovery), T1040 (Network Sniffing),
  T1557.002 (Adversary-in-the-Middle: ARP Cache Poisoning).
