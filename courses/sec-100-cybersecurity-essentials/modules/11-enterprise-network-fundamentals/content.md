# Enterprise Network Fundamentals

Course: SEC-100 (Cybersecurity Essentials) · Module 11 · Level 100 (OSCC-SEC)

**Official description:** *Learn to identify potential vulnerabilities and the ways that breaches can
occur.*

Module 10 taught the raw plumbing — IP, TCP/UDP, DNS, ports, the OSI layers, how a packet gets from one
host to another. This module zooms out to the scale a real organisation runs at: hundreds or thousands
of hosts, split into zones, glued together by switches and routers, watched over by central services
like Active Directory and DNS, and reached from the outside by VPNs and public web servers. The
question that drives everything here is the one in the official description: *where do breaches come
from, and how does an attacker move once they are inside?* The answer, again and again, is **network
architecture** — how the network is carved up, what is allowed to talk to what, and how much of the
traffic anyone is actually watching.

This is still a level-100 module. We define every term and stay vendor-neutral (the ideas apply whether
the shop runs Cisco, Juniper, Aruba, Palo Alto, or open-source gear). Firewalls get their own module
(12) and the cloud gets module 13, so here we cover the *shape* of the enterprise network and the
security consequences of that shape.

---

## Learning objectives

By the end of this module you will be able to:

1. **Describe how a corporate network is structured** — VLANs, segmentation, the core/distribution/
   access switching model, and inter-VLAN routing — and explain why a flat network is dangerous.
2. **Explain the perimeter model**: the DMZ, internal server and data tiers, user and management zones,
   and the difference between **north-south** and **east-west** traffic.
3. **Identify the core enterprise services** — DNS, DHCP, directory services / Active Directory, email,
   and proxies — and state, at a high level, what each does and why it is a security-critical asset.
4. **Summarise enterprise remote access**: site-to-site and client VPNs, VDI, and the idea behind
   **zero-trust** and the "de-perimeterised" network.
5. **Describe how traffic is monitored** — SPAN/TAP, NetFlow, and SIEM feeds — and why visibility is a
   precondition for defence.
6. **Reason about segmentation as a security control**: read a topology, decide which flows should
   cross a boundary, and spot a weakness that would let an attacker move laterally.

---

## Background

### From "a network" to "an enterprise network"

A home network is one subnet behind one router: every device can talk to every other device, and the
router is the only gate to the internet. That works for ten devices. It falls apart for a company
because of one simple fact: **in a flat network, a single compromised host can reach everything.**
Phish one employee, and the attacker's foothold laptop sits on the same broadcast domain as the finance
database, the domain controller, and the CEO's workstation.

An enterprise network is the set of techniques used to avoid that outcome at scale. Three ideas do most
of the work:

- **Segmentation** — break the network into zones and control traffic *between* them.
- **Centralised services** — one authoritative source for names (DNS), addresses (DHCP), and identity
  (directory services), so thousands of machines stay consistent and manageable.
- **Visibility** — collect enough telemetry that defenders can actually see what is happening.

Everything below is an elaboration of those three.

### Switching and routing in the enterprise

Recall from module 10 that a **switch** forwards frames by MAC address within a single LAN (layer 2),
and a **router** forwards packets between networks by IP address (layer 3). At enterprise scale these
are arranged in a hierarchy:

```
                       ┌─────────────┐
                       │   Internet  │
                       └──────┬──────┘
                        ┌─────┴─────┐
                        │  Firewall │   ← perimeter / north-south control
                        └─────┬─────┘
                  ┌───────────┴───────────┐
                  │  Core (L3 switches)   │  ← fast backbone, inter-VLAN routing
                  └─────┬───────────┬─────┘
            ┌───────────┘           └───────────┐
     ┌──────┴──────┐             ┌──────┴──────┐
     │ Distribution│             │ Distribution│  ← aggregation, policy, routing
     └──────┬──────┘             └──────┬──────┘
   ┌────────┼────────┐         ┌────────┼────────┐
 Access   Access   Access    Access  Access   Access  ← edge switches: user ports, APs
 switch   switch   switch     switch  switch   switch
```

- **Access layer**: the switches users and servers actually plug into. This is where a port gets
  assigned to a VLAN.
- **Distribution layer**: aggregates many access switches, applies policy (access lists, QoS), and
  often does the routing between VLANs.
- **Core layer**: a small, very fast backbone that just moves traffic between distribution blocks.

In smaller shops the core and distribution collapse into one pair of **layer-3 switches** — switches
that also route. The key new idea versus module 10 is that **routing now happens inside the building**,
not just at the edge: traffic from the user VLAN to the server VLAN is routed (and can be filtered) by
a layer-3 switch or an internal firewall, never just flooded.

### VLANs and segmentation

A **VLAN** (Virtual LAN) lets one physical switch behave like several separate switches. Each VLAN is
its own broadcast domain and almost always maps to its own IP subnet. Two devices on different VLANs
cannot talk at layer 2 at all — their traffic *must* go up to a router (or L3 switch), which is exactly
the point: it creates a place to enforce policy.

```
One physical switch, three VLANs:

 Port 1,2  ─ VLAN 10  (Workstations)   subnet 172.16.50.0/24
 Port 3,4  ─ VLAN 20  (Servers)        subnet 172.16.30.0/24
 Port 5    ─ VLAN 99  (Management)     subnet 172.16.99.0/24

 Workstation → Server traffic leaves the switch, is routed + filtered, comes back.
 Workstation → Workstation (same VLAN) is switched directly, never filtered.
```

- An **access port** carries one VLAN (the device plugged in is unaware VLANs exist).
- A **trunk port** carries many VLANs between switches, tagging each frame with its VLAN ID
  (the **802.1Q** standard adds a 12-bit tag — up to 4094 usable VLANs).

**Segmentation** is the deliberate use of VLANs, subnets, and firewall/ACL rules to separate groups of
assets by trust level and function, and to allow only the traffic that genuinely needs to flow between
them. **Microsegmentation** takes this to the extreme of policy *per workload* (common in virtualised
and cloud environments), so even two servers in the same tier can be stopped from talking unless there
is a reason.

Why it matters for breaches: segmentation is the single most effective control for **limiting lateral
movement**. It cannot stop the initial foothold, but it can turn "one phished laptop owns the whole
company" into "one phished laptop is stuck in the user VLAN, loudly failing to reach anything
interesting."

### The perimeter, the DMZ, and internal zones

The classic enterprise is built as a set of concentric trust zones:

```
 UNTRUSTED                SEMI-TRUSTED                     TRUSTED  ──────────▶  MOST TRUSTED
┌──────────┐   firewall  ┌──────────────┐   firewall   ┌───────────────┐    ┌──────────────┐
│ Internet │────────────▶│     DMZ      │─────────────▶│ Internal tier │───▶│   Data tier  │
│          │   (N-S)     │ web, mail,   │   (N-S)      │ AD, file, app │    │  databases   │
│          │             │ ext. DNS     │              │ DNS/DHCP      │    │  secrets     │
└──────────┘             └──────────────┘              └───────────────┘    └──────────────┘
      ▲                         │
      └── users / VPN ──────────┘   Management zone (switch/firewall/hypervisor admin) sits apart,
                                    reachable only from a jump host.
```

- **DMZ** (demilitarised zone): a buffer subnet for services that *must* be reachable from the
  internet — the public web server, inbound mail relay, external DNS. The rule of the DMZ is that a
  host there is **expected to be attacked**, so it is given the least possible access back into the
  internal network. If the public web server is popped, the blast radius should be the DMZ, not the
  domain controller.
- **Internal server tier**: the services employees rely on but that should never be exposed to the
  internet — Active Directory, internal DNS/DHCP, file servers, internal applications.
- **Data tier**: the crown jewels — databases and secret stores — reachable only from the specific
  application servers that need them, never from a user workstation directly.
- **User / workstation zones**: where employees live, usually several VLANs (by site, floor, or
  department). Workstations initiate a lot of outbound traffic and receive very little inbound.
- **Management zone**: the out-of-band plane for administering the infrastructure itself — switch and
  firewall admin interfaces, hypervisor and server lights-out controllers (IPMI/iDRAC/iLO). This is the
  most dangerous zone to lose, so it is isolated and typically reachable only through a hardened
  **jump host** (bastion).

### North-south vs east-west traffic

Two phrases you will hear constantly:

- **North-south** traffic crosses the perimeter — between the internet and the inside (a user browsing
  the web, a customer hitting the DMZ web server). Historically this is where all the firewalls and
  monitoring went.
- **East-west** traffic moves *laterally* between internal hosts — workstation to file server, app
  server to database, server to server. Historically this was trusted and barely inspected.

The security lesson of the last two decades is that **attackers do their real damage east-west.** The
initial breach is one host (north-south, via phishing or an exposed service); everything after that —
credential theft, reaching the database, finding the domain controller — is east-west movement. A
network that only watches and filters north-south is blind to the part of the attack that matters.
Segmentation and internal monitoring exist to put controls on east-west traffic.

### Core enterprise services

A handful of shared services make the enterprise run. Each is a high-value target precisely because so
much depends on it.

- **DNS (Domain Name System)** — resolves names to addresses. Enterprises run *internal* resolvers for
  private names and *external* authoritative servers (in the DMZ) for their public domain. DNS is a
  favourite covert channel: because it is almost always allowed outbound, attackers tunnel data and
  command-and-control over it (**DNS tunnelling**). Internal DNS logs are gold for detecting compromise.
- **DHCP (Dynamic Host Configuration Protocol)** — hands out IP addresses, gateway, and DNS server
  settings to clients automatically. A rogue DHCP server can redirect victims through an attacker's
  gateway (a man-in-the-middle setup).
- **Directory services / Active Directory** — see the dedicated section below.
- **Email** — inbound mail relays (MX hosts) live in the DMZ; internal mailboxes do not. Email is the
  number-one delivery vector for phishing and malware (module 28).
- **Proxies** — a **forward proxy** sits between internal users and the internet, so all outbound web
  traffic funnels through one inspectable, filterable, loggable chokepoint. A **reverse proxy** sits in
  front of internal web servers, presenting one public face and hiding the servers behind it. Both are
  security controls *and* monitoring points.

### Active Directory — the heart of the enterprise

Most organisations run **Microsoft Active Directory (AD)** as their identity backbone, so even a
network beginner needs the vocabulary. At a high level:

- A **domain** is an administrative boundary — a named collection of users, computers, and groups that
  share a common database and security policy (e.g. `corp.example.com`). Multiple domains can form a
  **forest** with trust relationships between them.
- A **domain controller (DC)** is a server that holds a copy of the AD database and answers
  authentication requests. Lose a DC and you have effectively lost the domain, because the DC decides
  who everyone *is*.
- **Authentication** uses **Kerberos** (ticket-based; the default) and, as a legacy fallback,
  **NTLM**. A user logs in once and receives tickets that grant access to services without re-typing
  the password — convenient, and exactly why stealing those tickets/hashes is so powerful for an
  attacker.
- **Group Policy (GPO)** pushes configuration and security settings to thousands of machines centrally.
- AD leans on DNS (to find DCs via SRV records), LDAP (389/636, the directory query protocol), and
  Kerberos (88). Those ports lighting up from an unexpected host is a classic enumeration signal.

Why it is central to enterprise security: AD is **single sign-on for the whole company**. Compromising
a DC, or a sufficiently privileged domain account, typically means game over — the attacker can
authenticate as anyone, anywhere. This is why "reaching the DC" is the objective of most internal
attacks, and why protecting the server tier where DCs live (and the management plane that administers
them) is the defender's top priority. The later offensive and defensive SEC-100 modules assume this
picture; this is your first look at it.

### Remote access

Employees and sites are rarely all in one building, so the perimeter has doors:

- **Client (remote-access) VPN** — an employee's laptop builds an encrypted tunnel to a **VPN
  concentrator** at the edge, is authenticated (ideally with multi-factor), and is handed an internal
  IP from a dedicated pool. The security question is always *what can that VPN pool reach?* — a VPN
  that dumps remote users straight onto the full internal network re-creates the flat-network problem.
- **Site-to-site VPN** — two offices' firewalls build a permanent encrypted tunnel so the sites behave
  as one network over the public internet.
- **VDI (Virtual Desktop Infrastructure)** — the user's desktop actually runs on a server in the data
  centre; the remote device only streams pixels and keystrokes. Data never lands on the endpoint, which
  is attractive for contractors and BYOD.
- **Zero-trust / de-perimeterisation** — the modern rethink. With cloud apps, remote work, and mobile
  devices, the crisp "inside = trusted" perimeter has dissolved. **Zero trust** replaces "trust by
  location" with "**never trust, always verify**": every request is authenticated, authorised, and
  encrypted based on identity and device posture, *regardless of where it comes from*. In effect it is
  segmentation taken to its logical end — the network is no longer a trust boundary, identity is.
  It complements segmentation; it does not abolish the need for it.

### Wireless in the enterprise (brief)

Enterprise Wi-Fi differs from home Wi-Fi in two ways worth knowing now (module 30 goes deep):

- It uses **WPA2/WPA3-Enterprise** with **802.1X / RADIUS**, so each user authenticates with their own
  credentials (often their AD identity) rather than one shared pre-shared key.
- SSIDs are **mapped to VLANs**: a "Corp" SSID lands clients in an internal VLAN, while a "Guest" SSID
  is segmented into an internet-only VLAN with no path to internal resources. Wireless is just another
  access layer — the same segmentation rules apply.

### Monitoring and visibility

You cannot defend what you cannot see. Enterprises collect telemetry in several ways:

- **SPAN port (port mirroring)** — a switch copies traffic from one or more ports to a monitoring port,
  feeding an IDS/IPS or packet recorder. Cheap and software-based, but can drop packets under load.
- **Network TAP** — a hardware device spliced into a link that passively copies every packet to a
  monitor. More reliable than a SPAN port, used where completeness matters.
- **NetFlow / IPFIX** — instead of full packets, the router/switch exports *flow records*: a summary of
  each conversation (source, destination, ports, bytes, timestamps). Far cheaper to store than full
  capture and excellent for spotting odd east-west flows ("why is a workstation talking to the database
  on port 3306?").
- **SIEM (Security Information and Event Management)** — the central platform that ingests logs and flow
  data from firewalls, DNS/DHCP, AD, proxies, endpoints, and the taps above, correlates them, and
  raises alerts. The SIEM is where the SOC analyst (module 24) actually works; every service and sensor
  in this module is one of its *feeds*.

Placement matters: a sensor sees only the traffic that passes it. A tap on the internet uplink sees
north-south but is blind to east-west traffic that never leaves the internal switch — which is why
internal flow collection and segmentation (forcing east-west traffic through a routed, inspectable
chokepoint) go hand in hand.

---

## Technique walkthroughs

This is an architecture module, so the "techniques" are ways of *reasoning about* and *reading* an
enterprise network. The lab turns each of these into a hands-on exercise.

### 1. Mapping hosts to zones

**What:** given an IP address and a table of subnets, decide which zone a host belongs to.

**Why it works:** in a well-run enterprise, subnet = VLAN = zone. The IP address alone tells you the
trust level. `172.16.40.10` in a design where `172.16.40.0/24` is the *data tier* is a database-class
asset, full stop.

```text
Subnet plan                         Host 172.16.40.10 →
172.16.20.0/24  DMZ                  falls inside 172.16.40.0/24
172.16.30.0/24  Internal servers  →  therefore: DATA TIER
172.16.40.0/24  Data tier            (most sensitive zone)
172.16.50.0/24  Workstations
```

Use the `ipaddress` module in Python (or plain CIDR math) to check membership:

```console
$ python3 -c "import ipaddress as i; print(i.ip_address('172.16.40.10') in i.ip_network('172.16.40.0/24'))"
True
```

### 2. Subnet math you will actually use

**What:** from a CIDR block, derive the network address, broadcast, and count of usable hosts.

```console
$ python3 -c "import ipaddress as i; n=i.ip_network('198.51.100.0/29'); \
print(n.network_address, n.broadcast_address, n.num_addresses-2)"
198.51.100.0 198.51.100.7 6
```

**Why it works:** the prefix length (`/29`) says how many bits are the network; the rest are hosts.
A `/29` has 2³ = 8 addresses, minus the network and broadcast address, so **6 usable** host IPs. A
`/24` has 256, so **254 usable**. Knowing this lets you tell whether a subnet is sized for three DMZ
servers (a `/29`) or three hundred workstations (a `/24`), and spot when a "server" address is really
in the user range.

### 3. Deciding which flows should cross a boundary

**What:** for a proposed connection, decide *allow* or *deny* based on zone trust.

The governing principles, in order:

1. **Internet may reach only the DMZ**, and only the published ports (443 to the web server, 25 to the
   mail relay). The internet must never reach the internal or data tiers directly.
2. **The DMZ may reach the internal tier only through narrow, specific rules** (e.g. the reverse proxy
   to one app server on one port) — never a broad "DMZ → internal: any".
3. **Workstations reach servers through defined services** (file shares, the proxy, internal apps), not
   the data tier directly. Application servers — not users — talk to databases.
4. **The management zone is reachable only from a jump host**, never from the user VLAN or the internet.
5. **Default deny**: anything not explicitly permitted is dropped.

```text
Flow                                            Verdict   Why
Internet → WEB01:443   (DMZ web)                ALLOW     published N-S service
Internet → DB01:3306   (data tier)              DENY      internet must not reach data
Workstation → PROXY01:3128                      ALLOW     users browse via the proxy
Workstation → DB01:3306                          DENY      users never hit the DB directly
WEB01 (DMZ) → DC01 (internal servers)           DENY      DMZ must not reach internal
APP01 (internal) → DB01:3306                     ALLOW     the app tier owns the data tier
```

### 4. Spotting a segmentation weakness

**What:** read a topology and find the path an attacker would use to move laterally.

The tell-tale signs:

- A **dual-homed host** — one machine with network interfaces in two zones at once. It *bridges* those
  zones at layer 2, completely bypassing the firewall between them. A DMZ web server with a second NIC
  on the internal server VLAN is the classic disaster: pop the web server from the internet, and you
  are now L2-adjacent to the domain controller with no firewall in the way.
- An **over-broad allow rule** — "workstations → data tier: any/any" re-creates the flat network for
  the most sensitive assets.
- A **shared/flat management plane** — switch and hypervisor admin interfaces reachable from the user
  VLAN.
- A **VPN pool with full internal access** — remote users effectively placed on the internal network.

```text
         Internet
            │
         Firewall
            │
   ┌────────┴────────┐
   │      DMZ        │   WEB01  eth0 = 172.16.20.10  (DMZ)
   │   172.16.20/24  │   WEB01  eth1 = 172.16.30.10  (INTERNAL!)  ◀── the weakness
   └────────┬────────┘            │
            │  (firewall)         │  bypasses the firewall entirely
   ┌────────┴────────┐            ▼
   │ Internal servers│◀──────── DC01 172.16.30.5   reachable from a popped WEB01
   │   172.16.30/24  │
   └─────────────────┘
```

The fix is to remove WEB01's second interface and, if it genuinely must call an internal service,
force that one flow through the firewall as a single tightly-scoped rule (WEB01 → APP01 on one port),
never a flat adjacency to the whole server VLAN.

### 5. Demonstrating isolation with containers

**What:** prove to yourself that hosts on different segments cannot reach each other.

Docker's **user-defined networks** are a miniature of VLAN segmentation: containers on the same network
can resolve and reach each other; containers on different networks cannot, by default. The lab plants a
flag on a "vault" container on an `internal` network and gives you two client containers — one on
`internal` (can reach it) and one on an isolated `dmz` network (cannot). Retrieving the flag from one
and failing from the other makes segmentation concrete.

```console
# from a client on the same network as the vault:
$ docker compose exec trusted sh -c "wget -qO- http://vault:8080/flag"
FLAG{...}
# from a client on an isolated network:
$ docker compose exec dmzhost sh -c "wget -qO- http://vault:8080/flag"
wget: bad address 'vault:8080'        # no route, no name — segmentation works
```

---

## Tools reference

These are concepts and light tooling rather than a big toolkit; the lab uses only Python's standard
library and Docker.

| Tool / concept | Does | Key point | One-line example |
|----------------|------|-----------|------------------|
| `ipaddress` (Python stdlib) | subnet / membership math | no install needed | `python3 -c "import ipaddress as i; print(i.ip_network('172.16.30.0/24').num_addresses)"` |
| VLAN / 802.1Q | separates broadcast domains on one switch | VLAN ≈ subnet ≈ zone | — |
| DMZ | buffer zone for internet-facing hosts | assume it will be attacked | — |
| North-south / east-west | perimeter vs lateral traffic | attackers win east-west | — |
| Active Directory / DC | enterprise identity & auth | DC compromise ≈ game over | — |
| DNS / DHCP / proxy | names / addresses / web chokepoint | high-value, high-visibility | — |
| VPN / VDI / zero-trust | remote access models | scope what remote users reach | — |
| SPAN / TAP | copy traffic to a monitor | a sensor sees only what passes it | — |
| NetFlow / IPFIX | flow summaries, not full packets | cheap east-west visibility | — |
| SIEM | correlate all the feeds | where the SOC works | — |
| `docker compose` + user-defined networks | isolate containers like VLANs | different net = no reach | `docker compose exec trusted wget -qO- http://vault:8080/flag` |

---

## Common pitfalls

- **Confusing a VLAN with a subnet.** They are different layers (VLAN is L2, subnet is L3) that usually
  line up one-to-one by convention — but it is the *routing/firewall policy* between them, not the VLAN
  tag itself, that provides security. A VLAN with a permissive "permit any" between it and everything
  else is not segmented in any meaningful sense.
- **Thinking the firewall is enough.** A perimeter firewall only sees north-south traffic. Most of an
  intrusion is east-west, inside the perimeter, where that firewall never looks.
- **Trusting "internal" addresses.** RFC 1918 space (`10/8`, `172.16/12`, `192.168/16`) is not a
  security boundary. An attacker who is inside has an internal address too.
- **Dual-homed hosts.** Any host bridging two zones silently defeats the firewall between them. This
  includes the mundane (a admin's laptop plugged into both corp and management) and the designed (a
  "convenient" second NIC).
- **Flat guest/VPN access.** Guest Wi-Fi or a VPN pool that can reach internal resources throws away the
  whole point of having zones.
- **Miscounting usable hosts.** A `/29` is 8 addresses but only **6** usable (network + broadcast are
  reserved). Off-by-two errors here produce broken designs.
- **Blind spots in monitoring.** Deploying one tap on the internet uplink and declaring victory leaves
  all east-west traffic unseen.

---

## Detection and mitigation — defending the enterprise network

The whole module is defensive, so this section is the consolidated checklist. These recur throughout
SEC-100 and the rest of your career.

- **Segment by trust and function, default-deny between zones.** Put internet-facing hosts in a DMZ,
  keep the data tier reachable only from its app servers, isolate the management plane behind a jump
  host, and give guest/VPN only the access they need. Every zone boundary is a place to detect and stop
  lateral movement.
- **Apply least privilege to the network, not just to accounts.** A flow exists because a business need
  justifies it, scoped to specific source, destination, and port — not "any/any because it was easier".
- **Eliminate dual-homed hosts.** No server should bridge two trust zones; route the one flow that
  needs to cross through the firewall instead.
- **Harden Active Directory.** It is the enterprise's keys to the kingdom: protect and monitor the
  domain controllers, use tiered administration (separate admin accounts for workstations, servers, and
  domain admin), enforce strong authentication and MFA, limit who holds privileged group membership,
  and watch for unusual Kerberos/LDAP activity. (SOC-200 and PEN-200 go deep; the point here is simply
  *where the crown jewels are*.)
- **Instrument for visibility, east-west included.** Feed firewall, DNS, DHCP, AD, and proxy logs plus
  NetFlow and tap/SPAN data into a SIEM. Collect *internal* flow records, not just perimeter logs, so
  lateral movement is visible. Unusual east-west flows (a workstation hitting the database, a DMZ host
  reaching a DC) are high-signal alerts.
- **Monitor the choke points you already built.** The proxy, the DMZ, the DNS resolver, and the VPN
  concentrator are all natural inspection points — a benefit of funnelling traffic through them.
- **Move toward zero-trust where you can.** Authenticate and authorise by identity and device posture
  rather than by network location, so a foothold on the inside is not automatically trusted.

The attacker's internal playbook — land a foothold, enumerate the network, find and reach the data tier
and the domain controller by moving east-west — *is* the defender's design checklist, read from the
other side. Build the network so each of those steps hits a boundary that stops it or at least lights up
an alert.

---

## Key takeaways

- An enterprise network is defined by **segmentation** (VLANs, subnets, zones, firewall/ACL policy
  between them), **centralised services** (DNS, DHCP, directory/AD, email, proxies), and **visibility**
  (taps/SPAN, NetFlow, SIEM).
- The **perimeter model** arranges hosts into trust zones — DMZ, internal servers, data tier,
  workstations, management — with the firewall controlling **north-south** traffic. The dangerous,
  under-watched traffic is **east-west**: lateral movement between internal hosts.
- **Segmentation limits lateral movement**; it is the single most effective control against a foothold
  turning into a full breach. A flat network, a dual-homed host, or an over-broad allow rule throws that
  away.
- **Active Directory** is the identity backbone; a domain controller or a privileged domain account is
  the attacker's end goal, so the server and management tiers are the defender's top priority.
- **Remote access** (VPN, VDI) is a hole in the perimeter that must be scoped; **zero-trust** reframes
  trust around identity instead of network location, as perimeters dissolve.
- You cannot defend what you cannot see — place sensors to capture east-west as well as north-south
  traffic, and feed everything to the SIEM.

---

## Further reading

- NIST SP 800-207, *Zero Trust Architecture*: <https://csrc.nist.gov/pubs/sp/800/207/final>
- NIST SP 800-215, *Guide to a Secure Enterprise Network Landscape*: <https://csrc.nist.gov/pubs/sp/800/215/final>
- NIST SP 800-41 Rev. 1, *Guidelines on Firewalls and Firewall Policy* (DMZ/zoning): <https://csrc.nist.gov/pubs/sp/800/41/r1/final>
- IEEE 802.1Q (VLAN tagging) overview: <https://1.ieee802.org/>
- RFC 1918, *Address Allocation for Private Internets*: <https://www.rfc-editor.org/rfc/rfc1918>
- RFC 7011, *IPFIX Protocol Specification* (NetFlow's standardised successor): <https://www.rfc-editor.org/rfc/rfc7011>
- RFC 4120, *The Kerberos Network Authentication Service (V5)*: <https://www.rfc-editor.org/rfc/rfc4120>
- Microsoft, *Active Directory Domain Services overview*: <https://learn.microsoft.com/windows-server/identity/ad-ds/get-started/virtual-dc/active-directory-domain-services-overview>
- Microsoft, *Securing privileged access / tiered administration model*: <https://learn.microsoft.com/security/privileged-access-workstations/overview>
- Docker, *Networking overview* (user-defined bridge networks and isolation): <https://docs.docker.com/network/>
- MITRE ATT&CK — *Lateral Movement* (TA0008) and *Network Service Discovery* (T1046): <https://attack.mitre.org/>
- Python `ipaddress` module: <https://docs.python.org/3/library/ipaddress.html>
