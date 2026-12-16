# Lab: Enterprise Network Fundamentals

Course: SEC-100 (Cybersecurity Essentials) · Module 11 · Level 100

## Goal

Learn to *read* an enterprise network the way an architect and an attacker both do. You are handed a
fictional company's topology (`network.md`) and you will: size its subnets, place hosts into the right
trust zones, decide which traffic flows should be allowed across boundaries, and find the one
misconfiguration that would let an attacker move laterally from the DMZ into the crown-jewel server
tier. Then a tiny Docker setup lets you *see* segmentation work: a flag you can grab from inside a
trusted segment and cannot grab from an isolated one.

Most of this lab is pencil-and-paper analysis — no attacking, no special tools. You record your answers
in `answers.txt` and grade yourself with `check.py`. Only Exercise 5 needs Docker.

## Requirements

- Python 3 (any recent 3.x) for the checker — standard library only, nothing to install.
- Docker with the Compose plugin (`docker compose version`) **for Exercise 5 only**. If you do not have
  Docker, you can still complete Exercises 1–4 and 6; just leave `docker_flag` blank.
- A text editor to fill in `answers.txt`, and `network.md` open beside you.
- No internet access is needed except the one-time pull of the `python:3.12-alpine` image for
  Exercise 5.

You do **not** need the answers to solve these; everything is in `content.md` plus `network.md`.

## Files in this lab

| File                 | What it is                                                        |
|----------------------|-------------------------------------------------------------------|
| `network.md`         | The fictional "Meridian Freight Co." topology you analyse          |
| `answers.txt`        | Your answer sheet — fill in the value after each `=`               |
| `check.py`           | Grades `answers.txt` (stdlib only); no walkthrough inside          |
| `docker-compose.yml` | The segmentation demo for Exercise 5 (two isolated networks)       |

## Setup

```bash
# 1. Read the topology
less network.md

# 2. Open the answer sheet and fill it in as you work
$EDITOR answers.txt

# 3. Grade yourself at any time
python3 check.py
```

For Exercise 5 only, bring up the containers from this directory:

```bash
docker compose up -d        # pulls python:3.12-alpine on first run
```

## Topology (summary — full detail in network.md)

```
            Internet (198.51.100.0/29)
                     │
                 ┌───┴───┐
                 │ FW01  │  perimeter firewall (north-south control)
                 └───┬───┘
       ┌─────────────┼───────────────────────────┐
   ┌───┴───┐     ┌───┴────┐   ┌────────┐   ┌──────┴──────┐
   │  DMZ  │     │ SERVER │   │  DATA  │   │ WORKSTATION │  + VPN, GUEST, MGMT
   │ VLAN20│     │ VLAN30 │   │ VLAN40 │   │ VLAN50/51   │
   │.20/24 │     │ .30/24 │   │ .40/24 │   │ .50/.51/24  │
   └───────┘     └────────┘   └────────┘   └─────────────┘
   WEB01,MX01,   DC01,DC02,   DB01,DB02    employee PCs
   EXTDNS01      FILE01,APP01,
                 PROXY01,DHCP01
```

---

## Exercises

Work in order. Record each answer in `answers.txt` and re-run `python3 check.py` to see your score.
The success condition for each exercise is simply: **the checker marks its keys `[OK]`.**

### Exercise 1 — Size the subnets (easy)

Using the "Zones and subnets" table in `network.md`, compute the basic facts a designer needs.

- **Task:** fill in `q1_net_vlan50` … `q5_subnet_of_db02` in `answers.txt`:
  - the network address of the building-A workstation subnet,
  - the broadcast address of the DMZ subnet,
  - the number of usable hosts in any `/24`,
  - the number of usable hosts in the edge `/29`,
  - the CIDR subnet that DB02's address `172.16.40.11` falls inside.
- **Hint:** CIDR math, or `python3 -c "import ipaddress as i; n=i.ip_network('…'); print(n.network_address, n.broadcast_address, n.num_addresses-2)"`. Remember a subnet loses two addresses (network + broadcast) to overhead.
- **Success:** the five `q*` keys are `[OK]`.

### Exercise 2 — Place each host in its zone (easy)

A host's IP address, matched against the subnet plan, tells you its trust zone.

- **Task:** for each host in `answers.txt` (MX01, DHCP01, DB02, IDRAC01, VPN-USER, and the guest
  host), write the zone **key** it belongs to (`edge`, `dmz`, `server`, `data`, `workstation`, `vpn`,
  `management`, `guest`).
- **Hint:** find the host in the "Host inventory" table, read its IP, and match it to a subnet. The zone
  keys are the first column of the "Zones and subnets" table.
- **Success:** the six `z_*` keys are `[OK]`.

### Exercise 3 — Which flows should cross the boundary? (medium)

A flow is permitted only if a real need justifies it *and* it respects the trust ordering (internet →
DMZ → workstation/VPN → server → data; management reachable only from the jump host; default deny).

- **Task:** for each of the six flows in `answers.txt`, write `allow` or `deny`:
  - Internet → WEB01:443, Internet → DB01:3306, Workstation → PROXY01:3128,
    Workstation → DB01:3306 (directly), Guest → FILE01:445, APP01 → DB01:3306.
- **Hint:** re-read "Deciding which flows should cross a boundary" in `content.md`. Ask who *needs* to
  talk to the data tier, and whether the internet or guests should ever touch internal services.
- **Success:** the six `f_*` keys are `[OK]`.

### Exercise 4 — Find the segmentation weakness (medium)

Something in this network lets an attacker who compromises an internet-facing host walk straight into
the internal server tier where the domain controllers live — without any firewall rule permitting it.

- **Task:** identify the host that bridges two trust zones, and the specific IP address it should not
  have. Fill in `weakness_host` and `weakness_bypass_ip`.
- **Hint:** study the "Host inventory" table carefully — one host is listed with **two** IP addresses in
  two different zones. Then check the firewall rules: is there any rule that would otherwise let the DMZ
  reach the server tier? What does a host with a foot in both zones do to the firewall between them?
- **Success:** `weakness_host` and `weakness_bypass_ip` are `[OK]`.

### Exercise 5 — See segmentation work (medium, needs Docker)

The compose file builds two isolated networks — `internal` (trusted) and `dmz` (isolated) — plus a
`vault` service on `internal` that serves a flag, a `trusted` client on `internal`, and a `dmzhost`
client on `dmz`. This is Docker's version of putting two VLANs behind different policies.

- **Setup:** `docker compose up -d` from this directory.
- **Task:** retrieve the flag from the trusted segment, and confirm the isolated segment cannot reach
  it:

  ```bash
  docker compose exec trusted sh -c "wget -qO- http://vault:8080/flag"   # should print the flag
  docker compose exec dmzhost sh -c "wget -qO- http://vault:8080/flag"   # should fail
  ```

  Put the flag you got from `trusted` into `docker_flag` in `answers.txt`.
- **Hint:** the `dmzhost` client cannot even resolve the name `vault`, because the two containers share
  no network — exactly the isolation a DMZ is supposed to have from the internal tier. If `trusted`
  also fails, give the vault a few seconds to start, or check `docker compose logs vault`.
- **Success:** `docker_flag` is `[OK]`, and you have observed the `dmzhost` attempt fail.

### Exercise 6 — Capstone: design the fix (hard)

You found the weakness in Exercise 4. Now remediate it properly. The right fix is to remove the
offending interface so WEB01 lives only in the DMZ. If WEB01 genuinely must call **one** internal
service (say it proxies to the internal application), you do **not** restore a flat adjacency — you add
a single, tightly-scoped firewall rule for just that one flow and nothing else.

- **Task:** write that minimal replacement rule in `answers.txt`: `capstone_allowed_src`,
  `capstone_allowed_dst`, and `capstone_allowed_port` — the one source host, the one destination host,
  and the one port that WEB01 legitimately needs to reach inside. Use the host inventory and the
  services column to pick the correct internal application server and its port.
- **Hint:** WEB01 is a reverse proxy; a reverse proxy forwards to an application behind it. Which
  internal host is the "internal application server", and what port does it listen on? The rule is
  WEB01 → that host → that port, and the firewall (not a second NIC) enforces it.
- **Success:** the three `capstone_*` keys are `[OK]`. (In the real world you would also write up *why*
  dual-homing is dangerous and how you would monitor the new flow — see the answers for a model
  write-up.)

---

## Scoreboard

Run the checker to see everything at once:

```bash
python3 check.py
```

A full pass is `Score: 23/23 correct.`

## Teardown

Exercises 1–4 and 6 leave nothing behind. For Exercise 5, from this directory:

```bash
docker compose down                       # stop and remove the containers + networks
docker image rm python:3.12-alpine        # optional: reclaim disk
```

There are no volumes or host mounts, so `docker compose down` returns your host to its original state.
You can keep or delete your filled-in `answers.txt` — it is yours.
