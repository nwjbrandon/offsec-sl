# Lab: Advanced Tunneling

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 15 · Level 200 (OSCP)

## Goal

Cross two network boundaries you have no route to, using nothing but a host you have "already
compromised." You will confirm that the segmentation is real, then reach an internal web server and
read its flag three different ways — a local port forward, a dynamic SOCKS proxy driven by
`proxychains`, and a reverse (`-R`) tunnel for the egress-only case — and finally tunnel a chisel
SOCKS proxy and perform a **double pivot** to a backend host that only the internal host can reach.

Every machine in this lab is a container you build and own. Your Kali box is attached to only one of
the three networks, so there is no cheating: if you can read the internal and backend flags, you
really did tunnel to them. Nothing in this lab is published to your host or reaches any third party.

This lab builds on Modules 13 and 14 (you are picking up *after* the foothold) and feeds directly into
the Active Directory modules, whose "assume breach" scenarios require exactly these pivots.

## What you will practise

- Telling "no route" apart from "service down," and mapping reachable vs. segmented networks.
- SSH local (`-L`), dynamic/SOCKS (`-D`), and remote/reverse (`-R`) forwarding.
- Driving `nmap`/`curl` through a SOCKS pivot with `proxychains` (and its TCP-scan constraints).
- `chisel` reverse SOCKS when SSH is not the channel.
- A double pivot with `ProxyJump` (`-J`) to reach a host two hops deep.

## Requirements

- Docker + Docker Compose v2 (`docker compose`).
- ~2 GB disk and a network connection **for the first build only** (to pull the Kali and Debian base
  images and the pinned `chisel` release). After that the range runs offline.
- No host tooling needed: the Kali container ships `ssh`, `sshd`, `proxychains4`, `nmap`, `curl`,
  `nc`, and `chisel`. Works on amd64 and arm64 hosts (chisel is fetched for your architecture).

## Setup

```bash
cd lab
chmod +x setup.sh teardown.sh
./setup.sh                                  # builds images and starts the range
docker exec -it pen200-m15-kali bash        # all work happens from inside Kali
cd /opt/work
```

Credentials you are "handed" at the start of the engagement:

| Host | Where | SSH login |
|------|-------|-----------|
| `pivot` | dmz `172.30.0.20`, internal `10.10.10.10` | `operator` / `operator123` |
| `webint` | internal `10.10.10.20`, backend `10.20.20.10` | `svc` / `servicepass` |
| `kali` (your box) | dmz `172.30.0.10` | `kali` / `kali` (for the pivot to dial back in Ex. 4) |

The first time you SSH to a host, accept the host key (or add
`-o StrictHostKeyChecking=accept-new`).

## Network

```
        pen200-m15-dmz (172.30.0.0/24)        pen200-m15-internal (10.10.10.0/24)   pen200-m15-backend (10.20.20.0/24)
   +----------------+                     +-------------------------+          +------------------+
   | kali   .10     |                     | webint  10.10.10.20 :80 |          | backend          |
   | (attacker)     |                     |         10.20.20.10     |----------| 10.20.20.20 :80  |
   | proxychains,   |      +--------------+ ssh: svc/servicepass    |  backend | BACKEND flag     |
   | chisel, nmap,  |      |              +------------+------------+          +------------------+
   | ssh/sshd       |      |                           |
   +-------+--------+      |                     internal net
           |              dmz                          |
           |      +--------+---------+                 |
           +------+ pivot 172.30.0.20 +-----------------+
                  | 10.10.10.10       |   (pivot is the ONLY door from dmz into internal)
                  | ssh: operator/... |
                  +-------------------+

   Kali has NO route to 10.10.10.0/24 or 10.20.20.0/24. The internal and backend
   networks are Docker "internal" networks with no gateway. You MUST tunnel.
```

`webint` serves the **internal flag** at `http://10.10.10.20/`. `backend` serves the **backend flag**
at `http://10.20.20.20/`, reachable only from `webint`. Flags have the form `FLAG{...}`.

---

## Exercises

Do them in order; each builds on the last. Record every command and *why* it was the right tunnel —
on the exam you redo this reasoning under time pressure.

### Exercise 1 — Prove the segmentation (recon)

From the Kali box, establish what you can and cannot reach *before* building any tunnel. Inspect your
own interfaces and routes, then probe the pivot and the internal host and interpret the results.

- **Success condition:** you can state, with evidence, that (a) Kali reaches `172.30.0.20` (the pivot
  responds — a fast result, even if it is "connection refused" on a given port), and (b) Kali does
  **not** reach `10.10.10.20` (the attempt hangs/times out — no route), and you can explain from
  `ip route` why. Write down which interface/subnet the pivot would have to bridge.

### Exercise 2 — Reach the internal flag with a local port forward (`-L`)

Using only the `operator` SSH access to the pivot, pull the internal web server's port 80 onto a port
on your own Kali box, and read the page.

- **Success condition:** `curl` against a `127.0.0.1:<port>` on Kali returns the `webint` page and you
  record the **internal flag**. Note explicitly: from whose perspective was `10.10.10.20` resolved?

### Exercise 3 — SOCKS pivot with `-D` + proxychains, and prove access by enumerating

A single forward is fine for one service, but you want to explore the whole internal subnet. Stand up
a dynamic SOCKS proxy through the pivot, point `proxychains` at it, and use it to **enumerate** the
internal host (not just fetch the one page you already know).

- **Success condition:** (a) a SOCKS proxy is listening on Kali and exits from the pivot; (b)
  `proxychains nmap -sT -Pn` against `10.10.10.20` reports its open TCP port(s); and (c)
  `proxychains curl http://10.10.10.20/` returns the internal flag through the proxy. State why `-sT`
  and `-Pn` are mandatory here.

### Exercise 4 — Reverse tunnel (`-R`) for the egress-only case

Now assume you **cannot** SSH *into* the pivot (inbound is firewalled) but the pivot can reach *you*.
Flip the direction: run an SSH server on Kali, and from the pivot build a reverse forward that exposes
the internal web server on a port on your Kali box. (You are allowed to use your existing access to
the pivot to launch the outbound `ssh`; the point is the tunnel's direction, not how you got a shell.)

- **Success condition:** with no inbound forward of your own, `curl http://127.0.0.1:<port>/` on Kali
  returns the internal flag, where `<port>` was opened by a reverse (`-R`) forward initiated **from
  the pivot** back to Kali. Explain in one line why `-L` could not have produced this if inbound to
  the pivot were truly blocked.

### Exercise 5 — chisel reverse SOCKS (no SSH channel)

Suppose the foothold has no usable SSH daemon but can run a binary and make an outbound connection.
Use `chisel` instead: run the server on Kali and, from the pivot, a client that gives you a reverse
SOCKS proxy on Kali. Reach the internal flag through it with `proxychains`.

- **Success condition:** a chisel-provided SOCKS proxy on Kali lets `proxychains curl
  http://10.10.10.20/` return the internal flag, with the only boundary-crossing connection being the
  pivot's **outbound** connection to Kali. Confirm with `ss`/`ps` which process is listening and which
  direction the chisel connection runs.

### Exercise 6 — Capstone: double pivot to the backend flag

`webint` (`10.10.10.20`) is itself dual-homed onto the backend network (`10.20.20.0/24`), where
`backend` (`10.20.20.20:80`) lives. No tunnel you have built so far reaches it, because your pivots
all **exit from the pivot host**, which has no route to `10.20.20.0/24`. Chain a second hop
(Kali → pivot → webint) so your proxy exits from `webint`, then read the backend flag. `ProxyJump`
(`-J`) with the `svc` credentials on `webint` is the clean way; nesting a second `-D` through the
first proxy also works.

- **Success condition:** `proxychains curl http://10.20.20.20/` returns the **backend flag**. In a few
  sentences, explain why a single pivot could not reach `10.20.20.20` and exactly where your traffic
  exits onto the backend network.

---

## Teardown

```bash
./teardown.sh          # or: docker compose down
```

This stops and removes the four containers and the three private networks. Also kill any tunnels you
left running inside the Kali container (`pkill ssh`, stop chisel) and on your host.

## Scope and legality

Every host here is a container you build and run yourself on three private Docker networks; none is
published to your machine and none corresponds to a real system. Do **not** point `ssh -R`/`-D`,
`proxychains`, `chisel`, or any tunneling technique at a host, IP, proxy, or DNS domain you do not
own. Tunneling is specifically designed to cross trust boundaries — only ever cross your own.
