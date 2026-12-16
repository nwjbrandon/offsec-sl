# Lab: Linux Lateral Movement

Course: PEN-300, Module 14

## Goal

Walk an SSH trust graph across a segmented Linux estate you own, then **build the detections that catch
every hop**. From a foothold you will harvest SSH trust, move by key reuse, chain through a jump host
with `ProxyJump`, tunnel to an internal host you cannot route to (`-L`/`-D`), exercise agent forwarding
and multiplexing, retrieve the fake crown-jewel loot — and then switch to the blue team: verbose
auth-log review of accepted-publickey events and key fingerprints, and live relay/forward detection with
`ss`. The deliverable is a **build-then-detect matrix** mapping each hop to the telemetry and the MITRE
ATT&CK ID that would have caught it.

Everything runs locally in Docker on a private, `internal` (no-internet) network. All three hosts build
from a pinned `debian:12.8-slim` image running real `sshd`; you are `root` in your **own** throwaway
containers, the baked `deploy` key is generated fresh into your image, and the loot is obviously fake.

## Requirements

- Docker Engine 24+ and the Compose v2 plugin (`docker compose version`). ~1.5 GB disk, minimal RAM.
- For the **conntrack / netflow** step only (Exercise 6, optional): a **disposable Linux VM you own**
  where you can add `CAP_NET_ADMIN` (`cap_add: [NET_ADMIN]`) and have the host `nf_conntrack` module.
  The kernel flow table is namespace/capability-dependent (see content.md Background); the default,
  reproducible detection uses `ss`.

> Honesty up front: a bare container has no syslog/journald wired to `sshd`, so the lab runs `sshd -E
> /var/log/auth.log` to give you a real, parseable auth log. On a production host those same lines land
> in `/var/log/auth.log` / `/var/log/secure` / the journal. The content you parse is identical; only the
> plumbing differs.

## Lab files

```
lab/
├── README.md                 (this file)
├── Dockerfile                pinned debian:12.8-slim; one image -> shared `deploy` key (key reuse)
├── entrypoint.sh             host keys + perms; serves loot on the target; runs sshd -> auth.log
├── docker-compose.yml        3 hosts on 2 `internal` networks (edge + internal)
├── configs/
│   ├── sshd_config           pubkey-only, LogLevel VERBOSE, forwarding enabled
│   └── ssh_config            planted ~/.ssh/config: the network map + ProxyJump to db-internal
└── scripts/
    ├── enumerate-trust.sh    OPERATOR: harvest SSH trust into an edge list (Ex.1)
    ├── detect-ssh.sh         DEFENDER: auth-log review - sources, fingerprints, relay-sourced logins
    ├── detect-pivot.sh       DEFENDER: ss relay/forward fingerprint (conntrack = VM add-on)
    └── reset.sh              tear down tunnels/masters, truncate logs
```

### Architecture

```
   ┌──────────────────────────────────────────────────────────────────────────────┐
   │  Docker host you own                                                           │
   │                                                                                │
   │   edge net 172.28.0.0/24 (internal)              internal net 172.29.0.0/24    │
   │   ┌──────────────────┐        ┌───────────────────────┐        ┌────────────┐ │
   │   │ foothold          │  SSH   │ web-dmz (relay)        │  SSH   │ db-internal│ │
   │   │ ops-foothold      │───────▶│ 172.28.0.20 +          │───────▶│ 172.29.0.30│ │
   │   │ 172.28.0.10       │        │ 172.29.0.20 dual-homed │        │ loot :8000 │ │
   │   │ YOU start here    │        │ AllowTcpForwarding yes │        │ FLAG{...}  │ │
   │   └──────────────────┘        └───────────────────────┘        └────────────┘ │
   │        └── cannot reach db-internal directly: only THROUGH web-dmz ────────────│
   └──────────────────────────────────────────────────────────────────────────────┘
```

## Setup

```bash
cd lab
docker compose build
docker compose up -d
docker compose exec foothold bash        # you are the operator on the foothold
# inside: scripts are at /opt/lab/scripts ; the harvested key/config are in /home/deploy/.ssh
# (become deploy for the realistic trust:  su - deploy )
```

Reset to a clean estate at any time with `docker compose down -v && docker compose up -d`.

## Exercises

Work in order. For each, record: what you did, the **artefact/telemetry** it produced (auth-log line,
socket, source IP), the detection that surfaced it, and the **MITRE ATT&CK ID**. Exercise 7 assembles
these into the matrix.

### Exercise 1 — Harvest SSH trust and build the edge list

As the `deploy` user on the foothold (`su - deploy`), run `/opt/lab/scripts/enumerate-trust.sh` and read
it top to bottom.

**Success condition:** from the harvested material alone you can state (a) the private key you hold and
its fingerprint, (b) the two hosts named in `~/.ssh/config` and the account to use, and (c) that
`db-internal` is reached **via** `web-dmz` (the `ProxyJump` line). Write the edge list. (ATT&CK
T1552.004, T1018.)

### Exercise 2 — Move by key reuse to the relay

1. Confirm you cannot reach the objective directly: `ssh db-internal hostname` will fail/hang at the
   network layer from the foothold — note *why*.
2. SSH to the relay with the harvested key: `ssh web-dmz hostname` (or the explicit
   `ssh -i ~/.ssh/id_ed25519 deploy@172.28.0.20`).
3. On `web-dmz`, inspect `~/.ssh/authorized_keys` and confirm the **same** key is authorised there.

**Success condition:** an interactive shell on `web-dmz`, and you can explain that the one harvested key
is authorised on multiple hosts (key reuse) — and that the estate is therefore flat at the trust layer
even though it is segmented at layer 3. (ATT&CK T1021.004, enabled by T1552.004.)

### Exercise 3 — Reach the internal target via ProxyJump

1. From the foothold, chain straight through: `ssh db-internal 'hostname; id; cat ~/loot/*.csv'`
   (the planted `~/.ssh/config` supplies `ProxyJump web-dmz`). Try the explicit form too:
   `ssh -J deploy@172.28.0.20 deploy@172.29.0.30 hostname`.
2. Retrieve the flag from the loot file.

**Success condition:** you read the `FLAG{...}` value from `db-internal` — a host the foothold cannot
route to — and can describe the **two** correlated auth events a defender would see (an accepted login on
`web-dmz` from the foothold, then one on `db-internal` sourced from `web-dmz`'s *internal* IP). (ATT&CK
T1021.004.)

### Exercise 4 — Tunnel to the internal service (-L and -D)

1. Local forward the target's HTTP loot service to your loopback and read it without a shell on the
   target: `ssh -fN -L 8000:172.29.0.30:8000 web-dmz` then `curl http://127.0.0.1:8000/`.
2. Dynamic SOCKS pivot: `ssh -fN -D 1080 web-dmz` then
   `curl --socks5-hostname 127.0.0.1:1080 http://db-internal:8000/customer-records.csv`.
3. Tear the tunnels down afterwards (`ss -ltnp`, then `pkill -f 'ssh .*-[fN]'` or `ssh -O exit`).

**Success condition:** you retrieve the loot two different ways through one SSH flow each, and can name
the socket artefacts (`127.0.0.1:8000`/`:1080` listeners owned by `ssh`; the relay's outbound leg to
`db-internal`). State which of `-L`/`-D` scales to scanning the whole internal net. (ATT&CK T1572,
T1090.001.)

### Exercise 5 — Agent forwarding and multiplexing

1. Load the key into an agent and forward it: `eval "$(ssh-agent -s)"; ssh-add ~/.ssh/id_ed25519;
   ssh -A web-dmz`. On `web-dmz`, check `echo $SSH_AUTH_SOCK` and run `ssh deploy@172.29.0.30 hostname`
   — note the key never touched `web-dmz`.
2. Multiplex: `ssh -M -S /tmp/cm-%r@%h:%p -o ControlPersist=60 web-dmz true` then
   `ssh -S /tmp/cm-%r@%h:%p web-dmz hostname`. Compare the number of `Accepted publickey` lines in
   `web-dmz`'s auth log to the number of sessions you opened.

**Success condition:** onward auth from the forwarded agent with no key file on the relay; and a
demonstrated multiplexing **auth-log gap** (more sessions than accepted-publickey lines). State the risk
of `-A` to an untrusted relay and why `ControlPath` must not live in a world-readable `/tmp` path.
(ATT&CK T1550.001, T1563.001.)

### Exercise 6 — Build the detections (blue-team half)

Run these while a pivot/tunnel from the earlier exercises is live.

1. **Auth logs:** on each host, `docker compose exec <svc> /opt/lab/scripts/detect-ssh.sh`. Confirm it
   shows the accepted-publickey logins, the reused key fingerprint appearing on multiple hosts, and the
   `[!]` relay-sourced login on `db-internal`.
2. **Socket state:** on `web-dmz`, `docker compose exec web-dmz /opt/lab/scripts/detect-pivot.sh`.
   Confirm the `[!] RELAY FINGERPRINT` (inbound + outbound SSH) and the loopback forward listeners.
3. **conntrack (VM / optional):** on a VM where the service has `cap_add: [NET_ADMIN]`, run
   `conntrack -L -p tcp --dport 22` and `conntrack -E -p tcp` while pivoting; observe the
   foothold→relay→internal fan-out. Expect this to be *unavailable* in the default container — that is
   the documented caveat.

**Success condition:** auth-log review and `ss` each independently surface the pivot (relay-sourced
login, reused fingerprint, dual-socket relay, forwarded listeners). You can state, for each detection,
which hop it catches and its blind spot (e.g. multiplexing hides auth events; `ss` is a point-in-time
snapshot; conntrack needs privilege).

### Exercise 7 — Build-then-detect matrix (capstone)

Chain the full path foothold → web-dmz → db-internal using **one** technique of your choice for the last
hop, retrieve the flag, then fill the matrix for every hop you performed.

| Hop / action | Artefact / telemetry | ATT&CK ID | auth-log? | `ss`? | conntrack (VM)? |
|--------------|----------------------|-----------|-----------|-------|-----------------|
| harvest trust on foothold | reads only, no change | T1552.004 / T1018 | no | no | no |
| key reuse → web-dmz | accepted publickey, fp, src=foothold | T1021.004 | yes | yes | yes |
| ProxyJump → db-internal | login on db sourced from web-dmz internal IP | T1021.004 | yes | yes | yes |
| -L / -D tunnel to loot | relay dual-socket + loopback listener | T1572 / T1090.001 | partial | yes | yes |
| agent forward / multiplex | forwarded agent socket / auth-log gap | T1550.001 / T1563.001 | partial/none | yes | yes |

**Success condition:** a completed matrix plus a one-paragraph "detection guidance" naming the smallest
control set that catches the most activity (hint: centralised key management to kill reuse,
`AllowTcpForwarding no` on non-relays, VERBOSE auth logs forwarded off-host, and east-west segmentation
so the DMZ host cannot route to the crown-jewel network at all), and an honest note on the hops that
leave little auth-log evidence (multiplexing, pure harvesting).

## Teardown / reset

```bash
# inside a container: drop tunnels/masters and clear logs
/opt/lab/scripts/reset.sh

# from the host: destroy the lab entirely
docker compose down -v
```

Rebuilding (`docker compose up -d`) always returns you to the clean planted baseline — the reliable
reset for this lab.
