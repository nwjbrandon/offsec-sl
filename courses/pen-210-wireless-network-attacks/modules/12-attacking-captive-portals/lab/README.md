# Lab: Attacking Captive Portals

Course: PEN-210 (Wireless Network Attacks) · Module 12 · Level 200 (OSWP)

## Goal

Bypass a captive portal **four different ways** and chain two of them, retrieving a flag for each.
The portal is a small, readable, deliberately-weak gateway you run yourself in Docker — **fully local,
offline and reproducible**. No access point, no radio and no third-party network are involved. You
will fingerprint the portal, bypass its MAC-based allowlist, forge a weak session cookie, pull data
out through the walled-garden DNS, and finally combine the MAC and session bypasses to open the vault.

Every flag has the form `OSWP210{...}`.

## Requirements

- **Docker Engine 24+** with the **`docker compose`** (v2) plugin.
- **curl**, **dig** (`dnsutils` / `bind-utils`), and **python3** (3.8+) on the host.
- Free local ports **8080/tcp** and **15353/udp**.
- Linux or macOS. Everything is standard-library Python inside the containers, so the build needs no
  internet beyond pulling the pinned `python:3.11.9-slim-bookworm` base image once.

Verify your toolchain:

```bash
docker compose version
curl --version | head -1
dig -v 2>&1 | head -1          # or: nslookup -version
python3 --version
```

## Setup

From this `lab/` directory:

```bash
docker compose up -d --build
docker compose ps              # both pen210-m12-portal and pen210-m12-dns should be "Up"
```

Smoke test (you should be redirected — you are an unauthenticated client):

```bash
curl -s -o /dev/null -w '%{http_code} -> %{redirect_url}\n' http://localhost:8080/
#   302 -> http://localhost:8080/portal
```

The source is right here and short — `portal/app.py` and `dns/dns_server.py`. Try each exercise
**before** reading the source, since the code narrates the answers.

## Scenario / topology

You have associated to an open Wi-Fi network, "CoffeeNet", and received an IP. A gateway stands
between you and the internet and will not forward your traffic until you are authorized. A staff
**kiosk** device is already authorized. You have a single **guest voucher**, `GUEST-7F3A`, and you
want more than it grants.

```
   you (unauthorized)          CoffeeNet gateway                    "internet"
   de:ad:be:ef:00:01   --->    http://localhost:8080   --->   /protected/*  (flags)
                               (MAC allow-table +                /status  (walled garden)
                                unsigned session cookie)
                                      |
                                      +--- walled-garden DNS: udp 127.0.0.1:15353
                                           (answers pre-auth -> covert channel)

   already-authorized kiosk device:  aa:bb:cc:00:11:22
```

**How the gateway sees your identity:** a real gateway reads your MAC off your 802.11 frames. Locally,
you present it with the **`X-Client-MAC`** request header. Send no header and you are the unauthorized
device `de:ad:be:ef:00:01`. Setting that header is the lab's stand-in for `macchanger` on your own
adapter — see the mapping note at the end.

## Exercises

Work in order; the last one combines earlier skills. Record each flag and the control you abused — the
quiz in `answers/` refers back to them. Do **not** read `answers/` until you are done.

### Exercise 1 — Fingerprint the captive portal

Confirm you are behind a captive portal and map its behaviour, using only `curl`:

- Observe what an ordinary HTTP GET to `/` returns and where it sends you.
- Hit the OS captive-portal detection probe `/generate_204` and interpret the result.
- Enumerate which paths answer `200` **before** you authenticate (the walled garden): try at least
  `/`, `/portal`, `/terms`, `/status`, `/generate_204`, `/protected/flag`.

**Success condition:** you can state (a) the HTTP status and `Location` an unauthenticated GET `/`
returns, (b) what the `/generate_204` result tells you about your authorization state, and (c) the
list of paths reachable pre-authentication — and you can name what the gateway uses as your identity.

### Exercise 2 — Bypass the MAC allowlist

The gateway authorizes devices by MAC, and an authorized kiosk is already connected. Learn an
authorized MAC from the information the gateway exposes pre-auth, then use it to read the protected
resource at `/protected/flag` **without logging in or using a voucher**.

**Success condition:** you retrieve the flag from `/protected/flag` while presenting an authorized
MAC, and you can explain where you learned that MAC and why presenting it worked. Paste the flag.

### Exercise 3 — Forge a weak session token

Log in legitimately once with the guest voucher `GUEST-7F3A` and capture the session cookie the
gateway sets. Decode it, determine why it is insecure, then craft a cookie that grants a role you were
never issued and use it to read `/protected/admin`.

**Success condition:** you show the decoded contents of the issued guest cookie, explain the missing
protection, and retrieve the flag from `/protected/admin` using a cookie you forged (not one the
server gave you). Paste the flag.

### Exercise 4 — Walk out through the walled-garden DNS

The gateway answers DNS pre-authentication (so it can redirect you), leaving UDP open as a channel.
Query the lab resolver at `127.0.0.1:15353` for a `TXT` record and retrieve the data it hands back.

**Success condition:** you retrieve the flag from a DNS `TXT` answer using `dig` (or `nslookup`)
against the walled-garden resolver, and you can explain in one or two sentences how this single lookup
generalises to a full DNS tunnel (e.g. `iodine`). Paste the flag.

### Exercise 5 — Open the vault (chain the bypasses)

`/protected/vault` requires **both** an authorized MAC **and** an admin session — neither Exercise 2
nor Exercise 3 alone is sufficient. Combine them to retrieve the final flag.

**Success condition:** you retrieve the flag from `/protected/vault`, having first confirmed (from its
error messages) that each single control blocks you on its own. State which **one** control, if fixed,
would have broken the entire chain, and justify it. Paste the flag.

## Mapping to the real RF world (read me)

This lab is HTTP-and-DNS only so it is safe and reproducible. In a real assessment of a captive portal
on **your own** network:

- "Setting `X-Client-MAC`" ↔ changing your adapter's MAC with `macchanger`/`ip link` to match a MAC
  you observed on the air (Modules 05-06). Only ever against networks and clients **you own**; a MAC
  clone on a live network causes collisions and, against third parties, is illegal.
- "Reading `/status`" ↔ sniffing the channel to see which client MACs are associated and already
  authorized. The lab leaks it over HTTP as a faithful, offline stand-in.
- "Querying the lab resolver" ↔ pointing `iodine`/`dns2tcp` at the gateway's open DNS to tunnel real
  traffic.

## Teardown / reset

```bash
docker compose down            # stop and remove the containers and network
docker compose down --rmi local   # also remove the two built images
```

The allow-table lives only in memory, so to reset state (e.g. forget a MAC a voucher login added)
without a full rebuild:

```bash
docker compose restart portal
```

Re-running `docker compose up -d` gives an identical, deterministic environment every time.
