# Lab: Information Gathering — enumerate a local, purpose-built recon range

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 03 · Level 200 (OSCP)

## Goal

Run a full information-gathering pass against a small network **you build and own**, and come out
with a sourced **target map**: every open port, the service and version behind it, the DNS inventory,
the users and shares, and five planted flag values that prove you reached each service. You practise
the exact loop the module teaches — simulated OSINT, DNS, Nmap, then SMB/SMTP/SNMP/web enumeration —
without ever touching a system you do not own.

Everything is **local, legal and self-contained**. Three containers sit on one private Docker
network: a pinned **Kali attacker**, a purpose-built **target** (`appsrv01`, running SMTP/HTTP/SMB/
SNMP), and a small **DNS server** (`ns1`, serving a fake `corp.lab` zone). No service is published to
your host or LAN. You point tools at `pen200-m03-target` and `pen200-m03-dns` and **nothing else,
ever**. The "OSINT" in Exercise 1 is a staff page served from your own container — a stand-in for a
real public footprint, so the skill is real but no real person or org is touched.

## Requirements

- **Docker** with the Compose v2 plugin:
  ```bash
  docker --version
  docker compose version
  ```
  Docker Desktop on Windows/macOS, Docker Engine on Linux.
- About **3 GB of disk** (Kali image + a Debian base built twice) and a few hundred MB of RAM.
- A text editor on your host. You will keep one file on your host: `target-map.md`, your deliverable.
  Record every fact with the command that produced it.

## Setup

From this `lab/` directory:

```bash
./setup.sh
```

The script builds the `target` and `dns` images from the pinned Debian base, pulls Kali, and starts
all three on the private network. By hand:

```bash
docker compose up -d --build
docker compose ps        # pen200-m03-kali, pen200-m03-target, pen200-m03-dns all "Up"
```

Enter the attacker and install the tooling (the base Kali image is minimal):

```bash
docker exec -it pen200-m03-kali bash
# inside Kali:
apt-get update && apt-get install -y nmap dnsutils whois smbclient snmp \
    netcat-traditional curl gobuster
# enum4linux / smtp-user-enum / onesixtyone are optional extras:
apt-get install -y enum4linux smtp-user-enum onesixtyone 2>/dev/null || true
```

Give the services ~15 seconds after startup (Samba and the SMTP responder take a moment). A quick
sanity check from inside Kali:

```bash
getent hosts pen200-m03-target pen200-m03-dns
curl -s -o /dev/null -w '%{http_code}\n' http://pen200-m03-target/      # expect 200
```

> **Reproducibility / pinning.** The `target` and `dns` images build from
> `debian:bookworm-20241202-slim` (a date-pinned base), so rebuilds are stable. The Kali tag is
> `latest` — a *rolling* release that moves over time. For an exactly reproducible attacker, pin its
> digest:
> ```bash
> docker image inspect --format '{{index .RepoDigests 0}}' kalilinux/kali-rolling:latest
> # put the ...@sha256:<hash> into docker-compose.yml's kali "image:" field
> ```

## Network diagram

```
  Your host machine (Windows / macOS / Linux)
  +----------------------------------------------------------------------+
  |  Docker Engine                                                       |
  |                                                                      |
  |   private bridge network: pen200-m03-recon   (nothing published)     |
  |                                                                      |
  |   +------------------------+      +-------------------------------+   |
  |   | pen200-m03-kali        |      | pen200-m03-target (appsrv01)  |   |
  |   | ATTACKER (Kali)        |----->|  25/tcp  smtp                 |   |
  |   | you drive the test     |      |  80/tcp  http                 |   |
  |   +------------------------+      | 139,445  smb                  |   |
  |            |                      | 161/udp  snmp                 |   |
  |            |                      +-------------------------------+   |
  |            |                      +-------------------------------+   |
  |            +--------------------->| pen200-m03-dns (ns1)          |   |
  |                                   |  53 tcp+udp  zone corp.lab    |   |
  |   docker exec -it pen200-m03-kali bash  +------------------------+    |
  +----------------------------------------------------------------------+

  In scope: pen200-m03-target and pen200-m03-dns ONLY. The Docker host, your
  LAN, the internet and any public IP are OUT of scope.
```

## Exercises

Do them in order; each feeds the next. Record every answer — with the exact command that produced it
— in `target-map.md` on your host. "Success condition" is how you know you are done. There are **five
flag values** of the form `FLAG-<SERVICE>-<hex>` planted across the services; collecting all five is
the capstone. Do not read `answers/` until you have attempted all seven.

### Exercise 1 — Simulated OSINT: build a username list (passive-style, do this first)

Before scanning, harvest the target's "public footprint". In this lab that footprint is a staff page
served locally. Pull it, extract the people and email addresses, and apply the stated naming
convention to derive login names.

- **Success condition:** `target-map.md` contains a `users.txt`-style list of at least **three**
  derived login names and their email addresses, plus a one-line note of the email/login **convention**
  you inferred, each backed by the command that produced it. (You will validate this list in
  Exercises 5 and 6.)

### Exercise 2 — DNS enumeration and zone transfer

Query the lab nameserver for the `corp.lab` zone's infrastructure records, then attempt a full zone
transfer. One record in the zone is a flag.

- **Success condition:** `target-map.md` records the zone's **NS** and **MX** hosts, and the result of
  an **AXFR** against `pen200-m03-dns` listing the full zone — including at least one host that no
  single forward lookup would have revealed. Capture the **DNS flag** (`FLAG-DNS-...`) from the zone's
  `TXT` data.

### Exercise 3 — Host discovery and a full TCP port scan

From Kali, scan the target for **every** open TCP port (not just the default 1000). Record exactly
which ports are open.

- **Success condition:** `target-map.md` lists the complete set of open **TCP** ports on
  `pen200-m03-target`, produced by an all-ports scan, with the scan saved to a file. State explicitly
  how many ports are open and which they are.

### Exercise 4 — Service and version detection

Version-scan the open ports you found and identify the software and version behind each. Then reason
about what a TCP-only scan did **not** show you.

- **Success condition:** `target-map.md` maps each open TCP port to a **service and version string**
  (e.g. the HTTP server and its version, the SMTP software, the SMB/Samba version). In a one-line note,
  name the service you know (from Exercise 1's footprint) is running that will **not** appear in any
  TCP scan, and say which scan type is needed to find it.

### Exercise 5 — SMB enumeration

Enumerate the SMB service anonymously: list its shares, identify which one an unauthenticated user can
read, pull the file inside it, and enumerate local users.

- **Success condition:** `target-map.md` records (a) the list of **shares**, (b) which share is
  readable with **no credentials** and why that is a finding, (c) the **SMB flag** (`FLAG-SMB-...`)
  read from a file in that share, and (d) at least two **usernames** returned by SMB user enumeration,
  noting which ones also appeared in your Exercise 1 OSINT list.

### Exercise 6 — SMTP and SNMP enumeration

Two services, two classic leaks. For SMTP, grab the banner and use it to prove which of your
Exercise 1 usernames are real. For SNMP, confirm the default community and walk the system MIB.

- **Success condition:** `target-map.md` records: (a) the **SMTP banner**, which contains the **SMTP
  flag** (`FLAG-SMTP-...`); (b) at least one username your Exercise 1 list that SMTP **confirms** as
  valid and one it **rejects**, with the responses that distinguish them; (c) the **SNMP community**
  string that works and the **SNMP flag** (`FLAG-SNMP-...`) read from a system MIB value.

### Exercise 7 — Web enumeration and the consolidated target map (capstone)

Enumerate the web service for disclosed facts, then pull everything together. Read the response
headers, `robots.txt` and page source; follow the trail to a staging path that leaks the application
build banner; and finish your target map.

- **Success condition:** `target-map.md` is a complete, sourced map that contains: every open port
  with its service and version (Ex. 3–4), the DNS inventory (Ex. 2), the SMB shares and users (Ex. 5),
  the SMTP and SNMP findings (Ex. 6), and the **web flag** (`FLAG-WEB-...`) extracted from the staging
  page that `robots.txt` pointed at. All **five flags** are present and each is attributed to the
  command and service it came from. End with a 3–5 line summary of the top findings a defender should
  fix first.

## Teardown

```bash
./teardown.sh            # or:  docker compose down
```

To also delete the locally built images and the Kali image and reclaim disk:

```bash
./teardown.sh --purge    # or:  docker compose down && \
                         #      docker rmi pen200-m03-target:1.0 pen200-m03-dns:1.0 \
                         #                 kalilinux/kali-rolling:latest
```

Your `target-map.md` lives on your host, so teardown does not touch it — keep it as the proof you
completed the module and as the input to Module 04 (Vulnerability Scanning).
