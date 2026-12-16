# Lab: Information Gathering and Enumeration

Course: SEC-100 (Cybersecurity Essentials) · Module 18
Companion to `../content.md`. Do not open `../answers/` until you have tried every exercise.

## Goal

You have a signed, in-scope engagement against **Northstar Widgets'** small lab environment: three
hosts on the network `172.28.0.0/24`. You will perform active reconnaissance from an attacker
workstation that sits on the same network — discover the live hosts and their open ports, identify
the service **versions**, enumerate each service (HTTP, a banner service, and SMB), recover four
planted flags that prove you reached the right place, and assemble everything into a **target map**.
Finally you verify your findings with `check.py` to earn a completion marker.

Everything runs inside a self-contained Docker network. Nothing is published to your host or your
LAN, and the attacker box can only reach the three lab targets — so you physically cannot scan
anything out of scope.

> **AUTHORISED TARGETS ONLY.** The only legal targets for these commands are the lab containers
> (`172.28.0.0/24`, or the names `target-web` / `target-svc` / `target-smb`). The techniques here —
> port scanning, banner grabbing, directory brute-forcing — are detectable and, against systems you
> do not own or have written permission to test, illegal. Never aim these tools outside this lab.

## Requirements

- Docker with the `docker compose` plugin. Check with `docker compose version`.
- ~1 GB disk for the images; negligible CPU/RAM. First `build` needs internet to pull the pinned base
  images and packages; after that it runs offline.
- No tools needed on your host — the `attacker` container carries nmap, curl, whatweb, gobuster,
  smbclient, dig and nc.

Files in this `lab/` directory:

| File | Purpose |
|------|---------|
| `docker-compose.yml` | Brings up the three targets + the attacker box on a private network |
| `attacker/Dockerfile` | The recon workstation image (all the tools) |
| `web/` | nginx target content + config (HTTP enumeration surface) |
| `svc/banner_server.py` | The banner service on port 2121 |
| `smb/` | Samba target: Dockerfile, `smb.conf`, and the share contents |
| `wordlists/common-dirs.txt` | Small wordlist for the directory brute-force exercise |
| `check.py` | Verifies the four flags and prints the completion marker |
| `answers-template.txt` | Where you record findings per exercise |
| `targets-template.md` | The target-map deliverable to fill in |

## Setup

From this `lab/` directory:

```
docker compose build          # build the attacker + smb images (first run, needs internet)
docker compose up -d          # start the three targets and the attacker box
docker compose ps             # target-web, target-svc, target-smb, attacker should all be Up
```

Open a shell on the attacker workstation — you will run everything from here:

```
docker compose exec attacker bash
```

Sanity check that you can see the network and that your tools work (still inside the attacker shell):

```
nmap --version
ping -c1 target-web
```

Copy the deliverable template so you can fill it in (from your host, in this directory):

```
cp targets-template.md target-map.md
```

## Network diagram

```
                      Docker bridge network  labnet  (172.28.0.0/24)
   ┌──────────────────────────────────────────────────────────────────────┐
   │                                                                        │
   │   attacker            target-web           target-svc      target-smb  │
   │   172.28.0.40         172.28.0.10          172.28.0.20     172.28.0.30 │
   │   nmap/curl/          nginx 1.27.3         LabFTP banner    Samba       │
   │   whatweb/gobuster    :80  http            :2121  tcp       :445  smb   │
   │   smbclient/dig/nc    robots.txt,          FLAG3 in         anon share  │
   │        │              dir listing,         the banner       "public"    │
   │        │              FLAG1 + FLAG2                          FLAG4       │
   │        └────── scans / enumerates ─────────────────────────────────►    │
   │                                                                        │
   └──────────────────────────────────────────────────────────────────────┘
      No ports are published to the host. The attacker box is the only entry
      point, and it can reach ONLY these three targets. Out-of-scope scanning
      is impossible by construction.
```

## Exercises

Run everything from inside the attacker shell (`docker compose exec attacker bash`). Record your work
in `answers-template.txt` and build up `target-map.md`. Each exercise has a measurable success
condition. There are **no solutions here** — see `../answers/` only after you have tried.

### Exercise 1 — Host discovery and port scanning

Before you scan ports, find out which hosts are alive, then scan them.

1. Run a host-discovery (ping) sweep of the scope: `nmap -sn 172.28.0.0/24`.
2. For each live target, scan **all** TCP ports (not just the top 1000) and save the output with
   `-oA`. Decide whether to use a SYN scan (`-sS`) or a connect scan (`-sT`) and note why.

**Success:** you identify the three live targets (`172.28.0.10`, `.20`, `.30`) and list every open
TCP port: **80** on target-web, **2121** on target-svc, and **139/445** (at least 445) on target-smb.
Record them in `answers-template.txt`.

### Exercise 2 — Service and version detection

Open ports are only half the story; you need versions. Run nmap's version detection (`-sV`) and
default scripts (`-sC`) against each target's open ports.

**Success:** your notes name the product and version for each service: the web server's exact nginx
version, the banner service's product/version string, and the SMB server's software (and its
server-string version). These versions are what a vulnerability lookup would start from.

### Exercise 3 — Banner grabbing

One service announces itself the instant you connect. Connect to `target-svc` on its port by hand and
read what it sends (try `nc` and/or `curl`), without relying on nmap this time.

**Success:** you retrieve the banner and extract **FLAG3** (format `SEC100{...}`) from it, and you can
state the product/version the banner advertises. Record FLAG3.

### Exercise 4 — HTTP enumeration

Enumerate the web server at `target-web`:

1. Read the response headers (`curl -I`) and note the `Server:` version.
2. Fingerprint the stack with `whatweb`.
3. Read `robots.txt`. It lists two `Disallow` paths — visit both. One exists (and is browsable because
   directory listing is on); the other does not.

**Success:** you identify which disallowed path exists, browse it, and recover **FLAG2** from the file
inside it. Note in your answers which path 404'd — proof that `robots.txt` entries are hints, not
guarantees. Record FLAG2 and the Server version.

### Exercise 5 — Directory brute-forcing

`robots.txt` did not mention everything. There is a directory that is **not linked from any page and
not in robots.txt**. Use `gobuster dir` against `target-web` with the provided wordlist
(`/work/wordlists/common-dirs.txt`) to discover it, then browse it (directory listing is enabled).

```
gobuster dir -u http://target-web/ -w /work/wordlists/common-dirs.txt -t 20
```

**Success:** gobuster reveals a hidden directory; you browse it and recover **FLAG1**. Record the
directory name and FLAG1. (Keep thread count reasonable — this is intentionally noisy active recon,
and in the real world it only ever runs against authorised hosts.)

### Exercise 6 — SMB enumeration

Enumerate the SMB server at `target-smb`:

1. List the shares anonymously with `smbclient -N -L //target-smb/`.
2. Note the server string/version (from the share listing or `nmap -p445 --script smb-os-discovery`).
3. Connect to the readable share with no password and read the file inside it.

**Success:** you list the `public` share, connect anonymously, and recover **FLAG4** from the file in
it. Record the share name, the SMB server version string, and FLAG4.

### Exercise 7 — Capstone: build the target map and verify

Pull everything together.

1. Complete `target-map.md` (copied from `targets-template.md`): for each of the three hosts, fill in
   the open ports, service + version, the notable findings/misconfigurations, and the leads each gives
   you for the next phase.
2. Verify your four flags with the grader (from the attacker shell or your host, in this directory):

```
python3 -I check.py 'SEC100{...}' 'SEC100{...}' 'SEC100{...}' 'SEC100{...}'
```

**Success:** `check.py` prints `4 / 4 flags correct` and a completion marker of the form
`SEC100-RECON-...`. Your `target-map.md` lists all three hosts with ports, versions, and at least one
lead per host. Record the marker in both `answers-template.txt` and your target map. That map is the
deliverable — treat it as what you would hand a client or carry into Module 19.

## Teardown / reset

From this `lab/` directory, stop and remove everything (no state is persisted):

```
docker compose down
```

To also remove the images this lab built and reclaim the disk:

```
docker compose down --rmi local
```

Your own notes (`answers-template.txt`, `target-map.md`) stay on disk — delete them yourself if you
want a clean slate. Nothing was ever installed on your host or exposed to your LAN.

> Reminder: the moment you leave this lab, the "authorised targets only" rule still applies. The next
> network you scan must be one you own or have explicit written permission to test.
