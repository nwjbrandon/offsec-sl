# Lab: The Metasploit Framework — exploit, post-exploit and pivot, end to end

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 16 · Level 200 (OSCP)

## Goal

Run the full Metasploit workflow against a range you own: find and brute the Tomcat Manager with an
**auxiliary** module, land a **Meterpreter** session with a real **exploit** module, run a **post**
module to collect a flag, build a payload with **msfvenom** and catch it with **multi/handler**, and
finally **pivot** through the compromised app server to read a flag off an internal host your Kali box
cannot reach directly.

You start with nothing but network access to one host (`appserver.lab:8080`). You finish holding three
flags:

```
File flag (post-exploitation on appserver)   /opt/flags/user.txt   ->  PEN200-M16-USER{...}
Env flag  (recovered with a post module)      $PEN200_M16_POST_FLAG ->  PEN200-M16-POST{...}
Pivot flag (internal host, via a route)        http://internal/flag.txt -> PEN200-M16-PIVOT{...}
```

This lab is **local, legal and self-contained**. Point Metasploit, msfvenom and nmap at **these three
containers only** — never at a third-party host, a public IP, a cloud login or any system you do not
own. Metasploit exploitation of someone else's system is a crime; the targets are local precisely so
you can practise freely.

| # | Exercise | What it proves | Success condition |
|---|----------|----------------|-------------------|
| 1 | Framework setup & recon | Navigate msfconsole and the database | Target host + Tomcat service recorded in a workspace; module located with `search` |
| 2 | Auxiliary: brute the Manager | Use an auxiliary module and its options | Manager creds `admin:tomcat` reported by `tomcat_mgr_login` |
| 3 | Exploit: get a session | Configure an exploit + reverse payload | A Meterpreter session on appserver; `getuid` returns the Tomcat user |
| 4 | Post-exploitation | Meterpreter + a post module | File flag read/downloaded **and** env flag recovered via `post/multi/gather/env` |
| 5 | msfvenom + multi/handler | Generate and catch a payload | A **second** session opened on appserver from a `msfvenom` ELF caught by `multi/handler` |
| 6 | Pivot with routes | `autoroute` + `portfwd`/SOCKS | Pivot flag read from `internal` through the appserver session |
| 7 | Capstone | Chain it unaided | All three flags from a clean range + a short written workflow with detections |

## Requirements

- **Docker** with the Compose v2 plugin:
  ```bash
  docker --version
  docker compose version
  ```
- About **1.5 GB disk** (Kali base + Tomcat/JDK + nginx images) and ~2 GB RAM free. No `--privileged`,
  no added capabilities, no host networking.
- Internet is needed to pull the base images and, **once**, to install the tooling inside the Kali
  container (`apt-get install metasploit-framework nmap curl`). After that the exercises run against
  local containers only.
- A text editor on your host for your deliverable, `msf-notes.md`. Record each module, the options you
  set, and the exact command that produced every flag.

## Setup

From this `lab/` directory:

```bash
./setup.sh
```

By hand:

```bash
docker compose up -d --build
docker compose ps        # pen200-m16-kali, -appserver, -internal should be "Up"
```

Get your attacker shell and install the tooling (one time, needs network):

```bash
docker exec -it pen200-m16-kali bash
apt-get update && apt-get install -y metasploit-framework nmap curl
```

From Kali the targets resolve by alias:

```
appserver.lab:8080     the Tomcat app server  (your first and only direct target)
internal.lab:80         UNREACHABLE from Kali  (pivot-only; backend network)
```

Optionally browse the Manager from your host (loopback only): `http://127.0.0.1:8080/manager/html`
(`admin` : `tomcat`).

> **Reproducibility / pinning.** The app server builds `FROM tomcat:9.0-jdk17-temurin` and the attacker
> uses `kalilinux/kali-rolling:latest`; both tags move over time. For a byte-for-byte build, pin
> digests (there is a commented example in `targets/appserver/Dockerfile`), e.g.
> `docker image inspect --format '{{index .RepoDigests 0}}' tomcat:9.0-jdk17-temurin`.

> **Why this is safe and inert.** The weaknesses are intentional and confined to the containers: the
> Tomcat Manager is exposed and its credentials are weak *inside the lab network only* (published to
> loopback for your browser); the `internal` host has no published port at all and exists only to be
> reached by pivoting; and every flag is a lab constant. Nothing listens on a routable interface.

## Network diagram

```
  Your host machine
  +-------------------------------------------------------------------------------+
  |  docker exec -it pen200-m16-kali bash   ---> attacker shell (msfconsole here)  |
  |  http://127.0.0.1:8080/manager/html     ---> Tomcat Manager (loopback only)    |
  |                                                                               |
  |  Docker Engine                                                                |
  |    frontend bridge: pen200-m16-frontend         backend bridge (internal):    |
  |    +--------------------------+                  pen200-m16-backend            |
  |    | pen200-m16-kali          |                  +--------------------------+  |
  |    |   attacker (msf, nmap)   |                  | pen200-m16-internal      |  |
  |    |   frontend ONLY          |                  |   nginx /flag.txt        |  |
  |    +------------+-------------+                  |   backend ONLY           |  |
  |                 | frontend                       +------------+-------------+  |
  |    +------------v--------------------------------------------+ |  backend      |
  |    | pen200-m16-appserver  (Tomcat 9, weak Manager)         +-+               |
  |    |   on BOTH networks  <- your pivot point                |                 |
  |    |   /opt/flags/user.txt   $PEN200_M16_POST_FLAG          |                 |
  |    +--------------------------------------------------------+                 |
  |                                                                               |
  |  In scope: THESE THREE containers only. Internet/LAN/public IPs are OUT.      |
  +-------------------------------------------------------------------------------+
```

Kali can reach **appserver** but not **internal**. Only a session on appserver (which sits on both
networks) gives you a route to internal — that is the pivot.

## Exercises

Do them in order; each builds on the last, and the capstone combines all of them. Run msfconsole from
the Kali container. Find your Kali frontend IP (your `LHOST`) with `ip -4 addr show eth0` inside the
container. Record every module, option and flag in `msf-notes.md` on your host. Do not read `answers/`
until you have attempted all seven.

### Exercise 1 — Framework setup and reconnaissance

Start the database (`msfdb init`), launch `msfconsole -q`, confirm `db_status`, and create a workspace
for this engagement. Scan the app server into the database (`db_nmap -sV appserver.lab -p 8080`), then
confirm what you found with `hosts` and `services`. Use `search` to locate the Tomcat Manager modules
and read the exploit's `info`.

- **Success condition:** `msf-notes.md` records (a) the workspace name and `db_status` output, (b) the
  `services` entry showing Tomcat on 8080, and (c) the full module path of both the Manager *login*
  auxiliary module and the Manager *upload* exploit module, with the exploit's **rank** from `info`.

### Exercise 2 — Auxiliary module: brute-force the Manager login

Without any payload, use the Tomcat Manager login auxiliary module to recover valid management
credentials. Point it at `appserver.lab:8080` and feed it the provided `/opt/wordlists/users.txt` and
`/opt/wordlists/passwords.txt`. Set it to stop on the first success.

- **Success condition:** the module reports **`Login Successful: admin:tomcat`**, and your notes list
  every option you had to `set` and why each was required (per `show options`).

### Exercise 3 — Exploit module: land a Meterpreter session

Use the Tomcat Manager **upload** exploit. Set the target, the credentials from Exercise 2, a
**reverse** Java Meterpreter payload, and `LHOST` = your Kali frontend IP. Verify with `show options`
that nothing required is blank, then run it.

- **Success condition:** `sessions -l` shows one open **meterpreter** session to appserver; from that
  session `getuid` returns the Tomcat service user and `sysinfo` shows a Linux host. Your notes give
  the exact payload name and explain why a *reverse* payload is the right choice here.

### Exercise 4 — Post-exploitation: file flag and a post module

From the Meterpreter session, retrieve the **file flag** at `/opt/flags/user.txt` (read it with `cat`
and `download` a copy to Kali). Then background the session and run the post module
`post/multi/gather/env` against it to recover the **environment-variable flag**.

- **Success condition:** `msf-notes.md` contains both `PEN200-M16-USER{...}` (from the file) and
  `PEN200-M16-POST{...}` (from the env var, shown in the post module's output), each with the exact
  command that produced it. Note which Meterpreter command you would use to get the env var manually.

### Exercise 5 — msfvenom and multi/handler

Generate a **standalone** staged Linux x64 Meterpreter reverse-TCP payload with `msfvenom` as an ELF
(`LPORT` different from Exercise 3, e.g. 5555). Start `exploit/multi/handler` with a payload that
matches it **exactly**, backgrounded as a job. Deliver the ELF to the app server **through your
existing session** (`upload`, then execute it), and catch the new session.

- **Success condition:** a **second** meterpreter session opens on appserver, visible in `sessions -l`
  alongside the first, caught by your handler. Your notes include the full `msfvenom` command, the
  handler payload/LHOST/LPORT, and a one-line statement of why the handler payload must match the
  generated payload.

### Exercise 6 — Pivot to the internal host with Metasploit routes

The `internal` host (backend network) is unreachable from Kali — prove it first (`curl
http://internal.lab/` from the Kali shell fails / does not resolve a route). Using your appserver
session, add a route to the backend subnet (`autoroute`), discover the internal host and its web port
with an auxiliary port scanner through the route, then bring the service to a host tool using either
`portfwd` (to Kali loopback) or the `auxiliary/server/socks_proxy` + `proxychains`. Read the flag.

- **Success condition:** you retrieve `PEN200-M16-PIVOT{...}` from `http://<internal>/flag.txt`
  **through the pivot**, and your notes show (a) the route you added and `autoroute -p` confirming it,
  (b) the internal IP/port the scan found, and (c) the exact `portfwd`/`proxychains` command that read
  the flag. Note that the route is framework-only until forwarded/proxied.

### Exercise 7 — Capstone: full chain, unaided

Reset the range (`./teardown.sh && ./setup.sh`) so no earlier sessions, routes or uploads remain. From
a clean start, chain the whole workflow — recon → auxiliary brute → exploit → post module → msfvenom +
handler → pivot — and collect **all three flags** without re-reading your per-exercise notes. Then
write the engagement-style summary a report would need.

- **Success condition:** `msf-notes.md` ends with (a) the command trail that produced all three flags
  from a clean range; (b) a short table mapping each stage to its Metasploit module/command and the
  **MITRE ATT&CK technique ID** it maps to (at least: public-facing app exploitation, command/scripting
  execution, proxy/tunnelling); and (c) one concrete **remediation** per stage (restrict/undeploy the
  Manager, strong creds + lockout, least-privilege service account, egress filtering, segmentation).

## Teardown

```bash
./teardown.sh            # stop and remove the containers and networks (docker compose down)
./teardown.sh --purge    # also delete the built app-server image to reclaim disk
```

Your `msf-notes.md` lives on your host, so teardown does not touch it — keep it as proof you completed
the module. Re-running `./setup.sh` always gives a clean, freshly-built range. Inside msfconsole,
`sessions -K` kills all sessions and `route flush` clears routes if you want to reset without
rebuilding.
