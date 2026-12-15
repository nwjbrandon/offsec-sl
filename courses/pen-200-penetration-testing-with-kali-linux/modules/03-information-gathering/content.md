# Information Gathering

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 03 · Level 200 (OSCP)

> Official description: *Use advanced ethical hacking techniques and tools like Nmap and Shodan to
> map target systems and discover exploitable vulnerabilities.*

Module 01 gave you the methodology and the legal frame; Module 02 taught you how to record what you
find. This module is where the engagement actually begins to move. **Information gathering** — recon
and enumeration — is the phase where you turn a line in a scope document into a concrete map of hosts,
ports, services, versions, users, shares and names. It is the phase that decides every later one: you
cannot exploit what you have not found, and on the OSCP exam the candidates who fail almost always
fail here, by scanning too shallowly and moving on before a host has given up everything it knows.

The discipline of this module is **thoroughness over speed**. We assume the prerequisites — TCP/IP,
Linux and Windows administration, a little scripting — and focus on *technique and method*: what to
ask each protocol, how to read what it answers, and how to keep a growing pile of facts organised so
nothing is lost. The one sentence to keep: **enumeration is not a step you finish, it is a loop you
re-enter every time you learn something new.**

## Learning objectives

By the end of this module you should be able to:

1. Distinguish **passive** from **active** reconnaissance, state the detection and legal trade-off
   between them, and sequence an engagement's recon accordingly.
2. Enumerate a target's **DNS** footprint — forward and reverse records, `MX`/`NS`/`TXT`, and a full
   **zone transfer (AXFR)** where misconfiguration allows it — and explain what WHOIS and OSINT add.
3. Drive **Nmap** deliberately: host discovery, full TCP and targeted UDP port scans, service and
   version detection, OS fingerprinting, and the **Nmap Scripting Engine (NSE)**, reading each flag's
   cost in time and noise.
4. Enumerate the classic network services — **SMB** (shares, users, OS), **SMTP** (banner, `VRFY`/
   `EXPN` user enumeration) and **SNMP** (default communities, system and process MIBs).
5. Perform **web enumeration basics** — headers, `robots.txt`, page source, directory and vhost
   discovery — and extract the facts a defender forgot to hide.
6. Consolidate findings into a running, source-cited **target map** that drives the vulnerability
   scanning and exploitation of later modules, and describe how defenders detect and limit all of the
   above.

## Background

### Passive versus active reconnaissance

Reconnaissance splits by whether you touch the target.

- **Passive recon** gathers information *without sending packets to the target's systems*. You query
  third parties and public records: DNS as served by registrars and resolvers, WHOIS databases,
  search engines, certificate transparency logs, job ads, social media, code repositories, and
  aggregators such as Shodan or Censys that scanned the internet for you. Because the target's own
  logs never see you, passive recon is effectively undetectable by the target — but it is also
  indirect and can be stale.
- **Active recon** sends packets to the target and reads the responses: ping sweeps, port scans,
  banner grabs, service enumeration, web crawling. It is far richer and current, but every packet is
  a potential log entry, IDS alert, or rate-limit trip.

```
          less data, lower risk  <--------------------->  more data, higher risk
          |                                                                     |
   WHOIS / registrar     Shodan/Censys        DNS lookups         nmap -sV / NSE / SMB / SNMP
   cert transparency     (someone else           (recursive        (you are talking directly
   job ads, OSINT         scanned it)             resolver)          to the target now)
          PASSIVE  ------------------------------|------------------------------  ACTIVE
                                        (the line you cross when
                                         packets reach the target)
```

The professional sequence is **passive first, then active**: learn everything you can for free and
undetected, use it to focus your active scanning, and only then start sending packets. On a
time-boxed engagement or exam, passive recon also stops you wasting active-scan time on hosts or
services that OSINT already told you are irrelevant.

> **Scope note for this module.** Real passive recon and tools like Shodan operate against real,
> third-party-owned data and systems. You must never run them against a person or organisation you
> are not authorised to test. The lab therefore **simulates** OSINT with a local dataset (a staff
> page served from your own container), so you practise the *harvesting and correlation skill*
> without ever touching a real target. Everything active in this module runs against containers you
> built and own.

### How enumeration compounds

Every fact you gather is a lead into another protocol. This is why enumeration is a loop:

```
   DNS/OSINT ──► hostnames, email format, "we run SMB + SNMP"
       │
       ▼
   nmap ──► open ports + versions ──► which services to enumerate
       │                                   │
       ▼                                   ▼
   web: robots.txt ──► /internal ──► version banner, "default admin enabled"
   smtp: VRFY ──────► validated usernames ─┐
   smb: shares ─────► files, more usernames │──► a user+password list and a target
   snmp: public ────► inventory, contacts ──┘     map that feeds vuln scanning (Module 04)
```

A username found over SMTP is a username to try over SMB; a hostname from a zone transfer is a new
host to scan; a version banner from the web server is a query for the exploit databases in Module 09.
None of this works if the facts are scattered — which is why the deliverable of recon is a single,
organised **target map**, not a terminal full of scrollback.

### The services you will meet, and what each one leaks

| Service | Port(s) | What good enumeration extracts |
|---------|---------|--------------------------------|
| DNS | 53/tcp+udp | Host inventory, mail/name servers, `TXT` policy records, full zone via AXFR |
| HTTP(S) | 80/443 and others | Server/framework versions, hidden paths, source comments, directories, vhosts |
| SMTP | 25/465/587 | Software banner, valid usernames via `VRFY`/`EXPN`, relay behaviour |
| SMB | 139/445 | OS and version, shares, files, users and groups, password policy |
| SNMP | 161/udp | System description, contacts, interfaces, running processes, installed software |

## Technique walkthroughs

Commands below are the ones you run from the Kali attacker in the lab. Target names are the lab's
(`pen200-m03-target`, `pen200-m03-dns`); against any other engagement you would substitute the
in-scope host or IP. Output is shown trimmed; match its *shape*, not exact version digits.

### 1. DNS enumeration and zone transfer

DNS is the cheapest map of an estate. Start with the record types that name infrastructure.

```bash
# What are the name servers and mail servers for the zone?
dig @pen200-m03-dns corp.lab NS +short
dig @pen200-m03-dns corp.lab MX +short
dig @pen200-m03-dns corp.lab TXT +short      # SPF/verification records leak tooling

# Resolve a specific host you learned from OSINT
dig @pen200-m03-dns intranet.corp.lab A +short
```

The jackpot is a **zone transfer (AXFR)**. A zone transfer is how a secondary name server copies the
whole zone from the primary; if the primary allows it from *anyone* (a common misconfiguration), it
hands you every record at once — including hosts that are not linked anywhere and would never be
guessed.

```bash
# Ask the authoritative server for the entire zone
dig @pen200-m03-dns corp.lab AXFR
```

Expected (trimmed): the full record set, including hosts like `vpn-admin` and `dev-staging` that no
forward lookup would have revealed, plus any `TXT` records. If AXFR is refused you will see
`Transfer failed` — then you fall back to guessing names (a wordlist with `dnsenum`/`gobuster dns`)
or to certificate-transparency OSINT.

### 2. WHOIS and OSINT (simulated locally)

WHOIS queries registrar and RIR databases for who owns a domain or IP block: registrant, name
servers, abuse contacts, allocation ranges. On a real engagement this is pure passive recon and tells
you which IP ranges are even in scope.

```bash
whois corp.lab            # domain registration (registrar, NS, contacts, dates)
whois 203.0.113.10        # IP -> which org owns the netblock (RIR data)
```

OSINT is the correlation of public footprint into attack-relevant facts. The skill is turning a staff
page into a **validated username list** using the organisation's own naming convention:

```bash
# In the lab this "public" data is a page you host locally. Harvest the names:
curl -s http://pen200-m03-target/team.html

# Pull emails and derive logins from a stated convention (first-initial+surname)
curl -s http://pen200-m03-target/team.html | grep -oE '[a-z.]+@corp\.lab'
```

From "Priya Natarajan / firstname.lastname@corp.lab / first-initial+surname" you derive both
`priya.natarajan@corp.lab` and the login `pnatarajan` — a list you will validate against SMTP and SMB
next. **Never** run these harvesting tools (`theHarvester`, Shodan queries, Google dorks) against a
real organisation you are not authorised to test.

### 3. Host discovery and port scanning with Nmap

Nmap is the backbone of active recon. Work from "is it up?" to "what exactly is it running?".

**Host discovery.** On a routed network you first find live hosts. On the lab's single target you can
skip discovery with `-Pn` (treat host as up), which also matters when ICMP is filtered:

```bash
nmap -sn 10.80.3.0/24            # ping sweep: which hosts answer (host discovery only)
```

**Full TCP port scan.** The single most common OSCP mistake is scanning only the default 1000 ports.
Scan **all 65535**, then version-scan the ones that are open:

```bash
# Stage 1: find every open TCP port fast (SYN scan needs root/NET_RAW).
nmap -p- --min-rate 1000 -Pn pen200-m03-target -oN target-allports.txt

# Stage 2: deep scan only the open ports (fast, and the detail you actually need).
nmap -p 25,80,139,445 -sV -sC -Pn pen200-m03-target -oN target-services.txt
```

Expected (trimmed):

```
PORT    STATE SERVICE     VERSION
25/tcp  open  smtp        CorpMail 3.2.1
80/tcp  open  http        Apache httpd 2.4.x ((Debian))
139/tcp open  netbios-ssn Samba smbd 4.x
445/tcp open  netbios-ssn Samba smbd 4.x
```

**UDP matters.** A TCP-only scan **misses SNMP entirely** — SNMP is UDP/161. UDP scanning is slow and
less reliable, so target the ports you expect:

```bash
nmap -sU -p 161 -sV -Pn pen200-m03-target
```

Key flags and what they cost:

- `-sS` SYN ("half-open") scan — fast, needs raw sockets (root/`NET_RAW`); `-sT` full-connect is the
  fallback when you lack privilege, slower and noisier in logs.
- `-sV` version detection — probes each open port to name the software and version. Essential; adds
  time.
- `-O` OS detection — fingerprints the TCP/IP stack. Less reliable through NAT/containers.
- `-sC` run the default NSE scripts — a safe, high-value first pass (see below).
- `-p-` all ports; `--min-rate`/`-T<0-5>` trade speed for stealth and reliability.
- `-oA base` save results in all three formats (normal/greppable/XML) — always save your scans.

### 4. The Nmap Scripting Engine (NSE)

NSE runs Lua scripts that go beyond "open/closed" to actually interrogate a service. Scripts live in
categories (`default`, `safe`, `discovery`, `auth`, `vuln`, `intrusive`, `exploit`); `-sC` is
shorthand for the `default` set. For enumeration you lean on `safe`/`discovery` scripts per service:

```bash
# SMB: list shares, OS, users, and the known protocol issues - all via NSE
nmap -p 445 --script "smb-os-discovery,smb-enum-shares,smb-enum-users" -Pn pen200-m03-target

# SMTP: what commands does it offer, and enumerate users
nmap -p 25 --script "smtp-commands,smtp-enum-users" -Pn pen200-m03-target

# HTTP: server header, title, and common paths
nmap -p 80 --script "http-headers,http-title,http-enum" -Pn pen200-m03-target
```

Find and read scripts locally before running them — know what a script does and whether it is
intrusive:

```bash
ls /usr/share/nmap/scripts/ | grep -E '^smb-'
nmap --script-help smb-enum-shares
```

### 5. SMB enumeration

SMB is a goldmine: OS and version, shares (often world-readable), users, groups and password policy.
Start anonymously (a "null session") and see how much the box volunteers.

```bash
# Protocol/OS and the share list, anonymously
nmap -p 445 --script "smb-os-discovery,smb-enum-shares" -Pn pen200-m03-target

# List shares with smbclient (null session: no username, blank password)
smbclient -L //pen200-m03-target/ -N

# Connect to an interesting share and pull files
smbclient //pen200-m03-target/public -N
smb: \> ls
smb: \> get notes.txt
smb: \> exit

# One-shot, non-interactive file read
smbclient //pen200-m03-target/public -N -c 'get notes.txt -'
```

For users and groups over the RPC layer:

```bash
rpcclient -U "" -N pen200-m03-target -c 'enumdomusers'      # null-session user list
enum4linux -a pen200-m03-target                              # all-in-one wrapper
```

Expected: the `public` share is readable with no credentials (the finding), `notes.txt` yields a
banner value, and user enumeration returns accounts such as `pnatarajan` and `svc-backup` — which
corroborate and extend the list you built from OSINT and SMTP.

### 6. SMTP enumeration

SMTP leaks two things: a software **banner** (free fingerprint) and, if `VRFY`/`EXPN` are enabled,
confirmation of which **usernames exist**. You can speak SMTP by hand with a raw TCP client:

```bash
nc -nv pen200-m03-target 25
220 appsrv01.corp.lab ESMTP CorpMail 3.2.1 (...)     # the banner (a fingerprint + sometimes a secret)
HELO attacker
VRFY pnatarajan           # 250 -> user exists
VRFY jbloggs              # 550 -> user unknown
EXPN all-staff            # expands a mailing list to its members
QUIT
```

The 250-vs-550 distinction is a username oracle: feed your OSINT-derived list to `VRFY` and keep the
ones that return `250`. The scripted equivalent:

```bash
smtp-user-enum -M VRFY -U users.txt -t pen200-m03-target        # or the nmap smtp-enum-users script
```

### 7. SNMP enumeration

SNMP (UDP/161) is frequently left on with a **default read community string** (`public`). With it,
you can walk the device's management information base (MIB) and read system descriptions, contacts,
network interfaces, running processes and even installed software — an inventory handed to you.

```bash
# Confirm the community and version work
snmpwalk -v2c -c public pen200-m03-target system

# Walk the whole tree (verbose) or target useful subtrees
snmpwalk -v2c -c public pen200-m03-target .1.3.6.1.2.1.1          # system group
snmpwalk -v2c -c public pen200-m03-target .1.3.6.1.2.1.25.4.2.1.2 # running processes

# Guess communities at scale if "public" fails
onesixtyone -c /usr/share/doc/onesixtyone/dict.txt pen200-m03-target
```

Expected: `sysDescr`, `sysContact` (`helpdesk@corp.lab`) and `sysLocation` come back — in the lab
`sysLocation` carries a planted value. Note: SNMP will not appear in a TCP scan, so you only find it
if you remembered to scan UDP (technique 3) or OSINT told you it was there.

### 8. Web enumeration basics

Before any web *attack* (Modules 05–07), enumerate what the server discloses for free.

```bash
# Response headers: server/framework, powered-by, cookies, redirects
curl -sI http://pen200-m03-target/

# Files that map the site for you
curl -s http://pen200-m03-target/robots.txt          # Disallow lines point at paths to check
curl -s http://pen200-m03-target/ | grep -iE 'generator|version|<!--'   # meta + source comments

# A path robots.txt named but linked nowhere
curl -s http://pen200-m03-target/internal/
```

`robots.txt` is not a security control — its `Disallow` entries are a signpost to the paths an admin
wanted hidden. Then brute-force content and virtual hosts:

```bash
gobuster dir -u http://pen200-m03-target/ -w /usr/share/wordlists/dirb/common.txt
feroxbuster -u http://pen200-m03-target/ -w /usr/share/wordlists/dirb/common.txt   # recursive
whatweb http://pen200-m03-target/                     # fingerprint the stack
```

Expected: the `generator` meta tag and the `/internal/` page disclose the application name, build
version and a banner value, plus a comment confirming a default admin account — exactly the facts
that seed vulnerability scanning and public-exploit lookups.

## Tools reference

| Tool | Purpose | Key flags | One-line example |
|------|---------|-----------|------------------|
| `dig` | DNS queries, zone transfer | record type, `+short`, `AXFR`, `@server` | `dig @ns corp.lab AXFR` |
| `host`/`nslookup` | Quick DNS lookups | record type | `host -t mx corp.lab ns` |
| `whois` | Domain/IP registration (passive) | — | `whois corp.lab` |
| `dnsenum`/`dnsrecon` | DNS brute force + AXFR attempt | `-w` wordlist | `dnsrecon -d corp.lab -n ns -a` |
| `nmap` | Port scan, versioning, OS, NSE | `-p- -sV -sC -sU -Pn -oA` | `nmap -p- -sV -oA scan host` |
| NSE scripts | Deep per-service enumeration | `--script`, `--script-help` | `nmap --script smb-enum-shares -p445 host` |
| `smbclient` | List/connect SMB shares | `-L`, `-N`, `-c` | `smbclient -L //host/ -N` |
| `rpcclient` | SMB RPC user/group enum | `-U "" -N`, `-c` | `rpcclient -U "" -N host -c enumdomusers` |
| `enum4linux(-ng)` | All-in-one SMB enumeration | `-a` | `enum4linux -a host` |
| `nc` (netcat) | Manual banner grab / protocol | `-nv` | `nc -nv host 25` |
| `smtp-user-enum` | SMTP user enumeration | `-M VRFY -U -t` | `smtp-user-enum -M VRFY -U u.txt -t host` |
| `snmpwalk` | Walk SNMP MIB tree | `-v2c -c <community>` | `snmpwalk -v2c -c public host system` |
| `onesixtyone` | SNMP community brute force | `-c dict` | `onesixtyone -c dict.txt host` |
| `curl` | HTTP headers, bodies, paths | `-s -I` | `curl -sI http://host/` |
| `gobuster`/`feroxbuster` | Directory & vhost discovery | `dir -u -w` | `gobuster dir -u http://host/ -w list` |
| `whatweb` | Web stack fingerprint | — | `whatweb http://host/` |

## Common pitfalls

- **Scanning only the top 1000 ports.** The service that owns the box is often on a high port. Use
  `-p-`. On the exam, re-run a full scan on every host you can reach.
- **Forgetting UDP.** SNMP, DNS, TFTP, SNMP-trap and others are UDP-only. A TCP-only sweep silently
  misses them. Do at least a targeted `-sU` on the usual suspects.
- **Stopping enumeration too early.** "Nothing exploitable on port 80" usually means "I did not read
  the source, robots.txt, or brute-force directories." Exhaust a service before moving on.
- **Not saving scan output.** Always `-oA`. You will want to grep the results later and you do not
  want to re-run a 20-minute scan.
- **Trusting a service's self-reported port.** `-sV` tells you a web server on 8443 is really HTTPS;
  the port number is a hint, not a fact.
- **Running intrusive NSE scripts blindly.** `vuln`/`intrusive`/`exploit`-category scripts can crash
  a service or alter state. Read `--script-help` first and respect scope.
- **Letting facts scatter.** Keep one running target map with a source for every fact. Unsourced
  "facts" waste time when they turn out to be guesses.
- **Doing real OSINT against the real world.** Shodan/`theHarvester`/Google dorking against a system
  or person outside your authorisation is out of scope and can be illegal. Simulate locally.

## Detection and mitigation

Recon is noisy, and defenders can see most active recon clearly — which is exactly why the
passive-first sequence matters to an attacker and why these controls matter to a defender.

**How defenders detect it**

- **Port scans** produce a tell-tale fan-out: one source touching many ports/hosts in a short window,
  lots of SYNs without completed handshakes (SYN scan), or connections to closed ports. IDS/IPS
  (Snort/Suricata), firewall logs, and host tools (`portsentry`, fail2ban-style thresholds) flag
  this. Netflow/Zeek `conn.log` shows the scanning pattern even without payload inspection.
- **DNS**: a successful `AXFR` is a single, obvious query type (`ANY`/`AXFR`) that a well-run server
  logs; a spike in `NXDOMAIN` responses betrays subdomain brute forcing.
- **SMB/SMTP/SNMP**: null-session share enumeration, a burst of `VRFY`/`EXPN` commands, and SNMP
  `GET`/`walk` traffic from an unexpected source are all logged by the respective services and stand
  out in SIEM correlation (e.g. Windows event IDs for anonymous logons).
- **Web**: `robots.txt`/`/internal` hits, 404 storms from directory brute forcing, and odd
  `User-Agent` strings (`gobuster`, `Nmap NSE`, `curl`) appear plainly in access logs and WAF alerts.

**How defenders limit it**

- **Reduce attack surface.** Close unused ports; do not expose SMB/SNMP/SMTP to untrusted networks;
  segment with firewalls so a scan from one segment cannot reach another.
- **Fix the specific misconfigurations this module exploited.** Restrict `allow-transfer` to known
  secondaries (kills open AXFR). Disable anonymous/null SMB sessions (`restrict anonymous`, require
  signing). Disable SMTP `VRFY`/`EXPN`. Replace default SNMP communities and prefer SNMPv3 with auth
  + privacy, or disable SNMP. Remove information-disclosing web content (`robots.txt` secrets, source
  comments, version banners, staging pages); set `ServerTokens Prod` / strip `Server` headers.
- **Rate-limit and alert.** Throttle connection attempts and failed logins; alert on scan signatures
  and on anomalous query types. Deploy canary/honeypot ports and accounts that should *never* be
  touched, so any touch is high-confidence malicious.
- **Minimise public footprint.** Treat the staff page, job ads and code comments as data an attacker
  will harvest; publish only what you must, and standardise on auth that a leaked username list
  cannot trivially defeat (MFA, lockout policy).

## Key takeaways

1. **Passive before active.** Harvest everything free and undetectable first, then aim your packets.
2. **Enumeration is a loop, not a checkpoint.** Every fact opens another protocol; re-scan whenever
   you learn something new, and exhaust each service before moving on.
3. **Scan all ports, and do not forget UDP.** `-p-` plus targeted `-sU`; then `-sV`/`-sC` the hits.
4. **Each protocol has a question it answers for free** — DNS: the map; SMB: shares/users/OS; SMTP:
   banner + valid users; SNMP: inventory; HTTP: versions and hidden paths.
5. **Default-and-forgotten is the recurring theme.** Open AXFR, null SMB sessions, `VRFY` enabled,
   the `public` SNMP community, staging web pages — recon is mostly finding what was left on.
6. **Organise as you go.** A sourced target map is the real deliverable; it drives Module 04's
   vulnerability scanning and Module 09's exploit hunting.

## Further reading

Public references only.

- RFC 1035 — *Domain Names: Implementation and Specification* (DNS, including zone transfer).
- RFC 5321 — *Simple Mail Transfer Protocol* (SMTP, including `VRFY`/`EXPN` semantics).
- RFC 1157 / RFC 3410–3418 — SNMP (v1 and the v3 framework).
- Nmap Reference Guide and NSE documentation — https://nmap.org/book/ and https://nmap.org/nsedoc/.
- OWASP Web Security Testing Guide — *Information Gathering* chapter (WSTG-INFO).
- MITRE ATT&CK — Reconnaissance tactic (TA0043): Active Scanning (T1595), Gather Victim Host
  Information (T1592), Search Open Technical Databases (T1596); Discovery tactic (TA0007): Network
  Service Discovery (T1046), Remote System Discovery (T1018).
- SANS / vendor hardening guides for BIND (`allow-transfer`), Samba (`restrict anonymous`, signing),
  net-snmp (SNMPv3) and Apache (`ServerTokens`).
