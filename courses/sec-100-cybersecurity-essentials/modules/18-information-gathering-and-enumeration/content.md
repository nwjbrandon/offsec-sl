# Information Gathering and Enumeration

Course: SEC-100 (Cybersecurity Essentials) · Module 18 · Level 100 (OSCC-SEC)
Previous: Penetration Testing Process · Next: Understanding Web Attacks

Every engagement begins the same way: before you can test a target you have to *understand* it. What
hosts exist, what services they run, which versions, what those services reveal about the
organisation behind them. This phase is called **information gathering**, **reconnaissance** (recon),
or **enumeration**, and it is the single highest-value activity in offensive security — not because it
is glamorous, but because an attacker who maps the target thoroughly finds the one forgotten service,
the one outdated version, the one exposed file that the rushed attacker walks straight past. This
module teaches you to build that map methodically and, just as importantly, *legally*.

> Scope note: Module 17 placed recon inside the wider penetration-testing process (scoping,
> exploitation, reporting); this module drills into the recon phase itself. Module 19 takes the web
> findings you gather here and turns them into web attacks, and Module 20 does the same for endpoints.
> We stop at the point of *knowing* the attack surface — we do not exploit anything here.

> **Read this before you run a single command.** Scanning and enumerating a computer system you do
> not own or have **explicit written authorisation** to test can be a criminal offence in most
> jurisdictions (for example the US Computer Fraud and Abuse Act and the UK Computer Misuse Act), and
> it will get you banned from networks and platforms. Port-scanning "just to look" is not harmless
> and not anonymous. Every command in this course runs against **your own lab** — the local Docker
> network you build in the lab, local VMs, or software you are licensed to test. Never point these
> tools at a random internet host, your employer's network without a signed scope, your ISP, a
> university, or any system that is not explicitly in scope. "Authorised targets only" is the first
> rule of the trade, not a footnote.

## Learning objectives

By the end of this module you should be able to:

1. Distinguish **passive** from **active** reconnaissance and explain the trade-off between stealth
   and completeness, and the legal/ethical boundary each one sits on.
2. Describe the main **OSINT** sources — WHOIS, DNS records, certificate transparency, search-engine
   dorking, public code repositories, document metadata, and social media — and the ethics of using
   them.
3. Run **nmap** to perform host discovery and port scanning, choosing appropriately between TCP
   connect and SYN scans, and enabling service/version detection (`-sV`) and default scripts (`-sC`),
   with sensible timing and output options.
4. **Enumerate services**: grab banners, enumerate an HTTP server (with `curl`, `whatweb`, and
   directory brute-forcing via `gobuster`), enumerate SMB shares, and query DNS.
5. Assemble findings into a **target map / attack surface** and document them so another tester (or a
   defender reading the report) can reproduce and act on them.
6. Explain how reconnaissance **looks from the defender's side** — what scanning leaves in the logs,
   how to detect it, and how to reduce the attack surface that recon feeds on.

## Background

### The goal: an attack surface map

The product of reconnaissance is not a shell or a stolen file — it is *knowledge*, organised. By the
end you want a **target map**: a structured inventory of everything reachable and everything it tells
you. For a single host that typically means:

```
   TARGET: 172.28.0.10  (target-web)
   ├─ 80/tcp   http    nginx 1.27.3         ← version → known-CVE lookup
   │    ├─ robots.txt  → /internal-notes/   ← disclosed path
   │    ├─ dir listing enabled              ← misconfiguration
   │    └─ /backup-config/ (brute-forced)   ← hidden content
   ├─ 2121/tcp ftp?    "LabFTP 3.4.1"        ← banner → version
   └─ notes: directory listing on, verbose Server header
```

Each line is a lead for the next phase. The **attack surface** is the sum of all the points where an
attacker could interact with the target — every open port, every input, every exposed file. Recon
measures it; defence tries to shrink it (see Detection and mitigation).

### Passive vs active reconnaissance

Reconnaissance splits into two modes by whether you *touch the target directly*.

- **Passive recon** gathers information **without sending traffic to the target's own systems**. You
  query third parties who already hold data about the target: domain registries, DNS operators,
  certificate logs, search engines, the target's own public social media and code repositories. From
  the target's point of view nothing unusual happened — you never knocked on their door. Passive recon
  is quiet and low-risk, but it only sees what is already public.
- **Active recon** sends packets *to the target* and observes the responses: pinging hosts, scanning
  ports, grabbing banners, brute-forcing directories. It is far more complete — you learn exactly what
  is running right now — but it is **detectable** (it shows up in the target's logs and may trip
  alerts) and it is the part that unambiguously requires authorisation.

```
   PASSIVE                                 ACTIVE
   you ──query──► registry/DNS/CT/Google    you ──packets──► TARGET
         ◄─data──  (3rd parties)                  ◄─responses── (the target itself)
   target sees nothing                      target can see and log you
```

A real engagement moves passive → active: you learn the domains and IP ranges passively, confirm
scope, then scan the in-scope hosts. **The legal line is firm on the active side**: passive lookups of
public data are generally fine; sending traffic to a system is "accessing" it, which needs permission.

### OSINT: open-source intelligence (awareness and ethics)

OSINT is the discipline of collecting intelligence from publicly available sources. For a beginner the
goal is *awareness* — knowing what is out there and what it leaks — more than mastery of every tool. The
major sources:

- **WHOIS.** Registration records for a domain or IP range: registrar, creation/expiry dates, name
  servers, and sometimes an organisation or contact (now usually hidden behind privacy services or
  redacted under GDPR). Tells you who owns what and hints at IP ranges to scope. Tool: `whois
  example.com`.
- **DNS records.** The domain name system maps names to addresses and more. Useful record types: **A**
  / **AAAA** (host → IPv4/IPv6), **MX** (mail servers), **NS** (name servers), **TXT** (SPF, domain
  verification strings — often leak which SaaS products a company uses), **CNAME** (aliases),
  **SOA** (zone admin). Enumerating hostnames (subdomains) expands the target list. Tools: `dig`,
  `nslookup`, `host`.
- **Certificate transparency (CT) logs.** Every TLS certificate a public CA issues is published to
  append-only CT logs. Searching them (e.g. via crt.sh) reveals **subdomains** an organisation has
  certificates for — including internal-sounding names like `vpn.`, `dev.`, `jenkins.` that never
  appear in a menu. CT is one of the richest *passive* subdomain sources.
- **Search engines and "Google dorking".** Search operators narrow results to exactly what you want:
  `site:example.com` (only that domain), `filetype:pdf` (specific file types), `intitle:"index of"`
  (exposed directory listings), `inurl:admin`. Dorking surfaces exposed documents, login pages, and
  configuration files that were never meant to be indexed. (The same operators power Shodan/Censys,
  which index *services* rather than pages — treat anything they show as still requiring authorisation
  before you touch it.)
- **Public code and repositories.** GitHub, GitLab and the like often contain an organisation's code —
  and, through mistakes, hard-coded API keys, passwords, internal hostnames and infrastructure
  details. Commit history preserves secrets even after they are "deleted" from the latest version.
- **Metadata.** Office documents, PDFs and images published on a website carry metadata: author names
  (→ usernames/email format), software versions, and sometimes internal file paths or GPS coordinates
  in photos. Tools like `exiftool` extract it.
- **Social media and people.** Employee LinkedIn profiles reveal the tech stack ("experience with
  Palo Alto, Splunk, AWS"), org structure, and names used to craft phishing (Module 28). This is also
  where **ethics** bite hardest.

**The ethics of OSINT.** Public does not mean consequence-free. Collect only what is in scope and
relevant to the engagement; do not hoard personal data about individuals; never use found credentials
or pivot into private accounts (that crosses from passive recon into unauthorised access); and respect
privacy law. The professional standard is *minimal, purposeful, documented* collection — you should be
able to justify every item you gathered and why.

### Active recon: host discovery and port scanning

Once you have an authorised set of hosts, active recon answers three questions in order:

1. **Which hosts are alive?** — *host discovery* (a.k.a. a ping sweep).
2. **Which ports are open on each?** — *port scanning*.
3. **What is running on those ports, and which version?** — *service and version enumeration*.

A **port** is a 16-bit number (0–65535) identifying a service endpoint on a host (Module 10). A port
can be **open** (a service is listening and accepting connections), **closed** (nothing listening; the
host actively refuses), or **filtered** (a firewall is dropping the probe, so you get no answer —
Module 12). Distinguishing these three states is most of what a port scanner does.

**TCP connect vs SYN scans.** TCP connections are established with a three-way handshake: `SYN` →
`SYN/ACK` → `ACK` (Module 10). Scanners exploit this:

- **TCP connect scan (`nmap -sT`)** asks the operating system to make a *full* connection to each
  port. If the OS reports success, the port is open. It needs no special privileges (any user can do
  it), but every successful connection is a complete session the target's application is likely to
  **log**, and it is slower.
- **SYN scan (`nmap -sS`, the default when run as root)** sends a lone `SYN` and watches the reply: a
  `SYN/ACK` means open (nmap then sends `RST` to tear down before the handshake completes), a `RST`
  means closed, and silence means filtered. Because the handshake never finishes, the connection often
  never reaches the application layer — hence the old name "half-open" or "stealth" scan. It is faster
  and quieter, but it requires raw-socket privileges (root, or `CAP_NET_RAW`).

```
   SYN scan, open port:        SYN scan, closed port:     connect scan, open port:
     you ── SYN ───► target      you ── SYN ───► target     you ── SYN ─────► target
     you ◄ SYN/ACK ─ target      you ◄── RST ─── target     you ◄─ SYN/ACK ── target
     you ── RST ───► target      (= closed)                 you ──── ACK ───► target
     (= open, handshake aborted)                            (full connection, likely logged)
```

UDP scanning (`-sU`) is a separate, slower beast: UDP is connectionless, so "no reply" is ambiguous
(open *or* filtered), and scans rely on timeouts and ICMP "port unreachable" messages. Important
services live on UDP (DNS 53, SNMP 161, DHCP 67/68), so do not forget it — but expect it to be slow.

### Service and version enumeration

Knowing port 80 is open tells you little; knowing it runs **nginx 1.27.3** tells you a lot — you can
look up known vulnerabilities for that exact version, recognise default pages, and tailor the next
step. Two mechanisms:

- **Banner grabbing.** Many services announce themselves on connect (FTP, SMTP, SSH) or in response
  headers (HTTP `Server:`). Simply connecting and reading the first bytes often hands you the product
  and version. You can do it by hand with `nc`/`ncat` or `curl -I`.
- **nmap version detection (`-sV`).** nmap connects to each open port and runs a database of probes,
  matching the responses against thousands of service fingerprints to name the product, version, and
  often the OS. More reliable than reading a banner by eye, and it catches services that do not
  volunteer a banner.
- **nmap default scripts (`-sC`, part of the NSE).** The Nmap Scripting Engine runs small Lua scripts.
  `-sC` runs the "default" safe category: enumerate HTTP titles and methods, list SMB shares and the
  OS, pull SSL certificate details, check for anonymous FTP, and much more. `-sC -sV` together (or the
  shorthand inside `-A`) is the standard "tell me everything safe about these services" scan.

### Enumerating specific services

Once nmap names the services, you enumerate each one with the right tool:

**HTTP/HTTPS.** The richest surface. Steps:

- `curl -I http://host/` — read response headers (the `Server:` version, redirects, cookies, security
  headers that are present or missing).
- **`robots.txt`** — a file that *asks* crawlers not to index certain paths. It is advisory, not a
  lock: the `Disallow:` entries are a free list of paths the owner considers sensitive. Always read it.
- **`whatweb`** — fingerprints the web stack (server, framework, CMS, JavaScript libraries, versions).
- **Directory/file brute-forcing** with **`gobuster`** (or `ffuf`, `feroxbuster`): request a list of
  common paths from a wordlist and keep the ones that do not 404, revealing hidden directories, admin
  panels, backups and config files that are not linked anywhere. This is noisy active recon — hundreds
  or thousands of requests — so it is lab/authorised-only.

**SMB (ports 139/445).** Windows file sharing (also Samba on Linux). Enumerate anonymously where
allowed: `smbclient -N -L //host/` lists shares; `nmap --script smb-os-discovery,smb-enum-shares`
pulls the OS, domain and share list; `enum4linux-ng` automates user/share/policy enumeration.
Misconfigured anonymous/guest shares are a classic easy win.

**DNS.** Beyond the passive OSINT lookups, active DNS enumeration includes brute-forcing subdomains
against a resolver and (rarely, when misconfigured) a **zone transfer** (`dig AXFR @ns example.com`),
which dumps an entire zone at once. Tools: `dig`, `host`, `dnsenum`, `dnsrecon`.

### Documenting findings

Recon that lives only in your terminal scrollback is worthless on day two. From the start, capture:

- **Raw evidence** — save scanner output. nmap writes machine- and human-readable files with `-oN`
  (normal), `-oG` (greppable) and `-oX` (XML); `-oA basename` writes all three at once. Keep them.
- **A structured target map** — per host: IP/hostname, open ports, service + version, notable findings
  (exposed files, misconfigurations, disclosed paths), and the *lead* each one gives you.
- **Provenance** — which command produced which finding, and when, so it is reproducible and defensible
  in a report.

The lab ends by making you produce exactly such a map; treat it as the real deliverable.

## Technique walkthroughs

All commands below target the **local lab only** (the Docker network you build in `lab/`). Replace
`target-web` etc. with your own in-scope hosts in real work — never a host you are not authorised to
test.

### 1. Passive lookups (run against domains you own or public test domains)

```
$ whois example.com | grep -Ei 'registrar|creation|name server'
$ dig +short example.com A
$ dig +short example.com MX
$ dig +short TXT example.com
$ host -t ns example.com
```

`dig +short` trims the output to just the answer. These touch registries and DNS, not the target's web
server, so they are passive. Certificate-transparency subdomain discovery is typically done in a
browser at a CT search site; treat every name it returns as still needing authorisation before you
scan it.

### 2. Host discovery (ping sweep)

Find which hosts in a range are alive without scanning every port:

```
$ nmap -sn 172.28.0.0/24
Nmap scan report for 172.28.0.10
Host is up (0.00020s latency).
Nmap scan report for 172.28.0.20
...
```

`-sn` ("no port scan") does host discovery only — ARP on a local network, or ICMP/TCP probes across a
router. Use it to turn a subnet into a short list of live hosts before you spend time scanning ports.

### 3. Port scanning

Scan a single host for open ports. Start broad, then go deep on what you find:

```
# Quick top-1000 TCP ports, service versions, default scripts:
$ nmap -sV -sC target-web

# Full TCP range (all 65535 ports) — slower, but catches services on odd ports:
$ nmap -p- target-web

# SYN scan (needs root/CAP_NET_RAW), faster and quieter:
$ sudo nmap -sS -p- target-web

# TCP connect scan (no privileges needed):
$ nmap -sT target-web
```

Expected shape of the output (abridged):

```
PORT     STATE SERVICE VERSION
80/tcp   open  http    nginx 1.27.3
2121/tcp open  ftp     LabFTP 3.4.1
```

Read it as a to-do list: each open port is a service to enumerate next.

### 4. Timing, output, and being a considerate scanner

```
# Timing templates T0 (paranoid/slow) .. T5 (insane/fast). T3 is default; T4 is fine on a LAN/lab:
$ nmap -sV -T4 target-web

# Save every output format at once to files named recon-web.{nmap,gnmap,xml}:
$ nmap -sV -sC -oA recon-web target-web
```

Lower timing (`-T0`/`-T1`) is slower but gentler and stealthier; higher (`-T4`/`-T5`) is fast but can
overwhelm fragile hosts and is loud. On production systems, scan conservatively — aggressive scans
have knocked over legacy devices. In your lab, `-T4` is fine.

### 5. Banner grabbing

Read what a service tells you on connect:

```
$ curl -I http://target-web/            # HTTP: the Server: header carries the version
HTTP/1.1 200 OK
Server: nginx/1.27.3
...

$ nc target-svc 2121                     # a service that announces itself on connect
220 LabFTP 3.4.1 Service ready
...
```

`nmap -sV` automates this across all ports and is more reliable, but doing it by hand teaches you what
version detection is actually reading.

### 6. HTTP enumeration

```
$ curl -s http://target-web/robots.txt           # advisory list of "please don't index" paths
User-agent: *
Disallow: /internal-notes/

$ curl -s http://target-web/internal-notes/       # the owner just told you where to look
$ whatweb http://target-web/                       # fingerprint the stack and versions
$ gobuster dir -u http://target-web/ -w wordlist.txt -t 20
/backup-config        (Status: 301) [--> http://target-web/backup-config/]
```

`gobuster dir` requests each word from the wordlist as a path and reports the ones that exist (non-404
status). It finds content that is not linked anywhere — the whole point. Keep `-t` (threads)
reasonable and only ever run it against authorised hosts; it is intentionally noisy.

### 7. SMB enumeration

```
$ smbclient -N -L //target-smb/                    # -N = no password (anonymous), -L = list shares
        Sharename       Type      Comment
        ---------       ----      -------
        public          Disk      Public files

$ smbclient -N //target-smb/public -c 'ls; get notes.txt -'   # list and read a file from a share
$ nmap -p139,445 --script smb-os-discovery,smb-enum-shares target-smb
```

Anonymous (guest) access to a share is a finding in itself; read-only is bad, writable is worse.

### 8. Building the target map

Pull every finding into one structured document — the real output of this phase:

```
## 172.28.0.10  target-web
- 80/tcp  http  nginx 1.27.3
  - robots.txt discloses /internal-notes/   (→ retrieved creds-reminder.txt)
  - directory listing ENABLED (misconfig)
  - /backup-config/ found by brute force (not linked, not in robots)
- Leads: version → CVE lookup; brute-force other dirs; review disclosed files
```

Do this per host. In a real report this feeds the vulnerability-analysis and exploitation phases
(Modules 19, 20) and gives the client a precise inventory of their exposed surface.

## Tools reference

| Tool | What it is | Key flags / one-line example |
|------|------------|------------------------------|
| `nmap` | The standard port scanner & service enumerator | `nmap -sV -sC -oA out target` — versions + default scripts, save all formats |
| `nmap -sS` / `-sT` | SYN (stealth, needs root) / TCP connect (no privs) scan | `sudo nmap -sS -p- target` |
| `nmap -sn` | Host discovery only (ping sweep) | `nmap -sn 172.28.0.0/24` |
| `nmap -sU` | UDP scan (slow) | `nmap -sU --top-ports 20 target` |
| `curl` | HTTP client; headers & bodies | `curl -I http://host/` (headers); `curl -s http://host/robots.txt` |
| `whatweb` | Web-stack fingerprinter | `whatweb http://host/` |
| `gobuster` | Directory/file & DNS brute-forcer | `gobuster dir -u http://host/ -w list.txt -t 20` |
| `ffuf` | Fast web fuzzer (alternative to gobuster) | `ffuf -u http://host/FUZZ -w list.txt` |
| `smbclient` | SMB client (list/read shares) | `smbclient -N -L //host/` |
| `nc` / `ncat` | Raw TCP/UDP connections; banner grabbing | `nc host 2121` |
| `dig` / `host` / `nslookup` | DNS queries | `dig +short host A`; `dig AXFR @ns zone` (zone transfer) |
| `whois` | Domain/IP registration lookup | `whois example.com` |
| `exiftool` | Document/image metadata extractor | `exiftool report.pdf` |

## Common pitfalls

- **Scanning out of scope.** The cardinal error. Confirm the authorised IPs/domains in writing before
  any active command. A typo in a target range can scan a stranger. Default to the lab.
- **Only scanning the top 1000 ports.** nmap's default misses services on high/odd ports. Run `-p-`
  (all 65535) at least once per host; the interesting service is often the one hiding on 2121 or 8443.
- **Forgetting UDP.** DNS, SNMP and others are UDP-only. A TCP-only scan declares a host "boring" when
  SNMP on 161/udp is wide open.
- **Trusting `robots.txt` to be complete.** It lists what the owner *chose* to disclose; brute-forcing
  finds what they forgot. And a `Disallow` entry is a *hint to look*, not a barrier.
- **Confusing filtered with closed.** No reply usually means a firewall is dropping your probe
  (filtered), not that nothing is there. Note it and try another technique/port.
- **Running SYN scans without privileges.** `-sS` silently needs root; without it nmap falls back to a
  connect scan. Know which one you actually ran — it changes what gets logged on the target.
- **Being needlessly loud on fragile targets.** `-T5` and heavy brute-forcing can crash old devices and
  will trip alerts. Match aggressiveness to the engagement.
- **Not saving output.** Re-scanning to recover a result you already had wastes time and adds noise.
  `-oA` from the start.
- **Treating passive data as free to act on.** Finding a credential in a public repo does not
  authorise using it — that is the line between recon and intrusion.

## Detection and mitigation

Recon is noisy from the other side of the wire. Defenders (Modules 24–25) both reduce what recon can
find and detect the act of looking.

**Attack-surface reduction (shrink what recon finds):**

- **Close and minimise services.** Every open port is attack surface. Run only what is needed, bind
  management services to internal interfaces/VPNs, and put public services behind the firewall rules
  from Module 12 (default-deny inbound).
- **Suppress version banners.** Turn off version strings where you can (e.g. nginx `server_tokens
  off;`) so `-sV` and banner grabs learn less. It is not a real defence on its own (patch anyway) but
  it raises the attacker's cost.
- **Remove hidden-but-reachable content.** Disable directory listing, delete backup/config files from
  web roots, and do not rely on "security by obscurity" — gobuster will find the unlinked `/backup/`.
- **Mind what you publish.** Strip document metadata before publishing, keep secrets out of public
  repos (scan commit history), lock down `robots.txt` to not advertise sensitive paths, and train
  staff on what social media leaks.
- **Restrict DNS.** Disable zone transfers to arbitrary hosts; minimise informative TXT records.

**Detecting scanning (what it looks like in logs):**

- **Port scans** show as one source touching **many ports** (or many hosts) in a short window —
  often many TCP SYNs with few completed handshakes (SYN scan) or many short-lived full connections
  (connect scan). Firewall/IDS correlation on "one src → N distinct dst ports in T seconds" is the
  classic detection; Zeek/Suricata and Windows Firewall logs surface it.
- **Directory brute-forcing** appears in web-server access logs as a **flood of 404s** from one source
  hitting paths like `/admin`, `/backup`, `/.git` in quick succession, often with a tool's default
  `User-Agent` (`gobuster/…`, `ffuf/…`). Rate-limiting, WAF rules (Module 19) and 404-spike alerts
  catch it.
- **SMB/service enumeration** shows anonymous session attempts and share-listing requests in the
  service logs.
- **Passive recon is, by design, invisible to the target** — it never touches their systems. This is
  exactly why defenders cannot rely on detection alone and must reduce the surface in the first place.

MITRE ATT&CK frames these as **Reconnaissance** (TA0043) and **Discovery** (TA0007) — e.g. Active
Scanning (T1595), Gather Victim Network Information (T1590), Network Service Discovery (T1046).

## Key takeaways

- Recon turns an unknown target into a **structured attack-surface map**; done well, it is the
  highest-leverage phase of an engagement.
- **Passive** recon (WHOIS, DNS, CT logs, dorking, repos, metadata, social media) touches third
  parties, not the target, and is quiet; **active** recon (scanning, banner grabbing, brute-forcing)
  touches the target, is complete, and is detectable — and is the part that unambiguously requires
  **written authorisation**.
- **nmap** is the core active tool: `-sn` for host discovery, `-sS`/`-sT` for port scanning, `-sV` for
  versions, `-sC` for default scripts, `-p-` for all ports, `-oA` to save everything. Know which scan
  type you ran, because it changes what the target logs.
- Enumerate each service with the right tool: `curl`/`whatweb`/`gobuster` and `robots.txt` for HTTP,
  `smbclient` for SMB, `dig` for DNS, `nc` for banners.
- **Document as you go** — raw output plus a per-host target map with the lead each finding gives.
- Defenders fight recon on two fronts: **reduce the attack surface** (close ports, hide versions,
  remove hidden content, control what is published) and **detect the active looking** (scan and
  404-flood patterns in logs), knowing passive recon leaves no trace on them.
- **Authorised targets only** — the lab, local VMs, or systems you have explicit written permission to
  test. Everything else is off-limits, legally and professionally.

## Further reading

- Nmap reference guide (official, free): https://nmap.org/book/man.html — and the Nmap Scripting Engine
  docs: https://nmap.org/book/nse.html
- MITRE ATT&CK — Reconnaissance (TA0043) and Discovery (TA0007):
  https://attack.mitre.org/tactics/TA0043/ and https://attack.mitre.org/tactics/TA0007/
- OWASP Web Security Testing Guide — Information Gathering:
  https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/01-Information_Gathering/
- Gobuster project: https://github.com/OJ/gobuster · ffuf: https://github.com/ffuf/ffuf
- Certificate Transparency overview: https://certificate.transparency.dev/ (and the crt.sh search
  front-end: https://crt.sh/)
- RFC 9110 §10 (HTTP `Server` header) and the robots.txt standard RFC 9309:
  https://www.rfc-editor.org/rfc/rfc9309
- SANS / legal background — the US Computer Fraud and Abuse Act (18 U.S.C. §1030) and the UK Computer
  Misuse Act 1990: know the law that applies to you before scanning anything.
- Samba `smbclient` manual: https://www.samba.org/samba/docs/current/man-html/smbclient.1.html
