# Answers: Information Gathering and Enumeration

Course: SEC-100 (Cybersecurity Essentials) · Module 18
Worked solutions for `../lab/README.md`. Try every exercise before reading this.

All commands are run from inside the attacker container
(`docker compose exec attacker bash`), which sits on the lab network and is the only authorised
place these commands may point. Output below is abridged and may differ slightly by Docker/nmap
version; the *findings* are what matter.

The four flags you should recover:

| Flag | Where | Value |
|------|-------|-------|
| FLAG1 | hidden HTTP dir found by brute force | `SEC100{directory_listing_plus_brute_force}` |
| FLAG2 | path disclosed by `robots.txt` | `SEC100{robots_txt_is_a_map_not_a_lock}` |
| FLAG3 | banner on `target-svc:2121` | `SEC100{banner_grab_reveals_the_version}` |
| FLAG4 | anonymous SMB share `public` | `SEC100{anonymous_smb_share_world_readable}` |

Completion marker from `check.py`: **`SEC100-RECON-SURFACE-MAPPED`**.

## Exercise 1 — Host discovery and port scanning

Host discovery first — turn the /24 into a short list of live hosts:

```
$ nmap -sn 172.28.0.0/24
Nmap scan report for target-web (172.28.0.10)   Host is up.
Nmap scan report for target-svc (172.28.0.20)   Host is up.
Nmap scan report for target-smb (172.28.0.30)   Host is up.
Nmap scan report for attacker  (172.28.0.40)    Host is up.   (that's us)
```

(The gateway `172.28.0.1` may also appear — it is Docker's bridge, not a target.)

Now scan all TCP ports on each target and save output. The attacker container has `NET_RAW`, so a SYN
scan works and is the sensible default:

```
$ nmap -sS -p- -oA /work/scan-web target-web
PORT   STATE SERVICE
80/tcp open  http

$ nmap -sS -p- -oA /work/scan-svc target-svc
PORT     STATE SERVICE
2121/tcp open  ccproxy-ftp

$ nmap -sS -p- -oA /work/scan-smb target-smb
PORT    STATE SERVICE
445/tcp open  microsoft-ds
139/tcp open  netbios-ssn     # may appear depending on config; 445 is the one that matters
```

**Why `-sS`:** it is faster and does not complete the handshake, so the target's application usually
never logs a full session. Without raw-socket privileges (`-sS` needs root/`NET_RAW`) nmap silently
falls back to a connect scan (`-sT`), which makes full connections any user can run but which the
target is more likely to log. Either answer is acceptable as long as you know which you ran. The key
lesson of `-p-`: port **2121** is well outside the top-1000 default, so a lazy top-ports scan would
have *missed target-svc entirely*.

**Success check:** three targets, ports 80 / 2121 / 445 (+139) respectively.

## Exercise 2 — Service and version detection

Run version detection and default scripts against the open ports:

```
$ nmap -sV -sC -p80 target-web
80/tcp open  http    nginx 1.27.3
|_http-server-header: nginx/1.27.3
|_http-title: Northstar Widgets - Home
|_http-robots.txt: 2 disallowed entries: /internal-notes/ /admin-login/

$ nmap -sV -p2121 target-svc
2121/tcp open  ftp?     # nmap may not name it, but the version probe prints the banner:
| fingerprint-strings:
|   220 LabFTP 3.4.1 Service ready ...

$ nmap -sV -sC -p445 target-smb
445/tcp open  netbios-ssn Samba smbd 4.x (Debian)
| smb-os-discovery:
|   Server string / comment: LabFiles SMB Server 2.1
|_  ...
```

**Versions recovered:** web = **nginx 1.27.3**; svc = **LabFTP 3.4.1**; smb = **Samba 4.x** with server
string **LabFiles SMB Server 2.1**. Notice `-sC` already did a lot of enumeration for free: it read
`robots.txt`, the page title, and the SMB server string. Each exact version is what you would feed to
a CVE lookup in the vulnerability-analysis phase.

## Exercise 3 — Banner grabbing

`target-svc` announces itself on connect. Grab the banner by hand:

```
$ nc target-svc 2121
220 LabFTP 3.4.1 Service ready
220-Notice: this service is for the SEC-100 recon lab.
220 FLAG3: SEC100{banner_grab_reveals_the_version}
```

(Press Ctrl-C to exit, or pipe a newline in to make it return: `printf '\r\n' | nc target-svc 2121`.)
A `curl` attempt also pulls the banner because the service speaks first:

```
$ curl -s telnet://target-svc:2121          # or: curl -s target-svc:2121
```

**FLAG3 = `SEC100{banner_grab_reveals_the_version}`.** The banner advertises **LabFTP 3.4.1** — the
same version `-sV` inferred. This is exactly how version detection works under the hood: the service
tells you what it is.

## Exercise 4 — HTTP enumeration

Headers first:

```
$ curl -I http://target-web/
HTTP/1.1 200 OK
Server: nginx/1.27.3            # version leaked (server_tokens on) - a finding in itself
...
```

Fingerprint:

```
$ whatweb http://target-web/
http://target-web/ [200 OK] nginx[1.27.3], Title[Northstar Widgets - Home], HTTPServer[nginx/1.27.3]
```

Read `robots.txt` and follow its leads:

```
$ curl -s http://target-web/robots.txt
User-agent: *
Disallow: /internal-notes/
Disallow: /admin-login/

$ curl -s http://target-web/admin-login/        # the decoy: does not exist
<... 404 Not Found ...>

$ curl -s http://target-web/internal-notes/      # exists, and directory listing is ON
<a href="creds-reminder.txt">creds-reminder.txt</a> ...

$ curl -s http://target-web/internal-notes/creds-reminder.txt
...
FLAG2: SEC100{robots_txt_is_a_map_not_a_lock}
```

**FLAG2 = `SEC100{robots_txt_is_a_map_not_a_lock}`.** The lesson is in both outcomes: `/internal-notes/`
existed and `robots.txt` pointed you straight at it (it discloses, it does not protect), while
`/admin-login/` was a `Disallow` entry for something that is not even there — a `Disallow` line is a
hint to look, never a guarantee the path exists or is blocked.

## Exercise 5 — Directory brute-forcing

`robots.txt` only lists what the owner chose to mention. Brute-force for the rest:

```
$ gobuster dir -u http://target-web/ -w /work/wordlists/common-dirs.txt -t 20
===============================================================
/backup-config        (Status: 301) [--> http://target-web/backup-config/]
===============================================================
```

(You will also see the linked pages/dirs; `/backup-config` is the one that is not linked and not in
`robots.txt`.) Browse it — directory listing is enabled:

```
$ curl -s http://target-web/backup-config/
<a href="flag.txt">flag.txt</a> ...
$ curl -s http://target-web/backup-config/flag.txt
...
FLAG1: SEC100{directory_listing_plus_brute_force}
```

**FLAG1 = `SEC100{directory_listing_plus_brute_force}`.** Two misconfigurations combined to expose it:
the directory was reachable but unlinked ("security by obscurity", which brute-forcing defeats), and
directory listing was on, so once found, its contents were handed over. Note how noisy this was — a
burst of requests, most returning 404 — which is exactly the pattern a defender detects (below).

## Exercise 6 — SMB enumeration

List shares anonymously (`-N` = no password):

```
$ smbclient -N -L //target-smb/
        Sharename       Type      Comment
        ---------       ----      -------
        public          Disk      Public files
        IPC$            IPC       IPC Service (LabFiles SMB Server 2.1)
Server string: LabFiles SMB Server 2.1
```

The server comment leaks the version string (`LabFiles SMB Server 2.1`); `nmap -p445 --script
smb-os-discovery target-smb` shows the underlying Samba version too. Now connect to the share with no
password and read the file:

```
$ smbclient -N //target-smb/public -c 'ls; get notes.txt -'
  notes.txt   ...
...
FLAG4: SEC100{anonymous_smb_share_world_readable}
```

**FLAG4 = `SEC100{anonymous_smb_share_world_readable}`.** Anonymous read access to a share is the
finding: the `public` share is readable by anyone with no credentials — writable would be worse still.

## Exercise 7 — Capstone: build the target map and verify

A completed `target-map.md` looks like this:

```
## 172.28.0.10  target-web
| 80/tcp | open | http | nginx 1.27.3 |
- robots.txt discloses /internal-notes/ (retrieved creds-reminder.txt -> FLAG2)
- /admin-login/ listed in robots but 404 (robots != reality)
- directory listing ENABLED (misconfiguration)
- /backup-config/ found by brute force, not linked / not in robots -> FLAG1
- Server header leaks version (server_tokens on)
- Leads: nginx 1.27.3 CVE lookup; review disclosed/backup files; brute-force more paths

## 172.28.0.20  target-svc
| 2121/tcp | open | ftp-like banner | LabFTP 3.4.1 |
- Banner announced on connect -> FLAG3; version LabFTP 3.4.1
- Service on a non-standard high port (missed by top-1000 scans)
- Leads: LabFTP 3.4.1 version research; probe FTP commands (next phase)

## 172.28.0.30  target-smb
| 445/tcp (+139) | open | smb | Samba 4.x "LabFiles SMB Server 2.1" |
- Anonymous share "public" readable with no password -> FLAG4
- Server string leaks identity/version
- Leads: enumerate users/policies (enum4linux-ng); check for writable shares
```

Verify the flags:

```
$ python3 -I check.py \
    'SEC100{directory_listing_plus_brute_force}' \
    'SEC100{robots_txt_is_a_map_not_a_lock}' \
    'SEC100{banner_grab_reveals_the_version}' \
    'SEC100{anonymous_smb_share_world_readable}'

[PASS] found   FLAG1 (hidden HTTP directory, brute-forced)
[PASS] found   FLAG2 (path disclosed by robots.txt)
[PASS] found   FLAG3 (service banner on port 2121)
[PASS] found   FLAG4 (anonymous SMB share file)

4 / 4 flags correct.

All flags recovered. Completion marker: SEC100-RECON-SURFACE-MAPPED
```

**Completion marker: `SEC100-RECON-SURFACE-MAPPED`.** The real takeaway is not the marker but the map:
three hosts, their ports and exact versions, their misconfigurations, and a concrete lead from each —
precisely the input the next phase (Module 19, web attacks) consumes.

## Self-check quiz

1. What is the difference between passive and active reconnaissance, and which one unambiguously
   requires written authorisation before you do it?
2. Name three OSINT sources and one piece of information each typically yields.
3. In nmap, what is the difference between a SYN scan (`-sS`) and a TCP connect scan (`-sT`)? Which
   needs elevated privileges, and which is the target more likely to log?
4. Why should you run `nmap -p-` at least once per host instead of relying on the default scan? Give a
   concrete example from this lab.
5. What do `-sV` and `-sC` add to a scan, and why is a service *version* so valuable?
6. `robots.txt` lists `Disallow: /secret/`. Does that hide or protect `/secret/`? What does the entry
   actually tell an attacker?
7. You found a directory with `gobuster` that is not linked anywhere and not in `robots.txt`. What two
   misconfigurations in this lab let you read a file inside it?
8. What does `smbclient -N -L //host/` do, and why is an anonymously readable share a finding?
9. Give two ways a defender can *reduce the attack surface* that recon feeds on, and two signals that
   reveal active scanning in logs.
10. Passive recon is "invisible" to the target. Why, and what does that imply for how defenders must
    protect themselves?

### Quiz answers

1. Passive recon gathers public information from third parties (registries, DNS, CT logs, search
   engines, repos) **without sending traffic to the target's systems**; active recon sends packets to
   the target (scanning, banner grabbing, brute-forcing) and observes responses. Active recon touches
   the target's systems, so it is "accessing" them and unambiguously requires authorisation.
2. Any three, e.g.: **WHOIS** → registrar, dates, name servers, sometimes owner/IP ranges; **DNS
   records** → A/MX/NS/TXT (mail servers, SaaS in use, subdomains); **certificate transparency** →
   subdomains an org has certs for; **Google dorking** → exposed files/login pages; **public repos** →
   hard-coded secrets, internal hostnames; **document metadata** → usernames, software versions.
3. `-sS` sends a lone SYN and never completes the handshake (open = SYN/ACK, then RST; closed = RST;
   filtered = silence) — faster and quieter but needs root/`CAP_NET_RAW`. `-sT` asks the OS to make a
   *full* connection — no privileges needed, but every successful connect is a session the target
   application is more likely to log. So `-sS` needs privileges; `-sT` is the one more likely to be
   logged.
4. The default scan only covers the top ~1000 ports, so services on odd/high ports are missed. In this
   lab, **target-svc listens on 2121** — well outside the top 1000 — so a default scan would declare
   that host as having no open ports and you would overlook FLAG3 entirely.
5. `-sV` probes each open port and matches responses against fingerprints to name the product and
   version; `-sC` runs the default (safe) NSE scripts (titles, robots, SMB OS/shares, cert details,
   etc.). The exact version is valuable because it drives known-vulnerability (CVE) lookups and tells
   you what the service is and how to interact with it next.
6. It does **neither** hide nor protect `/secret/` — `robots.txt` is only an advisory request to
   crawlers. The `Disallow` entry actually *discloses* a path the owner considers sensitive, so it is a
   direct hint to go look there (the path may or may not exist, as the `/admin-login/` decoy showed).
7. (1) The directory was reachable but **unlinked** — relying on obscurity, which directory
   brute-forcing defeats; (2) **directory listing was enabled** (`autoindex on`), so once the directory
   was found, nginx served a file listing and the contents were readable.
8. It lists the SMB shares on `host` **anonymously** (`-N` = no password, `-L` = list). An anonymously
   readable share is a finding because anyone on the network can read its contents with no credentials
   at all — information disclosure, and a foothold for the next phase; a writable anonymous share is
   worse.
9. *Surface reduction (any two):* close/minimise open services and bind management to internal/VPN;
   suppress version banners (`server_tokens off`) and patch; remove hidden-but-reachable content and
   disable directory listing; strip metadata and keep secrets out of public repos; disable DNS zone
   transfers. *Scanning signals (any two):* one source hitting many ports/hosts in a short window (many
   SYNs with few completed handshakes); a flood of 404s to paths like `/admin`, `/backup`, `/.git` from
   one source, often with a tool `User-Agent` (`gobuster/…`); anonymous SMB session/share-listing
   attempts in service logs.
10. Passive recon only queries third parties (registries, DNS operators, CT logs, search engines), so
    no packet ever reaches the target's own systems and there is nothing for it to log. The implication:
    defenders cannot *detect* passive recon, so they cannot rely on detection alone — they must **reduce
    the attack surface** (control what is published, minimise services and exposed data) so there is
    less for passive recon to find in the first place.
