# Answers: Information Gathering — worked solutions and quiz

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 03 · Level 200 (OSCP)

Worked solutions for every lab exercise, then a self-check quiz. Exact version digits, IP addresses
and process lists depend on the day you built the images and how Docker assigns addresses, so match
the **shape** of the output, not the exact numbers. Commands run inside the attacker start after
`docker exec -it pen200-m03-kali bash`. The five flags are fixed lab constants and are revealed here —
try each exercise before reading on.

**Flag summary (for self-checking):**

| Service | Flag |
|---------|------|
| DNS (zone `TXT`) | `FLAG-DNS-e4480c93` |
| Web (staging page) | `FLAG-WEB-7c1f9a2e` |
| SMB (public share file) | `FLAG-SMB-3b8d41f0` |
| SMTP (banner) | `FLAG-SMTP-a90e55c2` |
| SNMP (`sysLocation`) | `FLAG-SNMP-16d2f7bb` |

---

## Exercise 1 — Simulated OSINT: build a username list

The "public footprint" is served locally at `http://pen200-m03-target/team.html`. Harvest it:

```bash
curl -s http://pen200-m03-target/team.html
```

You see three fictional staff, their emails, and a stated convention: *email =
firstname.lastname@corp.lab*, *login = first initial + surname*. Extract the emails and derive logins:

```bash
curl -s http://pen200-m03-target/team.html | grep -oE '[a-z.]+@corp\.lab' | sort -u
# priya.natarajan@corp.lab
# marco.feldt@corp.lab
# dana.obrien@corp.lab

cat > users.txt <<'EOF'
pnatarajan
mfeldt
dobrien
EOF
```

**Reasoning.** The whole value of OSINT is turning a name into a *credential candidate*. The
convention line is the key: without it you would not know whether the login is `pnatarajan`,
`priyan`, or `natarajap`. Keep both the email list and the derived `users.txt` — Exercises 5 and 6
validate them against real services.

**Dead end worth knowing.** On a real engagement you would reach for `theHarvester`, Shodan, or Google
dorks here. Against anything you do not own that is out of scope and potentially illegal — which is
why this lab serves the data locally. Do not point those tools at the real internet for this module.

---

## Exercise 2 — DNS enumeration and zone transfer

Infrastructure records first:

```bash
dig @pen200-m03-dns corp.lab NS +short     # ns1.corp.lab.
dig @pen200-m03-dns corp.lab MX +short     # 10 mail.corp.lab.
dig @pen200-m03-dns corp.lab TXT +short    # "v=spf1 mx -all"
```

Now the zone transfer. The lab's `named.conf.local` sets `allow-transfer { any; }`, so AXFR succeeds:

```bash
dig @pen200-m03-dns corp.lab AXFR
```

Trimmed output:

```
corp.lab.         3600 IN SOA  ns1.corp.lab. helpdesk.corp.lab. 2026121601 ...
corp.lab.         3600 IN NS   ns1.corp.lab.
corp.lab.         3600 IN MX   10 mail.corp.lab.
corp.lab.         3600 IN TXT  "v=spf1 mx -all"
ns1.corp.lab.     3600 IN A    10.80.3.2
www.corp.lab.     3600 IN A    10.80.3.10
appsrv01.corp.lab.3600 IN A    10.80.3.10
mail.corp.lab.    3600 IN A    10.80.3.11
smb.corp.lab.     3600 IN A    10.80.3.10
vpn-admin.corp.lab.  3600 IN A 10.80.3.250      <-- not linked anywhere
dev-staging.corp.lab.3600 IN A 10.80.3.60       <-- not linked anywhere
flag.corp.lab.    3600 IN TXT  "FLAG-DNS-e4480c93"
```

**DNS flag: `FLAG-DNS-e4480c93`** (the `flag.corp.lab` `TXT` record).

**Reasoning.** AXFR hands you the entire zone in one request, including `vpn-admin` and `dev-staging`
— hosts you would never have discovered by guessing. That is why open zone transfer is a reportable
finding on its own. `dnsrecon -d corp.lab -n pen200-m03-dns -a` or `dnsenum` automate the same
attempt.

**Dead end worth knowing.** If AXFR were refused (`Transfer failed.`), you would fall back to
subdomain brute forcing (`dnsrecon -D wordlist`, `gobuster dns`) or certificate-transparency OSINT —
slower, and it would miss unlinked hosts entirely.

---

## Exercise 3 — Host discovery and full TCP port scan

The target is a single known host, so skip discovery with `-Pn` and scan all 65535 ports:

```bash
nmap -p- --min-rate 1000 -Pn pen200-m03-target -oN target-allports.txt
```

Trimmed:

```
PORT    STATE SERVICE
25/tcp  open  smtp
80/tcp  open  http
139/tcp open  netbios-ssn
445/tcp open  microsoft-ds
```

**Four open TCP ports: 25, 80, 139, 445.**

**Reasoning.** `-p-` is the point of the exercise: the default scan (top 1000) would have caught these
by luck, but on real hosts the interesting service is often on a high port. Always `-p-`, always
`-oN`/`-oA` to a file. `--min-rate 1000` speeds a container-local scan; drop it for quieter scanning.

**Dead end worth knowing.** If you ran `nmap pen200-m03-target` with no `-Pn` and ICMP were filtered,
Nmap might report the host down and scan nothing. `-Pn` ("treat as up") avoids that.

---

## Exercise 4 — Service and version detection

Version-scan only the open ports (fast, and it is the detail that matters):

```bash
nmap -p 25,80,139,445 -sV -sC -Pn pen200-m03-target -oN target-services.txt
```

Trimmed:

```
25/tcp  open  smtp        CorpMail 3.2.1 (banner reported by the SMTP responder)
80/tcp  open  http        Apache httpd 2.4.x ((Debian))
139/tcp open  netbios-ssn Samba smbd 4.x
445/tcp open  netbios-ssn Samba smbd 4.x
```

The map: 25 = SMTP (CorpMail), 80 = Apache 2.4.x on Debian, 139/445 = Samba 4.x.

**The service a TCP scan misses: SNMP (UDP/161).** Exercise 1's footprint and the handover note both
mention SNMP, but it is UDP-only and never appears in a TCP scan. You need a UDP scan to find it:

```bash
nmap -sU -p 161 -sV -Pn pen200-m03-target        # open|filtered -> snmp
```

**Reasoning.** `-sV` is what turns "port 80 open" into "Apache 2.4.x" — the string you feed to the
exploit databases in Module 09. `-sC` runs the default NSE scripts and often adds the page title, SMB
OS, and SMTP command list for free.

---

## Exercise 5 — SMB enumeration

OS/protocol and share list via NSE, anonymously:

```bash
nmap -p 445 --script "smb-os-discovery,smb-enum-shares" -Pn pen200-m03-target
```

List shares with a null session and connect to the readable one:

```bash
smbclient -L //pen200-m03-target/ -N
#   Sharename  Type   Comment
#   public     Disk   Public handover share - DO NOT put secrets here
#   backups    Disk   Backups (staff only)
#   IPC$       IPC

# 'public' is guest-readable; 'backups' requires the svc-backup account.
smbclient //pen200-m03-target/public -N -c 'ls; get notes.txt -'
```

`notes.txt` contents include:

```
Share flag: FLAG-SMB-3b8d41f0
```

**SMB flag: `FLAG-SMB-3b8d41f0`.** The finding is that `public` is readable with **no credentials**
(`map to guest = Bad User`, `guest ok = yes`, `restrict anonymous = 0`).

Enumerate users over RPC (null session):

```bash
rpcclient -U "" -N pen200-m03-target -c 'enumdomusers'
# user:[pnatarajan] rid:[0x...]
# user:[svc-backup] rid:[0x...]
```

(`enum4linux -a pen200-m03-target` wraps all of this if it is installed.) **Usernames: `pnatarajan`
and `svc-backup`.** `pnatarajan` corroborates your Exercise 1 OSINT list; `svc-backup` is a *new*
service account you only learn from SMB — exactly the compounding the module describes.

**Dead end worth knowing.** `backups` looks tempting, but it has `valid users = svc-backup`, so an
anonymous connect fails with `NT_STATUS_ACCESS_DENIED`. That is correct behaviour — note it and move
on; you have no credentials yet (password attacks are Module 12).

---

## Exercise 6 — SMTP and SNMP enumeration

**SMTP.** Grab the banner and enumerate users by hand:

```bash
nc -nv pen200-m03-target 25
```

```
220 appsrv01.corp.lab ESMTP CorpMail 3.2.1 (FLAG-SMTP-a90e55c2)
HELO attacker
250 appsrv01.corp.lab Hello
VRFY pnatarajan
250 2.1.5 <pnatarajan@corp.lab>          <-- exists
VRFY jbloggs
550 5.1.1 User unknown                   <-- does not exist
EXPN all-staff
250-pnatarajan@corp.lab
250-mfeldt@corp.lab
250-dobrien@corp.lab
250 end of list
QUIT
```

**SMTP flag: `FLAG-SMTP-a90e55c2`** (in the 220 banner). The `250` vs `550` split is the username
oracle: your Exercise 1 list (`pnatarajan`, `mfeldt`, `dobrien`) all return `250` (confirmed), while a
made-up name like `jbloggs` returns `550` (rejected). Scripted equivalent:

```bash
smtp-user-enum -M VRFY -U users.txt -t pen200-m03-target
nmap -p25 --script smtp-commands,smtp-enum-users -Pn pen200-m03-target
```

**SNMP.** Confirm the default community and walk the system group:

```bash
snmpwalk -v2c -c public pen200-m03-target system
```

```
SNMPv2-MIB::sysDescr.0    = STRING: Linux appsrv01 ...
SNMPv2-MIB::sysContact.0  = STRING: helpdesk@corp.lab
SNMPv2-MIB::sysName.0     = STRING: appsrv01.corp.lab
SNMPv2-MIB::sysLocation.0 = STRING: FLAG-SNMP-16d2f7bb
```

**SNMP community: `public`. SNMP flag: `FLAG-SNMP-16d2f7bb`** (in `sysLocation`). Walking further
(`.1.3.6.1.2.1.25`) dumps running processes and installed software — the host inventory SNMP leaks.
`onesixtyone -c dict.txt pen200-m03-target` would find the community by brute force if you had not
guessed `public`.

**Dead end worth knowing.** `snmpwalk` with no `-c`/`-v` defaults may hang or time out — SNMP is UDP,
so there is no connection error, just silence. Always specify `-v2c -c public` and remember it will
never show in a TCP scan.

---

## Exercise 7 — Web enumeration and consolidated target map (capstone)

Headers, robots, source:

```bash
curl -sI http://pen200-m03-target/
# Server: Apache/2.4.x (Debian)        <- version, because ServerTokens is default

curl -s http://pen200-m03-target/robots.txt
# Disallow: /internal/
# Disallow: /intranet/
# Disallow: /backup-old/

curl -s http://pen200-m03-target/ | grep -iE 'generator|<!--'
# <meta name="generator" content="CorpCMS 1.4.2">
# <!-- TODO ... /internal off this box, it was only for staging -->
```

`robots.txt` is a signpost, not a control — follow `/internal/`:

```bash
curl -s http://pen200-m03-target/internal/
```

```
app:    CorpCMS
build:  1.4.2
banner: FLAG-WEB-7c1f9a2e
notes:  default admin account still enabled; see /intranet/handover.txt
```

**Web flag: `FLAG-WEB-7c1f9a2e`.** Directory brute forcing finds the same paths without the robots
hint:

```bash
gobuster dir -u http://pen200-m03-target/ -w /usr/share/wordlists/dirb/common.txt
```

**Consolidated `target-map.md` (model answer, abbreviated):**

```markdown
# Target map — pen200-m03-target (appsrv01) + pen200-m03-dns (ns1)

## Open ports / services (nmap -p- then -sV)
25/tcp  SMTP  CorpMail 3.2.1        [FLAG-SMTP-a90e55c2 in banner]
80/tcp  HTTP  Apache 2.4.x (Debian), app CorpCMS 1.4.2
139/445 SMB   Samba 4.x, workgroup CORP
161/udp SNMP  net-snmp, community "public"   (found only via -sU)

## DNS (AXFR against ns1 — zone transfer allowed to any = finding)
NS ns1 / MX mail / hosts: www,appsrv01,mail,smb,vpn-admin,dev-staging
flag.corp.lab TXT = FLAG-DNS-e4480c93

## SMB
shares: public (guest-readable = finding), backups (svc-backup only), IPC$
public/notes.txt -> FLAG-SMB-3b8d41f0
users: pnatarajan, svc-backup

## SMTP   VRFY confirms pnatarajan/mfeldt/dobrien; rejects jbloggs
## SNMP   sysLocation = FLAG-SNMP-16d2f7bb ; sysContact helpdesk@corp.lab
## Web    robots -> /internal/ -> build CorpCMS 1.4.2, FLAG-WEB-7c1f9a2e,
          "default admin enabled"

## Top fixes for a defender
1. Restrict DNS allow-transfer to secondaries (kill open AXFR).
2. Disable anonymous SMB sessions + guest share access.
3. Disable SMTP VRFY/EXPN; stop leaking the banner.
4. Replace the default "public" SNMP community / move to SNMPv3.
5. Remove the staging /internal page and suppress the Server/generator banners.
```

All five flags: `FLAG-DNS-e4480c93`, `FLAG-WEB-7c1f9a2e`, `FLAG-SMB-3b8d41f0`, `FLAG-SMTP-a90e55c2`,
`FLAG-SNMP-16d2f7bb`.

---

## Self-check quiz

1. What is the difference between passive and active reconnaissance, and where is the line crossed?
2. Why does a full-connect scan (`-sT`) sometimes get used instead of a SYN scan (`-sS`)?
3. The target runs SNMP, but your `nmap -p- -sV` scan never showed it. Why, and what do you run to
   find it?
4. What does `allow-transfer { any; }` enable, and why is a successful AXFR valuable beyond the
   records you could have guessed?
5. In SMTP enumeration, what do responses `250` and `550` to a `VRFY` tell you?
6. You can read the `public` SMB share anonymously but not `backups`. What configuration causes each
   outcome, and is `backups` a dead end for this module?
7. `robots.txt` lists `Disallow: /internal/`. Does that protect `/internal/`? What should you do with
   that line?
8. Name three facts the SNMP `public` community can leak beyond `sysLocation`.
9. Why is `-oA` (saving scan output) part of good methodology, not just a convenience?
10. Give two ways a defender could detect your Exercise 3 port scan.

### Answers

1. **Passive** gathers data without sending packets to the target (WHOIS, DNS via third-party
   resolvers, Shodan, OSINT) and is effectively invisible to the target; **active** sends packets to
   the target (scans, banner grabs, enumeration) and is logged. The line is crossed the moment a
   packet reaches a system the target owns.
2. `-sS` needs raw-socket privilege (root / `NET_RAW`); without it Nmap falls back to `-sT`, the full
   TCP connect scan, which completes the handshake and is therefore slower and more visible in
   application logs.
3. SNMP is **UDP/161**; a TCP scan (`-p-`/`-sS`/`-sT`) only probes TCP and cannot see it. Run a UDP
   scan: `nmap -sU -p 161 -sV -Pn <host>` (or `snmpwalk -v2c -c public <host>`).
4. It permits a **zone transfer (AXFR)** from any client, so the whole zone copies in one request.
   Its value is that it reveals hosts that are **not linked anywhere** (e.g. `vpn-admin`,
   `dev-staging`) which brute forcing or forward lookups would never find.
5. `250` means the mailbox/user **exists** (confirmed); `550` means it is **unknown** (rejected). The
   difference turns `VRFY` into a username oracle for validating a harvested list.
6. `public` has `guest ok = yes` with `map to guest = Bad User`, so an anonymous session is mapped to
   the guest account and allowed to read. `backups` has `valid users = svc-backup`, so anonymous
   access is denied. It is **not** a permanent dead end — it becomes reachable once you obtain
   `svc-backup`'s credentials (Module 12), so you note it and move on.
7. No — `robots.txt` is advisory to well-behaved crawlers, not an access control. Treat each
   `Disallow` as a **signpost** to a path the admin wanted hidden and go request it directly.
8. Any three of: `sysDescr` (OS/kernel), `sysContact` (an email/admin), `sysName` (hostname), the
   interface table, **running processes**, and the **installed-software** table.
9. Recon produces a lot of data you will query repeatedly (grep for a port, a version, a host). Saving
   with `-oA` gives normal/greppable/XML copies so you never have to re-run a long scan, and it
   becomes evidence in the report.
10. Any two of: IDS/IPS signature for the SYN fan-out; firewall logs showing one source hitting many
    ports; many half-open connections or connections to closed ports; Netflow/Zeek `conn.log`
    patterns; host-based scan detectors / rate-limit alerts.
