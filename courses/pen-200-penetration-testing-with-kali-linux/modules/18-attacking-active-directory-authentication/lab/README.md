# Lab: Attacking Active Directory Authentication — roast, crack, and replay your way to Domain Admin

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 18 · Level 200 (OSCP)

## Goal

You have a foothold on the network of **`corp.local`** (as you would after Module 17 enumeration) and
a single low-value guess at a reused password. Working only against the lab Domain Controller
(`dc.corp.local`, `10.13.37.10`), you will escalate purely through **authentication weaknesses** —
password spraying, AS-REP roasting, Kerberoasting, hash/ticket replay, and finally a golden ticket —
until you own the domain.

Each exercise ends at a **protected value** you can only reach with the credential, hash or ticket you
just obtained. The flags are stored on per-identity SMB shares on the DC:

| Flag | Where | Readable by |
|------|-------|-------------|
| `PEN200-M18-SPRAY{...}`  | `\\dc\profiles\welcome.txt`   | any Domain User |
| `PEN200-M18-ASREP{...}`  | `\\dc\legacy\notes.txt`       | `svc-legacy` only |
| `PEN200-M18-KERB{...}`   | `\\dc\db\connection.txt`      | `svc-mssql` only |
| `PEN200-M18-GOLDEN{...}` | `\\dc\vault\flag.txt`         | Domain Admins only |

This lab is **local, legal and self-contained**: a Samba Active Directory DC and a Kali attacker box
in Docker on a private `10.13.37.0/24` network. Point every tool at `10.13.37.10` / `dc.corp.local`
and nothing else, ever.

| # | Exercise | What it proves | Success condition |
|---|----------|----------------|-------------------|
| 1 | Recon & policy | You enumerate users and lockout policy before touching passwords | `users.txt` of the domain users **and** the password/lockout policy, documented |
| 2 | Password spraying | Defeat lockout with breadth, not depth | A valid cred for `jdoe`; the **SPRAY** flag read from `\\dc\profiles` |
| 3 | AS-REP roasting | Abuse disabled pre-auth with no creds | A `$krb5asrep$` hash, cracked; the **ASREP** flag read as `svc-legacy` |
| 4 | Kerberoasting | Crack a service ticket offline | A `$krb5tgs$` hash, cracked; the **KERB** flag read as `svc-mssql`; note its group membership |
| 5 | Pass-the-hash / -ticket | A hash/ticket is as good as the password | Read the **KERB** flag again using **only** `svc-mssql`'s NT hash, and again using a TGT (no plaintext) |
| 6 | Capstone: golden ticket | Chain roast → DA → domain forge | The **GOLDEN** flag read via a forged krbtgt ticket, plus a short findings+fixes writeup |

## Requirements

- **Docker** with the Compose v2 plugin:
  ```bash
  docker --version
  docker compose version
  ```
- About **2.5 GB disk** (an Ubuntu+Samba image and a Kali-rolling image) and **~2 GB RAM** free while
  running. No `--privileged`, no host networking.
- Internet is needed **once**, only to build the two images (apt packages). Every exercise then runs
  entirely on the private Docker network.
- Your **host clock should be accurate**. Kerberos rejects tickets more than 5 minutes out of sync; the
  containers inherit the host time.

Honest note on fidelity: this uses **Samba AD** rather than a licensed Windows Server DC, so it is free
and lightweight but not byte-for-byte identical to Windows. The attack *workflow and tooling*
(`impacket-*`, `netexec`, `hashcat`) are exactly what you use on a real engagement and in the OSCP AD
set. For higher fidelity you can instead stand up a Windows Server evaluation DC with Vagrant, or the
community [GOAD](https://github.com/Orange-Cyberdefense/GOAD) lab — both need ~16-32 GB RAM and a
Windows evaluation ISO, which is why this lab defaults to Samba. Do not substitute any non-local target.

## Network

```
          Docker bridge  pen200-m18-corpnet  (10.13.37.0/24)
   ┌──────────────────────────────────────────────────────────────┐
   │                                                                │
   │   attacker (Kali)                         dc  (Samba AD DC)    │
   │   10.13.37.20                             10.13.37.10          │
   │   impacket / netexec / hashcat / john     realm CORP.LOCAL     │
   │        │                                  KDC + LDAP + SMB      │
   │        └──────── Kerberos 88 / SMB 445 / LDAP 389 ────────────► │
   │                                           shares: profiles,     │
   │                                           legacy, db, vault     │
   └──────────────────────────────────────────────────────────────┘
          (no route off this bridge — targets are local only)
```

## Setup

From this `lab/` directory:

```bash
docker compose up -d --build        # builds both images and provisions the domain
# The DC provisions on first boot (creating the domain takes 1-3 minutes). Watch it finish:
docker compose logs -f dc           # wait for "Domain CORP.LOCAL is ready", then Ctrl-C

docker compose exec attacker bash   # drop into your Kali attack shell
```

Inside the attacker shell, sanity-check connectivity and clock:

```bash
ping -c1 dc.corp.local
ntpdate -q dc.corp.local            # if skew is large, fix your host clock and re-up
netexec smb dc.corp.local           # should print the domain name CORP and the hostname
```

Your single starting clue (as handed off from Module 17): **`jdoe` may reuse a seasonal password.**
A copy of the lab wordlist is mounted read-only at `/lab/wordlist.txt`.

## Exercises

Record every command and its output in a file `m18-notes.md` on your host — you will reuse recovered
secrets across exercises, and Exercise 6 asks for a writeup.

### Exercise 1 — Recon: users and lockout policy

Before touching a single password, enumerate the domain so you spray intelligently.

- Build `users.txt`, the list of domain user accounts (enumerate them over SMB/LDAP or by RID cycling;
  do not simply hand-write it from this README).
- Determine the **account lockout threshold and reset window**.

**Success:** a `users.txt` containing the real domain users (at least `jdoe`, `svc-legacy`,
`svc-mssql`, `asmith`, `bwong`, `clee`, `dpatel`), and the lockout policy written down with the command
that revealed it. State how many password attempts per account are safe in one window.

### Exercise 2 — Password spraying

Using your `users.txt` and the lockout budget from Exercise 1, find a valid credential by spraying weak
passwords (the seasonal/company passwords in `/lab/wordlist.txt` are good candidates) — one password
across all users at a time, never many passwords against one user.

**Success:** you recover a valid credential for **`jdoe`**, and use it to read
`\\dc\profiles\welcome.txt`. Submit the `PEN200-M18-SPRAY{...}` flag and state which password hit and
why spraying (not brute force) was the safe choice here.

### Exercise 3 — AS-REP roasting

One account in `corp.local` was created with Kerberos pre-authentication disabled. Find it and abuse
it. Note that this attack needs **no valid credentials at all** if you can name the accounts — confirm
that, then also try it with your `jdoe` credential so the DC enumerates the vulnerable account for you.

- Obtain the AS-REP hash and identify its hashcat mode.
- Crack it offline with `/lab/wordlist.txt`.
- Authenticate as that account and read its share.

**Success:** a `$krb5asrep$23$...` hash for `svc-legacy`, its cracked plaintext, and the
`PEN200-M18-ASREP{...}` flag read from `\\dc\legacy`. Explain in one line *why* disabling pre-auth made
this possible.

### Exercise 4 — Kerberoasting

Any authenticated user can request a service ticket for any SPN. Using a domain credential you already
hold, roast every service account that has an SPN, then crack the result.

- Request the TGS hashes, identify the hashcat mode, and crack with `/lab/wordlist.txt`.
- **Enumerate the cracked account's group memberships.** This is the pivotal observation of the lab.

**Success:** a `$krb5tgs$...` hash for `svc-mssql`, its cracked plaintext, and the
`PEN200-M18-KERB{...}` flag read from `\\dc\db`. In your notes, state what group `svc-mssql` belongs to
and what that means for the engagement.

### Exercise 5 — Pass-the-hash, overpass-the-hash, pass-the-ticket

Prove that you do not need the plaintext you just cracked. Derive or dump `svc-mssql`'s **NT hash**,
then:

1. **Pass-the-hash:** read `\\dc\db\connection.txt` authenticating with the NT hash only (no password).
2. **Overpass-the-hash / pass-the-ticket:** turn that hash into a Kerberos **TGT**, then use the ticket
   (via `KRB5CCNAME` + `-k`) to read the same share — again without ever supplying the plaintext.

**Success:** the `PEN200-M18-KERB{...}` flag retrieved **twice** — once over NTLM with `-H <hash>`, and
once over Kerberos with a ticket you minted from the hash. In your notes, state the protocol difference
between the two methods.

### Exercise 6 — Capstone: golden ticket to the vault

Chain the module together. Exercise 4 proved `svc-mssql` is a Domain Admin, so you effectively own the
DC. Use that to extract the **krbtgt** key and forge a golden ticket for an identity that does not even
exist, placing it in Domain Admins, then use it to read the Domain-Admins-only vault.

- Dump the krbtgt NT hash and the domain SID (you own the domain now).
- Forge a golden ticket for a made-up principal (e.g. `goldenuser`).
- Use the ticket to read `\\dc\vault\flag.txt`.

**Success:** the `PEN200-M18-GOLDEN{...}` flag, obtained through a **forged** ticket (not by logging in
as a real admin). Then write a half-page findings summary: list each weakness you exploited
(preauth-disabled account, SPN on an over-privileged service account, weak/reused passwords, krbtgt
exposure) and the specific fix for each (map them to the event IDs and mitigations in `content.md`).

## Teardown / reset

```bash
docker compose down -v        # stop everything and DELETE the domain database + flags
# To start completely fresh afterwards (re-provisions the domain):
docker compose up -d --build
```

`down -v` removes the containers, the private network and the provisioned AD database. Nothing persists
on your host outside this directory.

## Troubleshooting

- **`KRB_AP_ERR_SKEW_TOO_BIG`** — clock skew, not an auth failure. Fix your host clock
  (`ntpdate -q dc.corp.local` to measure) and re-run.
- **Kerberos name errors** — always use the FQDN `dc.corp.local` (the attacker image already has the
  `/etc/krb5.conf` realm and an `/etc/hosts` entry). The realm is uppercase `CORP.LOCAL`.
- **DC image won't build** on the pinned `samba=2:4.15.13*` version — the Ubuntu 22.04 archive
  occasionally supersedes a point release. Change the line in `dc/Dockerfile` to just `samba` and
  rebuild; any 4.15.x is fine.
- **`netexec` not found** — Kali renamed CrackMapExec to NetExec; the binary is `netexec` (alias `nxc`).
