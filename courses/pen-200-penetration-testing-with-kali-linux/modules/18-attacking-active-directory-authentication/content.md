# Attacking Active Directory Authentication

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 18 · Level 200 (OSCP)

> Official description: *Exploit weaknesses in Active Directory authentication mechanisms (Kerberos,
> NTLM, etc) to compromise credentials and gain unauthorized access.*

Module 17 taught you to *map* the domain — users, groups, SPNs, trusts, ACLs — usually from a single
low-privileged foothold. This module turns that map into **credentials**. Active Directory's two
authentication protocols, **NTLM** and **Kerberos**, were designed in an era that trusted the
internal network, and both leak material an attacker can take offline and crack, or replay directly
without ever learning a password. None of the attacks here are "exploits" in the memory-corruption
sense; they are the *intended* behaviour of the protocols used against weak configuration — which is
exactly why they are so reliable and so central to the OSCP exam's AD set.

The through-line of the module is a single idea: **in a Windows network, a password hash is as good
as the password, and often a signed ticket is as good as the hash.** Once you internalise how a TGT,
a TGS and an NT hash relate, password spraying, AS-REP roasting, Kerberoasting, pass-the-hash,
overpass-the-hash, pass-the-ticket, and silver/golden tickets stop being a list of tricks and become
one coherent attack surface. We finish, as always, with the defender's view: the event IDs that fire,
and the configuration that makes each attack fail.

## Learning objectives

By the end of this module you should be able to:

1. **Explain the NTLM and Kerberos authentication flows** — challenge/response for NTLM; AS-REQ/AS-REP
   and TGS-REQ/TGS-REP for Kerberos — and identify exactly which message an attacker captures or
   abuses in each attack.
2. **Spray passwords against a domain** safely (respecting lockout policy) and obtain a valid domain
   credential from a weak, reused password.
3. **Perform AS-REP roasting** against accounts with Kerberos pre-authentication disabled, and crack
   the recovered `$krb5asrep$` hash offline.
4. **Perform Kerberoasting** against service accounts with SPNs, and crack the recovered
   `$krb5tgs$` hash offline to recover a service-account password.
5. **Reuse recovered secrets without the plaintext** — pass-the-hash, overpass-the-hash and
   pass-the-ticket — and explain why each works at the protocol level.
6. **Describe and (in a domain you own) demonstrate silver and golden tickets**, and explain the
   trust relationship each forges.
7. **Describe detection and mitigation** for every technique — strong service-account passwords, AES
   enforcement, honeytokens, and the Windows Security event IDs (4768, 4769, 4624/4625, 4648) that
   reveal each attack.

## Background

### Two protocols, one secret

Both protocols ultimately rely on the user's **NT hash**: the MD4 of the UTF-16LE password
(`NT = MD4(UTF-16LE(password))`), stored in the DC's `NTDS.dit`. There is no salt and no iteration —
the only thing standing between a captured hash and the plaintext is the password's strength. This is
why password *policy* is the root mitigation for almost everything in this module.

**NTLM** is the legacy challenge/response protocol. It never sends the hash or password over the
wire; instead:

```
Client                                   Server (or DC via Netlogon)
  | ---- NEGOTIATE ----------------------> |
  | <--- CHALLENGE (8-byte nonce) -------- |
  | ---- AUTHENTICATE (NTLM response) ---> |   response = HMAC-MD5(NT hash, nonce + ...)
```

Two consequences matter. First, because the response is computed *directly from the NT hash*, an
attacker who holds the hash can authenticate without ever knowing the password — this is
**pass-the-hash**. Second, the protocol has no channel binding by default, so a man-in-the-middle can
forward a victim's AUTHENTICATE message to a different server — this is **NTLM relay**.

**Kerberos** (Windows uses Kerberos v5, RFC 4120) replaces challenge/response with signed, time-limited
**tickets** issued by the DC acting as a **Key Distribution Center (KDC)**. The flow has two stages:

```
                     ┌──────────────────────── KDC (Domain Controller) ────────────────────────┐
                     │  AS = Authentication Service      TGS = Ticket-Granting Service          │
                     └───────────────────────────────────────────────────────────────────────-┘
  (1) AS-REQ  ──────────────────────────────────>   timestamp encrypted with USER's key (preauth)
  (2) AS-REP  <──────────────────────────────────   TGT  (encrypted with KRBTGT key)
                                                     + session key (encrypted with USER's key)
  (3) TGS-REQ ──────────────────────────────────>   "give me a ticket for SPN X", presents TGT
  (4) TGS-REP <──────────────────────────────────   TGS/service ticket (encrypted with SERVICE's key)
  (5) AP-REQ  ──── presents TGS to the service ──>   service decrypts with its own key → access
```

The keys that encrypt tickets are derived from NT hashes (for RC4) or from AES keys:

- The **TGT** (step 2) is encrypted with the **krbtgt** account's key. Only the DC can read it —
  which is why forging one requires the krbtgt hash (the **golden ticket**).
- The **TGS** (step 4) is encrypted with the **target service account's** key. Anyone who holds that
  account's hash can forge service tickets for it (the **silver ticket**) — and, crucially, anyone
  can *request* one and crack it offline (**Kerberoasting**).
- The **AS-REP** (step 2) contains data encrypted with the **requesting user's** key. Normally you
  must prove you know that key *first* (pre-authentication) — but if preauth is disabled, anyone can
  request the AS-REP and crack it offline (**AS-REP roasting**).

Hold onto that mapping; every attack below is "which ticket, encrypted with whose key, can I obtain
and then either crack or replay?"

### Hash and ticket formats you will see

| Artefact | Source | Encrypted with | Attack | Hashcat mode |
|----------|--------|----------------|--------|--------------|
| `$krb5asrep$23$user@REALM...` | AS-REP, preauth disabled | user's RC4 key (NT hash) | AS-REP roast | 18200 |
| `$krb5tgs$23$*user$REALM$spn*...` | TGS-REP (RC4) | service account's NT hash | Kerberoast | 13100 |
| `$krb5tgs$18$...` | TGS-REP (AES256) | service account's AES key | Kerberoast (AES) | 19700 |
| `aad3b435...:<32 hex>` | SAM/NTDS/secretsdump | — (it *is* the NT hash) | pass-the-hash | — |

The leading `23` means RC4-HMAC (fast to crack); `17`/`18` mean AES128/AES256 (far slower). Forcing
AES on service accounts is therefore a real mitigation, not just hygiene.

## Technique walkthroughs

Throughout, the lab domain is `corp.local` (NetBIOS `CORP`) and the DC is `dc.corp.local`. Commands
assume you can reach the DC on the lab network and have a starting low-privileged credential (as you
would after Module 17 enumeration).

### 1. Password spraying

**What:** try *one* password against *many* accounts, instead of many passwords against one. **Why it
works:** domains enforce account lockout (e.g. 5 bad attempts / 30 min), so vertical brute force locks
users out and gets you noticed. One carefully chosen password (`Season+Year!`, `CompanyName1`,
`Welcome1`) across the whole user list stays under the threshold while still hitting the handful of
users who chose it.

```bash
# Enumerate the lockout policy FIRST so you don't lock the domain out
netexec smb dc.corp.local -u jdoe -p 'Autumn2024!' --pass-pol

# Spray one password across a user list (null/low-priv creds can read the user list via RID cycling)
netexec smb dc.corp.local -u users.txt -p 'Spring2024!' --continue-on-success
```

Expected output: a `[+] corp.local\user:Spring2024!` line for each hit. netexec only reports the
hits; everything else is `[-]`. A confirmed credential is your pivot into the rest of this module.

**Discipline:** count your attempts per user against the policy window. "One spray per lockout window"
is the rule that keeps you from a very awkward call to the client.

### 2. AS-REP roasting

**What:** request the AS-REP for any account that has *"Do not require Kerberos preauthentication"*
set, and crack the user-key-encrypted blob it contains. **Why it works:** pre-authentication exists
precisely to stop this — normally the KDC refuses to issue the AS-REP until you prove you know the
user's key. With preauth disabled, the KDC hands the encrypted blob to *anybody who asks*, giving you
an offline-crackable hash for that user **without any credentials at all**.

```bash
# No credentials needed if you can name the accounts; -request pulls the hashes
impacket-GetNPUsers corp.local/ -usersfile users.txt -no-pass -dc-ip 10.13.37.10 -format hashcat

# With a valid credential, let the DC enumerate preauth-disabled accounts for you
impacket-GetNPUsers corp.local/jdoe:'Autumn2024!' -request -dc-ip 10.13.37.10 -format hashcat -outputfile asrep.hash
```

You get `$krb5asrep$23$svc-legacy@CORP.LOCAL:...`. Crack it offline:

```bash
hashcat -m 18200 asrep.hash /usr/share/wordlists/rockyou.txt
```

### 3. Kerberoasting

**What:** request a service ticket (TGS) for every account that has a **Service Principal Name (SPN)**,
and crack the service-account-key-encrypted ticket offline. **Why it works:** *any* authenticated
user may request a TGS for *any* SPN — that is normal Kerberos. The TGS is encrypted with the service
account's own key (its NT/AES hash), so a crackable ticket falls out for every service account. Service
accounts are the juicy target because their passwords are often set once, never rotated, and
frequently over-privileged (a service account in Domain Admins is a classic finding).

```bash
# Any domain credential lets you roast every SPN in the domain
impacket-GetUserSPNs corp.local/jdoe:'Autumn2024!' -dc-ip 10.13.37.10 -request -outputfile kerberoast.hash

hashcat -m 13100 kerberoast.hash /usr/share/wordlists/rockyou.txt
```

The recovered plaintext is a real domain credential. Always check *what that account can do* — if it
is a Domain Admin, Kerberoasting just ended the engagement.

### 4. NTLM relay (concept)

You will not run a relay in this local lab (it needs a coerced victim and SMB signing disabled), but
you must understand it. Because an NTLM AUTHENTICATE message is computed from a challenge and is not
bound to a destination, an attacker positioned in the middle (via LLMNR/NBT-NS/mDNS poisoning with
**Responder**, or by coercing authentication) can **forward** a victim's authentication to a *third*
server and act as the victim there:

```
victim ──auth──> attacker(ntlmrelayx) ──relayed auth──> target server (SMB signing OFF) ──> code/creds
```

The two preconditions are the whole mitigation story: **SMB signing enforced** (so relayed SMB is
rejected) and **broadcast name resolution disabled** (so there is nothing to poison). Tools:
`responder`, `impacket-ntlmrelayx`.

### 5. Pass-the-hash, overpass-the-hash, pass-the-ticket

Once you hold a *hash* or a *ticket*, you often never need the plaintext.

**Pass-the-hash (PtH)** — authenticate over NTLM using the NT hash directly. Works for any
NTLM-capable service (SMB, WinRM, WMI):

```bash
netexec smb dc.corp.local -u svc-mssql -H '0123...<NT hash>' --shares
impacket-psexec -hashes :<NThash> corp.local/svc-mssql@dc.corp.local
```

**Overpass-the-hash (pass-the-key)** — convert an NT/AES hash into a *Kerberos TGT*, then use Kerberos
instead of NTLM (quieter, and reaches Kerberos-only services):

```bash
impacket-getTGT corp.local/svc-mssql -hashes :<NThash> -dc-ip 10.13.37.10
export KRB5CCNAME=svc-mssql.ccache
netexec smb dc.corp.local -k --use-kcache --shares
```

**Pass-the-ticket (PtT)** — you already have a `.ccache`/`.kirbi` ticket (stolen from memory, or
produced by the step above); just set `KRB5CCNAME` and use `-k`. The service trusts the ticket's
signature, not your identity.

The distinction to keep straight: PtH speaks **NTLM** with a hash; overpass-the-hash turns a hash into
a **TGT**; PtT reuses an **existing ticket**. All three skip the password.

### 6. Silver and golden tickets

These forge tickets rather than request them, so they need a *key* you should never have.

**Silver ticket** — forge a **TGS** for one specific service using that service account's hash. You
compromised a service's password/hash (e.g. via Kerberoasting), so you can mint service tickets for it
offline, with any user and group membership you like, and the service will accept them because it only
validates the ticket with its own key — **the DC is never contacted**, so it is very stealthy but
scoped to that one service.

**Golden ticket** — forge a **TGT** using the **krbtgt** account's hash. The TGT is the master key to
the whole domain: with the krbtgt hash you can issue yourself a TGT for any user (including a
non-existent "admin" in Domain Admins), and every service in the domain will honour the TGS tickets
derived from it. It requires prior domain compromise (you must have dumped krbtgt), so it is a
*persistence*/post-DA technique, not an entry vector.

```bash
# Demonstrated only against a domain you own, AFTER compromising it:
impacket-secretsdump corp.local/Administrator:'<pw>'@dc.corp.local -just-dc-user krbtgt
impacket-ticketer -nthash <krbtgt NT> -domain-sid <S-1-5-21-...> -domain corp.local goldenuser
export KRB5CCNAME=goldenuser.ccache
impacket-psexec -k -no-pass corp.local/goldenuser@dc.corp.local
```

## Tools reference

| Tool | Purpose | Key flags | One-line example |
|------|---------|-----------|------------------|
| `netexec` (nxc) | Spray, PtH, enumerate shares/policy | `-u -p / -H`, `--pass-pol`, `--continue-on-success`, `-k` | `netexec smb dc -u users.txt -p 'Spring2024!' --continue-on-success` |
| `impacket-GetNPUsers` | AS-REP roasting | `-request`, `-no-pass`, `-format hashcat` | `impacket-GetNPUsers corp.local/ -usersfile u.txt -no-pass` |
| `impacket-GetUserSPNs` | Kerberoasting | `-request`, `-outputfile` | `impacket-GetUserSPNs corp.local/jdoe:pw -request` |
| `impacket-getTGT` | Hash/password → TGT (overpass-the-hash) | `-hashes :<NT>` | `impacket-getTGT corp.local/u -hashes :<NT>` |
| `impacket-secretsdump` | Dump NTDS/krbtgt (needs DA/DC) | `-just-dc-user`, `-just-dc` | `impacket-secretsdump corp.local/adm:pw@dc -just-dc-user krbtgt` |
| `impacket-ticketer` | Forge golden/silver tickets | `-nthash`, `-domain-sid`, `-spn` | `impacket-ticketer -nthash <k> -domain-sid <sid> -domain corp.local user` |
| `impacket-psexec` / `-wmiexec` | Execute via PtH/PtT | `-hashes`, `-k -no-pass` | `impacket-psexec -hashes :<NT> corp.local/u@host` |
| `hashcat` | Crack roast hashes | `-m 18200`, `-m 13100`, `-m 19700` | `hashcat -m 13100 kerb.hash rockyou.txt` |
| `john` | CPU cracking alternative | `--format=krb5asrep`, `--format=krb5tgs` | `john --format=krb5tgs kerb.hash` |
| `responder` / `impacket-ntlmrelayx` | Poisoning / NTLM relay | `-I`, `-t`, `-smb2support` | `responder -I eth0` |

Clock skew note: Kerberos tickets are time-sensitive (±5 minutes). If `-k` commands fail with
`KRB_AP_ERR_SKEW`, sync your clock to the DC: `sudo ntpdate dc.corp.local` (or `rdate`).

## Common pitfalls

- **Locking out the domain.** Spraying without reading `--pass-pol` is the fastest way to lock every
  account and burn the engagement. One attempt per account per lockout window.
- **Wrong realm case / name resolution.** Kerberos is picky: the realm is usually UPPERCASE
  (`CORP.LOCAL`), and you must resolve the DC by its FQDN. Put the DC in `/etc/hosts` and set the realm
  correctly or every `-k` call fails cryptically.
- **Clock skew.** `KRB_AP_ERR_SKEW_TOO_BIG` is not an auth failure — your clock is off. Sync it.
- **Forgetting AES-only accounts can't be RC4-roasted cheaply.** If a roast hash comes back as
  `$krb5tgs$18$` (AES256), cracking is far slower; triage RC4 (`$23$`) targets first.
- **Confusing hash with password in impacket syntax.** `-hashes` takes `LMhash:NThash`; with no LM
  hash use a leading colon: `-hashes :<NThash>`. Passing a plaintext there silently fails.
- **Assuming a cracked service account is low-value.** Always resolve its group memberships (Module
  17's BloodHound/PowerView). Over-privileged service accounts are the norm, not the exception.
- **Running relay/golden tickets off your own lab.** Relaying real users or forging tickets against
  any domain you do not own is illegal. These are owner-only techniques here.

## Detection and mitigation

**The root fix is password strength and account hygiene.** Everything offline-crackable in this module
(AS-REP, Kerberoast, any captured NTLM) is only dangerous because the underlying password is weak and
unsalted. Specifically:

- **Service accounts:** use **Group Managed Service Accounts (gMSA)** or **Managed Service Accounts**,
  which set 120+ character random passwords that rotate automatically and are effectively uncrackable.
  Where that is impossible, mandate 25+ character random passphrases and rotate them.
- **Enforce AES, disable RC4** for Kerberos (`msDS-SupportedEncryptionTypes`); AES tickets are
  orders of magnitude slower to crack and remove the cheap RC4 roast.
- **Remove *"Do not require preauthentication"*** from every account that doesn't genuinely need it
  (it almost never does) — that single flag is the entire AS-REP roast prerequisite.
- **Enforce SMB signing and disable LLMNR/NBT-NS/mDNS** to kill NTLM relay and poisoning; migrate off
  NTLM toward Kerberos-only where possible.
- **Protect krbtgt:** rotate the krbtgt password twice (golden tickets survive one rotation), and
  treat Tier-0 (DC/krbtgt) as crown jewels. Enable the Protected Users group and credential guarding.
- **Honeytokens:** create a decoy service account with a fake SPN and a strong password that no
  service uses. *Any* TGS request for it (event **4769**) is almost certainly a Kerberoast and makes
  an excellent high-fidelity alert.

**What the defender sees (Windows Security log):**

| Event ID | Meaning | Attack signal |
|----------|---------|---------------|
| **4768** | Kerberos TGT requested (AS-REQ/AS-REP) | AS-REP roasting shows TGT requests for preauth-disabled accounts; `Pre-Auth Type 0`; RC4 (`0x17`) requests are suspicious |
| **4769** | Kerberos service ticket requested (TGS) | Kerberoasting = bursts of 4769 with encryption type `0x17` (RC4) from one host; a 4769 for a honeytoken SPN is a near-certain alert |
| **4771** | Kerberos pre-auth failed | password spraying / brute force (failure code `0x18`) |
| **4625 / 4624** | NTLM logon failure / success | spray = many 4625 across accounts from one source, then a 4624; type 3 (network) logons for PtH |
| **4648** | Logon with explicit credentials | overpass-the-hash / runas patterns |
| **4662 / 4624 type 9** | | anomalous replication (secretsdump DCSync) and NewCredentials logons |

Correlation beats any single ID: many accounts failing from one host in a short window (spray), a
single host requesting dozens of RC4 service tickets (Kerberoast), or a TGT whose lifetime is 10 years
(forged golden ticket) are the patterns a SOC tunes for.

## Key takeaways

- NTLM and Kerberos both derive from the unsalted **NT hash**, so weak passwords are the master
  vulnerability; service accounts are the softest target because their passwords rarely rotate.
- **AS-REP roasting** needs *no credentials* (just preauth-disabled accounts); **Kerberoasting** needs
  *any* domain credential and targets SPNs. Both produce offline-crackable hashes.
- **Password spraying** trades depth for breadth to defeat lockout — always read the policy first.
- A hash or ticket is usually as good as the password: **pass-the-hash** (NTLM), **overpass-the-hash**
  (hash→TGT), **pass-the-ticket** (reuse a ticket). **Silver** tickets forge one service's TGS;
  **golden** tickets forge any TGT from the krbtgt hash and own the domain.
- Defence is configuration, not patching: gMSA, AES-only, no preauth exceptions, SMB signing, krbtgt
  rotation, and honeytoken SPNs monitored via 4768/4769.

## Further reading

- RFC 4120 — *The Kerberos Network Authentication Service (V5)*.
- RFC 6113 / RFC 4556 — Kerberos pre-authentication (FAST, PKINIT).
- Microsoft — *[MS-NLMP]* NT LAN Manager (NTLM) Authentication Protocol; *[MS-KILE]* Kerberos Protocol
  Extensions; *[MS-PAC]* Privilege Attribute Certificate Data Structure.
- Microsoft Learn — *Audit Kerberos Authentication Service / Service Ticket Operations* (events 4768,
  4769, 4771); *Group Managed Service Accounts* overview.
- MITRE ATT&CK — T1110.003 (Password Spraying), T1558.004 (AS-REP Roasting), T1558.003 (Kerberoasting),
  T1550.002 (Pass-the-Hash), T1550.003 (Pass-the-Ticket), T1558.001 (Golden Ticket),
  T1558.002 (Silver Ticket), T1557.001 (LLMNR/NBT-NS Poisoning and SMB Relay).
- Impacket and NetExec (CrackMapExec successor) official documentation.
