# Active Directory: Introduction and Enumeration

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 17 · Level 200 (OSCP)

> Official description: *Understand the structure of Active Directory, learn to enumerate users,
> groups, trusts, and sensitive configurations using tools like BloodHound and PowerView to identify
> attack paths.*

Almost every enterprise network you will ever test is held together by **Active Directory (AD)** —
Microsoft's directory service for centrally managing Windows users, computers, and policy. On the
OSCP+ exam the "AD set" is three machines where you breach one host, then move through the domain to
Domain Admin. That journey is overwhelmingly *enumeration-driven*: the exploits are rarely memory
corruption and almost always **misconfiguration and over-permission**, and you only find them by
asking the domain the right questions.

This module is the first of three on AD (18 attacks authentication, 19 covers lateral movement). Here
you do no "attacking" in the exploit sense — you learn **what AD is** and **how to read it from a
low-privileged foothold**. That is deliberate: the single biggest difference between someone who
clears the AD set and someone who stalls is whether they enumerate the whole domain *before* they
start trying things. A domain user — any domain user, including the unprivileged account you land on
— can read the vast majority of the directory. Your job is to turn that read access into a map, and
then into an attack path.

Everything you do here you already have the foundations for: you authenticate with credentials
(Module 12), you work from a Windows or Linux foothold (Modules 13–14), and you reach the DC over the
network — sometimes through a pivot (Module 15). What is new is the **mental model of AD** and the
**tooling** — `net`, PowerShell/LDAP, PowerView, `ldapsearch`, `enum4linux-ng`, `netexec`, and above
all **BloodHound/SharpHound**, which turns thousands of objects and ACLs into a graph of "who can
compromise whom".

## Learning objectives

By the end of this module you should be able to:

1. **Explain the structure of Active Directory** — domains, trees, forests, OUs, Group Policy (GPO),
   and trusts — and the two authentication protocols (NTLM and Kerberos), including what an SPN is and
   why it matters.
2. **Enumerate a domain manually from a Windows foothold** using built-in tools (`net`, `nltest`,
   `setspn`, `dsquery`, the `[adsisearcher]` LDAP accelerator, and PowerShell) with no attacker tools
   dropped on disk.
3. **Enumerate a domain from Linux** against the DC's LDAP and SMB/RPC services using `ldapsearch`,
   `rpcclient`, `enum4linux-ng`, `netexec`, and Impacket's `GetUserSPNs.py`.
4. **Collect and analyse the domain with BloodHound** using SharpHound (Windows) or
   `bloodhound-python` (Linux), and read the graph to find a concrete privilege-escalation path to a
   high-value target such as Domain Admins.
5. **Find sensitive configuration that enumeration exposes** — cleartext secrets in user `description`
   fields, over-nested privileged groups, Kerberoastable service accounts (SPNs), and loot on
   authenticated-readable shares.
6. **Describe how defenders detect and limit AD enumeration** — directory-service auditing, the tiered
   administration model, honey objects, and reducing the data an unprivileged user can read.

## Background

### What Active Directory actually is

Active Directory Domain Services (AD DS) is a **replicated, hierarchical database** (an LDAP directory
plus a Kerberos key distribution center plus DNS) that runs on one or more **Domain Controllers (DCs)**.
Every user, computer, group, and policy is an **object** with **attributes** (`sAMAccountName`,
`memberOf`, `servicePrincipalName`, `description`, …). When a Windows machine is "joined to the domain",
it trusts the DC to authenticate users and to push configuration to it.

The structure is a nested set of containers:

```
Forest  "corp.local"                      <- top security boundary (one or more trees/domains)
 |
 +-- Domain  corp.local                   <- replication + policy boundary; one Kerberos realm
 |    |
 |    +-- Built-in groups  (Domain Admins, Enterprise Admins, Server Operators, ...)
 |    |
 |    +-- OU  "Workstations"               <- Organizational Unit: admin + GPO scoping container
 |    |      +-- WS01$, WS02$ (computers)
 |    +-- OU  "Servers"
 |    |      +-- DC01$ (the Domain Controller)
 |    +-- OU  "Staff"
 |           +-- stephanie, dave, maria ... (users)
 |
 +-- (optional) child domain  dev.corp.local   <- same tree, automatic two-way trust
 +-- (optional) separate tree  partner.com     <- same forest, different namespace
```

Key terms, precisely:

- **Domain** — a boundary of replication and authentication. All DCs in a domain hold a copy of the
  same directory and share one Kerberos realm (the realm name is the domain's DNS name uppercased,
  e.g. `CORP.LOCAL`). A domain has a NetBIOS short name too (e.g. `CORP`).
- **Tree** — one or more domains sharing a contiguous DNS namespace (`corp.local`, `dev.corp.local`).
- **Forest** — one or more trees. **The forest, not the domain, is the true security boundary.** All
  domains in a forest trust each other, so compromising one domain can lead to the whole forest.
- **Organizational Unit (OU)** — a container *inside* a domain used to organise objects and to apply
  Group Policy and delegated administration. OUs are not a security boundary; they are an admin
  convenience. (Note: "Users" and "Computers" are default *containers* (CN=), not OUs.)
- **Group Policy Object (GPO)** — a bundle of settings (password policy, scripts, software, registry,
  firewall) linked to a site, domain, or OU and applied to the users/computers beneath it. GPOs are
  where a lot of interesting configuration — and sometimes credentials — live. Who can *edit* a GPO
  linked to privileged machines is a classic escalation question (BloodHound surfaces it).
- **Trust** — a relationship that lets principals in one domain/forest authenticate to another.
  Trusts can be one-way or two-way, and intra-forest (automatic, transitive) or inter-forest (manual).
  Trust direction and transitivity decide how far an attack can reach; you enumerate them with
  `nltest /domain_trusts` or BloodHound.

### How authentication works: NTLM and Kerberos

AD supports two protocols. You must understand both because enumeration (and Module 18's attacks) ride
on them.

**NTLM** is the older challenge/response scheme. The client proves it knows the user's password (really
its NT hash) by answering a server challenge; the server (or the DC via Netlogon) validates it. NTLM
has no concept of tickets — every authentication is a fresh challenge. It is still everywhere as a
fallback (e.g. when you connect to a host by IP instead of name).

**Kerberos** is the default in a domain and is ticket-based:

```
   Client (stephanie)                         Domain Controller (KDC)
        |  1. AS-REQ (timestamp encrypted with user key)  --> |
        |  <-- 2. AS-REP: TGT (encrypted with krbtgt key) + session key
        |                                                      |
        |  3. TGS-REQ: "I want a ticket for SPN MSSQLSvc/dc01" |
        |      (presents TGT)                            -->   |
        |  <-- 4. TGS-REP: service ticket encrypted with the  |
        |          SERVICE ACCOUNT's key                       |
        |                                                      |
        |  5. AP-REQ: present service ticket to the service -->|  (the MSSQL service)
```

- The **TGT** (Ticket-Granting Ticket) is your "I logged in" token; you get it once at logon.
- A **TGS/service ticket** lets you reach one specific service. Crucially, **the TGS is encrypted with
  the service account's password hash.** That is the basis of *Kerberoasting* (Module 18): any domain
  user can request a service ticket for any SPN and then crack it offline.

**SPN (Service Principal Name)** — a string like `MSSQLSvc/dc01.corp.local:1433` or
`HTTP/web01.corp.local` that maps a service instance to the account that runs it. SPNs exist so
Kerberos knows which account's key to encrypt a service ticket with. For you as a tester, the
`servicePrincipalName` attribute on a *user* account is a flashing light: it marks a **service account**,
which usually has a weak, rarely-rotated password and often elevated rights. Enumerating SPNs is
therefore a core task, and every domain user can do it over LDAP.

### Why an unprivileged user can enumerate so much

By default, the special group **Authenticated Users** (effectively "any valid domain account") has
**read** access to most of the directory: the list of users and their attributes, groups and
membership, computers, OUs, GPOs, trusts, and the ACLs on objects. AD is a shared configuration store,
and clients *need* to read it to function. This is not a bug — but it means your throwaway foothold
account can map the entire domain. The whole offensive method flows from this fact:

```
  low-priv domain creds  ->  read the directory  ->  build a graph  ->  find the path  ->  take it
     (Module 12/13/14)        (THIS module)         (BloodHound)        (Module 18/19)
```

## Technique walkthroughs

> The commands below use the lab domain `corp.local` (NetBIOS `CORP`), DC `DC01` at `172.20.0.10`,
> and the foothold account `stephanie` / `Summer2024!`. Substitute your own values. On Linux, keep
> `/etc/hosts` pointing `dc01.corp.local` and `corp.local` at the DC IP, and make the DC your DNS
> server for Kerberos/SPN work.

### 1. Orient yourself from a Windows foothold (no tools dropped)

The first thing to establish on a new box: *am I on the domain, which domain, and who am I?* Everything
here is built into Windows, leaves almost no footprint, and works from any shell.

```cmd
:: who am I and what groups does my token carry
whoami /all

:: domain, DC, and basic domain info
systeminfo | findstr /B /C:"Domain"
set USERDOMAIN & set LOGONSERVER
nltest /dsgetdc:corp.local          :: which DC am I talking to
echo %USERDNSDOMAIN%

:: users, groups, and privileged group membership (queries the DC with /domain)
net user /domain                    :: all domain users
net user stephanie /domain          :: one user's groups + last logon
net group /domain                   :: all domain groups
net group "Domain Admins" /domain   :: who is Domain Admin
net group "Domain Computers" /domain
net accounts /domain                :: password policy (lockout threshold matters for Module 12/18)

:: trusts and domain controllers
nltest /domain_trusts
net group "Domain Controllers" /domain
```

**Why it works:** `net ... /domain` and `nltest` are LDAP/Netlogon queries the OS makes anyway; any
authenticated user may run them. **Expected output:** a full user and group list, the members of
Domain Admins, and the password/lockout policy. *The lockout threshold is load-bearing* — it decides
whether you can spray/Kerberoast loudly in Module 18.

### 2. LDAP enumeration from Windows with `[adsisearcher]` and `setspn`

`net` is coarse. To read arbitrary attributes — the ones that leak secrets — query LDAP directly. You
do not need any downloaded tool: PowerShell's `[adsisearcher]` type accelerator talks to the DC's LDAP.

```powershell
# every user's name + description (descriptions frequently contain passwords/notes)
$s = [adsisearcher]"(&(objectCategory=user)(objectClass=user))"
$s.PropertiesToLoad.AddRange(@("samaccountname","description"))
$s.PageSize = 200
$s.FindAll() | ForEach-Object { "{0,-20} {1}" -f $_.Properties.samaccountname, $_.Properties.description }

# all accounts that have an SPN  ==  service accounts  ==  Kerberoast candidates
([adsisearcher]"(&(objectCategory=user)(servicePrincipalName=*))").FindAll() |
  ForEach-Object { $_.Properties.samaccountname; $_.Properties.serviceprincipalname }
```

`setspn` does the SPN query even more simply:

```cmd
setspn -T corp.local -Q */*     :: list every SPN in the domain
```

**Why it works:** LDAP search filters let you select exactly the objects and attributes you want. The
filter `(servicePrincipalName=*)` returns only accounts with an SPN set — i.e. service accounts.
**Expected output:** a user list with `description` values (watch for a cleartext password or a flag),
and a list of SPN-bearing accounts such as `backup_svc` and `svc-web`.

### 3. PowerView — enumeration as a toolkit

[PowerView](https://github.com/PowerShellMafia/PowerSploit) (part of the archived PowerSploit, carried
on in community forks) wraps the LDAP/RPC calls above into readable cmdlets and adds ACL and
"hunting" logic. Import it in memory (it will trip AV on a real target — see Module 11 for evasion;
in the lab turn Defender's real-time protection off or use an allow-list).

```powershell
Import-Module .\PowerView.ps1          # or: IEX (Get-Content .\PowerView.ps1 -Raw)

Get-NetDomain                          # domain + forest info
Get-NetDomainController                 # DCs
Get-NetUser | select samaccountname,description,memberof
Get-NetUser -SPN | select samaccountname,serviceprincipalname   # Kerberoastable accounts
Get-NetGroup | select samaccountname
Get-NetGroupMember "Domain Admins"      # recurses nested groups
Get-NetComputer | select name,operatingsystem
Get-NetGroupMember -Recurse "Tier1 Admins"   # follow the nesting yourself

# the questions that lead to attack paths:
Find-InterestingDomainAcl -ResolveGUIDs | ? { $_.IdentityReferenceName -notmatch 'Admins' }
Get-NetGPO | select displayname, gpcfilesyspath
Find-LocalAdminAccess                   # which boxes does my current user admin? (noisy)
```

**Why it works:** PowerView issues the same LDAP searches but resolves SIDs/GUIDs to names and can walk
nested membership and ACLs for you. **Expected output:** the same objects as `[adsisearcher]`, plus
ACL findings (`Find-InterestingDomainAcl`) that hint at control edges BloodHound will later draw.

### 4. Enumerate the DC from Linux — LDAP, SMB, RPC

Often your foothold is a Linux box, or you simply prefer Kali. Everything above is reachable over the
network with credentials. Make sure name resolution and clock are right first (Kerberos is
time-sensitive; keep within ~5 minutes of the DC).

```bash
# anonymous/authenticated LDAP search for users and descriptions
ldapsearch -x -H ldap://172.20.0.10 -D 'stephanie@corp.local' -w 'Summer2024!' \
  -b 'DC=corp,DC=local' '(objectClass=user)' sAMAccountName description | less

# SPN accounts only
ldapsearch -x -H ldap://172.20.0.10 -D 'stephanie@corp.local' -w 'Summer2024!' \
  -b 'DC=corp,DC=local' '(servicePrincipalName=*)' sAMAccountName servicePrincipalName

# RPC: user list and the description fields (querydispinfo is gold for leaked passwords)
rpcclient -U 'CORP\stephanie%Summer2024!' 172.20.0.10 -c 'enumdomusers'
rpcclient -U 'CORP\stephanie%Summer2024!' 172.20.0.10 -c 'querydispinfo'
rpcclient -U 'CORP\stephanie%Summer2024!' 172.20.0.10 -c 'enumdomgroups'

# one-shot overview
enum4linux-ng -A -u stephanie -p 'Summer2024!' 172.20.0.10

# NetExec (the maintained CrackMapExec successor): users, groups, shares, loot
netexec smb 172.20.0.10 -u stephanie -p 'Summer2024!' --users
netexec smb 172.20.0.10 -u stephanie -p 'Summer2024!' --groups
netexec smb 172.20.0.10 -u stephanie -p 'Summer2024!' --shares
netexec ldap 172.20.0.10 -u stephanie -p 'Summer2024!' --kerberoasting kroast.out
```

**Why it works:** the DC exposes LDAP (389/636), SMB (445), and MS-RPC (135/139) to authenticated
users; these tools speak those protocols so you never touch a Windows box. **Expected output:** the
user/group lists, SPN accounts, a list of SMB shares (note which are readable by your account), and
`--kerberoasting` will dump the `$krb5tgs$` hashes of SPN accounts (you *crack* those in Module 18).

### 5. SMB shares — read what authenticated users can read

Shares are where configuration and secrets live (scripts, backups, `web.config`, password spreadsheets,
the dreaded `passwords.xlsx`). `SYSVOL` and `NETLOGON` exist on every DC and hold GPO data and logon
scripts — always worth reading.

```bash
smbclient -L //172.20.0.10/ -U 'CORP\stephanie%Summer2024!'   # list shares
smbclient //172.20.0.10/corp-data -U 'CORP\stephanie%Summer2024!'   # browse one
#   smb: \> recurse ON; prompt OFF; mget *

# or spider every readable share for interesting files
netexec smb 172.20.0.10 -u stephanie -p 'Summer2024!' -M spider_plus
```

**Why it works:** share ACLs are frequently set to "Authenticated Users: Read" for convenience.
**Expected output:** a list of non-default shares; reading `corp-data` should yield a flag file and a
leftover notes file.

### 6. BloodHound — turn the directory into an attack graph

Manual enumeration finds *facts*; BloodHound finds *paths*. A **collector** (SharpHound on Windows,
`bloodhound-python` on Linux) walks the directory and every object's ACL, writes JSON, and you import
it into the **BloodHound** GUI, which stores it in a Neo4j graph. You then ask graph questions like
"shortest path from `stephanie` to `Domain Admins`".

Collect from Linux (no Windows box needed):

```bash
bloodhound-python -u stephanie -p 'Summer2024!' -d corp.local -ns 172.20.0.10 \
  -c All --zip -o bh_corp
# produces bh_corp_<timestamp>.zip containing users/groups/computers/... JSON
```

Collect from a Windows foothold:

```powershell
# SharpHound.ps1 (community BloodHound release) or SharpHound.exe
Invoke-BloodHound -CollectionMethod All -Domain corp.local -ZipFileName bh.zip
```

Then, in the BloodHound GUI (start Neo4j, run `bloodhound`, drag the ZIP onto the window):

- Mark your foothold user as **Owned** (right-click → *Mark as Owned*).
- Run the pre-built query **"Shortest Paths to Domain Admins"**, or set `stephanie` as start node and
  a Domain Admins member as end node and run *Shortest Path*.
- Read the edges: `MemberOf`, `GenericAll`, `WriteDacl`, `AddMember`, `AdminTo`, `CanRDP`,
  `HasSession`. Each edge has a right-click **Help → Abuse** entry explaining how it is exploited
  (that exploitation is Modules 18–19; here you just need to *find* the path).

**Why it works:** AD's danger is emergent — no single object looks dangerous, but the *chain*
(nested groups, delegated ACLs, cached sessions) is. The graph makes the chain obvious.
**Expected output:** a highlighted path such as
`stephanie →[MemberOf]→ IT Support →[MemberOf]→ Tier1 Admins →[MemberOf]→ Domain Admins`,
i.e. `stephanie` is effectively Domain Admin through excessive group nesting.

## Tools reference

| Tool | Platform | What it does | One-line example |
|------|----------|--------------|------------------|
| `net` / `net.exe` | Windows (built-in) | users, groups, policy via `/domain` | `net group "Domain Admins" /domain` |
| `nltest` | Windows (built-in) | DCs, trusts | `nltest /domain_trusts` |
| `setspn` | Windows (built-in) | enumerate SPNs | `setspn -T corp.local -Q */*` |
| `[adsisearcher]` | Windows (PowerShell) | raw LDAP queries, any attribute | `([adsisearcher]"(servicePrincipalName=*)").FindAll()` |
| PowerView | Windows (PS script) | LDAP/ACL toolkit, nested membership | `Get-NetUser -SPN` |
| SharpHound | Windows (collector) | collect graph data for BloodHound | `Invoke-BloodHound -CollectionMethod All` |
| `ldapsearch` | Linux (`ldap-utils`) | LDAP queries from Kali | `ldapsearch -x -H ldap://DC -D user@dom -w pw -b DC=corp,DC=local '(objectClass=user)'` |
| `rpcclient` | Linux (`samba-common-bin`) | RPC user/group/desc enumeration | `rpcclient -U 'CORP\u%p' DC -c querydispinfo` |
| `enum4linux-ng` | Linux | one-shot SMB/RPC/LDAP overview | `enum4linux-ng -A -u u -p p DC` |
| `netexec` (nxc) | Linux | SMB/LDAP users, groups, shares, kerberoast, spider | `netexec smb DC -u u -p p --shares` |
| `GetUserSPNs.py` | Linux (Impacket) | list/roast SPNs over Kerberos | `GetUserSPNs.py corp.local/u:pw -dc-ip DC` |
| `bloodhound-python` | Linux (collector) | collect graph data without Windows | `bloodhound-python -u u -p p -d corp.local -ns DC -c All` |
| BloodHound + Neo4j | GUI | analyse the graph, find paths | query: *Shortest Paths to Domain Admins* |
| `smbclient` | Linux | browse/read SMB shares | `smbclient //DC/corp-data -U 'CORP\u%p'` |

## Common pitfalls

- **DNS and the clock.** From Linux, if `dc01.corp.local` doesn't resolve to the DC and Kerberos
  (SPN/roast) work fails, fix `/etc/hosts` and set the DC as your resolver; keep your clock within ~5
  minutes of the DC (`sudo ntpdate <dc>` / `faketime`) or you get `KRB_AP_ERR_SKEW`.
- **Spraying before reading the lockout policy.** Always run `net accounts /domain` / `--pass-pol`
  *first*. A low lockout threshold means your authenticated enumeration itself (repeated bad binds) can
  lock accounts — enumerate with *known-good* creds, and never brute force until you know the policy.
- **Confusing where privilege comes from.** `net group "Domain Admins"` shows *direct* members only.
  Effective membership can arrive through **nested groups** — `Get-NetGroupMember -Recurse` or
  BloodHound is what reveals it. Many testers miss the path because they only looked one level deep.
- **Trusting a single collector run.** SharpHound/`bloodhound-python` snapshot the domain at one moment;
  `HasSession` edges are time-sensitive. Re-collect, and don't assume a session seen once is still there.
- **Treating OUs as security boundaries.** They are not. Delegated rights on an OU or a GPO linked to it
  are what matter — read the ACLs, not just the tree shape.
- **Dropping PowerView/SharpHound on a monitored host unprotected.** On a real engagement these are
  signatured; collection generates distinctive LDAP and event traffic. Prefer built-ins first, and see
  Modules 11 (evasion) and the detection section below.

## Detection and mitigation

Enumeration is hard to *prevent* (authenticated users must read the directory) but very possible to
*detect and constrain*. For each thing you did above, here is what a defender should do.

**Audit directory reads and authentication.**
- Enable **Directory Service Access** auditing and watch Security event **4662** (operation on an AD
  object) — bulk ACL/attribute reads from a non-admin account are a SharpHound signature. Correlate
  with **4624/4625** (logon/failed logon), **4768/4769** (Kerberos TGT/TGS requests — a burst of 4769
  for many SPNs from one user is Kerberoasting), and **4798/4799** (enumeration of local group
  membership, as SharpHound does).
- Monitor **abnormal LDAP query volume/shape** at the DC (ETW / `Microsoft-Windows-LDAP-Client`,
  or defensive tooling). One account pulling every user, group, ACL, and SPN in seconds is not normal.

**Reduce what an unprivileged user can read.**
- Keep **secrets out of readable attributes**: never put passwords in `description`, `info`, or GPP
  (Group Policy Preferences) `cpassword`. Audit these attributes regularly — an attacker will.
- Set share ACLs to least privilege; "Authenticated Users: Read" on a share full of scripts/backups is
  how loot leaks. Review `SYSVOL` for scripts containing credentials.
- Reduce the attack surface SPNs create: service accounts should use **group Managed Service Accounts
  (gMSA)** with long, auto-rotated passwords, which defeats offline Kerberoasting.

**Fix the structural problems BloodHound finds.**
- Implement the **tiered administration model** (Tier 0 = DCs/identity, Tier 1 = servers, Tier 2 =
  workstations): credentials from a higher tier must never log on to a lower tier, which breaks the
  `HasSession`/credential-theft chains. Use **Protected Users**, **Authentication Policies/Silos**, and
  LAPS for local admin passwords.
- Flatten **over-nested privileged groups** — the lab's `stephanie → IT Support → Tier1 Admins → Domain
  Admins` path is pure misconfiguration. Audit membership of Domain/Enterprise Admins, Backup/Server
  Operators, and anything with `DCSync`/`WriteDacl` over the domain.
- Review **object ACLs** (`GenericAll`, `WriteDacl`, `AddMember`, `GenericWrite`) — run BloodHound
  yourself on a schedule; defenders can and should use the same tool to find and close paths before an
  attacker walks them.

**Deception.** Plant **honey objects** — a decoy "admin" account or a honey SPN with no legitimate use:
any TGS request (4769) for it is a high-fidelity Kerberoasting alert, since no real workload ever asks
for it.

## Key takeaways

- Active Directory is a replicated LDAP/Kerberos directory on Domain Controllers; the **forest** is the
  real security boundary, and OUs are for administration and GPO, not security.
- AD supports **NTLM** (challenge/response) and **Kerberos** (ticket-based, default). A TGS is encrypted
  with the *service account's* key, which is why **SPNs** mark the accounts worth attacking.
- By default **any authenticated user can read most of the directory** — users, groups, computers,
  GPOs, trusts, ACLs, and SPNs — so a low-priv foothold is enough to map the whole domain.
- Enumerate the **same facts many ways**: built-in `net`/`[adsisearcher]`/`setspn` from Windows, and
  `ldapsearch`/`rpcclient`/`enum4linux-ng`/`netexec` from Linux. Read `description` fields and shares.
- **BloodHound** is the force multiplier: it turns objects and ACLs into a graph and reveals the
  *path* — nested groups, delegated ACLs, sessions — that no single query exposes.
- Enumeration is where OSCP-style AD is won. Map first, exploit (Modules 18–19) second.

## Further reading

- MITRE ATT&CK: Account Discovery: Domain Account (**T1087.002**), Permission Groups Discovery: Domain
  Groups (**T1069.002**), Remote System Discovery (**T1018**), Domain Trust Discovery (**T1482**),
  and Steal or Forge Kerberos Tickets: Kerberoasting (**T1558.003**).
- Microsoft: *Active Directory Domain Services Overview*, and *[MS-ADTS]* / *[MS-KILE]* (Kerberos)
  protocol specifications on Microsoft Learn.
- Microsoft: *Securing privileged access — the tiered access model* and *Protected Users / Authentication
  Policies and Silos* documentation.
- RFC 4120 (The Kerberos Network Authentication Service V5) and RFC 4511 (LDAP: The Protocol).
- BloodHound community documentation (edge/abuse reference) and the SharpHound collection docs.
- Game of Active Directory (GOAD) project documentation for a full, vulnerable multi-domain lab.
