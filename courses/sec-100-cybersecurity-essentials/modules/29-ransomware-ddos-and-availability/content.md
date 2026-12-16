# Ransomware, DDoS, and Availability

Course: SEC-100 (Cybersecurity Essentials) · Module 29 · Level 100 (OSCC-SEC)
Previous: Social Engineering and Phishing · Next: WiFi Security

Modules 27 and 28 covered two ways attackers get *in* — malware and social engineering. This module is
about two of the ways they turn that access into damage you *feel*: **ransomware**, which takes your data
hostage, and **DDoS**, which takes your service offline. Both are attacks on the **A** in the CIA triad —
**Availability** — the pillar that is easy to overlook until the day nothing works. We finish on the
engineering discipline that answers both: **resilience** — backups, redundancy, failover, and the
recovery targets (RTO/RPO) that turn "we'll be fine" into a tested plan.

This is a level-100 module. Every term is defined from first principles, and the whole thing is framed
**defensively**: you will learn how these attacks work *so you can defend against them*. Nothing here
teaches you to build ransomware or launch a DDoS, and the lab uses only safe, reversible, offline
stand-ins on data you own.

## Learning objectives

By the end of this module you should be able to:

1. Explain the **Availability** pillar of the **CIA triad** and why downtime and data loss are security
   failures, not just IT problems.
2. Describe how **ransomware** works end to end — initial access, encryption, **double/triple
   extortion**, data-leak sites, and the **Ransomware-as-a-Service (RaaS)** ecosystem — and its impact.
3. Lay out the **ransomware defensive playbook**: prevention, detection of pre-encryption behaviour, the
   central role of **tested offline/immutable backups**, incident-response specifics, and why **paying is
   not a recovery plan**.
4. Classify **DDoS** attacks (**volumetric**, **protocol**, **application-layer**), explain
   **amplification/reflection** and **botnets**, and name the standard defences (upstream scrubbing,
   CDN/anycast, rate limiting, overprovisioning).
5. Define **RTO**, **RPO**, **redundancy**, **failover**, and the role of **DR** and **business-continuity
   (BCP)** planning in making a service survive both kinds of attack.

## Background

### The CIA triad and why Availability matters

Security has three classic objectives, the **CIA triad**:

- **Confidentiality** — only authorised people can read the data.
- **Integrity** — the data is correct and has not been tampered with.
- **Availability** — the data and services are there when legitimate users need them.

Beginners focus on confidentiality (don't let secrets leak) and forget that **a system you cannot reach is
just as useless as one that was stolen**. A hospital whose records are encrypted cannot treat patients; an
online shop that is knocked offline for a day loses a day of revenue and a chunk of its reputation.
Availability failures are *security* failures because an attacker caused them on purpose.

Ransomware is primarily an attack on **availability and integrity** (your data is still there but you
can't use it, and increasingly also on **confidentiality** once attackers steal a copy first). DDoS is a
pure **availability** attack. The defences — backups, redundancy, capacity, rehearsed recovery — are all
forms of **resilience**: the ability to keep working, or get working again fast, when something goes wrong.

### What ransomware is

**Ransomware** is malicious software that makes a victim's data or systems unusable — almost always by
**encrypting** files with a key only the attacker holds — and then demands a **ransom** (usually in
cryptocurrency) in exchange for the key. The encryption itself uses legitimate, strong cryptography (the
same AES/RSA building blocks from Module 15); the "attack" is that *the attacker* controls the key, not
you. That is why you cannot simply "decrypt it yourself" — and why the lab uses a deliberately *reversible*
stand-in to make the point that **you should never count on reversing real ransomware**.

### How a ransomware attack unfolds

```
  INITIAL ACCESS      EXECUTION &        EXFILTRATION      ENCRYPTION &        EXTORTION
  (get in)            SPREAD             (steal a copy)    IMPACT              (get paid)
  ───────────         ───────────        ───────────       ───────────         ───────────
  phishing email      disable backups    copy sensitive    encrypt files,      ransom note +
  stolen/weak creds   & security tools    data out to       delete shadow       countdown timer;
  exposed RDP/VPN     privilege esc.      attacker infra    copies, drop        threaten to leak
  unpatched service   lateral movement                     ransom note         on a "leak site"
```

1. **Initial access.** The attacker gets a foothold — a user clicks a phishing attachment (Module 28),
   an exposed Remote Desktop (RDP) or VPN is reached with a stolen or weak password, or an unpatched
   internet-facing service is exploited (Module 26). **Valid stolen credentials and unpatched remote
   access are the two most common doorways.**
2. **Execution and spread.** The intruder escalates privileges, moves **laterally** to other machines
   (Module 20), and — crucially — hunts for and **disables backups and security tools** so recovery is
   harder. A good operator spends days quietly mapping the network before doing anything visible.
3. **Exfiltration.** Modern crews **copy sensitive data out first** (see double extortion below).
4. **Encryption and impact.** The payload encrypts files across as many systems as it can reach, deletes
   Windows **Volume Shadow Copies** and local backups, and drops a **ransom note** in every folder.
5. **Extortion.** The victim gets a demand, usually with a countdown timer and a link to a negotiation
   portal.

### The shift to double and triple extortion

Early ransomware (circa 2013–2017) only encrypted. Once organisations got better at restoring from
backups and simply *not paying*, attackers added leverage:

- **Single extortion:** "Pay or you don't get your files back." Backups defeat this.
- **Double extortion:** attackers **steal a copy of the data before encrypting**, then threaten to
  **publish it** on a public **data-leak site** unless paid. Now backups alone don't save you — the
  confidentiality breach already happened. This is the dominant model today.
- **Triple extortion:** add further pressure — a **DDoS** attack on the victim, and/or direct threats to
  the victim's customers, patients, or partners whose data was stolen.

The practical lesson: **a clean backup lets you recover your operations, but it does not un-leak stolen
data.** Preventing initial access and detecting the intruder *before* exfiltration still matters enormously.

### The Ransomware-as-a-Service (RaaS) ecosystem

Ransomware is an **economy**, not a lone hacker. In the **RaaS** model:

- **Operators** build and maintain the ransomware, the leak site, and the payment/negotiation
  infrastructure — like a software vendor.
- **Affiliates** rent that toolkit, break into victims, and run the attacks, splitting the ransom with the
  operators (often 70–80% to the affiliate).
- **Initial Access Brokers (IABs)** specialise in breaking in and **sell footholds** (valid VPN/RDP
  credentials, web shells) to affiliates.

This division of labour is why ransomware scales: an affiliate needs no cryptography skills, and brands
**rebrand** and reappear after takedowns. Defensively, it means the "who" matters less than the repeatable
**how** — and the how is dominated by phishing, stolen credentials, and unpatched remote access.

### Impact

Beyond the ransom itself, the real costs are **downtime** (operations stop), **recovery labour**
(rebuilding systems), **data-breach liability** from the leaked data, **regulatory penalties**, and
**reputational damage**. For hospitals, utilities, and manufacturers the impact can be physical and
life-threatening. Industry studies consistently find the **downtime and recovery cost far exceeds the
ransom** — which is one more reason paying is not the win it looks like.

### What DDoS is

A **Denial-of-Service (DoS)** attack tries to make a service unavailable to legitimate users. A
**Distributed** Denial-of-Service (**DDoS**) does it from **many sources at once** — typically a
**botnet** of thousands of compromised computers, routers, servers, or IoT devices (the Mirai botnet
famously used hijacked cameras and home routers). Distribution makes the attack bigger and much harder to
block, because there is no single IP to filter.

DDoS attacks are grouped by *which layer of the stack they exhaust* (Module 10's OSI model):

```
  TYPE                WHAT IT EXHAUSTS                 EXAMPLE
  ─────────────       ──────────────────────────       ──────────────────────────────
  VOLUMETRIC (L3/4)   raw bandwidth / link capacity     UDP flood, DNS/NTP amplification
  PROTOCOL  (L3/4)    connection-table / state memory   SYN flood, fragmented-packet flood
  APPLICATION (L7)    server CPU / app resources        HTTP flood on a costly endpoint
```

- **Volumetric** attacks simply send **more traffic than your internet link can carry** — measured in
  gigabits or terabits per second. The link saturates and legitimate packets never arrive.
- **Protocol** attacks exhaust a **finite state resource** rather than bandwidth. The classic **SYN
  flood** opens half-finished TCP connections (Module 10's three-way handshake) and never completes them,
  filling the server's connection table.
- **Application-layer (Layer 7)** attacks send **valid-looking requests** to the most *expensive* parts
  of an app — a search query, a login, a report generator. Each request is small, so the traffic volume is
  modest and looks almost like real users, but the **server's CPU/database** is overwhelmed. These are the
  hardest to distinguish from a legitimate traffic spike (a "flash crowd"). *The lab's access log is a
  Layer-7 flood — a single source hammering a `/search` endpoint.*

### Amplification and reflection

Attackers get huge volume cheaply with **reflection** and **amplification**:

- **Reflection:** the attacker **spoofs the victim's IP** as the *source* of requests sent to many
  innocent third-party servers (DNS resolvers, NTP, memcached). Those servers send their replies **to the
  victim**, hiding the attacker.
- **Amplification:** they pick protocols where a **small request triggers a big reply**. A tiny spoofed
  DNS or NTP query can return a response tens or hundreds of times larger. Memcached amplification has
  reached factors of ~50,000×. Small effort in, massive flood out — aimed at the victim.

This is why **anti-spoofing filtering (BCP 38 / source-address validation)** by network operators matters:
it attacks the technique at its root.

### Availability and resilience engineering

Resilience is the planning that limits the damage from *any* availability loss — a DDoS, a ransomware
detonation, a failed disk, a cut cable, or a cloud-region outage. The core vocabulary:

- **Redundancy:** more than one of everything that matters — servers, network paths, power, data copies —
  so no single failure stops the service. ("N+1" means one spare beyond what you need.)
- **Failover:** automatically shifting work to the redundant component when the primary fails. **High
  availability (HA)** is the design goal; failover is the mechanism.
- **RTO — Recovery Time Objective:** the **maximum acceptable downtime**. "We must be back within 4
  hours." It drives how fast your recovery must be (hot standby vs. restore-from-tape).
- **RPO — Recovery Point Objective:** the **maximum acceptable data loss**, measured in time. "We can
  afford to lose at most 1 hour of data." It drives how *often* you back up or replicate. If your last
  backup was 8 hours before the incident, your realised data loss is up to 8 hours — your RPO was blown.

```
            last good backup            incident / outage           service restored
                  │                            │                           │
   ───────────────●────────────────────────────●───────────────────────────●──────────▶ time
                  │◀────────  RPO window  ──────▶│◀────────  RTO window  ────▶│
                  (data created in here is       (how long you are down =
                   at risk / lost on restore)     the business feels this)
```

- **Disaster Recovery (DR):** the **IT** plan and infrastructure to restore systems and data after a major
  incident — backups, replicas, a secondary site, and the runbooks to switch to them.
- **Business Continuity Planning (BCP):** the **wider** plan to keep the *business* running — including
  manual workarounds, communications, roles, and legal/regulatory steps — while IT recovers. DR is a
  subset of BCP.

RTO and RPO are the numbers that make all of this concrete and testable, which is why you compute them in
the lab.

## Technique walkthroughs

These walkthroughs are **defensive**. They show what the attack looks like *from the defender's side* and
what you do about it — never how to build or launch one.

### Walkthrough 1 — Reading a ransomware incident, and why backups win

Picture a Monday-morning file share: every document is now `report.docx.locked`, every folder has a
`READ_ME.txt` ransom note, and the backup server is unreachable. What happened, in order, and what saves you:

- **Pre-encryption signs you wish you'd caught:** a burst of failed-then-successful logins (stolen creds),
  new admin accounts, security tools being disabled, and — the loudest signal — **mass file access and
  rename activity** by one process in a short window. A single process reading thousands of files and
  writing thousands of new `.locked` ones is the behavioural signature EDR tools alert on.
- **Why you cannot decrypt:** the files are encrypted with strong crypto and a key you do not have.
  Trying to brute-force it is hopeless. (The lab's `simulate_hit.py` uses a *reversible* XOR stand-in *on
  purpose*, precisely so you practise the recovery habit rather than the reversing one.)
- **Recovery:** identify the affected files, isolate the infected hosts, then **restore the data from a
  known-good backup that the attacker could not reach or alter.** This is the whole ballgame. If the
  backup is **offline or immutable** (can't be deleted or encrypted even by an admin account), you recover
  and move on. If your only "backup" was a mapped network drive the ransomware also encrypted, you don't.
- **The RPO reality:** you restore to the moment of your **last good backup**, so any work done between
  that backup and the hit is lost. In the lab, a file saved *after* the nightly backup (`new_order_0601.csv`)
  cannot be recovered — that gap *is* your RPO.

> The defensive takeaway, stated plainly: **prevention reduces how often this happens; tested, isolated
> backups determine whether it is a bad day or a bankruptcy.**

### Walkthrough 2 — Why paying is not a recovery plan

It is tempting to think "just pay and get the key." Major incident-response guidance (CISA, the FBI, the
NCSC, and the multi-government "#StopRansomware" effort) is consistent: **do not treat paying as your plan.**

- **It may not work.** Decryptors are often slow, buggy, or incomplete; organisations that pay routinely
  recover only part of their data.
- **It doesn't un-leak stolen data.** Under double extortion, you have already lost confidentiality; a
  "promise to delete" from criminals is worthless.
- **It funds and targets.** Paying funds the next attack and marks you as a payer, inviting repeat hits.
- **It may be illegal.** Paying certain sanctioned groups can itself break the law.

The decision belongs to leadership with legal counsel — but the *engineering* job is to make sure the
business **never needs to consider it**, because recovery from backups is faster and cheaper than the
ransom. That is a resilience investment made *before* the incident.

### Walkthrough 3 — Triage of a suspected DDoS from logs

When a service goes slow or unreachable, you first decide **is this an attack or just load?**, then
**what kind**, then **how to shed it**. From a web server's access log you ask:

- **Who are the top talkers?** Count requests per source IP. A legitimate busy day is spread across
  thousands of clients; a crude flood is **dominated by one or a few sources**. (The lab log has a single
  IP responsible for the overwhelming majority of requests — an easy "top talker" to find.)
- **What is the request rate?** Count requests per second/minute, overall and per source. A jump from a
  handful per minute to hundreds per minute from one client is not a human.
- **What's the signature?** Same endpoint over and over (e.g. `/search?q=…`), identical or scripted
  **User-Agent**, rising **5xx** errors as the origin strains. Repetition against one **expensive**
  endpoint points to a **Layer-7 (application)** flood rather than a bandwidth (volumetric) one.
- **Is it volumetric or application-layer?** Volumetric you often can't even see at the app (your pipe is
  full upstream); you confirm it with the provider's bandwidth graphs. Application-layer shows up *in the
  logs* as a storm of valid requests — which is exactly what the lab gives you.

The output of triage is a **mitigation recommendation**: rate-limit or block the offending source, put the
expensive endpoint behind a CDN/cache or a challenge (CAPTCHA/JS check), and engage upstream scrubbing if
the volume is beyond your link. You practise this analysis in Exercise 6.

### Walkthrough 4 — Setting RTO/RPO and testing the restore

A backup you have never restored is a hope, not a plan. The defensive routine:

1. **Classify each system** by how much downtime and data loss the business can tolerate — that sets its
   **RTO** and **RPO**.
2. **Choose mechanisms that meet those numbers.** A 1-hour RPO means replication or hourly snapshots, not
   a nightly tape. A 1-hour RTO means a warm/hot standby, not a 6-hour restore.
3. **Follow the 3-2-1 rule:** at least **3** copies of data, on **2** different media, with **1** kept
   **off-site/offline**. Add **immutability** (write-once backups that cannot be altered or deleted for a
   retention window) so ransomware cannot destroy them.
4. **Test the restore on a schedule**, and **time it** — the measured restore time is your real RTO, and
   the age of the backup you restored from is your real RPO. In the lab you perform exactly this: detect,
   restore, recover the marker, and compute both numbers from the incident timeline.

## Tools reference

Awareness-level only — you are not expected to operate these, just to recognise them. The lab uses
**only** Python's standard library and shell basics.

| Tool / concept | What it is | One-line example / note |
|----------------|-----------|--------------------------|
| `grep`, `awk`, `sort`, `uniq -c` | Shell log analysis | `awk '{print $1}' access.log \| sort \| uniq -c \| sort -rn \| head` — top talkers |
| Python `collections.Counter` | Count occurrences in logs | the lab's intended way to rank source IPs and request rates |
| EDR (Endpoint Detection & Response) | Agent that spots malicious *behaviour* on hosts | alerts on mass file rename, shadow-copy deletion, tool tampering |
| Volume Shadow Copy (VSS) | Windows point-in-time snapshots | ransomware deletes these (`vssadmin delete shadows`) — monitor for it |
| Immutable / WORM backups | Write-once storage (e.g. object-lock) | can't be encrypted or deleted by a compromised admin account |
| CDN (Content Delivery Network) | Caching edge network in front of your site | absorbs volume, caches static content, hides the origin IP |
| Anycast | One IP announced from many locations | spreads a flood across many scrubbing sites automatically |
| WAF (Web Application Firewall) | Filters HTTP requests by rules | rate-limits and challenges Layer-7 floods |
| DDoS scrubbing service | Upstream provider that filters attack traffic | Cloudflare, Akamai, AWS Shield, etc. — awareness only |
| Decryptor repositories | Free decryptors for *some* old strains | the **No More Ransom** project — check before ever considering payment |

## Common pitfalls

- **Treating availability as "just IT's problem."** Downtime and data loss are security outcomes; the CIA
  triad has three letters for a reason.
- **Backups that aren't really backups.** A replica or a mapped drive the ransomware can also reach is
  not a recovery plan. Backups must be **isolated** (offline or immutable) or they get encrypted too.
- **Never testing the restore.** Untested backups fail at the worst moment — wrong files, corrupt media,
  forgotten decryption keys, or a restore so slow it blows your RTO.
- **Confusing RTO and RPO.** RTO is *time to be back up* (downtime); RPO is *how much data you lose*
  (freshness of the backup). They drive different investments.
- **Assuming paying the ransom restores you.** It often doesn't, it doesn't un-leak data, and it may be
  illegal. Plan so you never have to decide.
- **Fighting a volumetric DDoS at your own firewall.** If the attack is bigger than your internet link,
  your pipe is already full *upstream* — you need the **provider/CDN** to filter it before it reaches you.
- **Mistaking a flash crowd for an attack (and vice-versa).** A legitimate traffic spike (a sale, a news
  mention) and a Layer-7 flood can look similar; check source diversity and request patterns before you
  start blocking real customers.

## Detection and mitigation

This is the section to remember: a layered, defence-in-depth program that covers both threats and the
availability they attack.

**Stop the initial access (prevents ransomware before it starts):**
- **Multi-factor authentication (MFA)** on *all* remote access (VPN, RDP, email, admin) — defeats the
  stolen-password doorway that so many ransomware intrusions use.
- **Patch internet-facing systems fast** (Module 26) and **don't expose RDP/management ports** to the
  internet; put them behind a VPN or a zero-trust gateway.
- **Phishing-resistant email defences and user training** (Module 28) — the other main doorway.

**Limit the blast radius (so one foothold isn't the whole estate):**
- **Network segmentation** and **least privilege** so a compromised workstation can't reach the whole file
  server, the backups, and every other host. Separate and tightly control **backup infrastructure**.
- Disable unused services; monitor for new admin accounts and privilege escalation.

**Detect the attack in progress (catch it before full encryption):**
- **EDR with behavioural ransomware detection** — alert and auto-isolate on **mass file reads/renames**,
  **shadow-copy deletion**, and **security-tool tampering**. These behaviours fire *before* encryption
  finishes; the earlier you isolate, the less is lost.
- Watch for **large outbound data transfers** (exfiltration) — the pre-encryption step of double extortion.
- Centralise logs (Module 24's SIEM) so the signals above are correlated across hosts.

**Make recovery certain (the control that decides the outcome):**
- **Tested, offline/immutable backups** following **3-2-1** with at least one copy the attacker's
  credentials cannot reach or alter. **Rehearse and time the restore** so your RTO/RPO are real numbers,
  not guesses.
- Maintain a **ransomware-specific incident-response playbook** (Module 25): isolate, preserve evidence,
  identify the strain (check **No More Ransom** for a free decryptor), restore from clean backups,
  rebuild rather than trust compromised hosts, and **do not rely on paying**. Notify legal, leadership,
  and the relevant authorities.

**Defend availability against DDoS:**
- **Upstream DDoS scrubbing / protection services** and a **CDN** in front of the origin to absorb and
  filter volumetric floods before they reach your link; **hide the origin IP** so attackers must go
  through the edge.
- **Anycast** to spread an attack across many locations; **overprovision** bandwidth and compute as
  headroom.
- **Rate limiting** and a **WAF** for Layer-7 floods; cache or protect expensive endpoints behind
  challenges. **SYN cookies** and connection limits for protocol floods.
- Encourage/rely on provider **anti-spoofing (BCP 38)** to undercut reflection/amplification.

**Tie it together with planning:**
- **DR and BCP plans** with **defined, business-agreed RTO/RPO per system**, documented runbooks, assigned
  roles, communication templates, and — above all — **regular exercises** so the plan works on the day.

## Key takeaways

- **Availability** is a first-class security goal: a system you cannot reach is as useless as one that was
  stolen. Ransomware and DDoS both attack it.
- **Ransomware** = your data held hostage by encryption you can't reverse. The ecosystem is industrialised
  (**RaaS**, affiliates, access brokers), and **double/triple extortion** means backups alone don't undo
  the confidentiality loss — so stopping initial access and detecting exfiltration still matter.
- **Backups decide the outcome.** Offline/immutable, 3-2-1, and — critically — **tested**. **Paying is
  not a recovery plan.**
- **DDoS** comes in **volumetric**, **protocol**, and **application-layer** flavours, amplified via
  reflection and delivered by botnets. Defend it **upstream** (scrubbing, CDN, anycast, overprovisioning)
  and at Layer 7 (rate limiting, WAF).
- **RTO** (max downtime) and **RPO** (max data loss) are the concrete, testable numbers that turn
  "resilience" into an engineering plan — the heart of **DR/BCP**.

## Further reading

Public references only.

- CISA / FBI / NSA / MS-ISAC, **#StopRansomware Guide** — `https://www.cisa.gov/stopransomware`
- **No More Ransom** project (free decryptors, prevention advice) — `https://www.nomoreransom.org`
- NIST **SP 800-61** *Computer Security Incident Handling Guide* and **SP 800-34** *Contingency Planning
  Guide* (defines RTO/RPO and BCP/DR) — `https://csrc.nist.gov`
- NCSC, **Mitigating malware and ransomware attacks** — `https://www.ncsc.gov.uk/guidance/mitigating-malware-and-ransomware-attacks`
- CISA, **Understanding and Responding to Distributed Denial-of-Service Attacks** — `https://www.cisa.gov`
- **BCP 38 / RFC 2827** — *Network Ingress Filtering* (anti-spoofing to curb reflection attacks)
- MITRE ATT&CK: **T1486** Data Encrypted for Impact, **T1490** Inhibit System Recovery, **T1498** Network
  Denial of Service, **T1489** Service Stop — `https://attack.mitre.org`
