# Common Attack Techniques

Course: IR-200 · Module 05 · Level 200 (OSIR)

Modules 01-03 gave you the lifecycle (NIST SP 800-61), the team and frameworks (CREST/SANS/NIST),
and the four phases in operational detail. Module 04 covered communications. All of that assumes you
can *recognise what the attacker did* when you stare at the telemetry. This module builds that
vocabulary: the handful of techniques that show up in the overwhelming majority of real intrusions,
what each one looks like in logs, and how to name it in **MITRE ATT&CK** terms so your tickets,
timelines and hand-offs speak the same language.

We approach every technique from the **defender's seat**. This is a defensive course — you will not
weaponise anything here. For each technique you learn the *artifacts and telemetry it leaves behind*
(the process tree, the event ID, the proxy pattern, the netflow), because that is what you actually
have during an incident. Module 03 walked one incident through the four phases; this module zooms in
on the **techniques themselves** so Module 06 (Detection and Identification) can put them under
automated detection. We do not re-teach the lifecycle or the phases here.

One framing runs through the whole module: the difference between an **opportunistic** attack (mass,
automated, "whoever is reachable") and a **targeted** attack (a chosen victim, a custom lure, a
hands-on operator). The same technique — say, phishing — can serve either, and telling them apart
changes how you prioritise, scope and communicate the incident.

## Learning objectives

By the end of this module you should be able to:

1. Distinguish **opportunistic** from **targeted** attacks from the evidence (customisation, victim
   selection, automation, operator presence) and explain why the distinction drives prioritisation.
2. Recognise the common techniques across the attack lifecycle — phishing/initial access, credential
   theft, lateral movement, persistence, command-and-control (C2) beaconing, and exfiltration — from
   their characteristic artifacts in email, endpoint, authentication, proxy and netflow telemetry.
3. Map each observed technique to the correct **MITRE ATT&CK tactic and technique ID** (including the
   most specific sub-technique the evidence supports).
4. Compute simple behavioural indicators from raw logs — a C2 **beacon interval**, an exfiltration
   **volume**, a lookalike sender domain — and use them to confirm a technique.
5. Assemble individual techniques into an ordered **kill chain** for a single intrusion and classify
   the overall campaign.

## Background

### MITRE ATT&CK in one paragraph

ATT&CK is a public knowledge base of adversary behaviour organised as **tactics** (the *why* — the
attacker's goal at a step, e.g. Initial Access, Credential Access, Exfiltration) and **techniques**
(the *how*, each with an ID like `T1566`, and often **sub-techniques** like `T1566.001`). As an
incident handler you use it as a shared vocabulary: instead of "they did the thing with the Office
doc", you write "T1566.001 Spearphishing Attachment → T1204.002 user execution → T1059.001
PowerShell". Every technique page lists detection ideas and data sources — which is exactly why it is
a defender's tool, not just an attacker taxonomy.

### Opportunistic vs targeted

```
  OPPORTUNISTIC                              TARGETED
  -------------                              --------
  victim = whoever is reachable              victim = chosen in advance (you, by name)
  mass / automated (botnet, worm, scanner)   hands-on-keyboard operator, patient
  commodity malware, reused across 1000s     custom tooling / living-off-the-land
  generic lure ("your parcel")               tailored pretext (your real vendor, your deal)
  infra shared across many victims           infra built/registered for you
  goal: volume (ransomware, miners, spam)    goal: your specific data / access
  --> contain fast, it is noisy & known      --> scope widely, assume dwell & adaptation
```

The line is not always clean (commodity access is often *sold on* to a targeted operator — the
"access broker" model), but the indicators above let you make a defensible first call. It matters
because a targeted intrusion justifies wider scoping, threat-hunting for an operator who adapts, and
tighter communications; an opportunistic hit is usually contained with a known playbook.

### The common-technique map (ATT&CK tactics, left to right)

```
 Initial Access   Execution     Persistence     Cred. Access    Lateral Move.   C2            Exfiltration
 ------------      ----------    -----------     -----------     ------------    ----          ------------
 T1566 phishing   T1059 script  T1547 run key   T1003 LSASS     T1021 RDP/SMB   T1071 web     T1041 over C2
 T1190 exploit    T1204 user    T1053 sch task  T1110 brute/    T1047 WMI       T1573 crypt   T1567 cloud
 T1078 valid acct   exec         T1543 service    spray          T1550 pass-     T1090 proxy    T1048 alt proto
                                                 T1555 stores     the-hash
```

You will not memorise all of ATT&CK. You *will* learn to recognise this core set on sight, because
it covers most of what you will ever triage. Each walkthrough below takes one of them.

## Technique walkthroughs

The lab ships a single targeted intrusion against **Northwind Trading** (2026-11-18) as mixed
telemetry served by a local grader, plus four unrelated alerts for the opportunistic-vs-targeted
exercise. Each walkthrough is the method one exercise rewards. All artifacts are also plain files
under `lab/data/` you can read with `grep`/`jq`.

### Walkthrough 1 — Opportunistic vs targeted (triage)

**What / why:** before you dig into a technique you make a coarse call about the *kind* of attack, so
you prioritise correctly. Read each alert's summary and score it against the table above.

```bash
curl -s http://localhost:8650/incidents | jq -r '.incidents[] | "\(.id): \(.summary)"'
```

A commodity loader seen across 40,000 victims with no hands-on activity is **opportunistic**; the
same-week credential-stuffing from a botnet and the cryptominer on an exposed Redis are opportunistic
too (mass, automated, nothing specific to the victim). The spearphish **addressed by name** to named
Finance staff with a spoofed *real-vendor* invoice and a hands-on pivot, and the six-week
living-off-the-land intrusion chasing one specific M&A folder with brand-mimicking infrastructure,
are **targeted**. The tells are customisation, victim selection and operator presence — not the
technique used.

### Walkthrough 2 — Phishing / initial access (T1566)

**What / why:** most intrusions still start with email. The email gateway log tells you delivery
method and authentication verdicts; the endpoint tells you who actually executed.

```bash
curl -s http://localhost:8650/logs/email_gateway.log
```

Three messages carry a `.docm` (macro-enabled Word) **attachment** from a **lookalike** sender
(`vendor-blling.example`, a typo of the real `vendor-billing.example`) and fail `spf`/`dkim`/`dmarc`.
That is **T1566.001 Spearphishing Attachment** (a *link* in the body would be `T1566.002`). Three
Finance users received it, but only one *executed* it — the endpoint tells you which:

```bash
jq -r 'select(.event=="process_create") | "\(.ts) \(.host) \(.image|split("\\")|last) <- \(.parent|split("\\")|last)"' lab/data/sysmon.jsonl | grep -i 'winword\|powershell'
```

`WINWORD.EXE` spawning `powershell.exe` on **ws-fin04** is the macro firing (`T1204.002` user
execution → `T1059.001` PowerShell). ws-fin04 is **patient zero**; the other two recipients did not
open it.

### Walkthrough 3 — Credential theft (T1003 / T1110)

**What / why:** attackers steal credentials either by **guessing** them at scale (brute force /
password spraying, `T1110`) or by **dumping** them from a compromised host (`T1003`). The telemetry
is completely different — learn to tell them apart.

```bash
jq -r 'select(.event=="process_access" or (.cmdline // "" | test("comsvcs|MiniDump"))) | .' lab/data/sysmon.jsonl
```

Here the evidence is a `rundll32.exe C:\Windows\System32\comsvcs.dll MiniDump 712 ... l.bin` command
and a `ProcessAccess` (Sysmon EID 10) to `lsass.exe` with `GrantedAccess 0x1fffff` from rundll32.
That is **T1003.001 OS Credential Dumping: LSASS Memory** on ws-fin04 — the `comsvcs.dll MiniDump`
living-off-the-land trick. (Contrast: the single failed OWA login in `windows_security.log` from a
scanner is isolated noise, not a spray — a spray would be many accounts, few attempts each.)

### Walkthrough 4 — Lateral movement and persistence (T1021 / T1547, T1053)

**What / why:** once an operator has credentials, they move to other hosts and plant footholds so a
reboot or a closed session does not evict them.

```bash
grep 'EID=4624' lab/data/windows_security.log          # look for LogonType=10 (RDP)
jq -r 'select(.cmdline // "" | test("reg add|schtasks")) | "\(.ts) \(.cmdline)"' lab/data/sysmon.jsonl
```

A `LogonType=10` (RemoteInteractive) 4624 on **srv-app01** sourced from ws-fin04 is **T1021.001
Remote Desktop Protocol** — lateral movement by RDP. On ws-fin04 the operator planted **two**
autostart mechanisms: a `HKCU\...\CurrentVersion\Run` value (`OneDriveSync`) — **T1547.001 Registry
Run Keys** — and a `schtasks /create ... /sc minute /mo 10 /ru SYSTEM` (`SyncTask`, also logged as
Security EID 4698) — **T1053.005 Scheduled Task**. Both masquerade as benign update tooling; the
`/ru SYSTEM` and the encoded PowerShell payload give them away.

### Walkthrough 5 — Command and control / beaconing (T1071)

**What / why:** implants "phone home" on a schedule. The signature of a beacon is **regularity** —
roughly fixed interval, small, repetitive requests — not the destination being obviously bad.

```bash
grep 'cdn-telemetry.example' lab/data/proxy.log
```

Fifteen `POST`s to `cdn-telemetry.example/api/v1/ping`, each ~640 bytes out / ~120 in, at gaps of
55-67 seconds. Average the gaps:

```bash
awk '/cdn-telemetry.example \/api\/v1\/ping/{print $1}' lab/data/proxy.log   # then diff the timestamps
```

Mean interval ≈ **60 seconds** (with jitter) — a classic **~1-minute beacon**. Carried over HTTPS to
blend with web traffic, this is **T1071.001 Application Layer Protocol: Web Protocols** (the
encryption itself is `T1573`). Low byte counts and fixed cadence distinguish it from the bursty,
high-volume pattern of real browsing in the same log.

### Walkthrough 6 — Exfiltration (T1041 / T1567 / T1048)

**What / why:** the payoff step. You identify *what channel* the data left on, which sets the ATT&CK
ID and your containment move (block the destination, revoke the token).

```bash
column -s, -t lab/data/netflow.csv
```

On srv-app01 the operator ran `Compress-Archive` to stage `q4.zip`, then `rc.exe copy ... remote:`
(a renamed cloud-sync client), and netflow shows a **~480 MB** upload to `sync.filevault.example:443`.
Data going to a **cloud storage/sync service** is **T1567.002 Exfiltration to Cloud Storage** —
distinct from exfil *over the existing C2 channel* (`T1041`) or over a non-web protocol like DNS/FTP
(`T1048`). The giveaway is a large *outbound* byte count to an external file-sync host, the inverse
of normal download-heavy browsing.

### Walkthrough 7 — Assemble the kill chain (capstone)

**What / why:** individually each artifact is a dot; the value you add is the line through them.
Order the six techniques by **first observation** and state the campaign type.

```bash
curl -s http://localhost:8650/reference | jq '.killchain_techniques_to_order'
```

By timestamp: T1566.001 phishing (08:42) → T1071.001 C2 beacon begins (09:05) → T1003.001 LSASS dump
(09:20) → T1547.001 Run-key persistence (09:28) → T1021.001 RDP lateral movement (09:35) → T1567.002
cloud exfiltration (11:09). Named victims, a spoofed real vendor and purpose-built infrastructure make
this a **targeted** campaign.

## Tools reference

Module 05 stays deliberately tool-light — the skill is *recognition and mapping*, not platform
operation (heavier tooling arrives in Modules 06-09). Everything is done against flat log files.

| Tool | Use here | One-line example |
|------|----------|------------------|
| `curl` | Fetch artifacts and submit to the grader | `curl -s localhost:8650/incidents \| jq .` |
| `jq` | Filter the JSON/JSONL telemetry | `jq -r 'select(.event=="process_access")' lab/data/sysmon.jsonl` |
| `grep` | Pull matching log lines | `grep 'LogonType=10' lab/data/windows_security.log` |
| `awk` | Extract fields / timestamps for interval math | `awk '/ping/{print $1}' lab/data/proxy.log` |
| `column` | Read the CSVs as tables | `column -s, -t lab/data/netflow.csv` |
| `docker compose` | Bring the lab up/down | `docker compose up --build -d` |
| MITRE ATT&CK Navigator / site | Confirm technique IDs and read detection ideas | look up `T1003.001`, `T1071.001` |

## Common pitfalls

- **Naming the tactic but not the technique (or vice versa).** "They moved laterally" is a tactic;
  the handler needs *T1021.001 RDP* so the next analyst knows exactly what to detect. Always give the
  most specific sub-technique the evidence supports.
- **Calling every phish "targeted".** A generic "your parcel is held" blast is opportunistic. Reserve
  *targeted* for customisation, victim selection and operator presence.
- **Confusing credential *guessing* with credential *dumping*.** `T1110` (spray/brute) is many
  authentication attempts from outside; `T1003` is a process touching LSASS on a host you already
  hold. Different telemetry, different containment.
- **Chasing the "bad-looking" domain instead of the pattern.** A beacon to `cdn-telemetry.example`
  looks innocuous; the *regular low-volume cadence* is the indicator, not the name.
- **Treating the alert time as the start.** The EDR paged at the LSASS dump (09:20), but initial
  access was 08:42. Order by first observation, or your timeline (and dwell time) is wrong.
- **Scoping to patient zero only.** Three users received the phish and the operator reached srv-app01;
  the mailbox recipients and the second host both matter even though only one workstation executed.
- **Ignoring the authentication verdicts.** `spf=fail dkim=none dmarc=fail` plus a lookalike sender is
  most of the phishing case before you even open the endpoint logs.

## Detection and mitigation

IR-200 is defensive, so each technique above is a detection opportunity. Organised by ATT&CK tactic:

- **Initial Access (T1566):** enforce `DMARC` reject and flag lookalike/newly-registered sender
  domains at the gateway; block or sandbox macro-enabled attachments (`.docm`); disable Office macros
  from the internet by policy. Alert on `WINWORD.EXE`/`EXCEL.EXE` spawning `powershell.exe`/`cmd.exe`
  (the edr-001 alert that fired but was not actioned).
- **Credential Access (T1003/T1110):** alert on `ProcessAccess` to `lsass.exe` and on
  `comsvcs.dll MiniDump` command lines; enable LSA protection / Credential Guard; alert on
  many-accounts-few-attempts authentication patterns for spraying, and enforce MFA + lockout.
- **Lateral Movement (T1021):** alert on `LogonType=10` (RDP) and `LogonType=3` with admin tools from
  non-admin hosts; restrict RDP to jump hosts; segment finance servers from workstations.
- **Persistence (T1547/T1053/T1543):** monitor `Run`/`RunOnce` key writes, scheduled-task creation
  (Security EID 4698) and new services (7045); baseline autostarts and alert on deltas.
- **Command and Control (T1071/T1573):** hunt for **beaconing** — fixed-interval, low-variance,
  low-volume outbound sessions; use TLS/JA3 fingerprinting and newly-seen-domain analytics; a
  detection no one actions (as with the ignored medium alerts) is not a detection.
- **Exfiltration (T1041/T1567/T1048):** alert on large *outbound* transfers to external hosts,
  especially cloud-sync destinations; apply DLP and egress allow-listing; watch for renamed
  sync/transfer binaries (`rc.exe`, `rclone`).

The through-line: once a technique is named in ATT&CK you inherit its published data sources and
detection ideas — which is what Module 06 operationalises.

## Key takeaways

- A small core of techniques — phishing, credential theft, lateral movement, persistence, C2
  beaconing, exfiltration — covers most intrusions; recognise each on sight from its telemetry.
- **MITRE ATT&CK** is the shared vocabulary: always map an observation to the most specific
  tactic + technique (and sub-technique) the evidence supports.
- **Opportunistic vs targeted** is a first-order triage call driven by customisation, victim
  selection and operator presence — not by the technique used — and it changes how you prioritise.
- Behavioural indicators you compute by hand (a lookalike domain, a ~60s beacon interval, a 480 MB
  outbound transfer) confirm a technique more reliably than a "suspicious-looking" name.
- The handler's value is the **kill chain**: ordering individual artifacts into one intrusion story,
  from initial access to impact, so the response (Modules 06-10) can act on the whole, not the parts.

## Further reading

- MITRE ATT&CK for Enterprise — tactics/techniques used here: T1566.001 (Spearphishing Attachment),
  T1204.002 (User Execution), T1059.001 (PowerShell), T1003.001 (LSASS Memory), T1110.003 (Password
  Spraying), T1021.001 (RDP), T1547.001 (Registry Run Keys), T1053.005 (Scheduled Task), T1071.001
  (Web Protocols), T1573 (Encrypted Channel), T1041 (Exfil Over C2), T1567.002 (Exfil to Cloud
  Storage), T1048 (Exfil Over Alternative Protocol).
- Lockheed Martin, *Cyber Kill Chain* — the stage model behind the capstone ordering.
- NIST SP 800-61 Rev. 2, *Computer Security Incident Handling Guide* — attack vectors (§2) and the
  lifecycle the earlier modules teach.
- MITRE, *Getting Started with ATT&CK* and the ATT&CK Navigator — building technique layers.
- CISA/NSA, joint advisories on living-off-the-land techniques (`comsvcs.dll`, LOLBins) — public
  detection guidance.
- Microsoft Sysmon documentation — event IDs 1 (process create), 3 (network connect), 10
  (process access), 13 (registry set) used throughout the lab.
