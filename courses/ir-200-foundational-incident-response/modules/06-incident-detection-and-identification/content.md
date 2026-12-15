# Incident Detection and Identification

Course: IR-200, Module 06 · Level 200 (OSIR)

> Official description: *Recognize and analyze malicious activities to decide which actions you
> should take to manage and mitigate them.*

Modules 01-03 gave you the vocabulary (event vs incident, attack vectors, the NIST lifecycle) and
Module 05 catalogued the attacker techniques you will see. This module is the engine room of the
**Detection & Analysis** phase: how raw telemetry becomes an *alert*, how an alert becomes a
*confirmed incident*, and how you draw the box around everything the incident touches. The output
of this module is the thing every later phase depends on — a correctly identified, correctly scoped
incident.

## Learning objectives

By the end of this module you should be able to:

1. Enumerate the common enterprise log sources and state which attacker behaviour each one can and
   cannot see (the "visibility map").
2. Explain how a SIEM turns normalised logs into alerts, and the difference between a detection
   *rule* and an *alert* it produces.
3. Read, reason about, and author a detection rule in **Sigma**'s structure (logsource / detection /
   condition / level) and translate it to a concrete query (`jq`, SPL-style, KQL-style).
4. Triage an alert queue: separate **true positives** from **false positives** using corroborating
   evidence, and quantify the cost of each error.
5. **Scope** a confirmed incident — identify every affected host, account, and indicator — and name
   the attack chain in MITRE ATT&CK terms so the response targets the whole intrusion, not one alert.

## Background

### Detection is a pipeline, not a product

An alert that lands in your queue is the end of a chain of decisions somebody made long before the
incident. If any link is weak, you never see the attack.

```
  log source        collection        normalisation      detection          triage
  ----------        ----------        -------------      ---------          ------
  endpoint (Sysmon) -> agent/forwarder -> parse to fields -> rules engine -> analyst
  Windows Security     syslog/WEF         map to schema      (SIEM/EDR)       decides:
  DNS / proxy          Kafka/pipeline     (ECS, OCSF, CIM)   -> ALERT         TP or FP?
  firewall/netflow                                                            -> scope -> incident
  cloud audit logs
```

Three facts fall out of this picture, and they drive the whole module:

- **You can only detect what you collect.** A perfect rule for a log source you don't ship is worth
  nothing. Detection engineering starts with a *visibility map*, not with rules.
- **A rule is not an alert.** The rule is standing logic ("Office app spawns PowerShell"); the alert
  is one firing of it against one event. One noisy rule can bury a SOC in thousands of alerts.
- **An alert is a hypothesis, not a verdict.** Triage is the act of confirming or rejecting it with
  independent evidence. The analyst, not the rule, declares the incident.

### Know your log sources (the visibility map)

Each source answers a different question. Memorising which source carries which field is the single
most useful detection skill, because it tells you instantly where to look — and where you are blind.

| Log source | Answers the question… | Key record types / fields |
|------------|----------------------|---------------------------|
| **Endpoint — Sysmon** | What process ran, from what parent, with what command line? | EID 1 process create (`Image`, `ParentImage`, `CommandLine`, hashes); 3 network; 7 image load; 11 file create; 13 registry; 22 DNS query |
| **Windows Security** | Who logged on where, with what privilege, to what share? | 4624/4625 logon (incl. `LogonType`, source IP); 4672 special privileges; 4688 process; 4768/4769 Kerberos tickets; 5140 share access |
| **DNS logs** | What names did a host resolve? | query name, answer, client — catches C2 domains and DGA before any IP is known |
| **Proxy / web** | What URLs did a host fetch, with what user-agent? | URL, method, status, UA, bytes |
| **Network flow / firewall** | Who talked to whom, on what port, and *how many bytes*? | src/dst IP, port, proto, bytes in/out — the source for exfil volume |
| **Linux auth / syslog** | Who authenticated to a Linux host, and how? | `sshd` accepted/failed, sudo, cron |
| **Cloud audit (CloudTrail/Entra)** | What API calls and sign-ins happened in the tenant? | principal, action, source IP, MFA |

The same behaviour often appears in several sources at once — a lateral move shows up as a *process*
(PsExec on the source), a *service install* (PSEXESVC on the target), and a *network logon* (4624
type 3). That redundancy is exactly what you use in triage: one source is an alert, two independent
sources agreeing is a confirmation.

### What a detection rule is, and why Sigma

A detection rule is a predicate over normalised events. Every SIEM has its own query language —
Splunk SPL, Microsoft Sentinel KQL, Elastic EQL/KQL, Chronicle YARA-L. **Sigma** is the vendor-neutral
*lingua franca*: you write the logic once in YAML and convert it to whichever backend you run. You
will read far more Sigma than you write, so you must be fluent in its anatomy:

```yaml
title: Office Application Spawning PowerShell
status: experimental
logsource:
  product: windows
  category: process_creation          # WHERE to look (which normalised source)
detection:
  selection_parent:
    ParentImage|endswith:             # WHAT to match
      - '\WINWORD.EXE'
      - '\EXCEL.EXE'
      - '\POWERPNT.EXE'
  selection_child:
    Image|endswith: '\powershell.exe'
  selection_enc:
    CommandLine|contains: '-enc'
  condition: all of selection_*       # HOW the pieces combine
level: high                           # severity if it fires
falsepositives:
  - Rare legitimate Office add-ins that shell out
```

Read it as three questions: **where** (`logsource`), **what** (`detection` selections), **how they
combine** (`condition`). A rule is only as precise as its `condition` — a too-broad condition floods
you with false positives; a too-narrow one misses variants (the attacker uses `-ec` instead of
`-enc`). `level` and `falsepositives` are not decoration: they are how the SOC decides what to page
on and what the analyst should check first.

The same logic as a concrete `jq` query over Sysmon JSON:

```bash
jq -r 'select(.event_id==1
        and (.parent_image|ascii_downcase|test("winword.exe|excel.exe|powerpnt.exe"))
        and (.image|ascii_downcase|endswith("powershell.exe"))
        and (.command_line|ascii_downcase|test("-enc"))) | .id' sysmon.jsonl
```

### True positives, false positives, and the cost of each

Triage is a 2×2. Precision and recall are not abstractions here — they are the two ways a SOC fails.

```
                 actually malicious     actually benign
  alert fired    TRUE POSITIVE          FALSE POSITIVE   (analyst time, alert fatigue,
                 (handle it!)           the rule gets muted -> real TPs later missed)
  no alert       FALSE NEGATIVE         TRUE NEGATIVE
                 (the breach you        (the quiet 99.9%)
                  never saw)
```

A false positive is not free: every one spends analyst attention and, worse, trains the team to
ignore the rule. A false negative is the attack that runs undetected. Good detection engineering
tunes rules to push alerts toward the TP corner **without** opening a hole an attacker walks through.
The analyst's job in triage is to decide which corner this alert is in, using the cheapest decisive
evidence available — and to write down *why*, so the next analyst and the post-mortem can audit it.

A benign event can look identical to a malicious one in a single field. `powershell.exe -enc …`
is a textbook attacker pattern — and also exactly what a developer's build script does. The tell is
never one field; it is the *context*: who ran it, from what parent, on which host, next to what else.
That is why triage reaches back into the raw telemetry instead of trusting the alert text.

### Identification = confirmation + scoping

"Identifying the incident" is two jobs:

1. **Confirmation** — is this real? You have it the moment two independent sources corroborate the
   hypothesis (the Sysmon process-create *and* the firewall callback *and* the DNS lookup all point
   at the same host and the same external address).
2. **Scoping** — how far does it reach? This is where responders most often fail: they remediate the
   one host that alerted and declare victory, while the attacker is already on three others. Scoping
   means pivoting on each indicator to find everything it touches:

```
  alert on WKSTN-07 (encoded PS)
        │ pivot on the external IP it called
        ▼
  firewall: WKSTN-07 -> 198.51.100.23:443  ── pivot on the IP ──► any OTHER host calling it?
        │ pivot on the account used later
        ▼
  4624 type 3 to SRV-FILE01 as svc_fileadmin ── pivot on the account ──► where else is it used?
        │ pivot on the tool
        ▼
  PSEXESVC on SRV-FILE01, 5140 to \\*\Finance  ──► the incident is TWO hosts, not one
```

Each confirmed indicator (an IP, a domain, a hash, an account, a filename) becomes a new pivot. You
stop when pivots stop producing new hosts. The deliverable is the incident's **blast radius** — the
set of hosts, accounts, and indicators that defines what containment and eradication must cover.

## Technique walkthroughs

These mirror the lab. The lab telemetry describes a fictional company, **Meridian Logistics**, on
2026-12-09; all addresses are documentation-range (`198.51.100.0/24`, `203.0.113.0/24`, RFC 1918).

### Walkthrough 1 — Build the visibility map

Before writing a single rule, list the behaviours you need to see and the source that carries each.

```
  behaviour                              -> source (field you key on)
  process + parent + command line        -> Sysmon EID 1 (Image/ParentImage/CommandLine)
  who logged on, logon type, source IP   -> Windows Security 4624 (LogonType)
  share access (ADMIN$, Finance)         -> Windows Security 5140 (ShareName)
  domain a host resolved                 -> DNS log (query/answer)
  bytes sent to an external IP           -> network flow (bytes_out)
  SSH auth to a Linux host               -> auth.log (sshd)
```

If a required source is missing, that is a *detection gap* you flag to engineering — it is a finding
in its own right, not something to paper over with a clever rule on the wrong source.

### Walkthrough 2 — Apply detection logic and collect hits

A detection is only useful if you can run it and get a precise set of events back. Run each rule as a
query and record the matching event ids; those ids are the evidence you hand to the next step.

```bash
# LSASS credential dump via a living-off-the-land binary (comsvcs.dll MiniDump)
jq -r 'select(.event_id==1
        and (.command_line|ascii_downcase|test("comsvcs.dll"))
        and (.command_line|ascii_downcase|test("minidump"))) | .id' sysmon.jsonl
# -> s-008

# Kerberoasting signal: a service ticket (4769) requested with legacy RC4 (0x17)
jq -r 'select(.event_id==4769 and .ticket_encryption_type=="0x17") | .id' windows_security.jsonl
# -> w-003   (contrast with 0x12 = AES, which is the normal modern default)
```

The RC4 example is the essence of precision: the field that separates the attack from the noise is a
single encryption-type value, and the "normal" look-alike (0x12/AES) sits right next to it.

### Walkthrough 3 — Triage an alert as TP or FP

Never triage from the alert title alone. Pull the cited evidence and the surrounding context.

```bash
# Alert a-002 claims "encoded PowerShell" on WKSTN-12. Is it the same as a-001?
grep '"id":"s-012"' sysmon.jsonl | jq '{host,parent_image,user,command_line}'
# parent_image is VS Code (Code.exe), user is a developer, command decodes to a build string.
# -> FALSE POSITIVE. Same command-line field, completely different context from the Office-spawned s-002.
```

The discriminator here is `parent_image` and `user`, not the `-enc` flag both events share. Write the
one-line reason down — "encoded PS, but parent is Code.exe under a developer account" — because that
sentence is what makes the verdict auditable.

### Walkthrough 4 — Author a Sigma rule from an observed TP

Turn a confirmed true positive into standing detection. Start from the event that fired, generalise
just enough to catch variants, and no further:

- `logsource`: where did it live? → `product: windows`, `category: process_creation`.
- `detection`: parent image is an Office binary; child is `powershell.exe`; command line contains an
  encoded-command flag. Generalise the parent across WINWORD/EXCEL/POWERPNT; keep the child pinned.
- `condition`: all three selections together (that conjunction is what keeps the rule precise).
- `level`: `high` — Office spawning encoded PowerShell is almost never benign.

Resist widening the command-line match to just `powershell` — that is how a precise rule becomes a
false-positive factory.

### Walkthrough 5 — Confirm and scope the incident (capstone)

Confirm by corroboration, then pivot until the pivots run dry.

```bash
# Confirmation: three independent sources agree on WKSTN-07 -> 198.51.100.23
grep -h '198.51.100.23' sysmon.jsonl network_conn.jsonl        # process + flow
jq -r 'select(.query=="cdn-sync-update.net")|.host' dns.jsonl  # the name it resolved

# Scope pivot 1 — any OTHER host talking to the C2 IP?
jq -r 'select(.dst=="198.51.100.23")|.src_host' network_conn.jsonl | sort -u   # only WKSTN-07

# Scope pivot 2 — where did the lateral account authenticate?
jq -r 'select(.event_id==4624 and (.target_user|test("svc_fileadmin")))|.host' windows_security.jsonl
# -> SRV-FILE01  (type 3 network logon from 10.0.12.37 = WKSTN-07)

# Scope pivot 3 — what did it do there? share access + archive staging
jq -r 'select(.event_id==5140)|"\(.host) \(.share_name)"' windows_security.jsonl
```

The box closes around **WKSTN-07** (patient zero, C2, credential dump) and **SRV-FILE01** (lateral
movement, data staging). SRV-DC01 *served* the Kerberoast ticket but ran no attacker code — it is
*targeted*, not compromised; a distinction that changes what you contain. Name the chain in ATT&CK:
phishing (T1566) → PowerShell (T1059.001) → C2 (T1071) → Run-key persistence (T1547.001) → LSASS dump
(T1003.001) → SMB/admin-share lateral movement (T1021.002) → exfil over C2 (T1041). That labelled,
scoped chain is the identified incident.

## Tools reference

| Tool | Purpose | One-line example |
|------|---------|------------------|
| `jq` | Query/filter JSON(L) telemetry; the lab's detection engine | `jq -r 'select(.event_id==1)\|.command_line' sysmon.jsonl` |
| `grep` / `ripgrep` | Fast pivot on a raw indicator (IP, domain, hash) across all logs | `grep -rl '198.51.100.23' data/` |
| `sort -u` / `uniq -c` | Deduplicate hosts/accounts when scoping; count to spot beacons | `… \| sort \| uniq -c` |
| **Sigma** | Vendor-neutral detection-rule format | `sigma convert -t splunk rule.yml` |
| `sigma` CLI / `pySigma` | Validate and convert Sigma to a backend query | `sigma check rule.yml` |
| SIEM (Splunk/Sentinel/Elastic) | Normalise, store, run rules at scale, raise alerts | SPL `index=win EventCode=1 …` |
| MITRE ATT&CK Navigator | Map observed techniques to the chain and spot coverage gaps | — |

(The lab needs only `jq`, `grep`, `curl` and Docker; the SIEM/Sigma CLI tooling is named for the real
world.)

## Common pitfalls

- **Rule-count theatre.** Thousands of enabled rules feel like coverage but produce an unworkable
  alert flood; a muted noisy rule is a silent detection gap. Measure coverage by behaviour on the
  visibility map, not by rule count.
- **Triaging from the alert title.** The title is the rule author's hypothesis. Confirm with the
  cited evidence and its context, every time.
- **The single-field trap.** `-enc`, port 443, a base64 blob — none is malicious by itself. Decide on
  context (parent, user, host, what came before and after), never one field.
- **Scoping to the alerting host only.** The host that alerted is rarely the only one involved. Pivot
  on every indicator until no new host appears; stopping early leaves the attacker a foothold that
  survives eradication.
- **Confusing targeted with compromised.** A DC that issued a Kerberoast ticket, or a host a scanner
  touched, is not necessarily compromised. Over-scoping wastes the response; under-scoping misses it.
- **Timestamp/time-zone drift.** Correlating sources across different clocks or zones reorders the
  story. Normalise to UTC before you build the timeline (see Module 01).
- **Muting instead of tuning.** The fix for a noisy rule is a tighter `condition` or an exception,
  not disabling it — disabling blinds you to the real variant.

## Detection and mitigation

This is a defensive module, so "detection and mitigation" is the subject itself; here it means how to
make the detection program robust:

- **Engineer for visibility first.** Ship Sysmon (with a vetted config), Windows Security with
  command-line auditing (4688) and Kerberos/share events, DNS, proxy and flow logs. Keep a living
  visibility map and treat every gap as a tracked finding.
- **Version-control detections as code.** Keep Sigma rules in Git with tests and sample events, so
  every rule has a known-good true positive and known false positives, and changes are reviewed.
- **Tune with data, measure the outcome.** Track each rule's TP/FP rate; tighten conditions and add
  scoped exceptions rather than muting. A rule with a 99% FP rate is a liability, not a safety net.
- **Build correlation and enrichment in.** Join endpoint, identity and network so corroboration is
  automatic; enrich indicators with threat intel and asset criticality so triage starts informed.
- **Make triage auditable.** Every verdict carries a one-line reason and the evidence ids. That
  record is what the post-mortem (Module 12) uses to improve detections and close gaps.
- **Close the loop to ATT&CK.** Map detections to techniques; the uncovered techniques are your
  detection-engineering backlog.

## Key takeaways

- Detection is a pipeline — source → collection → normalisation → rule → alert → triage. You can only
  ever detect what you collect, so the visibility map comes before the rules.
- A **rule** is standing logic; an **alert** is one firing; an **incident** is what the analyst
  confirms. Keep the three distinct.
- Sigma's anatomy is *where* (logsource) / *what* (detection) / *how combined* (condition) / *how bad*
  (level). Precision lives in the condition.
- Triage is a 2×2: push alerts toward true positives without opening a false-negative hole. Decide on
  context, not a single field, and write down why.
- Identification = confirmation (independent corroboration) **plus** scoping (pivot on every indicator
  until no new host appears). The deliverable is the incident's blast radius and its ATT&CK chain.

## Further reading

- NIST SP 800-61r2, *Computer Security Incident Handling Guide* — §3.2 Detection & Analysis.
- NIST SP 800-92, *Guide to Computer Security Log Management*.
- MITRE ATT&CK — techniques referenced here: T1566, T1059.001, T1071, T1547.001, T1003.001,
  T1558.003 (Kerberoasting), T1021.002, T1560, T1041. See <https://attack.mitre.org/>.
- SigmaHQ — Sigma specification and rule repository: <https://github.com/SigmaHQ/sigma>.
- Microsoft, *Sysmon* documentation and *Audit logon events (4624/4625)* / *Kerberos ticket events
  (4768/4769)* references.
- The DFIR Report — public, well-sourced intrusion write-ups that model detection and scoping:
  <https://thedfirreport.com/>.
- MITRE, *Finding Cyber Threats with ATT&CK-Based Analytics* (detection analytics methodology).
