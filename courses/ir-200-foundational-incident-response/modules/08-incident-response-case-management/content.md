# Incident Response Case Management

Course: IR-200, Module 08 · Level 200 (OSIR)

> Official description: *Walk through the process of opening a case, adding assets, creating an
> event timeline, and identifying through an IRIS lab.*

Module 06 taught you to turn telemetry into a *confirmed, scoped* incident, and Module 07 taught you
to acquire and preserve the evidence behind it. This module is about the connective tissue that holds
a real response together once more than one person is involved and the clock is running: the **case**.
A case is the single authoritative record of an incident — who found it, what it touched, what was
collected and where it now lives, what happened and in what order, what everyone is working on, and
how long each phase took. Without it, an investigation that spans three shifts and five people becomes
five private versions of the truth, evidence that cannot be used because its custody cannot be proven,
and a post-mortem (Module 12) with nothing to post-mort.

This is a *process and documentation* module. There is no payload to detonate. The deliverable is a
disciplined, auditable case record built from messy, arriving-over-time inputs — exactly what a case
management platform such as **TheHive**, DFIR-IRIS, or a ticketing system forces you to produce, and
exactly what you must be able to produce by hand when the tooling is down.

## Learning objectives

By the end of this module you should be able to:

1. Open and structure an incident **case/ticket**: assign an ID, severity, category, handler, and the
   key timestamps that every later metric depends on.
2. Build an **evidence register** and maintain an unbroken **chain of custody** for each item, so the
   evidence survives legal and compliance scrutiny.
3. Reconstruct a correctly **ordered incident timeline** in UTC, with every entry tied to a piece of
   evidence (not to memory).
4. Maintain a precise **indicator (IOC) list** — including knowing which observables are *not*
   indicators — and a **task board** with clear ownership and status.
5. Compute the core response **metrics (MTTD, MTTR, time-to-contain)** from your timestamps and write
   a **handoff** that lets the next shift or team continue without re-investigating.

## Background

### A case is one record, many facets

An incident generates a flood of artifacts from different people at different times: an alert, a
triage note, acquisition logs, an IOC export, a chat thread of containment actions. Case management is
the discipline of distilling all of that into *one* structured record with a fixed shape, so anyone
can answer "what do we know, and how do we know it?" at a glance.

```
                          CASE  IR-2026-0417  (the single source of truth)
                          ------------------------------------------------
  arriving artifacts        |  metadata      id · severity · category · handler · timestamps
  ----------------- distil  |  evidence      register + chain of custody  (what we hold)
  SIEM alert          ->    |  timeline      ordered events in UTC, each cited to evidence
  triage notes        ->    |  indicators    IOCs (and the observables that are NOT IOCs)
  acquisition log     ->    |  tasks         who is doing what, and its status
  IOC export          ->    |  metrics       MTTD · time-to-contain · MTTR
  ops chat / email    ->    |  handoff       status + outstanding work for the next custodian
```

The facets are not independent. The metadata timestamps feed the metrics; the timeline entries cite
the evidence register; the IOC list drives containment tasks. A good case is *internally consistent* —
the detection time in the metadata is the same instant the timeline marks "incident confirmed."

### The ticket: structure before content

Every case platform opens the same way — you create a ticket and fill required fields before you do
anything else. Those fields are not bureaucracy; each one is load-bearing:

| Field | Why it exists |
|-------|---------------|
| **Case ID** | A stable, unique handle (e.g. `IR-2026-0417`) that every artifact, email and evidence bag references. Invent it once; never reuse it. |
| **Severity** | Drives who gets paged and how fast (low → critical). Set from impact + urgency, revisit as scope grows. |
| **Category / classification** | What *kind* of incident (malware, unauthorized access, **data breach**, DoS, policy). Drives legal/regulatory obligations. |
| **Handler / IR lead** | The single accountable owner. "Everyone" owns nothing. |
| **Key timestamps** | `first_activity`, `detected`, `contained`, `resolved` — UTC, to the minute. These four points define every metric you will report. |
| **Status** | Where the case is in the lifecycle (open → investigating → contained → eradicated → closed). |

Get the timestamps right at intake. Reconstructing "when did we actually detect this?" three days
later, for a regulator, from memory, is how organisations end up reporting wrong numbers.

### Chain of custody: the property that makes evidence usable

Module 07 covered *how* to acquire evidence soundly (order of volatility, write-blockers, hashing).
Case management covers *how to prove it stayed sound*. **Chain of custody** is an unbroken,
time-ordered record of everyone who held each item and what they did with it, from acquisition to
final storage. If there is a gap — a window where no one can say who had the drive — the evidence is
challengeable, and a single challengeable item can taint a whole investigation.

A custody chain is a linked list: every handoff's *from* must equal the previous handoff's *to*. No
teleporting.

```
  E-001  WKSTN-07 memory image   sha256: 5408f9…c40b
    1. 2026-12-10T09:35Z  acquired   WKSTN-07      -> d.okafor        (winpmem, hashed on the spot)
    2. 2026-12-10T10:20Z  transferred d.okafor     -> evidence-vault  (sealed, hash re-verified)
    3. 2026-12-10T13:00Z  checked_out evidence-vault-> d.okafor        (for analysis)
    4. 2026-12-10T18:00Z  returned    d.okafor     -> evidence-vault
         ^ continuous: each "from" == previous "to"; starts at acquisition; ends back in the vault
```

Two non-negotiables sit alongside the chain: the **hash** (the item's identity — proves the bytes
never changed) and the **storage location** (where the authoritative copy lives). An evidence item
without a hash is an assertion; with a matching hash it is a fact.

### Timelines: ordered, UTC, and sourced

The timeline is the narrative spine of the case. Three rules make it defensible:

- **One timezone, and it is UTC.** An incident touching hosts and logs in different zones is
  unreconstructable if entries mix local times. Normalise everything to UTC (the trailing `Z`) at
  entry time, and say so.
- **Strictly ordered.** The timeline is sorted by timestamp, ascending. An out-of-order timeline is
  not a timeline; it is a pile of events. Correct ordering is itself a gradeable property.
- **Every entry cites evidence.** "14:20 — LSASS dumped" is a claim. "14:20 — LSASS dumped
  (`comsvcs.dll MiniDump`), evidence E-003 record s-008" is a finding. If you cannot cite it, you do
  not yet know it — mark it as an assumption, not a fact.

Separate the **intrusion timeline** (what the attacker did) from the **response timeline** (what you
did). Both live in the case; merged and sorted they tell the whole story, and the boundary between the
last attacker action and the first responder action is where your detection gap lives.

### Indicators vs. observables

An **indicator of compromise** is an artifact whose presence suggests this intrusion: the C2 domain,
the C2 IP, a malicious file hash, a persistence registry key. You catalogue them with a **type** and
a **value** so they can be pushed to blocklists and hunted across the fleet.

The discipline is in what you *exclude*. Your own internal hosts, your authorized vulnerability
scanner, a victim server's IP — these appear all over the evidence but are **not** indicators.
Publishing a victim's internal IP or the scanner's address as an "IOC" sends the SOC hunting its own
infrastructure and can get legitimate systems blocked. A precise IOC list is as much about the
observables you leave out as the ones you include.

### The task board and ownership

Response work is parallel: someone images the disk while someone else blocks the C2 while someone else
briefs legal. A task board assigns each unit of work an **owner** and a **status**
(`open → in_progress → blocked → done`). The value is coordination (no duplicated or dropped work) and
accountability (a blocked task has a visible owner to unblock it). Containment and notification tasks
in particular must never sit ownerless.

### Metrics: MTTD, time-to-contain, MTTR

Metrics turn the case into something management and the post-mortem can use. They are computed
directly from the four key timestamps, so if those are wrong, the metrics lie.

```
   first_activity        detected            contained                 resolved
   (attacker in)         (we knew)           (bleeding stopped)        (back to normal)
        |------ MTTD -------|---- time-to-contain ----|                     |
        |                   |------------------- MTTR -----------------------|

   MTTD  (Mean Time to Detect)   = detected   - first_activity   # dwell time; how long they ran unseen
   time-to-contain               = contained  - detected         # how fast we stopped the bleeding
   MTTR  (Mean Time to Resolve)  = resolved   - detected         # how long to full recovery
```

Report them in a consistent unit (minutes is unambiguous; translate to hours for humans). A large MTTD
is a *detection* finding for the post-mortem; a large time-to-contain is a *process* finding. Note that
"MTTR" is overloaded in the wild — *respond*, *recover*, *resolve* — so always state your definition
when you report it. In this module MTTR = resolved − detected.

### The handoff

No incident is worked by one person start to finish. At every shift change or escalation you hand the
case over. A handoff that works contains: the current status, a short situation summary, the
outstanding tasks (with owners), the next steps, and who is receiving the case. A good case record makes
the handoff a five-minute read instead of a thirty-minute interrogation — and if custody of evidence
changes hands at the same time, the handoff and the chain of custody must agree.

## Technique walkthroughs

### Opening the case

1. Generate/assign the Case ID from your scheme (`IR-<year>-<seq>`). Record it everywhere.
2. Set severity from impact × urgency; set category from the nature of the incident (exfiltration of
   data ⇒ **data breach**, with its notification obligations).
3. Name one handler.
4. Capture the four timestamps in UTC — pull `detected` from the alert, `first_activity` from the
   earliest evidenced attacker action, and fill `contained`/`resolved` as they happen.
5. Set status and keep it current.

### Building the evidence register and custody chain

For each item: assign an evidence ID (`E-00N`), record source host, who acquired it, when (UTC),
the method/tool, the **sha256**, and the storage location. Then append custody events as the item
moves — each as `{at, action, from, to}`. Validate continuity yourself before you rely on it:

```bash
# Verify a custody chain is continuous and time-ordered (from your case JSON with jq)
jq -r '.evidence[] | select(.evidence_id=="E-001") | .custody
       | ( [.[].at] as $t | ($t == ($t|sort)) ) as $ordered
       | ( [range(1;length)] | all(. as $i | $t) )  # illustrative
       ' case.json 2>/dev/null
# In practice: eyeball that custody[i].from == custody[i-1].to and the timestamps only increase.
```

Re-verify the hash at each transfer and note it. A hash that changes mid-chain means the item was
altered — that is an incident inside your incident.

### Reconstructing the timeline

Pull every timestamped fact from the arriving artifacts, convert each to UTC, attach the evidence
reference, then sort:

```bash
# Sort your timeline entries chronologically and confirm each cites evidence
jq -r '.timeline | sort_by(.at)[] | "\(.at)  \(.event)   [\(.evidence)]"' case.json
# Flag any entry missing an evidence reference (a claim, not yet a finding)
jq -r '.timeline[] | select((.evidence // "") == "") | .event' case.json
```

### Cataloguing indicators (and pruning non-indicators)

List each IOC as `{type, value}`. Before you publish, strip anything that is yours: internal subnets,
the scanner, victim host IPs. A quick sanity filter:

```bash
# Show candidate IOC values; then ask of each: would blocking this hurt only the attacker?
jq -r '.iocs[] | "\(.type)\t\(.value)"' case.json
```

### Computing metrics

```bash
# MTTD / time-to-contain / MTTR in minutes, straight from the four timestamps
python3 - <<'PY'
from datetime import datetime
f=lambda s: datetime.fromisoformat(s.replace("Z","+00:00"))
m=dict(first="2026-12-09T14:02:00Z",det="2026-12-10T08:15:00Z",
       con="2026-12-10T11:00:00Z",res="2026-12-11T15:00:00Z")
mins=lambda a,b:int((f(b)-f(a)).total_seconds()//60)
print("MTTD",            mins(m["first"],m["det"]), "min")
print("time-to-contain",mins(m["det"],  m["con"]), "min")
print("MTTR",           mins(m["det"],  m["res"]), "min")
PY
```

## Tools reference

| Tool | Role in case management | One-line example |
|------|-------------------------|------------------|
| `jq` | Query/validate your structured case JSON (ordering, missing fields, custody) | `jq '.timeline|sort_by(.at)' case.json` |
| `python3` (stdlib `datetime`) | Compute MTTD/MTTR from UTC timestamps | see metrics walkthrough above |
| `sha256sum` / `Get-FileHash` | Produce and re-verify evidence hashes for the register | `sha256sum WKSTN-07.mem` |
| **TheHive** 5.x (optional) | Full case platform: tasks, observables (IOCs), custody-style audit log | referenced only; the gradeable core here is plain files |
| **DFIR-IRIS** (optional) | Open-source collaborative IR case manager (the course's "IRIS" lab tooling) | referenced only |
| Flask grader (this lab) | Deterministically scores your `case.json` against the incident facts | `curl -s localhost:8680/grade --data-binary @case.json` |

## Common pitfalls

- **Local times in the timeline.** Mixing `14:02 EST` and `20:02 CET` makes ordering meaningless.
  Normalise to UTC at entry.
- **Custody gaps.** A handoff whose `from` doesn't match the previous `to`, or a missing acquisition
  entry, breaks the chain — the item becomes challengeable even if nothing bad happened to it.
- **Missing hashes.** An evidence item without a sha256 cannot be proven unaltered. Hash at
  acquisition, before anything else touches it.
- **Polluted IOC lists.** Listing your own hosts, the vuln scanner, or a victim IP as indicators
  causes self-inflicted blocking and wasted hunts.
- **Metrics from memory.** Computing MTTD/MTTR from "about when we noticed" instead of the recorded
  timestamps produces numbers you cannot defend.
- **Ownerless tasks.** A containment action assigned to "the team" is assigned to no one.
- **Inconsistent facets.** The detection timestamp in the metadata disagreeing with the timeline's
  "incident confirmed" entry signals a sloppy record nobody will trust.

## Detection and mitigation

This is a defensive/process module, so the "mitigation" is the discipline itself. The case record *is*
the control that prevents the failure modes above. Reinforce it with:

- A **case template** that makes required fields mandatory, so a case cannot be opened without an ID,
  severity, handler and the timestamp skeleton.
- **Append-only audit logging** in the case platform (TheHive/IRIS), so custody and status changes are
  tamper-evident — the platform's own log becomes corroborating evidence.
- **Validation on save**: reject a timeline that is not UTC-ordered, an evidence item with no hash, or
  a custody chain with a gap (the lab's grader is a stand-in for exactly this check).
- **Metrics dashboards** fed from the timestamps, so MTTD/time-to-contain/MTTR are computed, never
  estimated.

## Key takeaways

- The case is the single source of truth; its facets (metadata, evidence, timeline, IOCs, tasks,
  metrics, handoff) must stay internally consistent.
- Chain of custody is an unbroken, time-ordered, hash-anchored record; a gap makes evidence
  challengeable.
- Timelines are UTC, strictly ordered, and every entry is cited to evidence.
- Precision in the IOC list means excluding your own observables, not just including the attacker's.
- MTTD, time-to-contain and MTTR fall straight out of four well-recorded timestamps — record them at
  intake, don't reconstruct them later.
- A good handoff is a short read because the case record did the work.

## Further reading

- NIST SP 800-61 Rev. 2, *Computer Security Incident Handling Guide* — §3 (handling, documentation,
  evidence retention) and §3.2.5 (evidence gathering and chain of custody).
- NIST SP 800-86, *Guide to Integrating Forensic Techniques into Incident Response* — evidence
  handling and documentation.
- ISO/IEC 27037:2012 — identification, collection, acquisition and preservation of digital evidence
  (chain-of-custody requirements).
- SWGDE *Best Practices for Digital Evidence Collection* — custody documentation.
- MITRE ATT&CK techniques referenced by the modelled intrusion: T1566 (Phishing), T1059.001
  (PowerShell), T1071 (Application Layer Protocol / C2), T1547.001 (Registry Run Keys), T1003.001
  (LSASS Memory), T1021.002 (SMB/Windows Admin Shares), T1041 (Exfiltration Over C2 Channel).
- TheHive Project documentation (case/observable/task model); DFIR-IRIS documentation (collaborative
  case management).
- FIRST CSIRT Services Framework — incident management process and metrics.
