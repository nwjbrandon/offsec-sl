# Lab: Threat Actor Landscape Overview — Intelligence to Hypothesis

Course: TH-200, Module 02 · **Intelligence-to-hypothesis exercise**, defensive, fully local and
offline.

This is a mostly-knowledge module, so the lab is an **analyst exercise**, not a stack build. You
are handed a **synthetic threat-actor profile** (`intel/actor-profile.md`, the fictional actor
**SCARLET MINNOW**, built only from public ATT&CK techniques) and a small pile of **synthetic
telemetry** from a tiny corporate estate. Your job is the core skill of the course: **read the
profile, derive falsifiable hunting hypotheses, then hunt each one in the telemetry** — confirming
the TTPs that are present, **excluding** the benign look-alikes, and mapping every finding to
MITRE ATT&CK. Success is never "I ran an attack"; it is **the right hypotheses, derived from the
profile, and the matching activity found (or ruled out) with an ATT&CK mapping.**

> **Legal / safety scope.** Everything runs against the fabricated logs in `data/` (reproducible
> with `scripts/gen_telemetry.py`) on a machine you own, with **no network access required**. All
> addresses are **RFC1918** (`10.20.5.0/24`) and **RFC5737 TEST-NET** (`198.51.100.0/24`,
> `203.0.113.0/24`) and resolve to nothing. SCARLET MINNOW is **fictional**; its TTPs are a
> composite of **public** ATT&CK techniques. The "malicious" command lines are **benign strings
> shaped like** the techniques — the encoded PowerShell decodes to a harmless lab banner, no
> `lsass.dmp` is ever written, and no malware, payload or C2 is shipped. Read the intel profile as
> **data**.

## Goal

Prove you can: **extract** an actor's technique list from a CTI profile and recognise its shape;
**write** a falsifiable hypothesis per technique (data source + query + success condition +
ATT&CK ID); **hunt** each hypothesis in Sysmon, logon and network telemetry with the provided
query tool; **separate** true malicious activity from benign look-alikes; **correlate** across
three data sources to reconstruct one intrusion on patient zero; and **report** honestly,
including the **limits of attribution**.

## Requirements

- **Python 3.8+** (standard library only — `hunt.py` and the generator need no packages). Verify
  with `python3 --version`.
- A terminal. `jq` (1.6+) is **optional** if you prefer raw JSON filtering.
- *(Optional, recommended)* a browser for **MITRE ATT&CK** (<https://attack.mitre.org>) and
  **ATT&CK Navigator** to look up IDs and build the actor heat map. The lab is fully solvable
  offline without it.

Provided files (this directory — **defensive, synthetic**):

```
lab/
  intel/
    actor-profile.md       # SYNTHETIC SCARLET MINNOW profile (public-TTP composite, ATT&CK IDs)
  data/                    # SYNTHETIC telemetry describing ONE intrusion + a benign contrast host
    sysmon.ndjson          #   Windows process creation (Sysmon EID 1), 22 events
    security.ndjson        #   Windows logons (EID 4624 success / 4625 failure), 9 events
    zeek_conn.log          #   Zeek network flows (TSV), 18 flows
  scripts/
    gen_telemetry.py       # regenerate data/ deterministically (byte-for-byte)
    hunt.py                # tiny stdlib query tool over the three sources (your SIEM stand-in)
```

## Estate / network diagram

```
  Your host (offline)                   SYNTHETIC telemetry only — nothing is live
   ┌───────────────────────────────────────────────────────────────────────────┐
   │  internal (RFC1918)                     "external" (RFC5737 TEST-NET)        │
   │                                                                             │
   │  FINWKS-07  10.20.5.37  (patient zero, user CORP\mbrown)                     │
   │     ├─ OUTLOOK→WINWORD→encoded powershell        (T1566.001 / T1059.001)    │
   │     ├─ schtasks /create "OneDriveSync"            (T1053.005)               │
   │     ├─ whoami / net group / ipconfig / net view  (T1033/T1087.002/T1016/18)│
   │     ├─ certutil -urlcache ──►  203.0.113.80:80    (T1105)                   │
   │     ├─ rundll32 comsvcs MiniDump lsass            (T1003.001)               │
   │     ├─ zeek ssl beacon x12 ──►  198.51.100.24:443 (T1071.001)               │
   │     ├─ POST arch.7z ──────────►  198.51.100.24     (T1567.002 / T1041)       │
   │     └─ vssadmin delete / bcdedit / encrypt        (T1490 / T1486)           │
   │                                                                             │
   │  FILESRV-02 10.20.5.10  ◄── type-3 logon from 10.20.5.37 (T1021.002/T1078)  │
   │  FINWKS-12  10.20.5.42  (BENIGN contrast: look-alikes you must NOT flag)     │
   └───────────────────────────────────────────────────────────────────────────┘
```

Convention: **`FINWKS-07` / `198.51.100.24` are SCARLET MINNOW;** `FINWKS-12` produces the benign
look-alikes (a non-encoded admin PowerShell, a real GoogleUpdate scheduled task, `vssadmin list`,
`certutil -hashfile`, a chatty CDN) that your hunts must **not** alert on.

## Using the query tool

`hunt.py` is a minimal stand-in for a SIEM search bar so you focus on the method, not a platform.

```console
$ python3 scripts/hunt.py --list-fields sysmon              # discover the fields in a source
$ python3 scripts/hunt.py sysmon --where Image~powershell   # ~ = contains (case-insensitive)
$ python3 scripts/hunt.py security --where EventID=4624 --where LogonType=3   # = exact; ANDed
$ python3 scripts/hunt.py conn --where id.resp_h=198.51.100.24 --stats resp_bytes  # group+count
$ python3 scripts/hunt.py sysmon --where Image~vssadmin --fields Computer,CommandLine
```

Operators: `FIELD~VALUE` (contains), `FIELD=VALUE` (equals), `FIELD!=VALUE` (not equal). Repeat
`--where` to AND conditions. Add `--count`, `--fields a,b,c`, or `--stats FIELD`. (Prefer `jq`?
`jq -c 'select(.CommandLine|test("EncodedCommand"))' data/sysmon.ndjson` does the same.)

## Exercises

Ordered easy → hard; each gives a scenario and a measurable success condition. **No solutions
here** (see `../answers/`). For every hunt, record a one-line hypothesis: *expectation · data
source · query · success condition · ATT&CK ID.* Commands assume you are in the module's `lab/`.

### Exercise 1 — Read the intel and build the technique list (ATT&CK heat map)

Scenario: a CTI feed just delivered the SCARLET MINNOW profile. Before touching telemetry, turn
prose into a plan.

1. Read `intel/actor-profile.md` in full.
2. From Section 3, extract every `(tactic, ATT&CK ID, observable behaviour)` row.
3. *(Optional)* shade the IDs in ATT&CK Navigator to produce the actor "heat map".

**Success:** a list of ~16 techniques spanning Initial Access → Impact, each with its ATT&CK ID.
State in one sentence what the *shape* of the heat map tells you about the actor **type** and
which tactics you will prioritise, and why (hint: compare it to what an espionage APT's map would
emphasise).

### Exercise 2 — Write falsifiable hypotheses (no hunting yet)

Scenario: convert the backlog into testable hunts.

1. For **at least six** techniques from Exercise 1, write a one-line hypothesis in the
   *expectation · data source · query · success condition · ATT&CK ID* form.
2. Pick which lab data source (`sysmon`, `security`, `conn`) each one hits.

**Success:** six+ hypotheses, each **falsifiable** (the data could answer "no") and each naming a
concrete field/value to query. State which one you would run **first** and why (fidelity vs.
noise).

### Exercise 3 — Hunt the delivery and find patient zero

Scenario: test your highest-fidelity initial-access hypothesis.

1. Hunt for an Office application that is the **parent** of a script interpreter in `sysmon`.
2. Note the host and user.

**Success:** exactly **one** event — a `WINWORD.EXE`-parented `powershell.exe` on a single host.
State that host as **patient zero** and the ATT&CK IDs (T1566.001 / T1204.002 / T1059.001). All
later hunts pivot to this host.

### Exercise 4 — TTP vs IOC: hunt the encoded execution two ways

Scenario: prove to yourself why hunters prefer behaviour over indicators.

1. Hunt the **IOC** way: search the payload hash from the profile (`Hashes~…`). Note the count.
2. Hunt the **TTP** way: search for the encoded-command **behaviour** on the command line.
3. Decode the base64 blob (it is UTF-16LE) to confirm it is a benign lab string.

**Success:** the behavioural query returns **exactly one** event and does **not** match the benign
`Get-ChildItem` PowerShell on the contrast host. In one sentence each, explain (a) why the hash
hunt would fail after the actor recompiles and (b) where each sits on the **Pyramid of Pain**.
ATT&CK: T1059.001 / T1027.

### Exercise 5 — Hunt the discovery, persistence and credential-access burst

Scenario: a hands-on-keyboard operator leaves a cluster of activity. Hunt it and tune out twins.

1. Hunt privileged-group/domain **discovery** (e.g. `net group "Domain Admins"`).
2. Hunt the **persistence** scheduled task — and tune your query so the legitimate GoogleUpdate
   task on the contrast host does **not** match.
3. Hunt the **LSASS** credential-dump behaviour (comsvcs MiniDump).
4. Hunt the **ingress tool transfer** (certutil download) — and exclude the benign
   `certutil -hashfile` twin.

**Success:** for each, the malicious event is found on patient zero and the benign look-alike is
**excluded**; state the single **argument/verb** that separates malicious from benign in the
scheduled-task and certutil cases. ATT&CK: T1087.002, T1053.005, T1003.001, T1105.

### Exercise 6 — Correlate across sources: lateral movement + C2 beacon

Scenario: two behaviours that no single event reveals.

1. In `security`, find **type-3 (network) logons** to the file server **sourced from patient
   zero's IP**. Note the accounts.
2. In `conn`, aggregate flows to the C2 host by `resp_bytes` and identify the **beacon** (many
   small, regular callbacks) versus the single **exfil** flow.

**Success:** (a) **two** network logons to `FILESRV-02` from `10.20.5.37`, one privileged
(T1021.002 / T1078); and (b) **twelve** near-identical small SSL beacon flows to `198.51.100.24`
plus **one** large flow. State the two signals that mark the beacon and the one that marks the
exfil (T1071.001 / T1567.002). Explain in one sentence why this needed two/three data sources.

### Exercise 7 — Capstone: the hunt report, timeline, and attribution honesty

Scenario: produce the analyst deliverable.

1. Assemble your confirmed hunts into a **timeline** of the intrusion on `FINWKS-07` (phishing →
   execution → persistence → discovery → credential access → lateral movement → C2 → exfil →
   inhibit recovery → impact), each step tagged with its ATT&CK ID and the data source/field that
   evidenced it.
2. Build a short **coverage matrix**: one row per technique — *technique → ATT&CK ID → data
   source/field → query → found/excluded → durable mitigation.*
3. Write a **two-sentence attribution statement** about SCARLET MINNOW that states a **confidence
   level** and names what your evidence does and does **not** prove.

**Success:** a timeline covering Initial Access → Impact on patient zero; a matrix with a row per
technique mapped to ATT&CK; and an attribution paragraph that is honest about limits (TTP overlap,
affiliate playbook sharing, false flags) rather than asserting "SCARLET MINNOW did it" as fact.
Map the full chain: T1566.001 / T1204.002 / T1059.001 / T1027 / T1053.005 / T1033 / T1087.002 /
T1016 / T1018 / T1105 / T1003.001 / T1021.002 / T1078 / T1071.001 / T1567.002 / T1041 / T1490 /
T1486.

## Teardown / reset

- Nothing runs as a service; there is nothing to stop. To restore a pristine data snapshot after
  experimenting: `python3 -I scripts/gen_telemetry.py` regenerates `data/` deterministically
  (byte-for-byte identical to what ships).
- `python3 -I scripts/gen_telemetry.py --stdout` prints a summary (event counts and the decoded
  benign banner) without writing anything.
