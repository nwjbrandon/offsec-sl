# Phases of Incident Response

Course: IR-200 · Module 03 · Level 200 (OSIR)

Module 01 named the four NIST SP 800-61 phases and taught triage inside the Detection & Analysis
phase. Module 02 put owners on the work and mapped NIST against SANS PICERL and CREST. This module
goes *inside* each of the four phases and asks the operational questions the earlier modules only
pointed at: what exactly happens in Preparation, how do you scope and declare in Detection &
Analysis, how do you *choose* a containment strategy, what distinguishes eradication from recovery,
and what makes Post-Incident Activity more than a meeting. We assume the lifecycle vocabulary from
Module 01 and the roles/RACI from Module 02 and do not re-teach them.

NIST groups **Containment, Eradication & Recovery** into one phase; operationally they are three
different jobs with three different exit criteria (this is why SANS PICERL splits them — see Module
02's crosswalk). We keep the NIST four-phase labelling but drill each sub-step, because the most
expensive incident-response mistakes happen *between* containment and recovery.

Because IR-200 is defensive, the lab hands you the telemetry a single ransomware intrusion left
behind — VPN logs, Sysmon, Windows Security events, EDR alerts, a forensic-findings catalogue and a
preparation checklist — and walks it through all four phases: review the preparation posture, scope
and analyse, choose containment per host, select eradication targets, sequence recovery, and close
with the post-incident metrics and improvements.

## Learning objectives

By the end of this module you should be able to:

1. Describe the concrete activities, inputs and exit criteria of each NIST SP 800-61 phase, and
   place a responder action in the correct phase.
2. Scope an incident from mixed telemetry: identify the detection source, patient zero, the initial
   access technique, and the full set of confirmed-compromised hosts.
3. Select an appropriate **containment strategy** per host (isolate, monitor, or rebuild) using
   NIST's containment-strategy criteria, and preserve volatile evidence while doing so.
4. Separate **eradication** from **recovery**: enumerate attacker persistence to remove, choose the
   right credential-reset action after a domain-admin/DC compromise, and sequence restoration by
   trust and criticality with a defined reconnect gate.
5. Run the **Post-Incident Activity** phase: compute dwell time, map lessons to preparation gaps,
   and feed detections back so the next instance is caught sooner.

## Background

### The four phases, as activities (not just names)

```
  PREPARATION            DETECTION & ANALYSIS      CONTAINMENT, ERADICATION        POST-INCIDENT
                                                   & RECOVERY                      ACTIVITY
  - IR plan, playbooks    - ingest alerts          - CONTAIN: stop spread/loss     - lessons-learned
  - logging + EDR + SIEM  - confirm true positive   - preserve volatile evidence     meeting
  - backups (offline!)    - scope: which hosts,     - ERADICATE: remove all         - incident report
  - MFA, segmentation       accounts, data           persistence, reset creds       - metrics (dwell,
  - asset inventory       - attack vector / TTPs    - RECOVER: restore known-good,    MTTD, MTTR)
  - jump kit, training    - impact + prioritise      validate, monitor             - evidence retention
  - contacts / on-call    - DECLARE the incident    - exit when clean + stable      - feed back to PREP
        |                        |                          |                              |
        +------------<----------------------------< lessons update preparation <----------+
```

The cycle matters: Post-Incident Activity exists to make the next Preparation better. An IR team
that never closes the loop re-lives the same incident.

### Phase 1 — Preparation

Everything done *before* an alert so the other three phases are possible. It splits into two kinds
of readiness:

- **Response readiness** — the IR plan, playbooks, a jump kit, trained on-call staff, an escalation
  chain, contacts for legal/PR/executives (Module 02), and tested communications.
- **Prevention & visibility** — the controls that reduce incidents and make them *detectable and
  recoverable*: MFA, network segmentation, an asset inventory with criticality, centralised logging
  (Sysmon/EDR → SIEM), and above all **offline, immutable, tested backups**.

The defender's lens on Preparation during a post-mortem: every gap maps to either *how the attacker
got in* (missing MFA, flat network, unpatched exposure) or *how hard the clean-up is* (no offline
backups, no inventory, thin logging). The lab's preparation checklist is read exactly this way.

> Backups deserve a sentence of their own. A backup that is online and domain-joined is reachable by
> an attacker who has domain admin — modern ransomware deletes or encrypts it first. "We have
> backups" is not Preparation; "we have *offline/immutable* backups and we have *tested a restore*"
> is. An untested backup is a hypothesis, not a recovery plan.

### Phase 2 — Detection & Analysis

Noticing something is wrong and working out what. Module 01 drilled the triage core (event vs.
incident, precursors vs. indicators, timeline). This module adds the analysis deliverables that gate
the rest of the response:

- **Detection source** — *which* sensor produced the signal that started the response (EDR, SIEM
  correlation, IDS, a user report, threat intel). This is not always the earliest indicator: an
  attack may begin hours before the sensor that finally fires. Recording the source feeds the
  dwell-time metric and the Preparation feedback loop.
- **Scope** — the set of hosts, accounts and data *confirmed* involved. Under-scoping leaves the
  attacker a foothold you never contained; over-scoping wastes effort rebuilding clean machines.
  Scope only what the evidence supports, and keep it as a living list.
- **Patient zero** — the first host/account the attacker controlled. Found by walking the timeline
  back from the noisy alert to the earliest attacker action, not by trusting the first alert.
- **Attack vector / technique** — the initial access method (Module 01's NIST vector), and the
  MITRE ATT&CK technique where you need the precision — e.g. T1078 Valid Accounts for stolen
  credentials, T1566 Phishing, T1190 exploit-public-app, T1133 external remote services.
- **Declaration** — the formal "this is an incident, activate the team" decision (owner: incident
  manager, per Module 02). Declaration is what authorises business-disruptive containment.

### Phase 3a — Containment

Stop the bleeding without destroying your ability to investigate or recover. NIST SP 800-61 says to
choose a containment strategy against explicit criteria rather than reflexively "pull the plug":

- potential damage to / theft of resources,
- need to **preserve evidence**,
- service availability (can you take this host offline?),
- time and resources the strategy needs,
- effectiveness (partial vs. full), and
- duration (an emergency stopgap vs. a sustainable state).

NIST also distinguishes **short-term containment** (an immediate stopgap — network-isolate the host
now) from **long-term containment** (a sustainable hold while you prepare clean systems — e.g. a
temporary firewall rule or a rebuilt-but-segmented host). In practice you will pick one of three
postures per host:

| Strategy | When | Example |
|----------|------|---------|
| **Isolate** | Host is compromised and active — cut it off, keep it running | Network-isolate an encrypting host via the EDR console |
| **Monitor** | Host is suspected but unconfirmed, or you need to watch attacker behaviour | Leave a not-confirmed workstation online under heightened logging |
| **Rebuild** | Host is compromised and you have no need to preserve it live | Reimage a disposable workstation from a golden image |

**The evidence trap.** The strongest-looking action — *power off the infected machines* — is often
the wrong first move. Pulling power discards everything in RAM: injected code, encryption keys,
network connections, decrypted payloads. The right short-term containment is usually to **cut the
network** (EDR isolation or an upstream block) while leaving the host powered on, then capture
memory before any shutdown. Order of volatility (RFC 3227): RAM and running state first, disk later.
Isolate ≠ power off.

### Phase 3b — Eradication

Remove the threat *and every foothold it left*, so recovery does not simply hand the environment
back. Eradication work:

- Delete attacker persistence: scheduled tasks, services, run keys, new/rogue accounts, WMI
  subscriptions, startup items, web shells.
- Remove dropped tooling and malware.
- **Reset credentials.** Any account the attacker could have captured is burned. If a domain admin
  or a domain controller was compromised, resetting user passwords is not enough — you must reset
  the **krbtgt account twice** (two resets, spaced past the maximum ticket lifetime) to invalidate
  Kerberos golden tickets; otherwise the attacker forges tickets straight back in.
- Address the root cause (patch, close the exposure, fix the misconfiguration) so re-entry via the
  same door is closed.

The hard judgement in eradication is telling attacker footholds from legitimate infrastructure. A
pre-existing service account the attacker *used* is not deleted (it is legitimate) — its credentials
are reset. The EDR agent service, built-in Windows scheduled tasks and the backup service stay.
Delete the wrong thing and you cause your own outage; miss the right thing and the attacker persists.

### Phase 3c — Recovery

Restore normal operations from a known-good state and confirm the threat is gone before systems
rejoin the business. Recovery principles:

- **Eradicate before you recover.** Reconnecting or restoring while persistence or burned
  credentials remain re-infects the environment. The reconnect gate is: *persistence removed and
  credentials reset*, verified, with monitoring in place — not "as soon as encryption stops".
- **Restore the trust anchor first.** In a domain compromise, identity (the domain controllers /
  Active Directory) is the foundation everything else authenticates against. Restore/validate AD and
  reset krbtgt before you bring critical servers back, then recover the rest in order of **business
  criticality** (critical → high → medium → low), which your asset inventory tells you.
- **Restore from validated backups**, not whatever is handy. Confirm the backup predates the
  compromise and is itself clean. Where encryption hit and no clean backup exists, rebuild from
  known-good media.
- **Validate and monitor.** Confirm services are healthy, scan with EDR, and watch the recovered
  hosts closely for signs the attacker is trying to return. Recovery can last weeks of heightened
  monitoring.

### Phase 4 — Post-Incident Activity

The lessons-learned phase, and the reason the lifecycle is a loop. Deliverables:

- A **lessons-learned meeting** within days, while memory is fresh: what happened, what worked, what
  did not, what to change.
- An **incident report / timeline** (the subject of Module 12).
- **Metrics.** The headline one is **dwell time** — from the earliest attacker indicator to
  detection. Others: MTTD (mean time to detect), MTTR (mean time to respond/recover). These
  quantify the gaps Preparation must close.
- **Evidence retention** per legal/regulatory policy (Module 02's legal owner decides how long).
- **Feedback into Preparation** — the whole point. Each lesson becomes a concrete change: a new
  detection rule, MFA enforced, offline backups funded, a playbook updated. A lesson with no owner
  and no ticket is not a lesson.

## Technique walkthroughs

The lab ships one incident (Harborview Logistics, 2026-12-05) as artifacts served by a local grader;
each walkthrough is the method one exercise rewards. All artifacts are also plain files under
`lab/data/` you can read with `grep`/`jq`.

### Walkthrough 1 — Review the preparation posture (Phase 1)

**What / why:** before you can judge the response you judge the readiness. Read the preparation
checklist and map each *missing* control to either initial access or recovery difficulty.

```bash
curl -s http://localhost:8630/preparation       # or: cat lab/data/preparation_checklist.md
```

Two controls are ABSENT. MFA on the VPN is missing (`p5`) — that is what let stolen credentials log
straight in (initial-access enabler). Offline/immutable, tested backups are missing (`p6`) — online
domain-joined backups reachable by a domain-admin attacker, never test-restored, is what most raises
recoverability effort (the recovery blocker). Centralised logging and EDR *were* present — which is
why you have telemetry and an alert at all.

### Walkthrough 2 — Scope and analyse (Phase 2)

**What / why:** turn alerts into a scoped incident with a named patient zero and vector.

```bash
# which sensor actually started the response?
cat lab/data/edr_alerts.jsonl | jq -r '"\(.ts) \(.severity) \(.status) \(.host) \(.rule)"'
# walk the timeline back to the earliest attacker action
cat lab/data/vpn.log                                   # foreign VPN login at 01:12 (stolen creds)
jq -r 'select(.host=="ws-ops07") | "\(.ts) \(.event) \(.cmdline)"' lab/data/sysmon.jsonl
```

The EDR high-severity ransomware alert (`edr-002`, 02:33, `notified_oncall`) is the **detection
source** — the earlier medium LSASS alert fired but was never actioned. The earliest attacker
indicator is the 01:12 foreign VPN login for `t.alvarez` → **initial access technique = T1078 Valid
Accounts**. The first host under attacker control is **WS-OPS07** (discovery and LSASS dump before
anything else) = **patient zero**. Lateral movement reaches FS01 and DC01 (Windows Security 4624/
7045). Confirmed **scope = {dc01, fs01, ws-ops07}**; WS-HR03's late login and BKP01's nightly job
are benign noise, not scope.

### Walkthrough 3 — Choose containment per host (Phase 3a)

**What / why:** apply NIST's containment criteria rather than one blanket action.

The two actively-encrypting/compromised hosts (WS-OPS07, FS01) and the credential-compromised DC01
get **isolate** — cut the network, keep them powered on. WS-HR03 is not confirmed compromised →
**monitor** under heightened logging, do not rebuild a clean machine. The action that would destroy
volatile evidence is **power_off**: pulling power loses RAM (keys, injected code, connections).
Short-term containment here is EDR network-isolation; capture memory before any later shutdown.

### Walkthrough 4 — Select eradication targets (Phase 3b)

**What / why:** remove every attacker foothold, leave legitimate infrastructure, reset burned creds.

```bash
curl -s http://localhost:8630/findings | jq -r '.findings[] | "\(.id) \(.host) \(.artifact)"'
```

Attacker-introduced footholds to remove: the `UpdateSync` scheduled task (`f1`), rogue admin
`svc_backup2` (`f2`), the PSEXESVC service on FS01 and DC01 (`f3`,`f4`), and the dropped binaries
(`f5`,`f6`). Leave the legitimate items alone: the pre-existing `svc_sql` domain-admin account
(`f7` — the attacker *used* it, so reset its credentials, do not delete it), the built-in Defrag
task (`f8`), the EDR agent service (`f9`) and the Veeam backup service (`f10`). Because a domain
admin (`svc_sql`) and a domain controller (DC01) were compromised, the credential action is
**reset_krbtgt_twice** — two resets to kill any golden tickets, on top of resetting user and
service-account passwords.

### Walkthrough 5 — Sequence recovery (Phase 3c)

**What / why:** restore in an order that does not re-infect, gated on eradication.

Restore the **trust anchor first**: DC01 (identity) before the servers that authenticate against it,
then by business criticality from the inventory → **order = [dc01, fs01, ws-ops07]**. FS01's data is
restored from a backup verified clean and offline (the lab's online backups must be checked first);
WS-OPS07 is reimaged. The reconnect gate is **persistence_removed_and_credentials_reset** (verified,
monitored) — never "as soon as encryption stops".

### Walkthrough 6 — Close out (Phase 4, capstone)

**What / why:** metrics and feedback turn the incident into a stronger Preparation.

Map each responder action to its NIST phase (`/actions`). Compute **dwell time** = earliest
indicator (VPN login 01:12) → detection (EDR page 02:33) = **81 minutes**. The two improvements that
map to the gaps that mattered: **vpn_mfa** (closes the initial-access door) and **offline_backups**
(removes the recovery blocker). The new LSASS detection (`act-8`) is the feedback-into-Preparation
that would have cut dwell time — the medium alert that fired at 01:34 but no one actioned.

## Tools reference

Module 03 stays deliberately tool-light; the skill is phase judgement, not platform operation
(heavier tooling arrives in Modules 06-09).

| Tool | Use here | One-line example |
|------|----------|------------------|
| `curl` | Fetch artifacts and submit to the grader | `curl -s localhost:8630/findings \| jq .` |
| `jq` | Filter the JSONL/JSON artifacts | `jq -r 'select(.host=="fs01") \| .cmdline' lab/data/sysmon.jsonl` |
| `grep` / `sort` | Pull and order log lines | `grep 7045 lab/data/windows_security.log` |
| `docker compose` | Bring the phases lab up/down | `docker compose up --build -d` |
| Asset inventory (CSV) | Rank hosts for scoping and recovery order | `column -s, -t lab/data/asset_inventory.csv` |
| MITRE ATT&CK | Label the initial-access technique and TTPs | map T1078, T1003.001, T1021.002, T1486 |

## Common pitfalls

- **Pulling power as "containment".** It feels decisive but destroys volatile evidence (RAM, keys,
  connections) and can corrupt disks mid-encryption. Isolate the network first; shut down only after
  memory capture.
- **Recovering before eradication is closed.** Restoring or reconnecting while persistence or burned
  credentials remain just re-infects you. Gate recovery on eradication, verified.
- **Resetting user passwords but not krbtgt after a DC/DA compromise.** The attacker forges golden
  tickets and walks back in. Two krbtgt resets, spaced out, are mandatory.
- **Deleting legitimate infrastructure during eradication.** Nuking a real service account, the EDR
  agent or a built-in task causes your own outage. Reset the account's creds; remove only
  attacker-introduced footholds.
- **Trusting "we have backups".** Online, domain-joined, never-tested backups are not a recovery
  plan. Offline/immutable + a tested restore is.
- **Confusing detection source with time-zero.** The alert that pages you is rarely the first
  attacker action. Measure dwell time from the earliest indicator, not the alert.
- **Skipping Post-Incident Activity.** Without lessons fed back into Preparation, the next identical
  incident lands the same way.

## Detection and mitigation

IR-200 is defensive, so the "attack" is telemetry to interpret. In ATT&CK terms the Harborview chain
is: Valid Accounts via stolen VPN credentials (T1078) → discovery (T1087) → LSASS credential dumping
via `comsvcs.dll` MiniDump (T1003.001) → lateral movement with PsExec / service creation
(T1021.002, T1569.002) → collection and exfiltration (T1560, T1041) → data-encrypted-for-impact
ransomware (T1486), with persistence via a scheduled task (T1053.005) and a new account (T1136.001).

Detections and mitigations, organised by the phase that owns them:

- **Preparation (prevent & see):** enforce **MFA on all remote access** (closes T1078 here); keep
  **offline/immutable backups and test restores** (defeats T1486 impact); segment workstations from
  servers (slows T1021); ship Sysmon + EDR to a SIEM so the signals below exist.
- **Detection:** alert on `comsvcs.dll` MiniDump / LSASS `ProcessAccess` (T1003.001 — the medium
  alert that was ignored at 01:34), on `7045` service installs named `PSEXESVC`, on new local admin
  accounts (`4720`/`4732`), on impossible-travel/foreign-ASN VPN logins, and on mass file-rename +
  ransom-note writes (the high alert that fired). Route *all* of these to the on-call queue — a
  detection no one actions is not a detection.
- **Containment/Eradication/Recovery (respond):** EDR network-isolation for rapid short-term
  containment; krbtgt double-reset after DA/DC compromise; restore trust-anchor-first from validated
  backups.
- **Post-Incident (improve):** tune the ignored LSASS rule to high severity, enforce the MFA and
  backup changes, and measure dwell time so the improvement is quantified.

## Key takeaways

- Each NIST phase is a set of **activities with exit criteria**, not just a label; know what happens
  inside each and where an action belongs.
- Detection & Analysis produces a **scoped** incident: detection source, patient zero, vector/
  technique, the full compromised-host set, and a formal declaration.
- **Containment is a choice** (isolate / monitor / rebuild) made against NIST's criteria, and it
  preserves volatile evidence — isolate the network, don't pull the power.
- **Eradicate before you recover**: remove every foothold and reset burned credentials (krbtgt twice
  after DA/DC compromise) before restoring trust-anchor-first from validated backups, gated on
  eradication.
- **Post-Incident Activity closes the loop**: dwell time and lessons feed Preparation so the next
  instance is caught sooner — the lifecycle is a cycle, not a line.

## Further reading

- NIST SP 800-61 Rev. 2, *Computer Security Incident Handling Guide* — §3 the four phases;
  containment-strategy criteria and evidence handling (§3.3).
- NIST SP 800-61 Rev. 3 (2025) — the CSF 2.0-aligned revision of the same activities.
- NIST SP 800-86, *Guide to Integrating Forensic Techniques into Incident Response* — acquisition
  and order of volatility.
- RFC 3227, *Guidelines for Evidence Collection and Archiving* — order of volatility.
- SANS, *Incident Handler's Handbook* (PICERL) — the C/E/R split this module drills.
- Microsoft, *Protect Active Directory / krbtgt account reset* guidance — why two resets.
- MITRE ATT&CK: T1078 (Valid Accounts), T1003.001 (LSASS Memory), T1021.002 (SMB/Admin Shares),
  T1053.005 (Scheduled Task), T1486 (Data Encrypted for Impact), T1041 (Exfiltration over C2).
