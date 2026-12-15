# Answers: Incident Response Case Management

Course: IR-200, Module 08 · Level 200 (OSIR)

Full worked solutions for every exercise, the reasoning at each decision point, and a self-check quiz.
`solution_case.json` in this folder is the complete key — you can submit it to see all six flags at
once:

```bash
curl -s http://localhost:8680/grade \
  -H 'Content-Type: application/json' \
  --data-binary @../answers/solution_case.json | jq .
# -> score 6, all six flags
```

Everything below is reconstructed from the artifacts in `lab/intake/`. The skill is not finding the
facts (they are all in the artifacts) — it is recording them with the discipline the grader enforces.

## Exercise 1 — Open the case

From `05_ops_chat_log.md`: the IR lead **r.santos** assigned case **IR-2026-0417**, classified it a
**data breach** (data was exfiltrated — this drives notification obligations), set severity **high**,
and opened it at 08:40 UTC on 2026-12-10. The four key timestamps come from across the artifacts:

| Timestamp | Value (UTC) | Source |
|-----------|-------------|--------|
| `first_activity_at` | `2026-12-09T14:02:00Z` | earliest evidenced attacker action (docm opened), triage notes |
| `detected_at` | `2026-12-10T08:15:00Z` | analyst confirmed the incident, detection alert |
| `contained_at` | `2026-12-10T11:00:00Z` | WKSTN-07 isolated, ops chat (TSK-03 done) |
| `resolved_at` | `2026-12-11T15:00:00Z` | incident resolved / case closed, ops chat |

Reasoning: `first_activity` is the earliest *evidenced* attacker action, not when you noticed — the
gap between the two is your dwell time. `contained_at` is when the bleeding stopped (network
isolation), which is earlier than full resolution. Category is **data_breach** because ~2.3 GB left
the environment; calling it merely "malware" would understate the legal exposure. The grader parses
timestamps, so `14:02Z` and `14:02:00+00:00` are equal — but a naive timestamp with no zone, or a
local time, is rejected.

**Flag: `FLAG{case_opened}`**

## Exercise 2 — Build the evidence register and chain of custody

Four items from `03_evidence_acquisition_log.csv`, each with the hash transcribed exactly and a
custody chain built from the custody notes:

| Id | Item | sha256 (prefix) | Custody (from→to, in order) |
|----|------|-----------------|------------------------------|
| E-001 | WKSTN-07 memory image | `5408f90e…` | WKSTN-07→d.okafor → d.okafor→vault → vault→d.okafor → d.okafor→vault |
| E-002 | WKSTN-07 disk image | `accbbf48…` | WKSTN-07→d.okafor → d.okafor→vault |
| E-003 | EDR record export | `2836d0c9…` | SIEM/EDR→a.chen → a.chen→vault |
| E-004 | Finance staging 7z | `620b6560…` | SRV-FILE01→d.okafor → d.okafor→vault |

The chain rules the grader enforces (and why each matters):

- **Starts with an acquisition** (`acquired`/`collected`) at `acquired_at` — the chain must begin at
  the moment the item came into evidence, not mid-stream.
- **Strictly increasing times** — a custody record that goes backwards in time is not credible.
- **No gaps** — `custody[i].from` must equal `custody[i-1].to`. E-001 is the instructive one: it was
  checked out of the vault for analysis and then returned, so the chain is vault→d.okafor→vault. If
  you forget the "returned" entry, the chain ends in d.okafor's hands and fails the final rule.
- **Ends back at `evidence-vault`** — the authoritative copy must be in storage now.
- **Hash matches** — the sha256 is the item's identity; a mismatch means the bytes changed (or you
  mistyped), and integrity is unproven.

A custody gap or a hash mismatch makes that single item *challengeable*, and one challengeable item
can be used to cast doubt on the whole investigation. That is the admissibility point to put in your
notes.

**Flag: `FLAG{chain_of_custody_intact}`**

## Exercise 3 — Reconstruct the incident timeline

Pull every timestamped fact, convert to UTC, cite the evidence, then sort. The seven required
milestones plus the useful extras (persistence, staging, account disable, resolution):

```
2026-12-09T14:02:00Z  initial access — jmartin opens invoice_q4_remittance.docm   [E-003 s-001]
2026-12-09T14:03:00Z  C2 beacon — WINWORD → encoded PS → 198.51.100.23            [E-003 s-002/3]
2026-12-09T14:05:00Z  persistence — Run key OneDriveSync → svchost_update.exe      [E-003 s-004]
2026-12-09T14:20:00Z  credential access — LSASS MiniDump                           [E-003 s-008]
2026-12-09T16:45:00Z  lateral movement — PsExec → SRV-FILE01 as svc_fileadmin      [E-003 s-010]
2026-12-09T17:10:00Z  Finance share accessed, 7z staged                           [E-004]
2026-12-09T22:30:00Z  exfiltration — ~2.3 GB → 198.51.100.23                       [E-003 n-004]
2026-12-10T08:15:00Z  incident confirmed (detection)                              [E-003 / alert]
2026-12-10T11:00:00Z  WKSTN-07 isolated (containment)                             [ops TSK-03]
2026-12-10T12:30:00Z  svc_fileadmin disabled; SRV-FILE01 isolated                 [ops TSK-04]
2026-12-11T15:00:00Z  resolved / case closed                                      [ops chat]
```

```bash
# Confirm your own timeline is ordered and every entry is sourced
jq -r '.timeline | (sort_by(.at) == .) as $ok
        | "ordered=\($ok)"' ../answers/solution_case.json
jq -r '.timeline[] | select((.evidence//"")=="") | .event' ../answers/solution_case.json   # (none)
```

Decision points: the analyst's note that the proxy was EST and "already normalised" is the trap —
every entry must be UTC or the ordering is meaningless, so the grader rejects any non-UTC `at`. The
detection milestone (08:15) and the containment milestone (11:00) are *response* events; keeping them
on the same timeline as the intrusion is what makes the detection gap (first_activity → detected) and
the containment speed (detected → contained) visible at a glance.

**Flag: `FLAG{timeline_reconstructed}`**

## Exercise 4 — Curate the indicator (IOC) list

Keep the five attacker indicators; prune the three non-indicators.

| Keep (IOC) | Type |
|------------|------|
| `cdn-sync-update.net` | domain |
| `198.51.100.23` | ipv4 |
| `e81dd9c8…d5ce` | sha256 (phishing docm) |
| `90c56ff0…5f1a` | sha256 (dropped loader) |
| `HKCU\…\Run\OneDriveSync` | registry |

| Prune (NOT an IOC) | Why |
|--------------------|-----|
| `10.0.20.15` (SRV-FILE01) | our own file server — the victim, not an indicator |
| `10.0.5.9` (SCAN01) | authorised vulnerability scanner; its 445 noise is benign |
| `10.0.12.37` (WKSTN-07) | patient zero, our asset — a host *affected*, not an indicator |

Reasoning: an IOC is something you would push to a blocklist or hunt for across the fleet to find
*this attacker*. Publishing a victim IP or the scanner's address would send the SOC hunting its own
infrastructure and could get legitimate systems blocked. The `04_edr_ioc_export.json` dump marks the
three internal IPs with `confidence: low` for exactly this reason — the console surfaces them, the
analyst decides. The grader fails the check if any of the three internal IPs appears as an IOC value.

**Flag: `FLAG{iocs_catalogued}`**

## Exercise 5 — Maintain the task board

The six tasks assigned in `05_ops_chat_log.md`, all completed by close:

| Id | Task | Owner | Status |
|----|------|-------|--------|
| TSK-01 | Acquire volatile memory from WKSTN-07 | d.okafor | done |
| TSK-02 | Acquire disk image of WKSTN-07 | d.okafor | done |
| TSK-03 | Isolate WKSTN-07 from the network | t.nguyen | done |
| TSK-04 | Disable svc_fileadmin and reset | t.nguyen | done |
| TSK-05 | Block C2 domain/IP at proxy and firewall | s.patel | done |
| TSK-06 | Notify stakeholders (legal + exec) | r.santos | done |

Each task has one accountable owner. The grader rejects an empty owner or an invalid status — a
containment task assigned to "the team" is assigned to no one, and a mid-incident board would legally
show some of these `in_progress` or `blocked` rather than `done`.

**Flag: `FLAG{tasks_assigned}`**

## Exercise 6 — Compute metrics and write the handoff (capstone)

Metrics straight from the four timestamps (minutes):

```
MTTD            = detected  - first_activity = 2026-12-10T08:15Z - 2026-12-09T14:02Z = 1093 min (18h13m)
time-to-contain = contained - detected       = 2026-12-10T11:00Z - 2026-12-10T08:15Z =  165 min (2h45m)
MTTR            = resolved  - detected        = 2026-12-11T15:00Z - 2026-12-10T08:15Z = 1845 min (30h45m)
```

```bash
python3 - <<'PY'
from datetime import datetime
f=lambda s: datetime.fromisoformat(s.replace("Z","+00:00"))
first,det,con,res=[f(x) for x in
 ("2026-12-09T14:02:00Z","2026-12-10T08:15:00Z","2026-12-10T11:00:00Z","2026-12-11T15:00:00Z")]
m=lambda a,b:int((b-a).total_seconds()//60)
print("MTTD",m(first,det),"  TTC",m(det,con),"  MTTR",m(det,res))   # 1093 165 1845
PY
```

Set `status: closed` and write the handoff (see `solution_case.json` for the full text). The grader
accepts the metrics within ±2 minutes and requires a non-trivial summary plus `receiving_team`,
`current_status`, `outstanding_tasks` (empty list is fine — all tasks done) and `next_steps`.

Model case summary (the cold-start read):

> **IR-2026-0417** (high, data breach): on 2026-12-09 a phishing document opened by jmartin on
> **WKSTN-07** led to encoded-PowerShell C2 (`cdn-sync-update.net` / `198.51.100.23`), Run-key
> persistence, an LSASS credential dump, PsExec lateral movement to **SRV-FILE01** using
> `svc_fileadmin`, and ~2.3 GB of Finance data exfiltrated the same night. The blast radius is two
> hosts. We detected it the next morning, 18h13m after first activity (**MTTD 1093 min**) — a
> detection-coverage finding for the post-mortem — contained WKSTN-07 2h45m after detection
> (**time-to-contain 165 min**), and reached resolution 30h45m after detection (**MTTR 1845 min**).
> Evidence E-001…E-004 is in the vault with unbroken custody and verified hashes. Nothing is
> outstanding on the response side; **next steps** are the DFIR post-mortem (Module 12), legal's
> breach-notification assessment, and 30 days of monitoring on the rebuilt hosts.

**Flag: `FLAG{case_handoff_ready}`** — and score 6/6.

## Self-check quiz

1. Why must the four key timestamps be recorded in UTC, and at intake rather than reconstructed later?
2. What is `first_activity_at`, and why is it almost never the same as `detected_at`?
3. State the four properties of a valid chain of custody that the grader enforces.
4. E-001's custody chain is vault → d.okafor → vault (it was checked out and returned). What breaks if
   you omit the "returned" entry, and why does it matter legally?
5. Why is an evidence item's sha256 called its "identity"? What does a mismatch mid-chain mean?
6. The EDR export lists `10.0.20.15`, `10.0.5.9`, and `10.0.12.37`. Why is none of them an IOC, and
   what harm follows from publishing them as indicators?
7. Why must the timeline be *strictly ordered*, and why does every entry need an evidence reference?
8. Compute MTTD, time-to-contain, and MTTR for this incident, and say what each one tells the
   post-mortem.
9. "MTTR" is ambiguous in the field. Name two meanings and explain why you must state your definition
   when reporting it.
10. What five things make a handoff a five-minute read instead of a thirty-minute interrogation?

### Answers

1. An incident spanning hosts and logs in different zones is unreconstructable if times are mixed, so
   everything is normalised to UTC. They are recorded at intake because reconstructing "when did we
   actually detect this?" days later, from memory, for a regulator, is how organisations report wrong
   numbers — and every metric is computed from these four points.
2. `first_activity_at` is the earliest *evidenced* attacker action (here 2026-12-09T14:02Z, the
   document being opened). `detected_at` is when the incident was confirmed (2026-12-10T08:15Z). The
   gap between them is dwell time (MTTD) — the attacker ran unseen for over 18 hours.
3. (a) starts with an acquisition action at the acquisition time; (b) timestamps strictly increase;
   (c) no gaps — each handoff's `from` equals the previous `to`; (d) ends with the item back in
   authoritative storage (`evidence-vault`). Plus the hash must match.
4. Omitting "returned" leaves the chain ending in d.okafor's hands, so the record cannot show the item
   is back in the vault — there is an unaccounted window. A gap like that makes the item challengeable
   in legal/compliance proceedings even if nothing actually happened to it.
5. The hash is computed from the bytes, so it uniquely identifies that exact content; re-verifying it
   at each transfer proves the bytes never changed. A mismatch mid-chain means the item was altered
   (or mis-recorded) — an integrity failure that is itself an incident.
6. `10.0.20.15` is the victim file server, `10.0.12.37` is patient zero, `10.0.5.9` is the authorised
   scanner — all your own/benign assets, not attacker indicators. Publishing them would send the SOC
   hunting its own infrastructure and could get legitimate systems blocked. Precision means excluding
   your own observables.
7. An out-of-order timeline is just a pile of events — correct ordering *is* the narrative, and it is
   what makes the detection gap and containment speed visible. Each entry needs an evidence reference
   because an uncited entry is a claim, not a finding; if you cannot cite it, record it as an
   assumption.
8. MTTD = 1093 min (detected − first_activity) → detection-coverage finding (18h dwell). Time-to-contain
   = 165 min (contained − detected) → containment-process metric. MTTR = 1845 min (resolved − detected)
   → recovery/resolution metric. A large MTTD points the post-mortem at detection engineering; a large
   time-to-contain points it at response process.
9. "MTTR" is used for mean time to *respond*, to *recover*, and to *resolve* — different endpoints give
   very different numbers. You must state the definition (here: resolved − detected) so the reader
   compares like with like and does not misread the figure.
10. Current status, a short situation summary, the outstanding tasks with owners, the next steps, and
    who is receiving the case. A good case record makes assembling these trivial; if evidence custody
    changes hands too, the handoff and the chain of custody must agree.
