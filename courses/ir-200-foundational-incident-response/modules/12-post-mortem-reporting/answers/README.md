# Answers: Post-Mortem Reporting

Course: IR-200, Module 12 · Level 200 (OSIR) · **Capstone lab**

Full worked solutions for every exercise, the reasoning at each decision point, and a self-check quiz.
`solution_submission.json` in this folder is the complete key — submit it to see all six flags at once:

```bash
curl -s http://localhost:8691/grade \
  -H 'Content-Type: application/json' \
  --data-binary @../answers/solution_submission.json | jq .
# -> score 6, all six flags
```

Everything below is written from the closed incident's artifacts in `lab/intake/`. The skill is
**reporting discipline**: structuring the record top-down, separating symptom from root cause, making the
response *measurable*, keeping the retrospective *blameless*, and turning findings into *owned* actions.

## Exercise 1 — Report skeleton and executive summary

Set `metadata.incident_id` to **IR-2026-0455** (the grader keys on it) and fill every top-level section so
the structure is complete. The executive summary is the hard part: it must be self-contained for a leader
who reads nothing else. A model summary (see the key) names **WEB01**, the exploited **ParcelTrack**
upload flaw (**CVE-2026-48155**), the ~3-day dwell and 25-minute containment, the ~48,000 records *at
risk* (not confirmed stolen), and the current *recovered / watch-window* status — all with no IOCs and no
jargon.

Why self-contained and jargon-free: most leaders read only the summary. If it assumes knowledge of web
shells, `ld.so.preload` or CVE numbering, it fails its one job. State the asset, the cause in plain terms,
the impact, and the status.

**Flag: `FLAG{report_structure_complete}`**

## Exercise 2 — Timeline

From `01_incident_timeline.csv`, oldest-first, keeping ISO-8601 timestamps. The load-bearing milestones
the grader requires:

| Time (UTC) | Event |
|------------|-------|
| `2026-12-11T03:14:02Z` | **Initial access** — `POST /upload.php` writes `thumb.php` (CVE-2026-48155) |
| `2026-12-14T08:40:00Z` | **Detection** — SOC correlates the beacon with the unexpected file |
| `2026-12-14T09:05:00Z` | **Containment** — WEB01 to quarantine VLAN; C2 severed |

The full key lists 13 events from initial access through execution, privilege escalation, persistence,
C2, detection, containment, evidence acquisition, rebuild, credential rotation, validation, restore, and
the opening of the watch window. The grader enforces **chronological order** (sort oldest-first) and at
least **6** events — a timeline out of order or missing the detection/containment moments can't support
the metrics in Exercise 4.

**Flag: `FLAG{timeline_reconstructed}`**

## Exercise 3 — Root-cause analysis (5-whys)

The separation the grader checks:

- **`symptom`**: "A web shell (`thumb.php`) was found in the upload directory and WEB01 was beaconing to a
  C2 server every 10 minutes." (An *observation*, not a cause.)
- **`whys`** (the ladder from `02_root_cause_evidence.md`):
  1. Why beaconing? → attacker planted persistence after getting RCE.
  2. Why RCE? → they wrote and ran an executable `.php` in a web-served dir.
  3. Why could they? → `POST /upload.php` had no type/extension validation (CVE-2026-48155).
  4. Why was it live? → WEB01 ran ParcelTrack 2.3.1; the fix 2.3.4 was available but not installed.
  5. Why unpatched? → the DMZ app was outside the asset/patch inventory; nobody tracked its releases.
- **`root_cause`**: "An internet-facing application (ParcelTrack 2.3.1) with an unauthenticated
  arbitrary-file-upload vulnerability (CVE-2026-48155) was left unpatched because the DMZ host was outside
  the asset and patch-management inventory; upgrading to 2.3.4 closes the flaw."

The chain bottoms out at an **organisational** gap, not just "the box was vulnerable", on purpose: the
technical fix (patch to 2.3.4) fixes *this* host, but the process fix (inventory and patch-manage every
internet-facing app) prevents the *class*. A root-cause analysis that stops at "it was unpatched" produces
only the first fix and the next un-inventoried app is compromised the same way. The grader requires the
`root_cause` to name the **upload** flaw *and* tie it to the **version/patch**, and requires the whys
chain to span from a symptom term to a cause term.

**Flag: `FLAG{root_cause_chain_correct}`**

## Exercise 4 — Impact and metrics

**Metrics** (from `05_metrics_inputs.md`):

- `dwell_time_hours` = detection − first activity = `2026-12-14T08:40` − `2026-12-11T03:14`
  = 72 h + 5 h 26 min ≈ **77.4 h** (grader accepts 70-82).
- `time_to_contain_minutes` = `09:05` − `08:40` = **25** (grader accepts 20-30).
- `time_to_recover_hours` ≈ **48.3** and `time_to_detect_hours` ≈ **77.4** for completeness.

**Impact** (from `04_impact_and_scope.md`) — cover at least two of C/I/A:

- *Confidentiality*: ~48,000 customer records (names/addresses/tracking numbers; no payment data)
  reachable with the burned DB credential; on-host secrets readable by the root attacker. **At risk**, no
  confirmed mass exfiltration (only a low-bandwidth beacon observed).
- *Integrity*: WEB01's OS integrity destroyed by the rootkit → full rebuild.
- *Availability*: ~48 h of planned portal downtime (containment → restore).

What the metric contrast tells you: a **77-hour dwell beside a 25-minute containment** means the team was
fast once it *saw* the problem — the weakness was **detection speed**. That single comparison is why the
remediation plan targets detection coverage rather than response, and it is the kind of evidence-based
steer a post-mortem exists to produce.

**Flag: `FLAG{impact_quantified}`**

## Exercise 5 — Prioritised remediation plan

Every action needs `action`, `owner` (a role), `priority`, `category` and `addresses`. The key's six
actions, each mapped to a finding:

| id | action | owner | pri | category | addresses |
|----|--------|-------|-----|----------|-----------|
| R1 | Upgrade all ParcelTrack to 2.3.4 (fixes CVE-2026-48155) | App Owner | P1 | `root_cause` | the unpatched upload flaw |
| R2 | Inventory internet-facing apps; DMZ patch SLA (7-day) | IT Asset/Patch Mgmt | P1 | `process` | the inventory/patch gap |
| R3 | Egress-beaconing detection + alert on the incident IOCs | SOC Lead | P1 | `detection` | 77 h dwell: beaconing not detected |
| R4 | File-integrity monitoring on web root, cron, systemd, `ld.so.preload` | Platform Team | P2 | `detection` | new web shell raised no alert |
| R5 | Golden images + tested restore pipeline for DMZ hosts | Platform Team | P2 | `recovery` | slow, hand-built rebuild |
| R6 | Refuse PHP execution under uploads/; WAF upload policy | Platform Team | P2 | `hardening` | defence-in-depth for the exploited class |

The grader requires the three load-bearing categories: a **root_cause** action that patches/upgrades (R1),
a **detection** improvement (R3/R4 — built from the perishable IOCs in `09_artifact_iocs.csv`), and a
**preventive/process/hardening** control (R2/R6). An action with no owner is a wish, so every entry names a
single role; an action not mapped to a finding is scope creep, so every entry has `addresses`.

**Flag: `FLAG{remediation_actionable}`**

## Exercise 6 — Blameless retro, lessons and distribution (capstone)

From `06_response_log.md`, reframing every gap as a process/system issue (the review rejects blaming
language):

**What worked** (≥2): 25-minute containment (the playbook + EDR isolation worked as drilled); clean
evidence handling (imaged before eradication, hashes verified, legal hold intact); a correct, fast
rebuild-vs-clean call; a ready communications plan for the downtime.

**What didn't** (≥2, as gaps): ~77 h dwell because there was no beaconing detection and no file-integrity
monitoring; an internet-facing app outside the patch/asset inventory; no pre-built golden image slowing
the rebuild; backups not marked last-known-good; the fleet not checked for other vulnerable instances.
Note how each is written as a *missing control*, never as a person's mistake — that is the blameless
discipline, and each phrasing points straight at a remediation item.

**Lessons learned** (≥2): internet-facing apps need stricter patch management than internal ones;
detection, not response, was the weak link, so invest there; golden images + marked backups make recovery
routine; convert IOCs to detections before restore to underwrite the watch window.

**Distribution** (≥2, reaching both leadership and technical): executive leadership (summary + metrics +
remediation owners/dates); SOC/IR (full technical report with IOCs and detection logic); application &
platform owners (their remediation items); legal/compliance (impact, evidence status, breach-notification
assessment).

Model CISO-read summary:

> **IR-2026-0455 / WEB01 (Calder Shipping):** an unpatched, unauthenticated file-upload flaw
> (**CVE-2026-48155**) in the internet-facing ParcelTrack 2.3.1 portal let an attacker drop a web shell,
> reach root, and plant persistent backdoors that beaconed out for ~3 days before detection; the host was
> contained in 25 minutes, rebuilt, patched to 2.3.4, had all secrets rotated, and was restored on
> 2026-12-16. About 48,000 customer records were *at risk* (no confirmed exfiltration; no payment data).
> The root cause was an internet-facing app left outside patch management, so the top actions are:
> **upgrade all ParcelTrack to 2.3.4 (App Owner, P1)**, **inventory and patch-SLA every DMZ app (IT Asset
> Mgmt, P1)**, and **deploy egress-beaconing + file-integrity detection built from the incident's IOCs
> (SOC Lead, P1)** — the 77-hour dwell against the 25-minute containment shows detection, not response, is
> where to invest. The report goes to leadership (summary + metrics), the SOC/IR team (full technical
> version), the application/platform owners, and legal.

**Flag: `FLAG{postmortem_complete}`** — and score 6/6.

## Self-check quiz

1. Why does the NIST lifecycle draw an arrow from *Post-Incident Activity* back to *Preparation*? What is
   the post-mortem's actual product?
2. A report should be written "top-down". What does that mean, and who is the executive summary for?
3. Using IR-2026-0455, give an example of a **symptom** and the **root cause**, and explain why
   remediating only the symptom re-opens the incident.
4. The 5-whys chain for this incident bottoms out at "the DMZ app was outside the patch inventory" rather
   than "ParcelTrack 2.3.1 was vulnerable". Why is the deeper answer the better root cause?
5. Dwell time was ~77 hours but containment took 25 minutes. What does that contrast tell you about where
   to invest, and why are these metrics better than "we responded quickly"?
6. What makes a post-mortem **blameless**, and name two concrete reasons blame is counter-productive
   (beyond being unkind).
7. Rewrite this finding blamelessly: "The analyst didn't notice the beacon for three days."
8. The grader requires a remediation action in each of three categories. Name them and give the example
   action for each from this incident.
9. Why are **detection improvements** singled out as the highest-leverage remediation output of a
   defensive post-mortem, and why are they deployed *before* the host is restored?
10. The same incident is reported to leadership, the SOC, application owners and legal. Why not send all
    four the identical document?

### Answers

1. The loop closes because the whole purpose of the post-incident phase is to **improve the next
   response** — its product is lasting change (new detections, controls, playbooks, patch SLAs), which
   becomes the next incident's Preparation. A report that drives no change has not done its job.
2. Top-down = most important, least technical information first, with depth beneath for those who read on.
   The **executive summary** is for leadership, most of whom read only it; it must be self-contained, name
   the asset and what was exploited in plain terms, and carry no IOCs or jargon.
3. **Symptom**: the `thumb.php` web shell / the 10-minute C2 beacon. **Root cause**: the unpatched,
   unauthenticated file-upload flaw (CVE-2026-48155) on an un-inventoried internet-facing app. Deleting the
   shell without upgrading ParcelTrack leaves the door open — the host is re-compromised through the same
   flaw minutes after facing the internet again.
4. Because "2.3.1 was vulnerable" yields only a one-host fix (patch this box), while "it was outside the
   patch inventory" yields a *class* fix (inventory and patch-manage every internet-facing app) that
   prevents the next un-inventoried app from being compromised the same way. A good RCA produces both; the
   deeper, organisational answer is what stops recurrence across the fleet.
5. It says the team was **fast once it saw** the problem — the weak link was **detection speed**, not
   response. So investment should go to detection coverage (beaconing analytics, file-integrity
   monitoring), not to response drills. The numbers beat adjectives because they let you compare incident
   to incident and pinpoint *where* time is lost, rather than asserting a vague "quickly".
6. Blameless = the report describes system and process gaps, never who to punish. Two reasons beyond
   kindness: (a) **accuracy** — people operate inside systems, so a personal "cause" hides the real
   systemic one and leaves it unfixed; (b) **reporting honesty** — the moment reviews hunt for culprits,
   people stop volunteering what they know and start hiding the next incident.
7. "There was no detection for low-and-slow outbound beaconing, so identifying the C2 activity relied on
   manual correlation, which took about three days." (A missing control, not a person's miss.)
8. **root_cause**: upgrade all ParcelTrack to 2.3.4 (closes CVE-2026-48155). **detection**: egress-
   beaconing analytics + alert on the incident's IOCs, and file-integrity monitoring on web
   roots/cron/systemd/`ld.so.preload`. **prevention/process/hardening**: inventory + DMZ patch SLA, or
   refuse PHP execution under `uploads/` and add a WAF upload policy.
9. Because the IOCs and behaviours you collected during the incident are **perishable intelligence** that
   turns "we were blind to this once" into "we can never be blind to it again" — and detection is the
   leverage point this incident proved was weak (the 77 h dwell). They go live *before* restore so that a
   re-compromise attempt during the recurrence watch window trips an alert instead of succeeding silently;
   this is what underwrites the exit criteria.
10. Because the audiences need different cuts: leadership needs the summary, metrics and remediation
    owners/dates (one page, no IOCs); the SOC/IR team needs the full technical report with IOCs and
    detection logic to build; application/platform owners need the root cause and the actions assigned to
    them; legal needs impact, evidence/chain-of-custody status and the breach-notification assessment.
    One document optimised for all four serves none of them.
