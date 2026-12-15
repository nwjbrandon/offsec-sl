# Answers: Phases of Incident Response

Course: IR-200, Module 03 · Level 200 (OSIR)

Worked solutions to the Harborview Logistics lab. Try each exercise first — read these only after you
have a flag or are genuinely stuck. The complete graded answer is in
[`solution_submission.json`](solution_submission.json); POST it to confirm 6/6:

```bash
curl -s http://localhost:8630/grade -H 'Content-Type: application/json' \
  --data-binary @../answers/solution_submission.json | jq .
```

Throughout, the key reframing: NIST groups Containment/Eradication/Recovery as one phase, but you
*execute* them as three steps with three different exit criteria. The lab makes you make each
decision explicitly.

---

## Exercise 1 — Review the preparation posture

```bash
curl -s http://localhost:8630/preparation   # or cat ../lab/data/preparation_checklist.md
```

Two controls are marked ABSENT:

- `p5` — **MFA enforced on the remote-access VPN: ABSENT.** The VPN accepts username + password
  only. The attacker had `t.alvarez`'s credentials (an infostealer, a reused password — the source
  does not matter here) and logged straight in. MFA would have blocked exactly this. This is the
  **initial-access enabler**.
- `p6` — **Offline/immutable backups with tested restores: ABSENT.** Backups exist on BKP01 but are
  online, domain-joined, and never test-restored. An attacker with domain admin can reach and
  destroy online backups, and an untested restore may not work when you need it. This is what most
  raises recoverability effort — the **recovery blocker**.

Everything else was present — crucially the centralised logging (`p2`) and EDR (`p3`), which is why
you have any telemetry and any alert at all. Note `p8` (segmentation) is only *partial*; it made
lateral movement easier but is not one of the two decisive gaps.

```json
"preparation": { "initial_access_enabler": "vpn_mfa", "recovery_blocker": "offline_backups" }
```

Accepted tokens are `vpn_mfa`/`p5` and `offline_backups`/`p6`.

**Dead end:** choosing `network_segmentation` as the recovery blocker. Flat networking helped the
attacker spread, but it is an *initial-spread* problem, not what makes recovery hard — and it is only
partial, not absent. The question asks for recoverability.

---

## Exercise 2 — Scope and analyse the incident

**Detection source.** Look at what actually paged someone:

```bash
jq -r '"\(.ts) \(.severity) \(.status) \(.host) \(.rule)"' ../lab/data/edr_alerts.jsonl
```

```
2026-12-05T01:34:25Z medium not_notified   ws-ops07 LSASS memory access via comsvcs.dll MiniDump
2026-12-05T02:33:12Z high   notified_oncall fs01     Ransomware behaviour: rapid mass file modification + ransom-note write
2026-12-05T02:33:40Z high   notified_oncall ws-ops07 Ransomware behaviour: rapid mass file modification
2026-12-05T02:34:05Z high   auto_action    fs01     EDR auto-response: suspected ransomware process terminated
```

The alert that started the response is the **EDR** high-severity ransomware alert (`edr-002`) at
02:33, routed to on-call. The LSASS alert at 01:34 fired but was `not_notified` — a detection no one
actioned. Detection source = **edr**.

**Initial access technique.** Walk the timeline *back* from 02:33:

```bash
cat ../lab/data/vpn.log
```

```
2026-12-05T01:12:04Z t.alvarez success 203.0.113.66 AS-64500-UNKNOWN XX-foreign none
```

A foreign-ASN VPN login with valid credentials and no MFA at 01:12 — hours before the EDR alert.
That is **T1078 Valid Accounts**. (Not T1566 phishing, not T1190 exploit — there is no email and no
web-app exploit in the evidence; the attacker simply logged in.)

**Patient zero.** The earliest attacker *actions on a host* are on WS-OPS07 (discovery at 01:19,
LSASS dump at 01:34), before any FS01/DC01 activity:

```bash
jq -r 'select(.host=="ws-ops07") | "\(.ts) \(.event) \(.cmdline // .note)"' ../lab/data/sysmon.jsonl | head
```

Patient zero = **ws-ops07**.

**Scope.** Confirmed compromise, by evidence:

```bash
grep -E '7045|4624|4720' ../lab/data/windows_security.log
```

WS-OPS07 (patient zero), FS01 (PSEXESVC install, staging, rogue account, ransomware) and DC01
(PSEXESVC install, DA logon) are all confirmed. WS-HR03's 03:02 event is a user mistyping a password
then logging in — benign. BKP01's 06:30 Veeam run is the scheduled nightly job — benign. So
**scope = {dc01, fs01, ws-ops07}**.

```json
"detection": { "source": "edr", "initial_access_technique": "T1078",
               "patient_zero": "ws-ops07", "scope": ["dc01","fs01","ws-ops07"] }
```

**Dead end:** putting BKP01 in scope because the attacker "probably reached the backups". Scope what
the evidence supports. There is no log of attacker access to BKP01 — flag it as *at risk* in your
notes and verify it, but do not scope it as compromised. (The grader wants exactly the confirmed
set.)

---

## Exercise 3 — Choose a containment strategy per host

Apply NIST's containment criteria — especially *preserve evidence* and *is the host confirmed
compromised*:

| Host | Strategy | Why |
|------|----------|-----|
| ws-ops07 | **isolate** | Confirmed compromised and actively encrypting — cut the network now, keep it running to preserve RAM |
| fs01 | **isolate** | Confirmed compromised, encrypting + exfiltrating — isolate immediately, highest urgency |
| dc01 | **isolate** | Credential/DA-compromised trust anchor — contain from untrusted segments; do not blindly power off a DC |
| ws-hr03 | **monitor** | NOT confirmed compromised — watch under heightened logging; rebuilding a clean machine wastes effort |

**Evidence-destroying action.** The tempting "just power off the infected machines" discards
everything in RAM — encryption keys, injected code, live connections — and can corrupt a disk
mid-encryption. Short-term containment here is **network isolation** (EDR console), host left
powered on; capture memory before any later shutdown (order of volatility, RFC 3227).

```json
"containment": {
  "strategy": {"ws-ops07":"isolate","fs01":"isolate","dc01":"isolate","ws-hr03":"monitor"},
  "evidence_risk_action": "power_off"
}
```

**Dead end:** `rebuild` for ws-ops07 as the containment step. Rebuild is a *recovery* action and it
destroys the evidence you need for scoping and attribution. Contain first (isolate), investigate,
then rebuild during recovery.

---

## Exercise 4 — Select eradication targets

```bash
curl -s http://localhost:8630/findings | jq -r '.findings[] | "\(.id) \(.host) \(.artifact)"'
```

Separate attacker footholds from legitimate infrastructure by **first_seen** and by what the item
*is*:

**Remove (attacker-introduced):**

- `f1` — scheduled task `\Microsoft\Windows\UpdateSync` → `u.exe` every 30 min as SYSTEM (created
  02:27, T1053.005 persistence).
- `f2` — rogue local admin `svc_backup2` (created 02:18, T1136.001).
- `f3`, `f4` — PSEXESVC service + binary on FS01 and DC01 (installed 01:47/01:48, the lateral-
  movement tool, T1021.002/T1569.002).
- `f5`, `f6` — dropped binaries (`rclone.exe`, `lock.exe`, `u.exe`, dump file `l.bin`).

**Leave (legitimate — do NOT delete):**

- `f7` — `svc_sql`, a Domain Admin since 2024. The attacker *used* it after dumping its credentials,
  but it is a real service account. You do not delete it — you **reset its credentials** (covered by
  the credential action below). Deleting it would break whatever service depends on it.
- `f8` — built-in Windows `Defrag` task. `f9` — the HarborEDR agent (your own sensor!). `f10` — the
  Veeam backup service. All pre-date the incident and are legitimate.

**Credential action.** A Domain Admin (`svc_sql`) and a domain controller (DC01) were compromised.
Resetting user passwords alone is insufficient — the attacker can forge Kerberos golden tickets. The
required action is **reset_krbtgt_twice** (two resets spaced past the maximum ticket lifetime) on top
of resetting user/service-account passwords.

```json
"eradication": { "persistence": ["f1","f2","f3","f4","f5","f6"],
                 "credential_action": "reset_krbtgt_twice" }
```

**Dead end 1:** adding `f7` (svc_sql) to the removal list. It is legitimate; reset it, don't delete
it. **Dead end 2:** `reset_affected_user_only` — fails to account for the DA/DC compromise and leaves
golden tickets valid.

---

## Exercise 5 — Sequence the recovery

Eradication is done; now restore without re-infecting.

**Order.** Restore the **trust anchor first** — identity. DC01 (the domain controller, criticality
`critical`) must be clean and krbtgt reset before the servers that authenticate against it come back.
Then by business criticality from the inventory:

```bash
column -s, -t ../lab/data/asset_inventory.csv
```

dc01 (critical) → fs01 (high, holds the PII/manifests) → ws-ops07 (medium). FS01's data is restored
from a backup first verified clean and offline; WS-OPS07 is reimaged (no backup, disposable).

**Reconnect gate.** A host may rejoin the network only once **persistence is removed and credentials
are reset** (verified, with monitoring in place). "As soon as encryption stops" reconnects a host
that still has the attacker's scheduled task and still-valid golden tickets — straight back to
re-infection.

```json
"recovery": { "order": ["dc01","fs01","ws-ops07"],
              "reconnect_gate": "persistence_removed_and_credentials_reset" }
```

**Dead end:** ordering by "which is encrypting worst" (fs01 first). Urgency drove *containment*;
*recovery* order is driven by trust dependency and criticality. Bring FS01 back before AD is clean
and it just re-authenticates against a compromised trust anchor.

---

## Exercise 6 — Close out the incident (capstone)

Requires Exercises 1-5 passing.

**Lifecycle map** (`/actions` → NIST four phases):

| Action | Phase | Why |
|--------|-------|-----|
| act-1 tabletop + jump-kit refresh | preparation | before any alert |
| act-2 triage the EDR alert, confirm TP | detection_and_analysis | |
| act-3 reconstruct scope / patient zero | detection_and_analysis | |
| act-4 network-isolate WS-OPS07 & FS01 | containment_eradication_recovery | containment |
| act-5 remove task/account/PSEXESVC, reset krbtgt | containment_eradication_recovery | eradication |
| act-6 reimage + restore from validated backup | containment_eradication_recovery | recovery |
| act-7 lessons-learned, file MFA/backup tickets | post_incident_activity | |
| act-8 deploy new LSASS SIEM detection | post_incident_activity | feeds back into prep |

Note act-4/5/6 all map to the single NIST **containment_eradication_recovery** phase even though they
are containment, eradication and recovery respectively — exactly the NIST-vs-PICERL point from
Module 02.

**Dwell time** = earliest attacker indicator → detection = VPN login **01:12** → EDR page **02:33**
= **81 minutes** (the grader accepts 80-82 for rounding). Measuring from the 02:33 alert instead
would report ~0 and hide the real exposure — dwell time is from the *earliest indicator*, not the
alert.

**Top two improvements** = **vpn_mfa** (closes the T1078 initial-access door) and **offline_backups**
(removes the recovery blocker) — the two preparation gaps from Exercise 1. The new LSASS detection
(act-8) is valuable feedback but it would have *shortened* dwell time, not prevented the incident;
the two gaps that *mattered most* are MFA and backups.

```json
"post_incident": {
  "lifecycle": { "act-1":"preparation","act-2":"detection_and_analysis","act-3":"detection_and_analysis",
                 "act-4":"containment_eradication_recovery","act-5":"containment_eradication_recovery",
                 "act-6":"containment_eradication_recovery","act-7":"post_incident_activity","act-8":"post_incident_activity" },
  "dwell_time_minutes": 81,
  "top_two_improvements": ["offline_backups","vpn_mfa"]
}
```

**Model close-out note:** *At 02:33 UTC on 2026-12-05, EDR detected ransomware encrypting FS01. In
Detection & Analysis we established initial access via stolen VPN credentials (T1078, no MFA) at
01:12 on WS-OPS07 (patient zero), with lateral movement to FS01 and DC01 — dwell time 81 minutes.
We contained by network-isolating the three compromised hosts (leaving them powered on to preserve
memory) and monitoring WS-HR03. Eradication removed the UpdateSync task, the svc_backup2 account and
PSEXESVC, and reset krbtgt twice because a domain admin and DC were compromised. We recovered
trust-anchor-first — DC01, then FS01 from a validated offline backup, then WS-OPS07 reimaged —
reconnecting each host only after persistence removal and credential reset were verified. Post-
incident, we are funding VPN MFA and offline/immutable backups and have deployed a high-severity
LSASS-dump detection to cut future dwell time.*

---

## Self-check quiz

1. Why is "we have backups" not the same as Preparation for recovery?
2. In this incident, the detection source (EDR, 02:33) differs from time-zero (VPN login, 01:12).
   Which one do you measure dwell time from, and why?
3. What is the initial-access technique here, and which single Preparation control would have blocked
   it?
4. Why is `power_off` the wrong first containment action for an actively-encrypting host, and what
   do you do instead?
5. Why does WS-HR03 get `monitor` rather than `isolate` or `rebuild`?
6. The attacker used the legitimate `svc_sql` domain-admin account. Why do you *reset* it rather than
   *delete* it during eradication?
7. Why must krbtgt be reset *twice* after a domain-controller compromise?
8. Why is DC01 recovered before FS01, even though FS01 is where the ransomware and the PII exfil
   happened?
9. State the reconnect gate and explain why "as soon as encryption stops" fails it.
10. Actions act-4, act-5 and act-6 all map to the same NIST phase but are three different jobs. Name
    the NIST phase and the three jobs.

### Answers

1. A backup that is online, domain-joined and never test-restored is reachable by an attacker with
   domain admin (who can encrypt or delete it) and unproven when you need it. Preparation means
   **offline/immutable** backups with a **tested restore** — otherwise recovery is a hope, not a plan.
2. From **time-zero (01:12)**. Dwell time measures attacker exposure — earliest indicator to
   detection = 81 minutes. Measuring from the alert would report ~0 and hide the gap the metric
   exists to expose.
3. **T1078 Valid Accounts** (stolen credentials over the VPN). **MFA on the VPN** (`p5`) would have
   blocked it.
4. Powering off discards volatile evidence in RAM (encryption keys, injected code, live connections)
   and can corrupt a disk mid-encryption. Instead **network-isolate** the host (EDR/upstream block)
   and leave it powered on; capture memory before any shutdown (order of volatility).
5. WS-HR03 is **not confirmed compromised** — its only log entry is a mistyped password then a
   normal login. Isolating or rebuilding an uncompromised host is wasted disruption; monitor it under
   heightened logging and escalate only if evidence appears.
6. `svc_sql` is legitimate infrastructure that real services depend on — deleting it causes your own
   outage. The attacker captured its credentials, so you **reset** them (and reset krbtgt); you
   remove only attacker-*introduced* footholds.
7. One reset leaves the previous krbtgt password hash valid for existing tickets; two resets, spaced
   past the maximum ticket lifetime, invalidate any forged **golden tickets** the attacker could mint
   from the dumped hash.
8. DC01 is the **trust anchor** — identity/authentication the whole domain relies on. Bring FS01 back
   before AD is clean and krbtgt reset, and FS01 just re-authenticates against a compromised trust
   anchor. Restore identity first, then by criticality.
9. The gate is **persistence removed and credentials reset**, verified and monitored. "As soon as
   encryption stops" reconnects a host that still has the UpdateSync task and still-valid golden
   tickets — immediate re-infection. Eradicate before you recover.
10. The NIST phase is **Containment, Eradication & Recovery**. The three jobs: act-4 = containment
    (network-isolate), act-5 = eradication (remove persistence, reset krbtgt), act-6 = recovery
    (reimage/restore from validated backup).
