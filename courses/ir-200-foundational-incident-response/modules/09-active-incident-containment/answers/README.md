# Answers: Active Incident Containment

Course: IR-200, Module 09 · Level 200 (OSIR)

Worked solution for the Northwind Trading Co. containment lab (case **IR-2026-0462**). The complete,
grader-passing plan is in [`solution_submission.json`](solution_submission.json) — copy it to
`lab/containment_plan.json` to see all six flags. Below is the reasoning for each exercise,
including the dead ends worth knowing about.

> Spoilers. Work the lab to all six flags first.

## How to run the reference solution

```bash
cd ../lab
docker compose up --build -d
cp ../answers/solution_submission.json containment_plan.json
curl -s http://localhost:8690/grade -H 'Content-Type: application/json' \
  --data-binary @containment_plan.json | jq '.score, .checks[].flag'
# -> 6 and the six FLAG{...} values
```

## The incident, reconstructed from the telemetry

Reading the artifacts together gives one coherent story:

- **Initial access:** `j.tan` opened a malicious macro doc on **WKSTN-14** (EDR-88211); WINWORD
  spawned PowerShell which dropped and ran `svchosts.dll`
  (sha256 `03336a52…66aa9`).
- **C2:** WKSTN-14 beacons to **`203.0.113.45:443`** after resolving **`telemetry-sync-cdn.net`**
  (EDR-88214; netflow + DNS logs confirm).
- **Credential theft:** the implant read LSASS on WKSTN-14 (EDR-88220), exposing the cached
  credentials of **`j.tan`** *and* **`svc_backup`** (the backup service account runs a task there).
- **Lateral movement:** `svc_backup` makes a network logon from WKSTN-14 to **SRV-FILE-02**
  (auth 4624 type 3; netflow SMB 445) and remote-executes the same `svchosts.dll` (EDR-88237).
- **Persistence / escalation:** on SRV-FILE-02 the adversary creates a **rogue local admin
  `helpdesk_adm`** (auth 4720 + 4732) and logs in via it from the C2 IP (auth 4624 type 10).
- **Collection + exfil:** `C:\Windows\Temp\bk.7z` (~2.3 GB from the Finance share) is being uploaded
  to the C2 (EDR-88241; netflow `large_upload_egress`, still in progress).
- **Attempted DC pivot (FAILED):** `svc_backup` tries a network logon to **SRV-DC-01** and is
  **denied** by a GPO (auth 4625, 0xC000006E). No successful adversary activity on the DC.
- **Noise / false positive:** **WKSTN-09** ran an *approved* inventory PowerShell script
  (EDR-88199, dispositioned false positive); **`a.patel`** did *approved* maintenance RDP under
  change CHG-2208.

## Exercise 1 — Scope the compromise → `FLAG{scope_confirmed}`

**Compromised hosts:** `WKSTN-14`, `SRV-FILE-02`.
**Compromised accounts:** `j.tan`, `svc_backup`, `helpdesk_adm`.

Reasoning:

- **WKSTN-14** — patient zero: implant, C2, LSASS dump. Compromised.
- **SRV-FILE-02** — lateral-movement target running the implant, rogue admin, active exfil.
  Compromised.
- **`j.tan`** — interactive user on patient zero; cached creds dumped from LSASS. Compromised.
- **`svc_backup`** — cached creds dumped from WKSTN-14 *and* actively used for lateral movement.
  Compromised.
- **`helpdesk_adm`** — attacker-*created* account (MITRE T1136.001). Compromised by definition.

Dead ends (the grader rejects each):

- **SRV-DC-01** — only a *failed* logon. A blocked attempt is evidence of intent and a reason to
  reset `svc_backup` fast, but it is **not** a compromise. Including it fails the check (and in real
  life would needlessly disrupt a critical DC).
- **WKSTN-09** / **`r.okoro`** — reviewed false positive (approved script). Not compromised.
- **`a.patel`** — approved maintenance under a change ticket. Disabling the on-call admin mid-
  incident is a classic over-reaction.
- Your own infrastructure (DNS-RESOLVER, EDR-SIEM, JUMP-01, SRV-PATCH-01) — not adversary assets.

## Exercise 2 — IOC block list → `FLAG{iocs_ready_to_block}`

```json
[ {"type":"ip","value":"203.0.113.45"},
  {"type":"domain","value":"telemetry-sync-cdn.net"},
  {"type":"sha256","value":"03336a52ed1007b28e4fd8823cc03b66e4f61643c8235d734aa06aca95066aa9"} ]
```

The C2 IP (netflow `c2_beacon`/`large_upload_egress`), the C2 domain (DNS log,
`suspicious_newly_registered`), and the implant hash (host triage / EDR-88211) are the adversary-
owned indicators. Blocking all three contains hosts you have *not* found yet, not just the two you
isolated.

Dead ends: do **not** add `10.10.10.10` (internal resolver), `10.10.50.20` (EDR/SIEM management),
the victim-host internal IPs (`10.10.14.14`, `10.10.20.12`, `10.10.20.10`), `52.112.10.20` /
`outlook.office365.com` / `windowsupdate.microsoft.com` (known-good), or `srv-file-02.northwind.local`.
Blocking your own resolvers or management plane during a response is how teams lock *themselves* out.

## Exercise 3 — Select containment actions → `FLAG{containment_actions_selected}`

Required actions (set), with host-scoped targets:

| Action | Targets |
|---|---|
| `ISOLATE_HOST` | WKSTN-14, SRV-FILE-02 |
| `CAPTURE_MEMORY` | WKSTN-14, SRV-FILE-02 |
| `BLOCK_C2_FW` | — |
| `SINKHOLE_C2_DNS` | — |
| `DISABLE_ACCOUNTS` | j.tan, svc_backup, helpdesk_adm |
| `IMAGE_DISK` | WKSTN-14, SRV-FILE-02 |
| `PRESERVE_LOGS` | — |
| `RESET_CREDENTIALS` | j.tan, svc_backup, helpdesk_adm |
| `ENHANCE_MONITORING` | — |

**Trap actions — none of these belong in containment:**

- `POWER_OFF_HOSTS` — destroys RAM evidence; triggerable destructive routines.
- `REIMAGE_HOSTS` — Recovery (Module 10); destroys all evidence.
- `DELETE_MALWARE`, `REMOVE_PERSISTENCE` — eradication; destroys evidence *and* tips off the live
  adversary.
- `BLOCK_ALL_EGRESS` — needless site-wide outage; fails the service-availability criterion when one
  C2 indicator is known.
- `ISOLATE_ALL_HOSTS` — over-broad; you have exactly two compromised hosts.

Scope trap: isolating `SRV-DC-01` (only a failed logon) or `WKSTN-09` (false positive) fails the
check — `ISOLATE_HOST` must target *exactly* WKSTN-14 and SRV-FILE-02.

## Exercise 4 — Preserve evidence while containing → `FLAG{volatile_evidence_preserved}`

The legal hold means no action may destroy evidence before capture. The plan satisfies it by:

- `CAPTURE_MEMORY` and `IMAGE_DISK` on **both** compromised hosts, with memory **before** disk
  (order of volatility, RFC 3227 / NIST SP 800-86).
- `PRESERVE_LOGS` to retain perimeter/DNS/DC/EDR logs before rotation ages them out.
- `decisions.power_off = false` and `decisions.isolation_method = "network_isolation"`.

The key insight: **EDR network-isolation contains the host while leaving it powered**, so you cut the
adversary's live access *and* keep RAM intact for capture. Power-off would contain too, but at the
cost of the most valuable volatile evidence — which is exactly the trade-off the escalation ticket's
legal-hold constraint forbids.

## Exercise 5 — Sequence the plan → `FLAG{containment_sequenced}`

Reference order (the `step` numbers in `solution_submission.json`):

```
1 ISOLATE_HOST       stop active C2/exfil at the least-destructive layer; host stays live
2 CAPTURE_MEMORY     RAM is intact because we isolated (not powered off) -> capture it now
3 BLOCK_C2_FW        contain any foothold we have not found yet (scoped to the C2 IP)
4 SINKHOLE_C2_DNS    contain + reveal missed hosts via sinkhole hits
5 DISABLE_ACCOUNTS   cut the stolen/created identities immediately (short-term)
6 IMAGE_DISK         after RAM, per order of volatility
7 PRESERVE_LOGS      lock down the surrounding log evidence
8 RESET_CREDENTIALS  durable identity containment: rotate creds + revoke tickets/sessions
9 ENHANCE_MONITORING hold the line into Recovery
```

The grader enforces the load-bearing relationships, not this exact permutation:

- **First action must be `ISOLATE_HOST`** — stop the bleeding at the least-destructive layer before
  anything else.
- `ISOLATE_HOST` **before** `CAPTURE_MEMORY` — isolation halts exfil in seconds and, crucially,
  leaves the host live so memory capture a moment later is still complete. (This is why isolation,
  not power-off, is the right first move.)
- `CAPTURE_MEMORY` **before** `IMAGE_DISK` — order of volatility.
- `DISABLE_ACCOUNTS` **before** `RESET_CREDENTIALS` — disable is the immediate short-term cut; the
  full reset + ticket revocation is the durable long-term follow-up.

Dead end: putting `BLOCK_C2_FW` first and isolation later leaves the compromised hosts beaconing on
the internal network and able to keep moving laterally while you fiddle with the perimeter.

## Exercise 6 — Strategy and trade-offs → `FLAG{containment_plan_approved}`

Classification (containment actions only — evidence actions are not classified):

```json
"short_term": ["ISOLATE_HOST","BLOCK_C2_FW","SINKHOLE_C2_DNS","DISABLE_ACCOUNTS"],
"long_term":  ["RESET_CREDENTIALS","ENHANCE_MONITORING"]
```

- **Short-term** = fast, stop active harm now, often temporary: isolate, perimeter block, DNS
  sinkhole, disable accounts.
- **Long-term** = durable measures that hold the line while Recovery rebuilds: full credential reset
  (+ ticket revocation), enhanced monitoring.

Decisions record:

```json
"decisions": {
  "power_off": false,
  "isolation_method": "network_isolation",
  "perimeter_block_scope": "c2_only",
  "eradication_deferred": true,
  "justification": "...key trade-offs..."
}
```

- `perimeter_block_scope = "c2_only"` — blocking only the C2 indicator contains the threat without a
  site-wide outage on a business-critical estate (the availability criterion).
- `eradication_deferred = true` — reimaging, deleting the malware, and removing persistence are
  Recovery-phase actions. Doing them now would destroy evidence under legal hold *and* tip off a
  live adversary who could retaliate destructively (e.g. ransomware). We contain quietly, capture
  evidence, confirm scope, then evict everywhere at once in Module 10.

A full-credit `justification` names the conflicts explicitly: **speed vs evidence** (resolved by
network-isolation + order-of-volatility capture), **containment vs availability** (resolved by
scoping the block to the C2 indicator), and **thoroughness vs tipping off** (resolved by deferring
eradication). See the string in `solution_submission.json`.

## Self-check quiz

1. **What is the difference between containment and eradication, and why does it matter in this
   phase?**
   Containment *limits* the incident (isolate host, cut C2); eradication *removes* the threat
   (delete malware, remove persistence, rebuild). It matters because eradication actions are
   destructive to evidence and visible to a live adversary — doing them during containment loses
   evidence and can provoke a destructive response.

2. **Why isolate a live host with EDR network-containment instead of powering it off?**
   Both cut the adversary's network access, but power-off destroys volatile evidence (RAM, running
   processes, network state, in-memory keys/malware) and can trigger shutdown-time destructive
   routines. Network-isolation keeps the host powered and under management, so you contain *and*
   preserve RAM for capture.

3. **Name three of NIST SP 800-61r2's criteria for choosing a containment strategy.**
   Any three of: potential damage/theft of resources; need for evidence preservation; service
   availability; time and resources to implement; effectiveness; duration of the solution.

4. **Give one short-term and one long-term containment action from this incident and say why each
   is so classified.**
   Short-term, e.g. `ISOLATE_HOST` — fast, stops active harm now, reversible. Long-term, e.g.
   `RESET_CREDENTIALS` (+ ticket/session revocation) — a durable, deliberate change that holds the
   line while Recovery proceeds.

5. **Why must the IOC block list exclude `10.10.10.10` and `52.112.10.20`?**
   `10.10.10.10` is the internal DNS resolver (own infrastructure) and `52.112.10.20` is a known-
   good M365/update destination. Blocking either causes self-inflicted outages; an IOC list is
   adversary-owned indicators only.

6. **A password reset alone did not evict the adversary from the domain. What was missed?**
   Revoking active sessions and Kerberos tickets (TGTs). A valid, already-issued ticket keeps working
   until it expires, so you must reset the credential *and* revoke live access (up to a KRBTGT reset
   for a fully compromised domain).

7. **Why is `svc_backup` in scope but `SRV-DC-01` is not?**
   `svc_backup`'s cached credentials were dumped from WKSTN-14 and then used for successful lateral
   movement. `SRV-DC-01` shows only a *failed* `svc_backup` logon (denied by GPO) — intent, but not a
   compromise.

8. **Which actions in the catalogue would "tip off" a live adversary, and what should you do with
   them?**
   `DELETE_MALWARE`, `REMOVE_PERSISTENCE`, `REIMAGE_HOSTS` (and visible broad blocks). These are
   eradication/Recovery actions; defer them until evidence is captured and scope confirmed, then
   evict everywhere at once in a coordinated eradication (Module 10).

9. **Why capture memory before imaging the disk?**
   Order of volatility (RFC 3227 / NIST SP 800-86): RAM is far more perishable than disk, so collect
   the more-volatile source first — never let a later step destroy evidence you could have captured
   earlier.

10. **Why block the C2 indicators at the perimeter and sinkhole the domain even though you already
    isolated the two known hosts?**
    To contain footholds you have not found yet: a scoped firewall deny and a DNS sinkhole catch any
    other compromised host that tries to beacon out, and sinkhole hits reveal those missed hosts —
    containment *and* a free detection.
