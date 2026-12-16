# Answers: SOC Management Processes

Course: SEC-100 (Cybersecurity Essentials) · Module 24 · Level 100 (OSCC-SEC)

Worked solutions to the lab. Try every exercise and run `check.py` before reading here. For every item
the **reasoning** matters more than the token — the goal is that you can explain *why* an alert outranks
another and *why* it is a true or false positive, not memorise the answer key.

## Exercise 1 — Prioritise the queue (Part A)

Compute `priority score = severity_weight × asset_criticality_weight` for each alert, then sort
descending; break ties by higher raw severity, then earliest timestamp.

| Alert | Severity (wt) | Asset / tier (wt) | Score | Time |
|-------|---------------|-------------------|-------|------|
| A01 | critical (4) | DC01 / Tier0 (4) | **16** | 02:07 |
| A04 | critical (4) | WEB-PROD-02 / Tier1 (3) | **12** | 02:29 |
| A02 | high (3) | SSO-IDP / Tier1 (3) | **9** | 02:14 |
| A07 | high (3) | FILE-SRV01 / Tier1 (3) | **9** | 02:41 |
| A03 | high (3) | FIN-WS07 / Tier2 (2) | **6** | 01:12 |
| A08 | medium (2) | SCCM-MGMT / Tier1 (3) | **6** | 03:21 |
| A05 | medium (2) | DEV-WS14 / Tier3 (1) | **2** | 03:48 |
| A06 | low (1) | CORP-SUBNET / Tier2 (2) | **2** | 04:05 |

**Correct order:** `A01, A04, A02, A07, A03, A08, A05, A06`.

The two tie-breaks are the teaching points:

- **A02 vs A07** both score 9 and are both `high`, so the tie falls to **earliest timestamp**: A02
  (02:14) before A07 (02:41). The older alert has been bleeding longer.
- **A03 vs A08** both score 6, so the first tie-break — **higher raw severity** — applies: A03 (`high`)
  outranks A08 (`medium`). Note this beats intuition: A08 is on a higher-tier asset, but a *blocked/benign*
  medium does not outrank a *high* even on a lesser asset. (A08 turns out to be an FP anyway — see below.)
- **A05 vs A06** both score 2; A05 is `medium`, A06 is `low`, so A05 ranks above A06.

**Why this ordering is defensible:** credential dumping on a **domain controller** (A01) is the worst
thing in the queue — compromise there is game over, so it goes first even though two alerts came in
earlier. A live **C2 beacon out of a production server** (A04) is next. Identity compromise (A02) and a
service-account breach on the file server (A07) follow. The phishing click (A03) matters but the
affected host is only Tier 2. The bottom four are low-impact or benign.

## Exercise 2 — True positive vs false positive (Part B)

| Alert | Call | Justification (the deciding evidence) |
|-------|------|----------------------------------------|
| A01 | **tp** | LSASS access by a non-system process spawned by PowerShell, on a DC, with no change ticket — textbook credential dumping (T1003.001). Nothing benign explains it. |
| A02 | **tp** | Two independent signals corroborate: impossible travel **and** MFA-fatigue prompts ending in an approval. Either alone is a maybe; together it is an account takeover. |
| A03 | **tp** | A user actually clicked a link to a newly registered, intel-flagged lookalike login page. Real credential-phishing interaction, not a blocked/benign event. |
| A04 | **tp** | Regular jittered beaconing to a **known C2 IP** that is *leaving* (not blocked) from a production server. Classic C2 (T1071). |
| A05 | **fp** | EICAR is a deliberately harmless AV **test** string, and this is during the announced AV smoke-test exercise on an isolated dev VM. The detection proves the AV works; there is no threat. |
| A06 | **fp** | The "port scan" is the **authorised internal vulnerability scanner** (registered IP `10.20.0.9`) running its **scheduled** weekly window. Known-good, change-calendar-backed activity. |
| A07 | **tp** | 240 failures then success for a service account, sourced from a **workstation it never uses** (FIN-WS07, not the backup appliance), no change ticket — brute force / credential reuse, not routine. |
| A08 | **fp** | Encoded PowerShell, but the parent is the systems-management agent, it decodes to a routine inventory script, the host is **baselined** to do this, and it is signed by the expected publisher. Benign management tooling. |

**Correct classification:** TP = A01, A02, A03, A04, A07. FP = A05, A06, A08.

Watch the two traps:

- **A05 and A08 look scary but are benign** because context explains them (announced test; documented
  baseline + signature). Triage is cross-referencing against baselines, not pattern-matching on scary
  keywords ("EICAR", "encoded PowerShell").
- **A04 is a blocked-looking category that is actually NOT blocked** — the detail says traffic is
  *leaving*. A genuinely blocked attack would still be a **true positive** (the detection was correct),
  just lower urgency; A04 is both true *and* active.

## Exercise 3 — Investigation note & escalation decision (Part C)

The highest-priority true positive is **A01** (score 16, and a TP). Here is a model note that would
pass. Yours does not have to match the wording — it has to fill every section and make a justified
escalate/declare decision.

---

**Case ID:** INC-2026-0314-01  ·  **Alert:** A01 / EDR / 02:07  ·  **Analyst:** Tier 1 (you)
**Asset:** DC01  ·  **Tier:** Tier0  ·  **User:** svc_admin

**1. What fired, and when.** At 02:07 the EDR raised a critical alert: a non-system process opened a
handle to LSASS memory on DC01 — behaviour consistent with OS credential dumping (ATT&CK T1003.001).

**2. What I found.** The accessing process was spawned by a PowerShell instance started ~4 minutes
earlier; there is **no change ticket** on DC01. Pivoting the queue, this does not stand alone: A02
(02:14) shows an impossible-travel + MFA-fatigue takeover of finance manager `jdoe`, A03 (01:12) shows
`jdoe` clicked a phishing link on FIN-WS07, and A07 (02:41) shows svc_backup brute-forced/used from
FIN-WS07 against FILE-SRV01. The picture is phishing → account takeover → lateral movement → credential
dumping on a domain controller. Indicators: the C2 IP from A04, the phishing URL from A03, affected
accounts `jdoe` / `svc_backup` / `svc_admin`.

**3. Assessment.** True positive, **high confidence**. Severity **critical**; asset Tier0; priority
score 16. Scope: at least FIN-WS07, SSO identity, FILE-SRV01 and **DC01** — potential domain-wide
credential compromise.

**4. Decision — and why.** **Declare incident and escalate immediately.** Credential dumping on a DC,
corroborated by an active intrusion chain across four other alerts, is the most severe outcome in the
queue; waiting or merely monitoring risks full domain compromise.

**5. Next action & owner.** Isolate DC01 and the suspected pivot host FIN-WS07 via EDR; disable
`jdoe`, `svc_backup` and `svc_admin`; hand to IR/Tier 2 for forensic scoping and domain-credential
reset. Owner: IR on-call + SOC manager (paged).

**6. Communication & hand-off.** Page the SOC manager now; brief IR; flag to leadership/legal given
potential domain compromise and finance-user involvement. Hand-over note: "Active intrusion
INC-2026-0314-01 — DC01 credential dumping, chain A03→A02→A07→A01(+A04 C2); DC01/FIN-WS07 isolated,
three accounts disabled; IR engaged."

---

**Grading your note (self-check):**
- All six sections completed? 
- Did you pick the correct highest-priority TP (A01)?
- Did you *connect* A01 to the wider chain (A02/A03/A07/A04) rather than treat it in isolation?
- Is the decision **declare incident / escalate** (not "monitor" or "close"), and justified by the
  evidence and the asset tier?

If you escalated a *different* alert, re-check Exercise 1: A01 is both the top priority **and** a true
positive, so it is the one to write up.

## Exercise 4 — SOC metrics (Part D)

From `timeline.md`: compromise 01:12, alert fired/detection 02:07, acknowledged 02:19, contained 03:10,
resolved 05:30.

| Metric | Calculation | Answer |
|--------|-------------|--------|
| `mttd` (detect − compromise) | 02:07 − 01:12 | **55** min |
| `ack` (ack − alert fired) | 02:19 − 02:07 | **12** min |
| `mttr` (contain − detect) | 03:10 − 02:07 | **63** min |
| `dwell` (contain − compromise) | 03:10 − 01:12 | **118** min |

False-positive rate from the queue: 3 FPs (A05, A06, A08) out of 8 alerts = 3 ÷ 8 × 100 =
**37.5%** (`fprate = 37.5`).

**Reading the numbers:** the attacker ran unseen for 55 minutes (MTTD) and was present for nearly two
hours before containment (dwell). The 12-minute triage lag (ack) and 63-minute response (MTTR) are the
levers the SOC controls directly; MTTD depends on detection coverage — that A03's phishing click did not
page anyone until credential dumping on the DC is exactly the kind of gap a post-incident review would
turn into a new detection. A 37.5% false-positive rate is high and is itself a finding (see Exercise 5).

## Exercise 5 — Reduce the noise (Part E)

The two FPs caused by **predictable, known-good** activity are **A05** (EICAR during the announced test
exercise) and **A06** (the authorised scanner's scheduled window). A08 is also an FP, but encoded
PowerShell is genuinely worth a lower-noise detection rather than full suppression, so it is a weaker
answer here.

| FP | Tuning to request | Risk the tuning introduces |
|----|-------------------|----------------------------|
| A05 | Suppress/auto-close EICAR detections **for the duration of the announced test window** (and on isolated dev VMs). | An attacker could deliberately use the EICAR string, or operate during the window, to hide a probe — so scope the suppression tightly in time and to test assets, don't blanket-disable the signature. |
| A06 | Allowlist the scanner's registered IP (`10.20.0.9`) **for its scheduled scan window** / correlate with the change calendar so scheduled scans don't page a human. | If the scanner host is compromised, or an attacker spoofs that source IP in-window, their recon hides behind the allowlist — so alert on scans *outside* the window and watch the scanner host itself. |

**Grading:** a pass names A05 and A06, proposes tuning that is **scoped** (time-boxed / asset-scoped /
change-correlated — not a blanket disable), and honestly states the blind spot. The meta-point: tuning
lowers the false-positive rate (here from 37.5% toward the ~25% you'd get after removing two) and
protects analyst attention — but every allowlist is a place an attacker can hide, so tune narrowly and
compensate with a complementary detection.

## Self-check quiz

Answers below the line.

1. Put these three roles in the order an alert normally travels through them, and say what each does:
   detection engineer, Tier 1 analyst, Tier 2 analyst.
2. Name the six stages of the alert lifecycle in order.
3. Define MTTD, MTTR and dwell time, and say which one best captures "how long the attacker was in."
4. Two alerts have the same priority score. Our rubric breaks the tie first by ____ and then by ____.
5. Why is a **blocked** attack still recorded as a *true positive*?
6. What is alert fatigue, and what is the single most effective way to reduce it?
7. Give one example each of SOC work you should automate with SOAR and one you should keep a human in
   the loop for.
8. What belongs in a shift hand-over, and why must it be written in the case system rather than spoken?
9. Why is prioritising by severity alone a mistake? What second dimension does the rubric add?
10. A manager rewards analysts only on "alerts closed per hour." What behaviour does that metric drive,
    and how do you fix it?

---

### Quiz answers

1. **Tier 1 → Tier 2 → (detection engineer feeds back).** Tier 1 triages the queue fast (TP/FP,
   priority, escalate?); Tier 2 investigates escalations in depth and scopes incidents; the detection
   engineer *builds and tunes the rules* both tiers consume and fixes the ones that generate false
   positives. Alerts flow up the tiers; tuning feedback flows back to detection engineering.
2. **Ingest → triage → investigate → escalate → respond → close.**
3. **MTTD** = malicious activity start → detection. **MTTR** = detection → containment (sometimes →
   resolution; say which). **Dwell time** = compromise → eradication/containment. **Dwell time** best
   captures how long the attacker was present.
4. First by **higher raw severity**, then by **earliest timestamp** (oldest alert first).
5. Because the **detection was correct** — it identified real malicious activity. Blocking changed the
   *outcome*, not the *truth* of the detection. It's a TP at low urgency.
6. Alert fatigue is analysts becoming desensitised by high volumes of mostly-false alerts and missing
   real ones. The most effective fix is **tuning to lower the false-positive rate** (feed FP calls to
   detection engineering), not asking people to try harder.
7. **Automate:** enrichment (IP/hash/domain lookups), opening cases, closing known-benign noise.
   **Human in the loop:** irreversible, high-impact decisions on uncertain signals (e.g. isolating a
   production DC on one medium-confidence alert).
8. Open/active incidents and their state, "watch-this" patterns, maintenance/change windows that will
   generate benign-scary alerts, and SLA clocks about to breach. It must be **written in the case
   system** so nothing depends on memory and the next shift (and later audits/metrics) can rely on it.
9. A "critical" on a throwaway dev box can wait while a "high" on a domain controller cannot; severity
   ignores *what the activity is happening to*. The rubric adds **asset criticality**.
10. It drives analysts to **close fast rather than correctly** (bulk-closing, missed TPs). Fix it by
    pairing the speed metric with **quality metrics** (accuracy / missed detections) so neither is gamed.
