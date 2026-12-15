# Answers: Incident Response Overview

Course: IR-200, Module 01 · Level 200 (OSIR)

Worked solutions to the lab. Triage each observation yourself before reading — the point of the
module is building the judgement, not matching an answer key. Commands assume the lab is up
(`docker compose up --build -d` in `lab/`) on `http://localhost:8610`, and that you run them from
the `lab/` directory so the `data/` paths resolve.

A complete, passing submission is provided at
[`solution_submission.json`](solution_submission.json). Validate it with:

```bash
curl -s http://localhost:8610/grade \
  -H 'Content-Type: application/json' \
  --data-binary @answers/solution_submission.json | jq .
# -> score 6, all six flags
```

The grader is deterministic and case-insensitive (it folds spaces to underscores), so a correct
submission always produces exactly the six flags below.

---

## Exercise 1 — Separate events from incidents

The two triage questions for each observation: *is a security policy being violated, and is CIA at
risk now or imminently?*

| Obs | Verdict | Why |
|-----|---------|-----|
| obs-01 | **incident** | ~220 SSH failures for one account from one external IP in under a minute = brute force in progress; availability/confidentiality at risk. |
| obs-02 | **incident** | `Accepted password` from that same hostile IP straight after the failures = unauthorised access; the brute force succeeded. |
| obs-03 | **incident** | Scanner + SQLi + web-shell upload + `?cmd=` execution = remote code execution on the web server. |
| obs-04 | **incident** | Phishing email: lookalike domain, SPF/DKIM/DMARC all fail, macro attachment = attempted (and, per obs-05, successful) email intrusion. |
| obs-05 | **incident** | Excel spawning hidden encoded PowerShell, a dropped DLL, and a Run-key = malware execution + persistence. |
| obs-06 | **incident** | Regular beacon to an external IP then a ~2.3 GB outbound transfer = C2 and data exfiltration. |
| obs-07 | event | `m.smith` mistypes once then logs in from an *internal* host — ordinary user behaviour. |
| obs-08 | event | Nightly Veeam backup to an *internal* repo — scheduled, expected. |
| obs-09 | event | `services.exe` → `MpCmdRun.exe -SignatureUpdate` under SYSTEM — routine AV update. |
| obs-10 | event | Internal user browsing `/index.php` and `/products.php` in business hours — normal traffic. |

Evidence pulls:

```bash
# obs-01 / obs-02 — the burst and the success from the same hostile IP
grep 203.0.113.45 data/auth.log | grep -c "Failed password"     # many
grep "Accepted password for svc_deploy from 203.0.113.45" data/auth.log

# obs-07 distractor — one failure then success, from an INTERNAL host
grep "m.smith" data/auth.log
```

The four benign observations are deliberate distractors. Recognising "adverse-looking but benign"
activity (a backup pushing a lot of bytes, an AV process launched by SYSTEM) is exactly the skill
that stops a SOC from drowning in false escalations.

Submit:

```bash
curl -s http://localhost:8610/grade -H 'Content-Type: application/json' \
  --data-binary @submission.json | jq '.checks[] | select(.check=="classification")'
# -> "pass": true, "flag": "FLAG{events_vs_incidents}"
```

**Flag: `FLAG{events_vs_incidents}`**

## Exercise 2 — Classify each incident by attack vector

The key discipline: the vector is the *initial access method of the incident*, recorded once — not
one vector per kill-chain step.

| Obs | Vector | Reasoning |
|-----|--------|-----------|
| obs-01 | **attrition** | Brute force = NIST "Attrition" (brute-force methods to compromise). |
| obs-02 | **attrition** | Same incident as obs-01; the success is the result of the brute force. |
| obs-03 | **web** | Attack delivered through the web application (SQLi, web shell). |
| obs-04 | **email** | The intrusion entered via an email message/attachment. |
| obs-05 | **email** | Malware execution is a *step* of the email-initiated incident, so it keeps the Email vector. |
| obs-06 | **email** | C2 + exfil are later steps of that same Email incident, not a new vector. |

```bash
# web vector evidence
grep -E "gobuster|UNION SELECT|cmd=" data/apache_access.log
# email vector evidence
grep -E "spf=|dkim=|dmarc=|Auto_Open|acc0unts" data/email_headers.txt
```

Common mistake: tagging obs-05 as "malware/other" and obs-06 as "exfiltration". Those describe the
kill chain (what the attacker *did*), not the vector (how they got *in*). All three WIN-FIN01
observations belong to one **Email** incident.

**Flag: `FLAG{vectors_mapped}`**

## Exercise 3 — Rate the impact

| Dimension | Rating | Justification |
|-----------|--------|---------------|
| `functional_impact` | **medium** | A finance workstation and the public web server are compromised — a critical service is degraded for a subset — but the business overall is still operating, so not `high`. |
| `information_impact` | **proprietary_breach** | ~2.3 GB of business data was exfiltrated to the C2 (firewall 11:30 line). It is unclassified proprietary/business data, so `proprietary_breach` rather than `privacy_breach` (we have no evidence it was PII) or `integrity_loss` (nothing shows data was altered). |
| `recoverability` | **supplemented** | Recovery needs reimaging WIN-FIN01, removing the web shell, and resetting `svc_deploy`/`j.doe` credentials — beyond routine effort, but doable with extra internal resources. Not `extended` (no outside help required) and not `not_recoverable`. |

```bash
# the exfil that drives the information impact
grep 198.51.100.77 data/firewall.log | sort -k7 -n | tail -2
```

If you rated `information_impact` as `privacy_breach`, that is a defensible *hypothesis* but the
evidence does not name PII, so the grader keys on `proprietary_breach`. In a real engagement you
would note the uncertainty and confirm what was in the 2.3 GB during forensics.

**Flag: `FLAG{impact_rated}`**

## Exercise 4 — Map responder actions to the lifecycle

| Action | Phase | Why |
|--------|-------|-----|
| act-1 | **preparation** | Asset inventory, Sysmon deployment and jump kit built *before* the incident. |
| act-2 | **detection_and_analysis** | Correlating the Sysmon alert with firewall beacons to *confirm* C2 is analysis. |
| act-3 | **containment_eradication_recovery** | Quarantine VLAN + perimeter block = containment. |
| act-4 | **containment_eradication_recovery** | Reimage, remove persistence, reset creds, restore from backup = eradication + recovery. |
| act-5 | **post_incident_activity** | Lessons-learned meeting, timeline report, new DMARC policy + detection rule. |
| act-6 | **detection_and_analysis** | Scoping other hosts for the attacker IP and reviewing shell history is still analysis (determining extent), not containment. |

The two that trip people up: NIST groups containment, eradication and recovery into **one** phase
(act-3 and act-4 both land there), and *scoping* (act-6) is Detection & Analysis even though it
happens "later" — phases loop, they are not strictly sequential.

**Flag: `FLAG{lifecycle_mapped}`**

## Exercise 5 — Reconstruct the timeline and find time-zero

Sort each incident observation by its *earliest* evidence timestamp:

| Order | Obs | First-seen | Event |
|-------|-----|-----------|-------|
| 1 | obs-04 | 02:14 | Phishing email delivered (mail gateway `Received:`/`Date:`). |
| 2 | obs-05 | 08:47:12 | Excel spawns encoded PowerShell on WIN-FIN01. |
| 3 | obs-06 | 08:47:14 | First C2 beacon to 198.51.100.77 (firewall). |
| 4 | obs-01 | 09:05 | SSH brute force begins against web01. |
| 5 | obs-02 | 09:12 | Brute force succeeds (`Accepted password`). |
| 6 | obs-03 | 09:20 | Web scan/SQLi/web-shell on web01. |

```bash
# time-zero is NOT the loud 08:47 endpoint alert — it is the 02:14 email delivery
grep -E "Received:|Date:" data/email_headers.txt | head
# execution (08:47:12) precedes the network callback (08:47:14)
grep -E "powershell|NetworkConnect" data/sysmon_win-fin01.jsonl
grep 198.51.100.77 data/firewall.log | head -1
```

`earliest_indicator = obs-04`; `ordered = ["obs-04","obs-05","obs-06","obs-01","obs-02","obs-03"]`.

The teaching point: the first *alert* you see (the 08:47 Office→PowerShell detection) is not
time-zero. The email arrived six hours earlier. Ordering by first-seen evidence — and noting that
on-host execution (obs-05) precedes its network callback (obs-06) by two seconds — gives the true
narrative. The two campaigns (email → WIN-FIN01, and brute-force/web → web01) interleave in time.

**Flag: `FLAG{timeline_reconstructed}`**

## Exercise 6 — Declare the incident and prioritise (capstone)

With Exercises 1-5 passing, declare: `declaration.declare = true`,
`declaration.highest_priority_host = "WIN-FIN01"`.

Both web01 and WIN-FIN01 are compromised, but **WIN-FIN01 is the higher priority** because it has
*active, ongoing* data exfiltration — the information impact is still growing right now (the
11:30 transfer and resumed beaconing). web01's web shell is serious but, at the point of triage, is
not actively exfiltrating. Prioritisation is driven by trajectory ("what is getting worse?") as much
as by current impact, which is exactly why NIST separates the impact dimensions from a single
severity label.

Example triage summary (the note you would pin to the ticket):

> On 2026-11-03, Northwind Trading suffered two concurrent intrusions. A phishing email (lookalike
> domain, failed SPF/DKIM/DMARC) delivered to `j.doe` at 02:14 led to macro-borne PowerShell on
> `WIN-FIN01` at 08:47, establishing C2 to 198.51.100.77 and exfiltrating ~2.3 GB at 11:30
> (Email vector). Separately, an external host (203.0.113.45) brute-forced SSH on `web01` at 09:05
> (Attrition) and exploited the web app to drop a web shell at 09:20 (Web). Overall functional
> impact Medium, information impact Proprietary Breach, recoverability Supplemented. Incident
> declared; `WIN-FIN01` is top priority due to active, ongoing exfiltration. Hand off to
> containment (Module 09) and forensics (Module 07).

```bash
curl -s http://localhost:8610/grade -H 'Content-Type: application/json' \
  --data-binary @submission.json | jq '{score, flags: [.checks[] | select(.pass) | .flag]}'
# -> score 6 with all six flags
```

**Flag: `FLAG{incident_declared}`**

---

## Self-check quiz

1. In NIST terms, what is the difference between an *event*, an *adverse event*, and an *incident*?
2. Name the four phases of the NIST SP 800-61r2 lifecycle, in order.
3. Why is the brute force + successful login treated as one incident with the **Attrition** vector,
   rather than two separate incidents?
4. A phishing email leads to malware, C2, and exfiltration. How many NIST attack vectors is that,
   and what is it?
5. What are the three NIST impact dimensions, and which one captures "it took extra outside help to
   recover"?
6. Two hosts are compromised; one is actively exfiltrating and one is not. Which do you prioritise,
   and what principle decides it?
7. Distinguish a *precursor* from an *indicator* and give one example of each.
8. Why is the first alert you receive often **not** time-zero, and how do you find the true start?
9. Which of the ten lab observations are benign events, and what single characteristic do the SSH
   and web-browsing distractors share?
10. Where does *scoping* (searching other hosts for the attacker's IP) sit in the lifecycle, and why
    is it not "containment"?

### Answers

1. An **event** is any observable occurrence; an **adverse event** is an event with a negative
   consequence; an **incident** is a confirmed violation (or imminent threat of violation) of
   security policy that puts confidentiality, integrity, or availability at risk.
2. **Preparation → Detection & Analysis → Containment, Eradication & Recovery → Post-Incident
   Activity** (a loop that feeds back into Preparation).
3. The attack vector records the *initial access method of the incident*. The success is the direct
   result of the brute force, so both belong to one Attrition incident; the vector is recorded once.
4. **One** vector — **Email**. The malware, C2, and exfiltration are kill-chain steps of that single
   email-initiated incident, not additional vectors.
5. **Functional impact, information impact, and recoverability effort.** "Needed extra outside help"
   is `recoverability = extended`. (In the lab the rating was `supplemented` — extra *internal*
   resources.)
6. Prioritise the host with **active, ongoing exfiltration** (`WIN-FIN01`). The deciding principle
   is trajectory/growing impact — "what is getting worse right now?" — not just current severity.
7. A **precursor** signals an incident *may happen later* (e.g. a vuln scan of your perimeter, a new
   public exploit). An **indicator** signals one *is happening or happened* (e.g. an EDR malware
   alert, an impossible-travel login, an outbound traffic spike).
8. Alerts fire when a detection rule matches, not when the attack began; the real start is often a
   quiet earlier log line. You find time-zero by sorting all evidence by its earliest timestamp — in
   the lab, the 02:14 email delivery, hours before the 08:47 endpoint alert.
9. **obs-07, obs-08, obs-09, obs-10.** The distractors are all *routine, expected, internal*
   activity (internal source hosts, scheduled jobs) — adverse-looking at a glance but policy-
   compliant.
10. Scoping is **Detection & Analysis** — it determines the *extent* of the incident. Containment is
    taking action to *limit* the damage (isolating a host, blocking an IP); understanding how far
    the attacker reached is analysis, and phases loop rather than run strictly once.
