# Answers: Incident Response Communication Plans

Course: IR-200 · Module 04

Worked solutions for the Meridian Pay communication-plan lab (**MERIDIAN-IR-2026-0419**). The
complete key is in [`solution_submission.json`](solution_submission.json) — POST it to the grader
for 6/6. Below is the reasoning for each deliverable, with the dead ends worth knowing about.

```bash
# from the lab/ directory, with the grader running:
curl -s -X POST localhost:8640/grade -H 'content-type: application/json' \
     --data-binary @../answers/solution_submission.json | jq .
# -> score 6, every check pass:true with its flag
```

> Communication-plan work has fewer hard "right answers" than a packet trace, so the grader keys
> on the Level-200 decisions that *are* defensible from the brief: category, owner, severity SLAs,
> the regulatory clocks, the notify/approval decisions, and the good/bad judgement. Tune the exact
> deadlines and roles to your jurisdiction and org chart in real life — legal makes the final call.

---

## Exercise 1 — Stakeholder communication matrix (`FLAG{stakeholders_mapped}`)

Classify by *who the audience is*, assign the owner by *the nature of the relationship*.

| id | Stakeholder | Category | Owner | Why this owner |
|----|-------------|----------|-------|----------------|
| st-1 | Board of Directors | internal | `ciso` | Governance/security briefing to the board is the CISO's line |
| st-2 | All employees | internal | `comms_lead` | Internal workforce messaging is communications' job |
| st-3 | SOC / internal responders | internal | `incident_manager` | Operational coordination of the response team |
| st-4 | Customers | external | `comms_lead` | Customer-facing business message (with legal review) |
| st-5 | News media | external | `comms_lead` | The single external spokesperson |
| st-6 | EU DPA (regulator) | external | `legal_counsel` | Regulatory notification is a legal filing |
| st-7 | SEC (securities regulator) | external | `legal_counsel` | 8-K disclosure is a legal/compliance filing |
| st-8 | Card brands via acquirer | external | `legal_counsel` | Contractual PCI notification owned by legal |
| st-9 | Law enforcement (FBI) | external | `legal_counsel` | Law-enforcement engagement runs through legal |
| st-10 | Cyber insurer | external | `legal_counsel` | Contractual claim/privilege handled by legal |

**Reasoning.** Three audiences live inside the company (board, employees, responders) → internal;
everyone else → external. The owner falls out of the message type: *business* messages (staff,
customers, press) → `comms_lead`; *legal/contractual* messages (regulators, card brands, law
enforcement, insurer) → `legal_counsel`; the *governance* briefing → `ciso`; *operational*
coordination → `incident_manager`. Exactly one owner per line (the RACI discipline from Module 02).

**Dead ends.**
- Assigning customers or media to `legal_counsel`. Legal *reviews* those messages, but the
  *owner/voice* is communications.
- Assigning the regulator or card brands to `comms_lead`. These are legal filings and contractual
  notices, not PR.
- Assigning the board to `incident_manager`. The incident manager escalates *into* the governance
  process; the formal security briefing to the board is the CISO's.

---

## Exercise 2 — Internal escalation timeline (`FLAG{escalation_path_set}`)

```json
"escalation": {
  "severity": "sev-1",
  "notify_executives_within_minutes": 60,
  "notify_legal_within_minutes": 60,
  "board_notification_required": true
}
```

**Reasoning.** Match the incident to the rubric in `/escalation`: confirmed exfiltration of
regulated data (PII + cardholder data) **and** degradation of a core service (settlement), at a
**publicly traded, PCI-regulated** company. That is the textbook **SEV-1**. Read the SEV-1 row of
`notification_sla_minutes`: executives and legal within **60 minutes**, IR management team convened
within 60, board within **24 hours** → `board_notification_required = true`. These are *internal*
targets you set in Preparation; they are not the legal deadlines of Exercise 3.

**Dead ends.**
- Calling it SEV-2 because it is "contained"/isolated. Isolation does not downgrade a confirmed
  sensitive-data breach; the data loss and core-service impact set the severity.
- Reading the SEV-2/SEV-3 SLA rows (240/1440 minutes). Use the SEV-1 row.
- Setting `board_notification_required = false`. A material incident at a public company is a
  governance matter the board must hear.

---

## Exercise 3 — Regulatory notification clocks (`FLAG{notification_clocks_identified}`)

| Regime | Required | Deadline | Why |
|--------|----------|----------|-----|
| `gdpr` | true | `72h` | EU data subjects' personal data breached (Dublin entity) → Art. 33, 72h to the supervisory authority |
| `sec_8k` | true | `4_business_days` | US public company; material incident → Form 8-K Item 1.05 within 4 business days of the materiality determination |
| `pci_dss` | true | `immediately` | Cardholder data (PAN) compromised → notify acquirer/card brands immediately (contractual) |
| `state_breach` | true | `without_undue_delay` | US residents' PII across 38 states → state breach laws; notify without undue delay / within state maxima |
| `hipaa` | **false** | `not_applicable` | Meridian Pay holds **no PHI** and is not a covered entity/BA — HIPAA does not apply |

**Reasoning.** Test each regime against the footprint in `/brief`. The one that trips learners is
**HIPAA**: it is a plausible-looking distractor, but a payment company with no health data is not a
HIPAA covered entity, so it is `false` / `not_applicable`. The clocks start on *different events* —
GDPR on becoming aware, SEC on determining materiality — so legal tracks each separately.

**Dead ends.**
- Marking `hipaa` required because "it's a breach of personal data." HIPAA is PHI-specific.
- Putting `72h` on SEC. SEC is 4 *business* days, and it starts at the materiality determination,
  not at discovery.
- Treating PCI as a statutory hour count. It is a contractual "immediately," not a fixed law clock
  (this distinction matters again in the capstone).

---

## Exercise 4 — Scope the external notifications (`FLAG{audiences_scoped}`)

| id | Audience | notify | legal_approval | Why |
|----|----------|--------|----------------|-----|
| aud-1 | Affected customers | true | true | Owed a scoped notification once forensics confirm; legal approves content/timing |
| aud-2 | Customers **not** affected | **false** | false | Do not send a breach notice to the unaffected — over-notification causes alarm and buries those who must act |
| aud-3 | News media | true | true | Reactive holding statement via the single spokesperson; legal reviews |
| aud-4 | Supervisory authority | true | true | Regulator notification is required; legal drafts and files |
| aud-5 | Internal staff | true | false | Internal memo via comms; no external legal gate on a routine internal update |

**Reasoning.** Two symmetric failure modes. Under-notifying (missing a party you owe — customers,
media, regulator) and *over*-notifying (aud-2). The discriminators the grader rewards are aud-2
(`notify = false`) and aud-5 (`legal_approval_required = false`): almost every *external* message
needs legal sign-off, but a routine *internal* staff update does not. "Tell your own people before
they hear it from the news" is why aud-5 is `notify = true`.

**Dead ends.**
- Setting aud-2 to notify true "to be safe." Breach notices to people who were not breached erode
  trust and swamp the response line.
- Requiring legal approval on the internal staff memo. Legal may advise, but it is not an external
  statement gate; treating it as one just slows the internal message that prevents leaks.

---

## Exercise 5 — Good vs bad communications (`FLAG{good_from_bad_comms}`)

| id | Verdict | Principle it violates / satisfies |
|----|---------|-----------------------------------|
| d1 | not_acceptable | **Speculation/attribution** ("sophisticated nation-state") **+ premature all-clear** ("no data accessed... all secure") |
| d2 | not_acceptable | **Premature all-clear** on Day 0 before forensics — may be contradicted; material-misstatement risk |
| d3 | **acceptable** | Good **holding statement**: factual acknowledgement, responsible actions, commits to updates, gives a contact; no speculation/scope/guarantee |
| d4 | not_acceptable | **Breaks single-voice** (personal account) and **leaks sensitive detail** (IOCs, ransom-note hash) |
| d5 | not_acceptable | **Blames an individual** — defamation / wrongful-dismissal exposure, admits specifics prematurely |
| d6 | **acceptable** | Good **scoped notification** issued *after* forensics: specific data, date range, actions taken, remedies (credit monitoring), a contact |
| d7 | not_acceptable | **Absolute guarantees** ("never happen again", "100% secure") that cannot be honoured |

```json
"draft_review": { "verdicts": { ... as above ... }, "approved_holding_statement": "d3" }
```

**Reasoning.** Only **d3** is a correct *Day-0* statement — d6 is also good, but it is a *later*
notification that is only honest *after* scope is confirmed, so it is not the holding statement.
Everything else fails one of the principles from the content (speculate, premature all-clear,
blame, guarantee, many-voices, leak).

**Dead ends.**
- Picking d6 as the holding statement. It states specific affected data and dates — true only once
  forensics confirm, which has not happened at declaration.
- Marking d2 acceptable because it sounds reassuring. Reassurance you cannot back up is the single
  most damaging line a breached company can publish.
- Marking d4 acceptable because the technical detail is accurate. Accuracy is not the test —
  channel, authorisation and sensitivity are. One spokesperson, approved channels, no IOC dumps.

---

## Exercise 6 — Activate the communication plan (`FLAG{comms_plan_activated}`)

```json
"activation": {
  "activate": true,
  "single_spokesperson": "comms_lead",
  "external_approval_chain": "legal_and_exec",
  "tightest_statutory_deadline_hours": 72,
  "holding_statement": "d3"
}
```

**Reasoning.** Pull the five deliverables together into the one page the incident manager hands to
communications and legal:

- `single_spokesperson = comms_lead` — one voice for all external statements (Exercise 1).
- `external_approval_chain = legal_and_exec` — external statements need **both** legal (liability)
  and executive (business) sign-off, as the holding-statement template's checklist shows.
- `tightest_statutory_deadline_hours = 72` — of the regimes that apply, GDPR's 72 hours is the
  tightest *fixed-hour statutory* clock. SEC's 4 business days is longer; PCI's "immediately" is
  contractual, not a fixed statutory hour count — so 72 is the number that drives the schedule.
- `holding_statement = d3` — the approved Day-0 statement from Exercise 5.

The capstone stays locked until checks 1-5 pass, so finish those first.

**Dead ends.**
- `external_approval_chain = legal_counsel` only. Legal review alone is not enough for a public
  company's external statement; the executive carries the business risk and must sign off too.
- `tightest_statutory_deadline_hours = 96` (SEC's 4 business days in hours). 4 business days is not
  96 clock-hours and is not the tightest clock regardless — GDPR is tighter.
- Naming `incident_manager` or `ciso` as the spokesperson. They run and brief the response; the
  external voice is communications.

---

## Self-check quiz

1. Why is a communication plan written during the Preparation phase rather than during the
   incident?
2. Your CISO wants to tell the press "we believe this was a nation-state actor" on day one. Give
   two reasons this is a bad external communication.
3. A company holds EU customer PII and US cardholder data but no health records. Which of GDPR,
   SEC 8-K, PCI DSS, state breach laws and HIPAA apply, and which does not — and why?
4. What is the GDPR Article 33 notification deadline, and what event starts the clock?
5. What is the SEC Form 8-K Item 1.05 deadline, and what event starts *that* clock? Why is it not
   the same moment as the GDPR clock?
6. Why should you *not* send a breach notification to customers whose data was not affected?
7. What is a "holding statement," and name three things it must contain and three it must not.
8. Why does nearly every external message need legal approval while a routine internal staff
   update usually does not?
9. What does "single source of truth / one spokesperson" mean, and what goes wrong without it?
10. Why do we brief our own employees early, even before some external audiences?

### Answers

1. Under pressure there is no time to invent stakeholders, approval chains and templates; the plan
   (matrix, timelines, channels, pre-drafted statements) is agreed in advance so Day 0 is
   fill-in-the-blanks, not blank-page. It spans every phase but is *built* in Preparation.
2. (a) **Speculation/attribution** — attacker identity is a forensics output, not an opening line,
   and a wrong guess ages badly; (b) it pre-empts the investigation and can create legal exposure
   and contradict later findings. (A reasonable third: attribution can interfere with law
   enforcement.)
3. **GDPR** (EU PII), **SEC 8-K** (US public company, material incident), **PCI DSS** (cardholder
   data), and **US state breach laws** (residents' PII) all apply. **HIPAA does not** — it is
   specific to protected health information held by a covered entity or business associate, and
   this company holds no PHI.
4. Notify the supervisory authority **without undue delay and within 72 hours**; the clock starts
   when the organisation **becomes aware** of the personal-data breach.
5. **Within 4 business days**, starting when the company **determines the incident is material** —
   a later and different event than "becoming aware" of the breach, which is why the two clocks run
   separately and legal tracks each.
6. It causes needless alarm, erodes trust, and buries the genuinely affected people (and the
   response line) under contacts from people who do not need to act. Scope the notification to who
   was actually affected.
7. A short, factual Day-0 acknowledgement that commits to updates without finishing the
   investigation. **Must contain:** a factual acknowledgement, the responsible actions taken
   (systems isolated, experts engaged, authorities notified/working with), and a commitment to
   update plus a contact channel. **Must not contain:** attribution, a record/scope count or cause,
   or any all-clear/guarantee.
8. External statements create legal, regulatory and contractual obligations and cannot be
   retracted, so legal (and usually an executive) must sign off; a routine internal update to staff
   does not create external obligations and is gated by communications, not external legal review.
9. All external communication comes from one named spokesperson through pre-agreed channels.
   Without it, multiple people freelance messages, the organisation contradicts itself as facts
   change, and sensitive detail (IOCs, cause, scope) leaks.
10. If employees learn about their employer's breach from the news they leak, speculate and lose
    trust; an early, honest internal note keeps the workforce aligned and reduces uncontrolled
    disclosure — "tell your own people before the world tells them."
