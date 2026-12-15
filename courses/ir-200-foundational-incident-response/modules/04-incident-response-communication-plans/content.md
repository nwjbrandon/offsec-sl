# Incident Response Communication Plans

Course: IR-200 · Module 04 · Level 200 (OSIR)

Modules 01-03 built the lifecycle (NIST events-vs-incidents and the four phases), the team
(frameworks, team/staffing models, the RACI), and the phase-by-phase work. This module adds the
layer that sits *across* every phase: the **communication plan**. An incident is only partly a
technical event; it is also an information event, and the organisation is judged as much on what
it *said* and *when* as on how it contained the intrusion. This module assumes you already know
the lifecycle phases (Module 03) and the CSIRT roles and escalation authority (Module 02); it does
not re-teach them. Here those roles become the owners of specific messages, and the escalation
chain becomes a notification timeline with legal and regulatory deadlines attached.

The module's official focus is "good and bad external communications." We treat that literally: a
large part of the lab is grading candidate statements against the principles below, because the
single most expensive mistakes in a modern breach are usually made in the press release, not the
packet capture.

## Learning objectives

By the end of this module you should be able to:

1. Build a **stakeholder communication matrix**: classify each stakeholder as internal or
   external and assign exactly one owning role to every line of communication.
2. Turn the Module 02 escalation chain into a **notification timeline** with severity-driven
   internal SLAs (who is told, and how fast).
3. Identify which **regulatory and contractual notification clocks** apply to a given incident
   (GDPR, SEC Form 8-K Item 1.05, PCI DSS, US state breach laws) and state each deadline.
4. Decide, per external audience, **whether to notify, who approves the message, and the
   single spokesperson** — and recognise when *not* notifying is the correct call.
5. Distinguish **good from bad external communications** and explain why: no speculation, no
   premature all-clear, no blame, no absolute guarantees, one voice, factual and actionable.
6. Draft and route a **holding statement** and the supporting notification artifacts through the
   right approval chain.

## Background

### Why a communication plan is its own deliverable

Containment can succeed and the organisation can still lose — to a regulator's fine for a late
notification, to customers who leave because the first statement was dishonest, or to a
shareholder suit because a public company sat on a material incident. The communication plan is
the artifact that prevents this. It is written **before** the incident (it is a Preparation-phase
deliverable in NIST/SANS terms) and it answers four questions in advance so no one improvises them
at 2 a.m.:

- **Who** are the stakeholders, and who owns the message to each one?
- **What** can we say at each stage, and who approves it?
- **When** must each party be told — the internal SLA and the external legal deadline?
- **How** — through which channel, and in whose single voice?

```
          +-------------------- Communication plan ---------------------+
          |                                                             |
  WHO ----+ stakeholder matrix (internal / external, one owner each)    |
  WHEN ---+ notification timeline (severity SLAs + regulatory clocks)    |
  WHAT ---+ message content + approval chain (legal + exec sign-off)     |
  HOW ----+ channels + ONE spokesperson (single source of truth)        |
          |                                                             |
          +-------------------------------------------------------------+
                 drives every phase, drafted during Preparation
```

### Internal vs external communication

- **Internal** communication keeps the response coordinated and the business informed: the IR
  management team, executives, the board, and the wider staff. It optimises for speed and
  accuracy and generally does **not** need external legal sign-off for routine updates — but it
  must still be disciplined, because today's internal email is tomorrow's exhibit in discovery.
- **External** communication is anything that leaves the organisation: customers, media,
  regulators, card brands, law enforcement, partners, insurers. Almost every external message
  passes through **legal review**, and most also need **executive approval**, because external
  statements create legal, regulatory and contractual obligations and cannot be retracted.

A useful rule: **tell your own people before the world hears it from someone else.** Employees who
learn about their employer's breach from the news leak, speculate and lose trust. A short, honest
internal note (routed by communications, informed by legal) goes out early.

### The single source of truth (one spokesperson)

Every external statement comes from **one named spokesperson** (normally the communications/PR
lead, speaking for the organisation), through pre-agreed channels. Engineers do not tweet IOCs
from personal accounts; sales reps do not reassure customers off-script. One voice keeps the
message consistent, keeps sensitive detail from leaking, and keeps the organisation from
contradicting itself as facts change.

### What you can honestly say, and when

The hardest discipline is saying something true and useful before the investigation is finished.
The answer is the **holding statement**: a short, factual acknowledgement that commits to updates
without speculating. As forensics confirm scope, later statements get more specific. The arc is:

```
 Day 0  holding statement   "We are investigating an incident; we acted; we'll update."
   |                         (factual acknowledgement, no scope claims, no attribution)
   v
 Day N  scoped notification  "Our investigation determined [specific data] for affected
                              customers was accessed between [dates]. Here is what to do."
                             (specific, actionable, after forensics confirm)
```

Never fill the gap between Day 0 and Day N with guesses. A premature "no customer data was
affected" that forensics later contradict is worse than saying nothing, because it destroys
credibility and can constitute a material misstatement for a public company.

### Regulatory and contractual notification clocks

Notification is often a legal obligation with a hard deadline, owned by **legal counsel**, not
engineering. The ones this module uses (know these as reference points — exact scope depends on
jurisdiction and facts, and legal makes the final call):

| Regime | Trigger | Deadline (reference) |
|--------|---------|----------------------|
| **GDPR** Art. 33/34 | Personal data of EU data subjects breached | Notify supervisory authority **without undue delay, and within 72 hours** of becoming aware; notify individuals without undue delay if high risk |
| **SEC** Form 8-K Item 1.05 | Material cybersecurity incident at a US public company | File **within 4 business days** of determining the incident is material |
| **PCI DSS** | Cardholder data compromised | Notify the acquiring bank / card brands **immediately** (contractual, per brand programs) |
| **US state breach laws** | Residents' PII breached | **Without undue delay** / within a state-specified maximum (varies, e.g. 30-60 days); notify state AG where required |
| **HIPAA** Breach Notification Rule | Unsecured PHI breached (covered entity / BA) | Within **60 days**; *not applicable* if the org holds no PHI |

The GDPR 72-hour clock is the tightest **statutory hour count** among these; PCI "immediately" is
contractual rather than a fixed statutory hour. The clocks start on *different events* (becoming
aware vs determining materiality), so legal tracks each one separately.

### The stakeholder matrix

The core deliverable. One row per stakeholder; the columns that matter at Level 200:

| Column | Meaning |
|--------|---------|
| Category | Internal or external |
| Owner | The single role responsible for this line of communication |
| Channel | How (secure portal, direct email, regulator portal, press statement, internal memo, phone) |
| Trigger / timing | What event or SLA starts the message |
| Approval | Who must sign off before it is sent (none / legal / legal + executive) |

Owners map cleanly to the Module 02 roles: the **communications lead** owns employees, customers
and media; **legal counsel** owns regulators, law enforcement, card brands and the insurer; the
**CISO** owns the board briefing; the **incident manager** owns internal responders and the DFIR
vendor. Exactly one owner per line — the RACI discipline from Module 02 applied to messages.

## Technique walkthroughs

The lab ships an incident (Meridian Pay, a publicly traded payment platform hit by ransomware
with confirmed data exfiltration) as a set of artifacts: an incident brief, a stakeholder roster,
an escalation policy, the regulatory context, the external audiences, and a set of candidate
statements. A local grader checks each deliverable. Everything below is the method the grader
rewards.

### Walkthrough 1 — Build the stakeholder matrix

**What:** classify each stakeholder internal/external and assign the single owning role.

**Why it works:** when every line has a pre-named owner, no audience is forgotten and no two
people send contradictory messages to the same party.

**Method:** sort by *who the audience is*, then assign the owner by *the nature of the
relationship*:

- Audiences inside the company (board, employees, internal responders) → **internal**; anyone
  outside (customers, media, regulators, card brands, law enforcement, insurer, vendors) →
  **external**.
- Message *about the business* to staff/customers/press → **comms_lead**.
- Message that is *legal or contractual* (regulators, law enforcement, card brands, insurer) →
  **legal_counsel**.
- *Governance* briefing to the board → **ciso**.
- *Operational* coordination with internal responders → **incident_manager**.

### Walkthrough 2 — Turn the escalation chain into a notification timeline

**What:** classify the incident's severity from the rubric, then read off the internal
notification SLAs.

**Why it works:** severity is the switch that sets how fast people are told. A confirmed
sensitive-data breach with operational impact at a regulated public company is the top severity,
and the top severity has the shortest clocks.

**Method:** match the incident to the severity rubric in the escalation policy (confirmed
exfiltration of regulated data + major service degradation = **SEV-1**), then apply the SEV-1
SLAs: executives and legal notified within the tightest internal window, IR management team
convened, and the board notified within its (longer) window. The SLAs are internal targets you
set in Preparation, not legal deadlines.

### Walkthrough 3 — Map the regulatory clocks

**What:** for each regime, decide whether it is triggered and state the deadline.

**Why it works:** missing a trigger (or inventing one that does not apply) is the classic
communication-plan failure. You notify who you must, when you must, and you do not over-notify.

**Method:** test each regime against the facts in the brief — EU personal data (GDPR), US public
company with a material incident (SEC 8-K), cardholder data (PCI), US residents' PII (state laws),
and protected health information (HIPAA — **not** triggered here; the company holds no PHI). Then
attach each deadline. Legal owns every one of these.

### Walkthrough 4 — Scope the external notifications

**What:** per external audience, decide notify (yes/no), whether legal approval is required, and
recognise when *not* to notify.

**Why it works:** two symmetric mistakes exist — failing to notify a party you owe, and
*over*-notifying people who were not affected. Sending a breach notice to customers whose data was
never in scope creates needless alarm, erodes trust, and buries the people who actually need to
act.

**Method:**

| Audience | Notify? | Legal approval? | Note |
|----------|---------|-----------------|------|
| Affected customers | yes | yes | Scoped notification once forensics confirm |
| Customers **not** in scope | no | n/a | Do not send a breach notice to the unaffected |
| News media | yes | yes | Reactive holding statement via the single spokesperson |
| Supervisory authority (regulator) | yes | yes | Legal drafts and files |
| Internal staff | yes | no | Internal memo via comms; no external legal gate |

### Walkthrough 5 — Separate good communications from bad

**What:** review candidate external statements and mark each acceptable or not, then choose the
one approved holding statement.

**Why it works:** this is the module's core skill. The same facts can be communicated well or
catastrophically; the difference is a short list of disciplines.

**The principles (what makes a statement bad):**

1. **Speculation / attribution** — "sophisticated nation-state actors" before anyone knows.
2. **Premature all-clear** — "no customer data was affected" on Day 0, before forensics.
3. **Blame** — naming or blaming an individual employee ("a careless employee was terminated").
4. **Absolute guarantees** — "this will never happen again," "100% secure now."
5. **Breaking single-voice** — an engineer posting technical detail/IOCs from a personal account.
6. **Admitting liability** — conceding fault or cause before legal and the investigation agree.

**A good holding statement** acknowledges the incident factually, states the responsible actions
taken (systems isolated, experts engaged, authorities notified), commits to updates, and gives a
contact channel — with no speculation, scope claim or guarantee. A good **later** notification is
specific, time-bounded and actionable (what happened, what data, what dates, what we did, what you
should do, plus remedies such as credit monitoring).

### Walkthrough 6 — Activate the communication plan (capstone)

Assemble the deliverables into an activation: name the **single spokesperson** (comms_lead),
set the **external-statement approval chain** (legal **and** executive), record the **tightest
statutory deadline in hours** (GDPR's 72), and select the approved **holding statement** to
publish first. This is the one page the incident manager hands to communications and legal when
SEV-1 is declared.

## Tools reference

This is a methodology/deliverable module; the "tools" are lightweight, free and local.

| Tool | Use | One-liner |
|------|-----|-----------|
| `docker compose` | Stand up the local grader + artifacts | `docker compose up -d --build` |
| `curl` | Read the scenario artifacts and submit answers | `curl -s localhost:8640/brief` |
| `jq` | Pretty-print and filter the JSON artifacts | `curl -s localhost:8640/drafts \| jq .` |
| Stakeholder matrix (spreadsheet / Markdown table) | One row per audience; one owner each | — |
| Holding-statement template | Fill-in-the-blanks draft, ready before the incident | `data/templates/holding_statement_template.md` |
| RACI (from Module 02) | Confirms exactly one owner per communication line | — |

## Common pitfalls

- **Speculating in public.** Attribution, cause and scope are forensics outputs, not opening
  statements. "We believe this was a nation-state" ages badly.
- **The premature all-clear.** "No data was affected" before forensics confirm is the single most
  damaging line a company can publish; for a public company it can be a material misstatement.
- **Blaming a person.** "A careless employee clicked a link and was fired" invites wrongful-
  dismissal and defamation exposure and tells attackers your controls depend on people not
  clicking.
- **Absolute guarantees.** "This will never happen again" / "100% secure" cannot be honoured and
  will be quoted back at you after the next incident.
- **Many voices.** Engineers, sales and executives each freelancing a message guarantees
  contradiction. One spokesperson, one script.
- **Over-notifying.** Breach notices to unaffected people cause alarm and bury the people who
  must act. Scope the audience to who was actually affected.
- **Treating notification as an engineering task.** Regulatory clocks are legal deadlines owned by
  counsel; the responder supplies facts, legal decides and files.
- **Forgetting internal first.** If staff learn from the news, they leak and speculate. Brief your
  own people early.
- **Writing like it won't be read in court.** Every internal message may surface in discovery.
  Factual, timestamped, no gallows humour, no admissions of fault.

## Detection and mitigation

IR-200 is a defensive course, so the lab's *attack* is supplied as context (telemetry and a brief)
rather than something you execute: a ransomware intrusion with confirmed data exfiltration at a
payment platform — initial access, lateral movement, staging and exfiltration of customer PII and
cardholder data, then encryption and an extortion demand. In ATT&CK terms the brief maps to
Data Encrypted for Impact (T1486), Exfiltration Over C2/Web Service (T1041 / T1567), Inhibit
System Recovery (T1490) and Financial Theft / extortion (T1657).

The mitigations this module is really about are communication controls, prepared in advance:

- **A written communication plan** with the stakeholder matrix, approval chain and channels
  agreed before any incident.
- **Pre-drafted templates** — holding statement, customer notification, regulator notification,
  internal memo — so Day 0 is fill-in-the-blanks, not blank-page.
- **A notification-clock register** maintained by legal, mapping the org's data and footprint to
  the regimes that apply (GDPR / SEC / PCI / state / sector), so no deadline is discovered late.
- **One named spokesperson** and a rule that all external statements route through legal and an
  executive before release.
- **Tabletop exercises** that rehearse the comms plan, not just the technical response — most
  teams discover their comms gaps only when they practise the press conference.

## Key takeaways

- The communication plan is a Preparation-phase deliverable that spans every phase; it answers
  who, when, what and how before the incident.
- Build a stakeholder matrix with exactly one owning role per line: comms owns staff/customers/
  media, legal owns regulators/contractual parties, the CISO owns the board.
- Severity drives internal notification SLAs; regulatory regimes drive external deadlines (GDPR
  72h, SEC 8-K 4 business days, PCI immediately, state laws without undue delay).
- Good external comms are factual, specific-when-confirmed, actionable and single-voiced; bad ones
  speculate, give a premature all-clear, blame people, or guarantee the impossible.
- Use a holding statement on Day 0 and scoped notifications once forensics confirm; never fill the
  gap with guesses, and never over-notify the unaffected.
- Notification is a legal decision the responder informs, not an engineering decision the
  responder makes.

## Further reading

- NIST SP 800-61 Rev. 2, *Computer Security Incident Handling Guide* (coordination and information
  sharing, §4).
- NIST SP 800-61 Rev. 3 (2025), Respond/Recover communication guidance.
- EU GDPR, Articles 33 and 34 (notification of a personal data breach to the authority and to data
  subjects); EDPB Guidelines 9/2022 on breach notification.
- US SEC, *Cybersecurity Risk Management, Strategy, Governance, and Incident Disclosure* final rule
  (2023) — Form 8-K Item 1.05 material-incident disclosure.
- PCI DSS v4.0 and the card-brand incident-response programs (acquirer/brand notification).
- US state data-breach notification statutes (e.g. California Civ. Code §1798.82); IAPP breach-law
  trackers for current deadlines.
- HHS HIPAA Breach Notification Rule (45 CFR §§164.400-414) — for context on when it does *not*
  apply.
- SANS, *Incident Handler's Handbook* (communication in the PICERL steps).
- MITRE ATT&CK: T1486 (Data Encrypted for Impact), T1041 / T1567 (Exfiltration), T1490 (Inhibit
  System Recovery), T1657 (Financial Theft).
