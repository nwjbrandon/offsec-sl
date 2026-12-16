# Penetration Testing Process

Course: SEC-100 (Cybersecurity Essentials) · Module 17 · Level 100 (OSCC-SEC)

**Official description:** *Learn what a penetration test is, how it's performed, and what it's for.*

Module 16 introduced the offensive mindset and the idea that attackers follow a repeatable pattern.
This module turns that pattern into a **professional process**. The single most important idea here is
this: what separates a penetration tester from a random intruder is not the tools — both might run the
same `nmap` or the same exploit — it is **authorization, methodology, and reporting**. A pentester is
hired to find and *document* weaknesses so the organization can fix them; an intruder breaks in for
their own ends and leaves no useful record. Same keyboard, opposite jobs.

So this module is deliberately *not* about how to run a particular exploit. The individual techniques —
information gathering (module 18), web attacks (module 19), attacking endpoints (module 20), defence
evasion (module 21) — each get their own module. Here we cover the **lifecycle that wraps around all of
them**: how an engagement is scoped and authorized, the phases a test moves through, the standards that
describe them, the kinds of tests you can be asked to run, how evidence is handled, and — the deliverable
that the client actually pays for — a clear, accurate, actionable **report**.

This is a level-100 module, so every term is defined and we stay vendor- and tool-neutral. The lab is a
pencil-and-paper engagement: you order the phases, triage raw findings into severities, write up one
finding properly, catch a scope problem, and draft an executive summary — the real work of a tester
that has nothing to do with popping a shell.

---

## Learning objectives

By the end of this module you will be able to:

1. **Define a penetration test** and distinguish it from a vulnerability scan, a red-team engagement, and
   a bug-bounty submission — and explain why written authorization is the thing that makes it legal.
2. **Describe the engagement lifecycle** end to end: pre-engagement, reconnaissance, scanning and
   enumeration, vulnerability analysis, exploitation, post-exploitation, and reporting with
   remediation and retest.
3. **Name the major methodologies and standards** — PTES, OSSTMM, NIST SP 800-115, and the OWASP WSTG /
   MASTG — and say, at an awareness level, what each is for.
4. **Classify an engagement** by knowledge level (black/grey/white box), vantage point (external vs
   internal), and target type (network, web, wireless, social engineering, cloud).
5. **Triage a finding**: assign a severity using CVSS-style bands and justify it in terms of impact and
   likelihood.
6. **Write the parts of a good report** — executive summary, and a technical finding with title,
   severity, description, impact, reproduction steps, and remediation — and explain how those findings
   feed the defender's vulnerability-management cycle.

---

## Background

### What a penetration test is (and is not)

A **penetration test** is an *authorized, scoped, time-boxed simulation of a real attack* against a
defined set of systems, performed to discover security weaknesses and demonstrate their business impact,
and reported so the owner can fix them. Unpack that sentence — every word is load-bearing:

- **Authorized** — the owner has given explicit, written permission. Without it, the exact same actions
  are a crime (see "Authorization" below). This is non-negotiable.
- **Scoped** — there is an agreed list of what may be tested (and what may not).
- **Time-boxed** — the test runs in an agreed window, not indefinitely.
- **Simulation of a real attack** — the tester emulates the techniques a genuine adversary would use,
  within the agreed rules.
- **Demonstrate business impact** — not just "this port is open" but "an attacker could reach your
  customer database from the internet."
- **Reported so the owner can fix them** — the deliverable is a report, not a trophy.

It helps to place a pentest among its neighbours:

| Activity | Automated? | Proves exploitability? | Authorized & scoped | Goal |
|----------|-----------|------------------------|---------------------|------|
| **Vulnerability scan** | Yes (a tool) | No — flags *potential* issues | Usually internal | Breadth: a list of possible weaknesses |
| **Penetration test** | Mostly manual | Yes — demonstrates real impact | Always, in writing | Depth: confirmed, prioritized findings + fixes |
| **Red-team engagement** | Manual, stealthy | Yes, against defenders too | Yes, often very narrow rules | Test *detection and response*, not just find holes |
| **Bug bounty** | Manual, crowd | Yes | Yes, via a public program policy | Continuous, pay-per-valid-bug |

A pentest sits in the middle: deeper and more manual than a scan, broader and noisier than a red team.
A scan *finds* a possible SQL injection; a pentest *proves* it by safely extracting one record and then
stops. Knowing the difference keeps you honest in a report — "scanner flagged this" is not the same claim
as "I exploited this."

### Authorization: the line that makes it legal

Running `nmap` against a server you do not own or have permission to test can violate computer-misuse law
(for example the U.S. Computer Fraud and Abuse Act, the UK Computer Misuse Act, and equivalents
worldwide). The only thing standing between a professional tester and that liability is a **signed
authorization** — sometimes called the "get-out-of-jail-free letter." It names who may test, what they
may test, when, and states that the signer actually owns or controls those assets and has the authority
to permit testing.

Two traps a beginner must internalise now:

- **Only the asset owner can authorize testing of it.** If the target is hosted on a third party's
  infrastructure (a cloud provider, a shared host, a SaaS platform), the client's permission is not
  enough — the provider usually has its own testing policy you must also satisfy. A domain the client
  owns may resolve to an IP they do *not* control.
- **Scope creep is dangerous, not helpful.** Finding an interesting server that is one hop outside the
  agreed scope does not make it fair game. You stop, document it, and ask before touching it. "I found
  it so I tested it" is how testers get fired or sued.

### The engagement lifecycle

Almost every methodology describes the same arc, with different names. A useful eight-phase version:

```
  ┌──────────────┐   ┌──────────────┐   ┌──────────────┐   ┌──────────────┐
  │1 Pre-        │──▶│2 Recon /     │──▶│3 Scanning &  │──▶│4 Vulnerability│
  │  engagement  │   │  info gather │   │  enumeration │   │  analysis    │
  └──────────────┘   └──────────────┘   └──────────────┘   └──────┬───────┘
     scope, RoE,        OSINT, DNS,         ports, services,        │
     authorization,     passive first       versions, shares        │
     goals                                                          ▼
  ┌──────────────┐   ┌──────────────┐   ┌──────────────┐   ┌──────────────┐
  │8 Remediation │◀──│7 Reporting   │◀──│6 Post-       │◀──│5 Exploitation│
  │  & retest    │   │              │   │  exploitation│   │              │
  └──────────────┘   └──────────────┘   └──────────────┘   └──────────────┘
     verify fixes       the deliverable     privesc, lateral    gain the first
                                            movement, data      foothold
     (loop back to recon with each new foothold ◀────────────────┘)
```

The loop in the lower row matters: once you have a foothold (phase 5) and move to post-exploitation
(phase 6), you often start *over* — reconnaissance and scanning from the new vantage point of a
compromised internal host. A pentest is iterative, not a single straight line. But reporting (7) and
remediation (8) always come last, and pre-engagement (1) always comes first.

The phases, briefly — the deeper technique for each lives in later modules:

1. **Pre-engagement** — agree the scope, the **rules of engagement (RoE)**, the goals and constraints,
   the contract and the authorization. Set the testing window, emergency contacts, data-handling rules,
   and what is explicitly off-limits (production databases, DoS testing, social engineering, specific
   fragile hosts). This phase is paperwork, and it is the most important phase: it defines what a
   "success" even means and keeps everyone legal. (Detailed below.)
2. **Reconnaissance / information gathering** — learn about the target. **Passive** recon uses only
   public sources and never touches the target (DNS records, search engines, certificate transparency
   logs, employee names, leaked credentials). **Active** recon interacts with the target directly. Start
   passive, because it is low-risk and invisible. *(Module 18.)*
3. **Scanning & enumeration** — now touch the target: discover live hosts, open ports, running services
   and their versions, web directories, shares, user accounts. Enumeration is the patient, detailed
   version of scanning — turning "port 445 is open" into "SMB, signing not required, these shares, these
   usernames." *(Module 18.)*
4. **Vulnerability analysis** — turn the enumerated facts into a list of *candidate* weaknesses:
   cross-reference service versions against known CVEs, spot misconfigurations, weak credentials, and
   logic flaws. This is analysis, not yet attack — deciding what is worth trying and in what order.
5. **Exploitation** — attempt to confirm the candidate vulnerabilities by actually using them to gain
   access or prove impact, *carefully* and within the RoE. The goal is a confirmed finding and a
   foothold, not maximum damage. You prove the injection with one benign record, you do not drop the
   table. *(Modules 19–20.)*
6. **Post-exploitation** — what you can do once you are in: **privilege escalation** (from a low-rights
   user to admin/root), **lateral movement** (pivoting from the first host to others), **persistence**
   (if the RoE allows), and reaching the objective — the sensitive data, the domain controller, the
   "crown jewels." This is where impact is really demonstrated: a foothold on a web server is a finding;
   reaching the customer database from it is *the* finding. *(Modules 20–21.)*
7. **Reporting** — the deliverable. Write up what you found, how severe each issue is, how to reproduce
   it, and how to fix it, in language the audience can act on. (Detailed below — this is what the client
   pays for.)
8. **Remediation & retest** — the client fixes the issues; the tester **retests** to confirm each fix
   actually works (and did not break something or get bypassed). This closes the loop and is often where
   a pentest delivers its real value to a defender.

### Methodologies and standards (awareness level)

You are not expected to memorise these at level 100 — just to recognise the names and know what each is
*for*, because real engagements reference them and reports cite them.

- **PTES — Penetration Testing Execution Standard.** A community framework that lays out the lifecycle in
  seven phases (pre-engagement interactions, intelligence gathering, threat modeling, vulnerability
  analysis, exploitation, post-exploitation, reporting). It is the clearest plain-language description of
  the *process* and maps almost one-to-one onto the phases above. A good first standard to read.
- **OSSTMM — Open Source Security Testing Methodology Manual.** A rigorous, metrics-driven methodology
  from ISECOM that focuses on *measuring* operational security across channels (human, physical,
  wireless, data networks). More scientific and auditable; heavier to apply.
- **NIST SP 800-115 — Technical Guide to Information Security Testing and Assessment.** The U.S.
  government's guide. It groups testing into review, target identification/analysis, and target
  validation (exploitation), and is widely cited for compliance because it is an official, free
  standard.
- **OWASP WSTG — Web Security Testing Guide.** The reference checklist for **web application** testing:
  a categorized list of exactly what to test on a web app (authentication, session management, input
  validation, etc.) with test cases. If the engagement is a web app test, WSTG is your checklist.
- **OWASP MASTG — Mobile Application Security Testing Guide.** The mobile equivalent of WSTG, paired with
  the MASVS requirements standard, for testing iOS and Android apps.
- **MITRE ATT&CK** — not a testing methodology but a *knowledge base* of real adversary tactics and
  techniques (TTPs). Testers and red teams use its technique IDs (e.g. `T1190` exploit public-facing
  application) as a shared vocabulary to describe and map what they did.

Why standards matter: they make a test **repeatable, complete, and defensible**. Following WSTG means you
can prove you checked authentication, not that you forgot it. Citing NIST or PTES in a report tells the
client you followed a recognised process, not an ad-hoc poke around. Methodology is the difference
between "I tested your app" and "here is the checklist I covered and the evidence for each item."

### Types of penetration test

An engagement is classified along three independent axes. A single test is usually described by one
choice from each.

**By knowledge given to the tester (the "box" colour):**

- **Black box** — the tester gets only what a real external attacker would: a company name or a URL.
  Most realistic; slowest, because time is spent on reconnaissance that the client could have just
  provided.
- **White box** (a.k.a. clear/crystal box) — the tester gets full information: source code, credentials,
  architecture diagrams, admin access. Most thorough per dollar, because no time is wasted discovering
  what could simply be told. Best for finding the most bugs.
- **Grey box** — the middle, and the most common in practice: the tester gets *some* information, such as
  a standard user account and a description of the app. A good balance of realism and efficiency.

**By vantage point:**

- **External** — testing from the internet, as a remote attacker, against internet-facing assets.
- **Internal** — testing from inside the network (simulating a malicious insider, or an attacker who
  already has a foothold via phishing). Internal tests usually find far more, because internal networks
  are softer than perimeters.

**By target type:**

- **Network** (infrastructure) — hosts, services, firewalls, the enterprise network of module 11.
- **Web application** — the logic and code of a specific web app (module 19); checklist-driven via WSTG.
- **Wireless** — Wi-Fi security: rogue APs, weak encryption, segmentation of guest networks (module 30).
- **Social engineering** — the human layer: phishing, pretext calls, physical tailgating. *Only* when
  explicitly authorized, because it targets people.
- **Cloud** — the client's cloud environment (module 22), bounded by the provider's testing policy.
- **Physical** — attempting physical entry to a facility. Needs its own, very explicit authorization.

### Documentation and evidence handling (throughout)

Documentation is not a phase at the end — it runs through the *whole* engagement. You cannot write a good
report from memory three days later. Discipline from day one:

- **Keep a timestamped activity log** — what you ran, against what, and when. If the client sees an alert
  or an outage, both of you need to know whether it was you. "At 14:03 UTC I ran an authenticated scan of
  10.0.0.0/24" settles the question instantly.
- **Capture evidence as you go** — screenshots, request/response pairs, command output, the exact
  payload. A finding without reproducible evidence is just a claim. Capture enough that someone else
  could reproduce it from your notes alone.
- **Handle client data as a toxic asset.** You will often extract sensitive data to *prove* impact —
  stop at the minimum needed (one record, redacted), store it encrypted, never exfiltrate more than you
  must, and securely destroy it when the engagement ends, per the contract. The data-handling clause in
  the RoE tells you exactly what is allowed.
- **Chain of custody** — for anything that might end up in a legal or compliance context, record who had
  the evidence, when, and how it was stored, so its integrity can be demonstrated later.

### What makes a good report

The report is the product. A brilliant compromise that is reported badly is a failed engagement, and a
modest set of findings reported clearly is a success. A professional report has two audiences and serves
both:

**1. The executive summary (for leadership / non-technical readers).** One or two pages, plain language,
no jargon. It answers: *What did you test? What is the overall risk? What are the top things we must fix,
and roughly what do they cost us if we don't?* It avoids tool names and payloads. A manager should be able
to read only this and make a budget decision. A good executive summary states the scope and dates, gives
an overall risk rating, summarises how many findings by severity, and highlights the two or three issues
that matter most — framed as business risk ("an unauthenticated attacker on the internet could retrieve
the full customer database"), not technique ("SQL injection in the `q` parameter").

**2. The technical findings (for the engineers who will fix them).** One entry per issue. Each finding
should contain, at minimum:

- **Title** — short and specific: "Unauthenticated SQL injection in product-search endpoint," not
  "SQL injection."
- **Severity** — a rating (Critical / High / Medium / Low / Informational), ideally backed by a **CVSS**
  score so it is comparable and defensible (see below).
- **Affected asset(s)** — the exact host, URL, parameter, or component.
- **Description** — what the weakness is and why it exists, at a level an engineer can act on.
- **Impact** — what an attacker *could do* with it, in business terms. This drives the severity and the
  urgency.
- **Reproduction steps** — the exact, numbered steps (and payloads/requests) to reproduce it, so the
  engineer can see it for themselves and later confirm it is fixed. Evidence (screenshots, output)
  belongs here.
- **Remediation** — concrete, actionable guidance to fix it (not just "sanitise input" but "use
  parameterised queries; here is the pattern"). Include references (CWE, OWASP, vendor advisories).

A report should also state the **methodology and scope** (what was and was not tested, so a gap is known
to be a gap and not a false reassurance) and ideally a **strategic / systemic** section — themes behind
the individual findings ("input validation is inconsistent across the app; adopt a central validation
library").

### CVSS in one paragraph

The **Common Vulnerability Scoring System (CVSS)** is the industry-standard way to put a 0.0–10.0 number
on a vulnerability's severity so that findings are comparable across tools, vendors, and reports. The
score is computed from base metrics (how it is attacked — attack vector, complexity, privileges and user
interaction required — and what it costs you — the impact to confidentiality, integrity, and
availability). You do not need to hand-compute it at level 100; you use the **qualitative bands** it maps
to: **None 0.0 · Low 0.1–3.9 · Medium 4.0–6.9 · High 7.0–8.9 · Critical 9.0–10.0.** The practical skill
is triage: a flaw that is *remotely reachable, needs no authentication, is easy to exploit, and dumps
sensitive data* lands at the top (Critical); a *cosmetic information leak that an attacker can barely use*
lands at the bottom (Low / Informational). The lab has you make exactly these calls.

---

## Technique walkthroughs

The "techniques" of a process module are ways of *reasoning about and running* an engagement. The lab
turns each into an exercise.

### 1. Reading a scope and spotting what is off-limits

**What:** given an engagement's scope document and RoE, decide for any proposed action whether it is
permitted.

**Why it works:** the scope is a contract. Every action must map to an in-scope target, inside the
testing window, and not hit an excluded activity. The rule of thumb: *if it is not explicitly in scope,
it is out of scope.* Default-deny, exactly like a firewall.

```text
Proposed action                                           Verdict  Why
Scan 203.0.113.10 (listed in scope)                        ALLOW   in the target list, in-window
Scan 203.0.113.99 (same /24, not listed)                   DENY    not in the target list
Run a DoS/stress test on the web app                       DENY    RoE excludes availability testing
Phish an employee to get a foothold                        DENY    social engineering not authorized
Test shop.client.example → resolves to a 3rd-party host    DENY    client cannot authorize another's asset
Exploit SQLi but extract only one record as proof          ALLOW   proves impact, respects data clause
```

### 2. Placing an activity in the right phase

**What:** given a pentest activity, name which lifecycle phase it belongs to.

**Why it works:** the phases have a logical dependency order — you cannot analyse vulnerabilities before
you have enumerated services, and you cannot enumerate before you are authorized. Being able to sequence
activities is being able to plan an engagement.

```text
Activity                                                   Phase
Agree the testing window and sign the authorization        1 Pre-engagement
Collect employee names and DNS records from public sources 2 Reconnaissance
Run a port/service scan of the in-scope hosts              3 Scanning & enumeration
Match the discovered Apache version to known CVEs          4 Vulnerability analysis
Use a confirmed SQLi to extract one customer record        5 Exploitation
Escalate from the web service account to root              6 Post-exploitation
Deliver the report and brief the client                    7 Reporting
Re-test the fixes the client applied                       8 Remediation & retest
```

### 3. Triaging a raw finding into a severity

**What:** given a raw observation, assign a CVSS-style severity band and justify it.

**Why it works:** severity ≈ *impact × likelihood/ease*. Walk two questions: **How bad is it if used?**
(impact to confidentiality / integrity / availability) and **How easy is it to use?** (reachable from
where? needs auth? needs user interaction? complex?). Both high → Critical/High; one low → drops.

```text
Raw observation                                              Reasoning                         Band
Unauth SQLi from the internet dumps the customer table       remote, no auth, easy, data loss  CRITICAL
Login page served over plain HTTP (creds in cleartext)       needs a network position, high    HIGH
                                                             impact to confidentiality
Reflected XSS in the search box                              needs a victim to click a link    MEDIUM
Missing security headers (CSP, X-Frame-Options)              hardening gap, hard to use alone  LOW
Server banner reveals exact web-server version               information only, no direct harm  INFORMATIONAL
```

The point is not to argue a single "correct" number — reasonable testers differ by a band — but to make
the call *and defend it* on impact and ease. A severity with no justification is worthless in a report.

### 4. Writing up a finding properly

**What:** turn a raw note into a report-ready finding with all required parts.

**Why it works:** the engineer who fixes the bug was not in the room when you found it. The write-up has
to carry everything they need: what it is, how bad, where, how to see it, and how to fix it. Missing the
reproduction steps means they cannot confirm the fix; missing the remediation means they do not know
what to do; missing the impact means they cannot prioritise it against their other work.

```text
Raw note:  "search box, q param, ' breaks the page, UNION works, got users table"

Report-ready finding (skeleton):
  Title        Unauthenticated SQL injection in product-search endpoint
  Severity     Critical (CVSS 9.8)
  Affected     https://shop.example/search?q=   (GET parameter 'q')
  Description  The q parameter is concatenated directly into a SQL query without
               parameterisation, allowing arbitrary SQL via UNION injection.
  Impact       An unauthenticated internet attacker can read any table, including
               customer names, emails and password hashes — full confidentiality loss.
  Reproduction 1. Browse to /search?q=test            (normal result)
               2. Submit q=test' ORDER BY 8-- -       (error → injectable)
               3. Submit q=test' UNION SELECT ... -- - (returns one customer row; screenshot)
  Remediation  Use parameterised queries / prepared statements for all DB access; apply
               least-privilege DB accounts; validate input. Refs: CWE-89, OWASP WSTG-INPV-05.
```

### 5. Writing an executive summary

**What:** a short, plain-language paragraph for leadership.

**Why it works:** the decision-maker funds the fixes but will not read 40 pages of payloads. The summary
has to convey scope, overall risk, and the few things that matter — as *business* risk, not technique.

```text
Weak (technique-speak, useless to an exec):
  "We found SQLi in q, reflected XSS, missing CSP, and the server leaks its version."

Strong (scope + risk + priorities, in business terms):
  "Between 3–7 March, BlueHarbor performed an external grey-box test of the Northwind
  web shop (shop.northwind.example). We rate the overall risk HIGH. The most serious
  issue lets an unauthenticated attacker on the internet retrieve the entire customer
  database, including names, emails and password hashes, from a single web request; we
  recommend fixing it immediately. In total we raised one Critical, two High, one Medium
  and two Low findings. All are fixable with well-understood changes; none require
  re-architecting the application. A retest is recommended once the Critical and High
  items are remediated."
```

---

## Tools reference

A process module's "tools" are the artefacts and standards of the engagement rather than a software
toolkit. The lab uses only a text editor and Python's standard library.

| Artefact / standard | What it is | Key point | Where it's used |
|---------------------|------------|-----------|-----------------|
| Scope document | the agreed list of in/out-of-scope targets and timing | if it's not in scope, it's out | pre-engagement; referenced all through |
| Rules of engagement (RoE) | what's allowed, what's forbidden, contacts | your operational guardrails | pre-engagement |
| Authorization letter | written permission from the asset owner | the thing that makes it legal | signed before any testing |
| Activity log | timestamped record of every action | de-conflicts alerts, feeds the report | throughout |
| Finding template | title/severity/impact/repro/remediation | consistency and completeness | reporting |
| CVSS v3.1/v4.0 | 0–10 severity score + qualitative bands | makes severities comparable | vulnerability analysis & reporting |
| CWE | catalogue of weakness *types* (e.g. CWE-89) | cite the class of bug in a finding | reporting |
| PTES | plain-language 7-phase process standard | best first read on *process* | planning |
| NIST SP 800-115 | official technical testing guide | compliance-friendly reference | planning / reporting |
| OWASP WSTG / MASTG | web / mobile test checklists | proves you covered the categories | web & mobile tests |
| MITRE ATT&CK | knowledge base of adversary TTPs + IDs | shared vocabulary for what you did | reporting / mapping |

---

## Common pitfalls

- **Testing before the ink is dry.** No authorization, no testing — ever. "The client said it was fine
  on a call" is not a signed scope. If it is not in writing and signed by someone with the authority,
  stop.
- **Treating the scope as a suggestion.** The adjacent server is not yours to poke just because it is
  interesting. Out of scope means hands off; document it and ask.
- **Confusing a scan with a test.** Pasting a vulnerability scanner's output into a report is not a
  penetration test. A scanner flags *potential* issues with false positives; a tester confirms,
  prioritises, and demonstrates impact.
- **Going too far to "prove" impact.** You prove SQLi with one record, not by dumping and exfiltrating
  the whole database. Demonstrate, then stop. Excess is both a data-handling breach and a liability.
- **No contemporaneous notes.** Reconstructing an engagement from memory produces vague, unreproducible
  findings. Log and screenshot as you go.
- **Severity by vibe.** "This feels bad" is not a rating. Justify every severity by impact and ease of
  exploitation; be able to defend it.
- **A report only an attacker could love.** Findings full of payloads and no remediation, or an
  executive summary full of tool names, help no one. Write each part for *its* reader.
- **Forgetting the retest.** A finding that is reported but never confirmed-fixed is a job half done. The
  remediation/retest loop is where the client actually gets safer.

---

## Detection and mitigation — how pentest findings feed the defender

A penetration test is only valuable if it changes something. The hand-off from the offensive engagement
to the defensive organisation is the whole point, and it plugs directly into the **vulnerability
management** cycle (module 26) and the work of the SOC (module 24).

- **Findings become tickets.** Each finding, with its severity, becomes a prioritised remediation item.
  Severity drives order: Critical/High first. The CVSS score and business-impact framing let the defender
  justify the work and the sequence to management.
- **Retest closes the loop.** The tester re-verifies each fix. This is the step that turns a report into
  actual risk reduction — a fix that is assumed-good but silently bypassable is worse than a known hole.
- **Systemic fixes beat whack-a-mole.** A good report's strategic section points at *root causes* (no
  central input validation, no patch process, flat network) so the defender fixes the class of bug, not
  just the six instances the tester happened to find.
- **Findings feed detection, not just patching.** The reproduction steps and the ATT&CK techniques a
  tester used tell the SOC what to *detect*. If the tester reached the database via SQLi, the defender
  should both fix the query *and* add an alert for that attack pattern. An authorized pentest is also a
  free fire drill for the blue team: did anything alert while the tester worked? If not, that is itself
  a finding about monitoring coverage (recall the east-west blind spots from module 11).
- **It informs risk management.** Pentest results are an input to the organisation's risk register
  (module 33): confirmed, demonstrated risks are far more actionable than theoretical ones.

In short: the tester's job does not end at "I got in." It ends when the finding is understood,
prioritised, fixed, verified, and — ideally — made detectable. That hand-off, powered by a clear report,
is what the client paid for.

---

## Key takeaways

- A **penetration test** is an *authorized, scoped, time-boxed* simulation of a real attack, done to
  find weaknesses, demonstrate their impact, and report them so they can be fixed. **Authorization,
  methodology, and reporting** — not tools — are what separate it from criminal hacking.
- It differs from a **vulnerability scan** (automated, breadth, potential issues) and a **red team**
  (stealthy, tests detection). A scanner finds; a tester confirms, prioritises, and proves impact.
- The **lifecycle** runs pre-engagement → recon → scanning/enumeration → vulnerability analysis →
  exploitation → post-exploitation → reporting → remediation/retest, and it *loops* as each new foothold
  opens a new vantage point.
- Recognise the standards at an awareness level: **PTES** (process), **OSSTMM** (metrics), **NIST
  SP 800-115** (official guide), **OWASP WSTG/MASTG** (web/mobile checklists), **MITRE ATT&CK** (TTP
  vocabulary). Following one makes a test repeatable, complete, and defensible.
- Classify an engagement by **knowledge** (black/grey/white box), **vantage** (external/internal), and
  **target** (network/web/wireless/social/cloud/physical).
- **Documentation and evidence** run through the whole engagement; treat extracted client data as a toxic
  asset and handle it per the RoE.
- A **good report** serves two audiences: an executive summary in business-risk language, and technical
  findings with title, severity (CVSS-backed), affected asset, description, impact, reproduction steps,
  and remediation. Severity is `impact × ease`, and it must be justified.
- Findings feed the defender's **vulnerability-management** cycle: ticket, prioritise, fix, **retest**,
  and make detectable. A pentest that changes nothing was a waste.

---

## Further reading

- PTES — Penetration Testing Execution Standard: <http://www.pentest-standard.org/>
- NIST SP 800-115, *Technical Guide to Information Security Testing and Assessment*: <https://csrc.nist.gov/pubs/sp/800/115/final>
- OSSTMM — Open Source Security Testing Methodology Manual (ISECOM): <https://www.isecom.org/OSSTMM.3.pdf>
- OWASP Web Security Testing Guide (WSTG): <https://owasp.org/www-project-web-security-testing-guide/>
- OWASP Mobile Application Security (MASTG / MASVS): <https://owasp.org/www-project-mobile-app-security/>
- OWASP Penetration Testing / Risk Rating Methodology: <https://owasp.org/www-community/OWASP_Risk_Rating_Methodology>
- FIRST — Common Vulnerability Scoring System (CVSS) specification & calculator: <https://www.first.org/cvss/>
- MITRE CWE — Common Weakness Enumeration: <https://cwe.mitre.org/>
- MITRE ATT&CK — Enterprise tactics & techniques: <https://attack.mitre.org/>
- NIST SP 800-40 Rev. 4, *Guide to Enterprise Patch Management Planning* (feeds remediation): <https://csrc.nist.gov/pubs/sp/800/40/r4/final>
- SANS, *Writing a Penetration Testing Report* (white paper): <https://www.sans.org/white-papers/33343/>
