# Report Writing for Penetration Testers

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 02 · Level 200 (OSCP)

> Official description: *Craft clear, actionable reports to detail security vulnerabilities, their
> potential impact, and step-by-step remediation guidance.*

Module 01 made the case that **authorization and documentation are the engagement**, and had you
produce a scoped engagement note and a single structured finding. This module is the other half of
that claim: the report is the only artifact of a penetration test that survives the engagement. The
shells you popped are gone when the lab resets; the report is what the client reads, budgets against,
hands to engineering, shows an auditor, and remembers you by. A brilliant compromise written up badly
is, to the client, a weak engagement. At OSCP level this is not optional polish — the exam is graded
**from your report**, and findings you cannot clearly document do not earn their points.

We assume you can already run the attacks (later modules teach those). This module is about turning
the evidence you gathered into something a reader can act on: who it is for, how it is structured, how
to write a finding another engineer can reproduce, how to score severity with CVSS so your "High" and
my "High" mean the same thing, how to take notes *during* the engagement so the write-up is assembly
rather than archaeology, and the mistakes that quietly sink otherwise good reports.

## Learning objectives

By the end of this module you should be able to:

1. State the **purpose** of a penetration test report and tailor its sections to its two main
   **audiences** — executives who decide, and engineers who fix.
2. Lay out a report in the **standard structure** (executive summary, methodology, findings,
   evidence, remediation, appendices) and say what belongs in each part and what does not.
3. Write a **single finding** that another tester can reproduce from your words alone: title, risk
   rating, affected asset, description, impact, numbered reproduction steps, evidence, and
   actionable remediation.
4. Score a finding with **CVSS v3.1**: build a base-metric vector, compute the base score by hand and
   by tool, and map it to the correct severity band.
5. Keep **engagement notes** that are timestamped, attributable and complete enough to rebuild any
   finding weeks later.
6. Recognise and avoid the **common reporting mistakes** (tool output dumped as findings, vague
   impact, missing reproduction, inconsistent ratings, copy-paste remediation).

## Background

### Why the report exists, and who reads it

A penetration test produces exactly one deliverable the client keeps: the report. Its job is to let
the organisation **make decisions and fix things**. Everything in the document should serve one of
those two verbs. If a sentence helps nobody decide and nobody fix, it is noise.

That immediately tells you the report has (at least) two readers who want almost opposite things:

| Reader | Cares about | Reads | Judges the finding by |
|--------|-------------|-------|-----------------------|
| **Executive / risk owner** | Business risk, cost, "are we exposed?" | Executive summary, risk ratings, the findings table | Impact and severity, in plain language |
| **Engineer / sysadmin** | What exactly is broken and how to fix it | The individual findings, reproduction steps, remediation | Whether they can reproduce and close it |

The executive will likely read only the first two pages. The engineer will skip those and live in the
findings. A good report serves both without making either wade through the other's material — which is
exactly why the **executive summary** is separated from the **technical findings**. Write the summary
so a non-technical decision-maker understands the risk; write the findings so an engineer who has
never met you can reproduce and close each one.

A third, often forgotten reader is **future-you (or a colleague) during retest**. Months later someone
reopens the report to verify a fix. If the finding cannot be reproduced from the report, the retest
stalls — which is another reason reproduction steps are not optional.

### The standard report structure

Reports vary by firm, but almost every professional pentest report has these parts, in this order:

```
1. Executive summary        <- for decision-makers; plain language, business risk
2. Scope & methodology      <- what was tested, when, how, what was NOT tested
3. Findings summary         <- table: every finding, its severity, at a glance
4. Detailed findings        <- one entry per finding; the technical core
5. Remediation summary      <- prioritised "what to fix first" roadmap
6. Appendices               <- raw tool output, long evidence, wordlists, methodology detail
```

What belongs where:

- **Executive summary** — one page, no jargon. What was tested, the overall posture in a sentence or
  two, the headline risks, and a count of findings by severity. A manager should be able to read only
  this and know whether to be worried and roughly where the money goes. No commands, no CVE numbers,
  no screenshots of a shell.
- **Scope & methodology** — the in-scope targets, the testing window, the rules of engagement, and
  the approach (the lifecycle from Module 01: recon → enumeration → exploitation → post-ex). Crucially
  it also states **limitations**: what you did *not* get to, so "not reported" is never mistaken for
  "not present". A test with no stated limitations is lying.
- **Findings summary** — a single table of all findings with severity and a one-line title, sorted
  worst-first. This is the page engineers triage from.
- **Detailed findings** — the heart of the report, one entry per issue (structure below). Everything
  needed to understand, reproduce, rate and fix the issue lives here.
- **Remediation summary** — turns the findings into a plan: fix these three this week, these next
  quarter. Decision-makers prioritise from here.
- **Appendices** — the bulky evidence: full Nmap output, long request/response pairs, scripts you
  wrote. Keep it out of the findings so the findings stay readable, but keep it *in the report* so the
  work is reproducible.

### Anatomy of a single finding

A finding is a small report in its own right. Every finding should contain these fields. (The lab's
template and the grader enforce exactly this set.)

| Field | What it answers | Audience |
|-------|-----------------|----------|
| **Title** | What is this, in one line? | Both |
| **Severity** | How bad is it? (Critical/High/Medium/Low/Info) | Executive |
| **CVSS vector & score** | How was the severity derived, reproducibly? | Both |
| **Affected asset / location** | *Where* exactly — host, URL, parameter, port | Engineer |
| **Description** | *What* the weakness is and *why* it exists | Both |
| **Impact** | *So what?* What can an attacker actually do? | Executive |
| **Steps to reproduce** | Exact, numbered steps to trigger it again | Engineer |
| **Evidence** | Proof it is real — request/response, command output, screenshot | Both |
| **Remediation** | *Specifically* how to fix it, not "patch it" | Engineer |
| **References** | CWE, vendor advisory, OWASP, ATT&CK | Engineer |

Two of these fields are where most findings fail, so they get their own treatment below:
**reproduction steps** and **impact vs. description**.

#### Reproduction steps that actually reproduce

The test of a reproduction section: *could a competent engineer who has never seen your target trigger
the issue using only your words?* Make the steps numbered, start from a known state ("logged out, from
the attacker host"), give the **exact** request or command (copy-pasteable, with the real URL and
parameter), and state the **observable result** that confirms success. "I sent a malicious request and
got command execution" is not reproducible. This is:

```
1. From the attacker host, with no authentication, send:
   curl -s "http://TARGET/diag/ping?host=127.0.0.1;id"
2. Observe the response body contains the output of `id`, e.g.:
   uid=0(root) gid=0(root) groups=0(root)
   => the `host` parameter is concatenated into a shell command, so `;id` runs as a second command.
```

Note the result is *observable and specific* ("the response contains `uid=0(root)`"), which is also
what the lab grader looks for, and what makes a finding testable at retest.

#### Impact is not description

- **Description** says *what the weakness is*: "The `host` parameter of `/diag/ping` is concatenated
  into an OS command without sanitisation (OS command injection, CWE-78)."
- **Impact** says *what it lets an attacker do, in business terms*: "An unauthenticated attacker can
  run arbitrary commands as root on the web server, enabling full compromise of the host, theft of any
  data it can reach, and use of the server as a foothold into the internal network."

Executives read impact. "XSS was found" means nothing to them; "an attacker can hijack an
administrator's session and change bank details" does. Always answer *so what?*

### Risk ratings and CVSS v3.1

Severity words like "High" are meaningless unless everyone derives them the same way. The industry
standard for that is **CVSS** (Common Vulnerability Scoring System). At OSCP level you need CVSS v3.1
**base metrics** — the intrinsic qualities of a vulnerability, independent of your environment or the
day's threat.

The base score is built from eight metrics, written as a **vector string**:

```
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
         |    |    |    |    |    |    |    |
         |    |    |    |    |    |    |    +-- Availability impact  (N/L/H)
         |    |    |    |    |    |    +------- Integrity impact     (N/L/H)
         |    |    |    |    |    +------------ Confidentiality impact (N/L/H)
         |    |    |    |    +----------------- Scope               (U unchanged / C changed)
         |    |    |    +---------------------- User Interaction    (N none / R required)
         |    |    +--------------------------- Privileges Required (N / L / H)
         |    +-------------------------------- Attack Complexity   (L low / H high)
         +------------------------------------- Attack Vector       (N network / A adjacent / L local / P physical)
```

Reading the eight metrics, in plain questions:

- **Attack Vector (AV)** — how "far" can the attacker be? Across the internet (N), same LAN (A), local
  shell (L), or physical access (P)? Remote is worse.
- **Attack Complexity (AC)** — does exploitation just work (L), or need special conditions you don't
  control (H)?
- **Privileges Required (PR)** — none (N), a normal user (L), or admin (H)?
- **User Interaction (UI)** — can the attacker act alone (N), or must a victim click something (R)?
- **Scope (S)** — does the impact stay in the vulnerable component (U), or break out and affect other
  components, e.g. the whole host or other tenants (C)?
- **Confidentiality / Integrity / Availability (C/I/A)** — how much can the attacker read / change /
  disrupt? None, Low, or High each.

The metrics feed a fixed formula to a **base score 0.0–10.0**, which maps to a severity band:

| Base score | Severity |
|------------|----------|
| 0.0 | None |
| 0.1 – 3.9 | Low |
| 4.0 – 6.9 | Medium |
| 7.0 – 8.9 | High |
| 9.0 – 10.0 | Critical |

You do not have to memorise the arithmetic — use the FIRST CVSS calculator, or the lab's grader, which
implements the official v3.1 formula — but you *must* be able to justify each metric choice. Graders,
clients and teammates will question a rating; "C:H because command output returns the contents of any
file the web user can read" is a defensible answer, "it felt like a High" is not.

Worked example (the lab's primary finding — unauthenticated OS command injection returning output as
root):

- Reachable over the network → **AV:N**. No special conditions → **AC:L**. No login needed → **PR:N**.
  No victim needed → **UI:N**. Impact confined to the host component → **S:U**. Full read, write and
  denial on the host → **C:H / I:H / A:H**.
- Vector `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` → base score **9.8 → Critical**.

One caveat to state in the report: CVSS base score measures the *vulnerability*, not your *client's
risk*. A Critical on an isolated lab box may matter less than a Medium on the internet-facing billing
server. Report the CVSS base score for consistency, but let the written **impact** and the remediation
priority carry the business context.

### Note-taking during the engagement

The report is only as good as the notes behind it. The write-up should be *assembly*, not an attempt
to remember three days later which host gave you that hash. Good engagement notes are:

- **Timestamped** — every significant action with a time. This reconstructs the timeline, proves you
  stayed in the window, and lets a blue team correlate your activity with their alerts.
- **Attributable to a target** — every note tagged with the host/IP/URL it concerns, so notes sort
  cleanly into findings later.
- **Command-and-output** — record the *exact* command you ran and the output you got, not a paraphrase.
  This is the raw material of reproduction steps and evidence. Tools like `script`, `tmux` logging, or
  a terminal that saves scrollback make this cheap.
- **Evidence-linked** — when you take a screenshot or save a response, note the filename next to the
  action, so evidence maps to findings.
- **Scope-aware** — if you notice something out of scope, note it and *stop*; the note becomes a line
  in the report's limitations or recommendations, not an excuse to keep poking.

A practical format is one running log file per engagement plus a folder of evidence files:

```
notes.md         # running, timestamped log: [time] target -- command -> result (evidence: file)
evidence/        # req-ping-injection.txt, resp-ping-injection.txt, screenshot-admin.png, ...
```

The lab gives you a set of raw notes in roughly this shape and asks you to turn them into a finding —
which is exactly the real workflow.

### Common reporting mistakes

| Mistake | Why it is bad | Fix |
|---------|---------------|-----|
| **Dumping tool output as a finding** | A raw Nessus/Nmap paste is data, not a finding; it has no impact, no reproduction you wrote, no tailored fix | Write the finding in your own words; put the raw output in an appendix as evidence |
| **Vague impact** ("this is dangerous") | Executives can't prioritise it; it reads as filler | State concretely what an attacker gains, in business terms |
| **No / unreproducible steps** | Engineering can't confirm or close it; retest fails | Numbered, exact, copy-pasteable steps from a known state, with the observable result |
| **Inconsistent severity** | Two similar issues rated differently destroys trust in every rating | Derive every severity from a CVSS vector and show the vector |
| **Copy-paste remediation** ("apply patches", "sanitise input") | Not actionable; engineer still has to figure out what to do | Name the specific control: parameterise this query, drop this privilege, use `subprocess` with an argument list, disable this endpoint |
| **False positives / unverified claims** | One wrong finding makes the client doubt all of them | Only report what you demonstrated; mark unconfirmed items clearly as such |
| **Leaking live secrets in the report** | The report itself becomes a liability | Redact captured passwords/tokens to what proves the point; never paste full credentials |
| **No limitations / scope statement** | "Not in report" is read as "not vulnerable" | State what you did not test and why |

## Technique walkthroughs

This is a writing module, so the "techniques" are repeatable *authoring* procedures.

### Walkthrough 1 — Turn raw notes into a structured finding

**What:** convert a pile of timestamped notes and artifacts into one finding entry.
**Why it works:** the finding template forces every question a reader asks (what, where, so what, how
to reproduce, how to fix) to be answered once, in a predictable place.

1. **Group notes by issue.** Read the raw notes and separate lines by the vulnerability they concern.
   Each distinct issue becomes one finding.
2. **Pick the asset and the title.** From the grouped notes, name the exact location (host, URL,
   parameter) and write a one-line title: `<weakness> in <location>`.
3. **Write the description** — what the weakness is and why it exists (name the class and CWE).
4. **Write the impact** — the *so what*, in business terms.
5. **Reconstruct reproduction steps** from the command-and-output notes. Number them, start from a
   known state, make every command copy-pasteable, end with the observable result.
6. **Attach evidence** — point to the saved request/response/screenshot that proves it.
7. **Score it** — build the CVSS vector (Walkthrough 2), compute the score, set the severity band.
8. **Write remediation** — the specific control that removes the root cause.

### Walkthrough 2 — Build and compute a CVSS v3.1 base vector

**What:** derive a defensible severity from the finding's facts.
**Why it works:** a fixed set of questions removes opinion from the rating.

1. Answer the eight base-metric questions (AV, AC, PR, UI, S, C, I, A) from the finding's facts, each
   with a one-line justification you could defend.
2. Write the vector string: `CVSS:3.1/AV:?/AC:?/PR:?/UI:?/S:?/C:?/I:?/A:?`.
3. Compute the base score — with the FIRST CVSS calculator, or run the lab's `grader.py`, which
   implements the official formula and prints the score and band.
4. Record *both* the vector and the score in the finding, and keep the one-line justifications in your
   notes in case the rating is challenged.

### Walkthrough 3 — Write the executive summary last

**What:** the one-page, jargon-free summary of posture and headline risk.
**Why it works:** you can only summarise findings you have already written; drafting it last keeps it
honest and consistent with the detail.

1. After the detailed findings are done, count them by severity.
2. State what was tested and the overall posture in one or two plain sentences.
3. List the two or three headline risks in business language (impact, not mechanism).
4. End with the count-by-severity and a pointer to the remediation summary.
5. Reread it as a non-technical manager: any word they would not know is a word to cut or explain.

## Tools reference

Reporting leans on text tools and one scoring tool rather than exploit tooling.

| Tool | Use | One-line example |
|------|-----|------------------|
| **FIRST CVSS v3.1 calculator** | Compute a base score from a vector | Open the calculator, click the metrics, read the score (https://www.first.org/cvss/calculator/3.1) |
| **`grader.py`** (this lab) | Check a finding/report against a rubric and recompute the CVSS score | `python3 -I grader.py finding.md report.md` |
| **`script`** | Record a terminal session verbatim for notes/evidence | `script -q engagement.log` |
| **`tee`** | Save a command's output to an evidence file while still seeing it | `nmap -sV target \| tee evidence/nmap.txt` |
| **`pandoc`** | Convert Markdown findings to PDF/HTML for delivery | `pandoc report.md -o report.pdf` |
| **A screenshot tool** (e.g. `flameshot`, `gnome-screenshot`) | Capture visual proof | `flameshot gui -p evidence/` |
| **Markdown + a template** | Write findings in a consistent, diffable, version-controllable format | fill in `templates/finding-template.md` |

## Common pitfalls

- **Writing the report after the engagement, from memory.** You will forget the exact command and the
  exact output. Take command-and-output notes as you go; the write-up should be assembly.
- **Confusing CVSS base score with client risk.** The base score rates the vulnerability. Carry the
  business context in the impact text and the remediation priority, not by fudging the metrics.
- **Guessing CVSS metrics.** Each metric has a concrete meaning. If you cannot justify PR:N, it might be
  PR:L — that changes the score. Decide from facts, not vibe.
- **Over-redacting or under-redacting evidence.** Show enough to prove the finding; never paste a live,
  reusable credential or full customer data into the report.
- **One finding per tool line.** A scanner's 200 "findings" are usually a handful of real issues plus
  noise. Consolidate and verify; do not transcribe the scanner.
- **Severity inflation.** Rating everything Critical to seem thorough trains the client to ignore your
  ratings. Reserve Critical for findings that genuinely warrant it.

## Detection and mitigation

The report *is* the remediation deliverable, so the defensive angle here is writing the remediation and
detection guidance well — this is the part engineering actually consumes.

- **Remediation must name the control, and prefer root cause.** For the lab's command-injection
  finding, "sanitise input" is weak; "do not pass user input to a shell — resolve the host yourself and
  call the OS with an argument list (`subprocess.run(["ping","-c","1",host])`, no `shell=True`), and
  validate `host` against an allowlist / IP format" is actionable. Offer a quick mitigation (disable or
  firewall the `/diag` endpoint) *and* the durable fix.
- **Give detection guidance where you can.** A good finding tells the blue team how they *would have*
  caught the attack: e.g. web-server logs showing shell metacharacters (`;`, `|`, `` ` ``, `$()`) in
  the `host` parameter, or the web process unexpectedly spawning child processes — useful as a
  detection rule (map it to MITRE ATT&CK where relevant, e.g. T1190 Exploit Public-Facing Application).
- **Prioritise.** The remediation summary should order fixes by severity and effort so the client fixes
  the Critical internet-facing issue before the Low informational one.

## Key takeaways

- The **report is the deliverable**; everything you did is only as valuable as what the report conveys.
  At OSCP level the exam is graded from it.
- Write for **two audiences**: executives (summary, risk, impact in business terms) and engineers
  (findings, reproduction, specific remediation). The structure separates them on purpose.
- A **finding** must let a stranger reproduce the issue: title, severity, CVSS vector, location,
  description, impact, numbered steps with observable result, evidence, specific remediation.
- Use **CVSS v3.1 base metrics** so every severity is derived the same way and defensible; carry the
  business context in the impact and the priority, not in fudged metrics.
- **Notes make the report.** Timestamped, target-tagged, command-and-output notes turn the write-up
  into assembly.
- Avoid the classic mistakes: dumped tool output, vague impact, missing reproduction, inconsistent
  ratings, copy-paste remediation, leaked secrets, no stated limitations.

## Further reading

- FIRST, *CVSS v3.1 Specification Document* and *User Guide* — https://www.first.org/cvss/v3.1/specification-document
- FIRST, *CVSS v3.1 Calculator* — https://www.first.org/cvss/calculator/3.1
- NIST, *NVD CVSS v3 documentation* — https://nvd.nist.gov/vuln-metrics/cvss
- MITRE CWE — CWE-78: Improper Neutralization of Special Elements used in an OS Command — https://cwe.mitre.org/data/definitions/78.html
- OWASP, *WSTG — Reporting* guidance and *Testing Guide* — https://owasp.org/www-project-web-security-testing-guide/
- MITRE ATT&CK — T1190: Exploit Public-Facing Application — https://attack.mitre.org/techniques/T1190/
- NIST SP 800-115, *Technical Guide to Information Security Testing and Assessment* — https://csrc.nist.gov/pubs/sp/800/115/final
- PTES, *Reporting* section of the Penetration Testing Execution Standard — http://www.pentest-standard.org/
