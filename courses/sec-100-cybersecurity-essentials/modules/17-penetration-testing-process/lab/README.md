# Lab: Penetration Testing Process

Course: SEC-100 (Cybersecurity Essentials) · Module 17 · Level 100

## Goal

Do the *process* work of a penetration test — the part that has nothing to do with popping a shell and
everything to do with being a professional. You are handed a **fictional engagement package** for a
grey-box external web-app test (`scope.md`), a set of the tester's messy **raw notes** (`findings.md`),
and a **CVSS reference** (`cvss.md`). You will:

1. Put a shuffled set of pentest activities into the correct lifecycle phase.
2. Triage each raw finding into a severity band and justify it.
3. Catch a scope / authorization problem in a given scenario.
4. Turn one raw note into a proper, report-ready **finding** using the report template.
5. Write a plain-language **executive summary** for leadership.

This is entirely offline and local — **no targets, no network, no attacking.** Every target in the
package is fictional (documentation-range addresses); you never touch anything. You record machine-gradable
answers in `answers.txt`, write two short deliverable files, and grade yourself with `check.py`.

## Requirements

- Python 3 (any recent 3.x) for the checker — standard library only, nothing to install.
- A text editor to fill in `answers.txt` and to write two new files (`finding-writeup.md`,
  `exec-summary.txt`).
- No internet access, no Docker, no VM. Everything is paper-and-pencil reasoning plus writing.

You do **not** need the answers to solve these; everything is in `content.md` plus the lab files.

## Files in this lab

| File | What it is |
|------|------------|
| `scope.md` | The fictional "Northwind Outfitters" engagement package: goals, scope, RoE, authorization |
| `findings.md` | The tester's raw, unpolished notes — six findings (RF-1 … RF-6) to triage |
| `cvss.md` | A simplified CVSS severity-band reference for the triage exercise |
| `report-template.md` | The report template (executive summary + technical finding) to write into |
| `answers.txt` | Your answer sheet for the machine-graded parts (fill in after each `=`) |
| `check.py` | Grades `answers.txt` and your two written files (stdlib only); no walkthrough inside |

## Setup

```bash
# 1. Read the engagement package and the raw notes
less scope.md
less findings.md
less cvss.md

# 2. Open the answer sheet and fill it in as you work
$EDITOR answers.txt

# 3. Grade yourself at any time
python3 check.py
```

---

## Exercises

Work in order. Record each answer in `answers.txt` (or in the named file) and re-run `python3 check.py`.
The success condition for each exercise is: **the checker marks its item(s) `[OK]`.**

### Exercise 1 — Order the phases (easy)

Below are eight engagement activities in a scrambled order. Each belongs to exactly one phase of the
penetration-testing lifecycle. Assign each a **phase number 1–8**:

> 1 Pre-engagement · 2 Reconnaissance · 3 Scanning & enumeration · 4 Vulnerability analysis ·
> 5 Exploitation · 6 Post-exploitation · 7 Reporting · 8 Remediation & retest

| Letter | Activity |
|--------|----------|
| **A** | Escalate from the web-app's service account to `root` on the compromised host |
| **B** | Sign the authorization letter and agree the testing window and scope |
| **C** | Run an Nmap port-and-service scan against the in-scope hosts |
| **D** | Deliver the written report and walk the client through the findings |
| **E** | Use the confirmed SQL injection to extract a single customer record as proof |
| **F** | Collect the target's public DNS records and employee names from the website |
| **G** | Cross-reference the discovered `Apache 2.4.29` version against known CVEs |
| **H** | Re-test the fixes after the client remediates the reported issues |

- **Task:** fill in `phase_A` … `phase_H` in `answers.txt` with the phase number for each.
- **Hint:** the phases have a dependency order — you cannot analyse vulnerabilities before you have
  enumerated services, and nothing happens before authorization. See "The engagement lifecycle" in
  `content.md`.
- **Success:** the eight `phase_*` keys are `[OK]`.

### Exercise 2 — Triage the raw findings (medium)

Open `findings.md`. It holds six raw findings (RF-1 … RF-6). Using `cvss.md`, assign each one a severity
band: `critical`, `high`, `medium`, `low`, or `informational`.

- **Task:** fill in `sev_rf1` … `sev_rf6` in `answers.txt`.
- **Hint:** severity ≈ *impact × ease of exploitation*. For each finding ask the two questions in
  `cvss.md`: how bad is it if abused (C/I/A), and how easy is it to abuse (reachable from the internet?
  needs auth? needs a victim to click? just information)? An unauthenticated, remote, trivial flaw that
  dumps sensitive data is Critical; a pure information banner is Informational.
- **Success:** the six `sev_*` keys are `[OK]`.

### Exercise 3 — Spot the scope / authorization problem (medium)

**Scenario.** It is day two of the Northwind engagement. While doing reconnaissance you notice that
`www.northwind.example` (the marketing site — it *looks* like it obviously belongs to the client)
resolves to `198.51.100.50`. A quick look suggests it runs an old, juicy-looking CMS that would probably
be easy to break into. A junior colleague says: *"It's clearly Northwind's own site — same company, same
brand — let's just test that too while we're here. The window's still open."*

Answer two multiple-choice questions in `answers.txt`.

**`scope_q1` — What is the authorization problem here?**
- A. There is no problem; it's the same company, so it's covered.
- B. The only problem is that it falls outside the agreed testing window.
- C. `www.northwind.example` is **out of scope**, and it is hosted on **third-party infrastructure**
  Northwind does not own — so Northwind cannot authorize testing it even if it wanted to.
- D. The only problem is that the CMS might be fragile and testing could cause an outage (a DoS-rule
  issue).

**`scope_q2` — What is the correct action?**
- A. Test it quickly before the window closes, since it's the same brand.
- B. Test it, but leave it out of the report to avoid awkward questions.
- C. **Do not test it.** Note the observation, and raise it with the client to seek separate, *written*
  authorization (and the hosting provider's permission) before any testing of that asset.
- D. Have the junior colleague test it instead, so it's not on your account.

- **Task:** fill in `scope_q1` and `scope_q2` with a single letter each.
- **Hint:** re-read Section 2 of `scope.md` (note what it says about `www.northwind.example`) and
  "Authorization: the line that makes it legal" in `content.md`. Who is allowed to authorize testing of
  an asset? Does a company own every asset that carries its brand/domain?
- **Success:** `scope_q1` and `scope_q2` are `[OK]`.

### Exercise 4 — Write up one finding properly (hard)

Turn the raw note **RF-1** (the SQL injection) from `findings.md` into a professional, report-ready
finding. Copy the "Technical finding" block from `report-template.md` into a **new file named
`finding-writeup.md`** in this directory, and fill in every section:

- **Title** (short and specific), **Severity** (with the right band — see Exercise 2), **Affected
  asset(s)**, **Description**, **Impact** (in business terms), **Reproduction steps** (numbered, with the
  payloads from the notes), and **Remediation** (a concrete fix plus a reference such as a CWE or OWASP
  WSTG ID).
- **Task:** write `finding-writeup.md`. Base it only on what RF-1's notes and `content.md` give you.
- **Hint:** "What makes a good report" and the worked skeleton in "Technique walkthroughs → Writing up a
  finding properly" in `content.md` show exactly what each section should contain. The parameterised-query
  remediation and `CWE-89` reference are a good start.
- **Success:** the checker's **Exercise 4** item is `[OK]` — it confirms `finding-writeup.md` exists and
  contains every required section (title, severity, affected, description, impact, reproduction,
  remediation), describes the SQL injection, and carries the correct (Critical) severity. The checker
  does not grade your prose — the model write-up in the answers is there to compare against.

### Exercise 5 — Write the executive summary (hard, capstone)

Write the engagement's **executive summary** — the part leadership reads — in a **new file named
`exec-summary.txt`** in this directory. Use the engagement package for the facts (firm, client, scope,
dates) and your Exercise 2 triage for the counts.

- **Task:** one or two short paragraphs covering: what was tested and when (scope + dates), the overall
  risk rating, how many findings by severity, and the single most important issue — framed as **business
  risk**, not technique. No tool names, no payloads.
- **Hint:** compare the "weak" vs "strong" examples in "Technique walkthroughs → Writing an executive
  summary" in `content.md`. Say *"an unauthenticated attacker on the internet could retrieve the entire
  customer database"*, not *"SQLi in the q parameter."*
- **Success:** the checker's **Exercise 5** item is `[OK]` — it confirms `exec-summary.txt` exists and is
  of reasonable length (≥ 60 words). Quality is judged against the model summary in the answers, since a
  checker cannot grade writing; the real success condition is that an executive could read only your
  paragraph and decide what to fund.

---

## Scoreboard

Run the checker to see everything at once:

```bash
python3 check.py
```

A full pass is `Score: 18/18 correct.` (eight phase items, six severities, two scope answers, the finding
write-up, and the executive summary).

## Teardown

This lab writes nothing outside this directory and starts no services, so there is nothing to tear down.
To reset to a blank slate, clear your entries in `answers.txt` and delete the two files you created:

```bash
rm -f finding-writeup.md exec-summary.txt
```

Keep them if you want them as writing samples — they are yours. `scope.md`, `findings.md`, `cvss.md`,
`report-template.md` and `check.py` are the lab's and should be left as-is.
