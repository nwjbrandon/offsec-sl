# Lab: Cybersecurity Frameworks and Standards

Course: SEC-100, Module 02

## Goal

Read a realistic (fictional) organization, then do the core job this module teaches: look at real
security problems and point to the right part of the right framework. You will classify the key
vocabulary, map a set of security gaps onto the **NIST CSF 2.0** functions and the **CIS
Controls**, decide which **framework / standard / regulation** fits each business situation, and
reason about the difference between **compliance** and **security**.

This is a paper exercise. There is **no infrastructure, no network, and nothing to install** beyond
a standard Python 3 (only used to grade yourself). It runs entirely offline on your own machine.

## Requirements

- Any computer with **Python 3.8+** (standard library only — no `pip install`, no internet).
- A text editor.
- The module `content.md` open for reference. Everything you need to answer is in it.

## Files in this directory

| File | Purpose |
|------|---------|
| `scenario.md` | The NimbusClinic organization profile, its security gaps, and the situations |
| `answers.txt` | Template you fill in (`KEY=VALUE` lines) |
| `check.py` | Offline self-grader. Expected answers are stored only as salted hashes, so it confirms a correct answer but never reveals one |
| `README.md` | This file |

## Setup

No containers or services. Just:

```bash
cd lab
python3 --version        # confirm Python 3.8+ is present
less scenario.md         # read the organization and its gaps
```

Then open `answers.txt` in your editor and fill in the value after each `=`. Case and spacing do
not matter (`PR`, `pr`, ` Pr ` all work; `ISO 27001` and `ISO/IEC 27001` both work).

Check your work at any time:

```bash
python3 check.py answers.txt
# or, hardened:
python3 -I check.py answers.txt
```

The grader prints `[PASS]`, `[FAIL]`, or blank per item, a per-exercise score, and a total.

```
+-----------------------------------------------------------+
|  scenario.md  --read-->  you  --fill-->  answers.txt      |
|                                              |             |
|                                              v             |
|                                   python3 check.py  --> score
+-----------------------------------------------------------+
```

## Exercises

Read `scenario.md` first. Work the exercises in order; each builds on the last.

### Exercise 1 — Name the thing (vocabulary)

For each of the eight items in `answers.txt` keys `1a`–`1h`, decide whether it is a **Control (C)**,
a **Framework (F)**, a **Standard (S)**, or a **Regulation (R)**.

**Success condition:** all of `1a`–`1h` show `[PASS]`.

### Exercise 2 — Map gaps to NIST CSF functions

For each NimbusClinic gap **G1–G8** in `scenario.md`, choose the single NIST CSF 2.0 function it
most belongs to: **GV, ID, PR, DE, RS, or RC**. Enter them under keys `2.G1`–`2.G8`.

**Success condition:** all of `2.G1`–`2.G8` show `[PASS]`.

### Exercise 3 — Map gaps to CIS Controls

For each gap **G1–G8**, choose the number (1–18) of the single best-fitting **CIS Control v8**.
One of the gaps is really a leadership/governance problem that no single CIS Control addresses
cleanly — for that one, answer `0`. Enter answers under keys `3.G1`–`3.G8`.

**Success condition:** all of `3.G1`–`3.G8` show `[PASS]`.

### Exercise 4 — Which framework, standard, or regulation applies?

For each business situation **S1–S6** in `scenario.md`, name the framework / standard / regulation
that fits (for example: HIPAA, GDPR, PCI DSS, SOC 2, ISO 27001, NIST CSF). Enter answers under keys
`4.S1`–`4.S6`.

**Success condition:** all of `4.S1`–`4.S6` show `[PASS]`.

### Exercise 5 — Compliance is not security

For each situation **Sc1–Sc3** in `scenario.md`, decide whether it describes a company that is
**(A) compliant but insecure**, **(B) secure but not compliant**, or **(C) both**. Enter answers
under keys `5.Sc1`–`5.Sc3`.

**Success condition:** all of `5.Sc1`–`5.Sc3` show `[PASS]`.

### Exercise 6 — Capstone: advise NimbusClinic

Combine everything. Answer the three capstone questions in `answers.txt` (`6a`, `6b`, `6c`):

- `6a` — Given that NimbusClinic is small, which **CIS Implementation Group** should it start with?
- `6b` — Which free, high-level framework should it use as the "home" to organize the whole program
  and report status to the board?
- `6c` — If NimbusClinic can fund fixing only **one** gap this quarter, which single gap
  (G1–G8) is the most foundational "you cannot secure what you cannot see" place to start? (Hint:
  think about which CIS Control is numbered first, and why.)

Then, on paper (not graded), write three or four sentences recommending an adoption plan for
NimbusClinic: which obligations are non-negotiable, which "home" framework organizes the work, and
how CIS Implementation Groups let the team start small. This is the real deliverable a junior
analyst would hand to a manager.

**Success condition:** `6a`, `6b`, `6c` all show `[PASS]`, and you have written your short
recommendation.

### Overall success

```bash
python3 check.py answers.txt
```

shows **`TOTAL: 36/36 correct`** and **`SUCCESS`**.

## Teardown / reset

Nothing was installed or started, so there is nothing to tear down. To reset the lab, just blank
out the values in `answers.txt` again (or `git checkout -- answers.txt` if you are in the repo).
Delete any scratch copies you made. Done.
