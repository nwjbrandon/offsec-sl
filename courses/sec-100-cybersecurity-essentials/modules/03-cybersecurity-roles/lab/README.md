# Lab: Cybersecurity Roles

Course: SEC-100 (Cybersecurity Essentials) · Module 03 · Level 100 (OSCC-SEC)

## Goal

Build an accurate mental map of the cybersecurity field by doing three things: **assign real
work to the role that owns it**, **classify roles by lane** (operational / engineering /
governance), and **map yourself** to a role and a realistic skill-and-certification path. There is
nothing to hack and nothing to install beyond Python — this lab is entirely offline and reinforces
the concepts in `content.md`.

## Requirements

- Any computer with **Python 3.8+** (only the standard library is used). Check with `python3 --version`.
- A text editor.
- `content.md` for this module, open for reference. Everything you need to answer is in it.
- Time: 45-75 minutes.

No network, no containers, no VMs, no cloud account.

## Files in this lab

| File | Purpose |
|------|---------|
| `scenario.md` | The exercises: tasks to assign, roles to classify, an incident, and two written reflections. |
| `answers_template.txt` | Copy this to `answers.txt` and fill it in. |
| `check.py` | Offline checker (stdlib only) for Parts A, B, and C. It stores expected answers as hashes, so it tells you *whether* you are right, never *what* the answer is. |

## "Network" diagram

There is no network. The thing you are mapping is an organisation chart — see the ASCII org chart
and the "how the roles pass work to each other" diagram in `content.md`. Keep both open as you work.

## Setup

```bash
cd <this lab directory>
python3 --version                 # confirm 3.8+
cp answers_template.txt answers.txt
```

Then open `scenario.md` and `answers.txt` side by side. Use **only** the role tokens listed at the
top of `scenario.md`; the checker normalises case, spaces, and underscores to hyphens, but it does
not know synonyms, so `incident response` will not match where `dfir` is expected.

## Exercises

Work them in order; each builds on the understanding from the one before. Record answers in
`answers.txt` for Parts A-C and in your own notes for Parts D-E.

### Exercise 1 — Assign the work (Part A)

In `scenario.md` Part A there are 12 real-world tasks (T01-T12). For each, decide the single role
that would **own** it and record it under `[tasks]` in `answers.txt`.

**Success condition:** `python3 check.py answers.txt` reports **Part A: PASS (12/12)**.

### Exercise 2 — Sort the lanes (Part B)

Classify each of the 9 roles in `scenario.md` Part B as `operational`, `engineering`, or
`governance`, and record it under `[lanes]`.

**Success condition:** the checker reports **Part B: PASS (9/9)**.

### Exercise 3 — Trace an incident (Part C)

Read the phishing-to-ransomware incident in `scenario.md` Part C. List, under `[incident]`, every
role you believe collaborates to handle it end to end (detect, investigate, contain, attribute,
prevent recurrence, brief leadership, meet notification duties). One token per line.

**Success condition:** the checker reports **Part C: PASS** — you have named at least 5 of the 6
core responders. Extra plausible roles are not penalised.

### Exercise 4 — Tell the confusing pairs apart (Part D, self-checked)

Write one or two sentences distinguishing each pair in `scenario.md` Part D (pentest vs vuln
management; red team vs pentest; SOC analyst vs detection engineer; GRC vs architecture).

**Success condition:** each of your four answers names the *different rhythm or purpose* of the two
roles, not just a restated definition. Grade yourself against the distinctions in `content.md`
(Common pitfalls section) and the model answers in `answers/README.md`.

### Exercise 5 — Map yourself (Part E, capstone)

This exercise combines everything. Write a short paragraph that: picks a **lane** and a **single
role**; names **three skills/tools** that role rewards (real ones, from the content); proposes a
realistic **certification path** (an entry cert now plus a target cert later) that genuinely matches
that role; and identifies which **NIST CSF function** the role mostly serves.

**Success condition:** your paragraph is internally consistent — the cert path, the skills, and the
CSF function all actually belong to the role you chose (e.g. "SOC analyst → KQL/SIEM/ATT&CK →
Security+ then OSDA → Detect"). Check it against the role profiles in `content.md` and the rubric in
`answers/README.md`. If, say, you pair a GRC role with the OSCP, the mapping is inconsistent — fix it.

## Full pass

You have completed the lab when:

```
python3 check.py answers.txt
```

prints **PASS** for Parts A, B, and C, and you have written consistent answers for Parts D and E.

## Teardown / reset

Nothing was installed or started, so there is nothing to stop. To reset the lab and try again from
a clean slate:

```bash
rm -f answers.txt
# optional: remove Python's bytecode cache if it was created
rm -rf __pycache__
```

`scenario.md`, `answers_template.txt`, and `check.py` are the only files you need to keep.
