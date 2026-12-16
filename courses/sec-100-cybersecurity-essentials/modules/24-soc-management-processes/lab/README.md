# Lab: SOC Management Processes

Course: SEC-100 (Cybersecurity Essentials) · Module 24 · Level 100 (OSCC-SEC)

## Goal

Run one overnight shift as a **Tier 1 SOC analyst** against a fictional alert queue, and practise the
four core SOC processes from `content.md`: **prioritise** the queue with a severity × asset-criticality
rubric, **classify** each alert true/false positive with a justification, **write up** the one that
matters using a playbook/ticket template, and **compute** the SOC metrics (MTTD, MTTR, dwell time,
false-positive rate) your manager asks for at hand-over.

There is nothing to hack and nothing to install beyond Python. This lab is **entirely offline and
local** — no infrastructure, no network, no containers, no VMs, no cloud. All alerts, hosts, users and
the incident are invented for teaching.

## Requirements

- Any computer with **Python 3.8+** (standard library only). Check with `python3 --version`.
- A text editor.
- `content.md` for this module, open for reference — everything you need to answer is in it,
  especially the rubric (Walkthrough 1), TP/FP method (Walkthrough 2) and metric definitions
  (Walkthrough 4).
- Time: 60-90 minutes.

## Files in this lab

| File | Purpose |
|------|---------|
| `scenario.md` | The shift briefing and the five parts (A-E). Read this first. |
| `alerts.json` | The eight-alert queue with full raw detail, tiers and weights (the data). |
| `alerts.md` | Human-readable alert table plus the prioritisation rubric. |
| `timeline.md` | The incident timeline for the metrics in Part D. |
| `playbook_template.md` | The investigation-note / escalation-decision template for Part C. |
| `answers_template.txt` | Copy to `answers.txt` and fill in Parts A, B and D. |
| `check.py` | Offline checker (stdlib only) for Parts A, B and D. Stores answers as hashes — tells you *whether* you are right, never *what* is right. |

## "Network" diagram

There is no network to attack. The thing you are working is an **alert queue** flowing through the SOC
alert lifecycle:

```
  alerts.json ->  [ TRIAGE ]  ->  prioritise (Part A)  ->  classify TP/FP (Part B)
     (queue)        Tier 1                                         |
                                                                   v
                                      write-up + escalate (Part C, playbook_template.md)
                                                                   |
                                                                   v
                                      metrics & tuning (Parts D-E, timeline.md)
```

See the full tier diagram and alert-lifecycle diagram in `content.md`.

## Setup

```bash
cd <this lab directory>
python3 --version                 # confirm 3.8+
cp answers_template.txt answers.txt
```

Then open `scenario.md`, `alerts.md` / `alerts.json`, and `answers.txt` side by side.

## Exercises

Work them in order; each uses the output of the one before. Record Parts A, B and D in `answers.txt`;
write Parts C and E in your own notes.

### Exercise 1 — Prioritise the queue (Part A)

Apply the rubric in `alerts.md` (priority score = severity weight × asset-criticality weight; break
ties by higher raw severity, then earliest timestamp) and put all **eight** alert IDs in the order you
would work them, under `[order]` in `answers.txt`.

**Success condition:** `python3 check.py answers.txt` reports **Part A (prioritisation): PASS** — all
eight positions correct.

### Exercise 2 — True positive or false positive (Part B)

For each alert, decide `tp` or `fp` by cross-referencing its detail against the context and baselines in
`alerts.json` (authorised scanner IP, announced test exercise, documented baselines, change calendar,
corroboration). Record under `[tpfp]`, and write a one-line justification for each in your notes.

**Success condition:** the checker reports **Part B (TP/FP): PASS** — 8/8 correct.

### Exercise 3 — Investigation note & escalation decision (Part C, self-assessed)

Take the **highest-priority true positive** from Exercises 1-2 and write a full investigation note and
escalation decision for it using `playbook_template.md`.

**Success condition:** every section of the template is filled in; you make a clear
escalate/declare-incident decision and justify it with the evidence in the alert. Not graded by
`check.py` — grade against the rubric and model note in `answers/README.md`.

### Exercise 4 — Compute the SOC metrics (Part D)

From `timeline.md` and the definitions in `content.md`, compute `mttd`, `ack`, `mttr` and `dwell` in
whole minutes; from the queue in `alerts.json`, compute `fprate` as a percentage to one decimal. Record
under `[metrics]` (numbers only).

**Success condition:** the checker reports **Part D (metrics): PASS** — 5/5 correct.

### Exercise 5 — Reduce the noise (Part E, self-assessed capstone)

This exercise combines everything. Identify the two false positives caused by *predictable, known-good*
activity, and for each write the **tuning** you would ask detection engineering to apply (allowlist /
suppression / change-window correlation) **and** the *risk* that tuning introduces (what could an
attacker hide behind it?).

**Success condition:** you name the right two alerts, propose tuning that would genuinely stop that
alert from paging a human, and honestly state the blind spot it creates. Check against
`answers/README.md`.

## Full pass

You have completed the lab when:

```
python3 check.py answers.txt
```

prints **PASS** for Parts A, B and D, and you have written consistent answers for Parts C and E.

## Teardown / reset

Nothing was installed or started, so there is nothing to stop. To reset and try again from a clean
slate:

```bash
rm -f answers.txt
rm -rf __pycache__          # if Python created a bytecode cache
```

`scenario.md`, `alerts.json`, `alerts.md`, `timeline.md`, `playbook_template.md`,
`answers_template.txt` and `check.py` are the files to keep.
