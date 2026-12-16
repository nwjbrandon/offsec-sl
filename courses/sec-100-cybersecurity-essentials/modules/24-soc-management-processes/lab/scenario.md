# Scenario — overnight SOC shift

You are the **Tier 1 analyst** on the overnight shift (00:00-08:00) of a mid-size company's SOC. Your
SIEM, EDR and other tools have dropped **eight alerts** into your queue (`alerts.json` / `alerts.md`).
You have one monitor, a rubric, and a finite amount of attention. Work the queue like a real analyst:
decide **what to work first**, **what is real**, **write up the one that matters**, and **report the
numbers** your manager will ask for at hand-over.

Everything is offline and fictional. The only tool you need is Python 3 to run `check.py`.

---

## Part A — Prioritise the queue (Exercise 1)

Using the rubric in `alerts.md` (priority score = severity weight × asset-criticality weight; ties
broken by higher raw severity, then earliest timestamp), put **all eight** alert IDs in the order you
would work them, highest priority first.

Record them under `[order]` in `answers.txt`, one ID per line, top of the queue first.

## Part B — True positive or false positive (Exercise 2)

For **each** of the eight alerts, decide **tp** (real malicious or genuinely suspicious activity that
needs action) or **fp** (benign activity that tripped a rule). Cross-reference each alert's detail
against the context and baselines given in `alerts.json` (authorised scanner IP, announced test
exercise, documented baselines, change calendar, corroborating signals).

Record `A01=tp` / `A05=fp` etc. under `[tpfp]` in `answers.txt`. In your own notes, write a
one-sentence justification for each — the checker grades the label; the justification is for you and
the `answers/README.md`.

## Part C — Investigation note & escalation decision (Exercise 3, self-assessed)

Pick the **single highest-priority true positive** from Parts A and B. Using
`playbook_template.md`, write a complete investigation note and escalation decision for it.

This part is **not** graded by `check.py` (it is writing, not a token). Grade it against the rubric in
`answers/README.md`: a pass fills in every section of the template, makes a clear escalate/declare
decision, and justifies that decision with the evidence in the alert.

## Part D — Compute the SOC metrics (Exercise 4)

Using the incident timeline in `timeline.md` and the definitions in `content.md` (Walkthrough 4),
compute, in **whole minutes**:

- `mttd` — Mean Time to Detect
- `ack` — time to acknowledge (alert fired → analyst picks it up)
- `mttr` — Mean Time to Respond (detection → containment)
- `dwell` — dwell time (compromise → containment)

And from the **queue** in `alerts.json`, compute:

- `fprate` — the false-positive rate as a percentage (false positives ÷ total alerts × 100), one
  decimal place.

Record these under `[metrics]` in `answers.txt` (numbers only — `55`, not `55 min`; `37.5`, not
`37.5%`).

## Part E — Reduce the noise (self-assessed, capstone)

Two of the eight alerts are false positives caused by *predictable, known-good* activity that a better
rule would never have paged a human about. Name them and, for each, write one sentence describing the
**tuning** (allowlist, suppression, change-window correlation) you would ask detection engineering to
apply — and one sentence on the *risk* of that tuning (what could an attacker hide behind it?). Grade
yourself against `answers/README.md`.

---

## How to run the checker

```bash
cd <this lab directory>
cp answers_template.txt answers.txt     # then edit answers.txt
python3 check.py answers.txt
```

The checker grades Parts A, B and D. It stores expected answers as salted hashes, so it tells you
*whether* you are right, never *what* the right answer is. Parts C and E are written and self-assessed.
