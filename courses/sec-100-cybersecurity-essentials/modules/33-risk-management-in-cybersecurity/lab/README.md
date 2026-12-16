# Lab: Risk Management in Cybersecurity

Course: SEC-100 (Cybersecurity Essentials) · Module 33 · Level 100

## Goal

Produce a complete, first-pass **risk assessment** for a fictional clinic the way an analyst actually
does it: read the scenario, turn facts into **qualitative** risk ratings with a matrix, compute
**quantitative** ALE figures for the money-relevant risks, choose a **treatment** for each risk, pick the
**highest-priority** risk, and finish by **communicating** it to leadership in a one-page brief.

Everything runs **offline on your own machine** with Python's standard library against the data in
`data/`. There is **no infrastructure** — no Docker, no VM, no network. The skill being practised is
judgment and arithmetic, not tooling.

The scenario: you are the new security analyst at **Rivermark Community Clinic**. Read `scenario.md`
first — it gives you the organisation, its **risk appetite/tolerance**, and the **scoring rubric** you
must use. The facts for each risk live in `data/`.

## Requirements

- **Python 3** (3.8+). Standard library only — nothing to `pip install`.
- A terminal and a text editor (and, optionally, a spreadsheet to fill in the register template).
- No internet, no containers, no special hardware.

You do **not** need the `answers/` directory to solve this — `content.md`, `scenario.md`, this README and
the data files are enough.

## Files in this lab

| File | What it is |
|------|------------|
| `scenario.md` | The organisation, its risk appetite/tolerance, and the **scoring rubric**. Read first. |
| `data/assets.json` | The six assets, with criticality and value. |
| `data/threats.json` | Six qualitative risk scenarios (R-01..R-06): threat, vulnerability, controls, facts. |
| `data/quantitative.json` | Three quantitative scenarios (Q-01..Q-03) with AV, EF, ARO and a proposed control. |
| `risk-register.template.csv` | A blank risk register to fill in (Exercise 2+). |
| `submission.template.json` | Copy to `submission.json`, fill in, and run the grader. |
| `check.py` | Offline grader for exercises 2-5 (ALE maths, ratings, priority, treatments). |

> The data files are deliberately readable. `check.py` grades the quantitative maths by recomputing it,
> and grades the judgment parts (your Likelihood/Impact scores, the priority pick and the treatment calls)
> against stored hashes so the answers are not sitting in the file. Reason each step out before you run
> the grader.

## Setup

From this directory:

```bash
cat scenario.md                       # read the org, appetite, and rubric
python3 -c "import json;print(len(json.load(open('data/threats.json'))['risks']))"   # -> 6
cp submission.template.json submission.json    # your answer sheet
cp risk-register.template.csv my-register.csv  # optional: fill this in as you go
```

Then open `data/assets.json`, `data/threats.json` and `data/quantitative.json` and read them.

## How ratings and ALE are computed (quick reference)

From `scenario.md`:

- **Likelihood (1-5)** comes from the `frequency_phrase`: rare=1, unlikely=2, possible=3, likely=4,
  almost_certain=5.
- **Impact (1-5)** comes from `worst_case_cost_usd` plus the sensitivity flags: 1 <\$5k · 2 \$5-25k ·
  3 \$25-100k · 4 \$100-500k · 5 >\$500k **or** `patient_safety`/`mass_phi` true.
- **Risk score = Likelihood × Impact.** Band: Low 1-5 · Medium 6-10 · High 11-15 · Critical 16-25.
- **Quantitative:** `SLE = asset_value × exposure_factor`, then `ALE = SLE × aro`.

## Exercises

Work in order. Record answers in `submission.json`; run `python3 check.py` to grade exercises 2-5.

### Exercise 1 — Orient yourself (ungraded)

Read `scenario.md` and the three data files. Then answer, for yourself:

- How many assets does the clinic have, and which has the **highest value**?
- Which risks involve an **internet-facing** asset or **PHI**? (These tend to score higher on impact.)
- Restate risk **R-01** as a single sentence in the form *threat + vulnerability + asset + consequence*.

**Success:** you can name the asset count (6), the highest-value asset, and write R-01 as one clear
risk statement. This grounds everything that follows.

### Exercise 2 — Build the qualitative risk register

For **every** risk R-01..R-06, use the rubric to assign a **Likelihood (1-5)** and **Impact (1-5)**,
compute the **risk score** (L × I), and read the **rating** off the matrix band. Fill these into
`risk-register.template.csv` (your working copy) and into the `ratings` block of `submission.json`.

**Success:** `python3 check.py` reports `[2/4] Qualitative ratings ...... PASS`. (Your rating must be the
correct band for your own L × I, *and* your L/I scores must match what the rubric facts point to.)

### Exercise 3 — Compute quantitative ALE

For each scenario Q-01..Q-03 in `data/quantitative.json`, compute the **SLE** (`AV × EF`) and the
**ALE** (`SLE × ARO`). Record them in the `ale` block of `submission.json`. Then answer for yourself:
**which scenario has the highest ALE**, and roughly **how much annual loss** would the proposed `control`
remove (compare ALE-before, ALE-after and the control's annual cost)?

**Success:** `python3 check.py` reports `[1/4] Quantitative SLE / ALE ...... PASS`, and you can state the
highest-ALE scenario and whether each proposed control is worth its cost.

### Exercise 4 — Choose a treatment for each risk

For every risk R-01..R-06, choose exactly one treatment — **mitigate, transfer, avoid or accept** — that
best fits the risk's rating, the clinic's appetite/tolerance (see `scenario.md`), and common sense. Record
your choice in the `treatments` block and, in `my-register.csv`, write a one-line **justification** and a
**treatment plan** for each. Remember: every option leaves a **residual risk** that someone must accept.

**Success:** `python3 check.py` reports `[4/4] Treatment decisions ...... PASS`, and your register has a
written justification for each call.

### Exercise 5 — Identify the highest-priority risk

Across the whole register, decide which **single** risk is the **highest priority** to address, and be
able to justify it from its score (and, where relevant, its ALE). Record the risk id in
`highest_priority_risk`.

**Success:** `python3 check.py` reports `[3/4] Highest-priority risk ...... PASS`.

### Exercise 6 — Communicate to leadership (capstone, ungraded)

Using everything above, write a **one-page risk brief** to the clinic board. It must:

1. Name the **top 2-3 risks** in plain business terms (money, downtime, patient safety, reputation) — not
   jargon.
2. Give the **headline ALE** for the clinic's biggest risk and the **cost/benefit** of the recommended
   control.
3. Recommend a **treatment** for each top risk, with the **residual risk** if the board acts and if it
   does not.
4. State clearly **what you are asking the board to decide/accept**, and note where a risk falls outside
   the board's stated **tolerance** (so it cannot just be accepted by IT).

Keep it to one page. This is the deliverable that actually changes anything — practise it. A model brief
is in `answers/`.

**Success:** a one-page brief that a non-technical board member could read and act on, covering items 1-4.

## Full pass

Run the grader until all four graded checks pass:

```bash
python3 check.py
# [1/4] Quantitative SLE / ALE ...... PASS
# [2/4] Qualitative ratings ......... PASS
# [3/4] Highest-priority risk ....... PASS
# [4/4] Treatment decisions ......... PASS
# Score: 4/4
```

## Teardown / reset

Nothing was installed and nothing runs in the background, so cleanup is just removing the files you
created:

```bash
rm -f submission.json my-register.csv
```

That returns the lab directory to its original state. The `data/` files, `scenario.md`, `check.py` and
the templates are read-only inputs — leave them as they are.
