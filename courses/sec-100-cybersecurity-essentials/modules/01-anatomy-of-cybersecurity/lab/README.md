# Lab: Anatomy of Cybersecurity

Course: SEC-100, Module 01

## Goal

Apply every idea from the module to one fictional organisation. You will inventory its
**assets**, map **threats** and **vulnerabilities** to **controls**, classify a set of
real-world-style **incidents** by the **CIA** property they break, sort **controls** by
type and category, design a **defense-in-depth** stack, and finally produce a short
**threat model** the organisation could act on. By the end you will have turned a vague
"are we secure?" into a prioritised, defensible plan — the core analytical skill of the
whole field.

This lab is entirely offline and reflective. There is nothing to attack and nothing to
install beyond Python (which ships with macOS and most Linux distributions). No internet,
no Docker, no VMs.

## Requirements

- Python 3.8 or newer (`python3 --version`). Used only to check that your answers file is
  complete — the checker never sees the internet.
- A text editor.
- The files in this directory:
  - `scenario.md` — the fictional organisation (**read this first**).
  - `incidents.md` — the incidents and controls you will classify.
  - `answers-template.json` — copy this to `my-answers.json` and fill it in.
  - `check.py` — completeness checker (does **not** grade correctness).

## Setup

```bash
cd courses/sec-100-cybersecurity-essentials/modules/01-anatomy-of-cybersecurity/lab
python3 --version          # confirm Python 3.8+
cp answers-template.json my-answers.json
```

Now read `scenario.md`, then work the exercises below, editing `my-answers.json` as you
go. Re-run the checker whenever you like:

```bash
python3 check.py my-answers.json
```

A `[PASS]` means your file is complete and uses valid vocabulary. It does **not** mean your
reasoning is right — for that, compare with `../answers/README.md` *after* you have
finished.

### "Network" diagram (the scenario, at a glance)

```
            INTERNET
               |
        [ public website + payment page ]  (member DB behind it)
               |
   ============================================  <- ONE flat network, no separation
     |            |             |            |
  staff PCs   public PCs   catalogue/      Wi-Fi
  (shared     (walk-up)    lending server  (public + staff + servers)
   account)

   server room = a propped-open supply closet
   backups = failing silently for 3 weeks
   logging/monitoring = none
```

## Exercises

Work them in order; each builds on the last. Record every answer in `my-answers.json`
under the key named in brackets.

### Exercise 1 — Build the asset inventory  `[exercise1_assets]`

**Scenario:** You cannot protect what you have not listed. Read `scenario.md` and write
down everything of value the library owns — physical, digital, and intangible.

**Task:** List **at least 6 distinct assets**. Think beyond servers: data, services, and
even reputation are assets.

**Success condition:** `check.py` confirms 6+ distinct assets, and every item is something
an attacker or accident could meaningfully harm.

### Exercise 2 — Map threats, vulnerabilities and controls  `[exercise2_threat_map]`

**Scenario:** For the assets that worry you most, separate the *danger* from the *weakness*
from the *fix*.

**Task:** Produce **at least 5 rows**, each with four filled columns:
`asset`, `threat` (name the actor where you can), `vulnerability` (the specific weakness
from the scenario the threat would use), and `control` (what reduces the risk). Different
rows may share an asset.

**Success condition:** 5+ rows, no empty fields, and — on self-review — each row reads as a
coherent sentence: *this threat actor could use this vulnerability against this asset, so we
add this control.*

### Exercise 3 — Classify incidents by CIA  `[exercise3_cia]`

**Scenario:** `incidents.md` lists ten events (I1–I10).

**Task:** For **each** incident, record which CIA property (or properties) it primarily
violates. Allowed values: `confidentiality`, `integrity`, `availability`, `authenticity`,
`non-repudiation`. Several incidents break more than one — list all that clearly apply.

**Success condition:** All ten incidents classified, every value from the allowed set
(`check.py` enforces this). Correctness is checked against the answer key afterward; aim to
justify each choice with the three yes/no questions from the module (Technique 1).

### Exercise 4 — Sort the controls by type and category  `[exercise4_controls]`

**Scenario:** `incidents.md` also lists eight candidate controls (C1–C8).

**Task:** Tag **each** control with a `type` (`preventive` / `detective` / `corrective`)
and a `category` (`administrative` / `technical` / `physical`).

**Success condition:** All eight tagged with valid values. Then, on self-review, check
coverage: do the eight controls together touch every *type* and every *category*? Note any
cell of the grid that is still empty — that is a gap in the library's defences.

### Exercise 5 — Design a defense-in-depth stack  `[exercise5_defense_in_depth]`

**Scenario:** Pick the single asset you think matters most (the member database is a strong
choice, but justify your pick).

**Task:** Describe **at least 4 independent layers** of defence around it, ordered from the
outermost (closest to the attacker) to the innermost / last resort. Each layer should be
able to help even if the layer outside it has failed.

**Success condition:** 4+ ordered layers for one named asset. On self-review, confirm the
layers are genuinely independent (defeating one does not automatically defeat the next) and
that at least one layer is *detective* and one is *corrective* — not all preventive.

### Exercise 6 — Produce a prioritised threat model (capstone)  `[exercise6_threat_model]`

**Scenario:** The director wants one page she can act on.

**Task:** Combine everything into **at least 3 rows**, each with:
`asset`, `threat`, `vulnerability`, `likelihood` (low/med/high), `impact` (low/med/high),
`risk` (low/med/high, your overall judgement from likelihood × impact), `control`,
`control_type`, and `control_category`. **Sort the rows from highest risk to lowest** — that
ordering is the library's to-do list.

**Success condition:** 3+ complete rows with valid vocabulary, sorted high→low by risk
(`check.py` enforces completeness, vocabulary and ordering). On self-review, your top row
should be a high-likelihood, high-impact problem that the scenario clearly supports (the
silently-failing backups and the flat, unmonitored network are good candidates).

## Finishing and self-check

1. Run `python3 check.py my-answers.json` until you get `[PASS]`.
2. Only then open `../answers/README.md` and compare your reasoning. Expect to disagree on
   some edges — security judgement is not always a single right answer, and the answer key
   explains *why* each classification was made so you can check your logic, not just your
   labels.
3. Take the short quiz at the end of the answers file.

## Teardown

Nothing to uninstall. To reset the lab, simply delete your working file:

```bash
rm -f my-answers.json
```

The provided files (`scenario.md`, `incidents.md`, `answers-template.json`, `check.py`) are
read-only reference material; leave them as they are.
