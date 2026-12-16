# Scenario: Rivermark Community Clinic

> This is a fictional organisation invented for the lab. Any resemblance to a real clinic is
> coincidental. All figures are made up for the exercise.

## The organisation

**Rivermark Community Clinic** is a small, single-site healthcare provider with about 60 staff. It runs
family medicine, basic diagnostics and a billing office. Like most clinics its size, it has a two-person
IT team, a modest budget, and far more things it *could* fix than it has money to fix. You have just been
hired as its first security analyst, and the practice manager has asked you to produce the clinic's first
**risk assessment**: tell the leadership team what to worry about and what to do about it.

The clinic handles **protected health information (PHI)** — patient medical records — so a breach is not
just expensive, it is a regulatory and patient-safety matter. That shapes how you score *impact*.

## Risk appetite and tolerance (set by the clinic board)

The board has given you written guidance to assess against:

- **Appetite:** "We have **no appetite** for risks to patient safety or to the confidentiality of patient
  records. We accept **limited** financial and operational risk where the cost of control is
  disproportionate to the exposure."
- **Tolerance:** "Any risk rated **High or Critical** must be treated or formally escalated to the board;
  it may not simply be accepted by IT. Risks rated **Low or Medium** may be accepted by the practice
  manager, with the decision recorded in the risk register."

## Scoring rubric (use this exact rubric for every risk)

**Likelihood (per year):**

| Score | Label | Meaning |
|------|-------|---------|
| 1 | Rare | Less than once in 10 years |
| 2 | Unlikely | Roughly once every 3-10 years |
| 3 | Possible | Roughly once every 1-3 years |
| 4 | Likely | One or more times a year |
| 5 | Almost certain | Monthly or more often |

**Impact (single worst-case occurrence):**

| Score | Label | Meaning |
|------|-------|---------|
| 1 | Negligible | Under \$5k; no sensitive data; no real disruption |
| 2 | Minor | \$5k-\$25k; minor disruption |
| 3 | Moderate | \$25k-\$100k; limited records affected; hours of downtime |
| 4 | Major | \$100k-\$500k; significant PHI exposure; reportable; days of downtime |
| 5 | Catastrophic | Over \$500k **OR** patient-safety impact **OR** mass PHI breach |

**Risk score = Likelihood × Impact.** Read the band off the matrix:

```
Low 1-5   ·   Medium 6-10   ·   High 11-15   ·   Critical 16-25
```

The data files (`data/assets.json`, `data/threats.json`, `data/quantitative.json`) give you the facts for
each risk. Each qualitative risk states a **frequency phrase** (maps straight to a Likelihood score via
the table above) and a **worst-case cost / sensitivity** (maps straight to an Impact score). Your job is
to apply the rubric, not to guess wildly — two careful analysts should get the same answer.

## The environment, in one picture

```
                         Internet
                            │
                     ┌──────┴───────┐
                     │   Firewall   │  (informal change control)
                     └──────┬───────┘
          ┌─────────────────┼─────────────────────┐
          │                 │                      │
   ┌──────────────┐  ┌──────────────┐      ┌──────────────┐
   │ Appointment  │  │  EHR database│      │  Billing svr │
   │ web portal   │  │  (PHI)       │      │ (EOL OS)     │
   │ (internet-   │  │  + on-site   │      │              │
   │  facing)     │  │  backup NAS  │      │              │
   └──────────────┘  └──────────────┘      └──────────────┘
          │                 │                      │
          └──────── staff laptops (no disk encryption) ───────┘
                    + a waiting-room check-in kiosk
```
