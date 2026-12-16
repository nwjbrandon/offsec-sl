# Lab: Starting and Developing a Career in Cybersecurity

Course: SEC-100, Module 39 · Level 100 (Foundational)

## Goal

Produce a complete, realistic **career plan** for one target role — the capstone of SEC-100. You will
run a **gap analysis** against a provided role profile, build an **ordered 6-12 month roadmap**, draft
the core **bullet points of a security resume**, and outline a **home-lab / practice plan**. A provided
offline grader (`check.py`) measures completeness and structure and recovers a marker when your plan is
well-formed.

This lab needs **no infrastructure** — no VMs, containers, network, or security tools. It is entirely
offline and local: a text editor, Python 3, and honest self-reflection. It turns the content of this
module into artefacts you can actually use when you start applying for jobs.

## Requirements

- A terminal/shell (bash, zsh, or PowerShell) and a text editor.
- **Python 3** (check with `python3 --version`; validated on Python 3.12+). Standard library only —
  nothing to install.
- No network, no containers, no VM.

## IMPORTANT — where you work (read this first)

> **Build your career plan in a brand-new, throwaway directory that YOU create (for example
> `~/career-plan`). Do not create these files inside the SEC-100 course repository (the folder that
> contains `AGENTS.md` and `courses/`).** The grader will refuse to run if you point it at the course
> repo.

The lab ships the following, which you will **read** and **copy** into your own directory:

```
lab/
├── check.py                               # the offline grader (run it, do not edit it)
├── role-profiles.md                       # 4 target-role profiles (reference — do not edit)
└── templates/
    ├── gap-analysis.template.md           # copy -> fill in
    ├── roadmap.template.md                # copy -> fill in
    ├── resume.template.md                 # copy -> fill in
    └── home-lab-plan.template.md          # copy -> fill in
```

Set a shell variable so the exercises are copy-pasteable (adjust the path to where this lab lives):

```
# the directory that contains this README.md:
LAB="$HOME/path/to/modules/39-starting-and-developing-a-career-in-cybersecurity/lab"
```

## Setup / layout you are aiming for

By the end you will have built this in a directory of your own, outside the course repo:

```
career-plan/                 <- your throwaway directory (e.g. ~/career-plan)
├── gap-analysis.md          <- completed from the template (Exercise 1)
├── roadmap.md               <- completed from the template (Exercise 2)
├── resume.md                <- completed from the template (Exercise 3)
└── home-lab-plan.md         <- completed from the template (Exercise 4)
```

Create it and copy the templates in:

```
$ mkdir -p ~/career-plan
$ cp "$LAB/templates/gap-analysis.template.md" ~/career-plan/gap-analysis.md
$ cp "$LAB/templates/roadmap.template.md"      ~/career-plan/roadmap.md
$ cp "$LAB/templates/resume.template.md"       ~/career-plan/resume.md
$ cp "$LAB/templates/home-lab-plan.template.md" ~/career-plan/home-lab-plan.md
```

Keep the plan honest and specific to **you** — the grader checks that the artefacts are *complete and
well-structured*, not that you made any particular choice.

---

## Exercise 1 — Self-assessment and gap analysis

**Scenario.** You cannot plan a route without knowing your start point and destination. Choose a
realistic first target role and measure yourself against what it actually requires.

**Tasks.**
1. Read `"$LAB/role-profiles.md"` and pick **one** role as your target for the whole lab.
2. Open `~/career-plan/gap-analysis.md`. Set the `Target role:` line to the role you chose (it must
   name one of the four provided profiles).
3. Copy that role's six requirements into the table and rate yourself **1-5** on each, with honest
   notes on the evidence you have or the gap.
4. In the "Biggest gaps" section, list the two or three requirements where you scored lowest — these
   will drive your roadmap.

**Success condition.** `gap-analysis.md` names a valid target role, has at least four requirements
rated 1-5, has a filled "Biggest gaps" section, and contains **no** `<FILL IN` placeholders.

---

## Exercise 2 — Build a 6-12 month roadmap

**Scenario.** Turn the gaps into an ordered route with measurable milestones, mapped to a certification
and your next course.

**Tasks.**
1. Open `~/career-plan/roadmap.md`.
2. Fill in the `Target certification:` and `Next course:` lines with choices that match your role's
   lane (use `content.md` and `role-profiles.md` for honest, vendor-balanced options).
3. Complete at least **four milestones** in time order (`Month 1`, `Month 2-3`, …). Each milestone
   needs an action that closes one of your gaps and a **measurable** success condition.
4. Set a review cadence.

**Success condition.** `roadmap.md` names a target certification and a next course, has at least four
milestones whose `Month` numbers are in non-decreasing order, and contains **no** `<FILL IN`
placeholders.

---

## Exercise 3 — Draft your security resume bullets

**Scenario.** Your skills only count if a hiring manager can see them. Draft the core of a resume aimed
at your target role, built from real (or realistically planned) evidence.

**Tasks.**
1. Open `~/career-plan/resume.md`.
2. Fill in the headline/summary and a skills list — **only skills you can demonstrate.**
3. Write at least **five** evidence-based bullet points in the Projects/Labs (and Experience, if any)
   section. Each bullet should read: *what you did + with what + the result/measure.* Avoid adjectives
   like "passionate" — show evidence. If you have not done something yet, phrase it as the artefact
   your roadmap will produce, and keep it honest.

**Success condition.** `resume.md` has a `## Summary` section, a `## Skills` section, at least five
concrete bullet points (each starting with `- ` and more than a few words), and **no** `<FILL IN`
placeholders.

---

## Exercise 4 — Outline your home-lab / practice plan

**Scenario.** Experience is the credibility axis beginners most neglect. Commit the hands-on practice
that will generate your roadmap's evidence and your resume's bullets.

**Tasks.**
1. Open `~/career-plan/home-lab-plan.md`.
2. Fill in what you will build (and how you keep it safe/resettable), the **authorised** practice
   sources you will use, a realistic weekly cadence, the portfolio artefacts each activity produces,
   and your next single concrete target.
3. Respect the rule in the template: only your own lab, licensed vulnerable-by-design software, legal
   practice platforms, and bug-bounty targets **strictly within scope** — never anything else.

**Success condition.** `home-lab-plan.md` is fully filled in with **no** `<FILL IN` placeholders.

---

## Exercise 5 — Validate the whole plan, then tear down (capstone)

**Scenario.** Real assurance work ends with measurable evidence that it is done (module 38). Grade your
plan, fix anything incomplete, and recover the marker.

**Tasks.**
1. From anywhere, run the grader against your plan directory:
   ```
   python3 "$LAB/check.py" ~/career-plan
   ```
2. Read each `[PASS]`/`[FAIL]` line. Fix anything that fails (finish a placeholder, add a milestone,
   add a bullet) and re-run until every check passes. The grader is **read-only** and never touches the
   course repo.
3. When every check passes, the grader prints a `MARKER:` token — record it as proof your plan is
   structurally complete.

**Success condition.** `check.py` prints `RESULT: all checks passed` and a `MARKER:` line.

### Teardown

This lab leaves nothing running — no services, containers, or VMs. Your career plan is **worth
keeping**: it is a real artefact for your job search. If you want to remove the practice copy:

```
# double-check the path before deleting!
rm -rf ~/career-plan      # keep a copy first - you will want this for real
```

You never modified the course repo, so there is nothing to reset there. Confirm with `pwd` and `ls`
that you only touched your own directory.

---

## What "done" looks like

- A `~/career-plan/` directory (outside the course repo) with four completed artefacts:
  `gap-analysis.md`, `roadmap.md`, `resume.md`, `home-lab-plan.md`.
- A gap analysis against one provided role profile, honestly rated.
- An ordered 6-12 month roadmap mapped to a certification and a next course.
- At least five evidence-based resume bullets and a filled home-lab plan.
- `check.py` reports **all checks passed** and prints the marker.

Do not read `answers/` until you have passed the grader (or are truly stuck). The value of this lab is
in doing the reflection honestly — the artefacts are for your real career, not just the checker.
