# Lab: Introduction to Building Skills for Cybersecurity

Course: SEC-100, Module 34 · Level 100 (Foundational)

## Goal

Start a real, build-side practice in the smallest possible way. You will create a **throwaway,
version-controlled "security lab notebook,"** drive **git** by hand (init, commit, inspect history),
lay out a simple project structure, finish a small Python script, and complete a learning plan that
maps your goals to the SEC-100 skill areas. A provided offline grader (`check.py`) measures your
success.

This lab builds the core engineering literacy from `content.md`: version control, project structure,
reading and completing code, and turning study into a portfolio artefact.

## Requirements

- A terminal/shell (bash, zsh, or PowerShell).
- **git** (check with `git --version`; this lab was validated on git 2.54).
- **Python 3** (check with `python3 --version`; validated on Python 3.12+). Standard library only —
  nothing to install.
- No network, no containers, no VM. Everything runs locally and offline.

Record your tool versions in your notebook as your first piece of reproducible documentation.

## IMPORTANT — where you work (read this first)

> **You must build your lab notebook in a brand-new, throwaway directory that YOU create.**
> **Never run `git init`, `git add`, `git commit`, or any `git` command inside the SEC-100 course
> repository (the folder that contains `AGENTS.md` and `courses/`).** Doing so would mix your
> practice commits into the course repo's history.
>
> Before every git command, run `pwd` and confirm you are inside your own throwaway directory
> (for example `~/sec-lab-notebook`), **not** the course repo. The grader will refuse to run if you
> accidentally point it at the course repo.

The lab ships three things you will copy into your throwaway directory:

```
lab/
├── check.py                              # the offline grader (run it, do not edit it)
├── starter/
│   └── skill_inventory.py                # a Python script with two TODOs to finish
└── templates/
    ├── notebook-entry.template.md        # copy -> fill in -> commit
    └── learning-plan.template.md         # copy -> fill in -> commit
```

Set a shell variable so the exercises are copy-pasteable (adjust the path to where this lab lives):

```
# the directory that contains this README.md:
LAB="$HOME/path/to/modules/34-introduction-to-building-skills-for-cybersecurity/lab"
```

## Setup / layout you are aiming for

By the end you will have built this, in a directory of your own, outside the course repo:

```
sec-lab-notebook/            <- your throwaway directory
├── .git/                    <- created by git init
├── README.md
├── learning-plan.md         <- completed from the template
├── notes/
│   └── 2026-12-16-module-34.md   <- a filled-in notebook entry
└── scripts/
    └── skill_inventory.py   <- the completed starter script
```

---

## Exercise 1 — Initialise a version-controlled notebook (git init)

**Scenario.** Every serious practitioner keeps their work under version control. Create a throwaway
directory and turn it into a git repository.

**Tasks.**
1. Create a new directory **outside the course repo** (e.g. `~/sec-lab-notebook`) and `cd` into it.
2. Confirm your location with `pwd` — it must **not** be inside the SEC-100 course repo.
3. Run `git init`.
4. Set a **repo-local** identity (use `git config` *without* `--global`) so you do not change your
   machine-wide git settings.

**Success condition.** `git status` reports a git repository on a branch with *no commits yet*, and a
`.git/` directory exists in your throwaway directory. Record the output in your notebook.

---

## Exercise 2 — Build the project structure and make your first commits (git add / commit / log)

**Scenario.** Give the notebook a shape and capture it in history.

**Tasks.**
1. Create a `README.md` describing what the repository is for (one or two lines is fine).
2. Create `notes/` and `scripts/` directories. (Remember: git tracks files, not empty folders — you
   will add files to these in later exercises.)
3. Stage and commit the README with a clear, imperative message.
4. Inspect your history with `git log --oneline`, and view the commit with `git show --stat HEAD`.

**Success condition.** `git log --oneline` shows at least one commit with a non-empty message, and
`git show HEAD` displays the README being added.

---

## Exercise 3 — Write a notebook entry and version it (git diff / show)

**Scenario.** Make note-taking a versioned activity.

**Tasks.**
1. Copy `"$LAB/templates/notebook-entry.template.md"` into `notes/` with a dated name, e.g.
   `notes/2026-12-16-module-34.md`.
2. Fill it in completely — replace **every** `<FILL IN ...>` placeholder with your own content about
   what you did in Exercises 1-2 (objective, commands, output, meaning).
3. Stage and commit it with its own message.
4. Use `git diff HEAD~1 HEAD` (or `git show HEAD`) to view exactly what the commit changed.

**Success condition.** A new commit exists whose diff adds your notebook entry, and the entry contains
**no** remaining `<FILL IN` placeholders.

---

## Exercise 4 — Complete and run the Python script (reading/finishing code)

**Scenario.** Build-side security means reading and completing code someone else started.

**Tasks.**
1. Copy `"$LAB/starter/skill_inventory.py"` into `scripts/skill_inventory.py`.
2. Open it and read it top to bottom. It defines the SEC-100 skill areas and derives a `MARKER` from
   two counts you must compute.
3. Implement the two functions marked **TODO** (`area_count()` and `module_count()`). Do **not** edit
   `SKILL_AREAS` or the `marker()` formula.
4. Run it: `python3 scripts/skill_inventory.py`. It should print `Skill areas:`, `Total sampled
   modules:`, and a `MARKER:` line.
5. Commit your completed script.

**Success condition.** The script runs with no error and prints a `MARKER:` token. (The expected
token is not given here — `check.py` verifies it in Exercise 6.)

---

## Exercise 5 — Complete your learning plan (map goals to SEC-100)

**Scenario.** Turn intention into a route with milestones — your first portfolio artefact.

**Tasks.**
1. Copy `"$LAB/templates/learning-plan.template.md"` to `learning-plan.md` in the repo root.
2. Complete every section: your goal, the pillar that interests you (offense / defense / build), a
   self-rating across the five skill areas, your weakest area and first action, your schedule, and a
   review cadence. Replace **every** `<FILL IN ...>` placeholder.
3. In the "Next steps" list, mark **at least three** checkboxes you genuinely commit to (change
   `- [ ]` to `- [x]`).
4. Commit the completed plan.

**Success condition.** `learning-plan.md` has **no** remaining `<FILL IN` placeholders and at least
three marked (`[x]`) next steps.

---

## Exercise 6 — Grade yourself, then tear down (assurance + cleanup)

**Scenario.** Build/assurance work ends with measurable evidence that it is done, and a clean
environment.

**Tasks.**
1. From anywhere, run the grader against your notebook directory:
   ```
   python3 "$LAB/check.py" ~/sec-lab-notebook
   ```
2. Read each `[PASS]`/`[FAIL]` line. Fix anything that fails (commit more, finish a placeholder,
   correct the script) and re-run until every check passes. The grader is **read-only** and never
   touches the course repo.
3. Make sure your notebook has at least **4 commits** (init structure, notebook entry, completed
   script, completed plan) — add more small commits if needed.

**Success condition.** `check.py` prints `RESULT: all checks passed`.

### Teardown

This lab leaves nothing running — no services, containers, or VMs. To clean up, simply delete your
throwaway notebook directory (it is disposable; keep a copy first if you want it as a portfolio
piece):

```
# double-check the path before deleting!
rm -rf ~/sec-lab-notebook
```

You never modified the course repo, so there is nothing to reset there. Confirm with `pwd` and
`ls` that you removed only your own throwaway directory.

---

## What "done" looks like

- A throwaway git repository with **>= 4 commits**, each with a clear message.
- The structure: `README.md`, `notes/` with a filled-in entry, `scripts/skill_inventory.py`,
  `learning-plan.md`.
- A completed learning plan (no placeholders, >= 3 next steps chosen).
- `skill_inventory.py` runs and prints the correct marker.
- `check.py` reports **all checks passed**.

Do not read `answers/` until you have passed the grader (or are truly stuck). Working through the
failures is where the learning is.
