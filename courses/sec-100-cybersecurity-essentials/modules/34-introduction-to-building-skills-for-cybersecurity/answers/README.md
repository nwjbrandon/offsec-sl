# Answers: Introduction to Building Skills for Cybersecurity

Course: SEC-100, Module 34 · Level 100 (Foundational)

Worked solutions for the lab. Try every exercise and pass `check.py` before reading these. Commands
assume you set `LAB` to the lab directory and are working in a throwaway directory **outside** the
course repo:

```
LAB="$HOME/path/to/modules/34-introduction-to-building-skills-for-cybersecurity/lab"
```

Throughout, the one rule that must not bend: **never run git inside the SEC-100 course repo.** Every
command below runs inside your own `~/sec-lab-notebook`.

---

## Exercise 1 — Initialise a version-controlled notebook

```
$ mkdir -p ~/sec-lab-notebook
$ cd ~/sec-lab-notebook
$ pwd
/home/you/sec-lab-notebook          # <- confirm this is NOT the course repo

$ git --version
git version 2.54.0

$ git init
Initialized empty Git repository in /home/you/sec-lab-notebook/.git/

$ git config user.name  "Lab Learner"     # no --global: repo-local only
$ git config user.email "learner@example.com"

$ git status
On branch main

No commits yet

nothing to commit (create/copy files and use "git add" to track)
```

**Reasoning.** `git init` creates the hidden `.git/` directory that holds all history. Using
`git config` *without* `--global` writes to `.git/config`, so the identity applies only to this
throwaway repo and never changes your machine-wide git settings — exactly what you want for a lab.

**Dead end worth knowing.** If `git status` complains it will commit as an unknown identity, you
skipped the `git config` step. If your default branch is `master` instead of `main`, that is fine —
the grader does not care about the branch name.

---

## Exercise 2 — Build the structure and make your first commits

```
$ printf '# Security lab notebook\n\nMy versioned SEC-100 study notes.\n' > README.md
$ mkdir -p notes scripts

$ git add README.md
$ git commit -m "Initial notebook structure"
[main (root-commit) 1a2b3c4] Initial notebook structure
 1 file changed, 3 insertions(+)
 create mode 100644 README.md

$ git log --oneline
1a2b3c4 Initial notebook structure

$ git show --stat HEAD
commit 1a2b3c4...
    Initial notebook structure
 README.md | 3 +++
 1 file changed, 3 insertions(+)
```

**Reasoning.** The commit loop is `edit -> git add (stage) -> git commit (snapshot)`. Note that
`notes/` and `scripts/` are **not** committed yet — git tracks files, not empty folders. They will be
committed once they contain files (Exercises 3 and 4). Writing an imperative message ("Initial
notebook structure", "Add...", "Complete...") is a professional habit that pays off when you or a
reviewer reads history later.

**Dead end.** If you ran `git commit` without `git add` first, git reports "nothing to commit" —
staging is a required, deliberate step.

---

## Exercise 3 — Write a notebook entry and version it

```
$ cp "$LAB/templates/notebook-entry.template.md" notes/2026-12-16-module-34.md
$ $EDITOR notes/2026-12-16-module-34.md     # replace every <FILL IN ...>
```

A completed entry looks like:

```markdown
# Lab notebook entry

**Date:** 2026-12-16
**Module:** SEC-100 Module 34 - Introduction to Building Skills for Cybersecurity

## Objective
Initialise a version-controlled lab notebook and practise the git commit loop.

## Commands run
​```
git init
git add README.md
git commit -m "Initial notebook structure"
​```

## Output / evidence
​```
Initialized empty Git repository ...
[main (root-commit) 1a2b3c4] Initial notebook structure
​```

## What it means
git init created .git/; the commit is my first snapshot. Empty folders are not
tracked until they hold a file. Next: finish the skill_inventory.py script.
```

```
$ git add notes/2026-12-16-module-34.md
$ git commit -m "Add module 34 notebook entry"
$ git diff HEAD~1 HEAD --stat
 notes/2026-12-16-module-34.md | 20 ++++++++++++++++++++
 1 file changed, 20 insertions(+)
```

**Reasoning.** Versioning your notes means you can later see how your understanding grew. `git diff
HEAD~1 HEAD` compares the previous commit to the current one; `git show HEAD` shows the same change
with the commit metadata. The grader requires the entry to contain no `<FILL IN` text and to be more
than a trivially short file, so fill it in for real.

---

## Exercise 4 — Complete and run the Python script

Copy the starter, then implement the two TODOs:

```
$ cp "$LAB/starter/skill_inventory.py" scripts/skill_inventory.py
```

The completed functions:

```python
def area_count():
    """Return the number of skill AREAS defined in SKILL_AREAS."""
    return len(SKILL_AREAS)


def module_count():
    """Return the TOTAL number of sampled modules across all areas."""
    return sum(len(modules) for modules in SKILL_AREAS.values())
```

`len(SKILL_AREAS)` counts the dictionary's top-level keys (5 areas). `sum(len(modules) for ...)`
adds up the module lists: 5 + 4 + 4 + 4 + 2 = **19**. Run it:

```
$ python3 scripts/skill_inventory.py
Skill areas: 5
Total sampled modules: 19
MARKER: BUILD-SKILLS-62171923

$ git add scripts/skill_inventory.py
$ git commit -m "Complete skill_inventory.py"
```

**The marker.** `marker()` hashes the seed `sec100-build-skills-5-19` with SHA-256 and takes the first
8 hex characters, upper-cased. Because the counts are fixed, a correct completion **always** yields
`BUILD-SKILLS-62171923`. This is the value `check.py` verifies — it never prints it for you, so a
wrong count (e.g. returning `len` of a list, or forgetting to sum) produces a different marker and
fails the check. You can confirm the formula by hand:

```
$ python3 -c "import hashlib; print('BUILD-SKILLS-'+hashlib.sha256(b'sec100-build-skills-5-19').hexdigest()[:8].upper())"
BUILD-SKILLS-62171923
```

**Dead ends.** Leaving a `raise NotImplementedError` in place crashes the script (and the grader's
"runs without error" check). Editing `SKILL_AREAS` or the `marker()` formula changes the marker and
fails the "correct MARKER" check — the exercise is to complete the functions, not to rewrite the
data.

---

## Exercise 5 — Complete the learning plan

```
$ cp "$LAB/templates/learning-plan.template.md" learning-plan.md
$ $EDITOR learning-plan.md
```

Fill in every `<FILL IN ...>` and mark at least three next-step boxes. An illustrative completed
excerpt (your content will differ — that is the point):

```markdown
## 1. Goal
**Where I want to be in 12 months:** land a junior SOC analyst role.
**Which pillar interests me most right now (offense / defense / build):**
Defense - I enjoy log analysis and want to move toward detection engineering.

## 3. Next steps I commit to (mark at least three)
- [x] Keep and grow a safe, isolated home lab (VMs / containers)
- [x] Complete at least one CTF or guided challenge per month
- [ ] Make one open-source contribution (bug fix, docs, or a test)
- [x] Keep version-controlled notes for every module I study
...
```

```
$ git add learning-plan.md
$ git commit -m "Add completed learning plan"
```

**Reasoning.** The self-rating forces an honest breadth/depth assessment; naming your weakest area and
a first action turns reflection into a task. The grader only checks that it is *complete* (no
placeholders, ≥3 next steps marked) — the content is yours, and the completed file is a legitimate
first portfolio artefact.

---

## Exercise 6 — Grade and tear down

```
$ python3 "$LAB/check.py" ~/sec-lab-notebook
Grading lab notebook at: /home/you/sec-lab-notebook
------------------------------------------------------------
[PASS] git repository present
[PASS] at least 4 commits  -> found 4
[PASS] commit messages are non-empty  -> 4 message(s)
[PASS] README.md present
[PASS] notes/ has at least one .md entry  -> 1 entr(y/ies)
[PASS] scripts/skill_inventory.py present
[PASS] learning-plan.md present
[PASS] notebook entry filled in (no <FILL IN placeholders)
[PASS] learning plan has no <FILL IN placeholders left
[PASS] learning plan marks >= 3 next steps  -> 3 marked
[PASS] skill_inventory.py runs without error
[PASS] skill_inventory.py prints the correct MARKER  -> got 'BUILD-SKILLS-62171923'
------------------------------------------------------------
RESULT: all checks passed (12/12)
```

The four commits that satisfy the `>= 4 commits` check are: initial structure, notebook entry,
completed script, completed plan. If you have fewer, make another small, meaningful commit (for
example, add a `.gitignore` or expand the README) — but every commit should be real work, not empty
filler.

**Safety check.** Pointing the grader at the course repo is refused on purpose:

```
$ python3 "$LAB/check.py" /path/to/offsec-sl
REFUSING: the target is inside the SEC-100 course repository.
...
```

**Teardown.**

```
$ pwd
/home/you/sec-lab-notebook
$ cd ~
$ rm -rf ~/sec-lab-notebook      # disposable; keep a copy first if you want the portfolio piece
```

Nothing was running and the course repo was never touched, so there is nothing else to reset.

---

## Self-check quiz

1. **Why is a separate throwaway directory required for this lab's git work?**
   So your practice commits never mix into the SEC-100 course repository's history; the lab is
   isolated and disposable, and a mistake touches nothing important.

2. **What is the difference between `git add` and `git commit`?**
   `git add` *stages* changes (marks what will be saved next); `git commit` *records* a permanent,
   labelled snapshot of the staged changes in history.

3. **Why did `notes/` and `scripts/` not appear in your first commit even though you created them?**
   Git tracks files, not directories. An empty folder has nothing to commit; it appears in history
   only once it contains a file.

4. **What does "shift left" mean in the SDLC, and why does it save money?**
   Moving security activities earlier and continuously (threat modelling in design, secure coding and
   review in implementation, automated tests), instead of only pen-testing at the end. Defects caught
   earlier are far cheaper to fix than those found in production.

5. **What does CI/CD stand for, and where does security fit in a pipeline?**
   Continuous Integration / Continuous Delivery (or Deployment). Security fits as automated gates in
   the pipeline — SAST, dependency scanning, secret detection, container image scanning — run on every
   change.

6. **Give two reasons git history matters to a security professional beyond "undo."**
   It is collaboration (many people change code without clobbering each other) and it is an audit
   trail / evidence (who changed what, when and why) used in audits and incident timelines.

7. **In `skill_inventory.py`, what would `module_count()` return and why?**
   19 — the sum of the module lists across all five areas (5 + 4 + 4 + 4 + 2). The marker is derived
   from this count, so an incorrect value yields the wrong marker and fails the grader.

8. **Why should you never commit secrets (API keys, passwords, `.env` files) to a repository?**
   Git history is permanent: a secret committed once remains in history even after you delete the
   file, so it is effectively leaked. Use a `.gitignore` and keep secrets out of source entirely.

9. **What is a "T-shaped" professional, and why aim for that early in a career?**
   Broad awareness across the field (the top of the T) plus deep expertise in one or two areas (the
   stem). Early on, breadth helps you find your fit and talk to specialists; depth is added over time.

10. **Name three components of a durable personal security practice this module recommends.**
    Any three of: a home lab, CTFs/guided challenges, open-source contribution, version-controlled
    notes/documentation, a written structured study plan, and a public portfolio.
