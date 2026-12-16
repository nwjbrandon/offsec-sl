# Introduction to Building Skills for Cybersecurity

Course: SEC-100, Module 34 · Level 100 (Foundational)

This module is the on-ramp to the final block of SEC-100 — the **build skills** (modules 35-39).
Up to now the course has split the world into *offense* (modules 16-22) and *defense*
(modules 23-33). This block adds the third pillar: the people who **build and operate** the
software and systems everyone else attacks or defends. The module does not teach secure coding,
input validation, cloud architecture, assurance testing, or job-hunting in depth — each gets its
own module next. Its job is to explain *why* a security professional increasingly needs to build
and understand systems, not just break them, and to help you start a deliberate, lifelong practice
of building your own skills.

Module 04 introduced the *general* skills (OS, scripting, networking) and the safe-lab, note-taking
mindset. This module assumes that mindset and pushes it in a more **engineering and career**
direction: version control, where security fits in the software lifecycle, and how to turn study
into a portfolio and a job.

## Learning objectives

By the end of this module you should be able to:

1. Explain why modern security work requires building and understanding software and systems
   (secure development, secure architecture, assurance), not only finding flaws in them.
2. Summarise what each upcoming build-skills module (35-39) covers and why it matters.
3. Describe the core engineering literacy a security practitioner needs: version control with git,
   the software development lifecycle (SDLC) and where security fits ("shift left"), basic CI/CD
   awareness, and reading code.
4. Build a personal learning plan that maps your goals to the SEC-100 skill areas and names concrete
   next steps (home lab, CTFs, open-source contribution, structured study, portfolio).
5. Use git locally to create a repository, make and inspect commits, and keep a version-controlled
   lab notebook.

## Background

### Breaking is not the whole job

Popular culture frames security as *breaking in*. Real organisations spend far more effort
*building and running* systems that are hard to break. Every vulnerability a pentester reports was
introduced by someone building software or configuring infrastructure — and the cheapest place to
remove it is back where it was introduced. That is why the industry increasingly values people who
can:

- **write and review code** well enough to spot and fix dangerous patterns,
- **design architectures** whose default state is secure (segmentation, least privilege, safe
  defaults), and
- **prove** that a system meets a security bar (assurance, testing, evidence for auditors).

Roles built on this are growing fastest: **DevSecOps engineer**, **application security (AppSec)
engineer**, **cloud security engineer**, **security architect**. The SEC-100 FAQ lists several of
these as target roles for the OSCC-SEC certificate. The build skills are also what let defenders
and attackers go deeper: you cannot meaningfully threat-model, triage a vulnerability, or write a
reliable exploit for something you do not understand how it was built.

```
            The three pillars of SEC-100
   ┌─────────────┬──────────────┬───────────────────┐
   │  OFFENSE    │   DEFENSE    │       BUILD        │
   │  (16-22)    │   (23-33)    │      (34-39)       │
   ├─────────────┼──────────────┼───────────────────┤
   │ find & use  │ detect &     │ design, write &    │
   │ weaknesses  │ respond      │ assure secure      │
   │             │              │ systems            │
   └──────┬──────┴──────┬───────┴─────────┬─────────┘
          └─────────────┴─────────────────┘
                        │
            All rest on the GENERAL skills (04-15)
            and a PERSONAL practice that keeps growing
```

### A map of the build-skills block (modules 35-39)

This module opens the block; here is what each following module adds and why it matters. Treat this
as a preview, not the depth — do not try to master these now.

| Module | Topic | What it is about | Why it matters |
|--------|-------|------------------|----------------|
| 35 | Software Engineering Security | Building security into every phase of development; threat modelling; secure design principles | Most vulnerabilities are design/coding mistakes; fixing them early is far cheaper than patching in production |
| 36 | Foundational Input Validation | Safely handling untrusted input to prevent injection, overflow and logic flaws | Mishandled input is behind a huge share of real-world breaches (injection, XSS, path traversal) |
| 37 | Cloud Architecture Fundamentals | Cloud-native design: identity, networking, storage and shared-responsibility patterns | Infrastructure is increasingly cloud-hosted; secure architecture decisions are made in the cloud console and in code |
| 38 | Introduction to Assurance Testing | Demonstrating and evidencing that controls work; mapping to standards | Security must be *proven*, not asserted — to auditors, customers and regulators |
| 39 | Starting/Developing a Career | Finding roles, writing a resume/CV, interviewing | Skills only pay off when you can present them and get hired |

The thread running through all five is the same: **security is built in, measured, and
communicated** — not bolted on at the end.

### Core engineering literacy for security people

You do not need to be a full-time software engineer to work in security, but you do need enough
engineering literacy to read, reason about, and contribute to how systems are built. Four pieces
form the baseline.

#### 1. Version control (git)

**Version control** tracks changes to files over time, lets many people collaborate without
overwriting each other, and lets you move back to any earlier state. **Git** is the de-facto
standard. For a security professional git is unavoidable: source code, infrastructure-as-code,
detection rules, exploit scripts, and your own notes all live in git. The core model:

```
 working directory  --git add-->  staging area  --git commit-->  repository (history)
   (your edits)                    (what's next                   (permanent snapshots,
                                     to save)                       each with a hash + message)
```

A **commit** is a labelled snapshot of your files with a unique hash, an author, a timestamp, and a
message. The **log** is the ordered chain of commits — the project's memory. From a security
standpoint git history is also *evidence*: it shows who changed what, when, and why, which matters
for audits and incident timelines. This module's lab has you drive git by hand on a throwaway
notebook repository.

#### 2. The SDLC and where security fits ("shift left")

The **software development lifecycle (SDLC)** is the sequence of phases software moves through:

```
 Requirements → Design → Implement → Test → Deploy → Operate/Maintain
      │           │         │         │        │           │
   security at EVERY phase, not only at Test/Deploy:
   abuse cases  threat    secure    security   hardened   monitoring,
                model     coding    testing    config     patching
```

Historically, security was a gate near the end ("pen-test it just before launch"). The problem:
flaws found late are expensive and sometimes impossible to fix without redesign. **Shift left**
means moving security activities *earlier* and *continuously* — threat modelling during design,
secure-coding standards and code review during implementation, automated security checks during
test. The earlier a defect is caught, the cheaper it is to fix; this is one of the most repeated
findings in software engineering.

#### 3. Basic CI/CD awareness

**CI/CD** stands for **Continuous Integration / Continuous Delivery (or Deployment)**. A **pipeline**
automatically builds, tests, and ships code whenever it changes:

```
 git push ─► [ build ] ─► [ run tests ] ─► [ security scans ] ─► [ deploy ]
                                             (SAST, dependency,
                                              secret, container
                                              scanning)
```

Security's role is to put automated gates in the pipeline — static analysis (SAST), dependency and
vulnerability scanning, secret detection, container image scanning — so problems are caught on every
change, not once a year. You do not need to build a pipeline in SEC-100, but you should recognise the
vocabulary and the idea that **security is automated into the flow of delivery**.

#### 4. Reading code

A large part of build-side security is *reading* code you did not write and asking: where does
untrusted input enter, what does it touch, what could go wrong? You do not need to be able to write
every language, but you should be able to follow the control flow of a small program, recognise a
function that handles user input, and spot obviously dangerous patterns (string-concatenated SQL,
unchecked buffer sizes, shelling out with user data). This skill grows directly from the scripting
modules (08-09) and from reading real projects on sites like GitHub.

### Breadth versus depth

Early in a career, **breadth** wins: SEC-100 deliberately samples offense, defense, and build so you
can find what fits you. Breadth lets you talk to specialists, understand how your piece connects, and
make an informed choice of direction. Over time you add **depth**: one or two areas you know cold.
The common shape is a **"T"** — broad awareness across the field, deep expertise in a column or two.
You are not expected to pick your column now. The goal of this block is to give you enough of the
build dimension to make that choice deliberately later.

```
   breadth  ─────────────────────────────────────►
   (know a little about a lot)
   ┌───────────────────────────────────────────┐
   │   off   def   build   cloud   crypto  ...  │
   └──────────────────┬──────────────────────── ┘
            depth      │  (know one or two cold)
                       ▼
                   e.g. AppSec
```

### Building a personal practice

Skills do not appear from finishing a course; they come from a repeated, deliberate practice you own.
The durable habits:

- **Home lab.** Keep the safe, isolated, resettable environment from module 04 and grow it: add VMs,
  containers, vulnerable-by-design apps. It is where you try things without risk.
- **CTFs and guided challenges.** Capture-the-flag events and practice platforms give bite-sized,
  legal problems with clear success conditions — excellent for reps and for discovering gaps.
- **Open-source contribution.** Fixing a bug, improving docs, or adding a test to a public project
  teaches you to read real code, use git and pull requests, and work with a review process — exactly
  the build-side workflow employers use.
- **Documentation and note-taking.** The lab-notebook habit from module 04, now kept under version
  control so your notes have history like code.
- **Structured study.** A written plan with goals, milestones and a schedule beats drifting. Revisit
  and revise it.
- **A portfolio.** A public, tidy record of what you have built and solved — a notes repo, write-ups,
  small tools, contributions. It is what turns "I studied security" into evidence a hiring manager
  can see (module 39 builds on this).

This module's lab starts all of these at once in the smallest possible way: a git-tracked lab
notebook, a project structure, a completed learning plan, and a small script you finish yourself.

### Working safely and legally (still applies)

Nothing in this block changes the rule from module 04: **only ever test systems you own or are
explicitly authorised to test.** Building skills — including the lab below — happens on your own
machine, your own repositories, and intentionally vulnerable software licensed for practice. When you
contribute to open source, follow each project's contribution and security-disclosure rules.

## Technique walkthroughs

The "techniques" here are the working habits the lab turns into concrete exercises. This section
explains the *what* and *why*; the lab gives exact steps, and the answers give the full solution.

### Technique 1: Initialise a version-controlled notebook

**What.** In a *throwaway* directory you create (never the course repo), run `git init`, set a local
identity, and confirm the repository exists.

**Why it works.** A repository gives every later change a history. Using a separate throwaway
directory keeps your experiments isolated and means a mistake never touches anything important.

```
$ mkdir -p ~/sec-lab-notebook && cd ~/sec-lab-notebook
$ git init
Initialized empty Git repository in .../sec-lab-notebook/.git/
$ git config user.name  "Lab Learner"      # local to this repo
$ git config user.email "learner@example.com"
$ git status
On branch main ... No commits yet
```

Expected result: a `.git/` directory exists and `git status` reports a repo with no commits yet.

### Technique 2: Make and inspect commits

**What.** Create a small project structure, stage it, commit it, and read the history.

**Why it works.** Staging (`git add`) then committing (`git commit`) is the fundamental loop; reading
history (`git log`, `git show`, `git diff`) is how you understand any project — yours or someone
else's.

```
$ mkdir -p notes scripts
$ printf '# Security lab notebook\n' > README.md
$ git add README.md notes scripts
$ git commit -m "Initial notebook structure"
$ git log --oneline
<hash> Initial notebook structure
```

Expected result: `git log` shows your commit(s) with their messages, in order. (Git does not track
empty directories, so add a file inside each, e.g. a `.gitkeep` or a real note.)

### Technique 3: Write a notebook entry and version it

**What.** Add a dated notebook entry from the provided template, commit it, and view the change.

**Why it works.** It makes note-taking a *versioned* activity — you can see how your understanding
grew over time — and gives you more commits to inspect with `git diff` and `git show`.

```
$ cp <lab>/templates/notebook-entry.template.md notes/2026-12-16-module-34.md
# ...edit the file to fill it in...
$ git add notes/2026-12-16-module-34.md
$ git commit -m "Add module 34 notebook entry"
$ git show --stat HEAD
```

Expected result: a second (or later) commit whose diff adds your notebook entry.

### Technique 4: Complete and run a small Python script

**What.** Finish the TODOs in the provided `skill_inventory.py` (standard library only) so it runs
and prints a `MARKER:` line.

**Why it works.** It previews build-side work — reading and completing someone else's code — using
the scripting skills from module 08. The script summarises the SEC-100 skill areas and derives a
deterministic marker, so a correct completion always prints the same value.

```
$ python3 scripts/skill_inventory.py
Skill areas: 5
Total sampled modules: 19
MARKER: BUILD-SKILLS-XXXXXXXX
```

Expected result: the script runs without error and prints a `MARKER:` token. The exact token is for
`check.py` to verify — the lab does not give it to you.

### Technique 5: Complete a learning plan mapped to SEC-100

**What.** Fill in the provided `learning-plan.template.md`: your goal, target role area, a self-rating
across the SEC-100 skill areas, chosen next steps (home lab / CTF / open source / portfolio), and a
schedule. Commit it.

**Why it works.** A written plan turns a vague intention into a route with milestones, and mapping it
to the skill areas forces you to think in breadth-then-depth terms. The completed plan is your first
portfolio artefact.

Expected result: a `learning-plan.md` in your repo with every `<FILL IN>` replaced and at least a few
next-step checkboxes marked.

### Technique 6: Grade yourself with check.py, then tear down

**What.** Run the provided grader against your notebook directory; it verifies git history, project
structure, a completed plan, and the recovered marker. Then remove the throwaway directory.

**Why it works.** A measurable success condition (all checks pass) is how real build/assurance work
is evidenced. Teardown keeps your machine clean and reinforces the disposable-lab habit.

```
$ python3 <lab>/check.py ~/sec-lab-notebook
[PASS] git repository present
[PASS] at least 4 commits
...
RESULT: all checks passed
```

Expected result: every check passes. The grader never touches the course repo — it only reads the
directory you point it at.

## Tools reference

| Tool | What it is | Example |
|------|------------|---------|
| `git init` | Create a new repository in the current directory | `git init` |
| `git config` | Set identity/options (use without `--global` to keep it local to the repo) | `git config user.name "Lab Learner"` |
| `git add` | Stage changes for the next commit | `git add README.md notes/` |
| `git commit` | Save a snapshot with a message | `git commit -m "Add notebook entry"` |
| `git status` | Show staged/unstaged/untracked state | `git status` |
| `git log` | Show commit history | `git log --oneline` |
| `git diff` | Show changes between states | `git diff HEAD~1 HEAD` |
| `git show` | Show one commit's details and diff | `git show --stat HEAD` |
| `python3` | Python 3 interpreter (stdlib only here) | `python3 scripts/skill_inventory.py` |
| `check.py` *(provided)* | Offline grader for the lab | `python3 check.py ~/sec-lab-notebook` |

Key habits, not flags:
- Work in a **throwaway directory you created** — never run `git init` or any `git` command inside the
  course repo.
- Write **clear, imperative commit messages** ("Add notebook entry", not "stuff").
- Prefer `git config` **without `--global`** in a lab so you do not change your machine-wide identity.

## Common pitfalls

- **Running git in the wrong directory.** The single biggest risk here is running `git init` or
  `git add .` inside the SEC-100 course repo. Always `cd` into your own throwaway directory first and
  confirm with `pwd` before touching git.
- **`git add .` sweeping in junk.** Staging everything can capture editor temp files, virtualenvs, or
  secrets. Stage named paths, and use a `.gitignore` for things that should never be committed.
- **Committing secrets.** Never commit credentials, API keys, tokens, or `.env` files. Git history is
  permanent; a leaked secret in history is leaked even after you delete the file.
- **Empty directories "disappear."** Git tracks files, not folders; an empty `notes/` or `scripts/`
  will not be committed until it contains a file.
- **Confusing breadth with depth.** Collecting certificates and tutorials without ever going deep (or
  the reverse — tunnelling into one topic with no context) both stall a career. Aim for the "T".
- **Treating the plan as one-and-done.** A learning plan you never revisit is decoration. Schedule a
  review.
- **Vague commit messages / no notes.** Undocumented work is hard to learn from and impossible to show
  in a portfolio.

## Detection and mitigation

This is a foundational, non-offensive module, so there is no attack to detect. The defensive value is
in build-side hygiene — habits that map directly to professional controls you will meet in modules
35-39 and on the job:

- **Version control as an audit trail.** Commit history records who changed what, when and why —
  the same evidence used in change management, audits and incident timelines.
- **Shift-left mindset.** Catching issues at design/implementation (threat modelling, code review,
  secure defaults) is cheaper and safer than catching them in production; this is the core of module
  35 and of DevSecOps.
- **Automated gates (CI/CD).** SAST, dependency, secret and container scanning in a pipeline turn
  one-off reviews into continuous assurance.
- **Secrets never in source.** Keeping credentials out of repositories (and out of history) is a basic,
  high-impact control; secret-scanning exists because this is violated so often.
- **Assurance = evidence.** "All checks passed" from a grader is a toy version of demonstrating that
  controls work — the subject of module 38.

## Key takeaways

- Security is not only about breaking systems; the fastest-growing roles are about **building,
  architecting and assuring** them. This block (modules 35-39) adds that third pillar.
- The build-skills modules preview secure development (35), input validation (36), cloud architecture
  (37), assurance testing (38) and careers (39) — all sharing the idea that security is built in,
  measured and communicated.
- Core engineering literacy for security people: **version control (git)**, the **SDLC and
  "shift left"**, **basic CI/CD awareness**, and **reading code**.
- Aim for **breadth first, then depth** — the "T-shaped" professional.
- Build a **personal practice** you own: home lab, CTFs, open-source contribution, versioned notes,
  structured study, and a portfolio — and keep it under version control.
- The legal rule never changes: **only test systems you own or are authorised to test**, and never run
  git against the course repo — use a throwaway directory.

## Further reading

Public references only:

- Pro Git (Scott Chacon & Ben Straub), the official free git book — https://git-scm.com/book
- Git reference documentation — https://git-scm.com/docs
- OWASP, *Secure Software Development Lifecycle* / *Software Assurance Maturity Model (SAMM)* —
  https://owaspsamm.org/
- NIST SP 800-218, *Secure Software Development Framework (SSDF)* —
  https://csrc.nist.gov/pubs/sp/800/218/final
- OWASP, *DevSecOps Guideline* — https://owasp.org/www-project-devsecops-guideline/
- MITRE ATT&CK, *Supply Chain Compromise* (why build-side security matters) —
  https://attack.mitre.org/techniques/T1195/
- GitHub, *About pull requests* (how open-source contribution works) —
  https://docs.github.com/en/pull-requests
- Python Software Foundation, *Python Standard Library* — https://docs.python.org/3/library/index.html
