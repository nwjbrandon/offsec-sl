# Agent spec: generating self-study content

You are filling in a self-study tree built from OffSec's public course pages. Each module folder
needs learning content, a hands-on lab, and worked answers. This file defines what to produce.

## Inputs

Read these before writing anything for a module:

1. `courses/<course>/modules/<NN-topic>/module.json`: module title, official description, previous
   and next module, course objectives, prerequisites, certification and level.
2. `courses/<course>/README.md`: the course overview, objectives, full syllabus and FAQ. Use it to
   keep scope consistent with neighbouring modules and avoid repeating them.
3. `courses/<course>/syllabus.txt`: the official syllabus PDF as text (absent for EXP-401).
4. Content already generated in earlier modules of the same course, so you can build on it rather
   than re-teach it.

The official description is the scope. Teach what it names (tools, techniques, concepts), at the
depth the course level implies:

| Level | Audience | Depth |
|-------|----------|-------|
| 100 | Beginners | Explain from first principles; define every term |
| 200 | Working practitioners | Assume the prerequisites; focus on technique and methodology |
| 300 | Experienced practitioners | Assume the 200-level course; go deep on internals and edge cases |
| 400 | Experts | Research-level; mitigation internals, original exploitation |

## Ground rules

- **Write original material.** Build it from the public syllabus and your own knowledge. Do not
  reproduce OffSec's proprietary course text, lab machines, flags or exam content, and do not
  present anything as official OffSec material.
- **Legal targets only.** Every lab runs on machines the learner owns: local Docker containers,
  local VMs, or freely licensed intentionally vulnerable software (e.g. DVWA, Juice Shop,
  Metasploitable, GOAD, vulnerable-by-design AD labs, CloudGoat). Never point exercises at third-party
  systems, public IPs or real services. Wireless labs use the learner's own AP and adapters.
- **Reproducible.** Pin image tags and software versions. Say what host resources the lab needs.
  Prefer `docker compose` where the topic allows; give a VM recipe (Vagrant or step-by-step) where
  it needs Windows, Active Directory, a kernel debugger or real hardware.
- **Defensive angle.** For offensive modules, end with detection and remediation for what was
  attacked. For defensive modules (SOC-200, IR-200, TH-200), generate the attack telemetry the
  learner then has to detect.
- **Be honest about gaps.** If a lab can't be fully reproduced locally (licensed software, specific
  hardware), say so and give the closest practical substitute.

## Output per module

Replace each placeholder file. Remove the `<!-- STATUS: TODO -->` line from a file when it is
complete; `scripts/status.py` uses that marker to track progress.

### `content.md`: learning content

```
# <Module title>
## Learning objectives      3-6 measurable outcomes for this module
## Background               concepts and theory, with diagrams in mermaid or ASCII where useful
## Technique walkthroughs    one section per technique: what, why it works, commands, expected output
## Tools reference           the tools used, key flags, a one-line example each
## Common pitfalls
## Detection and mitigation
## Key takeaways
## Further reading          public references only (RFCs, vendor docs, MITRE ATT&CK IDs, papers)
```

### `lab/`: the hands-on lab

- `lab/README.md`: goal, requirements, setup steps, network diagram, then numbered exercises.
  Each exercise gives a scenario and a measurable success condition (a flag, a value to retrieve,
  a detection rule that fires), and no solution.
- Setup files beside it as needed: `docker-compose.yml`, `Vagrantfile`, scripts, sample logs or
  PCAPs, vulnerable source code. Keep them small and readable.
- 3-8 exercises, ordered easy to hard; the last one combines the module's skills.
- Include a teardown or reset step.

### `answers/`: worked solutions

- `answers/README.md`: for each exercise, the full solution path: commands, output, the reasoning
  at each decision point, and the dead ends worth knowing about.
- Solution scripts or exploit code as separate files, referenced from the README.
- A short self-check quiz (5-10 questions) with answers at the end.

## Capstone and challenge modules

Modules titled "Assembling the Pieces", "Capstone", "Challenge" or similar have no single topic.
Build a multi-host scenario that chains skills from earlier modules in the course, and write the
answers as a full engagement report.

## Workflow

1. Pick modules in syllabus order within a course; later modules depend on earlier ones.
2. Write `content.md`, then `lab/`, then `answers/`. Check every exercise is solvable using only what
   the content teaches plus the prerequisites.
3. Run `python3 scripts/status.py` to update `PROGRESS.md`.
