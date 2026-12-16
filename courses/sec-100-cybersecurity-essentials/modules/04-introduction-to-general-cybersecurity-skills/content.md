# Introduction to General Cybersecurity Skills

Course: SEC-100, Module 04 · Level 100 (Foundational)

This module is the on-ramp to the "general skills" block of SEC-100 (modules 05-15). It does
not teach Linux, Python, networking or cryptography in depth — each gets its own module later.
Its job is to explain *why* those skills matter, to give you a safe place to practice them, and
to show you how a security practitioner actually learns: by doing, carefully, on systems they own.

## Learning objectives

By the end of this module you should be able to:

1. Explain why hands-on fundamentals (operating systems, command line, scripting, networking,
   cryptography) underpin every cybersecurity role, offensive or defensive.
2. Set up a safe, isolated local practice environment and describe the role of snapshots,
   isolation, and reset in that environment.
3. Describe the "learning by doing" mindset and the habit of structured note-taking, and start
   a lab notebook you will reuse throughout the course.
4. State the legal and ethical rule that governs all practice work: you only touch systems you
   own or are explicitly authorised to test.
5. Outline what each upcoming general-skills module (05-15) covers and why it is a building block.

## Background

### What "general skills" means

Cybersecurity has many specialties — penetration testing, SOC analysis, incident response, cloud
security, and more. The day-to-day work differs, but a shared layer of **technical literacy** sits
underneath all of them. If you cannot read a process list, follow a shell pipeline, write five
lines of script to parse a log, or reason about an IP address and a port, every specialty becomes
much harder to learn. These shared abilities are the "general skills," and they are what the next
eleven modules build.

Think of it like the tools on a workbench rather than a single machine:

```
                       General cybersecurity skills
                       (the shared workbench)
   ┌──────────┬──────────┬───────────┬──────────┬────────────┬──────────┐
   │  OS /    │ Scripting│ Networking│ Firewalls│   Cloud    │  Crypto  │
   │ shell    │ & data   │           │          │  & Gen-AI  │          │
   └────┬─────┴────┬─────┴─────┬─────┴────┬─────┴─────┬──────┴────┬─────┘
        │          │           │          │           │           │
        └──────────┴───────────┴──────────┴───────────┴───────────┘
                               │
      ┌────────────────────────┼─────────────────────────┐
   Offensive                Defensive                   Build
   (pentest, red team)     (SOC, IR, hunting)       (secure dev, cloud arch)
```

### Why hands-on fundamentals matter

Reading about a skill is not the same as owning it. Security work is adversarial and detail-driven:
a single misread flag, an off-by-one port, or a misunderstanding of how a shell quotes a string can
be the difference between a finding and a false lead. The only reliable way to build that fluency is
repetition in a real environment. That is why SEC-100 pairs every concept with a lab, and why this
course expects you to type commands rather than only watch them.

A short tour of the five pillars you will practice:

- **Operating systems and the command line.** Most servers and much tooling run on Linux; most
  endpoints run Windows. You need to move around both from a terminal — list files, inspect
  processes, read logs, manage permissions. Modules 05 (Linux) and 06 (Windows) cover these.
- **Scripting and data transformation.** Security generates huge amounts of text: logs, scan
  output, captures. You turn that into answers by filtering, reshaping, and automating. Modules 07
  (data transformation), 08 (Python) and 09 (PowerShell) cover these.
- **Networking.** Attacks travel over networks; defenses sit on them. You need to reason about
  addresses, ports, protocols, and how a packet gets from A to B. Modules 10, 11 (enterprise) and
  12 (firewalls) cover these.
- **Cloud and Gen-AI.** Modern infrastructure increasingly lives in cloud providers, and generative
  AI is now both a tool and an attack surface. Modules 13 (cloud) and 14 (Gen-AI) cover these.
- **Cryptography.** Confidentiality and integrity rest on crypto. You do not need to invent
  algorithms, but you must know what they guarantee and where they break. Module 15 covers this.

### A safe place to practice: the lab environment

Everything you do in this course should run inside an environment you control and can throw away.
Two common shapes:

```
   Your computer (host)
   ┌───────────────────────────────────────────────┐
   │  Browser, notes, course material               │
   │                                                 │
   │   ┌───────────────────────┐   ┌──────────────┐ │
   │   │  Virtual machine (VM)  │   │  Containers  │ │
   │   │  full guest OS, its    │   │  lightweight │ │
   │   │  own kernel, snapshots │   │  app sandbox │ │
   │   └───────────────────────┘   └──────────────┘ │
   │        isolated from the host network/files     │
   └───────────────────────────────────────────────┘
```

- A **virtual machine** (VirtualBox, VMware, Hyper-V, UTM, QEMU) runs a complete guest operating
  system inside a window on your computer. It is heavier but gives you a full, realistic system.
- **Containers** (Docker, Podman) package an application and its dependencies into a lightweight,
  disposable sandbox. They start in seconds and are ideal for spinning up a single vulnerable app.

Three properties make a lab *safe*:

1. **Isolation.** The lab cannot reach your real files or the wider network except where you
   explicitly allow it. A broken or compromised lab stays contained.
2. **Snapshots / reset.** Before you try something risky, take a snapshot (VM) or note that a
   container is disposable. If things break, roll back to a known-good state in seconds instead of
   rebuilding. "Break it, learn, reset" is the whole point.
3. **Reproducibility.** Pin versions (a specific image tag, a specific OS release) so the lab you
   build today behaves the same next week — and so a walkthrough's output matches yours.

### The mindset: learning by doing

The practitioners who improve fastest treat every exercise as an experiment:

- Form a small hypothesis ("if I send this, I expect that").
- Run it and observe the *actual* output, not the output you assumed.
- When something surprises you, stop and understand *why* before moving on — surprises are where
  the real learning is.
- Keep going when it is hard. Fluency comes from reps, and early reps are supposed to feel slow.

This loop is sometimes called the OODA-style loop (observe, orient, decide, act), but you do not
need the jargon — you need the habit.

### Note-taking and documentation habits

Good notes are not bureaucracy; they are a professional skill that shows up directly in the job.
Penetration testers deliver reports, SOC analysts write tickets and case notes, responders keep
timelines. Start the habit now. For every exercise, record:

- **Objective** — what you were trying to do.
- **Commands run** — the exact command, copy-pasteable.
- **Output / evidence** — what actually happened (trimmed, but faithful).
- **What it means** — your interpretation and any follow-up questions.

This module's lab gives you a reusable notebook template to make that routine.

### Working safely and legally

This is the rule that never bends:

> **Only ever test systems you own or have explicit, written permission to test.**

Running scans, exploits, or "just trying something" against a computer, network, website, or cloud
account that is not yours — even out of curiosity, even if you cause no visible harm — is unlawful
in most jurisdictions (for example under computer-misuse / unauthorized-access laws) and violates
OffSec's and any employer's rules of engagement. Every lab in this course runs on machines you set
up locally or on intentionally vulnerable software that is licensed for this purpose. When you have
a job, that permission comes from a signed scope document; while you study, it comes from the simple
fact that the lab is yours. Build the discipline now, because the tools only get more powerful.

### A map of what comes next

| Module | Skill | Why it matters |
|--------|-------|----------------|
| 05 Linux Basics | Navigate and administer Linux from the shell | Most servers and security tooling are Linux-based |
| 06 Windows Basics | Navigate Windows and its security model | Most endpoints and enterprise estates are Windows |
| 07 Data Transformation | Filter, reshape, and clean text data | Logs and scan output are only useful once transformed |
| 08 Python Scripting | Automate tasks and build small tools | The default language for security automation and tooling |
| 09 PowerShell Scripting | Automate on Windows | The native way to script and investigate Windows |
| 10 Networking Fundamentals | Protocols, addresses, ports, data flow | Attacks and defenses both live on the network |
| 11 Enterprise Networks | How larger networks are built and break | Real targets are networks, not single hosts |
| 12 Network Firewalls | How traffic is filtered and controlled | A core control on every internet-connected network |
| 13 Cloud Computing | Service and deployment models, shared responsibility | Infrastructure is increasingly cloud-hosted |
| 14 Generative AI | AI as tool, threat, and attack surface | A fast-growing part of the modern landscape |
| 15 Cryptography | What encryption and hashing guarantee | Underlies confidentiality and integrity everywhere |

You do not need to master these before continuing — that is what modules 05-15 are for. The goal
of *this* module is to know the map, have a safe place to practice, and start your notebook.

## Technique walkthroughs

The "techniques" here are the working habits of a practitioner. The lab turns each into a concrete
exercise; this section explains the *what* and *why*.

### Technique 1: Confirm your practice environment

**What.** Before studying, verify you have a working toolkit: a terminal/shell, a scripting
runtime (Python 3), and, optionally, a container runtime (Docker or Podman) or a VM hypervisor.

**Why it works.** Knowing exactly what is installed — and its version — removes a whole class of
confusion later ("the command behaves differently for me"). Recording versions is also your first
piece of reproducible documentation.

Typical checks (exact syntax varies by OS; the lab gives OS-agnostic steps):

```
$ python3 --version         # or: python --version
Python 3.12.8

$ docker --version          # optional
Docker version 27.x, build ...
```

Expected result: each tool either reports a version, or you note that it is absent and pick an
alternative path (the lab is solvable with just Python and a shell).

### Technique 2: Basic shell orientation

**What.** Answer three questions about your current environment from the command line: *Where am
I? Who am I? What is here?*

**Why it works.** These are the first things you check on any system you land on, in any role. They
anchor everything else.

```
$ pwd
/home/student

$ whoami
student

$ ls -a
.  ..  .bashrc  notes
```

Expected result: a directory path, a username, and a file listing — recorded in your notebook.

### Technique 3: A tiny bit of scripting

**What.** Run a one-line Python program that computes something — for example, a SHA-256 hash of a
string.

**Why it works.** It proves your scripting runtime works, and it previews two later skills at once:
scripting (module 08) and hashing (module 15). Hashes turn up constantly in security work — file
integrity, password storage, malware identification.

```
$ python3 -c "import hashlib; print(hashlib.sha256(b'hello lab').hexdigest())"
<a 64-character hex string>
```

Expected result: a deterministic 64-character hexadecimal string — the same every time for the
same input, which is the whole point of a hash.

### Technique 4: A basic local network check

**What.** Start a small web service that is bound to your own machine (localhost only), then read
it from a client. This is done entirely offline, against yourself.

**Why it works.** It makes the idea of *client, server, address, and port* concrete without
touching anyone else's systems — the safe, legal way to learn networking. Python's standard library
can serve a directory in one command:

```
# terminal 1: serve the current directory on localhost port 8000
$ python3 -m http.server 8000 --bind 127.0.0.1

# terminal 2: read it back
$ python3 -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8000/').status)"
200
```

Expected result: the server logs an incoming request, and the client prints `200` (HTTP "OK").
You have just run both halves of a network conversation on a machine you own.

### Technique 5: Keep a structured notebook

**What.** For each exercise above, fill in Objective / Commands / Output / Meaning in a reusable
template.

**Why it works.** It converts activity into recallable knowledge and builds the reporting muscle
every cybersecurity role needs. By the end of the lab you have a completed notebook you can keep
using in modules 05-15.

### Optional technique: disposable containers

**What.** If you have Docker, run a pinned container, do something inside it, then remove it.

**Why it works.** It demonstrates isolation and reset in the lightest possible way: the container
is a sandbox, and deleting it returns you to a clean state — the container analogue of a VM
snapshot rollback.

## Tools reference

| Tool | What it is | Example |
|------|------------|---------|
| Terminal / shell (bash, zsh, PowerShell) | Text interface to the OS | `pwd`, `ls`, `whoami` |
| `python3` | Python 3 interpreter (stdlib only here) | `python3 -c "print(1+1)"` |
| `python3 -m http.server` | Built-in local web server | `python3 -m http.server 8000 --bind 127.0.0.1` |
| `urllib.request` (Python stdlib) | Simple HTTP client, no install needed | `urllib.request.urlopen(url).status` |
| `hashlib` (Python stdlib) | Hashing (SHA-256, etc.) | `hashlib.sha256(b'x').hexdigest()` |
| Docker / Podman *(optional)* | Container runtime for disposable sandboxes | `docker run --rm python:3.12.8-slim-bookworm python -V` |
| VM hypervisor *(optional)* | Full guest OS with snapshots | VirtualBox / VMware / Hyper-V / UTM |

Key habits, not flags:
- Prefer `--bind 127.0.0.1` so a test service is reachable only from your own machine.
- Prefer `docker run --rm` so the container is deleted when it exits — disposable by default.
- Pin versions (image tags, OS releases) so results are reproducible.

## Common pitfalls

- **Treating reading as practice.** Watching a walkthrough is not the same as typing it. Do the lab.
- **No isolation.** Running exercises directly on your main OS with no VM/container and no reset
  plan. Even harmless-looking practice should live somewhere you can roll back.
- **Forgetting to pin versions.** "It worked yesterday" bugs are almost always a drifting version.
- **Binding a service to all interfaces.** Using `0.0.0.0` instead of `127.0.0.1` can expose a test
  service to your local network. For practice, bind to localhost.
- **Skipping notes.** Undocumented work evaporates. Fill the notebook *as you go*, not afterwards.
- **The big one — testing something that isn't yours.** Curiosity does not make it legal. If you did
  not set it up or get written permission, it is off-limits.
- **Leaving labs running.** Forgotten containers, VMs, and `http.server` processes waste resources
  and clutter your machine. Always tear down.

## Detection and mitigation

This is a foundational, non-offensive module, so there is no attack to detect. The defensive
takeaways are about your *own* practice hygiene — habits that also map directly to professional
controls:

- **Isolation and least exposure.** Keep labs contained and bind services to localhost. On the job
  this becomes network segmentation and firewalling (modules 11-12).
- **Reset to known-good.** Snapshots and disposable containers mirror the real-world controls of
  golden images and infrastructure-as-code: a clean, reproducible baseline you can restore.
- **Change tracking via notes.** Your notebook is a personal version of the audit trail and case
  documentation that SOC and IR teams rely on (modules 24-25).
- **Authorisation before action.** Your "only my own systems" rule is the study-time version of a
  signed rules-of-engagement / scope document on a real engagement.

## Key takeaways

- The general skills — OS/shell, scripting and data, networking, firewalls, cloud/AI, cryptography —
  are the shared foundation under every cybersecurity role. Modules 05-15 teach them in depth; this
  module frames them.
- You learn security by doing it repeatedly in a safe, isolated, resettable environment (a VM or
  containers), with pinned versions for reproducibility.
- Snapshots and disposable containers let you "break it, learn, reset" without fear.
- Structured note-taking turns activity into knowledge and builds the reporting habit the job needs.
- Only ever test systems you own or are explicitly authorised to test — no exceptions.

## Further reading

Public references only:

- NIST SP 800-115, *Technical Guide to Information Security Testing and Assessment* —
  https://csrc.nist.gov/pubs/sp/800/115/final (why testing is scoped and authorised)
- Python Software Foundation, *Python Standard Library* (`hashlib`, `http.server`, `urllib`) —
  https://docs.python.org/3/library/index.html
- Docker documentation, *Get started* — https://docs.docker.com/get-started/
- The Linux Foundation / GNU, *Bash Reference Manual* — https://www.gnu.org/software/bash/manual/
- MDN Web Docs, *An overview of HTTP* — https://developer.mozilla.org/en-US/docs/Web/HTTP/Overview
- OWASP, *Vulnerable Web Applications Directory* (legitimately practisable targets) —
  https://owasp.org/www-project-vulnerable-web-applications-directory/
