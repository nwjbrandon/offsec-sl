# Lab: Introduction to General Cybersecurity Skills

Course: SEC-100, Module 04 · Level 100 (Foundational)

## Goal

Stand up and verify a safe local practice environment, run a handful of basic orientation commands
across the skill areas you will study in modules 05-15, and start a structured lab notebook you can
reuse for the rest of the course. Everything here is **local and offline** — nothing leaves your
machine, and you only ever touch systems you own.

## Requirements

- A computer running Linux, macOS, or Windows.
- A terminal/shell:
  - Linux/macOS: the built-in Terminal (bash or zsh).
  - Windows: PowerShell, or Windows Subsystem for Linux (WSL), or Git Bash — any works.
- **Python 3.8 or newer** (only the standard library is used — nothing to `pip install`).
  - Check with `python3 --version` (on Windows this may be `python --version` or `py --version`).
- *Optional:* Docker or Podman, if you want to try Exercise 5.
- No internet connection is required for the core exercises.

> Legal/ethical rule for this and every later lab: **only test systems you own or are explicitly
> authorised to test.** Every command here runs against your own machine (localhost). Do not point
> any of it at another host, a public IP, or a real service.

## Lab layout

```
lab/
├── README.md               # this file
├── notebook-template.md    # copy this to notebook.md and fill it in
├── check.py                # optional stdlib-only self-checker
└── docker-compose.yml      # optional, pinned image for Exercise 5
```

## Network diagram

Everything runs on a single host, bound to the loopback address so it is unreachable from anywhere
else:

```
          Your computer (host)
   ┌──────────────────────────────────────────────┐
   │                                                │
   │   Python client  ───HTTP GET──▶  http.server   │
   │   (urllib)                       127.0.0.1:8000 │
   │                                                │
   │   (optional)  Docker container  python:3.12.8  │
   │               --rm, disposable                 │
   └──────────────────────────────────────────────┘
        bound to 127.0.0.1 — not visible on the LAN
```

## Setup

1. Open a terminal and move into a working directory you own, e.g.:

   ```
   cd ~            # Linux/macOS
   # or on Windows PowerShell:  cd $HOME
   mkdir sec100-m04 && cd sec100-m04
   ```

2. Copy this module's lab files into that directory (or work from the lab directory directly).

3. Make your own copy of the notebook to fill in — never edit the template in place:

   ```
   cp notebook-template.md notebook.md       # Linux/macOS
   # Windows PowerShell:  Copy-Item notebook-template.md notebook.md
   ```

You will record the results of every exercise in `notebook.md`.

## Exercises

Do them in order; each builds on the last. Record Objective / Commands / Output / Meaning for each
one in `notebook.md`. No solutions are given here — work them out from `content.md`.

### Exercise 1 — Inventory your toolkit (easy)

Find out what you have installed and write down the versions.

- Determine your operating system and which shell you are using.
- Find your Python 3 version.
- Check whether a container runtime (Docker or Podman) is present; record "present" or "absent" —
  either answer is fine, the rest of the lab works without one.

**Success condition:** the "Environment" section of `notebook.md` lists your OS, shell, and the
exact Python version string, plus whether a container runtime is available.

### Exercise 2 — Shell orientation (easy)

From the command line only, answer the three anchor questions: *Where am I? Who am I? What is here?*

**Success condition:** `notebook.md` records the output of a command that prints your current
directory, a command that prints your username, and a command that lists the files in the current
directory (and the current directory does contain your `notebook.md`).

### Exercise 3 — A one-line script (medium)

Using Python's standard library in a single command (no script file), compute the **SHA-256 hash**
of the exact string `sec-100 general skills` (no quotes, one space between words).

**Success condition:** `notebook.md` records the command and the resulting 64-character hexadecimal
string. Run it twice and confirm you get the identical value both times — note *why* that is
expected.

### Exercise 4 — A local network conversation (medium)

Be both the server and the client on your own machine.

- In one terminal, start a web server that serves your current directory on port **8000**, bound to
  **127.0.0.1** only (so it is not reachable from the rest of your network).
- In a second terminal, use a Python standard-library one-liner to request `http://127.0.0.1:8000/`
  and print the HTTP status code.
- Save the status code to a file named `evidence_status.txt` in your working directory (the checker
  looks for this).

**Success condition:** the client prints and `evidence_status.txt` contains `200`, the server
terminal shows a logged `GET /` request, and `notebook.md` explains what "client", "server",
"port", and "status 200" each mean in one sentence.

### Exercise 5 — Disposable sandbox *(optional, needs Docker/Podman)*

Demonstrate isolation and reset with a container. A pinned `docker-compose.yml` is provided.

- Start the service, confirm it ran a command inside the pinned container, then tear it down so no
  trace is left behind. (You can also do this directly with
  `docker run --rm python:3.12.8-slim-bookworm python -V`.)

**Success condition:** `notebook.md` records the Python version reported *from inside the container*
and a one-sentence note on how removing the container is the lightweight equivalent of rolling back
a VM snapshot.

### Exercise 6 — Complete and verify your notebook (capstone)

Finish `notebook.md`: every section filled in, no remaining `TODO` or `<...>` placeholders, and a
short "Reflection" noting one thing that surprised you and one of the five skill areas (from the
module map) you most want to get better at.

Then run the optional self-checker:

```
python3 check.py
```

**Success condition:** `check.py` reports all checks passed — meaning `notebook.md` has no leftover
placeholders and `evidence_status.txt` contains `200`.

## Teardown

1. Stop the web server from Exercise 4: return to its terminal and press `Ctrl+C`.
2. If you did Exercise 5, bring the container down and remove it:

   ```
   docker compose down          # if you used docker-compose.yml
   # the --rm form cleans up automatically on exit
   ```

3. Optionally keep `notebook.md` (you will reuse the notebook habit in later modules); you can
   delete the working directory `sec100-m04` entirely to return to a clean state.

```
cd .. && rm -rf sec100-m04      # Linux/macOS, only if you want to discard everything
```
