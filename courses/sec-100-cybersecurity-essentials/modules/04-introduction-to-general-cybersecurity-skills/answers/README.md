# Answers: Introduction to General Cybersecurity Skills

Course: SEC-100, Module 04 · Level 100 (Foundational)

Worked solutions for every lab exercise. Commands are shown for Linux/macOS (bash/zsh) first, with
Windows PowerShell equivalents where they differ. Your exact output (versions, hostnames) will
differ — what matters is that you can produce the expected *kind* of result and record it.

> Reminder: everything runs on your own machine against `127.0.0.1`. Never aim these at a host you
> do not own.

## Exercise 1 — Inventory your toolkit

Find your OS, shell, Python version, and whether a container runtime exists.

```
# Which shell am I in?
echo $0                      # bash/zsh prints the shell name
$PSVersionTable              # PowerShell: prints version info

# Operating system
uname -a                     # Linux/macOS
# PowerShell:
#   [System.Environment]::OSVersion.VersionString

# Python version
python3 --version
# Windows may use:  python --version   or   py --version

# Container runtime (either may be absent -- that is fine)
docker --version
podman --version
```

Example output:

```
$ python3 --version
Python 3.12.8
$ docker --version
Docker version 27.3.1, build ce1223035a
```

Record in the notebook's Environment section, e.g.: `OS: Ubuntu 24.04`, `Shell: bash`,
`Python 3.12.8`, `Container runtime: Docker 27.3.1 present`.

**Reasoning / dead ends.** If `python3` is "command not found", try `python` or `py` — on Windows
the launcher is `py`. If both fail, Python is not installed; install it from python.org (or your
package manager) before continuing. A missing Docker is not a problem: only the optional Exercise 5
needs it.

## Exercise 2 — Shell orientation

```
pwd       # where am I  -> e.g. /home/student/sec100-m04
whoami    # who am I     -> e.g. student
ls -a     # what is here -> should include notebook.md
```

PowerShell equivalents: `Get-Location` (or `pwd`), `whoami`, `Get-ChildItem` (or `ls`).

Example:

```
$ pwd
/home/student/sec100-m04
$ whoami
student
$ ls -a
.  ..  notebook.md  notebook-template.md  check.py  docker-compose.yml
```

**Reasoning.** These three commands are the universal "orient yourself" step on any system. The
success condition is only met once `notebook.md` is present in the listing — which means you did the
setup copy step.

## Exercise 3 — One-line script (SHA-256)

```
python3 -c "import hashlib; print(hashlib.sha256(b'sec-100 general skills').hexdigest())"
```

Expected output (this value is deterministic — anyone hashing the exact same string gets it):

```
38bbf6662e530293b94a26b42d72bee4a60edae901a384611bdd617bd1d10616
```

That is the SHA-256 digest of the exact string `sec-100 general skills` (one space between words,
no quotes, no trailing space). The point is that the output is **identical every time** — verify by
running the command twice.

**Reasoning / why identical.** A cryptographic hash is a deterministic function: the same input
always yields the same digest. That property is what makes hashes useful for integrity checking and
identification (module 15 goes deeper). The `b'...'` prefix makes a *bytes* literal, which is what
`hashlib` expects. Dead end: passing a normal (text) string raises
`TypeError: Strings must be encoded before hashing` — hence the `b`.

> Note: the lab only requires that *your* value is 64 hex chars and stable across runs. If you got a
> different digest, check for a typo in the string (a stray quote, double space, or trailing space
> changes the hash completely — which is exactly the sensitivity that makes hashing useful).

## Exercise 4 — Local network conversation

Terminal 1 (server), from your working directory:

```
python3 -m http.server 8000 --bind 127.0.0.1
```

Terminal 2 (client) — request the page, print the status, and save it as evidence:

```
python3 -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8000/').status)"
# save the status for the checker:
python3 -c "import urllib.request; open('evidence_status.txt','w').write(str(urllib.request.urlopen('http://127.0.0.1:8000/').status))"
```

Expected: the client prints `200`, `evidence_status.txt` now contains `200`, and the server terminal
logs something like:

```
127.0.0.1 - - [16/Dec/2026 10:00:00] "GET / HTTP/1.1" 200 -
```

One-sentence definitions for the notebook:
- **Client** — the program that initiates the request (here, the `urllib` one-liner).
- **Server** — the program that listens and responds (here, `http.server`).
- **Port** — the numbered endpoint on the host where the server listens (here, 8000).
- **Status 200** — HTTP's "OK": the request succeeded and the server returned the resource.

**Reasoning / dead ends.** If you bound to `--bind 127.0.0.1`, the service is reachable only from
the same machine — that is deliberate isolation. If port 8000 is already in use you will see
`OSError: [Errno 98] Address already in use`; pick another port (e.g. 8080) and use it in the client
URL too. Remember to stop the server with `Ctrl+C` afterwards (see teardown).

## Exercise 5 — Disposable sandbox (optional)

Using the provided compose file:

```
docker compose up
# ... prints e.g.:  sec100-m04-sandbox  | container python: 3.12.8
docker compose down
```

Or the one-liner equivalent:

```
docker run --rm python:3.12.8-slim-bookworm python -V
# Python 3.12.8
```

Record the in-container Python version and this note: removing the container (`--rm` or
`compose down`) discards everything that happened inside it and returns you to a clean state — the
same idea as rolling a VM back to a snapshot, just lighter and faster.

**Reasoning.** `network_mode: none` and no mounted volumes mean the container cannot reach your
network or files — isolation by default. The pinned tag `python:3.12.8-slim-bookworm` guarantees the
same image every run (reproducibility). Dead end: `docker compose` (v2, space) vs `docker-compose`
(v1, hyphen) — use whichever your install provides.

## Exercise 6 — Complete and verify your notebook

Fill in every section of `notebook.md`, remove all `TODO` / `<...>` placeholders, and add your
reflection. Then:

```
python3 check.py
```

Expected when complete:

```
[PASS] notebook.md contains all required sections.
[PASS] notebook.md has no leftover placeholders.
[PASS] evidence_status.txt contains 200 (Exercise 4 verified).

Result: ALL CHECKS PASSED -- lab complete.
```

**Reasoning.** The checker enforces the lab's measurable success conditions without revealing
answers: it looks for the section headings, the absence of placeholders, and the `200` evidence from
Exercise 4. If it reports `NOT COMPLETE`, the `[FAIL]` lines tell you exactly what is missing.

## Self-check quiz

1. Name the five general-skill pillars this section of SEC-100 builds.
2. What three properties make a practice lab "safe"?
3. Why pin an image tag or OS version in a lab?
4. What is the single non-negotiable legal/ethical rule for all practice work?
5. In Exercise 4, which address did you bind the server to, and why does that matter?
6. Why does the same input always produce the same SHA-256 digest?
7. What is the container equivalent of rolling a VM back to a snapshot?
8. Give the four fields you record for every exercise in your notebook.
9. What does HTTP status code 200 mean?
10. Why is watching a walkthrough not a substitute for doing the lab?

### Answers

1. Operating systems / command line; scripting and data transformation; networking (incl.
   firewalls); cloud and generative AI; cryptography.
2. Isolation (it cannot reach your real files/network), snapshots or disposability (you can reset to
   a known-good state), and reproducibility (pinned versions so results are consistent).
3. So the environment behaves identically over time and matches walkthroughs — avoiding "it worked
   yesterday" drift bugs.
4. Only ever test systems you own or have explicit, written authorisation to test.
5. `127.0.0.1` (localhost); it means the service is reachable only from your own machine and is not
   exposed to the rest of the network.
6. Because a cryptographic hash is a deterministic function — identical input always maps to the
   identical digest; this is what makes hashes useful for integrity and identification.
7. Removing/recreating a disposable container (e.g. `docker run --rm` or `docker compose down`),
   which returns you to a clean baseline image.
8. Objective, Commands run, Output/evidence, and What it means (interpretation).
9. "OK" — the HTTP request succeeded and the server returned the requested resource.
10. Fluency in security work comes from repetition and from being surprised by real output; reading
    builds recognition, not the hands-on skill the job (and the exam) require.
