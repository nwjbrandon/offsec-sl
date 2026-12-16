# Lab: Python Scripting Fundamentals

Course: SEC-100, Module 08 · Level 100 (Foundational)

## Goal

Build a small set of **security scripting tools** using only the Python standard library, driven by a
realistic incident-triage scenario. You are handed the artifacts recovered from one host — an SSH auth
log, a JSON file of process events, a Base64-encoded value, and a suspicious binary — and you will
write Python to answer the questions an analyst actually asks: *Who was brute-forcing us? What ran?
What did the encoded command say? Is this file the known-bad dropper?* Each exercise ends in a specific,
checkable output (a count, a decoded string, a hash verdict, or a planted marker/flag).

Everything is **local and offline.** The scripts read only the provided files in `data/` and make no
external network calls. You only ever run code on a machine you own.

## Scenario

A junior analyst has pulled forensic artifacts off a web server, `web01`, after an alert fired. They
are in `data/`. Your job is to triage them with Python and produce a short set of findings, finishing
with a single combined marker that proves you tied the evidence together.

## Requirements

- **Python 3.8 or newer** (the lab pins **3.12.8** via Docker for reproducibility, but any 3.8+ works).
  - Check with `python3 --version` (Windows: `python --version` or `py --version`).
  - **Only the standard library is used — there is nothing to `pip install`.**
- A text editor to write `.py` files.
- *Optional:* Docker (or Podman) if you want the exact pinned interpreter — see "Pinned environment".
- No internet connection is needed. In fact the Docker setup disables networking entirely.

> **Legal/ethical rule.** Everything here runs against the provided local files and, where a network is
> mentioned at all, against `127.0.0.1` (your own machine). Never point any script at another host, a
> public IP, or a real service.

## Lab layout

```
lab/
├── README.md               # this file
├── requirements.txt        # dependency-pinning convention (no installs needed)
├── docker-compose.yml       # optional pinned Python 3.12.8 environment
├── check.py                # self-checker: runs your scripts, verifies the markers
└── data/
    ├── auth.log            # SSH authentication log from web01
    ├── events.json         # process-execution events (JSON)
    ├── encoded.txt         # a Base64-encoded value recovered from an event
    ├── dropper.bin         # a suspicious file to fingerprint
    └── dropper.sha256      # the expected SHA-256 of the known-bad dropper
```

You will **write your own scripts** in the `lab/` directory (next to `check.py`). The checker expects
these filenames:

```
count_lines.py   failed_logins.py   parse_events.py   decode.py   verify_hash.py   triage.py
```

No solutions are given here — work them out from `content.md`. Reference solutions live in
`../answers/` for after you have tried.

## Network diagram

Nothing leaves your machine. The optional container has networking switched off entirely:

```
              Your computer (host)
   ┌──────────────────────────────────────────────┐
   │   your .py scripts ──read──▶ data/ (local files)│
   │                                                │
   │   (optional) Docker: python:3.12.8-slim         │
   │              network_mode: none  (no network)   │
   │              data/ mounted read-only            │
   └──────────────────────────────────────────────┘
          no LAN, no internet, loopback only
```

## Setup

1. Open a terminal in this `lab/` directory (the one containing `check.py` and `data/`).

2. Confirm Python works and see your version:

   ```
   python3 --version
   ```

3. *(Optional)* **Pinned environment via Docker** — gives everyone the identical interpreter:

   ```
   docker compose run --rm lab bash        # drops you into /lab inside python:3.12.8
   # inside the container you can run:  python3 count_lines.py   etc.
   ```

   *(Alternatively, a local virtual environment — not required since there is nothing to install, but
   it is the professional habit shown in `requirements.txt`:)*

   ```
   python3 -m venv .venv
   . .venv/bin/activate                     # Windows: .venv\Scripts\activate
   # nothing to pip install -- stdlib only
   ```

4. Work through the exercises in order, saving each script in this directory. Run a script with
   `python3 <name>.py`. When you think an exercise is done, you can run `python3 check.py` at any time
   to see which markers you have produced.

## Exercises

Do them in order; each builds toward the final triage tool. No solutions here.

### Exercise 1 — Confirm your environment (easy)

Get Python running and prove the lab data is reachable.

- Print your Python version.
- From a Python one-liner (`python3 -c "..."`) or a two-line script, print how many files are in the
  `data/` directory.

**Success condition:** you can state your Python version string, and your command reports that `data/`
contains **5** files.

### Exercise 2 — Read a file and count lines (easy)

Write **`count_lines.py`** that opens `data/auth.log` and prints how many lines it contains.

- Use a `with open(...)` block and iterate the file.

**Success condition:** running `python3 count_lines.py` prints the line count, which is **19**.

### Exercise 3 — Find the brute-force source (medium)

Write **`failed_logins.py`** that scans `data/auth.log`, counts `Failed password` events **per source
IP**, prints the tally, and names the single worst offender with its count.

- Use the `re` module (or careful string splitting) to pull the IP out of each failed-login line, and a
  dict or `collections.Counter` to tally.

**Success condition:** the output identifies the top offender as **`198.51.100.23`** with **12** failed
attempts (and the checker looks for both values in your output).

### Exercise 4 — Parse the JSON event feed (medium)

Write **`parse_events.py`** that loads `data/events.json` and prints only the events marked
`"suspicious": true` — for each, show its `id`, `user`, and `cmdline`.

- Use the `json` module to parse the file, then a loop or list comprehension to filter.

**Success condition:** your output lists the two suspicious events, whose ids are **5** and **6** (the
checker verifies both ids appear). One of them contains a long Base64 string — note it, you need it
next.

### Exercise 5 — Decode the recovered payload (medium)

Write **`decode.py`** that reads the Base64 value in `data/encoded.txt`, decodes it, and prints the
plaintext. (This is the same blob embedded in the suspicious event from Exercise 4.)

- Use the `base64` module. Remember Base64 works on **bytes** — `.encode()`/`.decode()` as needed.

**Success condition:** the decoded output contains the marker **`SEC100{b64_payload_decoded}`**.

### Exercise 6 — Fingerprint and verify the dropper (medium)

Write **`verify_hash.py`** that computes the **SHA-256** of `data/dropper.bin`, reads the expected hash
from `data/dropper.sha256`, compares them, and prints the computed hash and either `MATCH` or
`MISMATCH`.

- Open the file in **binary** mode (`"rb"`) and use `hashlib`.

**Success condition:** the script prints the 64-character hash and the word **`MATCH`** (the file is
the known-bad dropper).

### Exercise 7 — Grab a banner over a local socket (optional, medium)

*Optional, to practise the `socket` module. Fully local — `127.0.0.1` only.*

- In one terminal, start a local server that only listens on loopback:
  `python3 -m http.server 8000 --bind 127.0.0.1`
- In a second terminal, write **`banner.py`** that opens a TCP socket to `127.0.0.1:8000`, sends a
  minimal `GET / HTTP/1.0` request, receives the reply, and prints the first response line.

**Success condition:** `banner.py` prints a line beginning with `HTTP/1.0` (or `HTTP/1.1`) and a status
code such as `200`. Stop the server with `Ctrl+C` when done.

### Exercise 8 — Build the triage CLI (capstone)

Write **`triage.py`**, an `argparse`-driven command-line tool that ties the module together with
sub-commands:

- `python3 triage.py logins` — print the top brute-force source IP and its failed count (Exercise 3).
- `python3 triage.py events` — list the suspicious events (Exercise 4).
- `python3 triage.py decode` — print the decoded payload (Exercise 5).
- `python3 triage.py hash` — print the dropper hash verdict (Exercise 6).
- `python3 triage.py report` — run all of the above, then print a **final combined marker** built from
  the findings: the last octet of the attacker IP, its failed-login count, and the account that IP
  successfully logged into (look for the `Accepted password ... from 198.51.100.23` line in the log).

Use `argparse` with `add_subparsers`, and reuse the logic from your earlier scripts (copy functions in,
or import them).

**Success condition:** `python3 triage.py report` prints the findings and a final marker of the form
`SEC100{<octet>-<count>-<user>}`, which for this data set is **`SEC100{23-12-backupsvc}`**.

### Verify everything

With all scripts written in this directory:

```
python3 check.py
```

Expected when complete:

```
[PASS] Exercise 2 (line count)
[PASS] Exercise 3 (top offender)
[PASS] Exercise 4 (suspicious events)
[PASS] Exercise 5 (decode)
[PASS] Exercise 6 (hash verify)
[PASS] Exercise 8 (triage CLI)

Result: ALL 6 CHECKS PASSED -- lab complete.
```

The checker runs each of your scripts with `python3 -I` (isolated mode) and looks for the expected
marker in its output. It never reveals how to produce that output.

## Teardown

1. If you ran Exercise 7, stop the web server with `Ctrl+C` in its terminal.
2. If you used Docker, remove the container and (if created) the environment:

   ```
   docker compose down
   ```

3. If you made a virtual environment, deactivate and delete it:

   ```
   deactivate
   rm -rf .venv            # Windows: Remove-Item -Recurse -Force .venv
   ```

4. The scripts you wrote (`count_lines.py`, …, `triage.py`) are yours to keep or delete. The provided
   `data/` files are read-only inputs — leave them as-is so you can re-run the lab from a clean state.
