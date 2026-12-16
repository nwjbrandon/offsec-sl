# Lab: Introduction to Defensive Cybersecurity Skills

Course: SEC-100 (Cybersecurity Essentials) · Module 23 · Level 100

## Goal

Walk the fundamental **blue-team loop** end-to-end on your own machine: **generate** benign, simulated
attack-like telemetry, **detect** the malicious activity hidden inside it with simple tools (`grep`,
`awk`, `jq`, a little `python3`), **recover the markers** that prove you found it, and **map** each
finding to a **MITRE ATT&CK** technique ID. You play the SOC analyst / threat hunter: no alert fired for
you, so you go looking in the data.

The scenario buried in the telemetry: an attacker brute-forced SSH against a workstation, guessed the
password of the `svc_backup` service account, logged in, and ran an encoded command plus a suspicious
download. Your job is to reconstruct that story from two log files.

> **Completely safe and self-contained.** You *generate* the logs yourself; they are simulated data. The
> only "attacker" IP (`203.0.113.66`) is in the RFC 5737 documentation range and is not a real host.
> Nothing connects to a network, publishes a port, or touches anything outside this directory. Run it on a
> machine you own.

## Requirements

- **Python 3** (3.8+). Everything is Python standard library — no `pip install` needed.
- Standard Unix tools **`grep`, `awk`, `sort`, `uniq`** (built into macOS and Linux; on Windows use WSL,
  Git Bash, or the optional container below).
- **`jq`** is used in a couple of exercises for JSON logs. It is a convenience, not a requirement — every
  `jq` step can also be done with `grep` or `python3`. Install it, or use the container.
- **Optional:** Docker with the Compose plugin, if you want the pinned analysis container instead of using
  your host tools.

You do **not** need the `answers/` directory to solve this.

## Files in this lab

| File | What it is |
|---|---|
| `generate_telemetry.py` | Produces the two log files (deterministic, benign, offline) |
| `data/auth.log` | A pre-generated SSH auth log (so you can start even before running the generator) |
| `data/process_events.jsonl` | A pre-generated process-execution log (one JSON object per line) |
| `findings.template.txt` | The mapping-answer template — copy to `findings.txt` and fill it in |
| `check.py` | Stdlib grader; validates your `findings.txt` against the ground truth |
| `Dockerfile`, `docker-compose.yml` | Optional pinned analysis environment (Python + jq) |

## Setup

From this directory, pick **one** of the two paths.

**Path A — use your host tools (simplest):**

```bash
python3 -I generate_telemetry.py     # (re)creates data/auth.log and data/process_events.jsonl
cp findings.template.txt findings.txt # your answer sheet
```

**Path B — use the pinned container (consistent everywhere):**

```bash
docker compose run --rm analyst       # builds the image, drops you into a shell at /lab
# then, inside the container:
python3 -I generate_telemetry.py
cp findings.template.txt findings.txt
```

Either way you end up with `data/auth.log`, `data/process_events.jsonl`, and a `findings.txt` to fill in.

## Topology

```
   ┌──────────────────────────────────────────────────────────┐
   │  YOUR HOST / analysis container  (own machine, offline)    │
   │                                                            │
   │   generate_telemetry.py ──► data/auth.log                  │
   │                         └─► data/process_events.jsonl      │
   │                                                            │
   │   you (SOC analyst)  ──grep/awk/jq/python3──►  detections   │
   │                                                            │
   │   findings.txt  ──►  python3 -I check.py  ──►  PASS/FAIL    │
   └──────────────────────────────────────────────────────────┘
   No network. No published ports. The "attacker" (203.0.113.66) is simulated data in a file.
```

Within the telemetry, the simulated event looks like:

```
   203.0.113.66  ──(many Failed password)──►  workstation01 sshd
   203.0.113.66  ──(1 Accepted password)──►  user svc_backup   ← compromise
   svc_backup    ──runs──►  encoded bash one-liner  +  curl download   ← post-access activity
```

---

## Exercises

Work in order; each builds on the last. Markers you recover have the form `SEC100{...}`. Record your
answers in `findings.txt` as you go, then verify with `check.py` in the final exercise.

### Exercise 1 — Generate the telemetry (easy)

Before you can detect anything, produce the data — the defender's habit of creating known telemetry.

- **Task:** run the generator and confirm both artefacts were written.
- **Hint:** `python3 -I generate_telemetry.py`, then look in `data/`. How many auth-log lines and how
  many process events did it report?
- **Success:** `data/auth.log` and `data/process_events.jsonl` both exist; the generator reports **25**
  auth-log lines and **15** process events.

### Exercise 2 — Detect the brute-force burst (medium)

A brute-force attack shows up as many failed logins from **one** source. Normal users fail once or twice;
an attacker fails many times.

- **Task:** from `data/auth.log`, extract the source IP of every `Failed password` line and count the
  failures per IP. Identify the attacker IP and the exact number of **failed** attempts it made.
- **Hint:** combine `grep "Failed password"`, `grep -oE "from [0-9.]+"` / `awk`, and
  `sort | uniq -c | sort -rn`. Beware: there are a few benign failures from *other* IPs — count only the
  attacker's.
- **Success:** you can name the attacker IP and the failed-attempt count. Record them as `attacker_ip`
  and `failed_count` in `findings.txt`.

### Exercise 3 — Find the success after the burst (medium)

The high-signal event is not the failures — it is a **success** from the IP that was just hammering you.
That is the likely compromise.

- **Task:** find the `Accepted password` line that comes from the attacker IP, and read off the username.
- **Hint:** `grep "Accepted password" data/auth.log | grep <attacker_ip>`. Which account finally let the
  attacker in?
- **Success:** you identify the compromised account. Record it as `compromised_user` in `findings.txt`.

### Exercise 4 — Spot and decode the anomalous command (medium)

Switch to the endpoint telemetry. Most of `process_events.jsonl` is boring. One process ran an **encoded**
command to hide what it did — and encoding is itself the tell.

- **Task:** find the process event whose command line contains a base64 blob, then **decode** that blob to
  recover the hidden marker.
- **Hint:** `grep -i base64 data/process_events.jsonl` (or `jq` over the `.cmdline` field) finds the event.
  Then feed the blob to `base64 -d`, or decode it in a one-line `python3` using the `base64` module. Which
  user ran it — does it match Exercise 3?
- **Success:** you recover a `SEC100{...}` marker. Record it as `decoded_marker` in `findings.txt`.

### Exercise 5 — Spot the suspicious download (medium)

Attackers pull their next-stage tooling down with trusted binaries ("living off the land").

- **Task:** find the process event where a trusted download tool fetches a file from a remote host into a
  hidden location.
- **Hint:** filter the process log for `curl` or `wget`. For JSON, `jq -r 'select(.cmdline |
  test("curl|wget")) | .cmdline' data/process_events.jsonl`; or just `grep`. Where was the file saved, and
  what IP did it come from?
- **Success:** you can state the download command, its remote host, and the hidden path it wrote to. (You
  will map this technique in Exercise 6.)

### Exercise 6 — Capstone: correlate and map to ATT&CK (hard)

Individual findings are weak signals; chained together they are an incident. Now write the story in the
language of **MITRE ATT&CK** and prove your detections are complete.

- **Task:** using <https://attack.mitre.org/>, assign a technique ID to each behaviour you found and fill
  in the remaining fields of `findings.txt`:
  - the SSH password-guessing burst (Exercise 2),
  - the login with the guessed, legitimate credential (Exercise 3),
  - the encoded/obfuscated command (Exercise 4),
  - the trusted-tool download from a remote host (Exercise 5).
  Then confirm the two halves of the story connect: the brute-forced account is the *same* account that
  ran the encoded command.
- **Hint:** the five techniques in play are Brute Force, Valid Accounts, Obfuscated Files or Information,
  Command and Scripting Interpreter, and Ingress Tool Transfer. Look up their IDs. The checker accepts the
  base technique ID or any of its sub-techniques.
- **Success condition:** `python3 -I check.py` prints **8/8 checks passed**. (That is the measurable win —
  correct markers *and* correct ATT&CK mappings.)

---

## Teardown

Nothing in this lab persists outside this directory and no services run.

```bash
# remove the files you generated / created (optional)
rm -f data/auth.log data/process_events.jsonl findings.txt

# if you used the optional container:
docker compose down                       # no-op if you only used `run --rm`
docker image rm sec100-m23-analyst:1.0    # optional: remove the built image
docker image rm python:3.12.8-slim-bookworm   # optional: reclaim the base image
```

The `data/auth.log` and `data/process_events.jsonl` files ship with the lab, so `generate_telemetry.py`
simply recreates them identically — deleting them loses nothing.

## Reminder

Every technique here is practised on **simulated data you generated on a machine you own**. The detection
skills transfer directly to real logs — but only investigate systems you are authorised to monitor.
