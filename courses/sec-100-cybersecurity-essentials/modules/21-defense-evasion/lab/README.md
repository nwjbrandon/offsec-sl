# Lab: Defense Evasion (detection)

Course: SEC-100 (Cybersecurity Essentials) · Module 21 · Level 100

## Goal

You are a **SOC analyst**, not an attacker. A workstation at "ACME" misbehaved, and you have been handed
the host's telemetry: a Windows **Sysmon-style** event log, a **Security** event log, a Linux
**process-execution** log, a user's **shell history**, and a **filesystem metadata** snapshot. Hidden in
that otherwise-normal data are the fingerprints of six classic **defense-evasion** techniques from
`content.md`, each left as a **benign, simulated artifact** with a recoverable marker.

Your job is to **hunt** — with `grep`, `jq`, `base64` and short Python — and for each technique recover
the evidence: decode the encoded command, flag the living-off-the-land download, find the log-clear
event, identify the timestomped file, and name the masquerading process. A stdlib checker (`check.py`)
grades your findings so you know when you've got each one.

> **There is no malware here.** Every file under `telemetry/` is hand-written synthetic data describing
> *what an attack would have looked like*. Nothing executes against any system, no security tool is
> touched, nothing leaves your machine. This lab only reads text files.

## Requirements

Either of:

- **Docker** with the Compose plugin (`docker compose version`) — gives you a clean, pinned
  `python:3.12-slim-bookworm` analyst box with `jq` preinstalled. First build needs internet to pull the
  base image. **No ports are published; telemetry is mounted read-only.**
- **…or nothing but a terminal.** Everything in `telemetry/` is plain text; every exercise can be solved
  directly on your host with `grep`, `base64`, `python3` (and optionally `jq`). Docker is a convenience,
  not a requirement.

You do **not** need the `answers/` directory to solve this.

## Files in this lab

| File                          | What it is                                                            |
|-------------------------------|-----------------------------------------------------------------------|
| `telemetry/sysmon.jsonl`      | Windows Sysmon-style events (JSON lines): process creates, a file, etc.|
| `telemetry/security_events.jsonl` | Windows Security log (JSON lines): logons, process audit, a log-clear |
| `telemetry/process_exec.log`  | Linux process-execution (auditd-style execve) records                 |
| `telemetry/shell_history`     | A user's bash history from the same host                              |
| `telemetry/filesystem.csv`    | Filesystem metadata snapshot: path, size, mtime, ctime, atime         |
| `check.py`                    | Stdlib grader; compares your findings against stored hashes (no spoilers)|
| `Dockerfile`, `docker-compose.yml` | Optional pinned analyst container                                |

## Setup

**Option A — Docker:**

```bash
docker compose up -d --build         # build the analyst box, mount telemetry read-only
docker compose exec analyst bash     # you land in /lab with telemetry/ and check.py
ls telemetry/
```

**Option B — no Docker:** just work in this `lab/` directory on your host. All the commands below run the
same way; use `python3 -I check.py` directly.

Create your findings file (you fill it in as you solve each exercise):

```bash
python3 -I check.py --template       # writes a blank findings.json
```

Grade yourself at any time:

```bash
python3 -I check.py                  # reads ./findings.json, prints PASS/FAIL per item
```

> Run the checker with `python3 -I` (isolated mode) — good hygiene when running a script that sits next
> to data files, and required nowhere else in this lab.

## Topology

```
   ┌──────────────────────────────────────────────────────────────┐
   │  YOUR HOST / analyst container (read-only evidence)            │
   │                                                                │
   │   telemetry/sysmon.jsonl ───────┐                              │
   │   telemetry/security_events.jsonl│                             │
   │   telemetry/process_exec.log ────┼──►  you hunt with           │
   │   telemetry/shell_history ───────┤     grep / jq / base64 /    │
   │   telemetry/filesystem.csv ──────┘     python3                 │
   │                                         │                      │
   │                                         ▼                      │
   │                               findings.json ──► check.py ──► score
   └──────────────────────────────────────────────────────────────┘
   No network. No malware. No security tool is touched. Evidence is read-only.
```

---

## Exercises

Work in order; each targets one technique from `content.md`. Record each answer in `findings.json` and
re-run `python3 -I check.py` to confirm. A recovered marker has the form `SEC100{...}`.

### Exercise 1 — Decode the obfuscated command (easy)

The attacker hid a command by Base64-encoding it (ATT&CK T1027). It appears in both the Linux
process-execution log and the user's shell history.

- **Task:** find the Base64 blob, **decode it**, and recover the `SEC100{...}` marker the decoded command
  prints.
- **Hints:** `grep base64 telemetry/process_exec.log`. Isolate the blob and pipe it to `base64 -d` to read
  the real command; the marker is the string it would `echo`.
- **Success:** `decoded_marker` in `findings.json` passes `check.py`.
- **Bonus (Windows side):** `sysmon.jsonl` has a `powershell.exe ... -enc <blob>`. That blob is Base64 of
  **UTF-16LE** text. Decode it (`python3 -c "import base64;print(base64.b64decode('<blob>').decode('utf-16-le'))"`)
  and put the marker in `ps_enc_marker`.

### Exercise 2 — Flag the living-off-the-land download (medium)

A trusted, Microsoft-signed Windows binary is being abused to **download** a file — classic LOLBin /
ingress-tool-transfer (T1218 / T1105). AV won't flag the binary; the arguments give it away.

- **Task:** in `sysmon.jsonl`, find the process-create event where a legitimate system binary is used with
  download arguments against an HTTP URL. **Name that binary** (its executable name).
- **Hints:** `jq -r 'select(.EventID==1).CommandLine' telemetry/sysmon.jsonl` (or `grep http`). Which
  listed binary has no business fetching a URL? Check its name against the LOLBAS project.
- **Success:** put the binary name in `lolbin` and pass `check.py`.

### Exercise 3 — Spot the log-clearing event (medium)

The attacker cleared the Windows audit log to blind investigators (T1070.001) — but the act of clearing
writes its own event.

- **Task:** in `security_events.jsonl`, find the event whose message says the audit log was cleared.
  **Report its numeric Event ID.**
- **Hints:** `grep -i cleared telemetry/security_events.jsonl`, or
  `jq 'select(.Message|test("cleared"))' telemetry/security_events.jsonl`. (Linux parallels — `history -c`
  and a truncated `/var/log/auth.log` — are visible in `shell_history` / `process_exec.log`; note them,
  but the graded answer is the Windows Event ID.)
- **Success:** put the Event ID in `logclear_event_id` and pass `check.py`.

### Exercise 4 — Identify the timestomped file (medium)

One file had its timestamps backdated so it would sink to the bottom of a "what changed recently?" sort
(T1070.006). On Linux, `touch` can move the **mtime** but not the kernel-maintained **ctime** — so the
tell is a file whose **mtime is far older than its ctime**.

- **Task:** in `filesystem.csv`, find the file whose `mtime` is years older than its `ctime`. **Report its
  full path.**
- **Hints:** open the CSV and compare the two columns, or script it:
  ```bash
  python3 -I -c "import csv;
  [print(r['path']) for r in csv.DictReader(open('telemetry/filesystem.csv'))
   if r['mtime'][:4] < r['ctime'][:4]]"
  ```
  Cross-check: is there a `touch -t ...` line in the logs pointing at the same file?
- **Success:** put the path in `timestomped_file` and pass `check.py`.

### Exercise 5 — Catch the masquerading process (hard)

A process wears the name of a core Windows service to hide in plain sight (T1036.005), but it runs from
the **wrong directory** with the **wrong parent**.

- **Task:** in `sysmon.jsonl`, find the process using a legitimate system-process **name** but an
  illegitimate **path/parent**. **Report its full `Image` path.**
- **Hints:** the real `svchost.exe` lives in `C:\Windows\System32\` and is started by `services.exe`.
  Compare every `svchost` entry's `Image` and `ParentImage`:
  ```bash
  jq -r 'select(.Image|test("svchost";"i")) | [.Image,.ParentImage]|@tsv' telemetry/sysmon.jsonl
  ```
  One of them is impersonating. Report the **impostor's** `Image` path.
- **Success:** put the path in `masquerade_image` and pass `check.py`.

### Exercise 6 — Write your detections and pass the full check (hard)

Pull it together into reusable detection one-liners and a complete findings file.

- **Task:** for each of Exercises 1–5, write the single `grep`/`jq`/`python3` command that *finds* the
  artifact from scratch (save them in a scratch file on your host). Fill in every field of
  `findings.json` and get **6/6** from `check.py` (the five above plus the `ps_enc_marker` bonus).
- **Hints:** think about what each detection keys on — a *pattern* (long Base64, `-enc`), a *binary+args*
  combo (`certutil ... http`), a *specific Event ID* (log clear), a *metadata inconsistency*
  (mtime≪ctime), a *path/parent baseline* (svchost outside System32). Those are exactly the rule types a
  SIEM uses.
- **Success:** `python3 -I check.py` prints `Score: 6/6`.

### Exercise 7 — Capstone: detection + mitigation write-up (hard)

Switch fully into the defender's chair.

- **Task:** write a short report (a few lines per technique, in a scratch file) that for **each** of the
  six artifacts states: (a) the MITRE ATT&CK technique ID, (b) the **detection** — the data source and the
  rule that would catch it in production (name the Sysmon/Windows Event ID or the metadata check), and
  (c) the **mitigation** that reduces the risk. Finish with the single control you would prioritise and
  why.
- **Hints:** re-read "Detection and mitigation" in `content.md`. Map each finding to its data source:
  script-block logging (4104) for the encoded command, command-line + parent for the LOLBin and
  masquerade, Event ID 1102 for the log clear, FIM / mtime-vs-ctime for the timestomp.
- **Success:** your write-up names, for all six, a concrete detection *and* a concrete mitigation, and
  argues a defensible "fix first" choice. A model write-up is in `answers/`.

---

## Teardown

If you used Docker:

```bash
docker compose down                          # stop and remove the container + network
docker image rm sec100-m21-analyst:1.0       # optional: remove the built image
docker image rm python:3.12-slim-bookworm    # optional: reclaim the base image
```

If you only used your host, delete the files you created:

```bash
rm -f findings.json                          # your answers
# plus any scratch notes/scripts you wrote
```

Telemetry is mounted read-only (and is just text either way), so nothing in `telemetry/` changes and
there is nothing else to clean up.

## Reminder

This lab is pure **detection** on **synthetic, benign** data. It contains no malware and performs no
evasion. The offensive techniques it describes are for authorised engagements only; keep your practice on
the defender's side, where this module lives.
