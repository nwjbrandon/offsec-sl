# Lab: Ransomware, DDoS, and Availability

Course: SEC-100 (Cybersecurity Essentials) · Module 29 · Level 100

## Goal

Practise the **defensive, recovery-focused** skills behind two availability attacks — without ever running
real malware or sending a single packet at anyone. You will:

- **Part A — backup-and-recovery drill:** take a simulated ransomware hit on a small file share, **detect**
  which files were affected, **restore** the data from a clean backup to recover a planted marker, and
  **compute the RTO and RPO** for the incident.
- **Part B — DDoS-resilience analysis:** analyse a web-server access log containing a simulated
  application-layer (Layer-7) flood, **identify the attack** (top source, request rate, signature),
  **recover a marker** buried in the legitimate traffic, and **recommend mitigations**.

Everything runs **offline on your own machine** with Python's standard library. There is **no real
ransomware and no real DDoS** here: the "encryption" is a trivially reversible, clearly-labelled XOR
stand-in (`simulate_hit.py`), and the flood is just lines in a text file.

## Requirements

- **Python 3** (3.8+). Standard library only — nothing to `pip install`.
- A terminal and a text editor. Basic shell (`grep`, `sort`, `uniq`) and Python are enough.
- No Docker, no network, no internet. All data is local.

You do **not** need the `answers/` directory to solve this — `content.md`, this README, and the shipped
data files are enough.

## Files in this lab

| File | What it is |
|------|-----------|
| `data/backup/` | The clean, known-good snapshot taken at 01:00 — your **recovery source** |
| `data/production/` | The live file share as it stands **just before** the simulated hit |
| `data/incident.txt` | The incident timeline — you read RTO/RPO endpoints from here |
| `logs/access.log` | Web-server access log (combined format) containing the simulated flood |
| `simulate_hit.py` | **Benign, reversible** stand-in for a ransomware detonation (clearly labelled) |
| `gen_lab.py` | Regenerates all of the above (optional; the data already ships) |
| `check.py` | Offline grader for both parts |
| `submission.template.json` | Copy to `submission.json`, fill in, and run the grader |

> `simulate_hit.py` is a teaching prop, **not malware**. It XORs files with a public one-byte key and adds
> `.locked` — trivially reversible, unlike real ransomware. Read its header before you run it. It refuses
> to touch anything outside `data/production/`.

## Setup

From this directory:

```bash
cp submission.template.json submission.json     # your answer sheet
head -3 logs/access.log                          # peek at the log format
cat data/incident.txt                            # the timeline you'll need for RTO/RPO
```

Record your answers in `submission.json` and grade with `python3 check.py`.

---

## Part A — Backup-and-recovery drill

Scenario: you run the file share for the fictional **Northwind Labs**. A nightly backup completed at 01:00
(`data/backup/`). During the morning, ransomware detonated on the live share (`data/production/`). Your job
is to detect the damage, recover the data, and report the recovery metrics.

### Exercise 1 — Know your good state (easy)

Before anything breaks, understand what "good" looks like.

- **Task:** list the files under `data/backup/` and `data/production/`. Note that production has **one file
  that the backup does not**. Read `data/backup/records/ledger.csv`.
- **Hint:** `find data/backup -type f` and `find data/production -type f`, then `diff -rq data/backup data/production`.
- **Success:** you can name the file that exists only in production, and you understand it represents work
  saved *after* the last backup. (You will need this file's path in Exercise 4.)

### Exercise 2 — Detonate the simulation and detect the damage (medium)

- **Task:** read the header of `simulate_hit.py` so you know exactly what it does, then run it. Afterwards,
  determine **which files were affected** (encrypted/renamed) and list their **original** relative paths
  (e.g. `records/ledger.csv`, not `records/ledger.csv.locked`) in `affected_files` in `submission.json`.
- **Hint:** `python3 simulate_hit.py` then `find data/production -name '*.locked'`. Strip the `.locked`
  suffix. Six files are affected; the attacker's note is not one of your files.
- **Success:** `check.py` reports `A1 affected_files ... PASS`.

### Exercise 3 — Restore from the clean backup (medium)

Real ransomware encryption can't be reversed — so you recover from backup. (This simulation *could* be
reversed with `--reverse`, but **don't**: the whole point is to build the backup-first habit.)

- **Task:** restore the known-good files from `data/backup/` into a new directory **`data/restored/`**, then
  read the recovered `records/ledger.csv` and put the marker it contains into `recovery_marker`.
- **Hint:** `cp -R data/backup data/restored` is a perfectly good restore. The marker looks like
  `R3STORE-OK-XXXXXX` and lives on the `ACC-SYS` row of the ledger.
- **Success:** `check.py` reports `A2 restore to data/restored/ ... PASS` and `A3 recovery_marker ... PASS`.

### Exercise 4 — Account for what the backup can't save (medium)

Restoring returns you to the state of the **last backup** — so anything created after it is gone.

- **Task:** identify the one file that was in production but is **not** in the backup (so a restore cannot
  bring it back). Put its relative path in `lost_file`.
- **Hint:** this is the file you found in Exercise 1. It is the real-world data-loss of this incident, and
  it is exactly what **RPO** measures.
- **Success:** `check.py` reports `A4 lost_file ... PASS`.

### Exercise 5 — Compute RTO and RPO (hard)

- **Task:** using the timeline in `data/incident.txt`, compute, in **minutes**:
  - `rpo_minutes` — the **data-loss window**: from the **last good backup** to the **start of the outage**
    (encryption start). This is how much data was at risk.
  - `rto_minutes` — the **downtime**: from the **start of the outage** to **service restored**.
- **Hint:** read the two endpoints off `data/incident.txt`. RPO uses "last successful backup" and "outage
  start"; RTO uses "outage start" and "service back online". Convert hours to minutes.
- **Success:** `check.py` reports `A5 rpo_minutes ... PASS` and `A6 rto_minutes ... PASS`. Be ready to say,
  in one sentence each, what your RPO and RTO *mean to the business*.

---

## Part B — DDoS-resilience analysis

Scenario: the Northwind website slowed to a crawl this morning. You have been handed `logs/access.log`
(standard web combined log format) covering the window and asked: *is this an attack, and if so what do we
do?* Analyse it with the shell or a short Python script.

### Exercise 6 — Identify the flood and recover the DR marker (hard)

- **Task:** from `logs/access.log`, determine and record in `submission.json`:
  - `top_source_ip` — the single source responsible for the overwhelming majority of requests (the flood
    source).
  - `peak_rpm` — that source's **peak requests in a single minute**.
  - `flood_endpoint` — the URL **path** being hammered (path only, no query string).
  - `attack_type` — classify it: is this volumetric, protocol, or **application-layer (Layer-7)**? (Enter
    something like `application-layer` or `layer7`.)
  - `ddos_marker` — buried in the *legitimate* low-volume traffic is one request to an internal ops
    endpoint carrying a marker like `DR-FAILOVER-XXXX`. Filter out the flood source to find it and record
    the marker value.
- **Hints:**
  - Top talkers: `awk '{print $1}' logs/access.log | sort | uniq -c | sort -rn | head`.
  - Per-minute rate for the top IP: filter the log to that IP, then count by the `HH:MM` part of the
    timestamp (e.g. with `cut`/`uniq -c`, or Python `collections.Counter`).
  - Signature: look at which path and User-Agent the flood uses, and the rising `503` responses as the
    origin strains. One source + one expensive endpoint + valid-looking requests → **Layer-7**.
  - The marker request is tiny and goes to an `/internal/...` path — it won't be from the flood IP.
- **Success:** `check.py` reports all five `B*` checks PASS.

### Exercise 7 — Capstone: the one-page resilience brief (hard)

Pull both parts into something you could hand to a manager. No grader — this is the judgement step.

- **Task:** in a scratch file, write a short brief (half a page) that:
  1. States the **ransomware** outcome: what was hit, how you recovered, your **RTO** and **RPO**, and the
     **data that was lost** — then name the **two controls** that would most reduce the RTO/RPO next time.
  2. States the **DDoS** finding: the attack type, the top source and rate, the targeted endpoint — then
     recommends **three mitigations** appropriate to a Layer-7 flood (and notes which one you'd need if it
     turned volumetric).
  3. Explains, in one or two sentences, why **paying a ransom is not part of the recovery plan**.
- **Hint:** reuse your numbers from Exercises 5 and 6. Lead with impact and recovery, not jargon. A model
  brief is in `answers/`.
- **Success:** your brief has concrete RTO/RPO numbers, a correct attack classification with evidence, at
  least three DDoS mitigations, two ransomware-prevention controls, and the "don't rely on paying" point.

## Teardown

The lab writes only `submission.json`, `data/restored/`, the `.locked` files from the simulation, and a
`__pycache__/` dir. Reset everything to the shipped state:

```bash
rm -f submission.json
rm -rf data/restored __pycache__
python3 gen_lab.py            # rebuild data/production (clean), data/backup and logs/access.log
```

`gen_lab.py` is deterministic, so this returns the lab to exactly its original state. No Docker, volumes,
or host changes are involved — nothing outside this directory is touched.

## Reminder

There is **no real ransomware and no real DDoS** in this lab. `simulate_hit.py` is a reversible, benign
stand-in that only ever touches `data/production/`, and the "flood" is static text in `logs/access.log`.
Building or deploying ransomware, and launching denial-of-service traffic at systems you do not own, are
crimes in most jurisdictions. Keep this kind of practice to safe, offline simulations on data you own.
