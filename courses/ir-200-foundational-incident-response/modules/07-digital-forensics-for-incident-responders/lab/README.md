# Lab: Digital Forensics for Incident Responders

Course: IR-200, Module 07 · Level 200 (OSIR)

## Goal

You are the forensic analyst on the **Northwind Trading** case (`NW-IR-2026-1118`), the follow-up to
the Module 05 intrusion. On **2026-11-18** a USB drive was recovered from the Finance workstation
**WS-FIN04** and imaged behind a write blocker; memory was also captured. You receive the working
copy `evidence.img`, a chain-of-custody record, a set of Windows triage artifacts, and Volatility 3
plugin outputs from the memory capture.

Your job is to run a **forensically sound** examination: verify integrity, recover a deleted file,
build a filesystem timeline, triage the host artifacts, read the memory, and assemble one ordered
forensic timeline. This is an **analysis** lab — you investigate provided evidence of an attack; you
do not run any attack.

A local Docker container is your **forensic toolbox** (The Sleuth Kit) and also serves the text
artifacts and a `/grade` endpoint that scores your `submission.json` deterministically, returning one
`FLAG{...}` per passed check. Obtaining each flag is the success condition for that exercise. Max
score is **7**.

## Requirements

- Docker Engine 24+ with the Docker Compose v2 plugin (`docker compose version`).
- `curl` and `jq` on the host; `sha256sum`/`md5sum` (Linux) or `shasum`/`md5` (macOS).
- ~400 MB disk for the image (Debian + Sleuth Kit), ~128 MB RAM. No internet needed after build.
- A text editor. You fill in a single `submission.json`.

The Sleuth Kit runs **inside** the container (`docker compose exec forensics ...`); you do not need
it on the host. The evidence image is mounted read-only at `/data/evidence.img`. The parsed artifacts
are also plain files under `data/` and served over HTTP.

> Honest scope note. A real memory image is multi-gigabyte and cannot be shipped in a repo, so the
> memory exercise analyses **real Volatility 3 plugin outputs** captured from the host, not a live
> `vol` run — the content and the commands that produced it are given. The disk exercises, by
> contrast, use a genuine FAT16 image you analyse live with The Sleuth Kit. See `content.md` for how
> to run `vol`/`plaso` against your own captures.

## Setup

From this `lab/` directory:

```bash
docker compose up --build -d
docker compose ps                        # "ir200-m07-forensics" should be running/healthy
curl -s http://localhost:8670/health     # -> {"status":"ok"}
```

Look at the case material:

```bash
curl -s http://localhost:8670/coc | jq .                 # chain of custody (expected hashes)
curl -s http://localhost:8670/reference | jq .           # ordering candidates + accepted tokens
curl -s http://localhost:8670/artifacts/prefetch.csv
curl -s http://localhost:8670/artifacts/registry_run_keys.txt
curl -s http://localhost:8670/artifacts/security_events.jsonl
curl -s http://localhost:8670/artifacts/browser_history.csv
curl -s http://localhost:8670/artifacts/vol3_pslist.txt  # and vol3_netscan.txt, vol3_cmdline.txt, vol3_malfind.txt
ls data/                                                 # same files on disk, plus evidence.img
```

Run the toolbox against the evidence image (examples):

```bash
docker compose exec forensics fsstat /data/evidence.img
docker compose exec forensics fls -r -p /data/evidence.img
```

Copy the template, fill it in as you work, and submit any time (partial submissions are scored):

```bash
cp submission.example.json submission.json
curl -s http://localhost:8670/grade \
  -H 'Content-Type: application/json' \
  --data-binary @submission.json | jq .
```

The grader returns a per-check `pass`/`detail`, a running `score` (max 7), and a flag per passed
check. Values are case-insensitive; separators inside hashes and timestamps are ignored. Ordering
tokens must come from `/reference`.

> The scenario is fictional and uses documentation-range IPs (`203.0.113.0/24`, RFC 1918) and
> `.example` domains. Everything is local and owned by you. Do not point any tool here at third-party
> or public systems.

## Network / architecture

```
  Host (you)                         Docker: ir200-m07-forensics (image 1.0.0)
  ----------                         ------------------------------------------
  curl / jq --------------8670->5000--> Flask grader (app/grader.py)
  docker compose exec ----------------> The Sleuth Kit (fsstat/fls/icat/istat/mactime)
                                           |-- GET  /coc            chain of custody + hashes
                                           |-- GET  /reference      ordering candidates + MITRE map
                                           |-- GET  /artifacts/<f>  prefetch/registry/evtx/browser/vol3_*
                                           |-- POST /grade          scores submission.json -> flags
                                           +-- /data (read-only)    evidence.img + all artifacts

  The MODELLED case (Northwind Trading, WS-FIN04, 2026-11-18):

   Chrome download (lookalike vendor) --> update.hta on USB (EXH-02, evidence.img)
        |  mshta.exe -> powershell.exe (-enc)        [ Prefetch / 4688 / pslist ]
        |  rundll32 comsvcs MiniDump lsass            [ cmdline / 4688 : T1003.001 ]
        |  Run key + 1-min scheduled task             [ registry / 4698 : T1547.001, T1053.005 ]
        |  HTTPS beacon --> 203.0.113.47:443          [ netscan : T1071.001 ]
        v  Compress-Archive Q4 -> Q4ARCH.ZIP, staging note written then DELETED on the USB
```

## Exercises

Work them in order; each fills part of `submission.json`. Record your *reasoning* — the grader checks
facts, but your justifications are the examiner notes for the Module 08 case file and the self-check
quiz in `answers/`. Do **not** read `answers/` until you have a flag or are truly stuck.

### Exercise 1 — Order of volatility

Scenario: WS-FIN04 is powered on when you arrive. Before collecting anything, you must state the
collection sequence and be able to defend it.

Read `/reference` for the five `order_of_volatility_candidates`. Fill `order_of_volatility.order`
with all five ranked **most volatile first** (RFC 3227).

Success condition: submit to obtain **`FLAG{order_of_volatility}`**. In your notes, state what would
have been lost had you imaged the disk or shut the host down before capturing memory.

### Exercise 2 — Integrity and chain of custody

Scenario: you received a *working copy* of the USB image. Nothing is admissible until you prove it
equals what was acquired.

Read `/coc`. Compute the hashes of `data/evidence.img` (on the host, or with
`docker compose exec forensics sha256sum /data/evidence.img`) and compare. Fill `integrity` with the
`sha256`, the `md5`, and set `verified` to `true` **only if** both match the record.

Success condition: submit to obtain **`FLAG{image_hash_verified}`**. Note what you would do if a
single bit differed.

### Exercise 3 — Recover the deleted file

Scenario: the operator left a staging note on the drive and deleted it. Recover it.

Using the toolbox: `fsstat` to confirm the file system, `fls -r -p /data/evidence.img` to find the
deleted entry (marked `*`), then `icat` on its metadata address to read the content. Fill
`disk_recovery` with `recovered_key` (the `key=` value) and `exfil_destination` (the cloud `drop=`
host).

Success condition: submit to obtain **`FLAG{deleted_file_recovered}`**. Note why deleting a file on
FAT does not immediately destroy its data.

### Exercise 4 — Filesystem timeline

Scenario: you need the moment the dropper landed on the drive.

Build a bodyfile with `fls -r -m / /data/evidence.img` and sort it with `mactime -z UTC -b -`.
Identify the dropper file and its **modified** (write) time. Fill `timeline` with `dropper_filename`
and `dropper_written_utc` (UTC).

Success condition: submit to obtain **`FLAG{filesystem_timeline_built}`**. Note which MAC(B) time you
used and why timezone pinning matters.

### Exercise 5 — Host-artifact triage

Scenario: establish what executed and what foothold was planted, from the Windows triage exports.

From `prefetch.csv`, `registry_run_keys.txt`, `security_events.jsonl` and `browser_history.csv`, fill
`triage` with `persistence_value_name` (the unexpected Run-key value), `dropper_filename` (the file
both the Run key and the download point at), and `download_domain` (where Chrome fetched it).

Success condition: submit to obtain **`FLAG{triage_artifacts_parsed}`**. Note why `update.hta` has no
Prefetch entry even though it clearly ran.

### Exercise 6 — Memory analysis

Scenario: characterise the live malware from the memory capture.

From `vol3_pslist.txt`, `vol3_cmdline.txt`, `vol3_netscan.txt` and `vol3_malfind.txt`, fill `memory`
with `malicious_process`, its `pid`, its `parent_process` (trace the PPID), and the `c2_endpoint`
(`ip:port`) it is connected to.

Success condition: submit to obtain **`FLAG{malware_found_in_memory}`**. Note the single memory
indicator that, on its own, proves code injection.

### Exercise 7 — Assemble the forensic timeline (capstone)

Scenario: the case manager wants the one-page story. With Exercises 1-6 passing, merge the evidence
into one ordered timeline and classify the campaign.

Read `/reference` for the six `timeline_event_candidates` and their meanings. Fill `capstone` with
`timeline_order` (the six events sorted by timestamp, earliest first) and `campaign_classification`
(`opportunistic` or `targeted`).

Success condition: with 1-6 already passing, submit to obtain **`FLAG{forensic_timeline_assembled}`**
and reach 7/7. Then write a 5-8 sentence forensic narrative citing, for each step, the artifact and
the time that supports it.

## Teardown / reset

```bash
docker compose down                             # stop and remove the container
docker image rm ir200-m07-forensics:1.0.0       # optional: reclaim the image
```

The grader is stateless — nothing to reset between submissions; just re-POST your updated
`submission.json`. The evidence image is mounted read-only, so your analysis can never alter it.
Rebuild with `docker compose up --build -d` if you edit a lab file.
