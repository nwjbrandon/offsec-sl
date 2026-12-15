# Answers: Digital Forensics for Incident Responders

Course: IR-200, Module 07 · Level 200 (OSIR)

Worked solutions to the Northwind Trading forensic case (`NW-IR-2026-1118`). Try each exercise first —
read these only after you have a flag or are genuinely stuck. The complete graded answer is in
[`solution_submission.json`](solution_submission.json); POST it to confirm 7/7:

```bash
curl -s http://localhost:8670/grade -H 'Content-Type: application/json' \
  --data-binary @../answers/solution_submission.json | jq .
```

Throughout, the discipline is the same: **verify before you analyse, correlate across artifacts, and
pin every time to UTC.** Commands are run inside the toolbox container
(`docker compose exec forensics ...`) unless they hash a file on the host.

---

## Exercise 1 — Order of volatility

RFC 3227 ranks evidence by how fast it decays; you collect the fastest-decaying first. Of the five
candidates, the correct most-to-least order is:

```json
"order_of_volatility": {
  "order": ["cpu_cache_registers", "ram_and_process_table", "temporary_files", "disk", "archival_backups"]
}
```

Reasoning: CPU registers/cache change every cycle; RAM (process table, sockets, injected code) dies
at power-off; temp/swap survives a bit longer; disk is stable behind a write blocker; archival
backups last for years. **Had you imaged the disk first or shut WS-FIN04 down**, the C2 socket to
`203.0.113.47:443`, the `powershell.exe` command line, and the injected RWX region you later recover
from memory would all have been destroyed — the disk still existed, but the most valuable evidence
did not. Flag: `FLAG{order_of_volatility}`.

## Exercise 2 — Integrity and chain of custody

Read the acquisition hashes, then recompute them on the working copy:

```bash
curl -s http://localhost:8670/coc | jq .hashes_at_acquisition
# { "md5": "18c82749...c4c2664", "sha256": "0b2c31e9...25609ab" }

docker compose exec forensics sha256sum /data/evidence.img
# 0b2c31e9555692e616ca6b6d66c2eb1db83ed57ecbbd999bcffbddf55654c1b6  /data/evidence.img
docker compose exec forensics md5sum /data/evidence.img
# 18c8274901ee2a5f62999a3c80c0f39c  /data/evidence.img
```

Both match, so the copy is admissible and you record the verification as the next custody entry.

```json
"integrity": {
  "sha256": "0b2c31e9555692e616ca6b6d66c2eb1db83ed57ecbbd999bcffbddf55654c1b6",
  "md5": "18c8274901ee2a5f62999a3c80c0f39c",
  "verified": true
}
```

If a single bit differed, you would **stop**: do not analyse a copy that fails fixity. Document the
mismatch and re-acquire from the sealed source (or the next copy in custody). Flag:
`FLAG{image_hash_verified}`.

## Exercise 3 — Recover the deleted file

Confirm the file system, then list recursively; deleted entries are prefixed `*`:

```bash
docker compose exec forensics fsstat /data/evidence.img | head -3
# File System Type: FAT16   ... Volume Label: NWUSB

docker compose exec forensics fls -r -p /data/evidence.img
# r/r 4:   READ_ME.TXT
# r/r 6:   UPDATE.HTA
# r/r 7:   COLLECT.PS1
# r/r 8:   Q4ARCH.ZIP
# r/r * 10:  EXFILNOTE.TXT      <-- deleted, metadata address 10
```

Stream the deleted file's data by its metadata address:

```bash
docker compose exec forensics icat /data/evidence.img 10
# NORTHWIND EXFIL STAGING - DO NOT LEAVE ON DISK
# c2=https://cdn-telemetry.example/beacon
# drop=sync.filevault.example
# archive=Q4ARCH.ZIP
# key=NW-4417-Q4
```

```json
"disk_recovery": { "recovered_key": "NW-4417-Q4", "exfil_destination": "sync.filevault.example" }
```

Why it works: on FAT, deleting a file only sets the directory entry's first byte to `0xE5` and frees
its cluster chain; the file's data and its starting cluster/size stay in the (now-deleted) entry
until something overwrites them, so TSK reconstructs it. (Note the recovered name may show the first
character replaced — the content is intact.) `istat /data/evidence.img 10` shows the metadata if you
want to confirm the cluster run. Flag: `FLAG{deleted_file_recovered}`.

## Exercise 4 — Filesystem timeline

Emit a bodyfile and sort it, pinned to UTC:

```bash
docker compose exec forensics sh -c 'fls -r -m / /data/evidence.img | mactime -z UTC -b -' | grep -i update.hta
# Wed Nov 18 2026 09:42:16   296  m..b r/r ... /UPDATE.HTA
```

The dropper `UPDATE.HTA` was last **modified** (written) at `2026-11-18 09:42:16Z`:

```json
"timeline": { "dropper_filename": "update.hta", "dropper_written_utc": "2026-11-18 09:42:16" }
```

The `m` (modified/last-write) time is the one that tells you when the dropper landed on the drive;
`b` (born/created) coincides here because the file was created once and not rewritten. Timezone
pinning matters because the FAT stores wall-clock with no timezone — if you read it as local and your
logs are UTC, your merged timeline will be hours off and your narrative wrong. Flag:
`FLAG{filesystem_timeline_built}`.

## Exercise 5 — Host-artifact triage

Three artifacts, one story:

```bash
curl -s http://localhost:8670/artifacts/registry_run_keys.txt | grep -i telemetry
#   WindowsTelemetrySvc   -> mshta.exe "C:\ProgramData\update.hta"
curl -s http://localhost:8670/artifacts/browser_history.csv | grep -i update.hta
# 2026-11-18T09:40:52Z,j.reyes,Chrome,https://files.nw-invoices.example/invoice/update.hta,...,download,...
curl -s http://localhost:8670/artifacts/prefetch.csv | grep -iE 'MSHTA|POWERSHELL'
# MSHTA.EXE,1,2026-11-18T09:42:31Z,...
# POWERSHELL.EXE,1,2026-11-18T09:42:35Z,...
```

```json
"triage": {
  "persistence_value_name": "WindowsTelemetrySvc",
  "dropper_filename": "update.hta",
  "download_domain": "files.nw-invoices.example"
}
```

The persistence is the Run-key value `WindowsTelemetrySvc` launching `mshta.exe` from `ProgramData`
(ATT&CK T1547.001; a one-minute scheduled task `\NorthwindDocSync` adds T1053.005). Both the Run key
and the Chrome download point at `update.hta`, fetched from the lookalike vendor domain
`files.nw-invoices.example`. **`update.hta` has no Prefetch entry** because Prefetch tracks executed
*binaries*, not scripts — the interpreter `MSHTA.EXE` is what Windows recorded, with run count 1 at
09:42:31, seconds after the 09:40:52 download. Flag: `FLAG{triage_artifacts_parsed}`.

## Exercise 6 — Memory analysis

Trace lineage in pslist, read the args, find the socket, confirm injection:

```bash
curl -s http://localhost:8670/artifacts/vol3_pslist.txt | grep -iE 'mshta|powershell|rundll32'
# 4120  3344  mshta.exe       ... 2026-11-18 09:42:31
# 5008  4120  powershell.exe  ... 2026-11-18 09:42:35   <-- child of mshta (4120)
# 5112  5008  rundll32.exe    ... 2026-11-18 09:45:10
curl -s http://localhost:8670/artifacts/vol3_netscan.txt | grep 5008
# ... 10.20.14.37 49774 203.0.113.47 443 ESTABLISHED 5008 powershell.exe
curl -s http://localhost:8670/artifacts/vol3_malfind.txt | grep -i powershell
# 5008  powershell.exe ... PAGE_EXECUTE_READWRITE ... MZ header
```

```json
"memory": {
  "malicious_process": "powershell.exe",
  "pid": 5008,
  "parent_process": "mshta.exe",
  "c2_endpoint": "203.0.113.47:443"
}
```

`powershell.exe` (PID 5008) is the malicious process: its PPID 4120 is `mshta.exe` (the HTA
interpreter), its command line is an `-enc` blob decoding to `IEX (collect)`, it holds the C2 socket
to `203.0.113.47:443` (T1071.001), and it spawned `rundll32 comsvcs.dll MiniDump` against LSASS
(T1003.001). The **single indicator that proves injection on its own** is the `malfind` hit: one
`PAGE_EXECUTE_READWRITE` (RWX) private region containing an `MZ` header inside a signed interpreter —
legitimate code does not allocate RWX memory holding a PE (T1055). Flag: `FLAG{malware_found_in_memory}`.

## Exercise 7 — Assemble the forensic timeline (capstone)

Merge the times from every source — browser (09:40:52), disk mactime (dropper 09:42:16), Prefetch/
pslist/4688 (mshta+powershell 09:42:31-35), cmdline/4688 (rundll32 LSASS 09:45:10), archive staged
(Q4ARCH.ZIP 10:05 / 4104), and the deleted staging note (10:12) — into one order:

```json
"capstone": {
  "timeline_order": ["browser_download", "dropper_written", "hta_executed", "lsass_dumped", "archive_staged", "exfil_note_deleted"],
  "campaign_classification": "targeted"
}
```

**Forensic narrative.** At 2026-11-18 09:40:52Z user `j.reyes` on WS-FIN04 downloaded `update.hta`
from the lookalike vendor domain `files.nw-invoices.example` (browser history). The dropper was
written to the USB drive at 09:42:16Z (filesystem mactime, SHA-256-verified image). At 09:42:31-35Z
`mshta.exe` launched `powershell.exe` with an encoded `IEX (collect)` command (Prefetch, 4688,
memory pslist). At 09:45:10Z `powershell.exe` spawned `rundll32 comsvcs.dll MiniDump` to dump LSASS
(ATT&CK T1003.001; cmdline + 4688), and `powershell.exe` held an established beacon to
203.0.113.47:443 with an injected RWX region (T1071.001, T1055; netscan + malfind). Persistence was
set via the `WindowsTelemetrySvc` Run key and a one-minute scheduled task (T1547.001, T1053.005). At
~10:05Z `Compress-Archive` staged `Q4ARCH.ZIP`, and by 10:12Z a staging note naming the cloud drop
`sync.filevault.example` and key `NW-4417-Q4` was written and deleted (recovered via `icat`). The
named victim, the lookalike lure, hands-on LSASS dumping and custom C2 mark this as a **targeted**
campaign — consistent with the Module 05 assessment. Flag: `FLAG{forensic_timeline_assembled}`, 7/7.

---

## Self-check quiz

1. State the order-of-volatility rule in one sentence, and name the single most important
   consequence for a powered-on host.
2. Why record both MD5 and SHA-256 at acquisition when MD5 is cryptographically broken?
3. What is a write blocker and which forensic property does it protect?
4. On a FAT file system, why is a logically deleted file often recoverable, and which TSK tool
   streams its content?
5. In `fls -r -p` output, what does a `*` before an entry mean?
6. Which MAC(B) time did you use to date the dropper, and why must you pass `-z UTC` to `mactime`?
7. `update.hta` clearly executed, yet it has no Prefetch entry. Explain.
8. In memory, which `malfind` characteristic — on its own — is strong evidence of process injection?
9. You detect an active compromise on a running server. In what order do you capture memory and
   isolate the host, and why?
10. Why is correlating an event across Prefetch, event logs, and memory stronger evidence than any
    one of them alone?

### Answers

1. **Collect the fastest-decaying evidence first** (RFC 3227). Consequence: on a live host, capture
   RAM *before* imaging the disk or powering off, or you lose sockets, process state, keys and
   injected code forever.
2. MD5 remains a fine *fixity* check against accidental change and appears in legacy tooling, but it
   is collision-vulnerable; pairing it with SHA-256 gives you a hash you can defend against a
   "MD5 is broken" challenge. You verify both.
3. A hardware (or verified software) device that permits reads but blocks writes to the source, so
   acquisition cannot alter the original. It protects **integrity** (and thus admissibility).
4. Deletion only flags the directory entry (`0xE5`) and frees the cluster chain; the data and the
   entry's starting cluster/size survive until overwritten. `icat` streams it by metadata address
   (`tsk_recover` bulk-extracts).
5. The entry is **deleted** (unallocated metadata) — a recovery candidate.
6. The **modified / last-write (`m`)** time, which is when the dropper was written to the drive.
   FAT stores wall-clock with no timezone, so without `-z UTC` the times would be interpreted in a
   different zone and your merged timeline would be off by hours.
7. Prefetch records executed **binaries**; `.hta` is a script, so Windows logged the interpreter
   **`MSHTA.EXE`** (run count 1), not the HTA file itself.
8. A single **`PAGE_EXECUTE_READWRITE` (RWX)** private region — especially one containing an `MZ`/PE
   header or shellcode — inside an otherwise legitimate, signed process.
9. **Capture memory first, then isolate.** Isolation or reimaging destroys or alters volatile state;
   once memory is preserved you can contain (Module 09) without losing the live evidence.
10. Any one artifact can be absent, forged (timestomping), or ambiguous; where the same event leaves
    a trace in several independent places the probability of coincidence or tampering collapses, so
    the intersection is what you build a conclusion on.
