# Digital Forensics for Incident Responders

Course: IR-200 · Module 07 · Level 200 (OSIR)

Modules 01-03 gave you the lifecycle and the four NIST SP 800-61 phases; Module 04 covered
communications; Module 05 built the attacker-technique vocabulary (MITRE ATT&CK); Module 06 turned
that vocabulary into detections over live telemetry. Detection tells you *something happened*.
This module is about proving *what* happened, *when*, and *in what order*, from the evidence left on
the systems themselves — and doing it so the answer still stands up weeks later, in a report, a
regulator's inbox, or a courtroom.

Digital forensics for IR is **not** the same job as a full forensic lab examination. You work under
time pressure, you prioritise ruthlessly, and your goal is to feed the incident: scope the
compromise, recover indicators of compromise (IOCs), and build a defensible timeline. But you borrow
the lab's discipline — order of volatility, sound acquisition, hashing, and chain of custody —
because an investigation that cannot be trusted is worse than none. This is a **defensive** course:
you will analyse evidence from an intrusion, never produce the intrusion.

We follow one case end to end: the **Northwind Trading** compromise of WS-FIN04 from Module 05 — the
Finance workstation that opened a lookalike-vendor lure. Here you are the forensic analyst who
receives the acquired USB drive and a memory capture and must reconstruct the story.

## Learning objectives

By the end of this module you should be able to:

1. Apply the **order of volatility** (RFC 3227) to sequence evidence collection, and explain why a
   wrong order destroys evidence.
2. Describe sound **acquisition**: write-blocking, bit-for-bit imaging, and how memory and disk
   acquisition differ, and justify the imaging choices for a given host.
3. Preserve integrity with **cryptographic hashing** and maintain a **chain of custody**, and verify
   a working copy against its acquisition record.
4. Analyse a **disk image** with The Sleuth Kit: list files, recover a deleted file, and build a
   **filesystem (MAC-time) timeline** to establish *when*.
5. Triage **host artifacts** — Prefetch, registry autostart (ASEP), Windows event logs, and browser
   history — and correlate them into an execution and persistence story.
6. Analyse a **memory image** with Volatility 3 output: identify a malicious process, its lineage,
   its C2 socket, and injected code.

## Background

### What "forensic soundness" buys you

Three properties make evidence trustworthy, and all three are cheap to keep and impossible to add
later:

- **Integrity** — the evidence has not changed since acquisition. Proven with a hash computed at
  acquisition and re-checked before and after analysis.
- **Provenance / chain of custody** — an unbroken, documented record of who held the evidence, when,
  and what they did to it. A gap in custody is a gap an opposing party will drive a truck through.
- **Repeatability** — another examiner, given the same image and tools, reaches the same result.
  This is why we work on *copies*, document commands, and prefer deterministic tooling.

### Order of volatility (RFC 3227)

Evidence decays at wildly different rates. CPU registers and cache change nanosecond to nanosecond;
an archived backup is good for years. RFC 3227 says: **collect most-volatile first**. A common
ordering, most to least volatile:

```
  MORE VOLATILE  (collect first)
   1. CPU registers and cache
   2. RAM: routing/ARP tables, process table, kernel state, live memory
   3. Temporary file systems (swap, /tmp, pagefile)
   4. Disk (the drives themselves)
   5. Remote logging / monitoring data relevant to the host
   6. Physical configuration, network topology
   7. Archival media / backups
  LESS VOLATILE  (collect later)
```

The practical consequence for IR: if a box is powered on and you care about memory, **capture RAM
before you pull the plug or image the disk** — because imaging the disk, or even running tools,
perturbs memory, and shutdown destroys it entirely. The classic mistake ("just pull the power to
preserve the disk") throws away the most valuable, most perishable evidence: running malware, C2
sockets, injected code, and decryption keys that never touch disk.

### Acquisition: how evidence is captured

```
   Live host (powered on)
        │
        ├─ 1. MEMORY capture ──> WS-FIN04-memory.raw   (WinPMEM / AVML / LiME; whole physical RAM)
        │        order of volatility: do this FIRST
        │
        └─ 2. DISK image ──────> evidence.img          (dd / dc3dd / FTK Imager behind a WRITE BLOCKER)
                 bit-for-bit, then HASH immediately
```

- **Write blocking.** A hardware (or verified software) write blocker guarantees the acquisition
  process cannot modify the source. Without it, merely attaching a disk can update timestamps.
- **Bit-for-bit imaging.** You copy every sector, not just files — so deleted data, slack space, and
  unallocated areas come along. `dd`/`dc3dd` produce a *raw* image; E01 (EnCase) adds compression and
  embedded hashes. This lab uses a raw image because it is open and tool-agnostic.
- **Hash at acquisition.** Compute MD5 **and** SHA-256 the moment the image exists and record them in
  the chain of custody. MD5 is cryptographically broken for collision resistance but is still fine as
  a *fixity* check against accidental change and remains common in legacy tooling — pair it with
  SHA-256, which you trust.
- **Memory vs disk.** Memory is a moving target (you cannot write-block RAM; the act of capturing it
  changes it slightly), so you accept a "smear" and document the tool and time. Disk, behind a write
  blocker, can be captured perfectly and re-verified by hash.

### The artifact landscape (where the story lives on Windows)

```
  EXECUTION          │ Prefetch (*.pf), Amcache, ShimCache, UserAssist, SRUM
  PERSISTENCE (ASEP) │ Run/RunOnce keys, Services, Scheduled Tasks, Startup folder, WMI subs
  ACCOUNT / LOGON    │ Security.evtx 4624/4625/4672/4688, 4698 (task created)
  FILES / TIMELINE   │ $MFT, USN journal, filesystem MAC times, LNK/JumpLists
  BROWSER            │ history, downloads, cache (SQLite)
  MEMORY             │ process list, network sockets, command lines, injected code
```

No single artifact tells the whole story. Forensics is **correlation**: the same event should leave a
trace in several places (a Prefetch entry *and* a 4688 *and* a process in memory), and where it does,
your confidence rises; where it does not, you have a question to answer.

## Technique walkthroughs

The lab uses The Sleuth Kit (TSK) for the disk and pre-extracted Volatility 3 output for memory. Run
the TSK commands inside the toolbox container (`docker compose exec forensics ...`); the image lives
at `/data/evidence.img`.

### Walkthrough 1 — Order of volatility (decide the collection sequence)

Before touching anything, you decide what to grab and in what order. Given a powered-on WS-FIN04,
you capture **RAM first**, then image the disk. Had you imaged the disk first (minutes of I/O) or
shut the box down, the C2 socket and the injected shellcode you later find in memory would be gone.
The ordering is a decision you must be able to *defend*, not a checkbox.

### Walkthrough 2 — Integrity and chain of custody

You receive a *working copy*, `evidence.img`, and the acquisition record, `chain_of_custody.json`.
Before any analysis, prove the copy equals what was acquired:

```bash
sha256sum /data/evidence.img         # inside the container, or shasum -a 256 on the host
md5sum    /data/evidence.img
```

Compare both against `hashes_at_acquisition` in the CoC record. If either differs by a single bit,
**stop** — the copy is not admissible and must be re-acquired. Only when both match do you proceed,
and you note the verification (who, when) as the next custody-log entry.

Expected: the computed SHA-256 matches `0b2c31e9...25609ab` and the MD5 matches `18c82749...c4c2664`.

### Walkthrough 3 — Disk analysis and deleted-file recovery (The Sleuth Kit)

First, confirm the file system and lay out the volume:

```bash
fsstat /data/evidence.img            # File System Type: FAT16, label NWUSB
fls -r -p /data/evidence.img         # recursive listing; deleted entries are marked with *
```

A deleted entry looks like `r/r * 10:  EXFILNOTE.TXT`. On FAT, deleting a file only flags the
directory entry and frees the cluster chain — the data usually survives until overwritten. TSK
addresses files by **metadata address** (inode-equivalent); recover the content with `icat`:

```bash
icat /data/evidence.img 10           # stream the deleted file's data to stdout
```

That yields the staging note the operator forgot to wipe — the recoverable IOC (`key=...`, the cloud
`drop=` host). You can also pull a live file the same way, e.g. `icat /data/evidence.img 7` for the
staging PowerShell script, which references the C2 URL you saw in Module 05.

> Why this works and its limits: FAT and NTFS both keep file data after a logical delete. Recovery
> is reliable for small, contiguous files; fragmented or partially overwritten files recover
> partially or not at all. `tsk_recover` bulk-extracts; `blkls` + `strings` carves unallocated space
> when metadata is gone.

### Walkthrough 4 — Filesystem timeline (mactime)

"When" is the backbone of every incident report. TSK builds a timeline in two steps: `fls -m`
produces a **bodyfile** (one line per file with its M/A/C/B times), and `mactime` sorts it into a
human timeline. Always pin the timezone so your timeline agrees with your log timezone:

```bash
fls -r -m / /data/evidence.img > /tmp/body.txt
mactime -z UTC -b /tmp/body.txt | less      # chronological; m=modified a=accessed c=changed b=born
```

Read off when the dropper was written to the drive, when the archive was staged, and when the
staging note was created — a micro-timeline for just this exhibit, which you later merge with the
host artifacts and memory into one master timeline.

> MAC(B) meaning matters: on FAT, the "modified" time is the last-write time with 2-second
> resolution; "born"/created and "accessed" are coarse. Timestamps can be forged
> (**timestomping**, ATT&CK T1070.006) — treat a single timestamp as a lead, corroborate before you
> rely on it.

### Walkthrough 5 — Host-artifact triage (execution, persistence, logon, browser)

With disk timing established, the Windows triage artifacts (provided as parsed exports) tell you what
ran and what was left behind:

- **Prefetch** (`prefetch.csv`) records executables and their last-run times. `MSHTA.EXE` and
  `POWERSHELL.EXE` with a run count of 1, minutes after the download, are your execution evidence.
  Note that `update.hta` itself has no Prefetch entry — it is a script; the interpreter `mshta.exe`
  is what executed.
- **Registry autostart** (`registry_run_keys.txt`) is where persistence hides. An unexpected Run-key
  value launching `mshta.exe "C:\ProgramData\update.hta"` (ATT&CK T1547.001), plus a one-minute
  scheduled task (T1053.005), are the footholds.
- **Event logs** (`security_events.jsonl`) corroborate: 4624 logon, 4688 process-creation chain
  (explorer → mshta → powershell → rundll32), 4698 task created, and a 4104 script block showing
  `Compress-Archive`.
- **Browser history** (`browser_history.csv`) is the origin: the download of `update.hta` from a
  lookalike vendor domain, which ties the whole chain back to the phish from Module 05.

### Walkthrough 6 — Memory analysis (Volatility 3)

Memory is where live malware cannot hide its runtime state. You read four Volatility 3 plugin outputs
(`vol3_*.txt`) that were produced from the WS-FIN04 capture:

- `windows.pslist` — the process table. Trace lineage by PPID: `mshta.exe` (4120, child of
  explorer) spawned `powershell.exe` (5008), which spawned `rundll32.exe` (5112). A signed
  interpreter spawning `rundll32` that touches `lsass` is a red flag.
- `windows.cmdline` — the arguments. PID 5008's `-enc` blob base64-decodes (UTF-16LE) to `IEX
  (collect)`; PID 5112 is `comsvcs.dll, MiniDump 712 ...` — LSASS credential dumping (T1003.001),
  the same technique you named in Module 05, now proven from memory.
- `windows.netscan` — the sockets. PID 5008 holds an established connection to `203.0.113.47:443` —
  the C2 endpoint (T1071.001). Process injection often means the network owner is a *legit* process
  name, so always map socket → PID → image.
- `windows.malfind` — injected code. A single `PAGE_EXECUTE_READWRITE` (RWX) private region with an
  `MZ` header inside `powershell.exe` is classic process injection (T1055).

How the outputs were produced (for reference; you need the memory image to run these live):

```bash
vol -f WS-FIN04-memory.raw windows.pslist
vol -f WS-FIN04-memory.raw windows.cmdline
vol -f WS-FIN04-memory.raw windows.netscan
vol -f WS-FIN04-memory.raw windows.malfind
```

### Walkthrough 7 — Assemble the forensic timeline (capstone)

A forensic timeline merges evidence from *every* source into one ordered narrative. Combining the
disk mactime, Prefetch/event-log times, browser download time, and memory create-times gives the
whole story: download → dropper written → HTA executed → LSASS dumped → archive staged → staging note
written and deleted. Ordering these and classifying the campaign (targeted, per Module 05) is the
deliverable you hand the case manager in Module 08.

## Tools reference

| Tool | Purpose | Example |
|------|---------|---------|
| `sha256sum` / `md5sum` / `shasum` | integrity / fixity hashing | `sha256sum evidence.img` |
| `fsstat` (TSK) | identify the file system and layout | `fsstat evidence.img` |
| `fls` (TSK) | list files incl. deleted; emit bodyfile | `fls -r -p evidence.img` / `fls -r -m / evidence.img` |
| `icat` (TSK) | stream a file's data by metadata address | `icat evidence.img 10` |
| `istat` (TSK) | metadata for one inode (times, clusters) | `istat evidence.img 10` |
| `tsk_recover` (TSK) | bulk-extract allocated/deleted files | `tsk_recover -e evidence.img out/` |
| `mactime` (TSK) | sort a bodyfile into a timeline | `mactime -z UTC -b body.txt` |
| `vol` (Volatility 3) | memory forensics plugins | `vol -f mem.raw windows.pslist` |
| `log2timeline.py`/`psort.py` (plaso) | super-timeline across many artifacts | `log2timeline.py out.plaso image.raw` |
| `strings` | pull readable text from raw bytes / slack | `strings -a evidence.img` |

Versions used/assumed: The Sleuth Kit **4.11.1** (Debian bookworm), Volatility **3 Framework 2.7.0**,
plaso **20240826** (optional). Pin these so results are reproducible.

## Common pitfalls

- **Working on the original.** Always analyse a verified copy; keep the master read-only
  (`:ro` mount, or a write blocker). One careless mount updates access times.
- **Skipping memory because disk "feels safer."** Order of volatility: RAM first on a live box.
  Shutting down to "preserve evidence" destroys the most valuable evidence.
- **Timezone drift.** A timeline is useless if half of it is UTC and half is local. Pin `-z UTC`
  everywhere and state the timezone in the report.
- **Trusting a single timestamp.** Timestomping is cheap. Corroborate across artifacts before you
  build a conclusion on a time.
- **MD5-only fixity.** Record SHA-256 too; MD5 alone invites a "but MD5 is broken" challenge.
- **Treating one artifact as proof.** `update.hta` has no Prefetch entry — if you only looked there
  you would miss the execution. Correlate.
- **Over-collecting / contaminating.** Every command you run on a live box perturbs it; document what
  you ran and why.

## Detection and mitigation

Forensics is downstream of detection, but the artifacts you analyse here are exactly what defenders
should be *collecting and protecting* ahead of time:

- **Centralise volatile evidence before you need it.** Ship Sysmon, PowerShell script-block (4104),
  and 4688 process-creation logs off-host to a SIEM (Module 06) so that even a wiped disk leaves a
  record. Enable command-line auditing and PowerShell logging by GPO.
- **Protect credentials at the source.** The LSASS MiniDump (T1003.001) you recovered is blocked by
  LSA protection (RunAsPPL), Credential Guard, and attack-surface-reduction rules that stop
  `comsvcs.dll` LSASS dumps.
- **Kill the autostart.** Monitor Run keys and scheduled-task creation (4698); alert on
  `mshta.exe` launching from `ProgramData` or a Run value. Disable `mshta.exe` where not needed.
- **Preserve, then contain.** When you detect, capture memory *before* isolating or reimaging, or you
  trade your investigation for speed. This hand-off between detection (Module 06) and containment
  (Module 09) is where forensic readiness pays off.
- **Forensic readiness.** Write blockers, an imaging kit, known-good hashes of system binaries, and a
  documented CoC process *before* the incident turn a scramble into a procedure.

## Key takeaways

- Order of volatility first: on a live host, memory before disk, always.
- Integrity (MD5 + SHA-256) and chain of custody are cheap to keep and impossible to retrofit;
  verify the working copy before you analyse it.
- Deleted does not mean gone: TSK `fls`/`icat` recover logically deleted files from slack and
  unallocated space.
- `fls -m` + `mactime -z UTC` turn a disk into a defensible, timezone-consistent timeline.
- Correlate across Prefetch, registry, event logs, browser, and memory — one artifact is a lead, the
  intersection is evidence.
- Volatility 3 reconstructs the live state: process lineage, command lines, C2 sockets, and injected
  code that never hit disk.

## Further reading

- RFC 3227 — *Guidelines for Evidence Collection and Archiving* (order of volatility).
- NIST SP 800-86 — *Guide to Integrating Forensic Techniques into Incident Response*.
- NIST SP 800-61r2 — *Computer Security Incident Handling Guide* (evidence handling).
- SWGDE — *Best Practices for Computer Forensic Acquisitions* and *Digital Evidence Collection*.
- The Sleuth Kit documentation and wiki: https://sleuthkit.org/sleuthkit/docs.php
- Volatility 3 documentation: https://volatility3.readthedocs.io/
- plaso / log2timeline documentation: https://plaso.readthedocs.io/
- MITRE ATT&CK: T1566.001, T1055, T1003.001, T1547.001, T1053.005, T1071.001, T1567.002,
  T1070.006 (Timestomp).
- SANS DFIR "Windows Forensic Analysis" poster (artifact categories) — public reference.
