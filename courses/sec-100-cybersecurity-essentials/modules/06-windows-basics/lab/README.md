# Lab: Windows Basics

Course: SEC-100 (Cybersecurity Essentials) · Module 06 · Level 100 (OSCC-SEC)

You are a junior SOC analyst. An alert fired on a corporate workstation, **WKSTN-07**, in the
`corp.local` domain. You have been handed a small evidence package exported from the host — an event
log, a registry export, a directory listing, and a system summary — and asked to work out what
happened. Your job is to read these Windows artifacts, extract specific values, and reconstruct the
intrusion.

> **Honest note on Windows in a lab.** Licensed Windows images cannot be freely redistributed, so this
> lab does **not** ship a Windows VM. Instead it ships **synthetic Windows artifacts** (fictional, no
> OffSec content) that you analyse on **any OS** — Linux, macOS, or Windows — using only standard
> tools and the provided stdlib-Python helpers. The analysis skills (read an event log, find a
> service, reveal an ADS, read the registry) are identical to the real thing. An **optional live
> path** for learners who have their own legally licensed Windows VM is described at the end.

## Goal

From the provided artifacts in `samples/`, reconstruct the compromise of WKSTN-07 and recover the
specific values and planted markers listed in each exercise. Markers are in the form
`SEC100-WIN{...}`. By the end you will produce a short IOC timeline.

| Item | Value |
|---|---|
| Host under investigation | `WKSTN-07.corp.local` |
| Evidence folder | `samples/` (created by the generator) |
| Marker format | `SEC100-WIN{...}` |
| Analysis platform | Any OS with Python 3 (stdlib only) |

## Requirements

- **Python 3.8+** (standard library only — no `pip install` needed).
- A text editor or pager and basic command-line tools (`grep`, `findstr`, `less`, or your editor's
  search). Everything can also be done by eye in an editor if you prefer.
- No network, no Docker, no VM required for the primary path. ~1 MB disk.

## Setup

```bash
cd lab
python3 generate_artifacts.py      # creates ./samples with 5 artifacts
ls samples/
```

You should see:

```
dir_listing.txt        NTFS directory listing (dir /r /s), including ADS
registry_export.reg    .reg-style export of autorun and service keys
security_events.csv    Security event log, flattened to CSV
security_events.xml    Security event log, in Windows <Event> XML schema
system_info.txt        systeminfo-style host summary
```

A read-only helper, `parse_events.py`, queries the XML log the way `Get-WinEvent` would. It only
extracts and prints — the analysis is yours.

```bash
python3 parse_events.py list                 # all events
python3 parse_events.py list --id 4625        # filter by Event ID
python3 parse_events.py list --account jdoe   # filter by account
python3 parse_events.py show 4111             # full detail of one record
python3 parse_events.py count --id 4625 --account jdoe
python3 parse_events.py decode <base64>       # decode an -EncodedCommand blob
```

You may also just open the files directly (they are plain text) and use `grep`/`findstr`. The CSV is
analysable with any spreadsheet tool too.

## Evidence diagram

```
                      samples/  (exported from WKSTN-07.corp.local)
   ┌───────────────────────────┬───────────────────────────┬──────────────────────────┐
   │ security_events.xml / csv │ registry_export.reg        │ dir_listing.txt          │
   │  logons, process, service │  Run keys + Services\*      │  files + NTFS ADS        │
   │  (Event IDs 4624/4625/... )│  (autorun + persistence)   │  (hidden streams)        │
   └───────────────────────────┴───────────────────────────┴──────────────────────────┘
                                   │  system_info.txt (host/OS/domain)
                                   ▼
                        your analysis → IOC timeline
```

## Exercises

Work them in order; each builds on the last. Every success condition is a specific value you can
check. **No solutions here — see `../answers/` after you have tried.**

### Exercise 1 — Orient yourself on the host

Read `samples/system_info.txt`. Answer: What is the OS name and build number, and is this machine
**standalone or domain-joined** (and if domain-joined, what domain and which logon server)?

**Success:** you can state the Windows edition, the build number, and the domain name and DC the host
authenticates to.

### Exercise 2 — Find the brute force

Attackers rarely guess a password on the first try. Using the Security log
(`security_events.xml`/`.csv` or the helper), investigate failed logons.

- How many **failed logon** events (Event ID 4625) target the account **jdoe**?
- What single **source IP address** are they coming from, and over what **logon type** (what kind of
  connection does that type represent)?

**Success:** you report the exact count of 4625 events for jdoe, the source IP, and the name of the
logon type number you see.

### Exercise 3 — Find the successful break-in

A brute force matters only if it eventually works. Find the **successful logon** (Event ID 4624) that
belongs to this attack rather than to normal user activity.

- Which 4624 event comes from the **same IP** as the failures, and at what **time**?
- What is its **Logon ID** (the `TargetLogonId` value)?
- Why is the earlier 4624 (RecordId 4101) *not* part of the attack?

**Success:** you identify the attacker's successful 4624 by its timestamp and report its Logon ID,
and you can explain in one sentence why the console logon is benign.

### Exercise 4 — Decode what the attacker ran

Once in, the attacker launched a process. Find the **process creation** event (Event ID 4688) for
`powershell.exe` and look at its command line.

- The command uses PowerShell's `-enc` (encoded command) option. **Decode** the Base64 blob.
- What URL does the decoded command contact, and what **marker** is embedded in it?

**Success:** you recover the decoded one-liner, name the URL it reaches out to, and submit the marker
`SEC100-WIN{...}` hidden in it. (Hint: `parse_events.py decode <blob>`.)

### Exercise 5 — Find the persistence service

Background services survive reboots, so they are prime persistence. Using the Security log for the
service-install event (Event ID 7045) **and** the registry export, investigate installed services.

- What is the **name** of the newly installed service, and what **executable path** (`ImagePath`)
  does it run?
- Why is that path suspicious for a service claiming to be a Windows Defender component?

**Success:** you report the service name and its `ImagePath`, and explain in one sentence why the
location is a red flag.

### Exercise 6 — Find the autorun persistence and its marker

The registry `Run` keys launch programs at login. Inspect `samples/registry_export.reg`.

- Which **Run** key value was added that points into the user's `AppData\Roaming` folder, and what
  program does it launch?
- Recover the planted **marker** stored alongside the autorun entries.

**Success:** you name the suspicious `Run` value and its target path, and submit the
`SEC100-WIN{...}` marker found in the registry export.

### Exercise 7 — Reveal the hidden Alternate Data Stream

Attackers hide payloads in NTFS Alternate Data Streams, which a normal listing does not show. Inspect
`samples/dir_listing.txt` (produced with `dir /r /s`, which *does* show ADS).

- Which file carries a **hidden ADS**, and what is the **stream's name**?
- Read the captured stream contents and recover the **marker** hidden inside it.
- Bonus: one other file has a `Zone.Identifier` stream — what is that, and what does its `ReferrerUrl`
  tell you?

**Success:** you name the file and its ADS stream, submit the `SEC100-WIN{...}` marker from inside
it, and explain what `Zone.Identifier` is.

### Exercise 8 — Capstone: build the intrusion timeline

Put it all together. Using every artifact, build a **timeline table** of the attack from first
contact to cleanup, and a short **IOC list**. At minimum your timeline must include, in order and
with timestamps: the brute force, the successful logon, the encoded PowerShell, the service install,
the new account creation, the add-to-Administrators, and the log being cleared.

Your IOC list must name: the **attacker IP**, the **compromised account**, the **backdoor account**
created, the **malicious service** and its binary path, the **autorun** entry, and the **ADS**
payload file.

- Which event tells you the attacker tried to **cover their tracks**, and what is its Event ID?
- One event appears *after* the log was cleared — what does its presence tell you about the evidence
  you were given?

**Success:** a timeline with the seven ordered events and correct timestamps, plus the six IOCs, plus
the Event ID for log clearing. Cross-check against `../answers/` only after you have built your own.

## Teardown / reset

The lab creates only the `samples/` folder and writes nothing outside it. To reset or clean up:

```bash
python3 generate_artifacts.py --clean    # delete ./samples
python3 generate_artifacts.py            # regenerate identical artifacts
```

Nothing is installed on your system; no services, VMs, or network listeners are created.

## Optional live path (license-dependent)

If you have a **legally licensed** Windows VM — your own license, or a free Microsoft evaluation /
developer VM (https://developer.microsoft.com/windows/downloads/virtual-machines/) — you can practise
the *same* techniques against the live OS. **Only run these on a machine you own; never against any
system you are not authorised to test.** Equivalent commands:

| Exercise skill | Live Windows command |
|---|---|
| Host summary (Ex 1) | `systeminfo` |
| Failed/successful logons (Ex 2–3) | `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625}` / `Id=4624` |
| Process & command line (Ex 4) | `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4688}`; `[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($b))` |
| Service install / config (Ex 5) | `Get-WinEvent -FilterHashtable @{LogName='System';Id=7045}`; `sc qc <name>` |
| Autoruns (Ex 6) | `reg query "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"` |
| ADS (Ex 7) | `dir /r`; `Get-Item file -Stream *`; `Get-Content file -Stream <name>` |
| Timeline (Ex 8) | combine `Get-WinEvent` output, sort by `TimeCreated` |

This path is marked optional precisely because it depends on your access to a licensed Windows image;
the graded success conditions above use the provided offline artifacts so the lab is fully
reproducible without one.
