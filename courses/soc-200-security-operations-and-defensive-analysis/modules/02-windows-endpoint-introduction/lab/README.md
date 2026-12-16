# Lab: Windows Endpoint Introduction

Course: SOC-200, Module 02

## Goal

Learn to **turn on** Windows endpoint telemetry, **generate** benign activity, and then **find and
interpret** the events it produced — the core loop of defensive analysis. You will read logon events,
process-creation events (Security 4688 and Sysmon ID 1), PowerShell Script Block logs (4104), and
Sysmon network/DNS/file/registry events, and finish by reconstructing a single intrusion into a timeline.

Success is always **correct event identification and interpretation**: a specific event, field value, or
decoded string you can point to, not "it looks bad." Several exercises have an exact answer (a logon type,
a parent process, a count, a decoded flag) you can check yourself in `answers/`.

## Two ways to run this lab

**Track A — your own Windows VM (recommended).** A disposable Windows 10 22H2 / 11 23H2 / Server 2022 VM
you own. You will enable the telemetry for real and watch your own benign activity appear. Nothing leaves
the VM; you attack nothing. This track exercises the part that matters most and cannot be faked from a
file: *enabling a setting and confirming the event appears*.

**Track B — synthetic samples (no Windows needed).** If you cannot run a Windows VM, every "find and
explain the event" exercise is solvable against the provided sample logs in `samples/` using
`scripts/parse-samples.py` on Linux/macOS/WSL (Python 3, standard library only). The samples are in the
exact Windows Event XML shape that `Get-WinEvent`/`wevtutil` emit.

> **Honesty.** Track B cannot reproduce the *act* of enabling a setting (Exercises 1–2 become "confirm the
> shape of a correctly-configured event" instead of "turn it on and watch it appear"). Everything from
> Exercise 3 onward is identical on both tracks because it is pure log reading. The samples describe one
> scenario on host `WS01`; they are fabricated lab data (RFC1918 IPs, invented names, obviously-fake
> flag). Do not treat them as real IOCs.

## Requirements

- **Track A:** a Windows VM you own; local admin on it; ~2 GB free; internet once, to download Sysmon.
- **Track B:** Python 3.8+ on any OS. No internet, no admin.
- **Pinned versions:** Sysmon **v15.15** (Sysinternals, schema 4.90), PowerShell **5.1** (in-box),
  in-box Event Viewer / `wevtutil` / `Get-WinEvent`.

## Lab files

```
lab/
├── README.md                     (this file)
├── sysmon/
│   └── sysmon-soc200-min.xml      small, commented Sysmon v15.15 config (logs IDs 1,3,11,12/13,22)
├── samples/                       SYNTHETIC Windows Event XML (Track B; one WS01 scenario)
│   ├── security.xml               Security channel: 4624/4625/4672/4688
│   ├── sysmon.xml                 Sysmon/Operational: IDs 1, 3, 11, 13, 22
│   └── powershell.xml             PowerShell/Operational: 4104 (+4103)
└── scripts/
    ├── parse-samples.py           cross-platform reader for samples/ (Track B)
    ├── generate-activity.ps1      benign activity generator for your VM (Track A)
    └── query-events.ps1           Get-WinEvent wrapper that flattens EventData (Track A)
```

### Scenario in the samples (Track B) / to reproduce (Track A)

```
  08:58  jsmith logs on at the console (benign)              Security 4624 type 2
  09:0x  jsmith opens Outlook, Chrome (benign)               Security 4688 / Sysmon 1
  10:03  jsmith opens a phishing doc -> WINWORD.EXE          Sysmon 1
  10:03  WINWORD.EXE spawns powershell.exe -enc  <<< anomaly Security 4688 + Sysmon 1
  10:03  that powershell: DNS -> connect -> drop file -> Run key   Sysmon 22 / 3 / 11 / 13
  10:03  the decoded script (downloader + flag)              PowerShell 4104
  10:05  password-guess burst vs local Administrator, then a success + privileges
                                                              Security 4625 x4 -> 4624 type 3 -> 4672
```

## Setup

### Track A (Windows VM)

1. Snapshot the clean VM (so you can revert at teardown).
2. Copy this `lab/` folder onto the VM.
3. Download **Sysmon v15.15** from Sysinternals onto the VM, verify its signature, and unzip so
   `Sysmon64.exe` sits next to `sysmon\sysmon-soc200-min.xml`. (Exercise 1 installs it.)

### Track B (samples)

1. Open a terminal in `lab/scripts/`.
2. Sanity check: `python3 parse-samples.py ../samples/security.xml` should list 10 events. Add `--full`
   for all fields, `--id <n>` to filter, `--where Field=value` to match a field, `--decode <blob>` to
   decode a PowerShell `-enc` string.

---

## Exercises

Ordered easy → hard; the last combines everything. Each states a measurable success condition. No
solutions here — see `answers/`.

### Exercise 1 — Turn on the telemetry and prove it (Track A) / know a good event when you see one (Track B)

**Track A.** Enable all three switches from `content.md` §1: Process Creation auditing **with** the
command-line registry switch, Sysmon installed with `sysmon-soc200-min.xml`, and PowerShell Script Block
logging. Then run `whoami` in cmd and `Write-Output "hello soc200"` in a *new* PowerShell window.
**Success:** you can show (a) a 4688 for `whoami.exe` whose `Process Command Line` field is **populated**,
(b) at least one event in `Microsoft-Windows-Sysmon/Operational`, and (c) a 4104 containing the literal
text `hello soc200`.

**Track B.** In `samples/powershell.xml`, find the benign test event and state its Event ID and the exact
`ScriptBlockText`. **Success:** correct ID and text.

### Exercise 2 — Read a logon and name its type

Find the **first** logon of the day for user `jsmith`. **Success:** give the Event ID, the **Logon Type**
number *and its meaning in words*, and explain in one sentence what that type tells you about how jsmith
accessed the machine. (Track A: log off/on your VM and read your own 4624; Track B: `samples/security.xml`.)

### Exercise 3 — Catch the password-guessing, then the success

Something tried to log on as a local account and eventually succeeded. **Success:** report (a) the target
account name, (b) the **count** of failed attempts and the Event ID for a failure, (c) the **SubStatus**
code and what it means, (d) the source IP, and (e) the Event ID and **Logon Type** of the one event that
shows the guess *succeeded*. One sentence: why is that success event the pivot for the rest of the
investigation?

### Exercise 4 — Find the parent/child anomaly

Among the process-creation events, exactly one parent→child relationship should make a defender stop.
**Success:** name the **parent** image and the **child** image, give the Event ID(s) that show it (there
is one in the Security channel and one in Sysmon — give both), and state in one sentence why this lineage
is suspicious. Bonus: the child's PID appears as **hex** in one source and **decimal** in the other —
give both and show they are the same process.

### Exercise 5 — Decode what the shell actually ran

The suspicious `powershell.exe` was launched with an `-enc` command line, so the command line alone is
opaque. **Success:** (a) decode the `-EncodedCommand` blob to plain text (remember: base64 of UTF-16LE),
(b) independently find the **decoded** script in the PowerShell channel and give its Event ID, (c) confirm
the two agree, and (d) report the **flag** string hidden in the decoded script. One sentence: why does the
Script Block log show the decoded text when the command line only showed base64?

### Exercise 6 — Follow one process through Sysmon

Take the suspicious `powershell.exe` and pull **everything it did** using its Sysmon join key. **Success:**
give the `ProcessGuid`, then list, with Event IDs, (a) the **DNS query** name and the IP it resolved to,
(b) the **network connection** destination IP and port, (c) the **file** it created and the full path, and
(d) the **registry** key/value it set for persistence. One sentence: what single field let you tie all four
events to the same process?

### Exercise 7 — State the baseline that would have surfaced this faster

For **two** of the events you found (your choice — e.g. the Office→PowerShell lineage and the Sysmon ID 3
connection), write the one-line **baseline** a SOC would keep so that event stands out as anomalous.
**Success:** two concrete, checkable baseline statements (e.g. "`winword.exe` never legitimately spawns
`powershell.exe` on a workstation", "`powershell.exe` making outbound connections is not part of our
normal traffic"), each naming the telemetry source it would be checked against.

### Exercise 8 — Capstone: build the intrusion timeline

Combine all three sample sources (Track B: pass all of `samples/*.xml` to `parse-samples.py`; Track A: use
`query-events.ps1` across the channels) and reconstruct the intrusion as a single chronological timeline.
**Success:** a timeline (timestamp, source+Event ID, one-line meaning) that links, in order: the initial
benign logon → the phishing document → the spawned shell → its DNS/network/file/registry actions → the
decoded payload with the flag → the later credential-guessing and privileged logon. State which two
distinct attacker objectives (per Module 01's phases) the two clusters of activity (the 10:03 cluster vs
the 10:05 cluster) represent, and whether the samples let you prove they are the *same* actor (be honest
about what the telemetry does and does not establish).

---

## Teardown / reset

**Track A.** Revert the VM to the clean snapshot. If you prefer to undo in place: `Sysmon64.exe -u` to
remove Sysmon; delete the Script Block logging key
(`HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`); set the Process Creation
audit subcategory back with `auditpol`; `generate-activity.ps1` already removes its own file and Run value.

**Track B.** Nothing to tear down — the samples are read-only files. Delete the repo clone if you wish.
