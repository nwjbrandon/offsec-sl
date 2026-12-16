# Lab: Attack Methodology Introduction

Course: SOC-200, Module 01 · Level 200 (defensive / OSDA).

This is a **paper-and-pencil analysis lab**. There is no target to attack and nothing to install
except, optionally, Python 3.12 for the timeline helper. You work from **small, synthetic sample
telemetry** that was hand-generated for this module (it is not a capture from any real system). Your
job is the SOC analyst's job: read the telemetry, identify which attacker-lifecycle **stage** each
artifact belongs to, map it to a **MITRE ATT&CK** tactic and technique ID, and write a short triage
note. The whole data set tells **one story** — a single intrusion — which you reconstruct in the final
exercise.

> Legal/ethical scope: all data here is invented for teaching. No real hosts, captures, credentials or
> third-party data. The IPs use the RFC 5737 (`203.0.113.0/24`, `198.51.100.0/24`) documentation
> ranges and RFC 1918 internal addresses on purpose.

## Goal

Given the sample telemetry, prove you can: pick the right source for a question; distinguish an ATT&CK
tactic from a technique and cite the technique ID; apply the Pyramid of Pain to judge an indicator;
run the observe→enrich→scope→decide→document triage loop; and reconstruct a multi-stage intrusion into
one chronological narrative.

## Requirements

- Any OS with a text editor / pager. No VM, no container, no network.
- **Python 3.12** (optional) — only for `scripts/timeline.py`, a read-only helper that merges the logs
  into one UTC-sorted view.
- A copy of the **MITRE ATT&CK Enterprise matrix** open in a browser (<https://attack.mitre.org/>,
  v16) so you can look up technique IDs. You are expected to *use* it, not memorise it.

## Provided files

```
lab/
  README.md                        (this file)
  triage-worksheet.md              a template to fill in — one row per artifact, plus triage notes
  telemetry/
    win-sysmon.log                 synthetic Sysmon (EID 1/3/10/11/13) from workstation WS01
    win-security.log               synthetic Windows Security events (4624/4648/4672/4688/4769/7045)
    zeek-conn.log                  synthetic Zeek conn.log (perimeter scan, beacon, lateral, exfil)
    linux-auth.log                 synthetic Linux auth.log from web01 (SSH + sudo)
  scripts/
    timeline.py                    read-only: merge + sort all telemetry by UTC timestamp
```

## Environment the data describes

```
   external                         CORP internal (10.10.10.0/24)
  203.0.113.37  ──scan/brute──▶  web01 (10.10.10.60, Linux, public)
       │                                                    
       │  C2 :443 / exfil                                   
       └──────────────▶  WS01 (10.10.10.21) ──lateral──▶ FS01 (10.10.10.40)
                          user CORP\jmorris          DC01 (10.10.10.10) issues Kerberos tickets
```

## How to work an exercise

For every exercise, use the loop from `content.md`: **Observe** (read the raw fields) → **Enrich**
(add context) → **Scope** (look around it) → **Decide** (TP / FP / benign-TP, severity) →
**Document** (write it in `triage-worksheet.md`). Record timestamps in **UTC**. A success condition
below is met only when your answer gives **both the ATT&CK tactic and the specific technique ID** and
cites the **exact telemetry line(s)** that justify it.

Fill in `triage-worksheet.md` as you go; it is your deliverable. Do not read `answers/` until you have
a complete worksheet.

### Exercise 1 — Pick the source (warm-up)

For each question, name the **one** telemetry file that can answer it, and why the others cannot:

1. "Which process was the *parent* of `powershell.exe` on WS01?"
2. "Did an external host perform a port scan, and against which ports?"
3. "Was there a successful SSH login after a run of failures, and for which account?"
4. "Was a new Windows *service* installed, and on which host?"

**Success condition:** four correct source choices, each with a one-line justification referencing a
field that source carries and the others do not.

### Exercise 2 — Tactic vs. technique

Take this single event from `win-sysmon.log`:

```
EID=1 ... Image=...\powershell.exe ParentImage=...\WINWORD.EXE
          CommandLine="powershell.exe -nop -w hidden -enc SQBFAFgA..."
```

State (a) the ATT&CK **tactic** this belongs to, (b) the **technique ID** for using PowerShell, and
(c) a *separate* technique ID for *how the attacker got here* (what made WINWORD launch a shell).

**Success condition:** correct tactic name, correct `T1059.001`, and the initial-access technique
identified with its ID — and a one-sentence explanation of why "it's PowerShell" alone is an
insufficient triage note.

### Exercise 3 — Pyramid of Pain

Three candidate detections are proposed for this intrusion:

- (A) Block the IP `203.0.113.37`.
- (B) Alert on the file path `C:\Users\*\AppData\Roaming\svchost\updater.ps1`.
- (C) Alert whenever `winword.exe`/`excel.exe`/`outlook.exe` is the parent of a script interpreter.

Rank A, B, C from **least** to **most** durable using the Pyramid of Pain, and for each name the
pyramid level and what it would cost the attacker to evade it.

**Success condition:** correct ordering A < B < C with the pyramid level named for each and a
one-line evasion cost.

### Exercise 4 — Map the Linux intrusion

Using **only** `linux-auth.log`, identify every ATT&CK-relevant stage on `web01`. There are at least
three distinct ones (think: the password attempts, the login that succeeded, and what `deploy` did
next). For each, give the stage, the technique ID, the exact log line(s), and whether the baseline
02:00 login should change your verdict.

**Success condition:** at least three stages correctly mapped with technique IDs, and a correct
TP/FP/benign-TP call on both the 08:53:40 and the 02:00:03 logins.

### Exercise 5 — Find the beacon and the exfil

Using `zeek-conn.log`:

1. Identify the **beaconing** behaviour: which internal host, which destination, what cadence, and
   what two properties of the connections make it look like C2 rather than normal browsing.
2. Identify the **one** connection that represents **exfiltration** rather than a beacon, and the
   single field that gives it away.
3. Give the ATT&CK tactic + technique ID for each.

**Success condition:** correct beacon host/dest/cadence with two distinguishing properties; the
09:31:55 connection identified as exfil via `orig_bytes`; correct technique IDs for C2 and exfil.

### Exercise 6 — The lateral-movement correlation

Lateral movement is never one event. Using `win-security.log` (and `zeek-conn.log` to corroborate),
reconstruct the move from WS01 to FS01: which event on the **source** host shows the intent, which
event on the **destination** shows the logon (and its logon *type*), which event shows the attacker's
execution mechanism on the destination, and which Zeek line corroborates the network path.

**Success condition:** the 4648, the 4624 (with logon type stated), the 7045, and the matching
`conn.log` line all cited, mapped to the Lateral Movement tactic with the correct technique ID(s),
and a one-line explanation of why the 07:02 baseline 4624 is **not** part of this.

### Exercise 7 — Capstone: reconstruct the full intrusion

Run the helper to get everything in order:

```
python3 -I scripts/timeline.py telemetry/
```

Produce a single **attack narrative**: a chronological table of every stage of the intrusion across
all four telemetry files, each row giving the UTC time, host, ATT&CK tactic, technique ID, and the
one-line evidence. Then write a **3–5 sentence incident summary** an analyst could hand to an incident
responder, ending with your recommended containment action and which **single control** would most
likely have broken the chain earliest.

**Success condition:** a timeline covering recon → initial access → execution → persistence →
privilege escalation → credential access → discovery → lateral movement → C2 → exfiltration, with the
correct technique ID at each stage, and an incident summary that correctly identifies WS01 and web01
as the two footholds and `203.0.113.37` as the adversary infrastructure.

## Teardown / reset

There is nothing to tear down — the lab mutates no system state. To "reset", simply discard your
filled-in `triage-worksheet.md` (keep a clean copy first) and re-run the exercises from memory. The
timeline helper is read-only and writes nothing.
