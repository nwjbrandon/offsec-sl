# Attack Methodology Introduction

Course: SOC-200, Module 01 · Level 200 · Certification: OSDA.

This is the foundational module of a **defensive** course. OffSec's one-line description frames it
from the attacker's chair — "understand attacker behaviours and anticipate their moves" — but the
reason a defender studies the attacker is singular: **you cannot detect what you cannot anticipate.**
Everything in SOC-200 rests on the idea that an intrusion is not a single event but a *sequence of
observable actions*, each of which leaves telemetry, and each of which maps to a named stage you can
reason about ahead of time. This module builds that mental model and the triage habits that turn raw
telemetry into a defensible judgement.

Nothing here teaches you to attack. Where an offensive technique appears it is described only in
enough detail to explain **what it leaves behind** and **where you would see it**. The lab gives you
small, synthetic sample logs — generated for this module, not captured from any real system — and asks
you to read them the way an analyst reads an alert queue: identify the stage, map it to MITRE ATT&CK,
and write a triage note.

## Learning objectives

By the end of this module you should be able to:

1. **Name and order the stages of the attacker lifecycle** (reconnaissance, initial access, execution,
   persistence, privilege escalation, credential access, discovery, lateral movement, collection,
   command-and-control, exfiltration) and state, for each, what a defender would expect to observe.
2. **Map an observed artifact to a MITRE ATT&CK tactic and technique ID**, and explain the difference
   between a *tactic* (the attacker's goal) and a *technique* (how they achieved it).
3. **Choose the right telemetry source** for a given stage — EDR, Windows Security log, Sysmon,
   Linux auth/syslog, or network logs — and state what each source can and cannot see.
4. **Apply the Pyramid of Pain** to judge whether a given indicator is cheap or expensive for the
   adversary to change, and therefore how durable a detection built on it will be.
5. **Run a structured alert-triage workflow** — observe, enrich, scope, decide — and write a concise,
   evidence-backed triage note that another analyst could act on.
6. **Reconstruct a multi-stage intrusion from scattered telemetry** into a single chronological
   attack narrative.

## Background

### The attacker lifecycle

An intrusion is a progression. The attacker rarely achieves their objective in one move; they take a
series of steps, and each step both *depends on* the previous one and *enables* the next. Defenders
describe this progression with a lifecycle model. Two are worth knowing:

- **Lockheed Martin Cyber Kill Chain** — seven high-level links: Reconnaissance, Weaponization,
  Delivery, Exploitation, Installation, Command & Control, Actions on Objectives. Useful as a coarse
  narrative; too coarse to drive detections on its own.
- **MITRE ATT&CK** — the working vocabulary of a modern SOC. It decomposes the lifecycle into
  **tactics** (the *why* — 14 adversary goals such as Initial Access, Execution, Persistence) and,
  under each tactic, **techniques** and **sub-techniques** (the *how* — e.g. `T1059.001`, PowerShell).
  Every technique has a stable ID, documented data sources, and real-world examples.

For SOC-200 we use a defender-friendly ordering of the lifecycle that lines up with ATT&CK tactics:

```
 RECON ─▶ INITIAL ─▶ EXECUTION ─▶ PERSISTENCE ─▶ PRIVILEGE ─▶ CREDENTIAL ─▶ DISCOVERY ─▶ LATERAL ─▶ COLLECTION ─▶ C2 ─▶ EXFIL
 (TA0043) ACCESS      (TA0002)     (TA0003)       ESCALATION   ACCESS       (TA0007)    MOVEMENT   (TA0009)    (TA0011)(TA0010)
          (TA0001)                                (TA0004)     (TA0006)                 (TA0008)
```

The order is not rigid — an attacker may re-enter credential access after lateral movement, or skip
privilege escalation if their foothold is already privileged — but the *dependencies* are real: you
cannot move laterally without credentials, you cannot exfiltrate what you have not collected. A
defender exploits these dependencies. If you detect the attacker at discovery, you know they have
**already** achieved execution and probably persistence; you scope backwards as well as forwards.

### Tactic vs. technique vs. procedure

This distinction is the single most important idea in the module.

- A **tactic** is the adversary's objective in a stage: "I want to run my code" (Execution, `TA0002`).
- A **technique** is a general method: "I will run it through a command interpreter"
  (`T1059`), or more specifically PowerShell (`T1059.001`).
- A **procedure** is the exact implementation this particular adversary used: a base64-encoded
  `-EncodedCommand` launched by `winword.exe`.

Detections sit at different levels. A detection written against a *procedure* ("alert on this exact
base64 string") is precise but brittle — the attacker changes one byte and it is gone. A detection
written against a *technique* ("alert when `winword.exe` is the parent of `powershell.exe`") survives
the attacker changing their payload. Knowing which level you are detecting at tells you how long your
detection will last — which is exactly what the Pyramid of Pain formalises.

### The Pyramid of Pain

David Bianco's Pyramid of Pain ranks indicator types by how much it hurts the adversary to change
them once you are detecting on them. The higher you detect, the more durable your detection.

```
                     ▲  TTPs                 ← hardest to change (behaviour itself)
                    ╱ ╲ Tools
                   ╱   ╲ Network/Host Artifacts
                  ╱     ╲ Domain Names
                 ╱       ╲ IP Addresses
                ╱         ╲ Hash Values        ← trivial to change (recompile = new hash)
               ───────────
```

- **Hash values / IPs / domains** — bottom of the pyramid. Cheap intelligence, cheap to evade. An
  attacker rotates a C2 IP in seconds. Still worth blocking (it is free to you) but never rely on it.
- **Host & network artifacts** — a registry key name, a User-Agent string, a named pipe. More painful
  to change because they are baked into tooling.
- **Tools** — forcing the adversary to abandon a tool (Mimikatz, Cobalt Strike) costs them real
  effort and retraining.
- **TTPs** — the top. If you detect the *behaviour* (e.g. any process opening a handle to `lsass.exe`
  with suspicious access rights), the attacker must change *how they operate*, not just *what they
  use*. This is where a mature SOC spends its detection-engineering budget.

A practical consequence: when you triage an alert, ask *where on the pyramid is this detection?* A hit
on a threat-intel IP is a lead, not a verdict. A hit on a behavioural rule is a much stronger signal.

### Telemetry sources: what can see what

You detect only what something records. Knowing each source's field of view is half the job.

| Source | What it sees | Key record types | Blind spots |
|--------|--------------|------------------|-------------|
| **EDR** (endpoint detection & response) | Process trees, file/registry/network activity, in-memory behaviour, its own detections | Vendor-specific; often normalised to ATT&CK | Unmanaged hosts; can be tampered with if attacker is SYSTEM |
| **Windows Security event log** | Authentication, privilege use, account & group changes, process creation (if audited), service installs | 4624/4625 logon, 4688 process, 4648 explicit creds, 4672 priv, 4720 user create, 4769 Kerberos TGS, 7045 service | Off by default for many events; local-only unless forwarded |
| **Sysmon** (System Monitor) | Rich, configurable process/network/file/registry/image-load/WMI telemetry | EID 1 process, 3 network, 7 image load, 10 process access, 11 file create, 12/13 registry, 22 DNS | Must be installed & configured; config quality is everything |
| **Linux auth/syslog, auditd** | Logins, sudo, SSH, cron, package installs, syscalls (auditd) | `auth.log`/`secure`, `audit.log` | Verbosity depends on config; logs are local & mutable |
| **Network** (Zeek, firewall, proxy, NetFlow) | Connections, DNS, HTTP/TLS metadata, bytes transferred, beacon cadence | Zeek `conn.log`/`dns.log`/`http.log`; proxy logs | Encrypted payloads (metadata only); needs a sensor in path |

A single source is never enough. Lateral movement is a logon on the *destination* (Security 4624
type 3) that corresponds to a network connection (Zeek `conn.log`) initiated by a process on the
*source* (Sysmon EID 1 + 3). Correlating across sources is the analyst's core skill.

### The alert-triage workflow

When an alert lands, work it in a fixed order so nothing is skipped and your reasoning is auditable:

```
 OBSERVE ─▶ ENRICH ─▶ SCOPE ─▶ DECIDE ─▶ DOCUMENT
```

1. **Observe** — read the raw event. What fired? On which host, which user, which process? What is the
   exact timestamp (use UTC)? Do not interpret yet; record facts.
2. **Enrich** — add context the alert lacks. Is this host a server or a user workstation? Is the
   parent-child process relationship normal? Is the destination IP known? Where on the Pyramid of Pain
   does the triggering indicator sit?
3. **Scope** — look before and after. What happened on this host in the minutes around the event? Did
   the same user or host appear in other sources? What ATT&CK stage is this, and therefore what should
   have come *before* it and might come *next*?
4. **Decide** — classify: **true positive** (real malicious activity), **false positive** (benign
   activity that matched the rule), or **benign true positive** (the behaviour happened but is
   authorised — e.g. an admin's legitimate PsExec). Set a severity and decide escalate vs. close.
5. **Document** — write the triage note: what you saw, what it maps to in ATT&CK, your verdict, your
   evidence, and your recommended next action. Another analyst must be able to act on it without
   re-doing your work.

A good triage note is short and falsifiable. "Looks suspicious" is not a note. "WS01: `winword.exe`
(PID 4120) spawned `powershell.exe -enc …` at 2025-11-03T09:14:07Z, then a TLS connection to
203.0.113.37:443 — consistent with ATT&CK T1566/T1059.001 initial access + execution; escalating as
TP, sev High; recommend host isolation" is a note.

## Technique walkthroughs

Each stage below is written from the defender's side: *what the attacker is trying to do, and the
telemetry fingerprint you look for.* The sample logs in the lab contain instances of each.

### Reconnaissance (TA0043)

The attacker gathers information before touching the target: scanning ports, harvesting emails,
querying DNS. Much of this happens *off* your endpoints and is invisible to host telemetry. What you
*can* see: horizontal port scans in firewall/Zeek `conn.log` (one source IP, many destination ports,
many short-lived or rejected connections), and spikes in DNS queries. Inside the network, **internal**
discovery after a foothold is more detectable — covered under Discovery below.

Telemetry: Zeek `conn.log` (`conn_state` of `REJ`/`S0`, fan-out of ports), firewall denies.
Indicators sit low on the pyramid (IPs), so treat scan hits as leads.

### Initial Access (TA0001)

The first foothold. The most common procedures a SOC sees:

- **Phishing** (`T1566`): a user opens an attachment or link. Fingerprint: an Office application
  (`winword.exe`, `excel.exe`, `outlook.exe`) becomes the *parent* of a script or shell
  (`powershell.exe`, `cmd.exe`, `wscript.exe`, `mshta.exe`). Office apps have no legitimate reason to
  spawn interpreters — this parent-child relationship is a durable, high-pyramid detection.
- **Valid accounts** (`T1078`): the attacker simply logs in with stolen credentials. Fingerprint: a
  successful logon (4624) from an unusual source, time, or geolocation; a burst of 4625 failures
  (brute force, `T1110`) followed by a 4624 success.

Telemetry: Sysmon EID 1 (parent/child), Security 4624/4625, Linux `auth.log`.

### Execution (TA0002)

Running attacker-controlled code. On Windows the headline is **command & scripting interpreters**
(`T1059`): PowerShell (`T1059.001`, watch for `-EncodedCommand`, `-nop`, `-w hidden`,
`DownloadString`, `IEX`), cmd (`T1059.003`), WScript/CScript (`T1059.005`). Fingerprint: suspicious
command lines (visible only if command-line auditing or Sysmon is on), script-interpreter processes
with network connections, parent processes that should never launch a shell.

Telemetry: Sysmon EID 1 (`CommandLine`, `ParentImage`), Security 4688 (requires command-line
auditing enabled), EDR.

### Persistence (TA0003)

Surviving a reboot or logoff. Classic procedures:

- **Run keys / startup folder** (`T1547.001`): a value written under
  `HKCU\…\CurrentVersion\Run`. Fingerprint: Sysmon EID 13 (registry value set) targeting a Run key,
  with an `Image` that is a script host or an odd path (`%APPDATA%`, `%TEMP%`).
- **Scheduled tasks** (`T1053.005`): Security 4698 (task created) or Sysmon EID 1 showing
  `schtasks.exe /create`.
- **Services** (`T1543.003`): Security 7045 (new service installed), often with a binary path pointing
  somewhere unusual.

Telemetry: Sysmon EID 12/13 (registry), Security 4698/4699/4700, 7045.

### Privilege Escalation (TA0004)

Going from user to admin/SYSTEM. Procedures range from exploiting vulnerabilities to **abusing elevation
control** (`T1548`), e.g. UAC bypasses that use auto-elevating binaries like `fodhelper.exe` or
`eventvwr.exe` to launch a child with no prompt. Fingerprint: an auto-elevating Windows binary spawning
a shell, or a process whose integrity level jumps; Security 4672 (special privileges assigned at logon)
on an account that should not have them.

Telemetry: Sysmon EID 1 (unusual parent → high-integrity child), Security 4688/4672.

### Credential Access (TA0006)

Stealing secrets to enable lateral movement. The canonical procedure is **LSASS memory dumping**
(`T1003.001`). Fingerprint: a process opening a handle to `lsass.exe` — Sysmon EID 10, with a
`GrantedAccess` mask such as `0x1010`/`0x1410` (read+query). Also watch for Security 4769 bursts
(Kerberoasting, `T1558.003`) and access to the SAM/NTDS files.

Telemetry: Sysmon EID 10 (process access to `lsass.exe`), Security 4769, EDR credential-theft rules.

### Discovery (TA0007)

Mapping the environment from inside. Fingerprint: short bursts of built-in recon commands —
`whoami`, `net user`/`net group /domain` (`T1087`), `nltest /domain_trusts`, `ipconfig`,
`net view`/`arp` (`T1018`), `systeminfo`. Individually benign; **in a tight cluster, launched by a
non-interactive parent**, they are a strong signal.

Telemetry: Sysmon EID 1, Security 4688.

### Lateral Movement (TA0008)

Expanding to new hosts. Common procedures: **SMB/admin shares + remote service exec** (`T1021.002`,
PsExec-style), **remote WMI/WinRM**, **pass-the-hash** (`T1550.002`). Fingerprint on the *destination*:
Security 4624 **logon type 3** (network) or type 10 (RDP), often preceded by 4648 (logon with explicit
credentials) on the *source*, and a 7045 service install on the destination (PsExec drops a service).
Correlate with a Zeek `conn.log` entry over port 445/5985.

Telemetry: Security 4624 (type 3/10), 4648, 7045; Sysmon EID 1/3; Zeek `conn.log`.

### Collection, C2 and Exfiltration (TA0009 / TA0011 / TA0010)

- **Command & Control** (`T1071`): the implant phones home. Fingerprint in network logs: *beaconing* —
  connections to the same destination at a regular cadence (e.g. every 60 s ± jitter), small and
  uniform in size. Zeek `conn.log` plus a cadence analysis reveals it even over TLS.
- **Collection** (`TA0009`): staging data — archives appearing in `%TEMP%`, large reads of file shares.
- **Exfiltration** (`T1041`, over the C2 channel): a departure from the beacon pattern — one much
  larger outbound transfer (high `orig_bytes` in `conn.log`).

Telemetry: Zeek `conn.log`/`dns.log`/`http.log`, proxy logs, Sysmon EID 3/22.

## Tools reference

These are the **analysis** tools and schemas this module relies on. The lab uses static synthetic
samples, so you do not install anything except, optionally, Python for the timeline helper.

| Tool / schema | Role | Pinned version | One-line example |
|---------------|------|----------------|------------------|
| **MITRE ATT&CK Enterprise** | Tactic/technique vocabulary | **v16** (Oct 2024) | Look up `T1059.001` → Execution / PowerShell |
| **Sysmon** | Endpoint telemetry format reference | **v15.15** | EID 10 = `ProcessAccess` to `lsass.exe` |
| **Windows Security auditing** | Auth/privilege/process events | Windows 11 24H2 schema | 4624 = successful logon; `LogonType` 3 = network |
| **Zeek** | Network connection log format | **6.0 LTS** | `conn.log` fields: `ts id.orig_h id.resp_h id.resp_p proto conn_state orig_bytes` |
| **Python** (timeline helper) | Merge/sort the sample logs | **3.12** | `python3 -I scripts/timeline.py telemetry/` |

> The sample logs in `lab/telemetry/` are hand-written to resemble these formats closely enough to
> practise on; they are **not** byte-for-byte exports and real tools include more fields. The point is
> to read the fields that matter, not to parse a production schema.

## Common pitfalls

- **Confusing tactic with technique.** "It's Execution" is a tactic; triage needs the technique
  (`T1059.001`) so the next analyst knows what to hunt for. Always give both.
- **Stopping at the first alert.** One event is a point; an intrusion is a line. If you see Discovery,
  the attacker already has Execution and probably Persistence — scope backwards.
- **Trusting low-pyramid indicators.** A threat-intel IP hit is a lead, not a conviction. Re-used cloud
  IPs cause false positives; attackers rotate IPs to evade. Confirm with behaviour.
- **Ignoring absence of telemetry.** If command-line auditing is off, 4688 shows the process but not
  its arguments — and "no evidence" is not "evidence of no". Record visibility gaps in the note.
- **Interpreting before observing.** Writing "malware" in the note before you have read the raw fields
  leads to confirmation bias. Facts first, verdict last.
- **Local time vs. UTC.** Correlating sources across time zones silently misaligns events. Normalise
  everything to UTC in your notes.

## Detection and mitigation

Because this is a defensive course, "detection and mitigation" is the whole point rather than an
appendix. Two layers:

**Build the visibility first.** A detection is impossible without the telemetry under it. The baseline
a SOC needs before any of the above is detectable:

- **Enable Windows command-line process auditing** (4688 with command line) and **logon auditing**
  (4624/4625/4648/4672) via Group Policy; forward to a central collector (WEF) — local logs die with
  the host.
- **Deploy Sysmon** with a vetted, curated configuration (a community baseline, tuned to your estate)
  so EID 1/3/10/11/13 are captured — an empty Sysmon config sees almost nothing.
- **Deploy a network sensor** (Zeek or equivalent) at egress so beaconing and exfiltration are visible
  even when payloads are encrypted.
- On Linux, raise `auth.log`/`secure` verbosity and add **auditd** rules for execve, sudo and sensitive
  file access; forward off-host.

**Detect at the top of the pyramid.** Prefer behavioural detections that cost the adversary to evade:

| Stage | Durable (high-pyramid) detection | Mitigation |
|-------|----------------------------------|------------|
| Initial access | Office app parent of script interpreter | Attachment sandboxing, macro blocking, user training |
| Execution | Encoded/obfuscated PowerShell, script host + network | PowerShell Constrained Language Mode, ASR rules, AMSI |
| Persistence | New Run-key value / service / task from odd path | Restrict write to autostart locations; alert on 7045/4698 |
| Priv-esc | Auto-elevating binary spawning a shell | UAC to highest; patch; least privilege |
| Credential access | Handle to `lsass.exe` with read access | Credential Guard, LSASS as PPL (`RunAsPPL`), ASR |
| Lateral movement | 4624 type 3 + 4648 + 7045 clustered | Network segmentation, deny lateral SMB/WinRM, LAPS |
| C2 / exfil | Regular beacon cadence; outbound volume anomaly | Egress filtering, DNS monitoring, proxy inspection |

The two layers reinforce each other: visibility without good detections drowns you in noise;
detections without visibility fire on nothing. OSDA grades your ability to do both — see the event,
and explain what it means.

## Key takeaways

- An intrusion is an **ordered sequence of observable stages**, not a single event. Each stage both
  depends on and enables its neighbours, and a defender uses those dependencies to scope.
- **MITRE ATT&CK** is the shared language: a *tactic* is the goal, a *technique* (with its ID) is the
  method. Always triage to the technique.
- The **Pyramid of Pain** tells you how durable a detection is. Detect behaviour (TTPs), not just
  hashes and IPs.
- **No single telemetry source sees everything.** Correlating EDR, Windows events, Sysmon, Linux logs
  and network data is the core analytic skill.
- Work alerts through a fixed loop — **observe, enrich, scope, decide, document** — and write triage
  notes that are short, evidence-backed and actionable.

## Further reading

- MITRE ATT&CK Enterprise Matrix (v16) — <https://attack.mitre.org/>
- MITRE ATT&CK, *Tactics* and the *Data Sources* model — <https://attack.mitre.org/datasources/>
- Lockheed Martin, *Cyber Kill Chain* — <https://www.lockheedmartin.com/en-us/capabilities/cyber/cyber-kill-chain.html>
- David Bianco, *The Pyramid of Pain* — <https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html>
- Microsoft, *Windows Security auditing / Events to monitor* — <https://learn.microsoft.com/windows/security/threat-protection/auditing/>
- Microsoft Sysinternals, *Sysmon* — <https://learn.microsoft.com/sysinternals/downloads/sysmon>
- The Zeek Project, *conn.log and Base Logs* — <https://docs.zeek.org/en/master/logs/>
- MITRE, *Getting Started with ATT&CK* (free e-book) — <https://www.mitre.org/>
