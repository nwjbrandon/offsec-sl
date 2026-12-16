# Windows Persistence

Course: SOC-200, Module 06 · Level 200 (OSDA) · Builds on Module 02 (Windows Endpoint Introduction —
process/service/registry fundamentals, Sysmon, the Security log), Module 04 (Windows Client-Side Attacks —
the parent-child **process tree** and how to rebuild it from `ProcessGuid`/`ParentProcessGuid`) and
Module 05 (Windows Privilege Escalation — the attacker now runs code, often at High/SYSTEM integrity).
Modules 04–05 got the attacker **executing**; the moment the machine reboots or the user logs off, that
foothold is gone. **This module is about what the attacker does to survive that** — and, as a SOC analyst,
how you catch the durable artifact they have to leave behind.

This is a **defensive (OSDA) module.** You are not writing malware or implants. You **generate benign,
representative persistence telemetry** — a Run key that launches `calc.exe`, a scheduled task that opens
`notepad.exe`, a harmless user-mode service, a startup-folder shortcut, a WMI subscription that writes a
text marker — on **a Windows VM you own**, using the scripts in `lab/scripts/`. Or you work from the
**small synthetic sample logs in `lab/samples/`** (hand-generated for this course, no VM required). Then
you do the analyst's real job: **enumerate every autostart extensibility point, decide which entries are
new or anomalous, tie each one back to the process that created it, and write the detection that fires
when it is planted.** Everything you run is authorised and harmless; the only "payloads" are `calc.exe`,
`notepad.exe` and a line of text written to disk.

> Scope and honesty. Nothing here is a working implant. The persistence *shapes* are real; their
> *contents* are harmless. Two things are genuinely hard to reproduce on a clean modern box: (1) planting
> a service or a WMI **permanent** subscription requires **local administrator**, so you must run the
> build script from an elevated prompt on your *own* VM; and (2) some stores (notably the WMI repository
> and `HKLM` COM/service keys) are not touched at all on a normal desktop, so a single new entry there is
> already suspicious — the lab leans on that. Where a step needs admin or cannot fire on your box, the
> synthetic sample logs stand in and the text says so plainly.

## Learning objectives

By the end of this module you should be able to:

1. Define persistence as a **trigger bound to a payload**, name the five triggers Windows exposes
   (**boot**, **logon**, **scheduled time**, **event**, **on-demand/COM load**), and explain why every
   persistence technique must leave a **durable artifact in a known store** — which is exactly what makes
   it detectable.
2. Enumerate the principal **Autostart Extensibility Points (ASEPs)** and the store each lives in: Run/
   RunOnce keys, the Startup folder, scheduled tasks, Windows services, WMI event subscriptions, and the
   hijack family (Image File Execution Options debuggers, COM `InprocServer32`, DLL search-order,
   Winlogon/`AppInit_DLLs`).
3. Read each technique from raw telemetry: **Sysmon EID 12/13/14** (registry key/value create, set,
   rename), **EID 11** (startup-folder file create), **EID 19/20/21** (WMI filter, consumer, binding),
   **Security 4697 / System 7045** (service install), **Security 4698–4702** and
   **TaskScheduler/Operational 106** (scheduled-task lifecycle).
4. Separate a **new** or **anomalous** autostart entry from the large benign baseline using **Autoruns/
   autorunsc** (Sysinternals) and the "who wrote it, from where, signed by whom" test — and join a
   registry/WMI write back to its creating process through `ProcessGuid`.
5. Write SIEM-ready detection logic for each store (as Sysmon/EVTX field conditions and KQL/EQL-style
   pseudo-rules), triage a hit from alert to verdict, and state each rule's realistic false positives.
6. Map the module to **MITRE ATT&CK T1547** (Boot/Logon Autostart), **T1053** (Scheduled Task/Job),
   **T1543** (Create/Modify System Process — services) and **T1546** (Event-Triggered Execution — WMI,
   IFEO, COM), and write the mitigations: ASEP baselining, least privilege, signed-binary enforcement and
   WMI/registry auditing.

## Background

### Persistence is a trigger bound to a payload

A foothold (Modules 04–05) is volatile: close the shell, log off, or reboot, and the attacker's code
stops running. **Persistence** is the mechanism that re-launches that code automatically, without the
attacker being present. Every persistence technique, no matter how exotic, is the same two parts:

- a **trigger** — an event the operating system already fires: the machine boots, a user logs on, a clock
  reaches a time, a WMI event occurs, or a component is loaded on demand; and
- a **payload reference** — a command line, an executable path, a script, or a DLL the trigger points at.

The attacker's problem is that Windows will only honour a trigger it knows about, and it only knows about
triggers that are **written into a store it reads at the right moment**: a registry key it consults at
logon, a folder it scans at startup, the Task Scheduler database, the Service Control Manager database,
the WMI repository. **That write is the artifact.** The defender's whole game is: know the stores, know
their normal contents, and catch the write (or the new entry) that does not belong.

```
   TRIGGER (OS fires it)        STORE the entry lives in            ATT&CK
   ───────────────────────      ────────────────────────────────   ──────────────
   user logs on          ─────▶ HKCU/HKLM ...\CurrentVersion\Run    T1547.001
   user logs on          ─────▶ %AppData%\...\Startup\  (a .lnk)    T1547.001
   boot / service start  ─────▶ Service Control Manager DB          T1543.003
   clock reaches a time  ─────▶ Task Scheduler store (\Tasks)       T1053.005
   a WMI event occurs    ─────▶ WMI repository (root\subscription)  T1546.003
   a program is launched ─────▶ IFEO "Debugger" value               T1546.012
   a COM object loads    ─────▶ HKCU\...\CLSID\...\InprocServer32    T1546.015
```

Hold the middle column. Modules 04–05 taught you to read the **process tree**; persistence detection adds
a second idea: **the store-change tree** — watching the registry, filesystem, WMI repository and the
task/service databases for the write itself, and then pivoting to *which process made it*.

### Why "new" is the signal

A healthy Windows box has **hundreds** of legitimate autostart entries: vendor updaters, OneDrive,
audio drivers, telemetry tasks, dozens of services. You cannot alert on the *presence* of a Run key — that
is noise. Three questions turn the noise into signal:

1. **Is it new?** Compare against a known-good **baseline** (an Autoruns snapshot taken when the box was
   clean). Persistence is a *change*; baselining is how you see changes.
2. **Who wrote it, and from where?** A Run value written by `powershell.exe` whose grandparent was
   `winword.exe` (the Module 04 chain) is a very different story from one written by an MSI installer.
   Sysmon EID 13 carries the writing `Image`; join it up the process tree.
3. **Is the target sane?** Legitimate autostarts point at **signed binaries in `Program Files` or
   `System32`**. Persistence tends to point at user-writable paths (`%AppData%`, `%TEMP%`, `%Public%`,
   `\Users\...`), at interpreters (`powershell`, `wscript`, `mshta`, `rundll32`, `regsvr32`), or at
   encoded/odd command lines. "Unsigned binary in a user-writable path, launched at logon" is most of the
   job.

### The store → telemetry map

Each store is watched by a specific, boring set of events. Learn this table; the rest of the module is
applying it.

| Store | Technique | Primary telemetry | Backup telemetry |
|-------|-----------|-------------------|------------------|
| Run/RunOnce, Winlogon, IFEO, COM, AppInit | T1547.001 / T1546.012 / T1546.015 | **Sysmon 13** (RegistryValueSet), **12** (key create/delete), **14** (rename) | Autoruns baseline diff |
| Startup folder | T1547.001 | **Sysmon 11** (FileCreate in `\Startup\`) | Autoruns, dir listing diff |
| Scheduled task | T1053.005 | **Security 4698** (task created), **TaskScheduler/Operational 106** | 4699/4700/4701/4702 (lifecycle); Sysmon 1 `schtasks.exe`/`svchost -k netsvcs` child |
| Windows service | T1543.003 | **System 7045** (service installed), **Security 4697** | Sysmon 13 under `...\Services\`; Sysmon 1 odd `services.exe` child |
| WMI event subscription | T1546.003 | **Sysmon 19** (`WmiEventFilter`), **20** (`WmiEventConsumer`), **21** (`FilterToConsumerBinding`) | Security 5861 (WMI-Activity/Operational) |

> Prerequisite recap (Module 02): Sysmon registry events are **12/13/14**; you must *scope* the config to
> autorun paths or you drown. **4697** lands in the **Security** log only with *Audit Security System
> Extension* on; **7045** is always in the **System** log. **4698** needs *Audit Other Object Access
> Events* (or it is enabled by the Task Scheduler operational channel). WMI events **19/20/21** exist only
> in Sysmon ≥ v8 and must be enabled in the config. A store you are not logging is a store an attacker
> persists in for free.

## Technique walkthroughs

Each walkthrough shows the **benign generator** (what you run on your own VM to make the shape appear),
the **telemetry to read**, and the **anomaly** that separates the plant from the baseline. Generators only
ever reference `calc.exe`, `notepad.exe` or a text marker, and they are all in
`lab/scripts/New-BenignPersistence.ps1`.

### 1. Run / RunOnce keys and the logon ASEPs (T1547.001)

**What a real one does.** The attacker writes a value under a Run key so their payload launches every
time the user (HKCU) or any user (HKLM) logs on:

```
HKCU\Software\Microsoft\Windows\CurrentVersion\Run
HKLM\Software\Microsoft\Windows\CurrentVersion\Run
...\CurrentVersion\RunOnce           (runs once, then deletes itself)
...\Windows\CurrentVersion\Explorer\Run
HKLM\...\Winlogon  (Userinit / Shell appended with a second binary)
```

HKCU needs no admin and survives per-user; HKLM needs admin and fires for everyone. It works because the
logon process reads these keys by design.

**Benign generator.** The script writes `HKCU\...\Run\CalcUpdater = "C:\Windows\System32\calc.exe"`. Log
off and back on and Calculator launches. Nothing is downloaded; it is a pointer to a signed OS binary.

**Telemetry — Sysmon EID 13 (RegistryValueSet):**

```
EID=13  RegistryValueSet
  EventType=SetValue
  TargetObject=HKU\S-1-5-21-..-1114\Software\Microsoft\Windows\CurrentVersion\Run\CalcUpdater
  Details="C:\Windows\System32\calc.exe"
  Image=C:\Windows\System32\reg.exe          <-- WHO wrote it
```

**The anomaly.** Not the key — Run keys are everywhere. The signal is `Image` (the writer) + `Details`
(the target). A Run value whose `Details` points at `%AppData%\...\.ps1`, `wscript ...run.vbs`, or a
base64 `-enc` command, written by `powershell.exe`/`reg.exe` that descends from an Office app or a script
host, is persistence. Pivot `Image`'s `ProcessGuid` up the tree (Module 04) to the delivery chain.

### 2. Startup folder (T1547.001)

**What a real one does.** Dropping a `.lnk`, `.exe` or script into a Startup folder makes Explorer launch
it at logon — no registry write, no admin for the per-user folder:

```
%AppData%\Microsoft\Windows\Start Menu\Programs\Startup           (per-user)
C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp      (all users, needs admin)
```

**Benign generator.** The script creates `...\Startup\Notepad.lnk` whose target is `notepad.exe`.

**Telemetry — Sysmon EID 11 (FileCreate):**

```
EID=11  FileCreate
  TargetFilename=C:\Users\jsmith\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Notepad.lnk
  Image=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
```

**The anomaly.** *Any* file created in a Startup folder by an interpreter/LOLBin, or any non-`.lnk`
executable content there, deserves a look. A `.lnk` whose target (read it with `Get-StartApps`/
`Get-ChildItem` + the shortcut's `TargetPath`) is an interpreter or a user-writable path is the plant.

### 3. Scheduled tasks (T1053.005)

**What a real one does.** `schtasks /create`, the `ScheduledTasks` PowerShell module, or the Task
Scheduler COM API registers a task that runs a payload on a trigger (at logon, at a time, on idle, or on
an event). Tasks are a favourite because they can run as **SYSTEM**, survive reboot, and hide among
hundreds of legitimate Microsoft tasks.

**Benign generator.** The script registers `\BenignNotepadTask` that runs `notepad.exe` daily (and you can
run it on demand with `schtasks /run /tn BenignNotepadTask`).

**Telemetry.** Two independent sources — use both:

```
Security EID=4698  "A scheduled task was created"
  TaskName=\BenignNotepadTask
  SubjectUserName=jsmith
  (the task XML, including the Actions/Exec/Command, is in the event)

Microsoft-Windows-TaskScheduler/Operational  EID=106  "Task registered"
  TaskName=\BenignNotepadTask   UserContext=CORP\jsmith
```

Lifecycle siblings: **4699** deleted, **4700/4701** enabled/disabled, **4702** updated;
TaskScheduler/Operational **140** (updated) and **141** (deleted), **200/201** (action run/completed).

**The anomaly.** Read the task's **action** (the command it runs) out of the 4698 XML. A task that runs
`powershell -enc ...`, `cmd /c`, a binary in `%TEMP%`/`%AppData%`, or `regsvr32 /i:http...`; a task created
by a non-admin or by an interpreter process; a task registered in the root `\` folder with a
Microsoft-looking name ("GoogleUpdateTaskMachine" on a box with no Chrome) — all are signals. Correlate
4698 with the Sysmon EID 1 that created it (`schtasks.exe` or `svchost.exe -k netsvcs` as parent).

### 4. Windows services (T1543.003)

**What a real one does.** Creating a service (`sc create`, `New-Service`, or the SCM API) gives the
attacker a payload that SCM launches at boot as **SYSTEM**. Variants: a brand-new service, or hijacking an
existing one by rewriting its `ImagePath`/`ServiceDll` or `FailureCommand`.

**Benign generator.** The script creates a harmless stopped service `BenignSvc` with
`binPath= "C:\Windows\System32\cmd.exe /c exit"` (never started; removed in teardown). Needs admin.

**Telemetry:**

```
System EID=7045  "A new service was installed"
  ServiceName=BenignSvc
  ImagePath="C:\Windows\System32\cmd.exe /c exit"
  ServiceType=user mode service   StartType=demand start   ServiceAccount=LocalSystem

Security EID=4697  "A service was installed in the system"   (needs Audit Security System Extension)
  ServiceName=BenignSvc   ServiceFileName="C:\Windows\System32\cmd.exe /c exit"
```

Plus **Sysmon EID 13** under `HKLM\System\CurrentControlSet\Services\BenignSvc\ImagePath`.

**The anomaly.** An `ImagePath` that is `cmd /c`/`powershell -enc`/a user-writable path/an unsigned binary;
a service whose creating process is an interpreter rather than an installer; a *modified* `ImagePath` on an
existing service (Sysmon 13 SetValue on a `...\Services\*\ImagePath` — that is service hijack, T1543.003).
7045 + 4697 are among the highest-value persistence events because legitimate service installs are
relatively rare and almost always come from signed installers.

### 5. WMI permanent event subscriptions (T1546.003)

**What a real one does.** This is the stealthy one. A **permanent** WMI subscription has three objects in
the `root\subscription` namespace:

- an **`__EventFilter`** — the trigger (a WQL query, e.g. "fire 60s after boot", or "when a process named X
  starts");
- an **`EventConsumer`** — the payload (`CommandLineEventConsumer` runs a command; `ActiveScriptEventConsumer`
  runs VBScript/JScript); and
- a **`__FilterToConsumerBinding`** — the glue that ties filter to consumer.

It runs as **SYSTEM**, survives reboot, and leaves *nothing* in the registry Run keys or Task Scheduler —
which is why it is a classic APT technique and why dedicated telemetry matters.

**Benign generator.** The script registers a filter that fires ~60 seconds after boot, bound to a
`CommandLineEventConsumer` that runs `cmd /c echo benign > C:\Windows\Temp\wmi-marker.txt`. The only effect
is a text file. Needs admin; removed in teardown.

**Telemetry — Sysmon EID 19/20/21:**

```
EID=19  WmiEventFilter activity detected
  Operation=Created   Name="BenignBootFilter"
  Query="SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System'..."

EID=20  WmiEventConsumer activity detected
  Operation=Created   Name="BenignBootConsumer"   Type=Command Line
  Destination="cmd.exe /c echo benign > C:\Windows\Temp\wmi-marker.txt"

EID=21  WmiEventConsumerToFilter activity detected
  Operation=Created   Consumer="...BenignBootConsumer"   Filter="...BenignBootFilter"
```

**The anomaly.** Almost **any** EID 19/20/21 on a workstation is worth triage — permanent WMI subscriptions
are rare in normal operation (some management/monitoring software uses them, so baseline). A
`CommandLineEventConsumer`/`ActiveScriptEventConsumer` whose payload is an interpreter or a scriptblock is a
near-certain persistence hit. Back-stop with `Microsoft-Windows-WMI-Activity/Operational` EID **5861**.

### 6. The hijack family — IFEO, COM, DLL, Winlogon (T1546.012 / T1546.015)

**What they do.** These re-use a legitimate load path instead of adding a new entry:

- **Image File Execution Options (IFEO) "Debugger"** (T1546.012): a `Debugger` value under
  `HKLM\...\Image File Execution Options\<target.exe>` makes Windows launch *your* binary whenever
  `<target.exe>` is started. The classic "sticky keys" (`sethc.exe`) backdoor. Also `GlobalFlag`/
  `SilentProcessExit` variants.
- **COM hijack** (T1546.015): overriding a CLSID's `InprocServer32` (often in **HKCU**, which shadows
  HKLM) so a normally-loaded COM object resolves to the attacker's DLL.
- **DLL search-order / phantom DLL** (T1574.001/.002): dropping a DLL where a legitimate process will load
  it before the real one.
- **Winlogon `Userinit`/`Shell`** and **`AppInit_DLLs`** (T1547.004/T1546.010): appending a second binary/
  DLL to values the logon or every GUI process reads.

**Benign generator.** The script writes a *harmless, reversible* IFEO demo:
`HKLM\...\Image File Execution Options\winterdemo.exe\Debugger = "C:\Windows\System32\calc.exe"` — a fake
target that does not exist on the box, so nothing is actually hijacked; it only produces the registry
telemetry. (Removed in teardown.) It never touches `sethc.exe` or any real binary.

**Telemetry — Sysmon EID 12/13:**

```
EID=12  RegistryEvent  EventType=CreateKey
  TargetObject=HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\winterdemo.exe
EID=13  RegistryValueSet
  TargetObject=...\Image File Execution Options\winterdemo.exe\Debugger
  Details="C:\Windows\System32\calc.exe"   Image=C:\Windows\System32\reg.exe
```

**The anomaly.** A `Debugger` value under IFEO is *almost never* legitimate (a handful of dev tools use it)
— alert on it directly. A COM `InprocServer32` under **HKCU** pointing at a DLL in a user-writable path is
a COM hijack. Winlogon `Userinit`/`Shell` should equal exactly `userinit.exe,` / `explorer.exe`; anything
appended is persistence. These are prime candidates for **Autoruns**, which groups them all under tabs
(Logon, Image Hijacks, AppInit, KnownDLLs, Winlogon) and shows the signer.

## Tools reference

These are **reading/telemetry** tools — SOC tools, not attack tools.

| Tool | Role | Key flags / fields | One-line example |
|------|------|--------------------|------------------|
| **Autoruns / autorunsc** v14.11 (Sysinternals) | enumerate every ASEP, show signer + hash | `-a *` all categories, `-s` verify signatures, `-m` hide Microsoft, `-c` CSV, `-vt` VirusTotal | `autorunsc.exe -accepteula -a * -s -c -h > autoruns.csv` |
| **Sysmon** v15.15 | registry/WMI/file/process logging | EID **12/13/14** registry, **19/20/21** WMI, **11** file, **1** process | `Sysmon64.exe -accepteula -i .\sysmon\sysmon-persistence.xml` |
| **Get-WinEvent** | query EVTX channels | `-FilterHashtable @{LogName=...;Id=...}` | `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4698}` |
| **schtasks** / **Get-ScheduledTask** | read the task store | `/query /fo LIST /v`, `Export-ScheduledTask` | `schtasks /query /tn \BenignNotepadTask /xml` |
| **sc.exe** / **Get-CimInstance Win32_Service** | read the service DB | `qc <name>`, `PathName` property | `sc qc BenignSvc` |
| **Get-CimInstance -Namespace root\subscription** | read WMI subscriptions | classes `__EventFilter`, `__EventConsumer`, `__FilterToConsumerBinding` | `Get-CimInstance -Namespace root\subscription -Class __EventFilter` |
| **reg query** / **Get-ItemProperty** | read autorun keys | the Run/IFEO/COM paths above | `reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Run"` |
| Course scripts | build / hunt / teardown benign persistence | see `lab/scripts/` | `.\scripts\Hunt-Persistence.ps1` |

## Common pitfalls

- **Alerting on the key's existence.** Run keys, services and tasks number in the hundreds on a clean box.
  Alert on **new / anomalous**, not on **present** — which means you need a baseline.
- **No baseline, no detection.** Persistence is a *change*. Without a known-good Autoruns snapshot, "is
  this new?" is unanswerable and you will either drown in noise or miss the plant.
- **Watching only Run keys.** Scheduled tasks, services and especially **WMI subscriptions** leave nothing
  in Run keys. An estate that logs only EID 13 on `\Run` is blind to T1053/T1543/T1546.003.
- **Forgetting HKCU vs HKLM / WOW6432Node.** Per-user persistence (HKCU, `%AppData%` Startup) needs no
  admin and is easy to miss if you only inspect HKLM. 32-bit entries hide under `...\WOW6432Node\...`.
- **Reading the task/service name, not its action.** The name is attacker-controlled and often mimics
  Microsoft. Always extract the **command the task/service actually runs** (4698 XML, `ImagePath`) and
  judge *that*.
- **Not joining the write to its writer.** Sysmon 13/12 carry the `Image` that made the change. A Run value
  written by a signed MSI is routine; the same value written by `powershell.exe` descending from `winword`
  is an incident. Pivot `ProcessGuid` up the tree (Module 04).
- **Trusting the binary name / signature blindly.** Attackers name payloads `svchost.exe` and sign with
  stolen or self-signed certs. Check `OriginalFileName`, hash, **and** path; "signed" ≠ "Microsoft".
- **Logging-gap blind spots.** 4697 needs an audit subcategory on; 4698 needs the right policy/channel;
  WMI 19/20/21 must be enabled in Sysmon. Verify each source is live before you rely on it (Exercise 1).

## Detection and mitigation

### ASEP baselining with Autoruns (the backbone)

Persistence is a change, so the primary control is a **baseline diff**. Capture a known-good snapshot of
every autostart extensibility point with `autorunsc`, store it, and diff later snapshots against it:

```
# capture (signed, hashed, all categories, CSV for diffing)
autorunsc.exe -accepteula -a * -s -h -c -nobanner > baseline.csv
# later, on the suspect host
autorunsc.exe -accepteula -a * -s -h -c -nobanner > current.csv
# diff: any row in current.csv not in baseline.csv is a new ASEP -> triage it
```

Autoruns tabs map one-to-one to this module: **Logon** (Run/RunOnce/Startup/Winlogon), **Scheduled Tasks**,
**Services**, **Image Hijacks** (IFEO), **AppInit**, **KnownDLLs**, **Codecs/COM**. Use `-m` to hide
Microsoft-signed entries and shrink the haystack, but remember an attacker can sign or masquerade — treat
"Microsoft" as a hint, not proof.

### Store-change detections (field conditions — translate to your SIEM's KQL/EQL/Sigma)

```
R1  Autorun registry write  (T1547.001 / T1546.012 / T1546.015)
    Sysmon EID 13 (or 12/14) AND TargetObject matches
      \CurrentVersion\Run | \RunOnce | \Explorer\Run
      | \Winlogon\(Userinit|Shell) | \Image File Execution Options\.*\Debugger
      | \CLSID\.*\InprocServer32 | \Windows\CurrentVersion\Policies\Explorer\Run
    AND ( Details matches (\\AppData\\|\\Temp\\|\\Public\\|\.ps1|\.vbs|\.hjs|-enc|powershell|wscript|mshta|rundll32|regsvr32)
          OR Image in {powershell,cmd,wscript,cscript,mshta,reg,rundll32,regsvr32}.exe )
    FP: installers/updaters write Run keys. Scope by Image (signed installer -> allowlist) and Details path.

R2  Startup-folder drop  (T1547.001)
    Sysmon EID 11 AND TargetFilename contains \Start Menu\Programs\Startup\
    AND ( Image in {interpreters/LOLBins} OR extension not in {.lnk} OR .lnk target is an interpreter/user path )
    FP: legitimate installers add Startup shortcuts — judge by writer + target.

R3  Scheduled-task persistence  (T1053.005)
    Security 4698 (or TaskScheduler/Operational 106) AND task Action/Command matches
      (powershell|cmd /c|wscript|cscript|mshta|rundll32|regsvr32|\\Temp\\|\\AppData\\|-enc|http)
    OR task created by a non-admin / by an interpreter process (correlate Sysmon 1).
    FP: management & vendor tasks — baseline the task list; focus on new names + odd actions.

R4  Service install / hijack  (T1543.003)
    System 7045 OR Security 4697 OR (Sysmon 13 on ...\Services\*\ImagePath|ServiceDll)
    AND ImagePath/ServiceFileName matches (cmd /c|powershell|-enc|\\Temp\\|\\AppData\\|unsigned)
    FP: real service installs come from signed installers — allowlist by signer/hash; a *modified*
        ImagePath on an existing service is high-fidelity (hijack).

R5  WMI permanent subscription  (T1546.003) — HIGH fidelity
    Sysmon EID 19 OR 20 OR 21 (any Operation=Created)  [back-stop: WMI-Activity/Operational 5861]
    Escalate if EID 20 Type in {Command Line, Active Script} with an interpreter/scriptblock Destination.
    FP: a few monitoring/management products — baseline them once, then alert on everything else.

R6  Delivery -> persistence correlation
    Any R1-R5 write whose creating process (ProcessGuid up the tree) descends from a Module-04 chain
    (Office/script-host -> interpreter) or a Module-05 privesc (sudden High/SYSTEM integrity) => escalate.
```

Triage flow for any hit: **(a)** is it in the baseline? (Autoruns diff); **(b)** read the *action/target*,
not the name — what does it actually run?; **(c)** join the write to its writer via `ProcessGuid` and walk
the tree up to a user-initiated or privesc root (Modules 04–05); **(d)** check the target's path/signature/
hash and pivot to intel; **(e)** verdict + which control (least privilege, signed-binary policy, audit)
would have blocked or surfaced it.

### Sysmon configuration essentials

The store-change detections only exist if Sysmon is logging the right events, scoped so they are readable:

- **Registry (12/13/14):** `include` only autorun paths — `\CurrentVersion\Run`, `\RunOnce`, `\Services\`,
  `\Image File Execution Options\`, `\Winlogon`, `\CLSID\...\InprocServer32`, `AppInit_DLLs`. Logging *all*
  registry writes is unreadable.
- **WMI (19/20/21):** enable them explicitly (`<WmiEvent onmatch="exclude"/>` to log all — the volume is
  low because real subscriptions are rare).
- **FileCreate (11):** include the Startup folders.
- **Process (1):** keep full lineage so you can tie the writer back to delivery/privesc.

`lab/sysmon/sysmon-persistence.xml` is a small, commented teaching config that does exactly this.

### Native Windows auditing (when Sysmon is absent)

- **Scheduled tasks:** enable *Audit Other Object Access Events* (4698–4702) **and/or** the
  `Microsoft-Windows-TaskScheduler/Operational` channel (106/140/141/200/201).
- **Services:** 7045 (System) is on by default; add *Audit Security System Extension* for 4697 (Security).
- **Registry:** SACLs on the Run/Services/IFEO keys + *Audit Registry* produce 4657, but this is noisy —
  Sysmon 13 is the better tool.
- **WMI:** `Microsoft-Windows-WMI-Activity/Operational` 5861 records permanent consumer creation.

### Hardening and least privilege

- **Least privilege** removes most of the catalogue: service creation, HKLM writes, WMI permanent
  subscriptions and all-users Startup/tasks require **local admin**. Keeping users non-admin forces the
  attacker into the *per-user*, lower-stealth techniques (HKCU Run, `%AppData%` Startup) that your
  detections cover well.
- **Signed-binary / allow-listing** (WDAC, AppLocker) stops an unsigned payload from launching no matter
  which ASEP points at it.
- **Protect the hijack paths:** monitor/deny `Debugger` under IFEO, lock `AppInit_DLLs` (disabled by
  default on Secure Boot), keep Winlogon `Userinit`/`Shell` at their canonical values, and prefer absolute,
  quoted service/task paths to defeat search-order and unquoted-path abuse.
- **Baseline and diff** every ASEP on build (golden image) and on a schedule; a new autostart entry that is
  not in the baseline is the alert.

### MITRE ATT&CK mapping

- **T1547 Boot or Logon Autostart Execution** — .001 Registry Run Keys / Startup Folder, .004 Winlogon
  Helper DLL, .010 AppInit DLLs.
- **T1053 Scheduled Task/Job** — .005 Scheduled Task.
- **T1543 Create or Modify System Process** — .003 Windows Service.
- **T1546 Event Triggered Execution** — .003 WMI Event Subscription, .012 Image File Execution Options
  Injection, .015 Component Object Model Hijacking, .010 AppInit DLLs.
- Related: **T1574 Hijack Execution Flow** (DLL search-order/phantom), **T1112 Modify Registry**,
  **T1037 Boot or Logon Initialization Scripts**.

## Key takeaways

- Persistence = **trigger + payload**, and the trigger only fires if the attacker writes into a store
  Windows reads: registry autorun keys, the Startup folder, the task/service databases, the WMI
  repository. **That write is the artifact you hunt.**
- You cannot alert on an autostart entry *existing* — there are hundreds. You alert on **new / anomalous**,
  which requires an **Autoruns baseline** to diff against.
- Each store has boring, specific telemetry: **Sysmon 12/13/14** (registry), **11** (Startup folder),
  **19/20/21** (WMI), **Security 4698 / TaskScheduler 106** (tasks), **System 7045 / Security 4697**
  (services). A store you do not log is free persistence.
- Judge the **action/target**, not the name; and **join the write to its writer** (`ProcessGuid`) to tie
  persistence back to the Module-04 delivery chain or the Module-05 privesc that planted it.
- **WMI subscriptions and IFEO `Debugger`** are near-zero-false-positive on a workstation; **least
  privilege + signed-binary enforcement** cut most of the catalogue off at the source.

## Further reading

- MITRE ATT&CK: [T1547](https://attack.mitre.org/techniques/T1547/),
  [T1053](https://attack.mitre.org/techniques/T1053/),
  [T1543](https://attack.mitre.org/techniques/T1543/),
  [T1546](https://attack.mitre.org/techniques/T1546/),
  [T1546/003 (WMI)](https://attack.mitre.org/techniques/T1546/003/),
  [T1546/012 (IFEO)](https://attack.mitre.org/techniques/T1546/012/),
  [T1546/015 (COM)](https://attack.mitre.org/techniques/T1546/015/).
- Microsoft Sysinternals: *Autoruns* and *autorunsc* documentation; *Sysmon* documentation and schema
  (Event IDs 1, 11, 12, 13, 14, 19, 20, 21).
- Microsoft Learn: *4698(S): A scheduled task was created*; *7045 / 4697 service installation events*;
  *Windows Management Instrumentation (permanent event subscriptions)*;
  *Image File Execution Options and the GlobalFlag/Debugger values*.
- MITRE **LOLBAS** project (living-off-the-land binaries abused as payloads: `schtasks`, `sc`, `reg`,
  `regsvr32`, `rundll32`, `mshta`, `wmic`).
- SwiftOnSecurity / Olaf Hartong **sysmon-modular** — public, community Sysmon configuration references for
  registry and WMI event scoping.
