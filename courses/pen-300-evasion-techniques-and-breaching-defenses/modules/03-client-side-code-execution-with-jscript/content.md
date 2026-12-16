# Client-Side Code Execution with JScript

Course: PEN-300 (Evasion Techniques and Breaching Defenses) · Module 03 · Level 300 (OSEP)
Previous: Client-Side Code Execution with Office · Next: Process Injection and Migration

Module 02 used a Microsoft Office document as the carrier for initial access. The user had to open the
document, dismiss Protected View, and click **Enable Content** — and modern Office now blocks
macro-enabled files that carry the Mark of the Web outright. That pressure is exactly why adversaries
reach for a second native carrier that Windows has shipped since 1998 and that most endpoints never
turn off: the **Windows Script Host (WSH)** and its JScript/VBScript engines, plus the closely related
**HTML Application (`.hta`)** host. A `.js`, `.wsf`, or `.hta` file double-clicked by a user runs code
as that user, through a Microsoft-signed interpreter, with none of Office's macro warnings in the way.

The official description frames this as "exploiting JScript for code execution." The word *JScript*
matters: this is **not** browser JavaScript. It is Microsoft's standalone ECMAScript dialect, executed
outside any browser by `wscript.exe`/`cscript.exe`, with **no DOM, no same-origin policy, and no
sandbox**. Through COM it can start processes, touch the filesystem, read the registry, and reach the
network. The same engine, hosted inside `mshta.exe`, powers `.hta` files, which Windows treats as
*trusted local applications* rather than web pages. Understanding that "a script engine with full local
rights is built into the OS and wired to a double-click" is the whole of why this vector persists.

This is a 300-level module written with a **detection-first, defender's posture**. We explain the
mechanism deeply enough that you can *recognise and stop it*: how WSH loads and executes a script, why
attackers favour it over Office, and the high-level anatomy of a script-based dropper — described
conceptually, **not** as copy-paste working malware. The bulk of the module, and the entire lab, is
**defence**: AMSI, script and process logging, Attack Surface Reduction (ASR) rules, Constrained
Language Mode and WDAC/AppLocker, disabling WSH, and the SIEM detection logic that ties it together.

> **Scope and ethics — read this first.** Everything below is for authorised self-study and OSEP exam
> preparation on a Windows VM *you own*, offline, with no second host and no real command-and-control.
> Every script shown is deliberately **benign and inert**: it pops `calc.exe`, writes a marker file you
> author, or carries Microsoft's official *AMSI test string*, which exists so scanners can be verified
> safely. This module intentionally does **not** provide weaponised droppers, obfuscation recipes,
> AV-evasion payloads, or any staging that reaches a system you do not own. The offensive mechanics are
> described at the level a defender needs to build detections, and the module ends on **detection and
> mitigation**, which here is the heart of the material, not an appendix.

## Learning objectives

By the end of this module you should be able to:

1. **Explain how the Windows Script Host executes a script** — the roles of `wscript.exe`, `cscript.exe`,
   and `mshta.exe`; how file associations route a double-click; and how the JScript/VBScript COM engines
   (`jscript.dll`, `vbscript.dll`) reach the OS with no browser sandbox.
2. **State why attackers favour `.js`/`.wsf`/`.hta`** over Office macros — signed living-off-the-land
   binaries, default associations, flexible COM, and weaker default user friction — and map each to its
   MITRE ATT&CK technique (T1059.007, T1059.005, T1218.005, T1218.010).
3. **Describe the conceptual anatomy of a script-based dropper** (entry, environment check, stage
   retrieval, execution) well enough to recognise each stage in telemetry, **without** building one.
4. **Stand up endpoint telemetry** on your own VM with Sysmon and the built-in event logs, and read the
   events that a running script produces (process create, network connect, image load).
5. **Author and validate detections** — a Sysmon configuration, an event-log (XPath / `Get-WinEvent`)
   query, and a Sigma-style rule — that *fire* on a benign demonstrator, and confirm AMSI catches a
   known test string inside a script.
6. **Apply and verify the layered mitigations** — AMSI, ASR rules, WDAC/AppLocker script rules,
   Constrained Language Mode, and disabling WSH — and explain which stage of the dropper each one breaks.

## Background

### What the Windows Script Host actually is

The Windows Script Host is an OS component that runs scripts outside any browser. It has two front-end
executables and a set of pluggable language engines behind a COM interface:

```
  Double-click foo.js                         cscript foo.js   (console, stdout)
        |                                             |
   file association (.js -> WScript)                  |
        v                                             v
   +------------------+   or    +------------------+        +----------------------+
   |   wscript.exe    |         |   cscript.exe    |        |     mshta.exe        |
   |  (windowed WSH)  |         |  (console WSH)   |        |  (HTML Application)  |
   +------------------+         +------------------+        +----------------------+
            \                        /                                |
             \                      /                                 | hosts mshtml + script engine
              v                    v                                  v
        +-------------------------------+                   +----------------------+
        | Script engine (COM)           |                   | .hta: HTML + <script>|
        |  JScript  -> jscript.dll      |                   |  JScript / VBScript  |
        |  VBScript -> vbscript.dll     |                   +----------------------+
        +---------------+---------------+
                        |  full COM object model, NO sandbox
                        v
        WScript.Shell / Scripting.FileSystemObject / ActiveXObject / GetObject / MSXML2.XMLHTTP ...
                        |
                        v
              Processes, files, registry, network — all as the current user
```

Four facts drive everything in this module:

- **`.js` here is JScript, not web JavaScript.** When WSH runs a `.js` file there is no page, no DOM, no
  origin, and no sandbox. The script is simply code with the user's rights. This is the single most
  misunderstood point for people coming from web security.
- **The host binaries are Microsoft-signed and ubiquitous.** `wscript.exe`, `cscript.exe`, and
  `mshta.exe` are "living-off-the-land binaries" (LOLBins): already present, already trusted by naive
  allow-lists, and expected to run scripts, so their mere execution is not inherently anomalous.
- **COM is the escape hatch.** `WScript.Shell` runs programs; `Scripting.FileSystemObject` reads and
  writes files; `MSXML2.XMLHTTP`/`WinHttp` pull content from the network; `ActiveXObject`/`GetObject`
  instantiate arbitrary registered COM classes. None of this requires a CVE — it is the host working as
  designed.
- **`.hta` is treated as a trusted local app.** `mshta.exe` renders an HTML Application with the full
  Internet Explorer engine but *outside* the browser security zone, so script in an `.hta` runs with
  local user privileges. That is why `mshta` is a perennial favourite (ATT&CK **T1218.005**).

### The carriers: `.js`, `.vbs`, `.wsf`, `.hta`

| Carrier | Host | What it is | Why it matters to a defender |
|---------|------|------------|------------------------------|
| `.js` | `wscript`/`cscript` | A JScript program | Default double-click runs it; no macro prompt |
| `.vbs` | `wscript`/`cscript` | A VBScript program | Same host, different engine; same risk |
| `.wsf` | `wscript`/`cscript` | A **Windows Script File** — an XML wrapper that can hold multiple `<job>`s, mix JScript+VBScript, and `<script src="...">`-include remote code | Can reference external/remote script and mix languages; one indicator is a remote `src` |
| `.hta` | `mshta` | An HTML Application: HTML + `<script>` run as a trusted app | Runs outside the browser sandbox; `mshta http://...` can fetch and run remotely hosted markup |
| `.sct` (scriptlet) | `regsvr32`/`scrobj.dll` | A COM scriptlet registered via `regsvr32` | The "Squiblydoo" pattern, ATT&CK **T1218.010** |

You need to recognise all five because their *command lines and loaded modules* are what your detections
will key on, even when the script body is obfuscated.

### Why attackers favour WSH over an Office macro

- **Less user friction.** A `.js`/`.hta` runs on double-click (often after one "Open With" / SmartScreen
  prompt), with no "Enable Content" banner and no Protected View. Delivered inside a container (ISO, IMG,
  ZIP, or a disk-image whose contents historically did not inherit the Mark of the Web), the friction
  drops further.
- **Signed, expected interpreters.** Execution flows through `wscript.exe`/`mshta.exe`, which are
  Microsoft-signed and routinely present, so simplistic application-control and "is this binary trusted?"
  checks pass.
- **Rich capability with no exploit.** Full COM means process launch, file I/O, and network fetch are one
  object-creation away. No memory-corruption primitive is needed.
- **A pivot into .NET and PowerShell.** Public techniques (for example *DotNetToJScript*, and script
  bodies that shell out to `powershell.exe`) let a small script bootstrap far more capable runtimes. You
  do not need to build these to defend against them — you need to know that a script host spawning
  `powershell.exe` or loading the CLR is a high-value signal.

### Where the defences sit in the chain

```
 User gets foo.js / foo.hta
      |
      |-- Mark of the Web present?  --yes-->  SmartScreen / "Open With" friction; ASR can block script
      |                                        launched from downloaded content
      v
 Double-click -> file association -> wscript.exe / mshta.exe starts
      |
      v
 Script engine is about to run the body
      |-- AMSI scans the (deobfuscated) script content as it executes  --flagged--> Defender blocks + logs
      v
 Script runs as the user:
      |-- WScript.Shell.Run "powershell ..."   --> Sysmon EID 1: wscript.exe -> powershell.exe   (loud)
      |-- MSXML2.XMLHTTP GET http://...         --> Sysmon EID 3: network connect from wscript.exe
      |-- FileSystemObject write of an EXE/DLL  --> Sysmon EID 11: file create by a script host
      |
      |-- WDAC/AppLocker script rules?          --> unapproved script refused to run at all
      |-- WSH disabled (registry Enabled=0)?    --> host refuses to run any script
      |-- ASR "block JS/VBS launching downloaded executable content"? --> stage blocked + audited
```

Everything in the Technique walkthroughs maps onto this chain; everything in **Detection and mitigation**
is about making each arrow *visible* or *impossible*.

## Technique walkthroughs

> Every snippet here is benign by design and is meant to be run only on your own VM, to *see a mechanism
> fire so you can detect it*. Nothing here is a usable attack tool. The point is the telemetry and the
> control, not the payload.

### 1. How a `.js` file reaches the OS (the primitive)

The minimal, inert demonstration that proves the primitive — a JScript file that simply writes a marker
file you author and exits. This is the WSH analogue of the "message box" macro from module 02:

```javascript
// marker.js  — BENIGN lab demonstrator. Writes a timestamped marker file and exits.
var fso = new ActiveXObject("Scripting.FileSystemObject");
var tmp = new ActiveXObject("WScript.Shell").ExpandEnvironmentStrings("%TEMP%");
var f = fso.CreateTextFile(tmp + "\\wsh_lab_marker.txt", true);
f.WriteLine("WSH JScript ran as this user at " + new Date());
f.Close();
```

Run it with `wscript marker.js` (windowed) or `cscript //nologo marker.js` (console). The entire
primitive is: *a plain text file, run by a signed interpreter on double-click, with COM access to the
filesystem as the user.* Everything an adversary adds — launching a process, fetching a stage, hiding —
is layered on top of this one fact, and the lab's detections target the **host execution** and the
**child relationships**, not this harmless body.

### 2. How a script spawns a process (the loud signal)

The single most detectable thing a malicious script does is start another program. The benign version:

```javascript
// calc_demo.js — BENIGN. Launches the calculator so you can watch the process tree.
new ActiveXObject("WScript.Shell").Run("calc.exe", 1, false);
```

When this runs you get a process tree of `wscript.exe -> calc.exe`. Real loaders substitute
`powershell.exe`, `cmd.exe`, `mshta.exe`, `rundll32.exe`, or `regsvr32.exe` for `calc.exe`, but the
*relationship* — a script host as the **parent** of a shell/LOLBin — is identical and is what the
detection in the lab keys on. Obfuscation can hide the string `powershell`; it cannot hide that
`wscript.exe` created a child process, because that fact is recorded by the kernel, not the script.

### 3. `.hta` and `mshta.exe`

An HTML Application is HTML with a `<script>` block, run by `mshta.exe` as a trusted local app. Benign
demonstrator:

```html
<!-- marker.hta — BENIGN. Shows a dialog and closes. Run: mshta marker.hta -->
<html><head><HTA:APPLICATION ID="lab" SCANNING="no"></head>
<body><script language="JScript">
  new ActiveXObject("WScript.Shell").Popup("HTA ran via mshta as the user", 3, "lab", 64);
  window.close();
</script></body></html>
```

Two indicators make `mshta` worth a dedicated detection: (a) `mshta.exe` running with a **URL** argument
(`mshta http://...` fetches and executes remote markup — a classic remote-stage pattern), and (b)
`mshta.exe` as the **parent** of a shell. You will detect both forms in the lab without ever pointing
`mshta` at a remote host.

### 4. `.wsf` and remote includes (conceptual)

A Windows Script File is an XML wrapper. Its defensive relevance is that a `<script>` element can carry a
`src` attribute that pulls code from elsewhere, and a single `.wsf` can contain multiple `<job>`s and mix
JScript with VBScript. The indicators are therefore structural: a `.wsf` referencing an external `src`,
or a `.wsf`/`.job` on disk at all in a user's download path. You do not need to author a remote-include
file to detect the pattern — you need to know the structure exists and that the fetch would appear as a
network event from `wscript.exe`.

### 5. Anatomy of a script-based dropper (conceptual only)

Real-world script droppers follow a recognisable four-stage shape. Knowing the stages lets you place a
detection on each; **none of this section is something you build**:

1. **Entry.** The script runs via double-click, an `mshta` URL, or a shortcut (`.lnk`) whose target is
   `wscript`/`mshta`. *Telemetry:* process-create of a script host with a user-writable path on its
   command line.
2. **Environment check (optional).** The script may read the username/domain, check for analysis
   artefacts, or sleep, so it only proceeds on the intended host. *Telemetry:* registry/WMI reads; a
   human analyst spots the guard clause. This frustrates sandboxes, not endpoint telemetry.
3. **Stage retrieval.** A small downloader pulls a second stage, classically into memory, via
   `MSXML2.XMLHTTP`, `WinHttp.WinHttpRequest`, or `mshta http://...`. *Telemetry:* Sysmon **EID 3**
   network connect from a script host; proxy logs.
4. **Execution.** The stage runs — commonly by shelling out to `powershell.exe`, instantiating a COM
   object, writing and launching a file, or loading .NET in-process. *Telemetry:* Sysmon **EID 1**
   (script host → child), **EID 11** (file create), **EID 7** (unexpected image load such as the CLR or
   `jscript.dll` in a non-script process).

The exam-relevant takeaway mirrors module 02: **obfuscation relocates indicators, it does not remove
them.** The script text can be encoded, but the host must still execute, the engine must still hand the
deobfuscated body to AMSI, and any real action still surfaces as a process, file, or network event.

### 6. Why this evades Office-era controls (and what still catches it)

- Macro Group Policy, Protected View, and the "Enable Content" banner are **Office** controls; they do
  **nothing** for a `.js`/`.hta`. A defender who "fixed macros" and stopped there has an open door.
- The Mark of the Web still applies to a downloaded `.js`/`.hta` and drives SmartScreen and the "Open
  With" prompt, but a user can click through, and container-delivery tricks aim to strip MOTW.
- What *does* generalise are the **host-level** controls — AMSI, WDAC/AppLocker script enforcement,
  disabling WSH, ASR — and **behavioural telemetry**. Those are engine- and OS-level, so they cover
  `.js`, `.vbs`, `.wsf`, and `.hta` at once. That is the whole argument for a detection-first posture.

## Tools reference

All tooling here is either built into Windows or a free Microsoft/open-source download; the lab needs
only your own VM.

| Tool | Purpose | One-line example |
|------|---------|------------------|
| `wscript.exe` / `cscript.exe` | The WSH hosts you are generating telemetry *from* (windowed / console) | `cscript //nologo marker.js` |
| `mshta.exe` | HTML Application host, for the `.hta` telemetry case | `mshta marker.hta` |
| **Sysmon** (Sysinternals) | High-fidelity process/network/image-load logging; the backbone of the lab | `sysmon -accepteula -i sysmonconfig.xml` |
| `Get-WinEvent` (PowerShell) | Query Sysmon and Windows event logs with XPath/filters | `Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1}` |
| **Event Viewer** | GUI to read Sysmon, Defender, and AMSI-related logs | `eventvwr.msc` |
| `wevtutil` | Enable/query event logs from the console | `wevtutil qe Microsoft-Windows-Sysmon/Operational /c:5 /rd:true /f:text` |
| `Set-MpPreference` / `Get-MpPreference` | Configure and read Microsoft Defender ASR rules (audit/block) | `Add-MpPreference -AttackSurfaceReductionRules_Ids <GUID> -AttackSurfaceReductionRules_Actions AuditMode` |
| AppLocker (`secpol.msc`) / WDAC | Application control incl. **Script** rules for `.js`/`.vbs`/`.ps1`/`.bat`/`.cmd` | create a default "Script Rules" set, then add deny/allow |
| `sigma` / `sigmac` (on Kali) | Write a portable detection rule and compile it to your SIEM's query language | `sigmac -t powershell wsh_child.yml` |

Pin these for reproducibility: **Sysmon v15.15**, a **Sysmon configuration from a fixed release** (e.g.
SwiftOnSecurity `sysmon-config` or Olaf Hartong's modular config, referenced by a specific commit/tag),
**Windows 11 23H2** or **Windows 10 22H2**, and **PowerShell 5.1** (built in). Record the exact Defender
platform/signature version with `Get-MpComputerStatus`, because ASR and AMSI behaviour tracks it.

## Common pitfalls

- **Treating `.js` as browser JavaScript.** It is JScript under WSH with no sandbox. Reasoning about it
  as if a same-origin policy applied will make you under-rate the risk and misplace detections.
- **Watching the wrong parent.** A double-clicked script is usually a child of `explorer.exe`; one
  launched from a shell is a child of `cmd.exe`/`powershell.exe`; one launched by a loader document may be
  a child of `WINWORD.EXE`. Your rules must consider several parents, and must also catch the script host
  as the **parent** of a shell.
- **Default file association reassigned.** If a user has set `.js` to open in an editor (or VS Code), a
  double-click will *not* execute it — good for them, but it means your "double-click to execute" demo
  needs an explicit `wscript marker.js`. Note which behaviour you are testing.
- **AMSI only sees script-engine content.** AMSI integrates with the JScript/VBScript/PowerShell engines
  on Windows 10 1709+ with Defender active. A third-party AV that does not register an AMSI provider, an
  older OS, or a payload that never passes through an AMSI-instrumented engine will not be scanned — know
  the boundary so you do not over-claim coverage.
- **ASR rules silently inert.** ASR rules only take effect with Microsoft Defender as the **active**
  antivirus and real-time protection on; set to **audit** they log but do not block. If a rule "does
  nothing", check `Get-MpComputerStatus` and the rule's action, and confirm Defender is not passive
  because a third-party AV is installed.
- **MOTW missing in the lab.** A file you create locally has no Mark of the Web, so SmartScreen/ASR
  "downloaded content" conditions will not trigger. If you want to exercise those, set the
  `Zone.Identifier` alternate data stream yourself on the VM rather than downloading anything.
- **Confusing Constrained Language Mode with a WSH control.** CLM constrains **PowerShell**, not the
  JScript/VBScript hosts directly. It matters here because a script that shells out to PowerShell lands in
  CLM when WDAC enforces it — but to constrain `wscript`/`mshta` themselves you need WDAC/AppLocker script
  enforcement or disabling WSH. Keep the scopes straight.

## Key takeaways

- The Windows Script Host runs `.js` (JScript), `.vbs`, and `.wsf` through signed hosts
  (`wscript.exe`/`cscript.exe`) with **full COM access and no sandbox**; `mshta.exe` runs `.hta` as a
  trusted local app. All are living-off-the-land binaries.
- Attackers favour this over Office macros for lower user friction, trusted interpreters, and rich
  capability with no exploit; ATT&CK **T1059.007** (JScript), **T1059.005** (VBScript), **T1218.005**
  (Mshta), **T1218.010** (Regsvr32/Squiblydoo).
- A script dropper has four stages — entry, environment check, stage retrieval, execution — and each
  maps to a specific Sysmon event, so obfuscation of the body does not blind the defender.
- Office-era controls (macro GPO, Protected View) do nothing here; the controls that generalise are
  **host- and engine-level**: AMSI, WDAC/AppLocker script rules, disabling WSH, and ASR.
- The reliable signal is **behaviour**: a script host that spawns a shell/LOLBin, reaches the network, or
  writes executable content. Center detection there.

## Further reading

- MITRE ATT&CK: **T1059.007** (JavaScript/JScript), **T1059.005** (Visual Basic), **T1218.005** (Mshta),
  **T1218.010** (Regsvr32), **T1566.001** (Spearphishing Attachment), **T1204.002** (Malicious File),
  **T1027** (Obfuscated Files or Information), **T1105** (Ingress Tool Transfer).
- Microsoft: "Windows Script Host overview"; "Antimalware Scan Interface (AMSI)" and the AMSI test
  sample; "Use attack surface reduction rules to prevent malware infection"; "Windows Defender
  Application Control (WDAC)" and "AppLocker" script-rule documentation; "PowerShell Constrained Language
  Mode."
- Microsoft Sysinternals: **Sysmon** documentation and event schema (Event IDs 1, 3, 7, 11).
- LOLBAS project entries for `wscript.exe`, `cscript.exe`, `mshta.exe`, and `regsvr32.exe`.
- The Sigma project's process-creation rules for script-host and `mshta` abuse, and public Sysmon
  configurations (SwiftOnSecurity `sysmon-config`; Olaf Hartong modular config) for adaptable baselines.

## Detection and mitigation

This is the heart of the module. For each stage of the dropper above there is a control that prevents it
and a signal that detects it. The lab has you stand up the telemetry and *author and fire* several of
these yourself. Build defence in depth: prevent what you can, detect what you cannot prevent.

### Prevent the script from running at all

- **Disable the Windows Script Host where it is not needed.** Set
  `HKLM\Software\Microsoft\Windows Script Host\Settings\Enabled = 0` (machine-wide) and/or the `HKCU`
  equivalent; `wscript`/`cscript` then refuse to run any script with "Windows Script Host access is
  disabled on this machine." This is blunt but highly effective for environments that do not rely on
  logon scripts. Pair it with `TrustPolicy` settings where you need a middle ground. Note it does **not**
  stop `mshta.exe` — handle that separately (below).
- **Application control (WDAC / AppLocker) with Script rules.** AppLocker's **Script** collection governs
  `.ps1`, `.bat`, `.cmd`, `.vbs`, and `.js`; WDAC enforces at the OS level and also forces the script
  hosts into *enforcement* mode so only approved scripts run. Block or tightly allow-list script
  execution, and explicitly control `mshta.exe` and `regsvr32.exe` as the LOLBins they are.
- **Constrained Language Mode (CLM).** When WDAC is enforced, PowerShell drops into CLM, which removes the
  `Add-Type`/COM/.NET reflection capabilities that a script's PowerShell second stage depends on. CLM is
  a PowerShell control, so it blunts the *execution* stage when a script shells out to PowerShell; combine
  it with the script-host controls above to cover the hosts themselves.
- **Remove or repoint risky file associations.** Associating `.js`/`.vbs`/`.wsf`/`.hta` with a text
  editor (e.g. Notepad) instead of the script host neutralises the double-click vector for that file type
  without disabling scripting that services invoke explicitly. Microsoft's "disable `mshta`" guidance
  (removing the `.hta` association / blocking `mshta.exe`) addresses the HTA carrier.
- **Mark of the Web + SmartScreen.** Keep MOTW propagation and SmartScreen on so downloaded scripts carry
  provenance and prompt the user; combine with mail/web filtering that strips or quarantines script
  attachments and script-bearing containers (ISO/IMG) at the gateway.

### Reduce the blast radius if one runs

- **Attack Surface Reduction (ASR) rules** (Microsoft Defender) target this vector directly. Deploy in
  **audit** first, measure, then **block**:
  - *Block JavaScript or VBScript from launching downloaded executable content* — breaks the stage-4
    execution of content a script just fetched.
  - *Block execution of potentially obfuscated scripts* — targets heavily obfuscated `.js`/`.vbs`.
  - *Block all Office applications from creating child processes* and *Block process creations originating
    from PSExec and WMI* — close adjacent spawn paths.
- **AMSI.** The JScript, VBScript, and PowerShell engines submit script content to AMSI **after**
  in-memory deobfuscation and just before execution, so obfuscation and runtime string-building do not
  reliably evade a current, AMSI-integrated Defender. Confirm real-time protection is on and that any
  third-party AV registers an AMSI provider; you will verify AMSI firing in the lab with Microsoft's
  benign AMSI test string.
- **Least privilege and egress control.** The script runs as the user: standard-user accounts, WDAC, and
  outbound filtering limit what a successful stage retrieval can reach. The loopback-only / offline lab is
  the harmless mirror of an enterprise that lets endpoints talk only to approved destinations.

### Detect what you cannot prevent

- **Process-tree telemetry (the primary signal).** Alert on a script host as the **parent** of a shell or
  LOLBin: `wscript.exe`/`cscript.exe`/`mshta.exe` → `powershell.exe`/`pwsh.exe`/`cmd.exe`/`rundll32.exe`/
  `regsvr32.exe`/`certutil.exe`. Also alert on the hosts themselves running from user-writable paths
  (Downloads, Temp, `%AppData%`) and on `mshta.exe` with an `http`/`https` argument. Sysmon **Event ID 1**
  (`ParentImage`/`Image`/`CommandLine`) or the EDR equivalent catches these regardless of body
  obfuscation, because the process relationship is recorded by the kernel. This is the rule you write in
  the lab.
- **Network and file telemetry.** Sysmon **Event ID 3** (network connect) from `wscript`/`cscript`/
  `mshta` flags stage retrieval; **Event ID 11** (file create) of executable/script content by a script
  host flags payload drop; **Event ID 7** (image load) of the CLR or script DLLs in an unexpected process
  flags in-memory .NET/COM loading.
- **AMSI and Defender logs.** Microsoft Defender logs AMSI detections (Operational log, e.g. Event IDs
  1116/1117); forward these alongside ASR **audit/block** events (Defender Operational IDs around
  1121/1122/5007). An AMSI hit on a script body is high-fidelity.
- **Script-host and PowerShell logging.** Enable PowerShell **Script Block Logging**
  (Microsoft-Windows-PowerShell/Operational, Event ID 4104) so a script's PowerShell stage is recorded in
  full after deobfuscation; combine with module/transcription logging. For the WSH hosts themselves, the
  process-create and AMSI events above are the practical telemetry.
- **SIEM detection logic.** Encode the above as portable rules (Sigma) and compile them to your platform.
  A strong starter set: (1) script host spawning a shell/LOLBin; (2) `mshta` with a URL argument;
  (3) script host making an outbound connection; (4) script host writing an executable; (5) any AMSI
  detection on a script. Tune out known-good logon scripts and management tooling by path/signature, not
  by turning the rule off.

The through-line, as in module 02: **string-level evasion is cheap, but behaviour is expensive to hide.**
Center your defences on the script host's process relationships, its network and file activity, and the
engine-level controls (AMSI, WDAC/AppLocker, disabling WSH, ASR) that cover every carrier at once — and
the JScript vector loses most of its value.
