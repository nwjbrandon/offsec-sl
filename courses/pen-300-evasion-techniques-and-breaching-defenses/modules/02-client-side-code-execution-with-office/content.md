# Client-Side Code Execution with Office

Course: PEN-300 (Evasion Techniques and Breaching Defenses) · Module 02 · Level 300 (OSEP)
Previous: Operating System and Programming Theory · Next: Client-Side Code Execution with Jscript

Module 01 gave you the operating-system and programming theory the rest of this course stands on:
processes, threads, the Win32 API surface, and how code is loaded and run. This module is the first
place you turn that theory into an *initial-access* technique. The server-side world you came from in
PEN-200 is largely gone here — the mature targets PEN-300 models are patched, firewalled, and watched.
The reliable way in is the **user** who opens an attachment, and the oldest still-effective carrier for
that attachment is a **Microsoft Office document with a VBA macro**.

The official description frames this as "leveraging known vulnerabilities in Microsoft Office." Read
that broadly. The most durable "vulnerability" is not a CVE — it is a **design feature**: Office ships a
full scripting engine (Visual Basic for Applications) that can call the Windows API, start processes,
and reach the network, and it will run that code when a document opens *if the user allows macros*. Your
job in this module is twofold, and you practise both halves entirely inside your own lab: **understand
how such a document is constructed**, and then **detect and triage that same document the way a defender
must**. Nothing leaves the VM; nobody is phished.

This is a 300-level module. It assumes you can read VBA and PowerShell, that you understand processes
and PE loading from module 01, and that you have seen basic payload generation. We spend our time on
*internals and edge cases*: how VBA is actually stored inside the OLE2 and OOXML container formats, why
`Auto_Open` and `Document_Open` differ, how "VBA stomping" desynchronises source from compiled p-code,
and where AMSI, the Mark of the Web, Protected View, and Attack Surface Reduction rules sit in the kill
chain so you know what a real document would be evading and what the blue team will see.

> **Scope and ethics — read this first.** Everything below is for authorised self-study and OSEP exam
> preparation on machines *you own*. The lab targets one local Windows VM (and `127.0.0.1` on that VM)
> only. The illustrative macros in this module are deliberately **benign** — they pop a message box,
> spawn `calc.exe`, or write a marker file — and are shown to teach *mechanism and detection*, not to be
> operational payloads. This module intentionally does **not** provide copy-paste weaponised code,
> working AMSI bypasses, or turnkey obfuscators; those techniques are described at a conceptual level so
> you can recognise and detect them. Sending a macro document to another person, or pointing any stager
> at a system you do not own, is a crime and is out of scope. The module ends on **detection and
> mitigation**, the half of this skill that makes the offensive half defensible as a profession.

## Learning objectives

By the end of this module you should be able to:

1. **Explain the storage model** of a macro-enabled Office document — the OLE2 compound-file container,
   the OOXML (ZIP) container, `vbaProject.bin`, and where the module and `dir` streams live — and relate
   the file extension (`.doc` vs `.docm`/`.dotm`) to which container is used.
2. **Describe the on-open entry points** — `Document_Open`, `Auto_Open`, `AutoExec`, and the Excel
   `Workbook_Open`/`Auto_Open` equivalents — and state why each fires.
3. **Explain, at a conceptual level, the three ways VBA reaches the OS and network** (`WScript.Shell`,
   the `Shell` function, and a direct Win32 `Declare`) and what a *staged* macro does differently from a
   self-contained one — without needing to weaponise any of it.
4. **Recognise macro obfuscation and anti-analysis tradecraft** — string splitting/encoding,
   environment gating, "VBA stomping" and "VBA purging" — and explain what each does to a static analyst
   at the source-vs-p-code level.
5. **Triage a suspect document offline** with `oletools` (`oleid`, `olevba`, `oledump`, `mraptor`):
   extract the macro, decode simple obfuscation, and enumerate indicators of compromise.
6. **Write a detection** for the technique — a YARA rule over the container and a Sigma-style process
   rule for the `WINWORD.EXE → child` relationship — and name the mitigations that break it: macro Group
   Policy, the Mark of the Web, Protected View, AMSI, and the Office ASR rules.

## Background

### Why Office documents, and why still

Macros have been an initial-access vector since the *Concept* virus in 1995, and they remain on the
MITRE ATT&CK board as **T1566.001** (Spearphishing Attachment) delivering **T1204.002** (User Execution:
Malicious File) and **T1059.005** (Command and Scripting Interpreter: Visual Basic). The reason they
persist is economic: a macro needs no memory-corruption exploit, no specific patch level, and no
privileged position. It needs one user to click **Enable Content**. Against a hardened enterprise that is
often the cheapest reliable door, which is why PEN-300 opens its client-side chapter here.

Microsoft has pushed back hard since 2022: macros in files that carry the **Mark of the Web** (MOTW —
i.e. downloaded from the internet or extracted from an internet-sourced archive) are now **blocked by
default** in current Office builds, not merely warned about. That did not retire the technique; it
reshaped it. Attackers moved to container formats that historically do not propagate MOTW to their
contents (ISO, IMG, VHD, and some archive paths) and to non-Office client-side vectors — the next
module, JScript, is one answer. Understanding *exactly* what MOTW blocks and what it does not is now part
of the tradecraft, so we treat it as a first-class topic rather than an afterthought.

### The two container formats

A "Word document" is not one file format. You must know both, because your tooling and the file's
behaviour differ between them.

```
Legacy binary (.doc .xls .ppt .dot)          Modern OOXML (.docm .xlsm .dotm .docx*)
+-----------------------------------+        +-----------------------------------------+
| OLE2 Compound File (CFBF)         |        | ZIP archive (starts with PK..)          |
|  = a FAT-like filesystem in a file|        |  +-- [Content_Types].xml                |
|                                   |        |  +-- word/document.xml                  |
|  Storages (dirs) / Streams (files)|        |  +-- word/vbaProject.bin   <-- OLE2!    |
|   Macros/ or VBA/                 |        |  +-- word/vbaData.xml                   |
|     ThisDocument   (module)       |        |  +-- _rels/...                          |
|     Module1        (module)       |        |                                         |
|     dir            (stream)       |        | vbaProject.bin is itself a full OLE2    |
|     _VBA_PROJECT   (p-code cache) |        | compound file embedded in the ZIP.      |
+-----------------------------------+        +-----------------------------------------+
   *.docx cannot store a VBA project at all — only .docm/.dotm can. Renaming a .docm
    to .docx does NOT remove the macro; Office reads the content type, not the extension.
```

Two consequences matter for the whole module:

- **The VBA lives in an OLE2 compound file either way.** In a `.doc` that compound file *is* the
  document; in a `.docm` it is `word/vbaProject.bin` *inside* the ZIP. Every analysis tool (`olevba`,
  `oledump`) ultimately parses that OLE2 structure. Unzip a `.docm` and you can pull `vbaProject.bin`
  straight out — which is exactly what you will do in the lab.
- **Each module's source is stored twice.** A compressed copy of the **source code** sits in the module
  stream, and a **compiled p-code** cache sits in `_VBA_PROJECT`/the `dir` stream, keyed to the exact
  Office version that compiled it. When the two disagree, Office may execute the p-code while a static
  analyst reads the (now misleading) source. That gap is the basis of **VBA stomping**, discussed below.

### How a macro gets to run — the trust chain

```
User receives .docm  ->  File has Mark-of-the-Web?  --yes-->  Office BLOCKS macros (red banner, no run)
        |                        |no
        |                        v
        |                 Protected View (sandboxed, read-only, macros disabled)
        |                        | user clicks "Enable Editing"
        |                        v
        |                 Macro Settings (GPO/registry) decide:
        |                  - Disable all                 -> never runs
        |                  - Disable with notification    -> "Enable Content" banner  <-- the classic
        |                  - Trusted Location / signed     -> runs silently
        v                        | user clicks "Enable Content"
   on document open      --------+
        v
   AMSI scans the macro body (Office 2016+/Win10) as it is about to execute
        | clean / evaded
        v
   Document_Open / Auto_Open fires  ->  the macro runs as the user, inside WINWORD.EXE
```

Everything in this module maps onto that chain: getting a macro *present* (construction), getting it to
*fire* (the autoexec entry points), the fact that real malware tries to get *past AMSI* (obfuscation and
in-memory staging, described conceptually), and — from the defender's chair — making any of those steps
**visible or impossible** (detection and mitigation).

## Technique walkthroughs

> All VBA shown here is meant to be typed into the VBA editor (**Alt+F11**) of Office or LibreOffice on
> **your own VM**, and every example is benign. The goal is to see the mechanism fire and then to detect
> it, not to build a weapon.

### 1. The autoexec entry points

VBA code in a document runs when a named event handler fires. The handlers you must recognise:

| Handler | Lives in | Fires when | Product |
|---------|----------|------------|---------|
| `Document_Open()` | the `ThisDocument` class module | the document is opened | Word |
| `AutoOpen()` / `Auto_Open()` | any standard module | the document is opened (legacy name) | Word |
| `AutoExec()` | the `Normal` global template | Word starts (persistence surface) | Word |
| `Workbook_Open()` | the `ThisWorkbook` object | the workbook opens | Excel |
| `Auto_Open()` | any standard module | the workbook opens (legacy) | Excel |

A minimal, **benign** demonstration that proves the handler fires — this is the only payload you need to
see the mechanism:

```vba
Private Sub Document_Open()
    MsgBox "Macro executed as: " & Environ("USERNAME"), vbInformation, "lab"
End Sub
```

Open the saved `.docm`, click **Enable Content**, and the box appears. That is the entire primitive: a
named sub, run on open, executing as the user inside `WINWORD.EXE`. Everything an adversary adds —
spawning processes, reaching the network, hiding — is detail layered on top of this one fact, and it is
the `WINWORD.EXE → child-process` relationship that the detection section targets.

### 2. How VBA reaches the OS and network (conceptual)

A macro has three well-known routes out of the VBA sandbox to the rest of the machine. You need to
recognise all three because your detections key on them, but you do **not** need to weaponise them:

- **`WScript.Shell`** — `CreateObject("WScript.Shell").Run ...` launches a program through the Windows
  Script Host COM object. Trivially flexible, and heavily signatured precisely because malware leans on
  it. A benign teaching call simply launches `calc.exe`.
- **The VBA `Shell` function** — `Shell "calc.exe", vbHide` starts a process directly, no COM object.
  Fewer moving parts, still a child of `WINWORD.EXE`.
- **A direct Win32 `Declare`** — importing `kernel32`/`user32` functions with `Declare PtrSafe` lets VBA
  call the Windows API itself (the module-01 API surface). This is how advanced macros avoid obvious
  COM/`Shell` indicators and operate closer to the metal. It is powerful and correspondingly the hardest
  to write safely, which is why we treat it at the recognition level only.

The security-relevant point for all three: whatever route is used, the macro executes **as a child of
the Office process**. `WINWORD.EXE` spawning `cmd.exe`, `powershell.exe`, `wscript.exe`, `mshta.exe`, or
`rundll32.exe` is one of the single most reliable initial-access signals a defender has. Keep that in
mind — it is the backbone of Exercise 4's detection.

### 3. Self-contained vs staged payloads (conceptual)

Two shapes of macro, with very different detection profiles:

- **Self-contained.** The entire payload lives in the macro body. Simple and offline, but everything the
  analyst needs is right there in the extracted source — large encoded blobs, suspicious APIs, the lot.
  Easy to detect statically.
- **Staged.** The macro is a small *downloader*: it fetches a second stage from somewhere and runs it,
  classically **in memory** so nothing incriminating touches disk. This is the shape real operators
  prefer, and it maps to ATT&CK **T1059.001** (PowerShell) when the second stage is a PowerShell
  one-liner. The macro body stays small and bland; the interesting content arrives at runtime.

In the lab you model the *staged* shape **against your own loopback server only**: a Python
`http.server` bound to `127.0.0.1` on the same VM serves a harmless text marker, and the macro fetches
it. You observe the network request and the process tree without ever creating a real payload or
touching any system but your own. That is enough to understand — and detect — the pattern.

### 4. Obfuscation and anti-analysis (conceptual)

Signature-based defences match on strings and known API sequences, so attackers hide them. You must be
able to *recognise and reverse* these, which is a core lab skill; you do not need to generate them.

- **String splitting / concatenation** — `"power" & "shell"` and arrays of substrings joined at runtime,
  so `powershell` never appears as a literal.
- **Character encoding** — building strings from `Chr(112) & Chr(111) & ...`, `StrReverse`, Base64, or a
  simple XOR. `olevba` decodes most of the trivial cases for you and shows the result.
- **Environment gating** — the macro checks `Environ("USERDOMAIN")`, the username, a file path, or the
  presence of a sandbox artefact, and only runs the real logic on the intended host. This frustrates
  automated detonation; a human analyst spots the guard clause.
- **VBA stomping** — recall that a module is stored as *both* compressed source and compiled **p-code**.
  Stomping replaces or blanks the source while leaving malicious p-code intact. A tool that reads only
  the source (older `olevba`) sees nothing interesting; Office runs the p-code. The defence is to inspect
  the p-code directly (`oledump`'s `pcodedmp`/`pcode2code` plugins, or `olevba --decode` on modern
  versions), and to treat a source/p-code mismatch as itself a strong indicator.
- **VBA purging** — the opposite move: strip the source (the `PerformanceCache`/compressed container) to
  shrink indicators, leaving only p-code. The very *absence* of expected source streams is suspicious and
  is something a good YARA rule or `oleid` run can flag.

The exam-relevant takeaway: obfuscation changes *where* the indicators are, not *whether* they exist.
Your triage methodology has to look at the container, the source, **and** the p-code.

### 5. Other Office client-side vectors (awareness)

The syllabus centres on VBA, but recognise the neighbours so you can classify a sample correctly:

- **Remote template injection (T1221).** A `.docx` carries no macro but references a *remote* `.dotm`
  template over HTTP; opening it pulls the template and its macros. The document itself looks clean — the
  indicator is the external relationship in `word/_rels/settings.xml.rels`.
- **DDE (`DDEAUTO`) field abuse.** Older Office ran dynamic-data-exchange field codes that could launch
  programs with no VBA at all. Largely mitigated now, but you will still see it in historical samples.
- **OLE-embedded objects / "package" lures.** A packaged script or LNK embedded as an object, with social
  engineering telling the user to double-click it.

These are mentioned for breadth; the lab stays on VBA, which is the module's core.

## Tools reference

All of these run on Kali or any Linux/macOS host; none requires Windows, so your document triage is fully
reproducible even without an Office licence.

| Tool | Purpose | One-line example |
|------|---------|------------------|
| `oleid` | Quick risk triage of an Office file (VBA present? encrypted? Flash? external links?) | `oleid suspicious.docm` |
| `olevba` | Extract and deobfuscate VBA source; flag suspicious keywords (`--decode` for stomped p-code) | `olevba --decode suspicious.docm` |
| `oledump.py` | Walk the OLE2 streams; dump or run plugins against a chosen stream | `oledump.py -i suspicious.docm` |
| `pcodedmp` / `pcode2code` | Disassemble / decompile VBA **p-code** (defeats stomping) | `pcode2code suspicious.docm` |
| `mraptor` | Heuristic "is this macro malicious?" verdict (autoexec + write + execute) | `mraptor suspicious.docm` |
| `unzip` | Crack an OOXML file open to read `_rels`, pull out `vbaProject.bin` | `unzip -l suspicious.docm` |
| `yara` | Run a detection rule over the raw container | `yara office_macro.yar suspicious.docm` |
| `python3 -m http.server` | Stand up the **loopback** staging server for the lab (bind to 127.0.0.1) | `python3 -m http.server 8000 --bind 127.0.0.1` |

Install `oletools` with `pipx install oletools` (pin `oletools==0.60.2` for reproducibility). `yara` is
in the Kali repos (`apt install yara`).

## Common pitfalls

- **Testing with macros globally disabled.** If nothing fires, check **File → Options → Trust Center →
  Macro Settings**. For the lab set "Disable with notification" so you see the real **Enable Content**
  banner; never set "Enable all macros" as a standing configuration, even in a VM.
- **The Mark of the Web silently blocking you.** If you copy the `.docm` in from a share or download it,
  it may carry MOTW and current Office will refuse to run the macro at all — a *red* banner, not the
  clickable yellow one. Create the file locally in the VM (or clear the Zone.Identifier ADS) so you are
  testing the macro, not MOTW.
- **Confusing `.docx` and `.docm`.** Saving as `.docx` throws your macro away without warning. You must
  save as **Word Macro-Enabled Document (`.docm`)**. Conversely, a `.docm` renamed to `.docx` still
  contains and can run the macro — do not trust the extension when triaging.
- **LibreOffice is Basic, not VBA.** LibreOffice runs macros in StarBasic; with `Option VBASupport 1`
  much VBA is compatible, but Win32 `Declare`, `WScript.Shell`, and p-code behaviour differ. Use
  LibreOffice to learn *structure and detection*; use a real Office eval VM when VBA/VBA-stomping fidelity
  matters, and the lab says which parts need which.
- **`olevba` showing clean on a stomped sample.** If the source looks empty or harmless but the file is
  flagged, you are probably looking at stomped/purged VBA — pivot to the **p-code** (`pcode2code`,
  `olevba --decode`). Not finding strings is not the same as the file being safe.
- **Letting the stager touch anything real.** Bind your HTTP server to `127.0.0.1`, serve a text marker,
  and keep the whole exercise on one VM. A loopback request is enough to learn and to detect the pattern.

## Detection and mitigation

This is the half of the skill that makes the other half professional. For every construction technique
above, here is what stops it or surfaces it. The lab's final exercise has you *write* two of these.

### Prevent macros from running at all

- **Block macros from the internet (MOTW).** Current Office blocks macros in files carrying the Mark of
  the Web by default; enforce it with the Group Policy **"Block macros from running in Office files from
  the Internet"** per application. This is the single highest-impact control and the reason modern
  intrusions had to change shape.
- **Disable or tightly scope VBA.** GPO **"VBA Macro Notification Settings"** set to *Disable all without
  notification*, or *Disable all except digitally signed* combined with a controlled trusted-publisher
  list. Where macros are not a business need, the `VBAWarnings=4` / disable-VBA registry settings remove
  the capability entirely.
- **Trusted Locations discipline.** Audit and minimise Trusted Locations and Trusted Publishers — macros
  there run **silently**, bypassing the Enable-Content prompt, so a loose trusted location is a standing
  hole.
- **Protected View.** Keep Protected View enabled for files from the internet, email attachments, and
  unsafe locations; it opens documents read-only with macros disabled, forcing a deliberate user action
  before any code can run.

### Reduce the blast radius if one does run

- **Attack Surface Reduction (ASR) rules** (Microsoft Defender) directly target this technique:
  - *Block all Office applications from creating child processes* — breaks `WINWORD.EXE → cmd/powershell`
    outright (the single most useful rule here).
  - *Block Win32 API calls from Office macros* — targets the `Declare` route.
  - *Block Office applications from creating executable content* and *from injecting code into other
    processes*.
  Deploy in **audit** mode first to measure, then **block**.
- **AMSI.** The Antimalware Scan Interface lets Defender inspect the macro body (and dynamically built
  script content) *as it is about to execute*, after any in-memory deobfuscation — which is why runtime
  staging and heavy obfuscation do not reliably defeat a current, AMSI-integrated AV. Ensure real-time
  protection and AMSI are on and that third-party AV registers an AMSI provider.
- **Least privilege and egress control.** The macro runs as the user; standard-user accounts, application
  control (WDAC/AppLocker — module 07), and egress filtering limit what a successful stager can reach. A
  loopback-only world in the lab is the harmless mirror of an enterprise that only lets Office talk to
  approved destinations.

### Detect what you cannot prevent

- **Process-tree telemetry (the big one).** Alert on Office apps (`WINWORD.EXE`, `EXCEL.EXE`,
  `POWERPNT.EXE`) spawning `cmd.exe`, `powershell.exe`, `pwsh.exe`, `wscript.exe`, `cscript.exe`,
  `mshta.exe`, `rundll32.exe`, `regsvr32.exe`, or `certutil.exe`. Sysmon **Event ID 1** (process create)
  with `ParentImage` = an Office binary, or the equivalent EDR rule, catches nearly every macro loader
  regardless of obfuscation — because obfuscation hides *strings*, not the *process relationship*. This
  is the Sigma-style rule you write in Exercise 4.
- **Office child-network and file telemetry.** Sysmon **Event ID 3** (network connect) with an Office
  parent, and **Event ID 11** (file create) of executable/script content by Office, both flag staging.
- **Static file detection (YARA).** Rules over the raw container for: the presence of a VBA project in an
  OOXML file, autoexec keywords (`Document_Open`, `AutoOpen`, `Workbook_Open`), suspicious API strings,
  and structural anomalies such as p-code present with missing/blank source (stomping/purging). You write
  this rule in Exercise 4.
- **Office logging.** Enable the **VBA macro runtime scan** and Office alerts; forward Microsoft Defender
  ASR audit events. Mail-gateway and proxy logs catch remote-template fetches (external relationships).
- **Triage discipline.** When a sample arrives, run the `oleid → olevba → oledump/pcode2code → mraptor`
  pipeline, and treat *absence* of indicators in the source as a prompt to check the p-code, not as a
  clean verdict.

The through-line: **string-level evasion is cheap, but behaviour is expensive to hide.** Center your
defences on the process relationship and the structural facts of the file, and the construction tricks in
this module lose most of their value.

## Key takeaways

- A macro-enabled Office document stores VBA in an **OLE2 compound file** — standing alone in a `.doc`,
  or embedded as `vbaProject.bin` inside the ZIP of a `.docm`. Extension does not equal content.
- Code runs via an **autoexec handler** (`Document_Open`, `Auto_Open`, `Workbook_Open`, `AutoExec`) as a
  child of the Office process; that parent/child relationship is the most reliable signal there is.
- VBA reaches the OS via `WScript.Shell`, `Shell`, or a Win32 `Declare`; real loaders are small, **staged
  in memory**, and **obfuscated**, but obfuscation only relocates indicators — it does not remove them.
- **VBA stomping/purging** desynchronise source and p-code, so complete triage must read the **p-code**,
  not just the source.
- Modern defence stacks the **Mark of the Web**, macro GPO, Protected View, AMSI, and **ASR child-process
  blocking**; detection centres on process-tree telemetry and structural file analysis.

## Further reading

- MITRE ATT&CK: T1566.001 (Spearphishing Attachment), T1204.002 (Malicious File), T1059.005 (VBA),
  T1059.001 (PowerShell), T1221 (Template Injection), T1137 (Office Application Startup).
- Microsoft: "Macros from the internet are blocked by default in Office"; "Use Attack Surface Reduction
  rules"; "Antimalware Scan Interface (AMSI) — VBA macro runtime scan integration"; "Plan security
  settings for VBA macros" (Group Policy reference).
- Microsoft Open Specifications: [MS-CFB] Compound File Binary File Format; [MS-OVBA] Office VBA File
  Format Structure (the authoritative description of the module and `dir` streams and p-code).
- Decalage (Philippe Lagadec), `oletools` documentation and the "VBA stomping" / `pcodedmp` write-ups.
- SwiftOnSecurity, `sysmon-config`, and the Sigma project's Office process-creation rules for
  ready-to-adapt detection logic.
