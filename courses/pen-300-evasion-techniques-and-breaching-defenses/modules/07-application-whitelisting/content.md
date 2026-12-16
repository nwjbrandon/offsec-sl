# Application Whitelisting

Course: PEN-300, Module 07 · Level 300 · Builds directly on Module 06 (Advanced Antivirus Evasion),
which ended by naming **application control** as the most decisive control of all — the one that
attacks the assumption every earlier module quietly relied on: *that you already have a process
running*. AMSI tampering, unhooking, in-memory loaders and syscall tricks all presuppose code is
already executing. Application whitelisting (allow-listing) says no unapproved code gets to execute in
the first place. This module is where that assumption is finally challenged.

The two Windows technologies that implement it are **AppLocker** and **Windows Defender Application
Control (WDAC**, rebranded *App Control for Business*). The OffSec objective for this module is to
"bypass application whitelisting mechanisms like AppLocker." We approach that objective the same way
Module 06 approached AV evasion: **as a defender who understands the attacker.** You cannot write a
whitelisting policy that survives real adversaries unless you know *which classes of invocation slip
through a default policy and why.* So this module teaches the bypass **classes** conceptually — trusted
LOLBins, writable allowed paths, DLL- and script-rule gaps — and then has you **harden a policy against
them on a Windows VM you own.** The lab's success conditions are **AppLocker audit events** and
**tightened rules**, never a weaponized bypass chain. There are no turnkey payloads here.

**Everything runs on a local Windows virtual machine you own.** AppLocker enforcement requires Windows
**Enterprise** or **Education** (evaluation editions are fine for a lab). Every demonstrator is benign —
it writes a marker file or prints a line, nothing more — so that you can see *which LOLBin your policy
failed to stop* without ever building something dangerous. Nothing is uploaded anywhere.

## Learning objectives

By the end of this module you should be able to:

1. Explain the architecture of **AppLocker** — the Application Identity service, the five **rule
   collections** (Executable, Windows Installer, Script, Packaged app, DLL), the three **rule
   conditions** (publisher, path, hash), and the three **enforcement states** (Enforce, Audit only, Not
   configured) — and state exactly what each one does and does not cover.
2. Explain how **WDAC / App Control for Business** differs — kernel-enforced code integrity, signer-
   based rules, DLL enforcement on by default, managed installer and the Intelligent Security Graph —
   and why it is harder to bypass and harder to disable than AppLocker.
3. Describe, conceptually, the three durable **bypass classes** against a default policy — **trusted
   LOLBins** proxying execution, **user-writable directories inside allowed paths**, and **DLL/script
   rule-collection gaps** — and for each one name the artefact it leaves in the AppLocker logs.
4. Stand up AppLocker in **Audit-only** mode on your own VM, run benign demonstrators, and read the
   audit log to determine **which invocations your policy allowed that it should not have** (event IDs
   8002/8005/8020 vs. 8003/8006/8021 vs. 8004/8007/8022).
5. **Harden** the policy to close those gaps — replace path rules with publisher rules, add explicit
   deny rules for the recommended-block LOLBins, remove writable allowed paths, enable the DLL and
   Script collections — then switch to Enforce and confirm the previously-allowed invocations now
   block.
6. Map the whole picture to detection and mitigation: AppLocker/WDAC audit logging, Microsoft's
   recommended block rules, and **MITRE ATT&CK T1218** (System Binary Proxy Execution) and its
   neighbours, as actionable report guidance.

## Background

### What application control actually is

Signature- and behaviour-based AV (Modules 05–06) answers "is this *known bad*?" Application control
answers a stricter question: "is this *on the approved list*?" Everything not explicitly allowed is
denied. That inversion is why it is the strongest single control — but it is only as strong as the list,
and a list that is too permissive (to avoid breaking the business) is exactly where bypasses live.

The attacker's situation matters. Application control assumes the adversary already has **code
execution as a standard user** and is trying to run *their own* tool — a dropped EXE, a script, a DLL,
a payload. It is defeated not by disabling it (that needs admin, and WDAC resists even admin) but by
finding an *already-approved* way to run attacker-controlled code. Every bypass class below is a
variation on that single idea.

### AppLocker architecture

AppLocker is a **user-mode** control enforced by the **Application Identity service (`AppIDSvc`)**. A
policy is an XML document of rules, delivered by Group Policy, local security policy, MDM/CSP or
PowerShell (`Set-AppLockerPolicy`). The kernel driver `appid.sys` and the service evaluate each launch
against the policy.

```
   ┌──────────────────────── AppLocker on one host ────────────────────────┐
   │  Policy XML  ──►  5 RULE COLLECTIONS, each with its own enforcement:    │
   │                                                                         │
   │   Executable (.exe .com)        Enforce | Audit only | Not configured   │
   │   Windows Installer (.msi .msp) Enforce | Audit only | Not configured   │
   │   Script (.ps1 .bat .cmd .vbs .js) ...                                   │
   │   Packaged app (.appx .msix)    ...                                      │
   │   DLL (.dll .ocx)   ◄── DISABLED by default (perf cost)                  │
   │                                                                         │
   │  Each rule = CONDITION + Allow/Deny + User/Group (SID)                   │
   │     Publisher  (signer / product / filename / version)  ◄─ strongest     │
   │     Path       (%WINDIR% %PROGRAMFILES% %OSDRIVE% ... + wildcards)        │
   │     File hash  (SHA256 Authenticode)  ◄─ precise but brittle             │
   │                                                                         │
   │  AppIDSvc (user mode) + appid.sys evaluate every launch ──► ALLOW/DENY   │
   └─────────────────────────────────────────────────────────────────────────┘
```

Three facts drive everything that follows:

- **A configured collection is default-deny; an unconfigured one is wide open.** The moment a
  collection contains *any* rule, anything not matched by an Allow rule is blocked. A collection with no
  rules and state "Not configured" imposes *nothing*. This is why the **DLL collection being off by
  default means DLLs are completely unrestricted**, and why Microsoft's "default rules" exist — without
  an allow rule for Windows and Program Files you would brick the OS.
- **Deny beats Allow.** An explicit Deny rule overrides any Allow, which is how you surgically block a
  LOLBin that otherwise lives inside an allowed path.
- **Rule conditions differ enormously in strength.** A **path** rule trusts a *location*; a
  **publisher** rule trusts a *signer*. Path rules are the usual default and the usual weakness.

Enforcement has three states per collection: **Enforce rules** (block + log), **Audit only** (allow but
log what *would* have been blocked), and **Not configured**. **Audit-only is where you start** — it
tells you what a policy would break and what it would miss, without stopping anything.

### WDAC / App Control for Business

WDAC is the stronger successor and the thing you will recommend in a report when AppLocker is not
enough. The differences are the point:

| Dimension | AppLocker | WDAC (App Control for Business) |
|-----------|-----------|----------------------------------|
| Enforcement layer | User-mode service (`AppIDSvc`) | **Kernel** code-integrity (`ci.dll`), applied at image load |
| Scope | Per user / group | **Whole system** (code integrity is not per-user) |
| DLL control | Separate collection, **off by default** | DLLs enforced **by default** |
| Primary rule model | Path / publisher / hash | **Signer-based** (certificates), plus file rules & levels |
| Disable it | Admin can stop `AppIDSvc` | **Signed policy resists even admin**; needs the signer/reboot |
| Trust helpers | — | **Managed Installer** (trust what an approved installer deploys) and **ISG** (Microsoft reputation cloud) |
| Granularity | Coarse | File rule *levels*: Hash → FileName → FilePublisher → Publisher → PCA/Root cert |

WDAC closes the two biggest AppLocker gaps structurally: it enforces **DLLs by default** (so the
DLL-rule gap does not exist) and it is **signer-centric** (so "drop an unsigned EXE in a writable
allowed folder" fails — there is no allowed *path*, only allowed *signers*). It does **not** magically
solve LOLBins: a signed Microsoft binary that proxies execution is still *signed*, so it still passes a
signer rule unless you add it to the **recommended block rules**. That block list is therefore the
shared hardening task for both technologies.

### Why bypasses exist — the three classes

Every AppLocker bypass you will ever read about reduces to one of three structural gaps in a *default
or lazily-authored* policy. Hold this taxonomy; the walkthroughs are one section each.

```
   The approved list says "these binaries / these locations are fine."
   An attacker with standard-user execution looks for an approved way to run THEIR code:

   (1) TRUSTED LOLBIN       a signed, allowed Microsoft binary that will load and run
                            attacker-controlled script/DLL/managed code on command
                            (rundll32, regsvr32, mshta, msbuild, installutil, ...)   → T1218/T1127/T1216

   (2) WRITABLE ALLOWED     a default PATH rule trusts %WINDIR% / %PROGRAMFILES%, but
       PATH                 standard users can WRITE to certain subfolders of those trees
                            → drop an EXE in an allowed-but-writable dir and it runs

   (3) RULE-COLLECTION GAP  the DLL collection is off (DLLs unrestricted) and the Script
                            collection does not cover every interpreter (HTA, scrobj, ...)
                            → run code through a surface the policy never evaluates
```

## Technique walkthroughs

Each entry states **what** the class is, **why** a default policy lets it through, the **artefact** it
leaves in the AppLocker log, and the **hardening** that closes it. There is no weaponized chain here —
the lab reproduces each class with a benign demonstrator and reads the resulting audit event.

### 1. Trusted LOLBins (T1218 / T1127 / T1216)

**What.** Windows ships dozens of signed binaries whose *legitimate* job includes executing other
code: `rundll32.exe` runs a function exported by a DLL; `regsvr32.exe` runs a registration routine (and
can fetch a remote scriptlet via `scrobj.dll`); `mshta.exe` runs HTA/VBScript/JScript; `msbuild.exe`
compiles and runs inline C# tasks; `installutil.exe`, `regasm.exe`/`regsvcs.exe` run managed assemblies;
`cmstp.exe`, `odbcconf.exe`, `verclsid.exe`, `mavinject.exe` each have a documented proxy path. These
are the **LOLBins** (Living Off the Land Binaries, catalogued by the LOLBAS project).

**Why a default policy allows them.** They live in `C:\Windows\System32`, which the default Executable
path rule (`%WINDIR%\*`) allows, and they are signed by Microsoft, which a publisher rule allows. The
policy sees the *approved binary launching*; it never sees that the binary then runs attacker code,
because that code arrives as an *argument*, a *script*, or a *DLL* the Executable collection does not
evaluate.

**Artefact.** When a LOLBin launches, the Executable collection logs an **8002 (allowed)** event in
`Microsoft-Windows-AppLocker/EXE and DLL` — the LOLBin *ran and was permitted*. In a hardened policy
that denies it, you get **8004 (blocked)** instead. The gap is literally visible as an 8002 for a
binary that has no business running in your environment.

**Hardening.** Add explicit **Deny** rules for the LOLBins you do not need (Deny beats Allow even though
they sit in an allowed path); prefer **publisher rules scoped to the specific products** you actually
use over a blanket `%WINDIR%\*` path allow; and adopt **Microsoft's recommended block rules**, which
enumerate exactly these binaries. For the ones you *do* need (e.g. `rundll32` for the OS), constrain
*where* and *as whom* they may run.

### 2. Writable directories inside allowed paths

**What.** The default rules trust entire trees by path: `%WINDIR%\*` and `%PROGRAMFILES%\*`. But a
**standard user can write to several subdirectories inside those trees** — the classic, Microsoft-
documented examples under `%WINDIR%` include `C:\Windows\Temp`, `C:\Windows\Tasks`,
`C:\Windows\tracing`, `C:\Windows\System32\spool\drivers\color`, `C:\Windows\System32\Microsoft\Crypto\RSA\MachineKeys`,
and several more. Because the path rule says "anything under `%WINDIR%` is allowed," an EXE dropped into
one of those writable subfolders **runs**, even though the attacker only had standard-user write access.

**Why a default policy allows it.** A path rule trusts a *location*, and the location is nominally
inside the allowed tree. The rule cannot tell that this particular subfolder is user-writable; it only
matches the wildcard.

**Artefact.** The dropped EXE launching from the writable subfolder produces an Executable **8002
(allowed)** event whose path is inside `%WINDIR%` — which, to a reviewer, is an unsigned/unknown binary
running from a system directory: a high-signal line once you know to look for it.

**Hardening.** Do not trust directories by wildcard when users can write inside them. Either (a) replace
the broad path rules with **publisher rules** (a dropped unsigned EXE then fails regardless of
location), or (b) keep path rules but add explicit **Deny** path rules for the known user-writable
subfolders, or (c) move to WDAC, where there is no "allowed path" to abuse. Microsoft publishes the list
of writable directories precisely so defenders can deny them.

### 3. Rule-collection gaps: DLLs and un-covered interpreters

**What (DLL gap).** The **DLL collection is disabled by default.** An unconfigured collection restricts
nothing, so **every DLL load on the system is unrestricted** out of the box. An allowed, signed host
process can therefore load an arbitrary unapproved DLL (planted in a writable path, or loaded via a
LOLBin like `rundll32`) and AppLocker never evaluates it.

**What (script/interpreter gap).** The Script collection covers `.ps1 .bat .cmd .vbs .js` — but *not*
every code-bearing surface. `mshta.exe` executing an `.hta`, `regsvr32` pulling a remote `.sct`
scriptlet through `scrobj.dll`, and compiled/managed execution paths (MSBuild inline tasks, InstallUtil)
run code through interfaces the Script collection does not inspect. The policy evaluates the *host EXE*
(collection 1) and then stops.

**Why a default policy allows it.** Enabling the DLL collection has a real performance cost (every DLL
load is checked), so it is off by default and most policies never turn it on. And the Script collection
is defined by *file extension of the script*, so execution that arrives by another route is simply out
of scope.

**Artefact.** The DLL gap is visible by its *absence*: with the collection off, there are **no 8002/8003
events in the EXE-and-DLL log for DLL loads at all** — enable the collection, restart `AppIDSvc`, and DLL
events begin to flow. For scripts, the MSI-and-Script log emits **8005 (allowed)** / **8006 (audit)** /
**8007 (blocked)** for covered extensions, and *nothing* for an interpreter the collection does not
cover — another gap you detect by its silence.

**Hardening.** **Enable the DLL and Script collections** (accept the DLL performance cost on sensitive
hosts, or move to WDAC which enforces DLLs by default); add deny rules for the LOLBins that provide
un-covered interpreters (`mshta`, `regsvr32`'s scriptlet path); and, again, **prefer WDAC** where DLL
enforcement is structural rather than opt-in.

### 4. Enforcement and delivery weaknesses

**What.** Beyond the three content gaps, AppLocker has operational soft spots. **Audit-only looks like
protection but blocks nothing** — a policy left in Audit (common during rollout) stops no attacker.
`AppIDSvc` is a **user-mode service**: a local **administrator** can stop or disable it and thereby
disable enforcement entirely (this is a privilege the attacker must already have — but it is why
application control is not a substitute for not giving out admin). Policies scoped to specific
**user/group SIDs** leave other principals unrestricted. And **hash rules are brittle** — one patch to
an allowed binary changes its hash and the rule stops matching.

**Hardening.** Move to **Enforce** after auditing; monitor the **state and start of `AppIDSvc`** as a
tamper signal; scope rules to the broadest correct principal (usually `Everyone` with targeted denies);
prefer **publisher** over **hash** rules for maintainability; and for environments that cannot tolerate
"admin disables it," use **WDAC with a signed policy**, which an admin cannot simply switch off.

### 5. What WDAC changes (and what it does not)

**What it closes.** WDAC removes classes 2 and 3 structurally: no allowed *paths* to drop into (it is
signer-centric), and **DLLs enforced by default**. A signed policy also removes the "admin stops the
service" weakness.

**What remains.** WDAC does **not** inherently stop trusted LOLBins — a Microsoft-signed proxy binary
satisfies a Microsoft signer rule. The defence is identical in spirit: apply the **recommended block
rules** (Microsoft maintains both an application block list and a *driver* block list) so those signed-
but-dangerous binaries are denied by name/hash within an otherwise signer-trusting policy. WDAC's own
pitfalls are *misconfiguration*: over-broad signer rules, enabling the **ISG**/managed-installer trust
helpers too loosely (reputation or installer-tag trust can admit more than intended), or leaving the
policy in **audit** mode. The lab reasons about WDAC where a bare VM cannot fully enforce it, and is
honest about that boundary.

## Tools reference

All built into Windows Enterprise/Education or freely available; run everything on your own VM. Pin the
versions you test with (record them in Exercise 1). Versions below are the ones this module was
validated against in late 2025 — newer point releases are fine; note what you used.

| Tool | Version | Purpose | One-line example |
|------|---------|---------|------------------|
| AppLocker PowerShell module | built-in (Win 11 Ent 24H2) | Get/Set/Test policy, read effective rules | `Get-AppLockerPolicy -Effective -Xml` |
| `Set-AppLockerPolicy` | built-in | Apply a local policy XML | `Set-AppLockerPolicy -XmlPolicy .\configs\AppLocker-Audit-Default.xml` |
| `Test-AppLockerPolicy` | built-in | Predict allow/deny for a file *without running it* | `Test-AppLockerPolicy -XmlPolicy p.xml -Path C:\x.exe -User Everyone` |
| `Get-AppLockerFileInformation` | built-in | Extract publisher/hash/path for rule authoring | `Get-AppLockerFileInformation -Path C:\Windows\System32\mshta.exe` |
| `AppIDSvc` / `appidtel.exe` | built-in | The enforcement service; `appidtel start` warms it | `Get-Service AppIDSvc` |
| `secpol.msc` / Local Security Policy | built-in | GUI to author rules, pick Enforce/Audit per collection | (GUI) Application Control Policies → AppLocker |
| `Get-WinEvent` | built-in | Read AppLocker operational logs (8002–8025) | `Get-WinEvent -LogName 'Microsoft-Windows-AppLocker/EXE and DLL' -MaxEvents 20` |
| WDAC Wizard + `ConfigCI` module | WDAC Wizard 2.x; `ConfigCI` built-in | Author/convert/deploy WDAC policies | `ConvertFrom-CIPolicy .\policy.xml .\policy.cip` |
| Microsoft recommended block rules | current (Microsoft Learn) | The canonical LOLBin/driver deny list | (reference XML/text) |
| Sysmon | v15.15 (Sysinternals, optional) | Corroborating process-create (Event 1) telemetry | `sysmon -accepteula -i <config>` |
| `csc.exe` | .NET Framework 4.8 | Compile the benign marker demonstrator | `csc /out:BenignMarker.exe .\src\BenignMarker.cs` |

## Common pitfalls

- **Applying a policy with an empty collection and locking yourself out.** A configured Executable
  collection with no Allow rule for Windows/Program Files is default-deny — you can stop the box from
  booting usefully. Always include the default rules; always test in **Audit** first; always snapshot.
- **Trusting Audit-only as protection.** Audit logs what *would* block; it stops nothing. A real policy
  must reach **Enforce**. Exercise 1 makes you read the enforcement state explicitly.
- **Thinking an 8002 is good news.** 8002 means *allowed* — for a LOLBin or an unsigned EXE in a
  writable path, an 8002 is the **gap**, not a success. Read *what* was allowed, not just that logging
  works.
- **Forgetting the DLL collection is off.** "AppLocker is enabled" almost never includes DLL control.
  Unapproved DLLs load freely until you turn the collection on (and pay its perf cost) — or move to WDAC.
- **Using path rules where users can write.** `%WINDIR%\*` and `%PROGRAMFILES%\*` both contain
  user-writable subfolders. Path rules over those trees are the writable-path bypass. Prefer publisher
  rules; deny the known-writable subfolders if you must keep path rules.
- **Not restarting `AppIDSvc` after changing collections.** Enabling the DLL/Script collection or
  swapping the local policy may not take effect until the service re-reads it (and DLL rules apply to
  *new* process loads). Re-check with `Get-AppLockerPolicy -Effective`.
- **Confusing AppLocker reach with WDAC reach.** AppLocker is per-user, user-mode, and admin-stoppable;
  WDAC is system-wide, kernel-enforced, and (signed) admin-resistant. Recommend the right one; do not
  claim AppLocker stops what only WDAC does.
- **Building a real bypass.** You do not need one. Every demonstrator here is a benign marker — the
  deliverable is the *audit event and the tightened rule*, not a working chain. Keep it that way.

## Key takeaways

- Application control inverts the AV question from "known bad?" to "on the approved list?" It is the
  strongest single control because it attacks the one assumption every other module relies on — that a
  process is already running — but it is only as strong as the list.
- **AppLocker** = user-mode `AppIDSvc`, five rule collections (DLL off by default), three conditions
  (publisher > path > hash), three states (Enforce / Audit / Not configured). A *configured* collection
  is default-deny; an *unconfigured* one restricts nothing.
- Three bypass **classes** cover essentially everything: **trusted LOLBins** (signed proxies that run
  your code), **writable allowed paths** (user-writable subfolders of `%WINDIR%`/`%PROGRAMFILES%`), and
  **rule-collection gaps** (DLLs unrestricted, interpreters uncovered). Each leaves a specific audit
  event — often visible as an 8002 *allow* you did not want, or as *silence* where a collection is off.
- **WDAC** closes the writable-path and DLL classes structurally (signer-centric, kernel-enforced, DLLs
  on by default, admin-resistant when signed) but not the LOLBin class — hence Microsoft's **recommended
  block rules** are the shared hardening task for both.
- Hardening is concrete: publisher over path rules, explicit **deny** rules for unneeded LOLBins, remove
  or deny writable allowed paths, enable the DLL and Script collections, reach **Enforce**, and watch
  `AppIDSvc` for tampering.
- Report in terms of *bypass class → audit event → hardening rule → residual risk*, and be explicit
  about what you reproduced versus reasoned (WDAC kernel enforcement is hard to fully exercise on a bare
  nested-virt VM).

## Further reading

Public references only.

- Microsoft, *AppLocker* (overview, rule collections, conditions, enforcement):
  https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/applocker/applocker-overview
- Microsoft, *Understanding AppLocker default rules* and *AppLocker design guide*:
  https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/applocker/understanding-applocker-default-rules
- Microsoft, *Using event viewer with AppLocker* (event IDs 8000–8025):
  https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/applocker/using-event-viewer-with-applocker
- Microsoft, *Application Control for Windows (WDAC / App Control for Business)*:
  https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/appcontrol
- Microsoft, *Microsoft recommended block rules* and *recommended driver block rules*:
  https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/design/applications-that-can-bypass-appcontrol
- Microsoft, *Files and folders that AppLocker and App Control should block / writable directories under
  the Windows folder* (path-rule guidance):
  https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/applocker/
- LOLBAS Project, *Living Off The Land Binaries, Scripts and Libraries*: https://lolbas-project.github.io/
- MITRE ATT&CK: **T1218** *System Binary Proxy Execution* (incl. .003 CMSTP, .004 InstallUtil, .005
  Mshta, .007 Msiexec, .009 Regsvcs/Regasm, .010 Regsvr32, .011 Rundll32, .012 Verclsid, .013 Mavinject,
  .014 MMC), **T1127** *Trusted Developer Utilities Proxy Execution* (.001 MSBuild), **T1216** *System
  Script Proxy Execution*. https://attack.mitre.org/techniques/T1218/

## Detection and mitigation

This is the heart of the module: for each bypass class, the artefact, the data source, the rule that
closes it, and the hardening posture. Everything here is derived from the mechanisms above, and the lab
produces each audit event against a benign demonstrator so you have seen it before you put it in a
report.

### AppLocker / WDAC audit logging

AppLocker writes to four operational logs under **`Applications and Services Logs ▸ Microsoft ▸ Windows
▸ AppLocker`**. The event IDs are the core telemetry — know them cold:

| Log | Allowed | Audited (*would* block) | Blocked (Enforce) |
|-----|---------|-------------------------|-------------------|
| **EXE and DLL** | **8002** | **8003** | **8004** |
| **MSI and Script** | **8005** | **8006** | **8007** |
| **Packaged app-Execution** | **8020** | **8021** | **8022** |
| **Packaged app-Deployment** | 8023 | 8024 | 8025 |

Reading them: in **Audit-only**, an **8003/8006** says "this would have been blocked" — your to-review
list for Enforce. An **8002/8005** for a LOLBin or for an unsigned binary in a writable path is a **gap**
your policy does not cover. The **absence** of any DLL events means the DLL collection is off. After
hardening and switching to Enforce, the same demonstrator should produce **8004/8007** (blocked).

WDAC logs to **`Microsoft ▸ Windows ▸ CodeIntegrity/Operational`** (and the AppLocker *MSI and Script*
log for script enforcement), with **3076** (audit: would block) and **3077** (enforce: blocked) as the
headline events — the direct analogues of AppLocker's 8003/8004 at the kernel layer.

### Detections and hardening, by bypass class

| Bypass class | Artefact | Data source | Rule / hardening | Residual risk / false positives |
|--------------|----------|-------------|------------------|----------------------------------|
| Trusted LOLBins (T1218/T1127/T1216) | LOLBin runs → **8002**; odd parent/args | AppLocker EXE log; Sysmon Event 1 | Add **deny** rules for unneeded LOLBins; adopt Microsoft **recommended block rules**; scope `rundll32` etc. by publisher + context | Some LOLBins are load-bearing (`rundll32`, `msiexec`) — deny selectively; legitimate admin use is a FP source |
| Writable allowed paths | unsigned/unknown EXE runs from a `%WINDIR%`/`%PROGRAMFILES%` subfolder → **8002** | AppLocker EXE log | Replace path rules with **publisher** rules; or **deny** the known user-writable subfolders | Software that legitimately writes under Program Files at runtime (baseline it) |
| DLL-rule gap | **no** 8002/8003 for DLL loads until the collection is enabled | AppLocker EXE-and-DLL log (by its silence) | **Enable the DLL collection** (accept perf cost) or move to **WDAC** (DLLs on by default) | Enabling DLL rules can break poorly-signed apps — audit first; perf impact on busy hosts |
| Script/interpreter gap | script via covered ext → **8005/8006**; uncovered interpreter → *silence* | AppLocker MSI-and-Script log; Sysmon | **Enable the Script collection**; **deny** `mshta`, `regsvr32` scriptlet path; prefer WDAC | HTA-based line-of-business apps (rare, baseline) |
| Enforcement/delivery | policy stuck in Audit; `AppIDSvc` stopped | `Get-AppLockerPolicy -Effective`; Service state | Reach **Enforce**; monitor `AppIDSvc` start/stop; **WDAC signed policy** to resist admin disable | Admin already required to stop the service — defence-in-depth, not a sole control |

### Microsoft recommended block rules

Both AppLocker and WDAC share a maintained list of signed binaries that must be explicitly denied
because they can proxy execution around a signer/path trust — the LOLBins above plus others (`bginfo`,
`cdb`, `csi`, `dnx`, `msbuild`, `rcsi`, `wmic`, and so on), and a separate **recommended driver block
list** that HVCI/App Control enforces. Importing this list is the single highest-value hardening step
after the default rules, because it directly neutralises bypass class 1 for *both* technologies.

### MITRE ATT&CK mapping

The LOLBin class maps to **T1218 System Binary Proxy Execution** and its sub-techniques
(`.003`–`.014`), **T1127 Trusted Developer Utilities Proxy Execution** (`.001` MSBuild), and **T1216
System Script Proxy Execution**. Report each blocked/audited LOLBin against its sub-technique ID so the
blue team can tie the AppLocker/WDAC rule to a known adversary behaviour and track coverage.

### Honest limits of the lab

- **AppLocker enforcement needs Enterprise/Education.** On Windows Pro you can *author* policy but not
  *enforce* it. Use an Enterprise evaluation VM; if you only have Pro, you can still read rules and reason
  about outcomes with `Test-AppLockerPolicy`, but you cannot reproduce the 8004/8007 blocks.
- **WDAC is only partly reproducible on a bare nested-virt VM.** Kernel code-integrity enforcement,
  signed-policy admin-resistance, HVCI-backed driver blocking and managed-installer/ISG trust depend on
  hardware and signing infrastructure a lab VM may not fully expose. You will author and *audit* a WDAC
  policy (3076 events) and reason about enforcement; the signed-policy and HVCI guarantees are described,
  not fully exercised. Record what your VM actually supports.
- **Every demonstrator is benign.** The LOLBin invocations run a marker-writing stub, not a payload; the
  "unauthorized" EXE in a writable path just prints and exits. The deliverable is the audit event and the
  hardened rule — never a reusable bypass.
