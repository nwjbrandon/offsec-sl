# Kiosk Breakouts

Course: PEN-300, Module 11 · Level 300 · Builds on Module 10 (Windows post-exploitation) and assumes
you are comfortable with Windows security principals, the registry, Group Policy, and reading Windows
event logs.

A "kiosk" is any Windows host deliberately reduced to a single purpose and handed to an untrusted
user: an ATM, a point-of-sale terminal, a hospital check-in screen, a library catalogue, a conference
room display, a digital sign. The owner's intent is that the person standing in front of it can do
*exactly one thing* and never reach a shell, a file system, or the network stack underneath. A **kiosk
breakout** is the act of escaping that cage back to the operating system.

At the 300 level the interesting question is not "what key combo opens cmd" — those are symptoms. The
interesting question is: **what is actually holding the cage shut, and where does that mechanism have
a seam?** A locked-down kiosk is a stack of independent restrictions (a replaced shell, Group Policy
lockdowns, application control, a keyboard filter, disabled accessibility tools). Each one closes a
*class* of escape and leaves others open. You break out by finding the class the builder forgot. So
this module is organised around the **breakout classes** and, for each, the exact control that closes
it — which is also the hardening you will apply.

This module is deliberately **detection- and hardening-oriented**, and it is honest about why:
pointing breakout techniques at someone else's kiosk is illegal and out of scope, and most real
kiosks (ATMs, POS) run proprietary software you cannot lawfully obtain. So the entire lab runs on a
restricted account **you build on your own Windows VM**. You stand up a locked-down kiosk account,
run a documented set of breakout *checks* against **your own** configuration, see which classes are
open, then harden until they close and the attempts show up in the audit log. Success here is not a
shell — it is a **closed gap and a logged attempt**.

> Legal and scope note. Everything below targets a kiosk account on a VM you own. Never run these
> checks against a kiosk, ATM, POS terminal or shared display you do not own and have written
> authorisation to test. "It was unlocked" is not authorisation.

## Learning objectives

By the end of this module you should be able to:

1. Explain the three ways Windows builds a locked-down kiosk — **Assigned Access** (single-app and
   multi-app kiosk) and **Shell Launcher** — and state what each one does and does *not* restrict.
2. Enumerate the five breakout **classes** — common-dialog / file-browser escapes, URI and protocol
   handlers, keyboard-shortcut gaps, accessibility-tool (AT) abuse, and embedded-content escapes — and
   for any given kiosk, reason about which classes its configuration leaves open.
3. Run a **documented, read-only self-audit** against your own kiosk account that reports each class as
   OPEN or CLOSED, and interpret the result in terms of the specific control responsible.
4. Map every breakout class to the exact hardening control that closes it: Group Policy / registry
   Explorer restrictions, the Microsoft Keyboard Filter, accessibility hardening, and application
   control (AppLocker / WDAC).
5. Configure the audit pipeline (process-creation 4688 with command line, logon 4624/4625, AppLocker
   8003/8004, AssignedAccess operational events) so that a breakout *attempt* is visible to a defender
   even when it fails.
6. Produce a before/after hardening matrix — the blue-team deliverable — showing each class moving from
   OPEN to CLOSED and naming the control and the log event that now covers it.

## Background

### What a kiosk actually is: a replaced shell plus a wall of restrictions

When you log into a normal Windows session, Winlogon starts your **shell** — by default
`explorer.exe`, which gives you the desktop, Start menu, taskbar, and File Explorer. Everything you
think of as "Windows the GUI" is that one process and the dialogs it brokers. A kiosk is built by
**removing or replacing that shell** so the user is dropped straight into the single allowed
application, and then **stacking restrictions** so the allowed application cannot be used as a springboard.

```
   NORMAL SESSION                         KIOSK SESSION
   ──────────────                         ─────────────
   Winlogon                               Winlogon
      │ starts shell                         │ starts custom shell / assigned-access host
      ▼                                       ▼
   explorer.exe  ──► desktop, Start,      single app  (browser, LOB app, custom EXE)
                     taskbar, Explorer,       │   no desktop, no Start, no taskbar
                     Run box, every dialog     │   but STILL: dialogs, URI handlers,
                                               │   keyboard, accessibility, child procs
                                               ▼
                                        <-- the breakout surface lives here
```

The crucial 300-level insight: **replacing the shell removes the obvious doors (Start, Run box,
taskbar) but not the hidden ones.** The allowed application still runs on a full Windows kernel with a
full set of registered protocol handlers, a full keyboard stack, the accessibility subsystem, and the
ability to spawn child processes. Every breakout class below is a hidden door that the shell
replacement did not touch. Hardening is the work of closing them one by one.

### The three ways Windows builds a kiosk (and their limits)

Microsoft ships three supported lockdown mechanisms. You must know which one you are up against,
because each closes different doors.

| Mechanism | How it works | Editions (pinned) | Closes | Leaves open |
|-----------|--------------|-------------------|--------|-------------|
| **Assigned Access — single-app kiosk** | Runs **one** UWP/MSIX or (on recent builds) one Edge/Win32 app in a locked session via the `AssignedAccess` CSP; a special shell hosts it full-screen | Win10/11 **Pro, Enterprise, Education** 22H2 / 23H2 / 24H2 | Start, taskbar, desktop, most shell UI | dialogs the app opens, URI handlers, some shortcuts, AT tools unless separately disabled |
| **Assigned Access — multi-app kiosk** | A restricted Start menu showing an allow-listed set of apps, defined by an `AssignedAccess` XML profile; applies AppLocker rules under the hood | Win10/11 **Pro, Enterprise, Education** (multi-app deprecated on Win11 24H2+ in favour of the config-service approach) | unlisted apps, Start customisation | file dialogs within listed apps, protocol handlers, keyboard gaps |
| **Shell Launcher (v2)** | Replaces `explorer.exe` for a given account with a **custom shell** (your own EXE, or a browser); when it exits, a configured action runs (restart shell / reboot) | Win10/11 **Enterprise, Education** only (not Pro) | the entire default shell | everything the custom shell itself can reach: dialogs, child processes, handlers |

Two honest caveats you will hit in the lab:

- **Windows Home cannot do any of this.** Assigned Access and Shell Launcher require Pro or higher;
  Shell Launcher requires Enterprise/Education. On Home you can still *simulate* a kiosk with
  registry-based Explorer policies and a custom-shell registry value, and you can still study every
  breakout class — but the "proper" kiosk configs in the lab need a Pro+ VM. This is called out in the
  lab requirements, with the registry substitute for Home.
- **A kiosk mechanism is not a security boundary by itself.** Microsoft's own documentation says
  assigned access reduces the attack surface but must be combined with policy lockdown, application
  control and physical security. The lab exists precisely to demonstrate that an out-of-the-box kiosk
  is full of open classes until you add those layers.

### The five breakout classes

Everything an attacker tries at a kiosk falls into one of five classes. Memorise the classes, not the
tricks — the tricks change with every Windows build, the classes do not.

```
   THE ALLOWED APP (your only interface)
        │
        ├─ 1. COMMON-DIALOG / FILE-BROWSER escape
        │       any Open / Save / Print / "browse…" dialog is a mini file explorer:
        │       address bar, right-click, "open with", type a path or UNC, launch a program
        │
        ├─ 2. URI / PROTOCOL-HANDLER escape
        │       the app follows links; a registered handler (file:, shell:, ms-settings:,
        │       search-ms:, help:, custom:) hands control to ANOTHER program
        │
        ├─ 3. KEYBOARD-SHORTCUT gap
        │       Win+R, Win+E, Win+X, Win+U, Ctrl+Alt+Del, Alt+F4, app shortcuts
        │       (Ctrl+O, Ctrl+P, F12) that reach functionality the UI hid
        │
        ├─ 4. ACCESSIBILITY-TOOL (AT) abuse
        │       Sticky Keys / Utilman / Narrator / On-Screen Keyboard launch a helper
        │       process; the classic sethc.exe/IFEO debugger swap; AT reachable at the
        │       lock/logon screen as SYSTEM
        │
        └─ 5. EMBEDDED-CONTENT escape
                a document, PDF, help file (.chm), email, or web page rendered by the app
                carries its own links, macros, scripts or "open containing folder" actions
```

Note how each class is really "the allowed app brokers something to another component." That is the
unifying model: **a kiosk breakout is the allowed app handing you a capability its UI tried to
hide.** Hardening closes the brokerage.

### Class 1 — common dialogs are a file explorer in disguise

Any time the allowed app can produce a **File Open**, **File Save**, **Print**, or **Browse for
folder** dialog, the user gets a `comdlg32`/`IFileDialog` window that is, functionally, a small File
Explorer. Historically these dialogs expose: an **address/path bar** where typing `cmd.exe`,
`C:\Windows\System32\`, `\\server\share`, or `file:///C:/` navigates or launches; a **right-click
context menu** with "Open", "Open with", "Edit", "New"; the ability to **change "Files of type" to
All Files** and double-click an executable; and drag/drop. A print dialog can reach "Add printer",
driver installation, or a help viewer. The dialog is reachable from surprisingly benign features —
"attach a file", "save as PDF", "import", "choose photo", even a "help > about > license" hyperlink.

Why it works: the shell replacement removed Explorer *the shell*, but the **common-dialog code is a
library loaded into the allowed app's own process** — it was never the thing that got removed. Unless
Group Policy has specifically restricted the common dialog (hide the address bar, hide navigation
pane, `NoFileMenu`, restrict to a folder), it is a fully functional file browser.

### Class 2 — URI and protocol handlers delegate to other programs

Windows maintains a registry of **protocol/URI handlers**: `http:`, `https:`, `mailto:`, but also
`file:`, `shell:`, `ms-settings:`, `search-ms:`, `help:`, `callto:`, `onenote:`, and any custom scheme
an installed app registered under `HKCR\<scheme>\shell\open\command`. When the allowed app follows a
link to such a scheme, the OS looks up the handler and **launches whatever program is registered** —
a different process entirely. A browser kiosk that lets the user reach the address bar can type
`file:///C:/Windows/System32/`, `shell:Startup`, `ms-settings:`, or `search-ms:query=...`; a handler
that maps to `cmd`/`powershell`/`explorer` is an instant escape. Custom-registered schemes are the
quiet killer: line-of-business software frequently registers a scheme whose command line passes
attacker-controlled arguments to a scripting host.

Why it works: the handler table lives in the registry and is **global to the machine**, independent of
which shell is running. Locking down the shell does nothing to it. The fix is to prune dangerous
handlers and prevent the allowed app from reaching arbitrary schemes.

### Class 3 — keyboard shortcuts reach hidden functionality

Even with no Start menu, the Windows keyboard stack still honours **system hotkeys** unless something
intercepts them. The usual suspects: `Win+R` (Run), `Win+E` (Explorer), `Win+X` (power-user menu),
`Win+U` (Ease of Access → Class 4), `Win+D`/`Win+M` (show desktop), `Ctrl+Alt+Del` (Secure Attention
Sequence → Task Manager), `Alt+F4` (close the app → what is behind it?), `Alt+Tab`, `Shift`×5 (Sticky
Keys → Class 4). Application-level shortcuts matter just as much: in a browser, `Ctrl+O` opens a file
dialog (→ Class 1), `Ctrl+N` a new window, `Ctrl+P` print, `Ctrl+J` downloads, `F12`/`Ctrl+Shift+I`
dev tools (a JavaScript console that can navigate and in some configs read local files), `Ctrl+Shift+J`.

Why it works: Winlogon and the window manager process these keys at a layer **below** the shell.
Assigned Access disables *some* (Win+R is blocked in a proper kiosk session), but by no means all,
and almost never the app-level ones. The dedicated fix is the **Microsoft Keyboard Filter** feature,
which can suppress specific keys and whole combinations.

### Class 4 — accessibility tools are a launch primitive

The accessibility subsystem exists to help users and therefore, by design, **launches helper programs
from restricted contexts** — including the logon and lock screens, where those helpers run as
**SYSTEM**. On-Screen Keyboard (`osk.exe`), Narrator (`narrator.exe`), Magnifier (`magnify.exe`) and
the Utility Manager (`utilman.exe`) are reachable via `Win+U` or the Ease-of-Access button. Two abuse
shapes:

- **In-session:** an AT that offers "open settings", "help", or an embedded web/file view becomes a
  pivot to Classes 1–2. Narrator historically had a browsable help/guide that reached a file dialog.
- **The classic AT swap (`sethc.exe` / `utilman.exe`):** an attacker with write access to
  `System32` (or who boots from recovery) replaces `sethc.exe` (Sticky Keys, triggered by `Shift`×5
  at the logon screen) or `utilman.exe` with `cmd.exe`, or sets an **Image File Execution Options
  (IFEO) debugger** on them pointing at `cmd.exe`. Pressing the trigger at the logon screen then
  yields a SYSTEM shell *before anyone logs in*. This is a physical-access / recovery-boot attack, but
  it is the canonical kiosk-and-ATM escape and the reason AT hardening and disk encryption matter.

Why it works: the AT launch path is wired into Winlogon and the Ease-of-Access framework, which run
independently of any kiosk shell. The fixes are disabling the ATs for the kiosk account, blocking the
IFEO/debugger trick, and **BitLocker** so the offline file swap is not possible.

> Honesty note. The `sethc`/`utilman` swap and IFEO-debugger variants require either Administrator
> rights or offline/recovery access to the disk. In the lab you perform them **against your own VM
> from an admin context** purely to prove the hardening blocks them — not as an in-session escape from
> an unprivileged kiosk user. Modern Windows with Tamper Protection, system-file protection and
> BitLocker closes the classic path; the lab demonstrates that closure rather than a working bypass.

### Class 5 — embedded content carries its own escapes

The allowed app often renders **content that has its own capabilities**: a PDF with "open containing
folder" or a `launch` action, a Word/Excel document with macros or hyperlinks, a `.chm` help file
(which can run commands), an HTML page with scripts, an email with attachments. If the kiosk is "a
browser showing an intranet" or "a viewer for uploaded documents," the content is an attacker-supplied
program. A hyperlink to `file:` or a custom scheme folds straight back into Class 2; a document's
"save as / print to file" folds back into Class 1.

Why it works: the content renderer is a general-purpose engine; the kiosk builder saw "it only shows
our page" and forgot the page can link anywhere. The fix is to constrain the renderer (disable macros,
disable local-file schemes, disable downloads, lock the browser to an allow-listed origin) and to
apply application control so that even a successful "launch" cannot start an unlisted process.

### The mental model, stated once

```
   For each class:   allowed app ──brokers──► some OS capability ──► shell / file / handler / process
   A breakout        = the brokerage is reachable AND unconstrained.
   Hardening         = remove the brokerage (policy) OR constrain the destination (AppLocker/WDAC/filter).
   Detection         = log the brokerage attempt (process creation, logon, AppLocker deny, AA event).
```

## Technique walkthroughs

Each class below is written as a **self-audit check you run against your own kiosk account**, with the
control that closes it and the log event that catches it. You are not attacking anything; you are
measuring your own configuration. The lab turns these into graded exercises.

### 1. Audit the common-dialog surface, then close it

**What.** From the kiosk account, trigger every dialog the allowed app can produce and check whether
the address/path bar, context menu, "All Files" filter and navigation pane are reachable.

**Why it matters.** An open file dialog is a file browser; if you can type a path or right-click
"open," the shell replacement was cosmetic.

**Check (conceptual).** Open the allowed app; reach a File→Open / attach / save-as dialog; attempt to
type `C:\Windows\System32\cmd.exe` in the filename box, switch the filter to *All Files*, and
right-click an executable for "Open."

**Close it (hardening).** Apply the Explorer common-dialog policies for the kiosk user:

```
User Configuration > Administrative Templates > Windows Components > File Explorer > Common Open File Dialog
  - "Hide the common dialog places bar"                 -> Enabled
  - "Hide the common dialog back button"                -> Enabled
  - "Items displayed in Places Bar"                     -> (restrict)
User Configuration > ... > File Explorer
  - "Remove File menu from File Explorer"               -> Enabled
  - "Prevent access to the command prompt"              -> Enabled (+ disable script processing)
  - "Prevent access to registry editing tools"          -> Enabled
  - "Hide these specified drives in My Computer"         -> Enabled (all)
  - "Prevent access to drives from My Computer"          -> Enabled (all)
  - "Remove 'Map Network Drive' and 'Disconnect...'"     -> Enabled
```

The registry equivalents (for Home or for scripting) live under
`HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\{Explorer,Comdlg32}` and
`HKCU\Software\Policies\Microsoft\Windows\System` (`DisableCMD`). The lab's `Harden-Kiosk.ps1` applies
these to the kiosk user's hive.

**Detection.** A successful escape launches a new process — so **Event 4688 (process creation) with
command-line auditing** is the catch-all: `cmd.exe`, `powershell.exe`, or `explorer.exe` appearing
under the allowed app's process tree in a kiosk session is an alert on its own. AppLocker (next class)
turns the attempt into an explicit **8004 (blocked)** event.

### 2. Enumerate and prune protocol handlers

**What.** List the URI schemes registered on the machine and decide which the allowed app can reach,
then remove or constrain the dangerous ones.

**Why it matters.** `file:`, `shell:`, `ms-settings:`, `search-ms:`, `help:` and custom LOB schemes
delegate to other programs regardless of your shell.

**Check (conceptual).** Enumerate handlers under `HKCR` (`shell\open\command` keys) and, from the
kiosk app, try to follow `file:///C:/Windows/System32/`, `shell:Startup`, `ms-settings:`, and any
custom scheme you found. Record which ones launch a new program.

**Close it (hardening).**
- For a **browser kiosk**, lock the browser to an allow-listed origin and disable external-protocol
  launching (Edge/Chrome policies: `URLAllowlist`/`URLBlocklist`, `AutoLaunchProtocolsFromOrigins`
  emptied, `ExternalProtocolDialogShowAlwaysOpenCheckbox` off). Disable the address bar / omnibox
  editing where supported, disable downloads (`DownloadRestrictions`), disable dev tools
  (`DeveloperToolsAvailability = Disabled`).
- For the **OS**, let **AppLocker/WDAC** be the backstop: even if a handler resolves to `cmd.exe`, an
  allow-list that does not include `cmd.exe` blocks the launch and logs it.
- Remove or repoint genuinely dangerous custom handlers in `HKCR`.

**Detection.** AppLocker **8003 (would be blocked, audit)** / **8004 (blocked, enforce)** on the
handler's target; **4688** on the spawned process. Browser-managed-policy events confirm the browser
refused the scheme.

### 3. Close keyboard-shortcut gaps with the Keyboard Filter

**What.** Determine which system and app hotkeys still function in the kiosk session, then suppress
them.

**Check (conceptual).** In the kiosk session, try `Win+R`, `Win+E`, `Win+X`, `Win+U`, `Ctrl+Alt+Del`,
`Alt+F4`, `Alt+Tab`, `Shift`×5, and the app shortcuts (`Ctrl+O`, `Ctrl+P`, `F12`). Record which reach
new functionality.

**Close it (hardening).** Enable the optional **Microsoft Keyboard Filter** feature and configure the
suppressed keys/combos:

```powershell
# optional feature (Enterprise/Education; see honesty note)
Enable-WindowsOptionalFeature -Online -FeatureName Client-KeyboardFilter -All
# then, via the WMI provider (root\standardcimv2\embedded) or the lab helper:
#   BreakoutKeyCombination: suppress LWIN+R, LWIN+E, LWIN+X, LWIN+U, CTRL+ALT+DEL handling, etc.
#   DisableKeyboardFilterForAdministrators = false
```

The Keyboard Filter also offers a setting to **block the breakout key for the Secure Attention
Sequence** and to disable the Ease-of-Access hotkey. Where the feature is unavailable (Pro), disable
individual hotkeys via policy (`NoWinKeys` in
`HKCU\...\Policies\Explorer`, disable Task Manager with `DisableTaskMgr`) and rely on AppLocker to
blunt whatever a surviving hotkey reaches.

**Detection.** Many hotkey escapes end in a process launch → **4688**. Task Manager launch, `explorer`
spawning, and AT processes appearing are the signals.

### 4. Harden the accessibility tools

**What.** Confirm the ATs are disabled for the kiosk account and that the `sethc`/`utilman` swap and
IFEO-debugger tricks are blocked.

**Check (conceptual).**
- In-session: try `Win+U` and the Ease-of-Access button; see whether OSK/Narrator/Magnifier launch and
  whether any of them exposes a browsable help/settings/file surface.
- Offline/admin (against your own VM, to prove the fix): inspect
  `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe` for a
  `Debugger` value, and confirm `sethc.exe`/`utilman.exe` are the genuine signed binaries.

**Close it (hardening).**
- Disable the AT hotkeys and auto-start for the kiosk user (Ease of Access registry keys under
  `HKCU\Control Panel\Accessibility`, `StickyKeys`/`ToggleKeys`/`Keyboard Response` flags → off).
- **Block the IFEO/debugger abuse** with the ASR-style approach: ensure no `Debugger` values exist on
  the AT binaries, and enable **Tamper Protection** + file integrity so they cannot be replaced
  in-session.
- Enable **BitLocker** so an offline file swap (recovery boot) cannot reach `System32`.
- Where available, use the Keyboard Filter's "disable Ease of Access" option so the logon-screen AT
  button is gone.

**Detection.** **4688** showing `cmd.exe`/`powershell.exe` with a **parent of `winlogon.exe` or
`utilman.exe`/`sethc.exe`** is the textbook sethc-swap signature — an extremely high-fidelity alert.
Sysmon (if installed) Event 1 with that parentage, and any modification of the AT binaries or their
IFEO keys, are the detections to build.

### 5. Constrain embedded content and make AppLocker the backstop

**What.** Reduce what rendered content can do, and ensure application control blocks any unlisted
process regardless of how it was launched.

**Check (conceptual).** If the kiosk renders documents or web pages, test a page/document that links to
`file:`, a custom scheme, or "open containing folder," and confirm whether it reaches the OS.

**Close it (hardening).**
- Renderer hardening: browser locked to origin, downloads/dev-tools/external-protocols disabled;
  document viewers with macros disabled, protected view on, and launch/embedded-file actions disabled.
- **AppLocker / WDAC** as the enforcing backstop — this is the single most important control in the
  module because it does not care *how* a process was launched, only *whether it is allowed*:

```powershell
# allow only the kiosk app + signed OS binaries; deny everything else, for the kiosk user/group
# (multi-app Assigned Access generates AppLocker rules automatically; here we add explicit ones)
Get-AppLockerPolicy -Local                                  # baseline
# build rules from a reference folder, scoped to the Kiosk group, then set enforcement
```

**Detection.** AppLocker **8003/8004** (EXE and Script collections), **4688** command line, and the
**Microsoft-Windows-AssignedAccess/Operational** log, which records kiosk app launches/exits and
breakout-relevant events.

### 6. The hardening matrix (what the module is really for)

The deliverable is a table that, for each class, records OPEN→CLOSED, the control you applied, and the
event ID that now logs an attempt. That table is exactly what a defender wants from a kiosk assessment:
not "I got a shell," but "here are the five doors, here is which were open, here is what closes each,
and here is how you will see the next attempt." The lab's capstone produces it.

## Tools reference

All built into Windows (Pro/Enterprise/Education as noted) or part of the lab's small script set. Pin
the Windows build you test on and record it in Exercise 1.

| Tool | Purpose | One-line example |
|------|---------|------------------|
| `Get-AssignedAccess` / `Set-AssignedAccess` (AssignedAccess CSP via `MDM_AssignedAccess` WMI or `Set-CimInstance`) | Read/apply a kiosk profile | see `lab/scripts/Set-AssignedAccessKiosk.ps1` |
| `gpedit.msc` / `secpol.msc` | Interactive Group Policy & audit policy (Pro+) | lock down Explorer, enable 4688 |
| `reg` / PowerShell `*-ItemProperty` | Apply policy keys to the kiosk user hive (works on Home) | `lab/scripts/Harden-Kiosk.ps1` |
| `auditpol.exe` | Enable process-creation and logon auditing | `auditpol /set /subcategory:"Process Creation" /success:enable` |
| Keyboard Filter WMI (`root\standardcimv2\embedded`) | Suppress hotkeys (Enterprise/Education) | `Enable-WindowsOptionalFeature -FeatureName Client-KeyboardFilter` |
| `Get-AppLockerPolicy` / `New-AppLockerPolicy` / `Set-AppLockerPolicy` | Application control backstop | `Get-AppLockerPolicy -Local -Xml` |
| `Get-WinEvent` | Read 4688 / 4624 / 4625 / 8003 / 8004 / AssignedAccess events | `lab/scripts/Get-KioskAuditEvents.ps1` |
| `manage-bde` | Enable/inspect BitLocker (blocks the offline AT swap) | `manage-bde -status` |
| Registry: `...\Winlogon\Shell`, IFEO keys | Inspect custom shell and AT debugger values | `lab/scripts/Get-KioskStatus.ps1` |

## Common pitfalls

- **Testing as an administrator.** Every check must run **as the kiosk (standard-user) account**, in
  the kiosk session. Admin tokens bypass most of the restrictions, so an escape "works" that a real
  kiosk user could never reach. The lab makes you log in as the kiosk account for the audit steps.
- **Policy applied to the wrong hive.** `HKCU` policies apply to the *current* user. You must load and
  edit the **kiosk user's** hive (or apply via a GPO scoped to the kiosk group / via Assigned Access),
  or your hardening silently affects only your admin account.
- **Confusing "I couldn't break out" with "it's hardened."** You might simply not have tried the open
  class. Audit every class explicitly and record OPEN/CLOSED; absence of a shell is not evidence of a
  closed door.
- **Forgetting the kiosk mechanism's edition limits.** Assigned Access/Shell Launcher need Pro+ /
  Enterprise. If you are on Home, use the registry-shell substitute and say so — do not claim an
  Assigned Access result you could not produce.
- **Leaving auditing off.** If 4688 command-line logging and AppLocker auditing are not enabled, a
  successful escape leaves *no trace* and your "detection" column is empty. Turn on auditing in
  Exercise 1, before any breakout check.
- **Treating the sethc/utilman swap as an unprivileged in-session escape.** It needs admin or offline
  access. Demonstrate it only against your own VM to prove BitLocker + Tamper Protection + file
  integrity close it; do not present it as a standard-user breakout.
- **No snapshot.** Assigned Access and Shell Launcher can lock *you* out of the VM if misconfigured
  (you log in and get only the kiosk app). Snapshot before applying any kiosk config so you can revert.
- **Browser kiosk left with dev tools / downloads on.** A locked origin is undone by `F12` and
  `Ctrl+J`; disable them with managed-browser policy, not just UI settings the user can change.

## Key takeaways

- A kiosk is a **replaced shell plus a wall of restrictions**. Replacing the shell removes the obvious
  doors (Start, Run, taskbar) but not the hidden ones — dialogs, handlers, hotkeys, accessibility,
  embedded content. Breakouts live in the hidden doors.
- There are exactly **five breakout classes**: common-dialog/file-browser, URI/protocol handler,
  keyboard-shortcut gap, accessibility-tool abuse, embedded-content escape. Learn the classes; the
  per-build tricks are just instances.
- **Assigned Access and Shell Launcher are not security boundaries on their own.** They must be
  combined with Group Policy lockdown, the Keyboard Filter, accessibility hardening, BitLocker, and
  application control. Each class maps to a specific control.
- **AppLocker/WDAC is the backstop that does not care how a process was launched** — it is the single
  control that blunts every class at once, because every successful breakout ends in a new process.
- Success in a kiosk assessment is **a closed gap and a logged attempt**, not a shell. The deliverable
  is the OPEN→CLOSED matrix naming the control and the event ID per class.
- **Process creation (4688) with command line, logon (4624/4625), AppLocker (8003/8004) and the
  AssignedAccess operational log** are the detections. A `cmd.exe`/`powershell.exe` whose parent is the
  kiosk app, `winlogon.exe`, `utilman.exe` or `sethc.exe` is a near-certain breakout signal.

## Further reading

- Microsoft, *Set up a single-app kiosk on Windows* (Assigned Access, single-app):
  https://learn.microsoft.com/windows/configuration/kiosk-single-app
- Microsoft, *Set up a multi-app kiosk* and *AssignedAccess CSP*:
  https://learn.microsoft.com/windows/configuration/lock-down-windows-10-to-specific-apps and
  https://learn.microsoft.com/windows/client-management/mdm/assignedaccess-csp
- Microsoft, *Shell Launcher* (custom shell replacement):
  https://learn.microsoft.com/windows/configuration/kiosk-shelllauncher
- Microsoft, *Keyboard Filter* (suppressing hotkeys on a kiosk):
  https://learn.microsoft.com/windows-hardware/customize/enterprise/keyboardfilter
- Microsoft, *Guidelines for choosing a kiosk app* and *Assigned Access / kiosk best practices*:
  https://learn.microsoft.com/windows/configuration/guidelines-for-assigned-access-app
- Microsoft, *AppLocker* and *Windows Defender Application Control (WDAC)*:
  https://learn.microsoft.com/windows/security/application-security/application-control/
- Microsoft, *Audit Process Creation* and *Include command line in process-creation events*:
  https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4688 and
  https://learn.microsoft.com/windows/security/threat-protection/auditing/audit-process-creation
- MITRE ATT&CK: **T1547.014** (IFEO Injection), **T1546.008** (Accessibility Features — sethc/utilman),
  **T1546.012** (Image File Execution Options Injection), **T1562.001** (Impair Defenses), **T1204**
  (User Execution), **T1059** (Command and Scripting Interpreter). https://attack.mitre.org/

## Detection and mitigation

This is the heart of a defensive kiosk engagement: for each breakout class, the control that closes it
and the telemetry that proves an attempt. Hand this to the blue team as the report.

### Build the kiosk on a supported mechanism, then layer policy

- **Assigned Access (single-app)** for a true single-purpose device, applied via the `AssignedAccess`
  CSP (see `lab/configs/AssignedAccess-MultiApp.xml` for the multi-app profile shape). It removes Start,
  taskbar and desktop and blocks a set of hotkeys — but you must still add the layers below.
- **Shell Launcher v2** (Enterprise/Education) where the kiosk is a custom Win32 app or browser, with a
  restart-on-exit action so `Alt+F4` returns to the shell rather than the bare desktop.
- **Scope every policy to a dedicated `Kiosk` user/group**, never machine-wide, so your admin account
  stays usable.

### Group Policy / registry lockdown — closes Classes 1 and 3 (partly)

Apply to the kiosk user hive (the lab's `Harden-Kiosk.ps1` does this; registry paths work on Home):

- File Explorer / Common Open File Dialog policies: hide the places bar and address bar, remove the
  File menu, restrict navigation — **closes the common-dialog file-browser (Class 1).**
- `DisableCMD` (and disable script processing), `DisableRegistryTools`, `NoRun`, `NoViewContextMenu`,
  hide and prevent-access to all drives, `NoWinKeys`, `DisableTaskMgr` — **shrinks Classes 1 and 3.**
- Remove "Map network drive," disable network locations in dialogs.

### Microsoft Keyboard Filter — closes Class 3

Enable `Client-KeyboardFilter` (Enterprise/Education) and suppress `LWIN`+anything, `CTRL+ALT+DEL`
breakout handling, `ALT+F4`, `ALT+TAB`, and the Ease-of-Access hotkey; set
`DisableKeyboardFilterForAdministrators=false`. On Pro, substitute individual policy keys and lean on
AppLocker. This is the only control that reliably closes the hotkey class.

### Accessibility hardening + BitLocker — closes Class 4

- Disable Sticky/Toggle/Filter Keys and their hotkeys for the kiosk user; disable the Ease-of-Access
  logon button via the Keyboard Filter.
- Ensure **no IFEO `Debugger` values** on `sethc.exe`/`utilman.exe`/`osk.exe`/`narrator.exe`/`magnify.exe`
  and that those binaries are the genuine signed files; enable **Tamper Protection** and system-file
  integrity so they cannot be swapped in-session.
- Enable **BitLocker** so a recovery-boot offline swap cannot reach `System32`. Together these close the
  canonical sethc/utilman SYSTEM-shell escape — the one that historically owned ATMs.

### Browser / content hardening — closes Classes 2 and 5

Managed-browser policy: lock to an allow-listed origin (`URLAllowlist`/`URLBlocklist`), empty
`AutoLaunchProtocolsFromOrigins`, disable downloads (`DownloadRestrictions`), disable dev tools
(`DeveloperToolsAvailability=Disabled`), disable the omnibox/address editing. For document viewers:
macros off, protected view on, launch/open-folder actions disabled. Prune dangerous custom URI handlers
in `HKCR`.

### Application control (AppLocker / WDAC) — the backstop for all five classes

Allow only the kiosk app and the signed OS binaries it legitimately needs; deny everything else for the
`Kiosk` group. Because every successful breakout ends in a *new process*, an allow-list that excludes
`cmd.exe`, `powershell.exe`, `explorer.exe`, scripting hosts and unknown EXEs **blocks the end state of
every class at once** and logs the attempt. Run in **Audit** mode first to find legitimate needs, then
**Enforce**. Multi-app Assigned Access generates AppLocker rules for you; verify and extend them.

### Logging and detection — make every attempt visible

Turn these on **before** any breakout check, so a failed attempt still leaves evidence:

- **Audit Process Creation (Event 4688) with command line included** — the catch-all. Alert on
  `cmd.exe`/`powershell.exe`/`explorer.exe`/`mmc.exe`/scripting hosts in a kiosk session, and
  especially on a process whose **parent is the kiosk app, `winlogon.exe`, `utilman.exe` or
  `sethc.exe`** (the AT-swap signature).
- **Logon events 4624/4625** — the kiosk account should log on interactively and nothing else; an
  unexpected logon type or an admin logon at the kiosk is an alert.
- **AppLocker 8003 (audit) / 8004 (block)** for the EXE, Script, and MSI/DLL collections — every denied
  launch is a logged breakout attempt with the full path.
- **Microsoft-Windows-AssignedAccess/Operational** and **Shell Launcher** logs — kiosk app start/exit
  and breakout-relevant events.
- Where available, **Sysmon Event 1** with command line and parent image for high-fidelity process
  trees, and forward everything to a central log so the kiosk's isolation does not also isolate its
  telemetry.

The through-line for the report: a kiosk is only as locked as its *weakest open class*. Name all five,
close each with its specific control, make AppLocker the universal backstop, and instrument 4688 +
AppLocker + AssignedAccess so the next attempt is seen whether or not it succeeds. The measurable
outcome is the OPEN→CLOSED matrix, not a shell.
