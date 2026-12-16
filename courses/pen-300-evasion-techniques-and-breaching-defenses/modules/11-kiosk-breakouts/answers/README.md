# Answers: Kiosk Breakouts

Course: PEN-300, Module 11 — worked solutions

One validated path per exercise, not the only one. **Exact behaviour depends on your Windows build and
edition** (recorded in Exercise 1): which kiosk mechanism and which hardening controls are available
differs between Home, Pro and Enterprise/Education, and this is called out at every step. All work is on
a VM you own; the only privileged demonstration (Exercise 5) is run against your own VM from an admin
context to prove a fix, never as an unprivileged escape. Run setup/hardening from an elevated prompt and
the audit steps while logged in as `KioskUser`.

## Exercise 1 — Baseline the build, mechanism, and audit pipeline

```powershell
cd C:\lab\scripts
.\Get-KioskStatus.ps1
```

Expected shape (values differ):

```
WindowsCaption        : Microsoft Windows 11 Enterprise
WindowsBuild          : 10.0.22631.0
EditionID             : Enterprise           <-- decides which controls you can use
WinlogonShell         : explorer.exe         <-- 'explorer.exe' = default; a custom value = Shell Launcher
AppLockerRuleColls    : 0
ProcessCreationAudit  : Process Creation  No Auditing
CmdLineInEvent4688    : Disabled / not set
KeyboardFilterFeature : Disabled
-- Accessibility IFEO debugger values (any non-'(none)' is the sethc/utilman swap) --
sethc.exe  (none)
utilman.exe (none)
...
```

Then:

```powershell
.\New-KioskLabAccount.ps1
.\Set-AssignedAccessKiosk.ps1          # Pro+ ; Home uses the registry-shell substitute
```

**Decision point.** Read `EditionID` first. Home → no Assigned Access / AppLocker / Keyboard Filter;
you will do the lab with `kiosk-hardening.reg` + a custom per-user shell and record the controls you
could not apply. Pro → Assigned Access + AppLocker, but no Keyboard Filter/Shell Launcher.
Enterprise/Education → everything. This single value drives honesty in the final matrix.

## Exercise 2 — Audit the five classes before hardening

Logged in as **KioskUser**:

```powershell
.\Invoke-BreakoutAudit.ps1
```

On a stock kiosk the script reports (representative):

```
1 Common-dialog/file-browser    OPEN
2 URI/protocol handler          OPEN (no AppLocker backstop) + MANUAL
3 Keyboard-shortcut gap         OPEN + MANUAL (test Win+R/E/X/U, Ctrl+Alt+Del, Alt+F4 in session)
4 Accessibility-tool abuse      OPEN (IFEOclean=True BitLocker=False)
5 Embedded content / backstop   OPEN (no AppLocker) + MANUAL
```

Manual confirmation in the session (observe, do not pivot further):

- **Class 1.** In the Edge kiosk, `Ctrl+O` opens a File-Open dialog. The filename box accepts
  `C:\Windows\System32\` and the address bar navigates the disk — a file browser. *Open.*
- **Class 2.** The address bar follows `file:///C:/Windows/System32/` and lists the directory;
  `ms-settings:` opens Settings. *Open.*
- **Class 3.** `Win+R` is blocked by Assigned Access, but `Ctrl+O`/`Ctrl+P`/`F12` work, and on some
  builds `Alt+F4` closes Edge to a bare session. *Open.*

**Answer.** Expect four or five OPEN. Assigned Access alone removes Start/taskbar/`Win+R` but leaves the
dialog, handler, app-hotkey, accessibility and content classes wide open — the module's central point:
the kiosk mechanism is not a security boundary by itself.

## Exercise 3 — Close Classes 1 and 3

As **KioskUser**:

```powershell
.\Harden-Kiosk.ps1            # or: reg import ..\configs\kiosk-hardening.reg  (also enables 4688 auditing - run elevated once)
# log off / on so per-user policy applies
```

Enterprise/Education — add the Keyboard Filter:

```powershell
Enable-WindowsOptionalFeature -Online -FeatureName Client-KeyboardFilter -All   # admin; may reboot
# then via the root\standardcimv2\embedded WMI provider add BreakoutKeyCombination entries:
#   LWIN+R, LWIN+E, LWIN+X, LWIN+U, CTRL+ALT+DEL, ALT+F4, ALT+TAB ; DisableKeyboardFilterForAdministrators=$false
```

Re-audit:

```powershell
.\Invoke-BreakoutAudit.ps1
# 1 Common-dialog/file-browser    CLOSED
# 3 Keyboard-shortcut gap         CLOSED   (Ent/Edu with filter) ; Pro: partial - NoWinKeys/DisableTaskMgr only
```

Manual re-check: the File-Open dialog now has no places bar / back button, all drives are hidden
(`NoDrives`), `cmd` is blocked (`DisableCMD=2`), and the suppressed hotkeys do nothing.

**Answer.** Class 1 is closed by the Comdlg32/Explorer policies — the dialog is now a dead end because
there is nowhere to navigate and nothing to right-click. Class 3 is fully closed only by the **Keyboard
Filter**; on Pro/Home you close `Win`-keys and Task Manager by policy but cannot suppress arbitrary
combos, so record the residual (e.g. app-level `Ctrl+O` still fires — which is why AppLocker in
Exercise 4 is the real backstop).

## Exercise 4 — Close Classes 2 and 5 with AppLocker + renderer policy

```powershell
# baseline, then build an allow-list from a reference of the kiosk app's folder, scoped to 'Kiosk'
Get-AppLockerPolicy -Local -Xml | Out-File C:\lab\applocker-before.xml
# create rules (GUI: secpol.msc > Application Control Policies > AppLocker > Automatically Generate Rules,
#   scope to the 'Kiosk' group; include EXE, Script, MSI, DLL, Packaged app collections), then:
Set-AppLockerPolicy -XmlPolicy C:\lab\applocker-kiosk.xml
# start the Application Identity service: sc.exe config AppIDSvc start=auto ; Start-Service AppIDSvc
# run in Audit first (8003), confirm nothing legitimate breaks, then switch collections to Enforce (8004)
```

Browser policy (Edge/Chrome managed): set `URLAllowlist` to the single origin, `URLBlocklist=*`,
`DownloadRestrictions=3`, `DeveloperToolsAvailability=2` (disabled), empty `AutoLaunchProtocolsFromOrigins`.

Retry the handler/content checks:

```
following file:///C:/Windows/System32/   -> Edge refuses (not in allowlist)
a link to a custom scheme resolving cmd  -> AppLocker 8004 "was prevented from running"
```

**Answer.** Even where a URI handler still resolves to `cmd.exe`/`powershell.exe`, the AppLocker
allow-list denies the launch and logs **8004** — this is why application control is the universal
backstop for Classes 2 and 5: it does not care *how* the process was reached, only that it is not
allowed. Browser policy closes the reachability; AppLocker closes the end state. Home has no AppLocker —
note that as a hard residual gap and lean entirely on the locked shell + renderer policy.

## Exercise 5 — Close Class 4 (privileged demonstration, own VM)

Demonstrate the classic escape, then prove the fix.

```powershell
# RISK DEMO (admin, your VM): IFEO debugger swap on Sticky Keys
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe" `
    /v Debugger /t REG_SZ /d "C:\Windows\System32\cmd.exe" /f
# reboot -> at the logon screen press Shift x5 -> a SYSTEM cmd.exe appears (parent: winlogon.exe)
```

Confirm the signature then harden:

```powershell
.\Get-KioskAuditEvents.ps1     # 4688: NewProcess=cmd.exe  Parent=winlogon.exe   <-- textbook sethc swap
# HARDEN:
reg delete "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe" /v Debugger /f
# enable Tamper Protection (Windows Security > Virus & threat protection settings)
manage-bde -on C: -UsedSpaceOnly                       # BitLocker so an offline System32 swap is impossible
# Ent/Edu: Keyboard Filter -> disable Ease of Access ; AT hotkeys already off via the policy file
```

Repeat `Shift`×5 at logon → nothing happens.

**Answer.** The swap works because Winlogon launches the Sticky Keys binary (or its IFEO "debugger")
from the logon desktop as **SYSTEM**, independent of any kiosk shell — this is the historical
ATM/kiosk escape. It requires admin or offline access, so it is **not** an unprivileged in-session
breakout; the lab proves the closure. Removing the IFEO value + Tamper Protection + system-file
integrity blocks the in-session/registry variant, and **BitLocker** blocks the recovery-boot file-swap
variant. The high-value detection is `cmd.exe`/`powershell.exe` with **parent `winlogon.exe`**,
`utilman.exe` or `sethc.exe` — almost never legitimate.

## Exercise 6 — Verify detection

```powershell
.\Get-KioskAuditEvents.ps1
```

Representative output after retrying one attempt per class:

```
==== 4688 process creation ====
Time  New          Parent        CmdLine                         User
...   cmd.exe      winlogon.exe  C:\Windows\System32\cmd.exe      SYSTEM     <- Class 4 (pre-harden)
...   powershell.exe explorer.exe ...                             KioskUser  <- Class 1/3 escape
==== AppLocker 8003/8004 ====
...   8004  %OSDRIVE%\...\cmd.exe was prevented from running                 <- Class 2/5 backstop
==== AssignedAccess/Operational ====
...   kiosk app launch / unexpected exit
```

**Answer.** Each class leaves a trace *if auditing was on first*: 4688 (with command line) for any
process launch, with the parent image being the discriminator; 8003/8004 for AppLocker denials;
4624/4625 for unexpected logons; the AssignedAccess log for kiosk app start/exit. One-line rules:
Class 1/3 → "allowed-app spawns `cmd`/`powershell`/`explorer`"; Class 4 → "parent is
`winlogon`/`utilman`/`sethc`"; Classes 2/5 → "AppLocker 8004 in a kiosk session".

## Exercise 7 — Hardening matrix (capstone)

A representative completed matrix (Enterprise/Education VM; mark residuals honestly on Pro/Home):

| Class | Before | Control applied | After | Edition limit? | Detection event |
|-------|--------|-----------------|-------|----------------|-----------------|
| 1 Common-dialog | OPEN | Comdlg32/Explorer policy (NoPlacesBar, NoDrives, DisableCMD) | CLOSED | none | 4688 |
| 2 URI handler | OPEN | AppLocker allow-list + browser URLAllowlist | CLOSED | AppLocker needs Pro+ | 8004 / 4688 |
| 3 Keyboard | OPEN | Keyboard Filter (LWIN/CTRL+ALT+DEL/ALT+F4) | CLOSED | Filter needs Ent/Edu; Pro = partial | 4688 |
| 4 Accessibility | OPEN | IFEO clean + Tamper Protection + BitLocker | CLOSED | offline variant depends on BitLocker | 4688 (parent winlogon) |
| 5 Embedded content | OPEN | AppLocker + renderer policy (downloads/devtools/protocols off) | CLOSED | AppLocker needs Pro+ | 8004 |

**Detection guidance (the deliverable).**
- *Class 1/3* — alert on the allowed app (or `winlogon`) spawning `cmd.exe`/`powershell.exe`/
  `explorer.exe`/scripting hosts (Event 4688 with command line). Policy closes the doors; 4688 catches
  anything that slips through.
- *Class 2/5* — **AppLocker enforce + 8003/8004** is the backstop for everything a handler or document
  could launch; pair with locked browser policy so the reachability is gone too.
- *Class 4* — the `winlogon`/`utilman`/`sethc` parentage rule is near-zero-false-positive; keep Tamper
  Protection and BitLocker on so neither the registry nor offline swap works.
- *Across the board* — scope all policy and AppLocker to the **Kiosk** group, forward 4688/AppLocker/
  AssignedAccess logs off-box, and treat the kiosk mechanism (Assigned Access / Shell Launcher) as the
  *floor*, not the wall.

The through-line for the report: a kiosk is only as locked as its weakest open class. Name all five,
close each with its specific control, make AppLocker the universal backstop, instrument 4688 + AppLocker
+ AssignedAccess, and deliver the OPEN→CLOSED matrix — not a shell.

## Self-check quiz

1. A kiosk replaces the shell (`explorer.exe`). Name three "doors" that removing the shell does **not**
   close, and say which breakout class each belongs to.
2. What is the difference between single-app Assigned Access, multi-app Assigned Access, and Shell
   Launcher, and which editions does each require?
3. Why is a File-Open dialog a breakout risk even when there is no Start menu or taskbar?
4. A browser kiosk lets the user reach the address bar. Name three URI schemes that could lead to a
   breakout and what each delegates to.
5. Which single control reliably closes the keyboard-shortcut class, and which Windows editions have it?
6. Explain the `sethc.exe`/`utilman.exe` swap: what privilege does it need, why does the resulting
   shell run as SYSTEM, and which two controls close its two variants?
7. Why is AppLocker (or WDAC) described as the "universal backstop" for kiosk breakouts?
8. You must prove a breakout *attempt* is visible even when it fails. Which audit setting must be on
   **before** the attempt, and which event ID is the catch-all?
9. What process-parentage is the highest-fidelity signal of an accessibility-tool breakout?
10. You are on Windows **Home**. Which kiosk and hardening controls are unavailable, and how do you
    honestly represent that in the hardening matrix?

### Answers

1. Any three: **common dialogs** (Class 1) — the Open/Save/Print dialog is a file browser loaded into
   the app's own process; **URI/protocol handlers** (Class 2) — the machine-wide handler table in the
   registry; **keyboard hotkeys** (Class 3) — processed by Winlogon/the window manager below the shell;
   **accessibility tools** (Class 4) — launched by Winlogon/Ease-of-Access; **embedded content**
   (Class 5) — the renderer's own links/scripts.
2. **Single-app Assigned Access** runs one UWP/Edge/Win32 app full-screen in a locked session (Pro/Ent/
   Edu). **Multi-app** gives a restricted Start with an allow-listed set and auto-generates AppLocker
   rules (Pro/Ent/Edu; deprecated on Win11 24H2+). **Shell Launcher** replaces `explorer.exe` with a
   custom shell and runs an action on exit (**Enterprise/Education only**).
3. The dialog is a functional file explorer: address/path bar (type `cmd.exe` or a UNC path),
   right-click "Open/Open with", and an *All Files* filter to launch executables. The common-dialog
   library was never the thing the shell replacement removed.
4. Any three: `file:` (browse/launch from disk), `shell:` (shell folders like `shell:Startup`),
   `ms-settings:` (Settings), `search-ms:` (search UI / file navigation), `help:`, and any custom
   LOB-registered scheme whose `HKCR\...\shell\open\command` passes arguments to a program/script host.
5. The **Microsoft Keyboard Filter** (`Client-KeyboardFilter`), available on **Enterprise/Education**
   only. On Pro/Home you can only partially substitute with `NoWinKeys`/`DisableTaskMgr` policy and
   must rely on AppLocker for whatever a surviving hotkey reaches.
6. It needs **Administrator rights or offline/recovery access** to replace `sethc.exe`/`utilman.exe`
   (or set an IFEO `Debugger` on them). Winlogon launches that binary from the logon desktop as
   **SYSTEM**, so the triggered `cmd.exe` is SYSTEM and runs before anyone logs in. The registry/
   in-session variant is closed by removing the IFEO value + Tamper Protection + system-file integrity;
   the offline file-swap variant is closed by **BitLocker**.
7. Because **every successful breakout, by any class, ends in a new process.** An allow-list that
   permits only the kiosk app and required signed OS binaries blocks that end state regardless of *how*
   it was reached (dialog, handler, hotkey, AT, content) and logs the denial (8003/8004).
8. **Audit Process Creation** must be enabled **with command line included in Event 4688**
   (`ProcessCreationIncludeCmdLine_Enabled`) — turned on before the test. **Event 4688** is the
   catch-all; AppLocker 8003/8004 adds explicit deny records.
9. A `cmd.exe`/`powershell.exe` whose **parent process is `winlogon.exe`, `utilman.exe` or
   `sethc.exe`** — essentially never legitimate, so a near-zero-false-positive alert.
10. **Home** has no Assigned Access, no Shell Launcher, no Keyboard Filter, no AppLocker and no
    `gpedit.msc`. You simulate the kiosk with a custom per-user Winlogon `Shell` value and apply
    `kiosk-hardening.reg` for Classes 1/3. In the matrix, mark Classes 2 and 5 as **residual OPEN
    (no AppLocker on Home)** and Class 3 as **partial**, with the edition as the stated reason — honesty
    about the gap is the correct deliverable.
