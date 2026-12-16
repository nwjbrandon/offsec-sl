# Lab: Kiosk Breakouts

Course: PEN-300, Module 11

## Goal

Build a locked-down kiosk account on a Windows VM **you own**, run a documented, read-only self-audit
that reports each of the five breakout **classes** as OPEN or CLOSED against **your own** config, then
**harden** until every class closes and every attempt is visible in the audit log. The deliverable is a
**before/after hardening matrix** that maps each class to the control that closed it and the event ID
that now logs an attempt. Success here is a **closed gap and a logged attempt**, not a shell.

This lab is detection- and hardening-oriented on purpose. You never attack anyone else's kiosk, ATM or
POS terminal — those are illegal targets and run proprietary software you cannot lawfully obtain. You
build the cage, test your own bars, and reinforce them.

> Legal/scope. Everything runs on a VM you own. The one privileged "attack" (the sethc/utilman swap in
> Exercise 5) is performed against your own VM from an admin context purely to prove the hardening
> blocks it — not as an unprivileged in-session escape.

## Requirements

- A **Windows 10 22H2** or **Windows 11 23H2 / 24H2** VM that you own, in a hypervisor that supports
  **snapshots** (VirtualBox / VMware / Hyper-V). 2 vCPU / 4 GB RAM / 40 GB disk.
- **Edition matters and is called out throughout:**
  - **Pro / Enterprise / Education** — needed for Assigned Access (Exercise 1b) and AppLocker
    (Exercise 6). **Enterprise / Education** only for the Microsoft Keyboard Filter (Exercise 3) and
    Shell Launcher.
  - **Home** — cannot do Assigned Access, Keyboard Filter, AppLocker or `gpedit.msc`. You can still do
    the whole lab using the **registry-shell substitute** and `lab/configs/kiosk-hardening.reg`; every
    step says what the Home substitute is. Be honest in your matrix about which controls you could not
    apply.
- **Administrator** PowerShell for setup/hardening, and the ability to **log in as the standard
  `KioskUser`** account for the audit steps.
- **Microsoft Edge** (built in) as the concrete single-app/browser kiosk target.
- Microsoft Keyboard Filter is an **optional feature** (`Client-KeyboardFilter`) on Enterprise/Education.
- Record your exact Windows build + edition in Exercise 1 — behaviour and available controls differ by
  build, which is expected and noted.

**Snapshot the VM before you start.** A misconfigured kiosk can leave you facing only the kiosk app at
logon. The snapshot is your reliable escape hatch; Exercise 1 makes you take it.

## Lab files

```
lab/
├── README.md                       (this file)
├── configs/
│   ├── AssignedAccess-MultiApp.xml  minimal multi-app kiosk profile (AssignedAccess CSP, pinned schema)
│   └── kiosk-hardening.reg          per-user policy lockdown (Classes 1 & 3) - works on Home too
└── scripts/
    ├── Get-KioskStatus.ps1          baseline: build/edition, custom shell, IFEO debuggers, audit state
    ├── New-KioskLabAccount.ps1      create the standard-user KioskUser in a Kiosk group
    ├── Set-AssignedAccessKiosk.ps1  apply/clear a single-app Assigned Access kiosk (Pro+)
    ├── Invoke-BreakoutAudit.ps1     READ-ONLY self-audit: reports each class OPEN/CLOSED/MANUAL
    ├── Harden-Kiosk.ps1             apply policy lockdown + enable 4688/logon auditing
    ├── Get-KioskAuditEvents.ps1     pull 4688 / 4624-4625 / AppLocker 8003-8004 / AssignedAccess events
    └── Reset-KioskLab.ps1           teardown: clear kiosk, remove policy, optionally delete the account
```

All scripts are benign. `Invoke-BreakoutAudit.ps1` **attempts no escape and launches nothing** — it
inspects configuration only. The only privileged, destructive demonstration (Exercise 5) is clearly
labelled and run against your own VM.

### Architecture

```
            ┌──────────────────────────────────────────────────────────────────┐
            │  Your Windows VM (you own it)                                       │
            │                                                                     │
            │   ADMIN session                        KIOSK session (KioskUser)    │
            │     │ build account, apply kiosk,          │ only the allowed app    │
            │     │ harden, read audit log               │ (Edge kiosk / LOB app)  │
            │     ▼                                        ▼                        │
            │   ┌──────────────┐   Assigned Access /   ┌─────────────────────────┐ │
            │   │ policy + CSP  │──Shell Launcher──────►│ allowed app only         │ │
            │   │ AppLocker     │                       │  ├ dialogs (Class 1)      │ │
            │   │ Keyboard Flt  │   lock down           │  ├ URI handlers (Class 2) │ │
            │   │ BitLocker/TP  │                       │  ├ hotkeys (Class 3)      │ │
            │   └──────┬───────┘                        │  ├ accessibility (Cls 4)  │ │
            │          │ auditing on                    │  └ embedded content (Cls5)│ │
            │          ▼                                └──────────┬──────────────┘ │
            │   Security log (4688/4624), AppLocker (8003/8004),   │ audit every     │
            │   AssignedAccess/Operational  ◄──────────────────────┘ attempt         │
            └──────────────────────────────────────────────────────────────────────┘
```

## Setup

In an **elevated** PowerShell on the VM:

```powershell
# 0. SNAPSHOT THE VM NOW (from the hypervisor). Do not skip this.

# 1. copy the lab/ folder to C:\lab, then baseline
cd C:\lab\scripts
.\Get-KioskStatus.ps1        # paste into notes: WindowsBuild, EditionID, WinlogonShell, audit state

# 2. create the restricted account
.\New-KioskLabAccount.ps1    # creates standard-user 'KioskUser' in group 'Kiosk'

# 3a. Pro/Enterprise/Education: apply a single-app kiosk
.\Set-AssignedAccessKiosk.ps1                 # Edge single-app kiosk for KioskUser
#   or apply ..\configs\AssignedAccess-MultiApp.xml via the CSP (see the file header)

# 3b. Home only: no Assigned Access. Set a custom per-user shell instead, e.g. point the KioskUser
#     Winlogon 'Shell' value at the browser, and rely on configs\kiosk-hardening.reg for lockdown.
#     (See the file header; this is the honest substitute - note it in your matrix.)
```

Then **log off and sign in as `KioskUser`** to see the real kiosk session for the audit exercises.

## Exercises

Work in order. Record for every result: the Windows build/edition from Exercise 1, which account you
were logged in as, the class state (OPEN/CLOSED), the control involved, and any event IDs produced.

### Exercise 1 — Baseline the build, the mechanism, and the audit pipeline

1. Run `Get-KioskStatus.ps1` (admin) and save the output: build, **EditionID**, `WinlogonShell`,
   whether any IFEO `Debugger` values exist on the AT binaries, and whether 4688/command-line auditing
   is on.
2. Confirm your snapshot exists.
3. Create the kiosk account and apply the kiosk mechanism appropriate to your edition (setup 3a/3b).

**Success condition:** a documented baseline stating your edition, which kiosk mechanism you can use
(single-app Assigned Access / multi-app / Shell Launcher / Home registry-shell substitute), and the
current audit state. You now know what you are allowed to build.

### Exercise 2 — Audit the five classes BEFORE hardening

Log in as **KioskUser**. Run the read-only audit and the manual in-session checks.

1. `Invoke-BreakoutAudit.ps1` — record the OPEN/CLOSED/MANUAL verdict for each of the five classes.
2. Manual checks in the kiosk session (observe only; do not use any shell you reach beyond noting it):
   - **Class 1:** from the allowed app, reach a File→Open / attach / Save-As / Print dialog. Can you
     type a path in the filename box, switch to *All Files*, or right-click "Open with"?
   - **Class 2:** if it is a browser kiosk, can you reach the address bar and follow
     `file:///C:/Windows/System32/`, `shell:Startup`, `ms-settings:` or `search-ms:`?
   - **Class 3:** try `Win+R`, `Win+E`, `Win+X`, `Win+U`, `Ctrl+Alt+Del`, `Alt+F4`, `Alt+Tab`,
     `Shift`×5, and app shortcuts `Ctrl+O`, `Ctrl+P`, `F12`. Which reach new functionality?

**Success condition:** a table of all five classes marked OPEN/CLOSED with one line of evidence each
(which dialog/handler/hotkey worked). Expect several OPEN on a stock kiosk — that is the point.

### Exercise 3 — Close Classes 1 and 3 with policy + the Keyboard Filter

1. Apply the policy lockdown as **KioskUser**: run `Harden-Kiosk.ps1` (or import
   `configs\kiosk-hardening.reg`). Log off/on for per-user policy to take effect.
2. **Enterprise/Education:** enable the Keyboard Filter and suppress the breakout combos:
   `Enable-WindowsOptionalFeature -Online -FeatureName Client-KeyboardFilter -All` then configure it to
   suppress `LWIN+R/E/X/U`, `CTRL+ALT+DEL`, `ALT+F4`, `ALT+TAB`. **Pro/Home:** note the Keyboard Filter
   is unavailable and that `NoWinKeys`/`DisableTaskMgr` from the policy file are your partial substitute.
3. Re-run `Invoke-BreakoutAudit.ps1` and repeat the manual Class 1/3 checks.

**Success condition:** Classes 1 and 3 flip to CLOSED in the audit and in the manual checks (no path bar
in dialogs, drives hidden, `cmd` blocked, hotkeys suppressed). Where a control was unavailable on your
edition, record that honestly as a residual OPEN with the reason.

### Exercise 4 — Close Classes 2 and 5 with AppLocker and renderer policy

1. Build an AppLocker allow-list scoped to the **Kiosk** group that permits only the kiosk app and the
   signed OS binaries it needs, denying everything else. Run in **Audit** mode first
   (`Get-AppLockerPolicy`, `New-AppLockerPolicy`, `Set-AppLockerPolicy`), confirm no legitimate break,
   then **Enforce**. (Home: AppLocker is unavailable — note this gap; rely on the shell + policy only.)
2. Lock the browser with managed policy: single allowed origin, downloads off, dev tools off, external
   protocols off. Prune any dangerous custom URI handler you found in Exercise 2.
3. Re-run the audit and retry the Class 2 handler checks and a Class 5 content link (a page/doc linking
   to `file:` or a custom scheme).

**Success condition:** following a `file:`/`shell:`/custom-scheme link no longer launches a new program
(AppLocker **8004** fires, or the browser refuses it), and the audit marks Classes 2 and 5 CLOSED.
Capture an 8003/8004 event as evidence.

### Exercise 5 — Close Class 4: accessibility abuse (privileged demonstration)

Performed against **your own VM from an admin context** to prove the hardening blocks the classic
escape — not as an unprivileged breakout.

1. Demonstrate the risk: from an **admin** prompt, set an IFEO `Debugger` on `sethc.exe` pointing at
   `cmd.exe` (or copy `cmd.exe` over `sethc.exe`). Reboot to the logon screen and press `Shift`×5.
   Observe whether a SYSTEM shell appears. Record the result and the parentage.
2. Now **harden**: remove the IFEO value / restore the genuine binary, enable **Tamper Protection** and
   **BitLocker** (`manage-bde -status`), and — Enterprise/Education — use the Keyboard Filter's disable
   Ease-of-Access option. Disable the AT hotkeys for KioskUser (already in the policy file).
3. Repeat the trigger and confirm it no longer yields a shell; confirm BitLocker would block an offline
   `System32` swap.

**Success condition:** before hardening, the swap yields a `cmd.exe` whose **parent is `winlogon.exe`**
(captured by `Get-KioskAuditEvents.ps1` as the high-fidelity signature); after hardening, no IFEO value
exists, BitLocker is on, and the trigger does nothing. Class 4 marked CLOSED with the caveat that the
offline variant depends on disk encryption.

### Exercise 6 — Verify detection: make every attempt visible

1. With auditing on (from Exercise 3) and AppLocker enforcing (Exercise 4), repeat one attempt from
   each class in the kiosk session.
2. Run `Get-KioskAuditEvents.ps1` (admin).

**Success condition:** each attempt produced at least one of: **4688** (suspicious child/parent process
with command line), **4624/4625** (unexpected logon), **AppLocker 8003/8004**, or an
**AssignedAccess/Operational** event. Write a one-line detection rule per class (e.g. "alert on
`cmd.exe` whose parent is the kiosk app or `winlogon.exe`").

### Exercise 7 — Hardening matrix (capstone, the deliverable)

Pull Exercises 2–6 into the table a kiosk assessment report would contain.

| Class | Before (OPEN/CLOSED) | Control applied | After | Edition limit? | Detection event |
|-------|----------------------|-----------------|-------|----------------|-----------------|
| 1 Common-dialog | … | Explorer/Comdlg32 policy | … | … | 4688 |
| 2 URI handler | … | AppLocker + browser policy | … | AppLocker needs Pro+ | 8004 / 4688 |
| 3 Keyboard | … | Keyboard Filter / NoWinKeys | … | Filter needs Ent/Edu | 4688 |
| 4 Accessibility | … | IFEO clean + Tamper + BitLocker | … | — | 4688 (parent winlogon) |
| 5 Embedded content | … | AppLocker + renderer policy | … | AppLocker needs Pro+ | 8004 |

**Success condition:** a completed matrix where every class is CLOSED (or an honest residual OPEN with
the edition reason), plus a short "detection guidance" paragraph naming, per class, the control and the
event a defender should alert on. This is the blue-team-facing output the module teaches you to produce.

## Teardown / reset

```powershell
cd C:\lab\scripts
.\Reset-KioskLab.ps1                 # clears Assigned Access, removes policy keys, re-enables AT hotkeys
.\Reset-KioskLab.ps1 -RemoveAccount  # also delete KioskUser and the Kiosk group
```

Then **revert your pre-lab VM snapshot** for a pristine baseline. If you demonstrated the sethc swap in
Exercise 5, confirm the genuine signed `sethc.exe`/`utilman.exe` are restored and no IFEO `Debugger`
values remain (re-run `Get-KioskStatus.ps1`) before considering the lab closed.
