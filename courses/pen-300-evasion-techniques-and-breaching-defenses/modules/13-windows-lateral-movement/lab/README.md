# Lab: Windows Lateral Movement

Course: PEN-300, Module 13 · Builds on the Module 12 lab (a Windows host you own with admin access and
Sysmon) and the Module 06 detection-first discipline (telemetry-before-trust). This lab adds a second
and third host so there is somewhere to move *to*.

This lab is **build-then-detect, and credential-reuse-conceptual.** You stand up a small `lab.local`
Active Directory domain **on your own machine**, move laterally between member hosts you own **using
only built-in Windows tooling and the lab passwords you set**, then build and fire the **detections** a
blue team uses: Security logon events (**4624 / 4648 / 4672**), Sysmon, and the **WMI-Activity** and
**WinRM/PowerShell** operational logs. You do **not** pass hashes or tickets — those classes are reasoned
about (content.md §7), and the exercises show that your logon-event detections cover them anyway, because
the artefact is the same. Every exercise's success condition is **a detection firing on telemetry you
generated with authorised, built-in actions** — never a stolen credential.

> Legal/ethical scope: local VMs you own, on a host-only private network, Microsoft Defender only, no
> uploads anywhere. No credential-reuse (hash/ticket) tool is used or required. The lab passwords are
> intentionally weak and public — never reuse them anywhere real.

## Goal

Given the six execution channels and the logon-type taxonomy from `content.md`, prove you can: confirm
the telemetry is live; perform each built-in lateral-execution channel between hosts you own; read and
correlate the **4624 (type 3/9/10) / 4648 / 4672** logon trail plus each channel's signature artefact;
reason correctly about why pass-the-hash / pass-the-ticket produce the *same* artefacts; and assemble a
channel → artefact → detection → mitigation matrix fit for a report.

## Requirements

Host: ~10–12 GB RAM free while all three VMs run (bring WS02 up only when needed), ~90 GB disk,
virtualization enabled.

Build the lab one of two ways:

**Option A — Vagrant (recommended, pinned).** `Vagrant 2.4.x` + `VirtualBox 7.0.x` (or the Hyper-V
provider). The provided `Vagrantfile` pins:

- DC01 — `gusztavvargadr/windows-server` **version `2202.0.2404`** (Windows Server 2022 Standard,
  *evaluation*), promoted to a DC for `lab.local`.
- WS01, WS02 — `gusztavvargadr/windows-11` **version `2402.0.2404`** (Windows 11, *evaluation*),
  domain-joined members.

**Option B — eval-ISO build (licence-clean fallback).** If the community boxes are unavailable or you
want to build from source: download the **Windows Server 2022** and **Windows 11 Enterprise**
*Evaluation* ISOs from the Microsoft Evaluation Center (free, ~180-day eval), create three VMs by hand
on a host-only network (DC01 10.13.37.10, WS01 .11, WS02 .12), then run the same `provision/Setup-DC.ps1`
and `provision/Setup-Member.ps1` scripts manually in an elevated PowerShell on each. Set a real local
Administrator password in `Setup-Member.ps1` (the `vagrant` default is only for Option A boxes).

> **Honest licensing note.** Both options use Microsoft **evaluation** editions: time-limited, not for
> production, and you must accept Microsoft's evaluation terms. The Vagrant boxes are community
> repackages of those eval ISOs; if you do not trust a third-party box, use Option B. Nothing here ships
> Windows itself.

Common to both: **Sysmon v15.15** (Sysinternals; installed in Exercise 1), **PowerShell 5.1** (built in),
Microsoft Defender on. Snapshot every VM clean **and** after provisioning.

Provided files (this directory):

```
lab/
  README.md                               (this file)
  Vagrantfile                             Option A: pinned DC01 + WS01 + WS02 on 10.13.37.0/24
  provision/Setup-DC.ps1                  promote DC, seed OU/users (svc-admin, alice, bob), DC audit baseline
  provision/Setup-Member.ps1              join domain, make svc-admin local admin, open lateral channels
  configs/sysmon-lateral.xml              focused Sysmon config (EID 1 + ParentImage, 3, 11, 17/18)
  scripts/Get-LateralTelemetryStatus.ps1  READ-ONLY: confirm every source is live + record versions
  scripts/Enable-LateralAuditing.ps1      elevated: turn ON 4624/4648/4672/4697/4698 + WMI/WinRM/PS logs
  scripts/Invoke-LabRemoteExec.ps1        BENIGN helper: run one built-in channel with LAB creds (whoami)
  scripts/Watch-LateralMovement.ps1       READ-ONLY: pull 4624/4648/4672, 7045/4697/4698, DC Kerberos, Sysmon 1
  scripts/Reset-Lab.ps1                   teardown of the benign lab objects
```

## Environment diagram

```
   ┌──────────────── Host-only private network 10.13.37.0/24 (VMs you own) ────────────────┐
   │                                                                                        │
   │   DC01  10.13.37.10   Windows Server 2022 (eval)   DC for lab.local                     │
   │      └─ users: svc-admin (local admin on WS01/WS02), alice, bob   logs: 4768/4769/4776  │
   │                                                                                         │
   │   WS01  10.13.37.11   Windows 11 (eval)   member   <-- your "foothold" (SOURCE)          │
   │      └─ you run the built-in channels FROM here, as lab.local\svc-admin (4648 lands here)│
   │                                                                                         │
   │   WS02  10.13.37.12   Windows 11 (eval)   member   <-- your lateral TARGET               │
   │      └─ Sysmon + auditing ON; 4624 type3/+4672 + channel artefact land here              │
   │                                                                                         │
   │   Channels WS01 -> WS02:  445 (admin-share/service/task) | 135 (WMI/DCOM) | 5985 (WinRM) │
   └────────────────────────────────────────────────────────────────────────────────────────┘
     Everything stays on this private network. Nothing is uploaded. No hash or ticket is ever passed.
```

## Setup

1. **Build the lab.** Option A: `cd lab && vagrant up dc01 && vagrant up ws01` (add `vagrant up ws02`
   when Exercise 5+ needs the second member). Option B: build the three VMs and run the `provision/`
   scripts by hand. Wait for the DC promotion + domain joins (each reboots once).
2. **Snapshot** every VM clean, then log in.
3. On **WS01**, **WS02** and **DC01**, open an elevated PowerShell in this `lab/` directory and install
   Sysmon: `sysmon -accepteula -i .\configs\sysmon-lateral.xml`.
4. On each host, run `.\scripts\Enable-LateralAuditing.ps1`, then
   `.\scripts\Get-LateralTelemetryStatus.ps1` — confirm every source reads **ON** and record versions.
5. **Snapshot again ("lab-ready").** Reset between runs with `.\scripts\Reset-Lab.ps1` or by restoring
   this snapshot.

## Exercises

Each exercise gives a scenario and a measurable success condition. No solutions here — see `answers/`.
Record, for every result, the OS/Sysmon versions and the exact event IDs + fields you observed, as in
Module 06's matrix discipline. **Use `lab.local\svc-admin` for all movement — never a Domain Admin.**

### Exercise 1 — Prove the telemetry is live (baseline)

**Scenario.** A detection you cannot trust is worse than none. The WMI-Activity, WinRM and PowerShell
operational logs and Script Block Logging are **off by default** — establish the real state first.

**Tasks.** On WS02 and DC01 run `Get-LateralTelemetryStatus.ps1`. Produce one concrete event per source
(e.g. launch `notepad.exe`, find its Sysmon Event 1; run a `whoami`, find a 4688). Enable anything an
exercise needs with `Enable-LateralAuditing.ps1` and re-check.

**Success condition.** A table showing, for each source (Sysmon, 4624/4648/4672 auditing, 4697/4698,
WMI-Activity, WinRM, PowerShell 4104, DC 4768/4769/4776), its ON/OFF state, one concrete event or value
you observed, and the version string. Everything an exercise needs reads ON before you proceed.

### Exercise 2 — The logon-type trail of a single hop

**Scenario.** Before studying six channels, nail the logon events they all share.

**Tasks.** From WS01, make one simple authenticated connection to WS02 as `svc-admin` (e.g.
`Invoke-Command -ComputerName WS02 -Credential (Get-Credential lab.local\svc-admin) {hostname}`). Then
with `Watch-LateralMovement.ps1` find, and correlate by LogonId where possible: the **4648** on WS01, the
**4624** on WS02 (note its **Logon Type** and **Authentication Package**), and any **4672** on WS02.

**Success condition.** A written trace of the single hop naming: which event landed on which host, the
**logon type** (expect **3**), the **auth package** (expect **Kerberos** when you used the hostname), and
whether **4672** fired. A one-line statement of why 4648(source) + 4624(target) together reconstruct
"who reached whom."

### Exercise 3 — Hostname vs IP: Kerberos vs NTLM

**Scenario.** Referencing a target by IP forces NTLM and changes the telemetry — an operator tell.

**Tasks.** Repeat a WinRM or WMI connection to WS02 **twice**: once by **hostname** (`WS02`), once by
**IP** (`10.13.37.12`). Compare the **Authentication Package** in the target's 4624, and check the DC:
hostname → **4769** (TGS), IP → **4776** (NTLM validation) / no 4769.

**Success condition.** A two-row comparison (by-name vs by-IP) showing the differing auth package on the
target and the differing DC events, plus a sentence explaining why "admin NTLM type-3 where Kerberos is
expected" is a hunting signal (and the pass-the-hash link).

### Exercise 4 — Fire and detect each built-in channel

**Scenario.** Prove you can execute and detect all six channels from `content.md`.

**Tasks.** From WS01, run each channel against WS02 (type the raw commands from content.md, or use
`Invoke-LabRemoteExec.ps1 -Target WS02 -Channel <wmi|winrm|schtask|service|dcom>`; add the admin-share +
service copy variant by hand). After each, on WS02 use `Watch-LateralMovement.ps1` to capture the
**4624 type 3 (+4672)** and the **channel-specific artefact**.

**Success condition.** A table with one row per channel (admin-share+service, service-only, WMI, WinRM,
scheduled task, DCOM) giving: the command used, the **target process** observed (e.g. `WmiPrvSE.exe` →
`cmd.exe`), the **Sysmon Event 1 ParentImage**, and the **signature log artefact** (7045/4697, 4698,
WMI-Activity EID, WinRM/PowerShell 4104, DistributedCOM). Every row corroborated by a real event you
captured. (The benign `whoami`/`hostname` output in `C:\Windows\Temp\lab-*.txt` on WS02 confirms the code
ran — but the *deliverable is the detection*, not the file.)

### Exercise 5 — Baseline the legitimate remote-management noise

**Scenario.** Type-3 logons and WMI/WinRM activity happen benignly all day. The rule drowns without a
baseline.

**Tasks.** Over a few minutes of normal activity (GPO refresh, `gpupdate /force`, opening Event Viewer to
a remote host, letting the domain tick), collect the type-3 logons and WMI/WinRM events on WS02 that are
**not** your probe. Build the list of legitimate source hosts / parent processes.

**Success condition.** A baseline table of benign type-3 sources and benign WMI/WinRM activity for your
lab, and a one-paragraph note on the real discriminators — **type 3 + 4672 + a channel artefact**, or
**NTLM where Kerberos is expected**, or **an unusual source→destination pair** — citing at least two
benign events you observed.

### Exercise 6 — Reason about credential reuse (conceptual, no tooling)

**Scenario.** You will *not* pass a hash or ticket. Prove you understand why you don't need to in order
to detect it.

**Tasks.** Using the 4624/4648/4672 and DC 4768/4769/4776 events you have already captured, write — for
**pass-the-hash**, **overpass-the-hash** and **pass-the-ticket** — the artefact each would add or change
(auth package, logon type 9, RC4 etype 0x17, a 4769 with no matching 4768) and **which detection you
already built in Exercises 2–4 would fire**. Optionally reproduce the *benign* half of the type-9 shape
with a legitimate `runas /netonly` using the lab password (observe the type-9 4624) — this uses a
password, not a hash.

**Success condition.** Three short write-ups (PtH, OPtH, PtT) each naming the distinguishing artefact and
the already-built detection that covers it, and a sentence on why detection keys on the *logon/execution
artefact*, not on a hash-tool signature. At least one corroborated by a real type-9 4624 you generated
benignly.

### Exercise 7 — Apply and verify a structural mitigation

**Scenario.** The durable controls are structural. Verify one actually constrains movement.

**Tasks.** Pick one and demonstrate it on your lab: (a) a **host firewall rule** on WS02 blocking 445/135/
5985 **from WS01** and show the matching channel now fails (and what the failure looks like in the log —
e.g. DistributedCOM 10028); or (b) add `svc-admin` to **Protected Users** on the DC and show the auth
package / RC4 behaviour change; or (c) describe and (where your VM supports it) enable **Remote Credential
Guard / Restricted Admin** for RDP and confirm no reusable credential is left on WS02. Be honest where a
control cannot be enabled on your stack and reason about its coverage instead.

**Success condition.** Evidence (a failed channel + its log artefact, or a changed auth behaviour, or a
running-state check) that the chosen mitigation did what `content.md`'s "Detection and mitigation"
section claims, plus one sentence on exactly what it stops and what it does not.

### Exercise 8 — Build the channel → artefact → detection → mitigation matrix (capstone)

**Scenario.** Produce the report deliverable: the table that tells a blue team how each lateral channel
is seen and how its reach is cut.

**Tasks.** For each of the six channels and the three credential-reuse classes, fill a row with: the
**ATT&CK ID** (T1021.x / T1047 / T1053.005 / T1569.002 / T1550.x), the **unavoidable artefact**, the
**data source** you used on the lab, the **detection rule** (from Exercises 2–6), the **mitigation** you
applied/verified or would apply, whether you **reproduced** the detection or only **reasoned** about it
(be honest — e.g. VBS-dependent controls, EDR correlation, the credential-reuse classes), and a **known
false positive**. Close with the ranked mitigations (LAPS, tiered admin, Protected Users / Remote
Credential Guard, host-firewall segmentation, centralised logon+channel auditing, protocol hygiene) and
one sentence each on what it stops.

**Success condition.** A complete matrix (6 channels + 3 reuse classes) plus the ranked mitigations, every
row citing a concrete artefact and data source, every non-reproduced row explicitly marked as reasoned.
This matrix is the module's capstone artefact and the thing you would hand a defender.

## Teardown

Run `.\scripts\Reset-Lab.ps1` on each target (removes the `LabDemo`/`LabCmd` services, the `LabDemo`
task, the benign `lab-*.txt` files, and open SMB sessions; add `-RemoveSysmon` to uninstall Sysmon), or
restore the clean snapshot. For the whole lab: `vagrant destroy -f` (Option A) or delete the VMs
(Option B). Confirm with `Get-LateralTelemetryStatus.ps1`.
