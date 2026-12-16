# Answers: Windows Lateral Movement

Course: PEN-300, Module 13 · Worked solutions for `lab/README.md`. Every step runs on the `lab.local`
VMs you own, with the lab password you set, using built-in tooling. **No hash or ticket is passed
anywhere** — the credential-reuse classes are reasoned about, and the exercises below show why the
logon/execution detections cover them regardless.

Scripts referenced live in `lab/scripts/`. Event field names follow the Microsoft Security-event schema.
Treat all output below as *representative* — your IPs, LogonIds and timestamps will differ.

---

## Exercise 1 — Prove the telemetry is live

**Solution.** On WS02 and DC01, elevated, in `lab/`:

```powershell
sysmon -accepteula -i .\configs\sysmon-lateral.xml      # if not already installed
.\scripts\Enable-LateralAuditing.ps1
.\scripts\Get-LateralTelemetryStatus.ps1
```

Then prove each source by generating one event:

```powershell
notepad.exe ; Start-Sleep 1 ; Stop-Process -Name notepad
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 5 |
  Where-Object Id -eq 1 | Select-Object -First 1 | Format-List TimeCreated, Message
whoami > $null
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4688} -MaxEvents 1   # cmdline present?
```

**Expected result / matrix row.**

| Source | State | Concrete evidence | Version |
|--------|-------|-------------------|---------|
| Sysmon | ON | EID 1 for `notepad.exe` | v15.15 (schema 4.90) |
| 4624/4648/4672 auditing | ON | `auditpol` shows Logon/Special Logon = Success | Win11 24H2 / Svr2022 |
| 4688 + cmdline | ON | 4688 shows Process Command Line | — |
| 4697/4698 | ON | Other Object Access = Success | — |
| WMI-Activity/Operational | ON | `wevtutil gl` → enabled: true | — |
| WinRM/Operational | ON | enabled: true | — |
| PowerShell 4104 | ON | ScriptBlockLogging reg = 1 | — |
| DC 4768/4769/4776 | ON (DC) | Kerberos/Credential Validation = Success | — |

**Decision point.** The three operational logs and Script Block Logging are **off on a bare image**.
A "no WMI events" result before Exercise 1 means *the log was disabled*, not *no activity* — this is the
single most common false-negative in the module.

**Dead end worth knowing.** `auditpol` changes are per-machine and survive reboot, but a **GPO** that
sets a conflicting policy will revert them at the next refresh. In this lab the DC does not push a
conflicting policy; in a real domain, set it by GPO, not local `auditpol`.

---

## Exercise 2 — The logon-type trail of a single hop

**Solution.** On WS01 as yourself, make one authenticated hop and capture both ends:

```powershell
# WS01 (source):
Invoke-Command -ComputerName WS02 -Credential (Get-Credential lab.local\svc-admin) { hostname }
.\scripts\Watch-LateralMovement.ps1 -Minutes 5      # the 4648 is HERE (source)
# WS02 (target):
.\scripts\Watch-LateralMovement.ps1 -Minutes 5      # the 4624 + 4672 are HERE (target)
```

**Expected result.**

- On **WS01**: **4648** — "A logon was attempted using explicit credentials," Account Whose Credentials
  Were Used = `lab.local\svc-admin`, Target Server Name = `WS02`, Process = `powershell.exe`.
- On **WS02**: **4624**, **Logon Type 3**, **Authentication Package Kerberos** (you used the hostname),
  Account `LAB\svc-admin`, from `10.13.37.11`. Immediately a **4672** (svc-admin is a local admin on
  WS02 → special privileges) sharing the same LogonId.

**Reasoning.** 4648 proves *intent on the source* (A used B's creds to reach C); 4624 proves *the logon
landed on the target*; 4672 proves it was *administrative*. Correlating the pair across hosts is how you
reconstruct a hop — a single-host view sees only half.

**Dead end.** If you ran the whole thing on one VM (no second host), there is no type-3 logon to find —
network logons require crossing the network. You need WS02 up.

---

## Exercise 3 — Hostname vs IP: Kerberos vs NTLM

**Solution.**

```powershell
# by name (Kerberos):
Invoke-Command -ComputerName WS02           -Credential $c { 1 }
# by IP (forces NTLM):
Invoke-Command -ComputerName 10.13.37.12    -Credential $c { 1 }
```

**Expected result.**

| Reference | Target 4624 Auth Package | DC event |
|-----------|--------------------------|----------|
| `WS02` (hostname) | **Kerberos** | **4769** TGS for `HTTP/WS02` (WinRM SPN) |
| `10.13.37.12` (IP) | **NTLM** | **4776** credential validation; **no 4769** |

**Reasoning.** Kerberos needs an SPN, which needs a name; an IP has no SPN, so Windows falls back to
NTLM. Therefore an **admin NTLM type-3 logon where the environment normally uses Kerberos** is
anomalous — and because **pass-the-hash is NTLM by construction**, this is one of the highest-value
lateral-movement hunts. (Connecting by IP is also how an operator deliberately forces NTLM.)

**Dead end.** `Enter-PSSession 10.13.37.12` may fail with a TrustedHosts error on a client when NTLM is
used to an IP that is not in `WinRM/TrustedHosts`. That failure is itself telemetry (a failed 4625/NTLM)
— note it rather than "fixing" it blindly.

---

## Exercise 4 — Fire and detect each built-in channel

**Solution.** From WS01, run each against WS02, then read WS02's log with `Watch-LateralMovement.ps1`.
Raw commands (or `Invoke-LabRemoteExec.ps1 -Target WS02 -Channel <name>`):

```powershell
# admin-share + service:
net use \\WS02\ADMIN$ /user:lab.local\svc-admin *
copy C:\Windows\System32\cmd.exe \\WS02\ADMIN$\benign.exe   # any benign binary for staging
sc.exe \\WS02 create LabDemo binPath= "C:\Windows\benign.exe" start= demand ; sc.exe \\WS02 start LabDemo
# service-only (command-line binPath):
sc.exe \\WS02 create LabCmd  binPath= "cmd /c whoami > C:\Windows\Temp\lab-service.txt" start= demand
sc.exe \\WS02 start LabCmd            # "start failed" is EXPECTED; the command already ran
# WMI:
Invoke-CimMethod -CimSession (New-CimSession WS02 -Credential $c) -ClassName Win32_Process `
  -MethodName Create -Arguments @{CommandLine='cmd /c whoami > C:\Windows\Temp\lab-wmi.txt'}
# WinRM:
Invoke-Command -ComputerName WS02 -Credential $c { whoami > C:\Windows\Temp\lab-winrm.txt }
# scheduled task:
schtasks /create /s WS02 /u lab.local\svc-admin /p * /tn LabDemo /sc once /st 00:00 `
  /tr "cmd /c whoami > C:\Windows\Temp\lab-schtask.txt" /ru SYSTEM ; schtasks /run /s WS02 /tn LabDemo
# DCOM:
$d=[activator]::CreateInstance([type]::GetTypeFromProgID('MMC20.Application','WS02'))
$d.Document.ActiveView.ExecuteShellCommand('cmd.exe',$null,'/c whoami > C:\Windows\Temp\lab-dcom.txt','7')
```

**Expected result matrix.**

| Channel | Target process (Sysmon 1 Parent→Image) | Signature artefact | ATT&CK |
|---------|----------------------------------------|--------------------|--------|
| Admin-share + service | `services.exe` → `benign.exe` | **7045/4697** install; **11** file in `C:\Windows`; pipe `svcctl` | T1021.002 / T1569.002 |
| Service-only | `services.exe` → `cmd.exe` | **7045/4697** with `cmd /c` binPath (glaring) | T1021.002 / T1569.002 |
| WMI | **`WmiPrvSE.exe`** → `cmd.exe` | **WMI-Activity/Operational 5857/5860** | T1047 / T1021.003 |
| WinRM | **`wsmprovhost.exe`** → `cmd.exe` | **PowerShell 4104** + WinRM/Operational | T1021.006 |
| Scheduled task | `svchost.exe` (Schedule) → `cmd.exe` | **4698** + TaskScheduler 106/200 | T1053.005 |
| DCOM | **`mmc.exe`** → `cmd.exe` | DistributedCOM; `mmc`→`cmd` lineage | T1021.003 |

Every channel also wrote **4624 type 3 + 4672** on WS02 and **4648** on WS01.

**Reasoning / decision points.**
- The **ParentImage** is the discriminator that survives obfuscation: a `cmd.exe` whose parent is
  `WmiPrvSE.exe`, `wsmprovhost.exe`, or `mmc.exe` is almost never benign. Renaming the payload does not
  change its parent.
- The `sc ... start` "failure" for the command-line service is expected and is *not* a dead end — check
  the output file; the command ran before SCM gave up waiting for a service control response.
- WMI/DCOM both use **135 + a dynamic high port**; if the channel hangs, a firewall is dropping the
  dynamic port — note the DistributedCOM 10028 and move on (that is Exercise 7 territory).

**Dead end.** `copy` into `\\WS02\ADMIN$` fails with "Access is denied" if `svc-admin` is **not** a local
admin on WS02 — re-check `Setup-Member.ps1` ran and added it. Also: Defender may quarantine a real
malicious staged binary; we stage a copy of `cmd.exe`, which is benign, precisely to avoid confounding
the exercise with an AV event.

---

## Exercise 5 — Baseline the legitimate remote-management noise

**Solution.** Generate normal activity and collect the non-probe type-3 / WMI / WinRM events:

```powershell
gpupdate /force          # pulls policy from the DC -> benign type-3 to DC01
# open Event Viewer -> "Connect to Another Computer" -> WS02  (benign WinRM/WMI)
.\scripts\Watch-LateralMovement.ps1 -Minutes 10
```

**Expected result.** Benign type-3 logons from DC01 (GPO/DNS), `MACHINE$` account logons, and
WMI-Activity from management/monitoring. Baseline table:

| Benign source | What it is | Typical signature |
|---------------|-----------|-------------------|
| `DC01$` / `10.13.37.10` | GPO, DNS, Netlogon | type 3, Kerberos, **no 4672** |
| `WS02$` (self) | local service activity | WMI-Activity by `svchost`/`WmiPrvSE` with no child process |
| Event Viewer MMC | admin console | WinRM/WMI with an interactive user, expected hours |

**Reasoning.** The real discriminator is not "a type-3 logon" (constant) but **type 3 + 4672** (admin
network logon — rare), or **NTLM where Kerberos is normal**, or an **unusual source→destination pair**
(workstation→workstation). Cite two benign events you saw to justify why a flat "any type 3" rule is
unusable.

**Dead end.** Counting every `WmiPrvSE.exe` as malicious: the WMI provider host runs constantly for
benign management. The signal is `WmiPrvSE.exe` spawning a **child process** (especially a shell), not
its mere existence.

---

## Exercise 6 — Reason about credential reuse (conceptual)

**Solution / expected write-ups.**

- **Pass-the-hash (T1550.002).** Adds nothing new to detect: it produces a **4624 type 3** (or **type 9**
  when injected via a `runas /netonly`-style flow) with **Authentication Package = NTLM**, then one of
  the channels in Exercise 4. **Already-built detection:** Exercise 3's "NTLM type-3 admin logon where
  Kerberos is expected" + Exercise 4's channel artefacts. Nothing about the hash changes the execution
  trail.
- **Overpass-the-hash (T1550.002 → Kerberos).** Uses the stolen key to get a real TGT → **4768** on the
  DC, often **RC4 etype 0x17** when only an NT hash was available. **Already-built detection:** the DC
  Kerberos view from Exercises 2–3 (watch for RC4 TGTs from odd accounts/hosts).
- **Pass-the-ticket (T1550.003).** Injects a TGT/TGS → **4769/4624 Kerberos with no matching 4768** on
  the DC (the ticket was not issued there), plus lifetime anomalies. **Already-built detection:** DC
  correlation — a service-ticket use with no preceding TGT request.

Optionally generate the benign type-9 shape with a password (not a hash):

```powershell
runas /netonly /user:lab.local\svc-admin "cmd /c whoami /all"   # produces a 4624 Logon Type 9 on WS01
```

**Reasoning.** This is the module's thesis: **detection keys on the logon + execution artefact, not on
the hash tool.** Because PtH is NTLM, OPtH/PtT are Kerberos anomalies, and all still run through
services.exe/WmiPrvSE/wsmprovhost/etc., the detections you already built cover them. You never needed a
hash-passer to learn to catch one.

**Dead end.** Looking for a "mimikatz signature" or a specific tool artefact is the wrong frame — tooling
changes constantly; the authentication-package + logon-type + parent-process artefacts do not.

---

## Exercise 7 — Apply and verify a structural mitigation

**Solution (option a — host firewall, the most reproducible).** On WS02:

```powershell
New-NetFirewallRule -DisplayName 'LAB-block-DCOM-from-WS01' -Direction Inbound -Action Block `
  -Protocol TCP -LocalPort 135 -RemoteAddress 10.13.37.11
```

Re-run the DCOM channel from WS01 → it fails; on WS02 observe **DistributedCOM 10028** ("DCOM was unable
to communicate… ") / an RPC error. Repeat for 5985 (WinRM) and 445 (SMB) to see each channel's failure.

**Option b — Protected Users.** On DC01: `Add-ADGroupMember 'Protected Users' svc-admin`. After a fresh
logon, svc-admin can no longer use NTLM or RC4 and has no cached creds — re-run Exercise 3 by IP and see
the NTLM path now **fail** rather than succeed.

**Option c — Remote Credential Guard / Restricted Admin RDP.** `mstsc /remoteGuard` (or `/restrictedAdmin`)
to WS02; verify no reusable credential is deposited (no plaintext/hash for the RDP user in WS02's LSASS).
Honestly note if your virtualisation stack cannot expose the required VBS features and reason about
coverage instead.

**Success evidence.** A failed channel + its log artefact (10028), or the changed NTLM/RC4 behaviour, or
the running-state check — plus: "Firewall segmentation stops the *transport*; Protected Users / RCG stop
the *reusable credential*; LAPS/tiered admin stop the *spread*."

**Dead end.** Blocking 445 outright can break DNS-over-SMB-dependent niceties and file access — in
production you *allow from management hosts*, not block globally. Note the trade-off.

---

## Exercise 8 — Capstone matrix

**Solution.** A complete deliverable looks like the content.md "Detection and mitigation" table,
*populated with your own observed event IDs and marked for reproduction*. Minimum rows: the six channels
plus PtH/OPtH/PtT. Each row: ATT&CK ID · unavoidable artefact · data source used · detection rule ·
mitigation · reproduced-or-reasoned · a known FP. Close with the ranked mitigations and one line each:

1. **LAPS** — stolen local-admin hash spreads nowhere.
2. **Tiered admin** — privileged creds never land on a low-tier host to be stolen.
3. **Protected Users / Remote Credential Guard / Restricted Admin** — no reusable secret left behind.
4. **Host-firewall segmentation** — block 445/135/5985 between peer workstations.
5. **Centralised logon + channel auditing** — the backstop when a control is bypassed.
6. **Protocol hygiene** — WDigest off, AES over RC4, NTLM restricted, SMB signing, WinRM constrained.

Mark honestly: the six channels and the logon detections are **reproduced**; the three credential-reuse
classes and any VBS-dependent control (RCG) are **reasoned** (plus an optional benign type-9 demo).

---

## Self-check quiz

1. What are the two primitives every lateral-movement technique composes?
2. Which Windows Security event, and which **field**, is the single most important indicator of a network
   logon? Which logon **type** value signals it?
3. On which host does **4648** land, and on which does **4624** land, for one hop A→B?
4. You see a **4624 type 3 with Authentication Package = NTLM** to an administrative share in a
   Kerberos-first domain. Why is that suspicious, and which credential-reuse class does it most suggest?
5. For the WMI channel, what process is the parent of the executed command, and which operational log
   carries the channel-specific artefact?
6. Why does the `sc.exe \\host create ... binPath= "cmd /c ..."` service "fail to start," and why does
   that not matter to the attacker?
7. Which **two** events pair to identify an *administrative* network logon (the lateral-movement subset
   that matters), and by what field do you correlate them?
8. Explain in one sentence why you can detect pass-the-hash without ever running a hash-passing tool.
9. Name the structural mitigation that most directly defeats reuse of a **local-admin** hash across peer
   workstations, and the one that keeps **domain-admin** credentials off low-tier hosts.
10. Referencing a target by **IP** instead of hostname changes the telemetry how, and why would an
    operator do it deliberately?

### Answers

1. **Remote authentication** (prove you may log on — password, hash, or ticket) and **remote code
   execution** (make a service on the target run your code).
2. **Event 4624**, field **Logon Type**; the network-logon value is **Type 3**.
3. **4648** (explicit credentials) lands on the **source** (A); **4624** (the logon) lands on the
   **target** (B).
4. NTLM is the fallback used when Kerberos cannot be (e.g. by-IP, or a bare NT hash), so admin NTLM
   type-3 where Kerberos is normal is anomalous; it most suggests **pass-the-hash (T1550.002)**, which is
   NTLM by construction.
5. Parent = **`WmiPrvSE.exe`**; log = **Microsoft-Windows-WMI-Activity/Operational** (EID 5857/5860/5861).
6. A command line is not a real service, so SCM never gets a service-control response and reports a start
   failure — but the process (`cmd /c …`) was already launched as SYSTEM, so the code ran.
7. **4624 (type 3)** + **4672 (special privileges)**, correlated by the shared **LogonId**.
8. Because the detection keys on the **logon and execution artefacts** (type-3/NTLM 4624, 4672, the
   channel's parent-process/operational-log signature), which are identical whether the operator typed a
   password or passed a hash — the tool leaves no *additional* artefact you must detect.
9. **LAPS** (unique local-admin passwords → a stolen local hash is useless elsewhere); **tiered
   administration** (privileged credentials never authenticate to a lower-tier host).
10. By IP there is no SPN, so Kerberos cannot be used and Windows falls back to **NTLM**: the target's
    4624 shows the NTLM package and the DC logs **4776** instead of **4769**. An operator forces NTLM to
    enable pass-the-hash and to avoid leaving Kerberos ticket artefacts.
