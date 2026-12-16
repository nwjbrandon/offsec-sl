# Windows Lateral Movement

Course: PEN-300, Module 13 · Level 300 · Builds directly on Module 12 (Windows Credentials) — where you
learned *where* Windows keeps secrets and how their theft is seen — and on Module 10 (Windows
Post-Exploitation) and Module 04 (Process Injection). Module 12 taught where the fuel comes from; **this
module is where that fuel is spent.** Having admin on one host, an operator reuses credentials to reach
a *second* host, then a third, until they land on something that matters (a file server, a DC). That is
*lateral movement*, and every step is some flavour of the same two primitives: **authenticate to a
remote host**, then **cause code to run there**.

This module is **build-then-detect, and credential-reuse-conceptual.** You will stand up a tiny Active
Directory lab **on your own machine**, move laterally between hosts you own **using built-in Windows
tooling and legitimate lab credentials you hold**, and then build the **detections** a blue team uses to
catch exactly that movement: Windows Security logon events (**4624 / 4648 / 4672**), Sysmon, and the
**WMI-Activity** and **WinRM/PowerShell** operational logs. The credential-*reuse* techniques —
pass-the-hash, pass-the-ticket, overpass-the-hash — are taught **conceptually only**: you reason about
the artefact each leaves (and why your logon-event detections already cover it) without any
hash-passing or ticket-injection tool being shipped or run. The whole point of ending on detection is
that the *authentication* and *execution* artefacts are the same whether the operator typed a password
or passed a hash, so a defender who watches those artefacts catches both.

**Everything here runs on local VMs you own.** The lab is a self-contained `lab.local` domain built with
Vagrant (pinned Microsoft *evaluation* images) or from the Microsoft Evaluation Center ISOs. Nothing is
uploaded anywhere, no step targets a machine you do not own, and no turnkey credential-reuse tooling is
provided.

## Learning objectives

By the end of this module you should be able to:

1. State the two primitives every lateral-movement technique composes — **remote authentication** and
   **remote code execution** — and for each of the six built-in execution channels (**admin-share +
   service**, **WMI**, **WinRM/PSRemoting**, **scheduled tasks**, **service control**, **DCOM**) name
   the transport/port it uses, the process that ends up running your code, and the host- and
   wire-artefact it cannot avoid.
2. Perform each channel between two Windows hosts you own using **only built-in tooling** (`sc.exe`,
   `schtasks`, `Invoke-CimMethod`/`wmic`, `winrs`/`Invoke-Command`, DCOM activators) and legitimate lab
   credentials, and read the resulting telemetry.
3. Explain the Windows **logon-type** taxonomy (2, 3, 9, 10) and why **type 3 network logons** and
   **4648 explicit-credential** events are the backbone of lateral-movement detection, including which
   type each execution channel produces.
4. Describe, conceptually, the credential-reuse classes under **T1550** — pass-the-hash (NTLM),
   overpass-the-hash and pass-the-ticket (Kerberos) — and show *why the same 4624/4648/4672 and
   execution artefacts fire* so your detections cover them without any hash/ticket tool.
5. Build and verify SIEM-ready detections for each channel — the Security event IDs (4624/4648/4672,
   7045/4697, 4698), the **WMI-Activity** and **WinRM/PowerShell** operational logs, and Sysmon
   process-create/network/named-pipe events — and state each rule's known false positives.
6. Map the module to **MITRE ATT&CK T1021** (Remote Services) and **T1550** (Use Alternate
   Authentication Material), and write the mitigations: logon-type monitoring, **LAPS**, the **tiered
   administration** model, Protected Users / Remote Credential Guard, and host-firewall segmentation.

## Background

### The one picture: two primitives, six channels

Lateral movement is not a single tool. It is a *pattern*: reach a remote host's authentication surface,
prove you are allowed in (a password, a hash, or a ticket), then persuade some service on that host to
run your code. Keep this frame in your head — every technique below is a different answer to "which
service runs my code, and over which port," bolted onto the *same* authentication step.

```
        ┌─────────── ON THE SOURCE HOST (you have admin here) ───────────┐
        │   credential material: password  |  NT hash  |  Kerberos ticket │
        └───────────────────────────────┬────────────────────────────────┘
                                         │  (1) REMOTE AUTHENTICATION
                                         │      NTLM or Kerberos over the channel's port
                                         ▼
        ┌──────────────── ON THE TARGET HOST (you want admin here) ───────┐
        │  (2) REMOTE CODE EXECUTION — pick a service already listening:   │
        │                                                                  │
        │   445/tcp  SMB   ── ADMIN$ copy + SCM create service ─► services.exe → your.exe
        │   135/tcp  DCOM  ── Win32_Process.Create (WMI)        ─► WmiPrvSE.exe → your cmd
        │   135/tcp  DCOM  ── MMC20/ShellWindows activation     ─► mmc.exe/explorer.exe → cmd
        │   5985/tcp WinRM ── Invoke-Command / winrs            ─► wsmprovhost.exe → your code
        │   445/tcp  SMB   ── schtasks /create /s              ─► svchost(Schedule) → your task
        │   445/tcp  SMB   ── sc \\host create                 ─► services.exe → your service
        └──────────────────────────────────────────────────────────────────┘
   Every arrow writes a 4624 (type 3) on the target. Each channel ALSO writes a channel-specific
   artefact (7045, 4698, a WMI-Activity entry, a WinRM operational event) you can key a detection on.
```

The authentication step is what credential-reuse abuses: **pass-the-hash** feeds an NT hash into NTLM,
**overpass-the-hash / pass-the-ticket** feed a key or ticket into Kerberos — but the *result on the
target* is the same network logon and the same execution channel. So we learn the channels (where the
detections live), then reason about the authentication variants (which do not change those detections).

### The logon-type taxonomy — the backbone of detection

Every successful authentication writes a **Security Event 4624** on the authenticating host, and its
single most important field is **Logon Type**. Lateral movement lives almost entirely in a few types:

| Type | Name | Means | Lateral-movement relevance |
|------|------|-------|----------------------------|
| 2 | Interactive | Someone at the keyboard / console | Baseline; *not* remote. A type 2 by a service account is suspicious. |
| 3 | Network | Auth to a service over the network (SMB, WMI, WinRM, etc.) | **The signature of almost all lateral movement.** Every channel above produces one on the target. |
| 9 | NewCredentials | `runas /netonly` — process keeps local identity but uses *other* creds for network auth | **The pass-the-hash / overpass-the-hash artefact.** A type 9 is how injected credentials are used outbound. |
| 10 | RemoteInteractive | RDP / Terminal Services | Lateral movement by RDP; drags a full interactive session (and its credentials) onto the target. |

Two companion events complete the picture:

- **4648 — logon with explicit credentials.** Written on the *source* host whenever a process supplies
  a username/password that is *not* the logged-on user's — i.e. almost every "connect to host X as
  admin Y" action, and every `runas`. It names the **target server** and the **account used**, so it is
  the clearest "A tried to use credentials to reach B" signal you get.
- **4672 — special privileges assigned to new logon.** Written when a logon is granted
  administrator-equivalent privileges (SeDebugPrivilege, SeTcbPrivilege, etc.). A 4624-type-3
  immediately followed by a 4672 means **an administrative network logon** — exactly what remote code
  execution needs, and far rarer (hence higher-signal) than ordinary type-3 logons to file shares.

The detection thesis of the module: **a type-3 (or type-9) network logon, paired with a 4672 admin
grant, paired with a channel-specific execution artefact, is lateral movement** — and this holds
whether the operator used a password, a hash, or a ticket.

### NTLM vs Kerberos — what the authentication looks like

- **Kerberos** (the default inside a domain, when you reference the target by its **hostname/FQDN**):
  the source requests a service ticket (TGS) for the target's service SPN. On a DC this is **4768**
  (TGT) and **4769** (TGS) events; on the target a 4624 whose *Authentication Package* is `Kerberos`.
- **NTLM** (the fallback, and what you get when you reference the target by **IP address**, cross a
  trust the wrong way, or feed a bare NT hash): the target writes a 4624 whose package is `NTLM` and
  (on the account's domain) the DC may log **4776** credential validation. Excess NTLM where Kerberos
  should be used is itself a smell — and **pass-the-hash is NTLM by construction**, so NTLM-package
  type-3 logons to admin shares are a prime hunting ground.

This distinction matters for detection: referencing a host by IP forces NTLM and so *changes the
telemetry*, which is why operators sometimes do it and why defenders watch for it.

## Technique walkthroughs

Each channel below states **what runs your code**, **why it works**, the **transport/port**, the
**commands** (built-in, run with legitimate lab credentials), the **expected on-target process**, and
the **artefacts + detection** you build from it. The lab performs every one between hosts you own.

### 1. Admin shares + service creation (the "PsExec pattern") — T1021.002, T1569.002

**What runs your code / why it works.** Any member of the target's local Administrators group can reach
its hidden **administrative shares** (`ADMIN$` → `C:\Windows`, `C$` → `C:\`, `IPC$` → the named-pipe
endpoint) over SMB, and can talk to its **Service Control Manager (SCM)** remotely. The classic pattern:
copy a binary into `ADMIN$`, then create and start a service pointing at it — SCM launches it as
**SYSTEM**. This is what Sysinternals **PsExec** automates; the built-in equivalent is `net use` +
`copy` + `sc.exe`.

**Transport/port.** SMB **445/tcp** (and the SCM remote protocol, MS-SCMR, runs over SMB named pipes).

**Commands (built-in, lab creds).**

```powershell
# From the source host, as a lab account that is admin on WS02:
net use \\WS02\ADMIN$ /user:lab.local\svc-admin *        # authenticate (prompts for the lab password)
copy .\benign.exe \\WS02\ADMIN$\benign.exe               # stage into C:\Windows
sc.exe \\WS02 create LabDemo binPath= "C:\Windows\benign.exe" start= demand
sc.exe \\WS02 start LabDemo                               # SCM launches it as SYSTEM
```

**Expected on-target.** `services.exe` spawns your binary; a **service install** is recorded.

**Artefacts + detection.** On the target: **4624 type 3** (+ **4672** if admin), **7045** "A service was
installed in the system" (System log) / **4697** (Security, if audited), **5140/5145** (a share — `ADMIN$`
— was accessed, with SACL), and Sysmon **Event 1** showing `services.exe` → your binary and **Event 11**
(file created in `C:\Windows`) and **Event 18** (named pipe) for the SCM/PsExec pipe. On the source:
**4648**. PsExec specifically creates a named pipe like `\\.\pipe\PSEXESVC`, a well-known IOC.

### 2. WMI remote process creation — T1047, T1021.003

**What runs your code / why it works.** The **Win32_Process** WMI class exposes a `Create` method;
invoking it on a remote host spawns a process there, run by the WMI provider host **`WmiPrvSE.exe`**. No
file needs to be pre-staged and no service is installed — a big reason WMI is a favourite "living off
the land" channel.

**Transport/port.** By default over **DCOM**: **135/tcp** (the RPC endpoint mapper) then a dynamically
negotiated high port. WMI can also ride **WinRM** (5985) with `-ComputerName` over the WSMan transport.

**Commands (built-in, lab creds).**

```powershell
$cred = Get-Credential lab.local\svc-admin
Invoke-CimMethod -ComputerName WS02 -ClassName Win32_Process -MethodName Create `
  -Arguments @{ CommandLine = 'cmd /c whoami > C:\Windows\Temp\lab.txt' } `
  -CimSession (New-CimSession -ComputerName WS02 -Credential $cred)
# legacy equivalent:  wmic /node:WS02 /user:... process call create "cmd /c ..."
```

**Expected on-target.** `WmiPrvSE.exe` → `cmd.exe` (your command). No service, no new binary required.

**Artefacts + detection.** On the target: **4624 type 3** (+4672), and — the channel-specific signal —
the **Microsoft-Windows-WMI-Activity/Operational** log: **EID 5857** (provider loaded), **5860/5861**
(temporary/permanent event consumer registration — the persistence shape), and Sysmon **Event 1** with
**`WmiPrvSE.exe` as the ParentImage** (the tell-tale: ordinary processes are not children of
`WmiPrvSE`). On the source, **4648** if explicit creds were supplied.

### 3. WinRM / PowerShell Remoting — T1021.006

**What runs your code / why it works.** Windows Remote Management (WinRM) is the WSMan-based remote
management service; **PowerShell Remoting** (`Invoke-Command`, `Enter-PSSession`) and `winrs` run on top
of it. Remote commands execute inside **`wsmprovhost.exe`** on the target. It is enabled by default on
Server and trivially enabled on clients, making it a clean, well-logged channel operators and admins
both love.

**Transport/port.** WSMan over HTTP **5985/tcp** (or HTTPS **5986**).

**Commands (built-in, lab creds).**

```powershell
$cred = Get-Credential lab.local\svc-admin
Invoke-Command -ComputerName WS02 -Credential $cred -ScriptBlock { whoami; hostname }
Enter-PSSession  -ComputerName WS02 -Credential $cred          # interactive
winrs -r:WS02 -u:lab.local\svc-admin  "hostname"               # the built-in CLI client
```

**Expected on-target.** `wsmprovhost.exe` hosts the runspace; child processes descend from it.

**Artefacts + detection.** On the target: **4624 type 3** (+4672); the
**Microsoft-Windows-WinRM/Operational** log (session created); and, most valuable, the
**Microsoft-Windows-PowerShell/Operational** log — **EID 4104 Script Block Logging** (records the actual
script text) and **4103 module logging** — plus Sysmon **Event 1** with `wsmprovhost.exe` as parent.
Script Block Logging is the single richest lateral-movement detection source when it is enabled.

### 4. Scheduled tasks — T1053.005

**What runs your code / why it works.** The Task Scheduler service can create and run tasks on a remote
host. `schtasks /create /s <host>` registers a task; `/run` executes it immediately. The task action
runs under whatever account you specify (often SYSTEM via `/ru SYSTEM`). Legacy `at` did the same before
Windows 8.

**Transport/port.** SMB **445/tcp** (the ATSvc/ITaskSchedulerService RPC rides named pipes over SMB).

**Commands (built-in, lab creds).**

```powershell
schtasks /create /s WS02 /u lab.local\svc-admin /p * /tn LabDemo /sc once /st 00:00 `
         /tr "cmd /c whoami > C:\Windows\Temp\lab.txt" /ru SYSTEM
schtasks /run /s WS02 /tn LabDemo
schtasks /delete /s WS02 /tn LabDemo /f
```

**Expected on-target.** The Schedule service (inside `svchost.exe`) launches `taskhostw.exe`/your command.

**Artefacts + detection.** On the target: **4624 type 3** (+4672); **4698** "a scheduled task was
created" (Security); the **Microsoft-Windows-TaskScheduler/Operational** log (**EID 106** registered,
**200/201** action started/completed); Sysmon **Event 1** with the Schedule-service `svchost` as parent.

### 5. Remote service control — T1021.002, T1569.002

**What runs your code / why it works.** A narrower cousin of (1): you do not need to copy a binary if
the code you want to run is *already present* (or is a one-liner). `sc.exe \\host create` with a
`binPath=` of `cmd /c ...` makes SCM run your command directly as SYSTEM, no file staging. This is the
"create a service whose binary is a command line" trick.

**Transport/port.** SMB **445/tcp** (MS-SCMR over named pipes).

**Commands (built-in, lab creds).**

```powershell
sc.exe \\WS02 create LabCmd binPath= "cmd /c whoami > C:\Windows\Temp\lab.txt" start= demand
sc.exe \\WS02 start  LabCmd        # SCM runs the command line as SYSTEM (service will "fail" to start — expected)
sc.exe \\WS02 delete LabCmd
```

**Expected on-target.** `services.exe` → `cmd.exe`; the service "fails" because a command line is not a
real service, but your code already ran.

**Artefacts + detection.** **7045** / **4697** service install (binPath of a command line is a glaring
IOC), **4624 type 3** + **4672**, Sysmon **Event 1** with `services.exe` as parent of `cmd.exe`.

### 6. DCOM lateral execution — T1021.003

**What runs your code / why it works.** Several DCOM objects expose methods that ultimately run a shell
command, and they can be instantiated *remotely*. The classic trio is **`MMC20.Application`**
(`Document.ActiveView.ExecuteShellCommand`), **`ShellWindows`** and **`ShellBrowserWindow`**
(`Document.Application.ShellExecute`). Because the command is launched by **`mmc.exe`** or
**`explorer.exe`**, it blends into normal desktop activity — the attraction of DCOM.

**Transport/port.** **DCOM 135/tcp** + dynamic RPC.

**Commands (built-in, lab creds — identity via the current/scheduled context).**

```powershell
$dcom = [activator]::CreateInstance([type]::GetTypeFromProgID('MMC20.Application','WS02'))
$dcom.Document.ActiveView.ExecuteShellCommand('cmd.exe',$null,'/c whoami > C:\Windows\Temp\lab.txt','7')
```

**Expected on-target.** `mmc.exe` (or `explorer.exe` for the Shell* objects) spawns `cmd.exe`.

**Artefacts + detection.** **4624 type 3** (+4672); **Microsoft-Windows-DistributedCOM** events
(**10028/10036** permission/activation failures when it is *blocked* — useful for the hardened case);
and the highest-signal host artefact: Sysmon **Event 1** showing **`mmc.exe`/`explorer.exe` as the
parent of `cmd.exe`**, which almost never happens benignly.

### 7. The credential-reuse classes — conceptual only (T1550)

This is the "how you authenticate" half, drawn *conceptually*. No hash-passing or ticket-injection tool
is shipped or run; the lab uses the lab passwords you set. The purpose here is to show that **each class
funnels back to the 4624/4648/4672 and channel artefacts you already detect.**

- **Pass-the-hash (PtH) — T1550.002.** NTLM authenticates with the *NT hash*, never the plaintext. An
  operator who stole a local-admin NT hash (Module 12) can authenticate NTLM to any host that trusts it,
  *without cracking it*. **Artefact:** a **4624 type 3** (often **type 9 / 4648** when injected via a
  `runas /netonly`-style flow) whose **Authentication Package is NTLM**, followed by any channel above.
  PtH does not change the execution artefact — it changes *how the logon was proven*, and it is NTLM, so
  **NTLM-package admin network logons are the detection.** The mitigation is that the hash be *useless
  elsewhere*: unique local-admin passwords (**LAPS**) and not letting privileged hashes land on
  low-tier hosts.

- **Overpass-the-hash (OPtH) — T1550.002 → Kerberos.** Use a stolen NT/AES key to request a *real*
  Kerberos TGT, then operate as normal Kerberos. **Artefact:** an anomalous **4768** (TGT request),
  often with **RC4 (etype 0x17)** when only an NT hash was available, from a host/account pattern that
  does not fit — plus the usual target-side 4624/channel events.

- **Pass-the-ticket (PtT) — T1550.003.** Inject a stolen or forged **TGT/TGS** directly into a logon
  session and use it. **Artefact:** Kerberos-package **4624**s with **no corresponding 4768** on the DC
  (the ticket was not obtained there), ticket lifetime/anomaly mismatches, and — for forged Golden/Silver
  tickets (Module 16 territory) — accounts or SIDs that should not have those tickets.

The through-line: **the execution channel detections (§1–6) and the logon-event detections (4624 type
3/9, 4648, 4672) fire regardless of the authentication variant.** A defender does not need to detect the
hash tool; they detect the *admin network logon + remote execution* it inevitably produces.

## Tools reference

All built into Windows or freely licensed; run everything against hosts you own with lab credentials you
set. Versions were validated in late 2025 — newer point releases are fine; **record what you used** in
Exercise 1.

| Tool | Version | Purpose | One-line example |
|------|---------|---------|------------------|
| `sc.exe` | built-in | Remote service create/start (admin-share & service channels) | `sc.exe \\WS02 create LabCmd binPath= "cmd /c ..."` |
| `net use` / `copy` | built-in | Authenticate to `ADMIN$`/`C$`, stage a file | `net use \\WS02\ADMIN$ /user:lab.local\svc-admin *` |
| `schtasks` | built-in | Remote scheduled task create/run/delete | `schtasks /create /s WS02 /tn LabDemo /tr "..." /ru SYSTEM` |
| `Invoke-CimMethod` / `wmic` | built-in (PS 5.1 / deprecated wmic) | Remote process create over WMI/DCOM | `Invoke-CimMethod -ComputerName WS02 -ClassName Win32_Process -MethodName Create ...` |
| `Invoke-Command` / `winrs` | built-in | WinRM / PowerShell Remoting execution | `Invoke-Command -ComputerName WS02 -Cred $c -ScriptBlock {whoami}` |
| DCOM activators | built-in (.NET) | Remote object instantiation (MMC20/ShellWindows) | `[activator]::CreateInstance([type]::GetTypeFromProgID('MMC20.Application','WS02'))` |
| PsExec | Sysinternals v2.x | Canonical reference for the admin-share+service pattern (not required; the lab uses built-ins) | `psexec \\WS02 -s cmd` |
| Sysmon | v15.15 (Sysinternals) | Process-create (1), network (3), named-pipe (17/18) telemetry | `sysmon -accepteula -i .\configs\sysmon-lateral.xml` |
| `auditpol` | built-in | Enable Logon/Logoff, object-access, SCM/task auditing (4624/4648/4672/4697/4698) | `auditpol /set /subcategory:"Logon" /success:enable /failure:enable` |
| `wevtutil` / `Get-WinEvent` | built-in | Enable & read WMI-Activity, WinRM, PowerShell operational logs | `wevtutil sl Microsoft-Windows-WMI-Activity/Operational /e:true` |
| Vagrant + VirtualBox | Vagrant 2.4.x / VBox 7.0.x | Build the pinned `lab.local` AD lab | `vagrant up` |

Note: **no credential-reuse tool** (hash-passer, ticket-injector) is listed or shipped — those classes
are reasoned about (§7), not run.

## Common pitfalls

- **Forcing NTLM without meaning to (or missing that you did).** Referencing a target by **IP address**
  forces NTLM instead of Kerberos and *changes the telemetry* (no 4769 on the DC; NTLM-package 4624 on
  the target). Operators exploit this; defenders must know a by-IP connection is a smell. Use hostnames
  in the lab unless an exercise says otherwise, and note which package appears.
- **Expecting a "service start succeeded" for the `sc create ... cmd /c` trick.** The service *fails* to
  start because a command line is not a real service — but your code already ran. A red "start failed"
  is the *expected* result, not a mistake.
- **Alerting on every type-3 logon.** File-share access, printer connections, and SCCM/GPO all produce
  type-3 logons constantly. The discriminators are **type 3 + 4672 (admin) + a channel artefact**, or
  **NTLM-package type 3 to an admin share**, or **an unusual source→destination pair**. Baseline normal
  type-3 flow first or drown.
- **Leaving Script Block Logging and the WMI/WinRM operational logs off.** These are *not* on by default
  on a bare VM. A "clean" WinRM or WMI result means nothing if the operational channel is disabled.
  Exercise 1 proves every source is live before you trust any negative.
- **Confusing where 4648 and 4624 land.** **4648** (explicit creds) is on the **source**; **4624**
  (the logon) is on the **target**. To reconstruct lateral movement you correlate the two, so collect
  from both hosts — a single-host view hides half the story.
- **Treating pass-the-hash as a different *detection* problem.** It is a different *authentication*, not
  a different *artefact*. If you built the type-3/NTLM/4672 + channel detections, you already catch PtH.
  Do not go looking for a "hash tool" signature that is not there.
- **Forgetting the DC's view.** Kerberos channels (hostname-referenced) write **4768/4769** on the DC;
  NTLM writes **4776**. The DC is a correlation goldmine — if your lab omits DC log collection you miss
  the authentication half.
- **No snapshots, no reset.** You will install services, create tasks, toggle auditing and WinRM. Snapshot
  every VM clean *and* after provisioning, and use the reset script between runs so stale `LabDemo`
  services/tasks do not pollute later detections.
- **Running a domain admin into a low-tier host to "test".** That is exactly the tier-0-exposure mistake
  the module teaches against — and it deposits reusable DA credentials in that host's LSASS. Use the
  dedicated `svc-admin` lab account, never the Domain Admin, for the member-to-member exercises.

## Key takeaways

- Lateral movement is two primitives — **remote authentication** then **remote code execution** —
  composed over one of six built-in channels (**admin-share+service, WMI, WinRM, scheduled task, service
  control, DCOM**). Learn the channel and you have learned the technique and the detection.
- **The logon event is the backbone.** Almost every channel writes a **4624 type 3** on the target; an
  injected credential adds **type 9**; the source writes **4648**; an admin logon adds **4672**.
  *Type 3 + 4672 + a channel artefact = lateral movement.*
- **Credential-reuse (T1550) changes the authentication, not the artefact.** Pass-the-hash is NTLM;
  overpass-the-hash/pass-the-ticket are Kerberos anomalies. All of them still produce the 4624/4648/4672
  and channel events you already detect — which is why detection is built on *those*, not on hash tools.
- Each channel has a **signature host artefact** beyond the logon: **7045/4697** (service), **4698** +
  TaskScheduler log (task), **WMI-Activity** + `WmiPrvSE.exe`-parent (WMI), **WinRM/PowerShell 4104**
  (WinRM), **`mmc.exe`/`explorer.exe`-parent** (DCOM). These are what turn a noisy type-3 stream into a
  precise alert.
- **Referencing a host by IP forces NTLM** and changes what the logs show — an operator tell and a
  detection opportunity in one.
- The durable mitigations are structural: **LAPS** (a stolen local hash spreads nowhere), the **tiered
  administration model** (privileged credentials never land on low-tier hosts), **Protected Users /
  Remote Credential Guard** (no reusable secret left behind), and **host-firewall segmentation** (block
  445/135/5985 between peer workstations).

## Further reading

Public references only.

- MITRE ATT&CK: **T1021 Remote Services** (.002 SMB/Windows Admin Shares, .003 DCOM, .006 WinRM); **T1047
  Windows Management Instrumentation**; **T1053.005 Scheduled Task**; **T1569.002 Service Execution**;
  **T1550 Use Alternate Authentication Material** (.002 Pass the Hash, .003 Pass the Ticket).
  https://attack.mitre.org/techniques/T1021/
- Microsoft, *4624(S): An account was successfully logged on* (logon types table):
  https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4624
- Microsoft, *4648(S): A logon was attempted using explicit credentials*:
  https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4648
- Microsoft, *4672(S): Special privileges assigned to new logon*:
  https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4672
- Microsoft, *About WMI* and *Tracing WMI Activity* (WMI-Activity/Operational log):
  https://learn.microsoft.com/windows/win32/wmisdk/tracing-wmi-activity
- Microsoft, *PowerShell Script Block Logging* (EID 4104) and *about_Remote*:
  https://learn.microsoft.com/powershell/scripting/learn/remoting/running-remote-commands
- Microsoft, *Windows Remote Management* (WinRM/WSMan):
  https://learn.microsoft.com/windows/win32/winrm/portal
- Microsoft, *Securing Privileged Access / the tiered access model* and *Protected Users security group*:
  https://learn.microsoft.com/security/privileged-access-workstations/privileged-access-access-model
- Microsoft, *Local Administrator Password Solution (Windows LAPS)*:
  https://learn.microsoft.com/windows-server/identity/laps/laps-overview
- Microsoft, *Remote Credential Guard* and *Restricted Admin mode for RDP*:
  https://learn.microsoft.com/windows/security/identity-protection/remote-credential-guard
- Microsoft Sysinternals, *Sysmon* (ProcessAccess, ProcessCreate, PipeEvent schema) and *PsExec*:
  https://learn.microsoft.com/sysinternals/downloads/sysmon

## Detection and mitigation

This is the heart of the module: for each execution channel and each credential-reuse class, the
unavoidable artefact, the data source, a plain-language detection rule, and the structural mitigation
that reduces lateral movement's reach. Everything here is derived from the mechanisms above; the lab
fires each detection with built-in tooling between hosts you own and verifies each mitigation, so you
have seen it work before you put it in a report.

### Logon-type monitoring — the foundation

Before any channel-specific rule, instrument and watch the logon events on **every** host (and the DC):

- **4624 Logon Type 3** — network logon. Baseline the normal source→destination pairs; alert on type-3
  logons **to** workstations **from** other workstations (peer-to-peer movement rarely happens benignly),
  and on type-3 logons whose **Authentication Package is NTLM** to an administrative context.
- **4624 Logon Type 9 (NewCredentials)** — the `runas /netonly` / injected-credential shape. Rare and
  high-signal; a type 9 outside known admin tooling is a strong pass-the-hash/overpass indicator.
- **4648 explicit credentials** (on the source) — "account A used credentials for account B to reach
  server C." Correlate with the matching 4624 on C to reconstruct the hop.
- **4672 special privileges** — pair with a type-3 logon to find **administrative** network logons, the
  subset that matters. `(4624 type 3) → (4672 same LogonId)` is your core lateral-movement primitive.
- On the DC: **4768/4769** (Kerberos TGT/TGS — hostname-referenced channels), **4776** (NTLM validation).
  Watch for **RC4 (etype 0x17)** TGTs (overpass-the-hash smell) and TGS requests with no preceding TGT
  (pass-the-ticket smell).

### Detections and mitigations, by channel and class

| Channel / class | ATT&CK | Unavoidable artefact | Data source | Detection rule (plain language) | Mitigation | Known false positives |
|-----------------|--------|----------------------|-------------|--------------------------------|------------|-----------------------|
| **Admin-share + service** | T1021.002 / T1569.002 | `ADMIN$` write + service install | 7045 (System), 4697, 5140/5145, Sysmon 1/11/18 | New service whose binPath is in `C:\Windows` or is a `cmd /c` line, **+ 4624 type 3 + 4672** from a remote host; `PSEXESVC`-like pipe | **LAPS**; host firewall on 445 between peers; tiered admin | Legit software deployment, SCCM, backup agents |
| **Service control (no file)** | T1021.002 / T1569.002 | service with command-line binPath | 7045/4697, Sysmon 1 (`services.exe`→`cmd`) | Service install where binPath contains `cmd`/`powershell`/`/c` | same as above | rare; some installers |
| **WMI process create** | T1047 / T1021.003 | `WmiPrvSE.exe` spawns a process | WMI-Activity/Operational (5857/5860/5861), Sysmon 1 (parent `WmiPrvSE.exe`) | Any non-system child of `WmiPrvSE.exe`, **+ 4624 type 3** from remote | Host firewall on 135+dynamic; tiered admin; WMI auth hardening | Legit remote management/monitoring (SCCM, Nagios-type) |
| **WinRM / PSRemoting** | T1021.006 | `wsmprovhost.exe` runspace | WinRM/Operational, **PowerShell 4104/4103**, Sysmon 1 (parent `wsmprovhost.exe`) | Script Block Logging 4104 from a remote session, **+ 4624 type 3 + 4672**; unexpected WinRM sessions | Restrict WinRM (HTTPS, allow-list, JEA); firewall 5985/5986 | Admin automation, DSC, Ansible/WinRM tooling |
| **Scheduled task** | T1053.005 | task registered & run remotely | **4698** (Security), TaskScheduler/Operational 106/200, Sysmon 1 | Remote task creation (4698 with a remote source logon), **+ 4624 type 3** | Restrict who may register remote tasks; firewall 445 | GPO-deployed tasks, patch/maintenance jobs |
| **DCOM execution** | T1021.003 | `mmc.exe`/`explorer.exe` spawns a shell | Sysmon 1 (parent `mmc.exe`/`explorer.exe`→`cmd`), DistributedCOM 10028/10036 | A shell/`cmd`/`powershell` child of `mmc.exe` or `explorer.exe`, **+ 4624 type 3** from remote | Harden DCOM activation ACLs; firewall 135 | almost none (very high signal) |
| **Pass-the-hash** | T1550.002 | NTLM network logon | **4624 type 3/9, package NTLM**; 4776 (DC) | Admin NTLM type-3 logon where Kerberos is expected; type-9 outside known tooling | **LAPS**; **Protected Users**; **Remote Credential Guard**; no privileged creds on low tier | Legacy apps that require NTLM; by-IP admin tools |
| **Overpass-the-hash** | T1550.002 | anomalous Kerberos TGT | 4768 (DC), **RC4 etype 0x17** | TGT requests using RC4 when AES expected, from odd host/account | AES-only where possible; Protected Users (no RC4); tiered admin | legacy RC4 clients |
| **Pass-the-ticket** | T1550.003 | ticket used without issuance | 4769/4624 Kerberos with no matching 4768 | Kerberos logon with no corresponding TGT request on the DC; lifetime anomalies | Short ticket lifetimes; Protected Users; limit DA exposure | clock skew, cross-realm referrals |

### The durable mitigations (structural), ranked

1. **LAPS (unique local-admin passwords).** The highest-leverage control against lateral movement: a
   local-admin hash stolen from one host authenticates **nowhere else**, so pass-the-hash across peer
   workstations collapses. Deploy it, and the whole admin-share/service channel stops being a free
   domino chain.
2. **Tiered administration model.** Separate tier 0 (DCs, identity), tier 1 (servers), tier 2
   (workstations); privileged credentials **never log on to a lower tier**. A domain admin who never
   authenticates to a workstation leaves no DA secret in that workstation's LSASS to steal and reuse —
   this is what breaks the "one workstation → domain" escalation chain.
3. **Protected Users group + Remote Credential Guard / Restricted Admin RDP.** Protected Users forces
   Kerberos (no NTLM, no RC4, no delegation, no cached creds) for its members; Remote Credential Guard
   and Restricted Admin leave **no reusable credential** on the RDP target. Together they remove the
   material credential-reuse depends on.
4. **Host-based firewall segmentation.** Block the lateral ports — **445** (SMB/SCM/tasks), **135** +
   dynamic (DCOM/WMI), **5985/5986** (WinRM) — **between peer workstations**, allowing them only *from*
   designated management hosts. Most workstations have no business reaching each other on these ports.
5. **Logon-type + channel auditing, centralised.** Because no single control covers every route, the
   backstop is watching **4624 type 3/9 + 4672 + 4648** correlated across hosts and the DC, with the
   channel-specific logs (WMI-Activity, WinRM/PowerShell 4104, 7045, 4698) enabled and shipped to a SIEM.
   This is the detection half the lab builds.
6. **Protocol hygiene.** Disable **WDigest** plaintext caching (Module 12), prefer **AES** Kerberos and
   restrict **NTLM** (so by-IP/PtH attempts stand out or fail), enforce **SMB signing**, and constrain
   **WinRM** (HTTPS, allow-lists, JEA). Each removes an easy win and sharpens the remaining signal.

### Honest limits of the lab

- **It uses legitimate lab credentials, not stolen ones.** You hold the `lab.local\svc-admin` password,
  so every hop in the lab is an *authorised* admin action that produces **the same 4624/4648/4672 and
  channel artefacts** a real operator's reused credential would. The credential-reuse classes (§7) are
  therefore **reasoned about, not executed** — no hash-passer or ticket-injector is shipped or needed,
  which is both the ethical boundary and, happily, unnecessary: the detections key on the artefacts you
  *can* generate benignly.
- **The AD lab is Microsoft *evaluation* software.** The Vagrant boxes repackage Windows Server and
  Windows 11 **evaluation** editions (time-limited, ~180 days, not for production); the Microsoft
  Evaluation Center ISO build is the licence-equivalent fallback if the pinned boxes are unavailable. See
  `lab/README.md` for the exact versions and the honest licensing note.
- **No real EDR.** Sysmon's kernel driver is your reproducible stand-in for the richer process-lineage
  and call-stack telemetry a commercial EDR adds. The Security events (4624/4648/4672/4697/4698/7045),
  the WMI-Activity/WinRM/PowerShell operational logs, and the Sysmon parent-process signals are **all
  real and reproducible**; the EDR's correlation layer is **described, not reproduced**.
- **Credential Guard / VBS and some protections depend on your virtualisation stack.** Nested VBS is not
  always exposed to lab VMs; where a mitigation cannot start, the lab has you *check and report* its
  state and reason about coverage, exactly as in Module 12.
