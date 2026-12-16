# Answers: Attack Methodology Introduction

Course: SOC-200, Module 01. Worked solutions for the analysis lab. Technique IDs follow **MITRE
ATT&CK Enterprise v16**; a given artifact can legitimately map to more than one technique, so where
that happens the answer gives the primary ID and names the alternatives. All data is the synthetic set
in `../lab/telemetry/`. Everything here is reasoning about invented telemetry — nothing was captured
from a real system.

The intrusion the data describes, in one sentence: an external actor at **203.0.113.37** scanned the
perimeter, brute-forced SSH into the Linux host **web01**, and — in a parallel/related foothold —
phished **CORP\jmorris** on **WS01**, ran encoded PowerShell, persisted, bypassed UAC, touched LSASS,
enumerated the domain, moved laterally to **FS01**, and beaconed to / exfiltrated over `:443`.

---

## Exercise 1 — Pick the source

1. **Parent of `powershell.exe`** → `win-sysmon.log`. Sysmon EID 1 records `ParentImage`/`ParentPID`
   (and, here, command line). The Security log's 4688 records a *creator* process too, but only when
   process auditing is on, and it carries less context; Sysmon is the reliable answer and is the only
   source that shows the full `WINWORD.EXE → powershell.exe` tree. Network and auth logs have no
   process-lineage fields at all.
2. **Port scan from an external host** → `zeek-conn.log`. Only the network sensor sees connection
   attempts and their `conn_state` (`REJ`/`S0`) and the fan-out across destination ports. Endpoint
   logs never see a scan that is rejected before a session forms.
3. **Successful SSH login after failures** → `linux-auth.log`. `sshd` writes `Failed password` and
   `Accepted password` lines; Windows and Zeek logs do not carry Linux PAM/sshd auth outcomes (Zeek
   would show a connection on :22 but not the authentication result).
4. **New Windows service installed** → `win-security.log` (EID **7045**). Service installation is a
   Security-log event; Sysmon in this config did not capture it, and network/auth logs cannot.

---

## Exercise 2 — Tactic vs. technique

- **(a) Tactic:** Execution (`TA0002`).
- **(b) Technique:** Command and Scripting Interpreter: **PowerShell**, `T1059.001`. The
  `-enc`/`-EncodedCommand`, `-nop` (no profile) and `-w hidden` flags are the tells; also relevant is
  Obfuscated Files or Information `T1027` for the base64.
- **(c) Initial-access technique:** **Phishing**, `T1566` (a malicious `.docm` attachment opened from
  Outlook → Word → shell; sub-technique `T1566.001`, spearphishing attachment). The durable signal is
  the parent-child relationship `OUTLOOK.EXE → WINWORD.EXE → powershell.exe`.

Why "it's PowerShell" is an insufficient note: PowerShell runs constantly for legitimate admin and
management work, so the tactic/technique alone does not separate malicious from benign. The triage
value is in the **context** — who launched it (an Office app), how (encoded, hidden), and what it did
next (connect out, write to `%APPDATA%`). A note must carry that so the next analyst can act.

---

## Exercise 3 — Pyramid of Pain

Least → most durable: **A < B < C**.

- **(A) Block IP `203.0.113.37`** — *IP Address* level, bottom of the pyramid. Evasion cost: seconds —
  the attacker rents a new VPS or rotates to another address. Worth doing (free), never relied on.
- **(B) Alert on the file path `…\AppData\Roaming\svchost\updater.ps1`** — *Host Artifact* level,
  middle. Evasion cost: low-to-moderate — the attacker renames the file or changes the directory, but
  it is baked into their tooling/config so it is more friction than an IP.
- **(C) Office app as parent of a script interpreter** — *TTP* level, top. Evasion cost: high — the
  attacker must change *how* they gain execution (abandon the Office-macro delivery pattern entirely),
  not just a string. This detection survives payload, infrastructure and filename changes.

---

## Exercise 4 — Map the Linux intrusion (`linux-auth.log`)

| Stage | Technique ID | Evidence (lines) | Verdict |
|-------|--------------|------------------|---------|
| Credential Access / Initial Access — **brute force** | `T1110` (password guessing / `T1110.001`) | the run of `Failed password` for `admin`, `root`, `oracle`, then repeated `deploy` from `203.0.113.37`, 08:52:14–08:52:21 | **TP** — tight burst, invalid system accounts, single external source |
| Initial Access — **valid accounts** (the guess succeeded) | `T1078` | `Accepted password for deploy from 203.0.113.37 ... 08:53:40` immediately after the failures | **TP** — same external IP that was just brute-forcing; password auth, not the usual key |
| Privilege Escalation — **sudo to root** / credential theft | `T1548.003` (sudo abuse); reading `/etc/shadow` also maps to `T1003.008` | `sudo ... USER=root ; COMMAND=/usr/bin/cat /etc/shadow` at 08:54:02 | **TP** — root-reading the shadow file right after a suspicious login |

The **02:00:03** login is a **benign true positive / baseline**: it is `Accepted publickey` (not
password) from the **internal** CI host `10.10.10.50`, matching the nightly automated deploy — the
contrast is exactly what tells you the 08:53:40 password login from an external IP is hostile.
Collection/exfil hint: the `sftp` subsystem request at 08:55:11 is a lead toward `T1048`/`T1041`.

---

## Exercise 5 — Beacon and exfil (`zeek-conn.log`)

1. **Beacon.** Internal host **10.10.10.21 (WS01)** → **203.0.113.37:443**, roughly every **~60 s**
   (09:16:10, 09:17:11, 09:18:09, 09:19:12, 09:20:10, 09:21:11). Two properties that mark it as C2 and
   not browsing: (i) **regular, near-constant cadence** (human browsing is bursty and irregular); and
   (ii) **uniform, small, symmetric sizes** (`orig_bytes` ~305–320, `resp_bytes` ~466–490 every time)
   — real web traffic varies widely. Tactic Command and Control (`TA0011`), technique **Application
   Layer Protocol: Web Protocols `T1071.001`**; the steady interval is the Non-Standard-cadence tell
   often associated with `T1573`/beaconing tooling.
2. **Exfil.** The **09:31:55** connection: `orig_bytes = 48213992` (~48 MB) — two to five orders of
   magnitude larger than every beacon, and it breaks the cadence. The giveaway field is **`orig_bytes`**
   (outbound volume). Tactic Exfiltration (`TA0010`), technique **Exfiltration Over C2 Channel `T1041`**.
3. The perimeter scan block (A) from `203.0.113.37` maps to Reconnaissance **Active Scanning `T1595`**
   (/ the internal view would be `T1046`), but it targets `198.51.100.9`, documentation space — treat
   as the recon that precedes the intrusion.

---

## Exercise 6 — Lateral-movement correlation

Lateral movement from WS01 → FS01, reconstructed:

- **Intent, on the source (WS01):** `win-security.log` **4648** at 09:25:38 — "logon attempted using
  explicit credentials", `SubjectUserName=jmorris` using `TargetUserName=svc_backup` against
  `TargetServerName=FS01`, `ProcessName=powershell.exe`. The attacker is authenticating *as another
  account* to a remote server.
- **Logon, on the destination (FS01):** **4624** at 09:25:42, **LogonType=3 (network)**,
  `TargetUserName=svc_backup`, `IpAddress=10.10.10.21`, `AuthenticationPackageName=NTLM`. Type 3 is a
  remote/network logon — the hallmark of lateral movement (contrast type 2 interactive).
- **Execution mechanism, on the destination:** **7045** at 09:25:47 — new service `WinRMUpd`,
  `ImagePath="%COMSPEC% /c C:\Windows\Temp\w.exe"`, running as LocalSystem. A service created to run a
  binary from `C:\Windows\Temp` is the classic PsExec-style remote-exec footprint.
- **Network corroboration:** `zeek-conn.log` line `09:25:41 10.10.10.21:51119 → 10.10.10.40:445 ... SF`
  — an SMB (445) session WS01 → FS01 at the same second.

Tactic Lateral Movement (`TA0008`); techniques **Remote Services: SMB/Windows Admin Shares
`T1021.002`** and, for the service-based execution, **System Services: Service Execution `T1569.002`**;
NTLM with explicit creds also implicates **Use Alternate Authentication Material: Pass-the-Hash
`T1550.002`**. The **07:02:11 4624 on FS01 is not part of this**: it is **LogonType 2 (interactive)**
by `itadmin` using **Kerberos** from the internal admin host `10.10.10.15` — a normal console/admin
session hours earlier, the baseline that makes the 09:25 network logon stand out.

Related credential-access lead: the **4769** burst on DC01 at 09:27 requesting multiple SPNs with
`TicketEncryptionType=0x17` (RC4) from WS01 is **Kerberoasting `T1558.003`** — the attacker harvesting
service-ticket hashes to crack offline.

---

## Exercise 7 — Capstone attack narrative

Run `python3 -I scripts/timeline.py telemetry/` to produce the merged order. The intrusion maps as:

| UTC | Host | Stage | Technique ID | Evidence |
|-----|------|-------|--------------|----------|
| 08:41:02 | perimeter | Reconnaissance | `T1595` | `203.0.113.37` scans many ports on 198.51.100.9, `REJ`/`S0` |
| 08:52:14–21 | web01 | Credential Access (brute force) | `T1110` | burst of `Failed password` from `203.0.113.37` |
| 08:53:40 | web01 | Initial Access (valid accounts) | `T1078` | `Accepted password for deploy` from same IP |
| 08:54:02 | web01 | Privilege Escalation / Cred Access | `T1548.003` / `T1003.008` | `sudo … cat /etc/shadow` |
| 09:14:07 | WS01 | Initial Access (phishing) | `T1566.001` | `WINWORD.EXE → powershell.exe` |
| 09:14:07 | WS01 | Execution | `T1059.001` | encoded, hidden PowerShell |
| 09:14:09 | WS01 | Command and Control | `T1071.001` | powershell → `203.0.113.37:443` |
| 09:15:20 | WS01 | Persistence | `T1547.001` | Run-key `OneDriveUpdate` set (Sysmon EID 13) |
| 09:18:44 | WS01 | Privilege Escalation | `T1548.002` | `fodhelper.exe → powershell` High integrity (UAC bypass) |
| 09:19:50 | WS01 | Credential Access | `T1003.001` | EID 10 handle to `lsass.exe`, `GrantedAccess 0x1410` |
| 09:21:02–09 | WS01 | Discovery | `T1087` / `T1018` / `T1482` | `whoami /all`, `net group "Domain Admins"`, `nltest /domain_trusts` |
| 09:25:38–47 | WS01→FS01 | Lateral Movement | `T1021.002` / `T1569.002` | 4648 → 4624 type 3 → 7045 + SMB conn |
| 09:27:03 | DC01 | Credential Access | `T1558.003` | 4769 SPN burst, RC4 (Kerberoasting) |
| 09:31:55 | WS01 | Exfiltration | `T1041` | 48 MB outbound to `203.0.113.37:443` |

**Incident summary (example).** Between 08:41 and 09:32 UTC on 2025-11-03, adversary infrastructure at
203.0.113.37 compromised two footholds in the CORP environment. On the Linux host web01 it brute-forced
SSH and logged in as `deploy` (08:53), then used sudo to read `/etc/shadow`. On the Windows side,
CORP\jmorris on WS01 opened a phishing attachment that launched encoded PowerShell (09:14), which
established a ~60-second beacon to 203.0.113.37:443, set a Run-key for persistence, bypassed UAC via
fodhelper, accessed LSASS, enumerated the domain, and moved laterally to FS01 via an explicit-credential
network logon and a PsExec-style service, followed by Kerberoasting against DC01 and a ~48 MB
exfiltration over the C2 channel. **Containment:** isolate WS01 and web01 from the network, disable
`jmorris`, `svc_backup` and `deploy`, and block 203.0.113.37 at egress; preserve the hosts for IR.
**Single earliest-breaking control:** blocking Office applications from spawning script interpreters
(ASR "Block all Office applications from creating child processes") would have stopped the Windows
chain at 09:14, before execution — the highest-leverage, highest-pyramid control available here.

---

## Self-check quiz

1. **What is the difference between an ATT&CK tactic and a technique?**
   A tactic is the adversary's goal in a stage (e.g. Execution, `TA0002`); a technique is the method
   used to achieve it (e.g. PowerShell, `T1059.001`). Triage to the technique.

2. **You detect Discovery activity. What can you infer about earlier stages, and why?**
   The attacker already achieved Execution (something is running their recon commands) and almost
   certainly Initial Access and often Persistence — because Discovery depends on a working foothold.
   Scope backwards in time, not only forward.

3. **Why is a threat-intel IP match a lead and not a verdict?**
   IPs sit at the bottom of the Pyramid of Pain: cheap to rotate and often shared/benign (CDNs, cloud).
   Confirm with behavioural evidence before classifying.

4. **Which Windows logon type on a 4624 is the signature of lateral movement, and what pairs with it
   on the source host?** LogonType 3 (network); on the source you often see 4648 (explicit
   credentials) and, on the destination, 7045 (service install) for PsExec-style execution.

5. **Name two properties of network connections that distinguish C2 beaconing from normal browsing.**
   Regular, near-constant cadence; and uniform, small, symmetric payload sizes. (Also: same
   destination over a long window; odd JA3/SNI.)

6. **Command-line process auditing is off. You have a 4688 for `net.exe`. What can and cannot you
   conclude?** You know `net.exe` ran and its creator process, but not its arguments — you cannot tell
   `net view` from `net group "Domain Admins" /domain`. Record the visibility gap; absence of evidence
   is not evidence of absence.

7. **Give the five steps of the triage workflow in order.**
   Observe → Enrich → Scope → Decide → Document.

8. **What makes the Office-app→script-interpreter detection more durable than blocking a C2 IP?**
   It detects a TTP (top of the pyramid): evading it forces the attacker to change *how* they gain
   execution, whereas an IP block is evaded by rotating infrastructure in seconds.

9. **In the lab, what single field identifies the exfiltration connection, and why?**
   `orig_bytes` (~48 MB) — it is orders of magnitude larger than the uniform beacon transfers and
   breaks their cadence.

10. **Why must timestamps be normalised to UTC during correlation?**
    Sources in different local time zones silently misalign, producing a wrong sequence and false
    cause-effect conclusions; UTC gives one authoritative ordering.
