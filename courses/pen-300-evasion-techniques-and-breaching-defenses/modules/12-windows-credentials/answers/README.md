# Answers: Windows Credentials

Course: PEN-300, Module 12. Worked solutions for the detection-first / protection-first lab. Exact
event names, `GrantedAccess` values and tool output change with Windows build, Defender definitions
and Sysmon version — the *shape* of each result is what matters. Everything below is benign: nothing
here reads, copies or dumps any credential store. Where a detection or protection cannot be fully
reproduced on this VM, it is marked **[reasoned, not reproduced]** — being honest about that is part
of the deliverable.

Scripts referenced live in `../lab/scripts` and the config in `../lab/configs`.

---

## Exercise 1 — Prove the telemetry and protections are live

Run elevated:

```powershell
.\scripts\Get-CredentialTelemetryStatus.ps1
sysmon -accepteula -i .\configs\sysmon-cred-access.xml
.\scripts\Get-CredentialTelemetryStatus.ps1        # again, to confirm Sysmon now reads Running
```

`Get-CredentialTelemetryStatus.ps1` should, after setup, show the Sysmon service and `SysmonDrv`
`Running`, audit subcategories `ON`, Defender real-time `ON`, and your chosen protections either
configured (RunAsPPL) or running (after reboot). Produce one event per source:

```powershell
Start-Process notepad.exe
Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-Sysmon/Operational'; Id=1 } -MaxEvents 1 |
    Select-Object -Expand Message
```

**Expected / why.** Sysmon Event 1 records the `notepad` launch with `ParentImage` = your
`powershell.exe`. `NOT-SET` on a protection is *not* the same as "safe" — the script says so
deliberately, because "RunAsPPL absent" means LSASS is unprotected.

**Deliverable.** A table: for each source (Sysmon, auditpol, Defender/ASR) and each protection
(RunAsPPL, Credential Guard, WDigest) — state, one observed value, version string.

**Dead ends.** Sysmon shows no events → driver did not install (`Get-Service SysmonDrv`); re-install
with `-accepteula`. Audit subcategories read `OFF` → run `Enable-CredentialProtections.ps1` elevated.
RunAsPPL reads configured but `Get-LsassProtectionStatus.ps1` says LSASS is *not* PPL → you have not
rebooted yet (Exercise 5).

---

## Exercise 2 — Map the six stores

No secret is read — you confirm *existence, ACL and required privilege* only.

```powershell
# Hive files exist but are locked / SYSTEM-only even to Administrators:
Get-Item C:\Windows\System32\config\SAM, C:\Windows\System32\config\SECURITY | Select Name,Length
Get-Acl  C:\Windows\System32\config\SAM | Format-List Owner,AccessToString
# Registry keys exist; SECURITY is not readable without SYSTEM:
Test-Path HKLM:\SAM\SAM ; Test-Path 'HKLM:\SECURITY'
# DPAPI master-key dir for the current user:
Get-ChildItem "$env:APPDATA\Microsoft\Protect" -Force -ErrorAction SilentlyContinue | Select Name
Get-Process lsass | Select Name,Id
```

**Expected.** The hive files exist; `Get-Content` on them fails (sharing violation / access denied) —
*that lock is why attackers use VSS/`reg save`*. `HKLM:\SECURITY` is not browsable as Administrator
(SYSTEM-only). The `Protect\<SID>` directory exists for your user.

**Deliverable — the six-row table** (confirmed against your VM):

| Store | Location | Privilege to read | Secret format |
|-------|----------|-------------------|---------------|
| SAM | `HKLM\SAM` / `config\SAM` (+bootkey in `SYSTEM`) | SYSTEM or hive-file copy | NT hash (unsalted verifier) |
| LSASS memory | `lsass.exe` address space | SeDebugPrivilege/admin→SYSTEM + VM_READ handle | NT hashes, Kerberos keys/tickets, (WDigest) plaintext |
| LSA secrets | `HKLM\SECURITY\Policy\Secrets` / `config\SECURITY` | SYSTEM or hive-file copy | service/machine **plaintext** (after decrypt) |
| DCC2 | `HKLM\SECURITY\Cache` | SYSTEM or hive-file copy | PBKDF2 verifier (non-passable, slow-crack) |
| DPAPI | `...\Protect\<SID>\` (keys) + `Credentials\`/`Vault\` (blobs) | user context / master key / DA backup key | master keys + encrypted blobs |
| Kerberos tickets | `lsass.exe` (per logon session) | same as LSASS memory | TGT/TGS (time-limited authenticators) |

**Dead end.** Trying to `reg save HKLM\SAM` as Administrator (non-SYSTEM) fails with Access Denied —
useful: it shows the privilege boundary, and the *attempt* still lands in Event 1/4688 (Exercise 7).

---

## Exercise 3 — Detect the LSASS-access artefact (Event 10)

```powershell
.\scripts\Invoke-BenignLsassHandleProbe.ps1                 # benign 0x1000 mask
.\scripts\Invoke-BenignLsassHandleProbe.ps1 -RequestVmRead  # 0x1010 memory-read mask
.\scripts\Watch-CredentialEvents.ps1 -Minutes 5
```

**Expected / why.** Two Sysmon Event 10 records whose `SourceImage` is `powershell.exe` (the probe
host) and `TargetImage` ends `\lsass.exe`:

- the default run shows a **benign** `GrantedAccess` (around `0x1000`, `PROCESS_QUERY_LIMITED_INFORMATION`);
- the `-RequestVmRead` run shows a memory-read mask (**`0x1010`**) *if* LSASS is not yet PPL, or is
  **blocked/down-granted** once it is (that is Exercise 5).

The detection from `content.md`: alert when `TargetImage` ends `\lsass.exe` **and** `GrantedAccess`
includes memory-read rights (the classic high-signal masks `0x1010`/`0x1410`/`0x1438`) **and**
`SourceImage` is not a baselined legitimate opener. The probe never calls `ReadProcessMemory` or
`MiniDumpWriteDump` — it opens and closes a handle, which is all that is needed to *generate and
detect* the artefact.

**Why the mask, not the handle.** Task Manager, Defender and Process Explorer open LSASS constantly
with low masks. The memory-read rights are what a dumper additionally needs, so the mask is the
discriminator (this mirrors Module 06's Event 10 lesson, now applied specifically to credentials).

**Dead ends.** No Event 10 → the Sysmon config's `proc-access-lsass` include is not loaded (re-run
`sysmon -c`), or you looked outside the time window. `GrantedAccess` shows a *smaller* value than you
requested → Windows down-granted it (expected under PPL) — read the *granted* value, not the
requested one.

---

## Exercise 4 — Baseline the legitimate openers

```powershell
# generate normal LSASS access, then enumerate distinct SourceImage+mask pairs:
Start-Process taskmgr.exe ; Start-Sleep 20
Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-Sysmon/Operational'; Id=10 } -MaxEvents 200 |
    ForEach-Object { $x=[xml]$_.ToXml(); $d=@{}; $x.Event.EventData.Data|%{$d[$_.Name]=$_.'#text'};
        if ($d.TargetImage -match 'lsass\.exe') { "{0}  {1}" -f $d.SourceImage,$d.GrantedAccess } } |
    Sort-Object -Unique
```

**Expected.** A short list of legitimate openers — commonly `svchost.exe`, `MsMpEng.exe` (Defender),
`taskmgr.exe`, `wininit.exe`, `csrss.exe`, `procexp64.exe` — most with low masks; a few (Defender,
some tooling) with higher masks for legitimate reasons.

**Deliverable — the required paragraph.** The Event 10 rule cannot be "any handle to LSASS": that
fires on Task Manager and Defender. The malicious signal is a **non-baselined `SourceImage`** holding
a **memory-read mask** (`0x1010`/`0x1410`/`0x1438`). Baseline the legitimate openers (image + typical
mask) for your host, then alert on anything outside it. Cite at least two benign openers you actually
saw — e.g. `taskmgr.exe` (benign low mask) and `MsMpEng.exe` (Defender, legitimately higher).

**Dead end.** Few or no baseline events → the config intentionally keeps all LSASS accesses; if you
see nothing, auditing/Sysmon is not actually running (back to Exercise 1).

---

## Exercise 5 — Apply and verify `RunAsPPL`

```powershell
# (Enable-CredentialProtections.ps1 already set RunAsPPL=1; you MUST have rebooted.)
.\scripts\Get-LsassProtectionStatus.ps1
.\scripts\Invoke-BenignLsassHandleProbe.ps1 -RequestVmRead
```

**Expected.**

```
LSASS (pid ...) protection byte = 0x41
  Type   = ProtectedLight
  Signer = Lsa
[+] LSASS is running as PsProtectedSignerLsa-Light. RunAsPPL is EFFECTIVE.
```

and the `-RequestVmRead` probe now reports **[BLOCKED]** — `OpenProcess` for `0x1010` fails or is
down-granted. That is the protection a real dumper would hit: with PPL on, a non-PPL process cannot
obtain a memory-read handle to LSASS.

**Why `0x41`.** The PS_PROTECTION byte packs Type (low 3 bits: 1 = Light) and Signer (high bits: 4 =
Lsa), so `0x41` = Light + Lsa signer = `PsProtectedSignerLsa-Light`. `Get-LsassProtectionStatus.ps1`
decodes this for you via the documented `ProcessProtectionInformation` query (it reads a one-byte
status word, not LSASS memory).

**Deliverable.** Record: PPL confirmed effective (byte/level), the probe blocked, and whether anything
broke (some smartcard/auth or third-party security drivers that are not PPL-signed can fail to load
into LSASS — note any you hit; on a clean Defender VM typically none).

**[reasoned, not reproduced]** A determined attacker with a *signed vulnerable driver* can still
disable PPL from the kernel. You do not reproduce that; you note that PPL raises the bar and must be
paired with auditing (Event 10 still fires on the *attempt*) and Credential Guard.

**Dead end.** `Get-LsassProtectionStatus.ps1` says *not* PPL though RunAsPPL is set → you did not
reboot, or Secure Boot/policy blocked it. Reboot; check Event Log `Microsoft-Windows-CodeIntegrity`.

---

## Exercise 6 — Credential Guard

```powershell
.\scripts\Get-CredentialTelemetryStatus.ps1     # read VBS + SecurityServicesRunning
# or directly:
(Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard).SecurityServicesRunning
```

**Expected.** If your VM exposes VBS and you enabled CG + rebooted,
`SecurityServicesRunning` contains **1** (Credential Guard) and `VirtualizationBasedSecurityStatus` =
2 (running). Many nested-virtualisation lab VMs do **not** expose VBS — if so, CG will not start and
the array is empty. Report what you actually got.

**Deliverable — the coverage statement.** Credential Guard protects the **derived secrets held in
LSASS**: NT hashes (MSV1_0) and Kerberos keys, by isolating them in `LSAIso.exe` (VTL1) so even SYSTEM
cannot read them — defeating LSASS-memory NT-hash/Kerberos-key theft and pass-the-hash /
overpass-the-hash from this host. It does **not** protect: **SAM** on disk, **LSA secrets** on disk,
**DCC2**, or **DPAPI master keys** on disk — those are not in LSASS, so they still require **auditing
+ credential hygiene** (LAPS, gMSA, tier-0 isolation, low `CachedLogonsCount`, strong passwords). CG
also does not stop *new* plaintext typed after compromise being keylogged/phished.

**[reasoned, not reproduced]** if your VM cannot expose VBS: state that CG is configured but
not-running on this hardware, and reason about its coverage from the running-state output plus the
docs — do not claim a protection you could not observe.

---

## Exercise 7 — On-disk-hive and DPAPI detection logic

You do **not** dump these. You write the rule logic and optionally observe the benign command-line
artefact. Example benign observation (fails without SYSTEM, but the *attempt* is logged):

```powershell
reg save HKLM\SAM "$env:TEMP\sam.hiv"    # Access Denied as non-SYSTEM admin - that is fine
.\scripts\Watch-CredentialEvents.ps1 -Minutes 2    # find the Event 1 / 4688 command line
```

**Deliverable — four rules:**

| Store | Event / source | Trigger (rule logic) | Known false positive |
|-------|----------------|----------------------|----------------------|
| SAM | Sysmon 1 / Security 4688; 4663 (SACL on `config\SAM`); `vssadmin`/WMI shadow | cmdline matches `reg(.exe)? save HKLM\SAM`\|`\SYSTEM`, or `vssadmin create shadow`, or non-backup read of `config\SAM` | backup/imaging software; legit shadow copies |
| LSA secrets | Sysmon 13 / 4663 on `HKLM\SECURITY\Policy\Secrets`; 4688 `reg save HKLM\SECURITY` | access to `Policy\Secrets` or hive save by non-standard process | management/config tooling reading SECURITY |
| DCC2 | Sysmon 13 / 4663 on `HKLM\SECURITY\Cache` | access to `SECURITY\Cache` by non-standard process | rare; management tooling |
| DPAPI | Security 4663 (SACL on `...\Microsoft\Protect\` & `Credentials\`/`Vault\`); on DC, `MS-BKRP` backup-key RPC | non-owner access to master-key/blob dirs; on DC, any backup-key retrieval | apps/browsers reading their own blobs (owner context) |

**Expected.** The `reg save HKLM\SAM` attempt lands in Sysmon Event 1 / Security 4688 with the full
command line (because `Enable-CredentialProtections.ps1` turned on `ProcessCreationIncludeCmdLine`),
even though the save itself was denied. That is the point: the *behaviour* is detectable regardless of
success.

**[reasoned, not reproduced]** the DPAPI domain-backup-key theft and 4663 SACL firing on the `Protect`
directory depend on auditing scope and a domain; on a standalone VM you reason about the DC-side rule
and reproduce only the local command-line/registry artefacts.

**Dead end.** No 4663 even with auditing on → you set the audit *policy* but never put a **SACL** on
the specific object; object-access auditing needs both the subcategory *and* an audit ACE on the
file/key.

---

## Exercise 8 — Store → detection → protection matrix (capstone)

A complete answer (yours cites your own versions, baseline and VM capabilities):

| Store | Attack class (ATT&CK) | Unavoidable artefact | Data source (this VM) | Detection rule | Protection (applied/verified?) | Reproduced? | Known FP |
|-------|----------------------|----------------------|------------------------|----------------|-------------------------------|-------------|----------|
| SAM | Hive theft (T1003.002) | `reg save`/VSS/`config\SAM` read | Sysmon 1 / 4688 / 4663 | cmdline `reg save HKLM\SAM`, shadow create, hive read | LAPS + least priv + audit | **Partly** (Ex.7 cmdline reproduced; full crack not done) | backup software |
| LSASS memory | LSASS read (T1003.001) | handle to `lsass.exe` w/ memory-read mask | **Sysmon EID 10** | `TargetImage \lsass.exe` + mask `0x1010/0x1410/0x1438` + non-baselined `SourceImage` | **RunAsPPL (verified Ex.5)** + CG + ASR | **Yes** (Ex.3-5) | Defender, Task Mgr, Process Explorer |
| LSA secrets | LSA secret read (T1003.004) | access to `HKLM\SECURITY\Policy\Secrets` | Sysmon 13 / 4663 / 4688 | `reg save HKLM\SECURITY` or non-standard `Policy\Secrets` access | gMSA + audit | **[reasoned]** (SYSTEM-only; logic in Ex.7) | config tooling |
| DCC2 | Cached-cred read (T1003.005) | access to `HKLM\SECURITY\Cache` | Sysmon 13 / 4663 | non-standard access to `SECURITY\Cache` | low `CachedLogonsCount` + strong pw | **[reasoned]** (Ex.7) | management tooling |
| DPAPI | Decrypt / backup-key theft (T1555.003/.004) | master-key/blob dir access; DC backup-key RPC | 4663 (SACL); DC `MS-BKRP` | non-owner access to `Protect\`/`Credentials\`; DC backup-key retrieval | tier-0 DC protection; CG (keys via LSASS) | **[reasoned]** (needs DC/SACL) | owner apps/browsers |
| Kerberos tickets | Ticket theft / roast (T1558, T1550.003) | LSASS read (theft); 4769 burst (roast) | Sysmon EID 10; Security 4769 | LSASS-read rule; many-SPN/RC4 4769 from one principal | CG (keys) + gMSA + AES + short lifetimes | **Partly** (EID 10 yes; 4769 needs a domain) | SPN scanners, legit TGS |

**Hardening ranking (what each actually stops).**

1. **Credential Guard** — isolates LSASS NT hashes + Kerberos keys in VBS; a LSASS read yields
   non-reusable material. *Covers LSASS-derived secrets only — not on-disk SAM/LSA/DCC2/DPAPI.*
2. **LSASS `RunAsPPL`** — blocks the memory-read handle a dumper needs (verified in Ex.5). *Protects
   the LSASS read path even without CG.*
3. **Defender ASR "block LSASS theft"** — blocks the common access pattern behaviourally. *Cheap
   defence-in-depth.*
4. **Auditing (Sysmon EID 10, SACL 4663/4656)** — the backstop, because no single protection covers
   every route (signed driver, PPL bypass, on-disk hive theft). *Sees the attempt even when it fails.*
5. **Credential hygiene** — LAPS (stolen SAM hash useless elsewhere), gMSA (no reusable service
   plaintext; defeats roasting), low `CachedLogonsCount`, tier-0 isolation, strong passwords.
   *Defends the on-disk stores CG/PPL cannot.*
6. **WDigest off + AES Kerberos** — removes plaintext-in-LSASS and RC4-roast easy wins.

**Deliverable.** The complete 6-row matrix + ranked hardening, every row citing a concrete artefact
and data source, every non-reproducible row marked `[reasoned]` with what you would need to reproduce
it (SYSTEM access to the hive, a domain for 4769/DPAPI backup key, a VM that exposes VBS for CG).

---

## Self-check quiz

1. Name the six Windows credential stores and, for each, say whether Credential Guard protects it.
2. A junior analyst alerts on *every* handle opened to `lsass.exe` and is drowning in false positives.
   What is the correct discriminator, and name two legitimate openers they must baseline.
3. Why is DCC2 (cached domain credentials) considered less dangerous to leak than a SAM NT hash, given
   both are "hashes"?
4. `RunAsPPL` is set in the registry but `Get-LsassProtectionStatus.ps1` reports LSASS is not
   protected. Give the most likely cause and the fix.
5. Credential Guard is running. An attacker with SYSTEM still successfully steals a domain service
   account's plaintext password from the host. Which store did they use, and why did CG not stop it?
6. Which single Sysmon event and which field together form the headline detection of this module, and
   what three `GrantedAccess` values are the high-signal ones?
7. Why can SAM-hive theft happen with *no* process ever opening a handle to `lsass.exe`?
8. The lab's LSASS probe never calls `ReadProcessMemory`. How does it still let you build and test the
   real detection?

### Answers

1. **SAM** (no — on disk), **LSASS memory** (**yes** — NT hashes + Kerberos keys isolated in VTL1),
   **LSA secrets** (no — on disk), **DCC2** (no — on disk), **DPAPI** (partly — the master keys that
   pass through LSASS are protected, but the on-disk blobs/keys are not), **Kerberos tickets**
   (the *keys* yes; tickets are session authenticators). CG protects only LSASS-derived secrets.
2. The discriminator is the **`GrantedAccess` mask** (memory-read rights such as
   `0x1010`/`0x1410`/`0x1438`) **combined with a non-baselined `SourceImage`** — not the mere
   existence of a handle. Legitimate openers to baseline include **Task Manager** (`taskmgr.exe`),
   **Defender** (`MsMpEng.exe`), Process Explorer, `svchost`, `wininit`, `csrss`.
3. SAM NT hashes are **passable** (directly usable in pass-the-hash and reusable across machines
   sharing the password) and fast to crack (unsalted MD4). DCC2 is a **PBKDF2 verifier**: it cannot be
   passed, no ticket can be forged from it, and it is deliberately slow and salted — so it is only
   offline-crackable, and only weak passwords fall.
4. Most likely the machine **was not rebooted** after setting `RunAsPPL` (it only applies on boot), or
   Secure Boot/UEFI-lock/code-integrity policy blocked it, or a non-PPL driver prevented it. Fix:
   reboot and re-verify with `Get-LsassProtectionStatus.ps1`; check the CodeIntegrity event log.
5. The **LSA secrets** store (`HKLM\SECURITY\Policy\Secrets`) — a service running as a domain account
   caches that account's *plaintext* there, on disk. Credential Guard isolates secrets **in LSASS
   memory**, not on-disk hives, so it does not cover LSA secrets. Defence is gMSA + auditing.
6. **Sysmon Event 10 (ProcessAccess)** with the **`GrantedAccess`** field, where `TargetImage` ends
   `\lsass.exe`. The high-signal memory-read masks are **`0x1010`**, **`0x1410`** and **`0x1438`**.
7. Because the SAM hashes live **on disk** in `HKLM\SAM` / `config\SAM`, not in LSASS. An attacker
   copies the hive via Volume Shadow Copy, `reg save`, or a raw file read and cracks/extracts offline —
   no LSASS handle is ever opened, which is why you also need the SAM-hive detections (Ex.7).
8. The detectable artefact is the **`OpenProcess` handle to `lsass.exe` with a given `GrantedAccess`
   mask** — and that is generated the instant the handle is opened, before any memory is read. The
   probe opens (and, with `-RequestVmRead`, requests the dumper mask) and closes the handle, producing
   the exact Sysmon Event 10 a real dumper would, so you can build, fire and verify the detection — and
   verify PPL blocks it — without ever reading a secret.
