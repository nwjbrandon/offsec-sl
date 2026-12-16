# Windows Credentials

Course: PEN-300, Module 12 · Level 300 · Builds on Module 10 (Windows Post-Exploitation), Module 04
(Process Injection and Migration) and Module 01 (OS and programming theory). Assumes you already have
admin-level code execution on a Windows host and are now asking the natural follow-up question: *what
secret material is on this box, where does Windows keep it, and what would an attacker do to each
store?* This module answers that **as a defender**. Module 13 (Windows Lateral Movement) then spends
whatever credentials you reason about here — pass-the-hash, pass-the-ticket, overpass-the-hash — so
this is the module where you learn where the fuel comes from and, more importantly, **how its theft is
seen**.

This module is **detection-first and protection-first.** You will understand each attack class well
enough to *recognise it in telemetry and shut the door on it*, not well enough to run it. There is no
LSASS dumper, no SAM extractor, no ticket-harvesting tool, no DPAPI decryptor in these pages or in the
lab. Where a technique is dangerous to hand over, it is drawn conceptually and the page pivots
immediately to the artefact a defender can see and the control that raises its cost. The lab has you
**build detections** (Sysmon EID 10 on `lsass.exe`, LSASS-access auditing, registry-hive save
auditing) and **apply protections** (Credential Guard, LSASS as a Protected Process Light / `RunAsPPL`,
WDigest off) against *benign, inert* demonstrators you run on a Windows VM you own. Success is a
detection firing or a protection blocking a benign probe — never a credential being extracted.

**Everything here runs on a local Windows virtual machine you own, with benign artefacts you write
yourself.** No real credential-dumping tooling is shipped or required, nothing is uploaded anywhere,
and no lab step targets a machine you do not own.

## Learning objectives

By the end of this module you should be able to:

1. Name the six Windows credential stores — **SAM**, **LSASS memory**, **LSA secrets**, **DPAPI**,
   **cached domain credentials (MS-Cache v2 / DCC2)** and **Kerberos tickets** — and for each state
   *what* material it holds, *where* it physically lives, *which privilege* is needed to reach it, and
   the *form* the secret takes (plaintext, NT hash, verifier, encrypted blob, ticket).
2. Describe, conceptually, the attack class against each store (the ATT&CK sub-technique under
   **T1003 OS Credential Dumping**, plus T1555 and T1558) and, for each, name the single artefact the
   attack cannot avoid leaving.
3. Derive the **detection** from that artefact: the Sysmon event, the Windows Security event, the
   registry/file access, or the behavioural sequence that gives the technique away — in particular
   why **Sysmon Event 10 with the right `GrantedAccess` mask on `lsass.exe`** is the headline signal.
4. Apply and verify the matching **protections** on your own VM — **Credential Guard** (VBS-isolated
   LSA), **LSASS Protected Process Light** (`RunAsPPL`), disabling **WDigest** plaintext caching, and
   LSASS-access **auditing** — and confirm each one blocks or logs a benign probe.
5. Reason honestly about what each protection stops versus merely raises the bar on (e.g. Credential
   Guard protects *derived* secrets in LSASS but not SAM-on-disk or DPAPI master keys), and write it
   up as *store → attack class → artefact → detection → protection*.
6. Produce SIEM-ready detection guidance: a rule, its data source, and its known false positives, for
   each credential store.

## Background

### The one picture: six stores, one question each

An attacker with SYSTEM does not "dump credentials" as a single act. They walk a *map* of distinct
stores, each with its own location, privilege requirement, secret format, and — crucially for us —
its own detectable access. Keep this map in your head; the whole module hangs off it.

```
            ┌──────────────────────── A Windows host you have SYSTEM on ───────────────────────┐
            │                                                                                    │
  ON DISK   │   C:\Windows\System32\config\SAM        local account NT hashes (verifier)         │
  (hives,   │   ...\config\SECURITY (LSA secrets)     service acct passwords, $MACHINE.ACC,       │
  files)    │                                         DPAPI_SYSTEM, cached domain creds (DCC2)    │
            │   C:\Users\<u>\AppData\...\Protect\      DPAPI master keys (user)                    │
            │   ...\Microsoft\Credentials\, Vault\     DPAPI-protected blobs (browsers, RDP, Wi-Fi)│
            │                                                                                     │
  IN MEMORY │   lsass.exe                             logon sessions: NT hashes, Kerberos keys &  │
  (process) │     ├─ wdigest.dll   (plaintext IF on)  tickets, sometimes plaintext (WDigest),     │
            │     ├─ kerberos.dll  (keys + tickets)   DPAPI master keys for logged-on users        │
            │     └─ msv1_0.dll    (NT/LM)                                                         │
            │                                                                                     │
  KERNEL /  │   Credential Guard (VBS)                when ON, the secrets above move OUT of lsass │
  VBS       │     └─ LSAIso.exe in VTL1              into an isolated trustlet the OS cannot read   │
            └────────────────────────────────────────────────────────────────────────────────────┘
      Each store = a different "what/where/privilege/format", and a different access you can detect.
```

The rest of Background takes each store in turn. For every one, hold four facts: **what** it stores,
**where** it lives, **what privilege** reaches it, and **the secret's form** — because the detection
and the protection both fall straight out of those four facts.

### 1. The SAM database — local account hashes on disk

**What / where / privilege / form.** The Security Account Manager stores **local** account password
material as **NT hashes** (a verifier — `MD4(UTF-16LE(password))`, unsalted, un-iterated). It lives in
the registry hive `HKLM\SAM`, backed by the file `C:\Windows\System32\config\SAM`, and the hashes are
additionally encrypted with a key (the "SysKey"/bootkey) held in `HKLM\SYSTEM`. Reading it needs
**SYSTEM** (the `SAM` key is not readable even by Administrators without taking ownership) *or* the
ability to read the hive files — which are locked while Windows runs, so attackers copy them via the
**Volume Shadow Copy Service**, `reg save`, or raw NTFS reads.

**Why it matters.** A local admin hash recovered from SAM is reusable against every machine that
shares it (pass-the-hash) — the classic consequence of a common local-admin password, and the reason
LAPS exists. SAM holds *local* accounts only; **domain** account hashes are not here.

### 2. LSASS memory — the richest, most-attacked store

**What / where / privilege / form.** The Local Security Authority Subsystem Service (`lsass.exe`)
holds, for every **interactive logon session on the machine**, the material the authentication
packages need to perform single-sign-on: **NT hashes** (MSV1_0), **Kerberos keys and the TGT/TGS
tickets** (Kerberos), DPAPI master keys for logged-on users, and — *only if WDigest credential caching
is enabled* — the **plaintext password**. It lives in the address space of the `lsass.exe` process.
Reading it needs a handle to that process with memory-read rights, which needs **SeDebugPrivilege /
local admin → SYSTEM**.

**Why it is the crown jewel.** One read of LSASS can yield every logged-on user's reusable secret,
including a domain admin who logged in interactively. This is why "dumping LSASS" is the single most
important credential-access action to detect, why Microsoft built **Credential Guard** and **LSASS
PPL** specifically to protect it, and why **Sysmon Event 10 on `lsass.exe`** is the headline detection
of this entire module.

```
   To read LSASS, something must OpenProcess(lsass) with memory-read rights, THEN read/copy memory.
   ──────────────────────────────────────────────────────────────────────────────────────────────
   attacker proc ── OpenProcess(lsass, PROCESS_VM_READ|QUERY_INFORMATION) ──►  handle
                 └─ MiniDumpWriteDump / ReadProcessMemory ──► credentials in a .dmp or in memory
                        │                                              │
                 Sysmon EID 10 fires with GrantedAccess 0x1010/     a .dmp of lsass on disk is itself
                 0x1410/0x1438 and SourceImage = the attacker       a high-signal artefact (Defender
                 (THE detection)                                    flags it; so can a file/YARA rule)
```

### 3. LSA secrets — service and machine secrets on disk

**What / where / privilege / form.** LSA secrets are a protected store for secrets Windows itself
needs across reboots: **service account passwords** (often domain accounts, in *plaintext* after
decryption), the machine account password (`$MACHINE.ACC`), auto-logon passwords, and `DPAPI_SYSTEM`
(the machine DPAPI key). They live in `HKLM\SECURITY\Policy\Secrets`, backed by
`C:\Windows\System32\config\SECURITY`, encrypted under a key derived from the bootkey. Reaching them
needs **SYSTEM** (the `SECURITY` hive is SYSTEM-only) or the hive file.

**Why it matters.** A service running as a domain account leaks that domain account's *plaintext*
password here — frequently a far more valuable credential than a local hash, and one that often has
elevated rights across the domain.

### 4. Cached domain credentials (MS-Cache v2 / DCC2)

**What / where / privilege / form.** So a domain user can log on to a laptop with no DC reachable,
Windows caches a **verifier** derived from the domain password — *not* the password or its NT hash,
but `DCC2 = PBKDF2(HMAC-SHA1, MsCacheV1(username, NThash), 10240)` — a deliberately slow,
username-salted, iterated hash. It lives in `HKLM\SECURITY\Cache` (so, again, the `SECURITY` hive,
**SYSTEM** required).

**Why it matters — and its built-in limit.** DCC2 **cannot be passed** (it is not usable in
pass-the-hash and no ticket can be forged from it) and is **slow to crack** by design. It is the one
domain-credential store whose format is itself a mitigation: attackers can only offline-crack it, and
only weak passwords fall. Defenders tune how many accounts are cached (`CachedLogonsCount`).

### 5. DPAPI — the user-secret encryption layer

**What / where / privilege / form.** The Data Protection API is the OS service that encrypts
application secrets — browser saved passwords and cookies, RDP/`.rdg` credentials, Wi-Fi keys,
Credential Manager entries, many vaults — tying the ciphertext to a user (or machine) secret so only
that principal can decrypt it. The protected blobs live under
`C:\Users\<u>\AppData\...\Microsoft\Credentials\` and `...\Vault\`; the **master keys** that unlock
them live under `...\AppData\Roaming\Microsoft\Protect\<SID>\`, themselves encrypted with a key
derived from the user's password (or, for domain users, recoverable via the **domain DPAPI backup
key** held on DCs). Reaching a user's blobs needs that **user's context**, their password/hash, or the
master key from LSASS; the domain backup key needs **Domain Admin**.

**Why it matters.** DPAPI is where the *application* secrets live — the attacker who has LSASS hashes
still turns to DPAPI to read the victim's saved browser passwords and cookies. It is also abused for
*persistence* at the domain level (stealing the DPAPI backup key once decrypts every user's blobs
forever).

### 6. Kerberos tickets

**What / where / privilege / form.** Kerberos tickets (the TGT and service tickets) are held **in
LSASS memory**, in each logon session. They are not passwords — they are time-limited authenticators —
but stealing a TGT lets an attacker impersonate the user until it expires (**pass-the-ticket**), and
stealing/forging with a key enables **overpass-the-hash**, **Silver/Golden tickets** (Module 16's
territory). Export needs the same LSASS access as (2), or the Kerberos API with the user's session.

**Why it matters here.** Tickets are the pivot fuel for Module 13. For this module the key point is
that ticket theft is *another reason to read LSASS*, so it funnels to the same LSASS-access detection —
and that **Credential Guard** moves Kerberos keys (not the tickets themselves) into VBS isolation.

### Credential Guard — where the crown jewels go when it is on

Virtualization-Based Security (VBS) splits the OS into a normal world (VTL0) and an isolated secure
world (VTL1) enforced by the hypervisor. **Credential Guard** runs the secret-holding part of LSA as
an isolated trustlet (`LSAIso.exe`) in VTL1. When it is on, the **NT hashes and Kerberos keys** that
used to sit readable in `lsass.exe` are held in VTL1, and even SYSTEM in VTL0 cannot read them. A
LSASS read then yields only non-reusable material. This is the single most impactful protection in the
module — but note its edges (below): it does **not** protect SAM on disk, LSA secrets on disk, DCC2,
or DPAPI master keys, and it does not stop *new* credentials entered after compromise from being
phished at the keyboard.

## Technique walkthroughs

Each entry states the **attack class** (with its ATT&CK ID), **why it works**, the **artefact it
cannot avoid**, and the **detection + protection** you build from that artefact. There is no offensive
code here by design; the lab builds the detections and applies the protections.

### 1. SAM hive theft (T1003.002)

**Attack class (concept).** Copy the locked `SAM` and `SYSTEM` hives via Volume Shadow Copy, `reg
save HKLM\SAM`, or a raw-NTFS reader, then extract and decrypt NT hashes offline. Done offline, no
process ever touches `lsass`.

**Artefact it cannot avoid.** The hive must be *read out*: a shadow copy created (`vssadmin`/WMI), a
`reg.exe save` of `HKLM\SAM`/`HKLM\SYSTEM`, or a backup/`esentutl` read of the `config\SAM` file.
The on-disk hive copy is itself an artefact.

**Detection.** Audit for `reg save`/`reg.exe` with `HKLM\SAM`/`HKLM\SYSTEM` (Sysmon Event 1 command
line, Security 4688 with command line); `vssadmin create shadow` / WMI `Win32_ShadowCopy` creation;
file-access auditing (SACL → Security 4663) on `config\SAM`. Defender detects several of these shapes
natively.

**Protection.** There is no "turn SAM off"; the control is **credential hygiene** — unique local-admin
passwords via **LAPS** (so a stolen local hash is useless elsewhere) and least privilege so fewer
accounts can reach SYSTEM. Audit the access.

### 2. LSASS memory read (T1003.001) — the headline

**Attack class (concept).** Obtain a handle to `lsass.exe` with memory-read rights, then copy its
memory (`MiniDumpWriteDump` to a `.dmp`, direct `ReadProcessMemory`, comsvcs `MiniDump`, a driver, or
a handle duplicated from another process) and parse logon sessions offline.

**Artefact it cannot avoid.** *Something* must open a handle to `lsass.exe` with memory-read rights
(`PROCESS_VM_READ`, `PROCESS_QUERY_INFORMATION`) and/or produce a dump file. The `OpenProcess` is
visible to the kernel; the resulting `GrantedAccess` mask is the discriminator. A `.dmp` of LSASS on
disk is a second artefact.

**Detection.** **Sysmon Event 10 (ProcessAccess)** where `TargetImage` ends with `\lsass.exe` and
`GrantedAccess` includes memory-read rights — the classic high-signal masks are **`0x1010`**,
**`0x1410`** and **`0x1438`** (combinations including `PROCESS_VM_READ`), raised by a non-system
`SourceImage`. Also: Windows **Security Event 4656/4663** via a SACL on the LSASS object when LSASS
auditing is enabled; Defender's own LSASS-access **Attack Surface Reduction** rule; and a YARA/file
rule for an `lsass*.dmp`. This is the detection the lab centres on.

**Protection.** **LSASS as a Protected Process Light (`RunAsPPL`)** so a non-PPL process cannot obtain
a memory-read handle at all (the `OpenProcess` fails / is down-granted); **Credential Guard** so even a
successful read yields isolated, non-reusable material; **Defender ASR** "Block credential stealing
from LSASS". Together these turn a formerly trivial action into one that is blocked, logged, or
useless.

### 3. LSA secrets & cached-credential extraction (T1003.004, T1003.005)

**Attack class (concept).** With SYSTEM, read `HKLM\SECURITY\Policy\Secrets` (service/machine
plaintext secrets) and `HKLM\SECURITY\Cache` (DCC2 verifiers), decrypt with the bootkey, and
offline-crack DCC2.

**Artefact it cannot avoid.** Access to the SYSTEM-only `SECURITY` hive — either a live registry read
by a non-standard process or a `reg save HKLM\SECURITY` / hive-file copy.

**Detection.** SACL-based registry auditing (Security 4663) on `HKLM\SECURITY` subkeys; Sysmon Event
1 / Security 4688 for `reg save HKLM\SECURITY`; Sysmon registry events (12/13) for anomalous access to
`Policy\Secrets`/`Cache`.

**Protection.** Run services as **gMSA/managed accounts** (no reusable plaintext service password to
leak); limit `CachedLogonsCount`; strong passwords so DCC2 cracking fails; audit the hive.

### 4. DPAPI secret decryption (T1555.003, T1555.004)

**Attack class (concept).** Decrypt a user's DPAPI blobs (browser passwords/cookies, Credential
Manager, vaults) by recovering the user's **master key** — from the live user session, from LSASS, or,
domain-wide, by stealing the **DPAPI domain backup key** from a DC (persistent, decrypts everyone).

**Artefact it cannot avoid.** Either access to the master-key files under `...\Protect\<SID>\` plus the
unlocking secret, or (domain-wide) a read of the backup key via the `LSARetrievePrivateData` /
backup-key RPC against a DC — a privileged, unusual operation.

**Detection.** File-access auditing on `...\Microsoft\Protect\` and `...\Credentials\`/`...\Vault\`;
on DCs, auditing for backup-key retrieval and `MS-BKRP` RPC usage; Sysmon Event 10 on LSASS (one route
to master keys funnels back to detection 2).

**Protection.** This is largely a *detect-and-contain* store — DPAPI is working as designed. Protect
the DC and the domain backup key (tier-0 hygiene); Credential Guard protects the master keys that pass
through LSASS; keep high-value browser profiles off tier-0 hosts.

### 5. Kerberos ticket theft (T1558, T1550.003)

**Attack class (concept).** Export TGTs/TGSs from LSASS and reuse them (pass-the-ticket), or request
and extract service tickets for offline cracking (Kerberoasting — Module 15/16). Ticket *theft* is
another reason to read LSASS.

**Artefact it cannot avoid.** For theft from memory, the **same LSASS access** as detection 2. For
Kerberoasting, a burst of **TGS requests** for many SPNs (Security Event 4769), often with RC4
(`0x17`) requested.

**Detection.** Sysmon Event 10 on LSASS (theft route); Security **4769** patterns (many SPNs, RC4,
from one principal) for roasting; anomalous ticket-encryption downgrades.

**Protection.** Credential Guard (protects the Kerberos *keys*); strong, long service-account
passwords and gMSA (defeats roasting); AES-only where possible; short ticket lifetimes.

### 6. Putting it together — the store→detection→protection matrix

The capstone mirrors the map: one row per store, each giving the attack class, the unavoidable
artefact, the detection you built or reasoned about on your VM, and the protection you applied and
verified. The product is exactly what a report hands a blue team: *for each place Windows keeps a
secret, here is how its theft is seen and how its cost is raised.*

## Tools reference

All built into Windows or freely licensed; run everything on your own VM. Pin the versions you test
with (record them in Exercise 1). Versions below were validated in late 2025 — newer point releases
are fine; note what you used.

| Tool | Version | Purpose | One-line example |
|------|---------|---------|------------------|
| `Get-ComputerInfo` / `Win32_DeviceGuard` | built-in (Win11 24H2) | Read Credential Guard / VBS running state | `(Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard).SecurityServicesRunning` |
| Sysmon | v15.15 (Sysinternals) | ProcessAccess (**EID 10** on LSASS), ProcessCreate, registry, ProcessTampering telemetry | `sysmon -accepteula -i .\configs\sysmon-cred-access.xml` |
| `auditpol` | built-in | Enable LSASS/registry/object-access auditing (Security 4656/4663/4688) | `auditpol /set /subcategory:"Process Creation" /success:enable` |
| `Get-WinEvent` | built-in | Read Sysmon, Security (4656/4663/4688/4769), Defender logs | `Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 20` |
| `reg.exe` query (PPL state) | built-in | Read `RunAsPPL` config | `reg query HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL` |
| Process Explorer / `Get-Process` | Sysinternals / built-in | Observe LSASS protection level (PsProtectedSignerLsa) | `Get-Process lsass \| Format-List Name,Id` |
| `Set-ProcessMitigation` / registry | built-in | Apply `RunAsPPL`; enable Credential Guard via GPO/registry | see `Enable-CredentialProtections.ps1` |
| Defender ASR (`Set-MpPreference`) | Defender 4.18.x | Enable "Block credential stealing from LSASS" ASR rule | `Add-MpPreference -AttackSurfaceReductionRules_Ids 9e6... -AttackSurfaceReductionRules_Actions Enabled` |
| `csc.exe` / PowerShell `Add-Type` | .NET FW 4.8 | Compile the benign LSASS-handle probe | used inline by the lab scripts |

Note: credential-dumping tools (the ones a red team would use against these stores) are deliberately
**not** listed or shipped. You reason about their artefacts; you do not run them.

## Common pitfalls

- **Treating "dump credentials" as one action.** It is six stores with six privileges, formats and
  detections. A rule built only for LSASS misses SAM-hive theft, LSA-secret reads and DPAPI entirely.
  Build the full matrix.
- **Alerting on *any* handle to LSASS.** Legitimate software (Defender itself, EDR agents, backup
  tools, performance monitors, even Task Manager) opens LSASS constantly with benign rights. The
  discriminator is the **`GrantedAccess` mask** (memory-read rights such as `0x1010`/`0x1410`/`0x1438`)
  *and* a non-baselined `SourceImage` — not the existence of a handle. Baseline your legitimate
  openers first or you will drown in false positives.
- **Assuming Credential Guard protects everything.** It protects **derived secrets in LSASS** (NT
  hashes, Kerberos keys). It does **not** protect SAM on disk, LSA secrets on disk, DCC2, DPAPI master
  keys, or plaintext typed after compromise. Say precisely what it covers in your report.
- **Enabling `RunAsPPL` without checking driver compatibility.** PPL can block unsigned drivers/plugins
  that legitimately interact with LSASS (some smartcard/auth providers). Enable it, reboot, and verify
  LSASS actually came up protected *and* nothing broke — the lab has you confirm the protection level.
- **Forgetting WDigest.** On an unpatched/misconfigured box WDigest can still cache **plaintext**
  passwords in LSASS. Confirm `UseLogonCredential` is 0/absent. A single legacy setting undoes a lot
  of hashing.
- **Testing a detection with auditing off.** If LSASS SACL auditing or Sysmon is not actually running,
  a "clean" result means nothing. Exercise 1 proves every source is live before you trust it. Re-check
  after every reboot/snapshot restore.
- **Confusing a verifier with a password.** SAM NT hashes are *passable* (pass-the-hash); DCC2 is
  *not* passable and only offline-crackable. The format determines the attacker's options and your
  priority — do not treat them alike.
- **Running a real dumper "just to see the event."** The lab's probe only *opens a handle with benign
  rights* (or is blocked by PPL); it never reads or dumps LSASS memory. Keep it that way — the
  deliverable is a detection, not a dump.
- **No snapshot.** You will toggle PPL, Credential Guard and auditing, and may wedge the VM or lock
  yourself into a broken boot. Snapshot before setup and after.

## Key takeaways

- Windows keeps credential material in **six distinct stores** — SAM (local NT hashes on disk), LSASS
  memory (everything for logged-on sessions), LSA secrets (service/machine plaintext on disk), DCC2
  (non-passable domain verifiers), DPAPI (app-secret encryption), and Kerberos tickets (in LSASS).
  Each has its own location, privilege, format, detection and protection.
- **LSASS is the crown jewel**, and its theft funnels to one unavoidable artefact: a handle opened to
  `lsass.exe` with memory-read rights. **Sysmon Event 10** with a memory-read `GrantedAccess` mask
  from a non-baselined process is the headline detection of the module.
- The *format* of a store is itself a control: **DCC2** cannot be passed and is slow to crack;
  **Credential Guard** turns LSASS hashes/Kerberos keys into isolated, non-reusable material.
- The strongest LSASS protections are **`RunAsPPL`** (blocks the handle), **Credential Guard** (makes
  the read useless) and **Defender ASR** (blocks the access pattern) — layer them, and always
  **audit** LSASS access as well, because PPL/CG do not cover every route.
- On-disk stores (SAM, LSA secrets, DCC2, DPAPI master keys) are **not** covered by Credential Guard
  or PPL; their defence is **credential hygiene** (LAPS, gMSA, tier-0 isolation, strong passwords) and
  **access auditing** of the hives and master-key files.
- Report in terms of *store → attack class → artefact → data source → detection → protection*, and be
  explicit about what each protection does *not* cover.

## Further reading

Public references only.

- MITRE ATT&CK: **T1003 OS Credential Dumping** (and sub-techniques .001 LSASS Memory, .002 SAM,
  .004 LSA Secrets, .005 Cached Domain Credentials, .006 DCSync); **T1555 Credentials from Password
  Stores** (.003 Browsers, .004 Windows Credential Manager); **T1558 Steal or Forge Kerberos
  Tickets**; **T1550.003 Pass the Ticket**. https://attack.mitre.org/techniques/T1003/
- Microsoft, *How Credential Guard works* and *Protect derived domain credentials with Credential
  Guard*: https://learn.microsoft.com/windows/security/identity-protection/credential-guard/
- Microsoft, *Configuring additional LSA protection* (`RunAsPPL`, LSASS as PPL):
  https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection
- Microsoft, *Attack surface reduction rules reference* ("Block credential stealing from the Windows
  local security authority subsystem"):
  https://learn.microsoft.com/defender-endpoint/attack-surface-reduction-rules-reference
- Microsoft, *WDigest / `UseLogonCredential`* and *Microsoft Security Advisory 2871997* (clearing
  plaintext from memory): https://learn.microsoft.com/windows-server/security/kerberos/
- Microsoft, *Windows Data Protection (DPAPI)* technical overview:
  https://learn.microsoft.com/previous-versions/ms995355(v=msdn.10)
- Microsoft, *Cached domain logon information* (`CachedLogonsCount`, MS-Cache v2):
  https://learn.microsoft.com/troubleshoot/windows-server/user-profiles-and-logon/cached-domain-logon-information
- Microsoft Sysinternals, *Sysmon* (schema incl. Event 10 ProcessAccess):
  https://learn.microsoft.com/sysinternals/downloads/sysmon
- Microsoft, *Group Managed Service Accounts (gMSA)*:
  https://learn.microsoft.com/windows-server/security/group-managed-service-accounts/group-managed-service-accounts-overview
- Microsoft, *Local Administrator Password Solution (Windows LAPS)*:
  https://learn.microsoft.com/windows-server/identity/laps/laps-overview

## Detection and mitigation

This is the heart of the module: for each credential store, the attack class, the unavoidable
artefact, the data source, a plain-language detection rule, and the protection that raises its cost.
Everything here is derived from the mechanisms above, and the lab fires each detection against a
benign probe and verifies each protection against the same probe, so you have seen it work before you
put it in a report.

### Detections and protections, by store

| Store | Attack class (ATT&CK) | Unavoidable artefact | Data source | Detection rule (plain language) | Protection | Known false positives |
|-------|----------------------|----------------------|-------------|-------------------------------|------------|-----------------------|
| SAM (on disk) | Hive theft (T1003.002) | hive copied: `reg save`, VSS shadow, file read | Sysmon 1 / Security 4688 / 4663 (SACL) | Alert on `reg save HKLM\SAM`/`SYSTEM`, `vssadmin create shadow`, or non-backup read of `config\SAM` | LAPS (unique local-admin pw); least privilege; audit hive | Legit backup/imaging software reading hives |
| **LSASS memory** | **LSASS read (T1003.001)** | **handle to `lsass.exe` with memory-read rights; `.dmp`** | **Sysmon EID 10**; Security 4656/4663; Defender ASR | **`TargetImage` ends `\lsass.exe` AND `GrantedAccess` in {`0x1010`,`0x1410`,`0x1438`} AND non-baselined `SourceImage`**; alert on any `lsass*.dmp` | **`RunAsPPL` + Credential Guard + ASR "block LSASS theft"** | Defender/EDR, backup, perf tools, Task Manager (baseline by SourceImage+mask) |
| LSA secrets (on disk) | LSA secret read (T1003.004) | read of SYSTEM-only `HKLM\SECURITY\Policy\Secrets` | Sysmon 12/13; Security 4663; 4688 (`reg save HKLM\SECURITY`) | Alert on `reg save HKLM\SECURITY` or non-standard access to `Policy\Secrets` | gMSA (no reusable service pw); audit hive | Config/management tooling reading SECURITY |
| Cached creds DCC2 | Cached-cred read (T1003.005) | read of `HKLM\SECURITY\Cache` | Sysmon 12/13; Security 4663 | Alert on access to `SECURITY\Cache` by non-standard process | Low `CachedLogonsCount`; strong pw (DCC2 slow-crack); audit | rare; management tooling |
| DPAPI (user secrets) | Decrypt blobs / steal backup key (T1555.003/.004) | access to `...\Protect\<SID>\` master keys or DC backup-key RPC | Security 4663 (file SACL); DC audit of `MS-BKRP` | Alert on non-owner access to master-key/Credentials/Vault dirs; on DC, alert on backup-key retrieval | Protect DC + domain backup key (tier-0); Credential Guard (master keys via LSASS) | Browsers/apps accessing their own blobs (owner context) |
| Kerberos tickets | Ticket theft / roast (T1558, T1550.003) | LSASS read (theft); 4769 burst (roast) | Sysmon EID 10; Security 4769 | LSASS read rule (theft); many-SPN/RC4 4769 from one principal (roast) | Credential Guard (keys); gMSA + AES + long pw + short lifetimes | Legit service-ticket requests; SPN scanners |

### The durable controls (hardening), ranked

1. **Credential Guard (VBS-isolated LSA).** The single biggest reducer of LSASS value: NT hashes and
   Kerberos keys move into VTL1 (`LSAIso.exe`), so even a successful LSASS read yields non-reusable
   material. *Covers derived secrets in LSASS only — not SAM/LSA-secrets/DCC2/DPAPI on disk.* Enable on
   hardware that supports VBS; verify it is actually *running*, not merely *configured*.
2. **LSASS as a Protected Process Light (`RunAsPPL`).** Prevents a non-PPL process from obtaining a
   memory-read handle to `lsass.exe` at all — the `OpenProcess` is down-granted or fails, so most
   user-mode dumpers simply cannot read it. Complements Credential Guard (blocks the handle vs. makes
   the read useless). Verify LSASS came up as `PsProtectedSignerLsa` and watch for driver breakage.
3. **Defender ASR "Block credential stealing from LSASS."** Blocks the common LSASS-access pattern at
   the behavioural layer even without PPL/CG; cheap to enable, good defence-in-depth.
4. **LSASS / hive / master-key access auditing (Sysmon EID 10, Security SACLs).** Because no single
   protection covers every route (a signed driver, a PPL bypass, on-disk hive theft), *auditing the
   access* is the backstop. Sysmon Event 10 with the memory-read mask is the highest-value single
   detection; add SACLs on `config\SAM`, `config\SECURITY`, and the DPAPI `Protect` directories.
5. **Credential hygiene for the on-disk stores.** **LAPS** (unique local-admin passwords → a stolen
   SAM hash is useless elsewhere), **gMSA/managed accounts** (no reusable service plaintext in LSA
   secrets, defeats Kerberoasting), low `CachedLogonsCount`, strong passwords (DCC2/roast cracking
   fails), and **tier-0 isolation** so domain-admin secrets never land in a workstation's LSASS.
6. **Disable WDigest plaintext caching** (`UseLogonCredential = 0`) and prefer **AES** Kerberos
   encryption. Small settings that remove the easiest wins (plaintext in memory, RC4 roasting).

### Honest limits of the lab

- **You are protecting and auditing a bare Defender VM, not running a real EDR.** Sysmon's kernel
  driver (Event 10) is your reproducible stand-in for the LSASS-access telemetry a commercial EDR
  provides with richer call-stack context. The Event 10 masks, the SACL 4663 events, the PPL block and
  the Credential Guard running-state check are all **real and reproducible**; the EDR's call-stack
  attribution is **described, not reproduced**.
- **Credential Guard and `RunAsPPL` depend on your virtualisation stack.** VBS/Credential Guard needs
  hardware and firmware support that nested-virtualisation lab VMs do not always expose. The lab has
  you *check and report* what your VM actually supports rather than assume — if CG will not start,
  reproduce `RunAsPPL`, ASR and auditing, and reason about CG from the running-state output.
- **No store is ever dumped.** The demonstrator opens a handle to `lsass.exe` with **benign rights
  only** (`PROCESS_QUERY_LIMITED_INFORMATION`) to generate a telemetry event you can contrast against
  the dangerous masks, or it is blocked outright by PPL. It never calls `ReadProcessMemory`,
  `MiniDumpWriteDump`, or reads any hive. The deliverable is the detection and the protection, not the
  secret.
