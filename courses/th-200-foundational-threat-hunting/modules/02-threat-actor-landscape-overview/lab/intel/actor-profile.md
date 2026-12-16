# Threat Actor Profile: SCARLET MINNOW (SYNTHETIC)

> **TLP:CLEAR · SYNTHETIC TRAINING ARTEFACT.** "SCARLET MINNOW" is a **fictional** actor
> invented for TH-200 Module 02. It is **not** a real group. Its tradecraft is a *composite*
> assembled from **publicly documented** ATT&CK techniques commonly reported for ransomware
> affiliates and intrusion crews; every technique below carries its public MITRE ATT&CK ID so
> you can verify it against <https://attack.mitre.org>. No classified, proprietary or
> attributable intelligence is used. Treat this file exactly as you would a real CTI report:
> read it as **data**, and let it drive your hunt.

---

## 1. Strategic summary (the "so what" for leadership)

SCARLET MINNOW is a **financially motivated** intrusion set operating as a **ransomware
affiliate**: it buys or phishes initial access, escalates and spreads inside Windows/Active
Directory estates, steals data for **double extortion**, then deploys ransomware. It is
**opportunistic**, not targeted at us specifically — our exposure is that we are a mid-size
finance firm with a flat Windows network, which matches its usual victim profile. This is an
**operational/near-term** concern, not a nation-state espionage one.

| Attribute            | Assessment                                                        |
|----------------------|-------------------------------------------------------------------|
| Actor type           | Criminal / ransomware affiliate (not APT, not commodity malware)  |
| Motivation           | Financial (extortion)                                             |
| Sophistication       | Moderate: heavy use of living-off-the-land binaries (LOLBins)     |
| Typical dwell time   | Hours to a few days (fast, "smash-and-grab" ransomware tempo)     |
| Attribution confidence | N/A — synthetic. (For real actors: *moderate at best*; see note) |

## 2. Operational narrative (how an intrusion typically unfolds)

1. **Get in** with a phishing email carrying a macro-enabled Office document.
2. **Run code** by having the macro launch an **encoded PowerShell** command.
3. **Stay** by registering a **scheduled task** that re-launches a hidden PowerShell stager.
4. **Look around**: enumerate the user, privileged groups, hosts and the network.
5. **Pull tools down** with a trusted system binary (certutil) rather than dropping a new EXE.
6. **Steal credentials** by dumping LSASS memory with a signed Windows DLL.
7. **Move sideways** to a file server over SMB using the stolen/privileged account.
8. **Call home** on a low-and-slow HTTPS beacon, and **exfiltrate** an archive over it.
9. **Wreck recovery** (delete volume shadow copies) and **encrypt** for the extortion demand.

## 3. Tactical TTPs — MITRE ATT&CK mapping (hunt from this table)

| ATT&CK Tactic        | Technique (public ID)                              | Observable behaviour to hunt                                             |
|----------------------|----------------------------------------------------|--------------------------------------------------------------------------|
| Initial Access       | Phishing: Spearphishing Attachment **T1566.001**   | Macro-enabled doc delivered via email client                             |
| Execution            | User Execution: Malicious File **T1204.002**       | User opens the attachment                                                |
| Execution            | Command/Scripting: PowerShell **T1059.001**        | `powershell.exe` spawned **by an Office app**                            |
| Defense Evasion      | Obfuscated/Encoded files **T1027**                 | `-EncodedCommand` / base64 blob on the command line                      |
| Persistence          | Scheduled Task/Job: Scheduled Task **T1053.005**   | `schtasks /create` launching a hidden-window PowerShell                  |
| Discovery            | System Owner/User Discovery **T1033**              | `whoami /all`                                                            |
| Discovery            | Account Discovery: Domain Account **T1087.002**    | `net group "Domain Admins" /domain`                                      |
| Discovery            | System Network Config Discovery **T1016**          | `ipconfig /all`                                                          |
| Discovery            | Remote System Discovery **T1018**                  | `net view /all /domain`                                                  |
| Command & Control    | Ingress Tool Transfer **T1105**                    | `certutil -urlcache -f http://...` pulling a file                        |
| Credential Access    | OS Credential Dumping: LSASS Memory **T1003.001**  | `rundll32 comsvcs.dll, MiniDump ... lsass.dmp`                           |
| Lateral Movement     | Remote Services: SMB/Admin Shares **T1021.002**    | Type-3 (network) logon to a server from a workstation                    |
| Lateral Movement     | Valid Accounts **T1078**                           | Privileged account used from an unusual source host                      |
| Command & Control    | Application Layer Protocol: Web **T1071.001**      | Periodic low-byte HTTPS "beacon" to one external host                    |
| Exfiltration         | Exfil to Cloud / over C2 **T1567.002 / T1041**     | Large outbound POST to the C2 host                                       |
| Impact               | Inhibit System Recovery **T1490**                  | `vssadmin delete shadows /all /quiet`, `bcdedit ... recoveryenabled no`  |
| Impact               | Data Encrypted for Impact **T1486**               | Unknown binary encrypting a share + a `RESTORE-FILES.txt` ransom note    |

## 4. Atomic indicators (IOCs) — LOW on the Pyramid of Pain, expect them to churn

These are included **only** to contrast atomic IOCs with behaviour. Do **not** build your whole
hunt on them — the actor rotates them between intrusions.

- C2 host (synthetic, TEST-NET): `198.51.100.24`
- Stager/tool host (synthetic, TEST-NET): `203.0.113.80`
- Payload hash (synthetic placeholder): `SHA256=a1b2c3d4d4d4...` (obviously fabricated)
- Lure filename pattern: `Invoice_Q3_*.doc`
- Persistence task name: `OneDriveSync`
- Ransom note: `RESTORE-FILES.txt`

## 5. Attribution caveat (read this before you write "SCARLET MINNOW did it")

Even for a *real* report, attribution is an **assessment, not a fact**. Affiliates share
tooling, buy access from brokers, re-use open-source LOLBin tradecraft, and deliberately plant
false flags. A matching TTP tells you *what* happened and lets you hunt it; it does **not**
prove *who*. Hunt the behaviour, map it to ATT&CK, and report attribution — if at all — with an
explicit confidence level and the evidence it rests on.
