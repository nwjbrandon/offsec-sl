# Answers: Detecting Windows Script Host abuse — worked solutions and quiz

Course: PEN-300 (Evasion Techniques and Breaching Defenses) · Module 03 · Level 300 (OSEP)

These are full worked solutions for `lab/README.md`. Exact event IDs, field names, and Defender strings
vary a little with your Windows build, Sysmon config, and Defender platform version; the **reasoning and
the detection logic** are what matter. Stand the lab up first (install Sysmon, author the three benign
demonstrators) and record your baseline with `Get-MpComputerStatus`.

> Framing reminder: every exercise observes or authors a **detection**, or engages a **control**. The
> only "malicious-looking" content is the harmless Microsoft AMSI test string. Nothing is weaponised.

## Exercise 1 — Stand up and prove the telemetry

```powershell
.\Sysmon64.exe -accepteula -i .\sysmonconfig.xml
Get-Service Sysmon64
notepad.exe
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1} -MaxEvents 5 |
  Where-Object { $_.Message -match 'notepad\.exe' } | Format-List TimeCreated, Message
```

Expected: the `Sysmon64` service is `Running`, and the EID 1 record for `notepad.exe` shows fields like:

```
Image: C:\Windows\System32\notepad.exe
CommandLine: "notepad.exe"
ParentImage: C:\Windows\explorer.exe   (or powershell.exe if you launched it from the shell)
User: <your VM>\<you>
```

**Reasoning.** EID 1 is the backbone of this whole lab: it records `Image`, `CommandLine`, `ParentImage`,
`ParentCommandLine`, `User`, and hashes for *every* process creation, straight from the kernel. If this
is not flowing, nothing later works. Recording your Sysmon and Defender versions now makes the AMSI/ASR
exercises reproducible later.

**Dead end worth knowing:** if `Get-WinEvent` says the log does not exist, Sysmon did not install
(run the installer elevated) or your config filtered EID 1 out — use a known-good config.

## Exercise 2 — Capture the script-host execution

```powershell
cscript //nologo .\marker.js
Get-Content "$env:TEMP\wsh_lab_marker.txt"
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1} -MaxEvents 20 |
  Where-Object { $_.Message -match 'cscript\.exe' } |
  Select-Object -First 1 | Format-List TimeCreated, Message
```

The marker file contains a line like `WSH JScript ran as LABUSER at Tue Dec 16 ...`. The EID 1 shows:

```
Image: C:\Windows\System32\cscript.exe
CommandLine: cscript //nologo .\marker.js
ParentImage: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe   (you ran it from PS)
```

**What to write.** The command line (`...marker.js`) and the parent process matter **more** than the
script body because they are recorded regardless of what the JScript contains — an attacker can encode or
stomp the body, but the fact that `cscript.exe` ran a file from a user-writable path, launched by a given
parent, is kernel-truth telemetry. If you had *double-clicked* `marker.js` in Explorer, `ParentImage`
would be `explorer.exe`; that is why Exercise 5's query checks several parents.

## Exercise 3 — Detect the loud signal: script host spawns a child

```powershell
wscript .\calc_demo.js     # Calculator pops
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1} -MaxEvents 20 |
  Where-Object { $_.Message -match 'Image:.*\\calc(ulator)?\.exe' -and $_.Message -match 'ParentImage:.*\\wscript\.exe' } |
  Select-Object -First 1 | Format-List Message
```

Expected EID 1:

```
Image: C:\Windows\System32\calc.exe        (on Win10; on Win11 it may chain through
                                            CalculatorApp.exe — note the chain)
ParentImage: C:\Windows\System32\wscript.exe
ParentCommandLine: "C:\Windows\System32\WScript.exe" .\calc_demo.js
```

**What to write.** This parent/child relationship — a **script host as the parent of another process** —
is the most reliable single indicator in the module. Obfuscation hides *strings* inside the script; it
cannot hide that `wscript.exe` created a child process, because the kernel records the creation. Swap
`calc.exe` for `powershell.exe` and you have the real-world loader signature unchanged.

**Dead end:** on Windows 11 the classic `calc.exe` is a shim that launches the Store `Calculator` app, so
the immediate child may be `calc.exe` → `CalculatorApp.exe`. Match on *either* and note the shim; do not
conclude your rule failed.

## Exercise 4 — The `mshta` case

```powershell
mshta .\marker.hta         # dialog appears; dismiss it
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1} -MaxEvents 20 |
  Where-Object { $_.Message -match '\\mshta\.exe' } | Select-Object -First 1 | Format-List Message
```

Expected EID 1 shows `Image: C:\Windows\System32\mshta.exe` and
`CommandLine: "C:\Windows\System32\mshta.exe" .\marker.hta`.

**What to write.**
- Local form (what you ran): `mshta.exe` with a **file path** argument.
- Remote form (describe, do **not** run): `mshta.exe http://<host>/x.hta` — `mshta` fetches and executes
  remotely hosted markup. The two indicators are therefore (a) **`mshta.exe` with an `http`/`https`
  argument on its command line**, and (b) a Sysmon **Event ID 3** (network connect) with
  `Image: ...\mshta.exe` to an external address. Either is high-signal because a benign `.hta` almost
  never needs the network from `mshta` itself.

This is ATT&CK **T1218.005 (Mshta)**; note that disabling WSH (Exercise 7) does **not** stop `mshta` —
it is a separate host and needs its own control (block `mshta.exe` via WDAC/AppLocker, or repoint the
`.hta` association).

## Exercise 5 — An event-log query that returns your test events

A single query that returns script-host executions whether the host is the **image** or the **parent**:

```powershell
$hosts = 'wscript\.exe|cscript\.exe|mshta\.exe'
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1} |
  Where-Object { $_.Message -match "Image:.*\\($hosts)" -or $_.Message -match "ParentImage:.*\\($hosts)" } |
  Select-Object TimeCreated,
    @{n='Image';      e={ ([regex]'Image:\s(.+)').Match($_.Message).Groups[1].Value.Trim() }},
    @{n='ParentImage';e={ ([regex]'ParentImage:\s(.+)').Match($_.Message).Groups[1].Value.Trim() }}
```

Equivalent XPath with `wevtutil` keying on the script hosts as `Image` (extend with `ParentImage` the
same way):

```cmd
wevtutil qe Microsoft-Windows-Sysmon/Operational /q:"*[System[(EventID=1)] and EventData[Data[@Name='Image'] and (contains(Data,'wscript.exe') or contains(Data,'cscript.exe') or contains(Data,'mshta.exe'))]]" /f:text /c:20
```

**Expected result:** the `cscript marker.js` (Ex 2), `wscript → calc.exe` (Ex 3), and `mshta marker.hta`
(Ex 4) events all appear; the plain `notepad.exe` from Exercise 1 does **not** (it is neither a script
host nor a script-host child). That selectivity is the point — you are matching on *role*, not on the
script body.

## Exercise 6 — AMSI catches a known-bad string in a script

`amsi_test.js` (the string is Microsoft's published AMSI test sample — benign):

```javascript
var x = "AMSI Test Sample: 7e72c3ce-861b-4339-8740-0ac1484c1386";
```

```powershell
cscript .\amsi_test.js
```

Expected: the script does **not** run to completion — Defender blocks it and you see a script-engine
error such as *"This script contains malicious content and has been blocked by your antivirus software."*
Find the detection:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational';Id=1116,1117} -MaxEvents 5 |
  Format-List TimeCreated, Message
# or:  Get-MpThreatDetection | Select-Object -First 1
```

The Defender event names a threat (e.g. a `*/AmsiTest*` or EICAR-style test detection) with the source as
a script. **What to write:** AMSI sees the content because the JScript engine submits the script buffer to
AMSI **after** any in-memory decoding and **immediately before** execution — so it does not matter that
the bytes sat on disk or could have been obfuscated; by the time the engine is ready to run them they are
plaintext and scanned. This is ATT&CK coverage for **T1059.007** at the runtime layer.

**Dead end:** if nothing is blocked, real-time protection is off or Defender is passive (a third-party AV
is installed). Check `Get-MpComputerStatus` (`AMRunningMode` should be `Normal`,
`RealTimeProtectionEnabled` `True`). Do **not** "fix" this by weakening Defender — that invalidates the
exercise.

## Exercise 7 — Capstone: author a Sigma rule, then harden and re-test

### Part 1 — Sigma rule

`wsh_child.yml`:

```yaml
title: Script Host Spawning Shell or LOLBin
id: 7a1f0e2c-wsh3-lab0-0003-scripthostchild
status: experimental
description: A Windows Script Host (wscript/cscript/mshta) is the parent of a shell or common LOLBin.
logsource:
  product: windows
  category: process_creation
detection:
  selection_parent:
    ParentImage|endswith:
      - '\wscript.exe'
      - '\cscript.exe'
      - '\mshta.exe'
  selection_child:
    Image|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
      - '\cmd.exe'
      - '\rundll32.exe'
      - '\regsvr32.exe'
      - '\certutil.exe'
  condition: selection_parent and selection_child
falsepositives:
  - Legitimate logon scripts or management tooling that launch shells (tune by path/signature)
level: high
tags:
  - attack.execution
  - attack.t1059.007
  - attack.t1218.005
```

Compile it (on Kali, pin `sigma-cli`/`sigmac`): `sigmac -t powershell wsh_child.yml`, or just reuse the
Exercise-5 pattern constrained to the child list. Prove it fires with an inert `cmd` child:

```powershell
# test-only tweak of calc_demo.js: launch an immediately-exiting cmd instead of calc
'new ActiveXObject("WScript.Shell").Run("cmd.exe /c exit", 0, false);' | Set-Content .\child_demo.js
wscript .\child_demo.js
# now run the compiled query / Exercise-5 query narrowed to the child list:
$kids = 'powershell\.exe|pwsh\.exe|cmd\.exe|rundll32\.exe|regsvr32\.exe|certutil\.exe'
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1} |
  Where-Object { $_.Message -match 'ParentImage:.*\\wscript\.exe' -and $_.Message -match "Image:.*\\($kids)" } |
  Select-Object -First 1 | Format-List Message
```

Expected: the rule **matches** the `wscript.exe → cmd.exe` event and does **not** match the Exercise-1
`notepad.exe` event (wrong parent and wrong child).

### Part 2 — Harden

Disable-WSH path (simplest, cleanest to demonstrate):

```powershell
Set-ItemProperty "HKCU:\Software\Microsoft\Windows Script Host\Settings" Enabled 0
cscript .\marker.js
# -> "Windows Script Host access is disabled on this machine. Contact your administrator for details."
```

The script **refuses to run**; no marker file is written. Re-enable with `... Enabled 1` in teardown.

ASR path (if you want to see audit→block instead):

```powershell
# GUIDs: obfuscated-scripts = 5BEB7EFE-FD9A-4556-801D-275E5FFC04CC
#        JS/VBS launch downloaded exe = D3E37E86-A52A-4B4B-B2B0-7E0E6C5B1A8B  (verify current GUIDs in your docs)
Add-MpPreference -AttackSurfaceReductionRules_Ids 5BEB7EFE-FD9A-4556-801D-275E5FFC04CC `
                 -AttackSurfaceReductionRules_Actions AuditMode
cscript .\marker.js
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational';Id=1121,1122} -MaxEvents 5 |
  Format-List TimeCreated, Message     # 1122 = audited, 1121 = blocked
```

In **audit** the script still runs but an ASR event is logged; switch the action to `Enabled` (block) and
re-run to see it blocked. (`marker.js` is not actually obfuscated, so for a reliable block use the
disable-WSH path for the success condition and treat ASR as the "measure first, then enforce"
demonstration.)

### Part 3 — Report (model answer)

| Demonstrator | Technique (ATT&CK) | Detection that caught it | Mitigation that prevents it |
|---|---|---|---|
| `marker.js` | T1059.007 (JScript), T1105 (if it fetched) | Sysmon EID 1 (cscript from user path) | Disable WSH; AppLocker/WDAC script rule |
| `calc_demo.js` | T1059.007 → process spawn | Sysmon EID 1 (wscript → child); Sigma rule | ASR "block child"; WDAC; disable WSH |
| `marker.hta` | T1218.005 (Mshta) | Sysmon EID 1 (mshta); EID 3 if remote | Block `mshta.exe`; repoint `.hta` assoc |
| `amsi_test.js` | T1059.007 + T1027 (obfuscation layer) | AMSI/Defender event (1116/1117) | AMSI + real-time protection on |

Closing paragraph (example): *No single control covers the JScript/WSH vector. Prevention layers —
disabling WSH, WDAC/AppLocker script enforcement with Constrained Language Mode for PowerShell stages,
blocking `mshta`, and ASR in block mode — remove or narrow the carriers, while AMSI inspects whatever
still executes. Behind them, behavioural telemetry (Sysmon EID 1/3/11 and the script-host→shell Sigma
rule) detects anything that slips through, because a script host's process relationships and network/file
activity are kernel-truth and survive any body obfuscation. Deploy preventive controls in audit first,
measure against known-good logon scripts, then enforce — and forward the detections to a SIEM so the
behavioural signal is actioned, not just recorded.*

- **Success check:** the Sigma-derived query fired on `wscript → cmd.exe` and ignored `notepad.exe`; the
  chosen control blocked (`Enabled=0`) or audited (ASR event) the re-run of `marker.js`; and `wshlab.md`
  holds the table, the ATT&CK mappings, and the layered paragraph.

## Self-check quiz

1. **Is a `.js` file run by `wscript.exe` subject to the browser's same-origin policy and sandbox?**
   No. WSH runs JScript with no DOM, no origin, and no sandbox — it has the user's full rights via COM.

2. **Which signed Windows binaries host the carriers in this module, and which file types does each run?**
   `wscript.exe`/`cscript.exe` run `.js`/`.vbs`/`.wsf`; `mshta.exe` runs `.hta`. `regsvr32.exe` runs
   `.sct` scriptlets (Squiblydoo). All are LOLBins.

3. **Why is "`wscript.exe` is the parent of `powershell.exe`" a stronger detection than a string match on
   the script body?** The parent/child relationship is recorded by the kernel (Sysmon EID 1) and is
   unaffected by obfuscation, which only hides strings inside the script.

4. **At what moment does AMSI inspect a JScript body, and why does that defeat on-disk obfuscation?**
   The engine submits the buffer to AMSI after in-memory deobfuscation, immediately before execution — so
   the content is plaintext when scanned regardless of how it was stored.

5. **Name the single registry value that disables the Windows Script Host, and one carrier it does
   **not** stop.** `HKLM`/`HKCU\Software\Microsoft\Windows Script Host\Settings\Enabled = 0`. It does not
   stop `mshta.exe` (`.hta`), which is a separate host.

6. **Which Sysmon event IDs correspond to a dropper's stage retrieval and its payload drop?** EID 3
   (network connect) for retrieval; EID 11 (file create) for writing the payload; EID 7 (image load) for
   in-memory CLR/COM loading.

7. **Does Constrained Language Mode directly restrict `wscript.exe`? What does it restrict?** No — CLM
   restricts **PowerShell** (removing `Add-Type`/.NET/COM reflection). It blunts a script's PowerShell
   *stage*; to constrain the WSH hosts themselves use WDAC/AppLocker script rules or disable WSH.

8. **Why must your event-log query check both `Image` and `ParentImage` for the script hosts?** Because a
   script host can be the thing that ran (the carrier) *or* the parent of a spawned shell — both are
   indicators, and a double-clicked script shows `explorer.exe` as parent while the host is the image.

9. **Two indicators that distinguish a benign local `.hta` from a remote-stage `mshta` abuse?**
   `mshta.exe` with an `http`/`https` argument on its command line, and a Sysmon EID 3 network connect
   from `mshta.exe`.

10. **Why deploy ASR rules in audit mode before block mode?** To measure false positives against
    legitimate scripts/logon tasks first, so enforcement does not break business workflows — and because
    ASR only acts at all when Defender is the active AV with real-time protection on.
