# Answers: Application Whitelisting

Course: PEN-300, Module 07 · Worked solutions to the `lab/` exercises.

Read these only after attempting the lab. Commands assume an **elevated** PowerShell in the module's
`lab/` directory on a **Windows Enterprise/Education** VM you own, with the baseline audit policy applied
(`Enable-AppLockerAudit.ps1`). Exact event text, GUIDs and the writable-directory set vary by build —
**reason from the artefact, not from a copied string**. Where enforcement cannot be reproduced (non-
Enterprise editions, WDAC kernel guarantees) the answer says so.

> Reminder: nothing here evades anything. Every demonstrator is benign. The deliverables are **audit
> events** and **tightened rules**.

---

## Exercise 1 — Stand up AppLocker and prove the policy + logging are live

```powershell
.\scripts\Get-AppLockerStatus.ps1
.\scripts\Enable-AppLockerAudit.ps1
# fresh elevated shell, then:
.\scripts\Get-AppLockerStatus.ps1
notepad.exe ; Start-Sleep 1 ; Stop-Process -Name notepad
.\scripts\Get-AppLockerAuditEvents.ps1 -Match 'notepad'
```

What to see and why:

- **Edition gate.** `EnforcesAppLocker` is `True` only on Enterprise/Education/Server. On Pro/Home you
  can apply policy and read `Test-AppLockerPolicy` predictions, but launches are **not** blocked and you
  will never see 8004/8007. Record this — it determines which later exercises you can fully reproduce.
- **Service.** `AppIDSvc` must be **Running**. On modern Windows it is trigger-started; `appidtel start`
  (used by the enable script) warms it. If it is Stopped, evaluation does not happen.
- **Per-collection mode.** All five collections should read **AuditOnly** with a non-zero rule count.
- **The 8002.** `notepad.exe` lives in `%WINDIR%`, so the default path rule *allows* it; in Audit mode
  that is logged as **8002 (allowed)** in *Microsoft-Windows-AppLocker/EXE and DLL*. This is your proof
  the pipeline (policy → service → log) works end to end.

Deliverable: a table — edition + can-enforce, each collection = AuditOnly, `AppIDSvc` Running, and one
8002 with notepad's full path.

Dead ends worth knowing: if `Get-AppLockerPolicy -Effective -Xml` is empty after applying the policy,
the service had not re-read it — restart `AppIDSvc` and re-check. If no 8002 appears, the *EXE and DLL*
log may be disabled; the enable script turns it on, or do it in Event Viewer (right-click log →
Enable Log).

---

## Exercise 2 — Read the rule model

```powershell
[xml]$p = Get-AppLockerPolicy -Effective -Xml
$p.AppLockerPolicy.RuleCollection | ForEach-Object {
    "{0}: {1}" -f $_.Type, $_.EnforcementMode
    $_.ChildNodes | Where-Object NodeType -eq Element | ForEach-Object {
        "    [{0}] {1}  (SID {2}, {3})" -f $_.LocalName, $_.Name, $_.UserOrGroupSid, $_.Action
    }
}
Get-AppLockerFileInformation -Path C:\Windows\System32\mshta.exe | Format-List
```

Expected understanding:

- **Five collections**: `Exe` (.exe/.com), `Msi` (.msi/.msp/.mst), `Script` (.ps1/.bat/.cmd/.vbs/.js),
  `Appx` (packaged), `Dll` (.dll/.ocx). In a *real* default policy the **Dll** collection is absent — the
  baseline includes it only so you can watch DLL events in Exercise 5.
- **Conditions**: `FilePathRule` (trusts a location — e.g. `%WINDIR%\*`), `FilePublisherRule` (trusts a
  signer/product — strongest, survives file moves and patches), `FileHashRule` (SHA256 Authenticode —
  precise but breaks on any update). The default Exe/Script rules are **path** rules over `%WINDIR%` and
  `%PROGRAMFILES%` plus an Administrators `*` rule — that path trust is the root of bypass classes 1–2.
- **`Get-AppLockerFileInformation`** on `mshta.exe` shows its publisher (`O=MICROSOFT CORPORATION...`),
  product, binary name/version and hash — the raw material for a precise publisher or deny rule.

Key sentence for the write-up: *a path rule trusts where a file sits; a publisher rule trusts who signed
it. Standard users can place files in some trusted locations, so publisher rules are strictly stronger.*

---

## Exercise 3 — Trusted LOLBins your policy allows

```powershell
.\scripts\Invoke-LolbinCoverageCheck.ps1            # predicts Allowed for the System32 LOLBins
# produce ONE real audit event with a benign LOLBin:
$msb = Get-ChildItem "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe"
& $msb.FullName .\src\BenignTask.proj
.\scripts\Get-AppLockerAuditEvents.ps1 -Match 'MSBuild'
```

- `Invoke-LolbinCoverageCheck.ps1` reports each LOLBin's predicted decision as **Allowed** (they are in
  `%WINDIR%`, matched by the default path rule). Record the allowed set with ATT&CK IDs: `rundll32`
  (T1218.011), `regsvr32` (T1218.010), `mshta` (T1218.005), `msiexec` (T1218.007), `installutil`
  (T1218.004), `regasm`/`regsvcs` (T1218.009), `cmstp` (T1218.003), `odbcconf` (T1218.008), `verclsid`
  (T1218.012), `mavinject` (T1218.013), `msbuild` (T1127.001).
- Running `BenignTask.proj` makes **MSBuild** (signed, allowed) compile and run an inline C# task that
  writes `%TEMP%\applab_marker_msbuild.txt`. AppLocker logs an **8002** for `MSBuild.exe` — it saw the
  *binary* launch, not the code it then compiled and ran. That is the entire gap in one event.

The marker file (`Get-Content $env:TEMP\applab_marker_msbuild.txt`) proves code executed. The deliverable
is the allowed-LOLBin table + one real 8002 for a benign LOLBin + the one-sentence explanation that the
Executable collection cannot see an interpreter's input.

Dead end: if `Test-AppLockerPolicy` errors with "cannot find file," the LOLBin path did not resolve on
your build (e.g. `mavinject` location differs); the script already searches System32/SysWOW64/.NET —
note any `not-found` rows rather than treating them as "denied."

---

## Exercise 4 — Unsigned exe from a writable allowed path

```powershell
# 1) compile the benign unsigned exe
$csc = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
& $csc /nologo /out:.\BenignMarker.exe .\src\BenignMarker.cs

# 2) confirm a writable dir under %WINDIR% (verify - do not assume)
$dir = "C:\Windows\Temp"
$t = Join-Path $dir 'applab_wtest.txt'
try { Set-Content $t 'x'; Remove-Item $t; "WRITABLE: $dir" } catch { "not writable: $dir" }

# 3) run the unsigned exe FROM the allowed-but-writable dir
Copy-Item .\BenignMarker.exe (Join-Path $dir 'BenignMarker.exe') -Force
& (Join-Path $dir 'BenignMarker.exe') (Join-Path $dir 'applab_marker_ex4.txt')
.\scripts\Get-AppLockerAuditEvents.ps1 -Match 'BenignMarker'

# 4) contrast: run from a NON-allowed path (your profile), expect 8003 audited
Copy-Item .\BenignMarker.exe $env:USERPROFILE\Desktop\BenignMarker.exe -Force
& $env:USERPROFILE\Desktop\BenignMarker.exe
.\scripts\Get-AppLockerAuditEvents.ps1 -Match 'BenignMarker'
```

- `BenignMarker.exe` is **unsigned** and unknown, yet run from `C:\Windows\Temp` it matches
  `%WINDIR%\*` and is **allowed** → an **8002** whose path is inside the Windows folder. That line — an
  unsigned binary executing from a system directory — is exactly the writable-path bypass, now in your
  log.
- Run from the Desktop (not under any allowed path, and you are not an admin for the `*` rule... if you
  *are* elevated, the Administrators `*` rule allows it, so do this as a standard user to see the
  contrast), the same exe produces an **8003 (audited — would be blocked)**. Same bytes, different
  outcome, decided purely by **location**: the proof that path rules are the weakness.
- `known-writable-under-allowed-paths.txt` lists the usual candidates (`C:\Windows\Temp`,
  `C:\Windows\Tasks`, `C:\Windows\System32\spool\drivers\color`, …) — but ACLs vary by build; the write
  test in step 2 is the authority.

Deliverable: one confirmed writable `%WINDIR%` subdir + an 8002 for the unsigned exe from it, ideally
with the contrasting 8003 from a non-allowed path.

---

## Exercise 5 — The DLL (and script) rule-collection gap

```powershell
# A) policy WITHOUT the Dll collection -> DLLs unrestricted, no DLL events
[xml]$x = Get-Content .\configs\AppLocker-Audit-Default.xml
$dll = $x.AppLockerPolicy.RuleCollection | Where-Object Type -eq 'Dll'
$x.AppLockerPolicy.RemoveChild($dll) | Out-Null
$x.Save("$env:TEMP\no-dll.xml")
Set-AppLockerPolicy -XmlPolicy "$env:TEMP\no-dll.xml"; Restart-Service AppIDSvc
notepad.exe; Start-Sleep 2; Stop-Process -Name notepad
.\scripts\Get-AppLockerAuditEvents.ps1 -Max 60 | Where-Object { $_ -match '8002|8003' }  # note: EXE only, no DLL

# B) restore full baseline (Dll collection present, AuditOnly) -> DLL events flow
.\scripts\Enable-AppLockerAudit.ps1; Restart-Service AppIDSvc
notepad.exe; Start-Sleep 2; Stop-Process -Name notepad
Get-WinEvent -LogName 'Microsoft-Windows-AppLocker/EXE and DLL' -MaxEvents 80 |
    Where-Object { $_.Message -match '\.dll' } | Select-Object -First 5 TimeCreated,Id,Message
```

- With the **Dll collection removed**, AppLocker evaluates no DLL loads at all — the *EXE and DLL* log
  shows only EXE events. This is the real default: **DLLs are unrestricted**, so an allowed, signed host
  can load any unapproved DLL (planted in a writable path, or via `rundll32`) and the policy never sees
  it.
- With the **Dll collection present (AuditOnly)**, launching the same process now generates DLL events
  (8002/8003 for `*.dll` loads). The contrast *is* the lesson: DLL control is opt-in and costs
  performance, which is why most AppLocker deployments never enable it — and why WDAC (DLLs on by
  default) is the structural fix.
- **Script gap:** the Script collection covers `.ps1 .bat .cmd .vbs .js` only. It does **not** cover
  `mshta.exe` executing an `.hta`, or `regsvr32.exe` running a remote `.sct` scriptlet via `scrobj.dll`
  — those run code through interfaces defined outside the collection's file-extension scope. You detect
  them by the *absence* of a Script event plus the *presence* of the host's EXE event.

Deliverable: zero DLL events without the collection vs. DLL events with it, and two named interpreter
paths the Script collection cannot see.

---

## Exercise 6 — Harden and confirm the gaps close

Author a hardened policy (`answers/AppLocker-Hardened-sample.xml` is a reference — adapt the publisher
data to your build). The essential changes:

1. **Deny the LOLBins** you do not need. A deny rule by publisher is robust (survives the binary moving):

   ```xml
   <RuleCollection Type="Exe" EnforcementMode="Enabled">
     <!-- default allow rules for %WINDIR% / %PROGRAMFILES% / Admin * stay here -->
     <FilePublisherRule Id="..." Name="DENY mshta" Action="Deny" UserOrGroupSid="S-1-1-0">
       <Conditions><FilePublisherCondition PublisherName="O=MICROSOFT CORPORATION, L=REDMOND, S=WASHINGTON, C=US"
         ProductName="*" BinaryName="MSHTA.EXE"><BinaryVersionRange LowSection="0.0.0.0" HighSection="*"/>
       </FilePublisherCondition></Conditions>
     </FilePublisherRule>
     <!-- repeat Deny for regsvr32, msbuild, installutil, regasm, cmstp, etc. -->
   </RuleCollection>
   ```

   Get the exact `PublisherName`/`BinaryName` from `Get-AppLockerFileInformation -Path <lolbin>`. Deny
   beats Allow, so these block even though they sit in the allowed `%WINDIR%` tree.

2. **Close the writable-path gap**, either by replacing the broad `%WINDIR%\*`/`%PROGRAMFILES%\*` Exe
   path rules with **publisher** rules (so an unsigned drop fails anywhere), or by adding **Deny path
   rules** for each confirmed writable subfolder:

   ```xml
   <FilePathRule Id="..." Name="DENY exec from writable Windows subdirs" Action="Deny" UserOrGroupSid="S-1-1-0">
     <Conditions><FilePathCondition Path="%WINDIR%\Temp\*"/></Conditions>
   </FilePathRule>
   <!-- repeat for \Tasks\*, \System32\spool\drivers\color\*, \tracing\*, ... -->
   ```

3. **Enable the DLL and Script collections** (`EnforcementMode="Enabled"`), accepting the DLL perf cost.

4. Set the Exe and Script collections to **`Enabled`** (Enforce), then apply and restart:

   ```powershell
   Set-AppLockerPolicy -XmlPolicy .\answers\AppLocker-Hardened-sample.xml
   Restart-Service AppIDSvc
   # re-run the Ex.3 / Ex.4 demonstrators:
   & $msb.FullName .\src\BenignTask.proj                      # expect block
   & 'C:\Windows\Temp\BenignMarker.exe'                        # expect block
   .\scripts\Get-AppLockerAuditEvents.ps1 -Outcome Blocked
   .\scripts\Invoke-LolbinCoverageCheck.ps1                    # denied LOLBins now predict 'Denied'
   ```

Expected: `MSBuild` now fails with an **8004 (blocked)** (and MSBuild itself reports it was blocked by
policy); `BenignMarker.exe` from `C:\Windows\Temp` now produces an **8004** instead of 8002;
`Invoke-LolbinCoverageCheck.ps1` flips the denied LOLBins to **Denied**.

**Non-Enterprise honesty:** on Pro/Home you cannot get the 8004 block. Instead show that
`Test-AppLockerPolicy -XmlPolicy <hardened> -Path <lolbin> -User Everyone` returns **Denied**, and state
plainly that enforcement is not reproducible on this edition.

Dead ends: if your deny rule does not bite, the `PublisherName` string did not match (copy it verbatim
from `Get-AppLockerFileInformation`); if *everything* suddenly blocks, you removed a default allow rule
the OS needs — restore it. Always test the hardened policy with `Test-AppLockerPolicy` before Enforce,
and keep a snapshot.

---

## Exercise 7 — Coverage matrix + WDAC comparison (capstone)

A complete submission looks like this (fill event IDs/outcomes from *your* runs):

| Bypass class | Artefact | Audit event | Hardening rule (Ex.6) | Reproduced? | Residual risk |
|--------------|----------|-------------|-----------------------|-------------|---------------|
| Trusted LOLBins | signed proxy runs your code | **8002** → **8004** after deny | Publisher **Deny** rules + recommended block rules | Yes (Enterprise) | Load-bearing LOLBins (`rundll32`, `msiexec`) must stay — deny selectively |
| Writable allowed path | unsigned exe from `%WINDIR%` subdir | **8002** → **8004** | Publisher rules, or **Deny** writable subdirs | Yes (Enterprise) | Apps that write under Program Files at runtime (baseline) |
| DLL-rule gap | no DLL events until collection on | (absence) → DLL 8002/8003 | **Enable DLL collection** / WDAC | Yes (observational) | DLL rules can break poorly-signed apps; perf cost |
| Script/interpreter gap | host EXE event, no script event | 8002 EXE, no 8005 | Enable Script collection; **Deny** mshta/regsvr32 | Partly (reasoned for HTA/scrobj) | Rare HTA line-of-business apps |
| Enforcement/delivery | policy in Audit; `AppIDSvc` stopped | — / service state | Reach **Enforce**; monitor `AppIDSvc`; **WDAC signed policy** | Partly | Admin already needed to stop service |

WDAC comparison — author a minimal audit-mode policy and reason per class:

```powershell
# minimal WDAC policy from a template, in AUDIT mode, then compile to binary:
$tpl = "$env:WINDIR\schemas\CodeIntegrity\ExamplePolicies\DefaultWindows_Audit.xml"
Copy-Item $tpl .\answers\wdac-audit.xml
ConvertFrom-CIPolicy .\answers\wdac-audit.xml .\answers\wdac-audit.cip
# (deploying/enforcing a WDAC policy is build/boot-dependent; audit events land in
#  Microsoft-Windows-CodeIntegrity/Operational as 3076 (audit) / 3077 (enforce))
```

- **Writable path + DLL gap:** WDAC closes both **structurally** — it trusts **signers, not paths**, and
  enforces **DLLs by default**. State this as "fixed by design," not by a rule you wrote.
- **LOLBins:** WDAC still trusts Microsoft-signed binaries, so it needs the **recommended block rules**
  just like AppLocker. Not fixed for free.
- **Enforcement/delivery:** a **signed** WDAC policy resists even local admin — the single biggest
  advantage over AppLocker's stoppable `AppIDSvc`.
- **Honesty:** on a bare nested-virt VM you can usually author and **audit** WDAC (3076 events) but may
  not be able to fully exercise signed-policy admin-resistance or HVCI-backed driver blocking. Mark those
  rows **reasoned**, and record what your VM actually supports.

Verdict line per class: recommend **AppLocker + deny rules** where it suffices and is cheap to run;
recommend **WDAC (signed, audit→enforce)** where you need DLL control, path-independence, or
admin-resistance.

---

## Self-check quiz

1. What are AppLocker's five rule collections, and which one is disabled by default?
2. A collection contains rules but none match a given file. Allowed or blocked? What if the collection
   has *no* rules and is "Not configured"?
3. Rank the three rule conditions (path, publisher, hash) by robustness and say why.
4. You see an **8002** for `mshta.exe`. Is that good or bad, and what did AppLocker *not* see?
5. Why does an unsigned EXE in `C:\Windows\Temp` run under the default rules, while the same EXE on the
   Desktop (as a standard user) is audited/blocked?
6. How do you demonstrate that DLLs are unrestricted by default, using only the audit log?
7. Name two code-execution interpreters the Script collection does **not** cover, and say why.
8. Give the AppLocker event IDs for allowed / audited / blocked in both the *EXE and DLL* log and the
   *MSI and Script* log.
9. Which two bypass classes does WDAC close structurally, and which one does it still need block rules
   for?
10. Why is a **signed** WDAC policy stronger operationally than any AppLocker policy?

### Answers

1. **Executable, Windows Installer, Script, Packaged app, DLL.** The **DLL** collection is off by default
   (performance cost of checking every DLL load).
2. Rules present but none match → **blocked** (a configured collection is default-deny). No rules +
   "Not configured" → **nothing is restricted** for that collection (wide open).
3. **Publisher > path > hash** for robustness-with-maintainability: publisher trusts the signer and
   survives file moves and version updates; path trusts a location (and locations can be user-writable);
   hash is the most *precise* but breaks on every patch, so it is brittle to maintain.
4. **Bad (a gap).** 8002 = *allowed*. `mshta.exe` is a trusted LOLBin; AppLocker saw the signed binary
   launch but **not** the HTA/script content it then executed — the Executable collection does not
   evaluate an interpreter's input.
5. The default Exe rule allows **`%WINDIR%\*`** by **path**, and `C:\Windows\Temp` is inside that tree
   (and user-writable), so the exe is allowed regardless of signature. On the Desktop it is not under any
   allowed path, so a standard user's launch is **audited/blocked** — the outcome is decided by location,
   which is the weakness of path rules.
6. Remove the DLL collection (or use a real default policy), run a process, and show the *EXE and DLL*
   log contains **no DLL (8002/8003) events**; then enable the DLL collection, restart `AppIDSvc`, and
   show DLL events now appear. The contrast proves DLL loads were unevaluated.
7. **`mshta.exe`** running an `.hta`, and **`regsvr32.exe`** running a remote `.sct` scriptlet via
   `scrobj.dll` (also MSBuild inline tasks, InstallUtil). The Script collection is scoped by script file
   extension (`.ps1/.bat/.cmd/.vbs/.js`); these execute code through other interfaces outside that scope.
8. *EXE and DLL*: **8002 / 8003 / 8004**. *MSI and Script*: **8005 / 8006 / 8007**. (Packaged app:
   8020/8021/8022 execution, 8023/8024/8025 deployment.)
9. WDAC closes **writable allowed paths** (it is signer-centric, no allowed path to drop into) and the
   **DLL-rule gap** (DLLs enforced by default). It still needs the **recommended block rules** for
   **trusted LOLBins**, which remain validly signed.
10. A signed WDAC policy is enforced in the **kernel** and cannot be removed/disabled by a local
    administrator without the signer and a reboot, whereas AppLocker is a user-mode service (`AppIDSvc`)
    an admin can simply stop.
