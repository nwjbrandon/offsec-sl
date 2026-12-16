# Answers: Advanced Antivirus Evasion

Course: PEN-300, Module 06. Worked solutions for the detection-first lab. Exact event names,
signature names and tool output change with Defender definitions and tool versions — the *shape* of
each result is what matters. Everything below is benign: nothing here evades, injects, patches or runs
shellcode. Where a detection cannot be fully reproduced on a bare-Defender VM, it is marked
**[reasoned, not reproduced]** — being honest about that is part of the deliverable.

Scripts referenced live in `../lab/scripts` and `../lab/src`.

---

## Exercise 1 — Prove the telemetry is live

Run elevated, then open a fresh shell:

```powershell
.\scripts\Enable-DetectionLogging.ps1          # elevated; enables 4104 + Defender monitoring
sysmon -accepteula -i .\configs\sysmon-amsi-mem.xml
.\scripts\Get-SecurityTelemetryStatus.ps1
```

`Get-SecurityTelemetryStatus.ps1` should show `RealTimeProtection=True`, `BehaviorMonitor=True`, an
AMSI provider CLSID present, `ScriptBlockLoggingEnabled=1`, and the Sysmon service `Running`.

Produce one event per source and find it:

```powershell
# 4104: any script block in a FRESH shell is logged. Run something trivial:
Get-Date | Out-Null
Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104 } -MaxEvents 1 |
    Format-List TimeCreated, Id, Message
# Sysmon Event 1:
Start-Process notepad.exe
Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-Sysmon/Operational'; Id=1 } -MaxEvents 1 |
    Select-Object -Expand Message
```

**Expected / why.** 4104 fires on *every* script block the engine compiles, in new sessions only —
that is why the script warns you to open a fresh shell (dead end: people enable logging and keep
testing in the already-open shell, see nothing, and conclude it is broken). Sysmon Event 1 records the
`notepad` launch with `ParentImage` = your `powershell.exe`.

**Deliverable.** A 4-row table (AMSI, 4104, Sysmon, Defender) each with enabled=yes, one event ID you
produced, and the version string from the status script.

**Dead ends.** If `ScriptBlockLoggingEnabled` reads `NOT SET`, you ran `Enable-DetectionLogging.ps1`
non-elevated or in a policy-locked image — re-run elevated. If Sysmon shows no events, the driver did
not install (check `Get-Service SysmonDrv`); re-install with `-accepteula`.

---

## Exercise 2 — Baseline AMSI presence

```powershell
csc /out:AmsiProbe.exe .\src\AmsiProbe.cs    # .NET Framework 4.8 csc; or use dotnet/csc from SDK 8
.\AmsiProbe.exe
```

Expected:

```
AMSI present; benign string verdict = AMSI_RESULT_CLEAN (0).
Interpretation: a CLEAN verdict here means AMSI is live and can be trusted as a baseline.
```

Confirm `amsi.dll` loads into a host (Event 7 is scoped to `amsi.dll`/`ntdll.dll` in the provided
config):

```powershell
Start-Process powershell          # a fresh AMSI host
Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-Sysmon/Operational'; Id=7 } -MaxEvents 5 |
    Where-Object { $_.Message -match 'amsi\.dll' } | Select-Object -First 1 -Expand Message
```

**Why it matters.** `AmsiProbe` only *calls* `AmsiInitialize`/`AmsiScanString` on `"hello, defender"`.
A CLEAN verdict proves the interface and the Defender provider respond — that is your known-good
baseline. You cannot claim "AMSI was tampered with" in later exercises without this baseline, because
"AMSI returns clean" is *also* what a healthy AMSI does for benign input. The distinguishing artefact
of tampering is a *modified `amsi.dll`*, not a clean verdict (Exercise 5).

**Dead end.** If `csc` is not found, use `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe` or
the SDK's `csc`. If `AmsiInitialize` fails, Defender/AMSI may be disabled — go back to Exercise 1.

---

## Exercise 3 — AMSI-tamper detection via Event 4104

Run in a fresh shell. This references the tamper token strings **as data only** — no bypass:

```powershell
$a = 'System.Management.Automation.AmsiUtils'
$b = 'amsiInitFailed'
"Referencing (benign, as strings): $a / $b"
```

Then find the log:

```powershell
.\scripts\Watch-DetectionEvents.ps1 -Minutes 5
# or directly:
Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104 } -MaxEvents 5 |
    Where-Object { $_.Message -match 'AmsiUtils|amsiInitFailed' } | Format-List TimeCreated, Message
```

**Expected / why.** An Event 4104 whose captured script-block text contains
`System.Management.Automation.AmsiUtils` and `amsiInitFailed`. The point from `content.md`: 4104 is
emitted by the PowerShell **engine**, not by the AMSI provider, so it records the (deobfuscated)
content *even if AMSI had been neutralised*. That is why it is the number-one detection for
script-based AMSI/ETW bypass attempts — the attacker would have to be hiding from a log that does not
route through the interface they tampered with.

Defender itself now signatures many real AMSI-bypass one-liners, so with a *real* bypass string you
would often also see AMSI **Event 1116** and a block. Note which fired. Here, because we only used the
strings as data, you may see 4104 alone (and possibly a Defender string match). **Both outcomes are
successful detections** — record which.

**Dead end.** No 4104 → you are in the original shell from before logging was enabled. Open a new one.

---

## Exercise 4 — Detect unbacked / RWX memory

```powershell
csc /out:RwxDemonstrator.exe .\src\RwxDemonstrator.cs
.\RwxDemonstrator.exe        # prints its PID and the RWX address, then waits
```

In a second (elevated) shell, scan that PID three ways:

```powershell
.\scripts\Find-UnbackedMemory.ps1 -ProcessId <pid>
pe-sieve64.exe /pid <pid>
Moneta64.exe --scan --pid <pid>
```

**Expected.**
- `Find-UnbackedMemory.ps1` lists at least one region flagged `RWX (private executable+writable)` —
  the demonstrator's 4 KB region.
- **PE-sieve** reports an implant/suspicious region (e.g. a non-image executable area); its summary
  shows a non-zero suspicious count.
- **Moneta** flags the region under an IOC such as *unbacked (private) executable memory* / *abnormal
  private executable*.

Now contrast:

```powershell
.\scripts\Find-UnbackedMemory.ps1 -ProcessId (Get-Process notepad).Id      # expect: none
.\scripts\Find-UnbackedMemory.ps1 -ProcessId (Get-Process powershell).Id   # expect: private-RX hits (JIT)
```

**Why the difference — the required paragraph.** `notepad` executes only from image-backed
(`MEM_IMAGE`) pages, so a clean scan. A .NET/PowerShell process JIT-compiles IL to native code into
*private* executable memory, so it legitimately shows private-RX regions. The malicious signal is not
"private executable memory exists" but "private executable memory that is **not** attributable to a
known JIT/runtime, especially RWX, and especially with a thread starting in it." You baseline out the
CLR/JIT regions (known module, known allocation pattern) so a loader's region stands out. The inert
demonstrator is distinguishable because it is **RWX** (JITs generally use RX, flipping RW→RX) and has
no legitimate runtime owning it.

**Dead ends.** `OpenProcess failed` → run the scanner elevated, or the demonstrator already exited
(it waits for Enter — leave it running). If PE-sieve/Moneta report nothing, confirm you targeted the
demonstrator's PID, not the scanner's.

---

## Exercise 5 — Detect a modified system module

You do **not** patch anything. You learn to read the integrity verdict:

```powershell
pe-sieve64.exe /pid (Get-Process explorer).Id        # and a few others
Moneta64.exe --scan --pid (Get-Process explorer).Id
```

**What to look for.** PE-sieve compares each loaded module's in-memory `.text` against the on-disk
image and reports *hooked*/*patched*/*modified* modules; its per-module output and the
`Hooked`/`Replaced` counters are the fields that signal `ntdll`/`amsi` `.text` differs from disk.
Moneta reports IOCs like *modified PE header* and *modified code (image region whose contents differ
from disk)*. On a clean Defender-only VM most processes come back clean for `ntdll`/`amsi` — that is
your baseline, and it is exactly the state AMSI/ETW tampering and unhooking would *break*.

**Baseline note (required).** Record which, if any, processes on your VM legitimately show modified
`ntdll` (some EDR/instrumentation/compat shims do). On a bare-Defender VM this is usually none, which
makes the detection high-fidelity: *any* non-baselined process with in-memory `ntdll`/`amsi` `.text`
!= disk is suspicious.

**[reasoned, not reproduced]** You are not running an EDR that *hooks* `ntdll`, so you will not see a
real hook to compare against, and you will not reproduce "the EDR noticed its own hooks were removed"
(unhooking detection). You reproduce the *measurement method* (compare in-memory to disk) and reason
about how an EDR adds its hook baseline on top.

---

## Exercise 6 — Process-tree and injection telemetry

```powershell
Start-Process calc.exe
Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-Sysmon/Operational'; Id=1 } -MaxEvents 5 |
    Where-Object { $_.Message -match 'Calculator|calc' } | Select-Object -First 1 -Expand Message
```

**Expected.** An Event 1 with `ParentImage` pointing at `powershell.exe` (or `explorer.exe` on
Win11's `calc` relaunch chain — note the `CalculatorApp`/`win+` relaunch quirk as a dead end; the
real parent may be a packaged-app host, which is itself a useful lesson in parent spoofing baselines),
`CommandLine`, and `Hashes`.

**Written rules (success condition — do not execute).**

| Sysmon ID | Trigger (rule logic) | Known false positive |
|-----------|----------------------|----------------------|
| 8 CreateRemoteThread | `SourceImage` != `TargetImage` and `TargetImage` is a common host (`explorer.exe`, `svchost.exe`, browsers); alert on remote thread into a process the source has no reason to touch | Legitimate injectors: some AV/EDR, accessibility tools, debuggers, `csrss` |
| 10 ProcessAccess | `TargetImage` ends with `\lsass.exe` and `GrantedAccess` includes `0x1010`/`0x1410`/`0x1438` (read-memory rights) from a non-system `SourceImage` | Defender, backup/EDR agents, some performance tooling |
| 25 ProcessTampering | any ProcessTampering event (hollowing/herpaderping) — high fidelity | Rare; some packers/installers that self-modify at launch |

**Why.** These events capture the *shape* of injection/credential-access/hollowing regardless of how
well the bytes are hidden — the behavioural layer `content.md` calls evasion-resistant. The LSASS
`GrantedAccess` mask is the key discriminator for Event 10 (reading LSASS memory needs specific
rights; a benign handle for metadata does not).

---

## Exercise 7 — Technique → detection matrix (capstone)

A complete answer (yours will cite your own versions and baseline):

| Technique | Artefact | Data source (this VM) | Detection rule | Reproduced? | Known FP |
|-----------|----------|------------------------|----------------|-------------|----------|
| AMSI tampering | `amsi.dll` `.text` modified; tamper tokens in script | PE-sieve/Moneta; PowerShell 4104 | in-memory `amsi.dll` != disk in non-Defender proc; 4104 contains `AmsiUtils`/`amsiInitFailed` | **Yes** (4104 in Ex.3; method in Ex.5) | security/instrumentation touching AMSI |
| ETW blinding | `ntdll!EtwEventWrite` patched; missing CLR/PS events | Memory scan; absence analytic | in-memory `ntdll` != disk; live .NET/PS proc emitting zero CLR ETW after load | **[reasoned]** (no EDR consuming ETW-Ti) | .NET profilers, EDR self-instrumentation |
| Unhooking | `ntdll` `.text` rewritten; 2nd `ntdll` mapped; protect-change on `ntdll` | EDR hook-integrity; memory scan; ETW-Ti | EDR trampolines vanish; second `ntdll` image; RW on signed DLL `.text` | **[reasoned]** (bare Defender does not hook) + method in Ex.5 | compat shims |
| Direct/indirect syscalls | `syscall` RIP not in `ntdll`; stack unwinds to private mem | ETW-Ti + EDR call stack | thread-create/alloc whose origin module != `ntdll`; frames in private memory | **[reasoned]** (needs kernel/EDR call-stack capture) | CLR/JS JIT runs from private RX |
| In-memory execution | private/unbacked exec memory; RWX; thread start in non-image | PE-sieve/Moneta; `Find-UnbackedMemory`; Sysmon 8/25 | flag any private executable region & any RWX; Sysmon 8/25 | **Yes** (Ex.4, Ex.6) | JIT, some installers/packers |

**Hardening ranking (what each actually stops).**

1. **Kernel-backed telemetry (ETW-Ti, Sysmon driver)** — survives user-mode AMSI/ETW/hook tampering;
   sees remote threads, LSASS access, process tampering. *Primary source.*
2. **Memory scanning (Defender + Moneta/PE-sieve hunts)** — catches the universal unbacked-exec /
   modified-module artefact that all the techniques funnel to. *Stops the thing they can't hide.*
3. **Script Block Logging (4104)** — records deobfuscated script even through AMSI tampering. *Best
   script-tamper detection.*
4. **Tamper Protection + Antimalware PPL** — stops a same-privilege process disabling or patching the
   scanner. *Protects the sensor itself.*
5. **HVCI / Intel CET shadow stacks** — raise the cost of the kernel-integrity and ROP/stack-pivot
   primitives the real execution step needs. *Hardens the execution primitive (record what your VM
   exposes — nested VMs often do not expose CET).*
6. **Application control (WDAC/AppLocker — Module 07)** — most decisive: if the unsigned loader never
   runs and PowerShell is in Constrained Language Mode, most techniques never get a process. *Attacks
   the "already have execution" assumption.*

---

## Self-check quiz

1. Why is AMSI tampering possible at all, and what single property of its design makes it so?
2. A junior analyst says "AMSI returned CLEAN, so the script was safe." Give the two different reasons
   AMSI can return CLEAN and explain how you distinguish them.
3. Which log records a malicious script's content even if `amsi.dll` was patched to always return
   clean, and why does patching AMSI not blind it?
4. What is the one memory artefact common to reflective loading, direct-syscall loaders, and
   unhooking — the artefact that survives all three — and which two protections should your memory
   rule flag?
5. Why do direct/indirect syscalls argue *for* kernel-backed telemetry rather than against detection
   in general? What residual artefact remains even for indirect syscalls?
6. A .NET process shows private executable memory in your scan. Malicious or not? What do you check to
   decide?
7. For Sysmon Event 10, why is the `GrantedAccess` value, not merely the existence of a handle to
   `lsass.exe`, the discriminator?
8. Name two detections in your capstone matrix that you could *reproduce* on a bare-Defender VM and
   two that you could only *reason* about, and say what you would need to reproduce the latter.

### Answers

1. Because `amsi.dll` is loaded into the **host (attacker-controllable) process**; code already
   executing there shares the address space with the very DLL meant to scan it, so it can modify it.
   The weak trust boundary (scanner in the untrusted process) is the root property.
2. (a) The content was genuinely benign; (b) AMSI was tampered with / the flagged token was never
   present as a contiguous buffer (content evasion). You distinguish them by looking *outside* AMSI:
   Event 4104's deobfuscated content, and a memory scan of `amsi.dll` integrity. CLEAN alone proves
   nothing.
3. **PowerShell Script Block Logging, Event 4104.** It is emitted by the PowerShell engine when it
   compiles the (deobfuscated) script block, not by the AMSI provider, so neutralising `amsi.dll`
   does not stop it — the content never routes through the tampered interface to be logged.
4. **Executable memory with no file backing** (private/unbacked executable pages). The rule should
   flag any `MEM_PRIVATE` region with a `PAGE_EXECUTE_*` protection **and** any
   `PAGE_EXECUTE_READWRITE` (RWX) region.
5. They only defeat **user-mode** hooks in `ntdll`; kernel telemetry (ETW-Ti) and call-stack capture
   still see the operation and that its origin is not `ntdll`. Residual artefact for indirect
   syscalls: the payload still lives in **unbacked executable memory** and the call stack unwinds
   abnormally.
6. Not necessarily malicious — the CLR JITs IL into private RX memory. Check: is the region owned by a
   known runtime/JIT (baseline), is it RX (JIT) vs RWX (loader tell), and does a thread start in it or
   does its stack unwind cleanly into image memory?
7. A handle merely for process metadata needs few rights; **reading LSASS memory** (credential dump)
   requires specific rights such as `PROCESS_VM_READ` — so `GrantedAccess` masks like
   `0x1010`/`0x1410`/`0x1438` are what separate a dump attempt from benign access.
8. Reproducible: AMSI-tamper via 4104 (Ex.3) and in-memory/unbacked-memory detection (Ex.4/6).
   Reasoned-only: ETW-blinding detection and direct-syscall call-stack detection — to reproduce them
   you need an EDR (or your own tooling) that consumes **ETW-Ti** and captures call stacks at the
   syscall/thread-create boundary, which a bare-Defender VM does not expose.
