# Answers: Client-Side Code Execution with Office

Course: PEN-300 (OSEP) · Module 02

Worked solutions for every exercise, the reasoning at each decision point, and the dead ends worth
knowing. Model detection files are given in full so you can compare them with your own. A self-check
quiz with answers is at the end.

> Keep the scope in mind: all construction is benign and local, and the graded work is the detection.
> If you got the grader to 4/4 a different but valid way (e.g. a tighter YARA rule), that is fine.

---

## Exercise 1 — Build and fire a macro

The whole primitive is a named handler that Office calls on open:

```vba
Private Sub Document_Open()                 ' Word; ThisDocument module
    MsgBox "Macro executed as: " & Environ("USERNAME"), vbInformation, "lab"
End Sub
```

- **What `Document_Open` does:** Word looks for this sub in the `ThisDocument` class module (and
  `AutoOpen`/`Auto_Open` in standard modules) when the document finishes opening, and calls it with no
  user action beyond enabling content. It is the documented application event, not a bug.
- **Why `calc.exe` is a child of `WINWORD.EXE`:** VBA runs *inside* the Word process, so any process it
  starts (via `Shell`, `WScript.Shell.Run`, or a Win32 `CreateProcess`) is created with Word as the
  parent. That parent/child edge is what EDR keys on — see Exercise 5.

Dead end: saving as `.docx` silently drops the macro. You must save as **Word Macro-Enabled Document
(`.docm`)**. Another: if you *downloaded* the file instead of creating it locally, current Office may show
a red "blocked" banner (Mark of the Web) and never offer Enable Content — create it in the VM.

LibreOffice note: with `Option VBASupport 1` the message-box macro runs, but `WScript.Shell` and Win32
`Declare` do not behave like real Office. Use LibreOffice to learn structure; use an Office eval VM for
VBA fidelity.

## Exercise 2 — Triage and classify the samples

Run `python3 detect.py scan samples/<file>` for each, then apply the rule *on-open AND
(execute OR write OR string-obfuscation) ⇒ malicious*.

| Sample | autoexec | execute | write | obfuscation | Verdict | Why |
|--------|:--------:|:-------:|:-----:|:-----------:|---------|-----|
| `01_hello.vba` | yes | no | no | no | **benign** | Runs on open but only shows a box — no OS/network reach, nothing hidden. |
| `02_calc.vba` | yes | **yes** | no | no | **malicious** | On-open + `WScript.Shell.Run` = the classic loader structure, benign payload or not. |
| `03_obfuscated.vba` | yes | no | no | **yes** | **malicious** | On-open + `Chr()`/`StrReverse` hiding a string: benign code does not obfuscate itself. |
| `04_stomped.vba` | yes | (in p-code) | no | no | **malicious** | Source is blank but the p-code executes — see Exercise 4. |

`submission.json → classification`: `01 benign, 02 malicious, 03 malicious, 04 malicious`.

The teaching point behind 01 vs 03: **neither spawns a process**, yet 03 is malicious. "Runs on open"
alone is not enough to flag (plenty of legitimate templates auto-run), but *concealment* in an auto-run
macro has no benign explanation. That is why `mraptor` and `detect.py` weight obfuscation.

## Exercise 3 — Defeat the obfuscation

`detect.py scan samples/03_obfuscated.vba` prints `decoded "osep-m02-staged-marker"`. By hand:

1. The macro emits each character with `Chr(code)`, concatenated with `&` across continuation lines.
   Converting the codes gives `rekram-degats-20m-peso`.
2. `StrReverse` then reverses that to **`osep-m02-staged-marker`** — the value shown in the message box.

With real tooling, `olevba samples/03_obfuscated.vba` lists the `VBA.Chr` / string-building keywords and,
on a real document, its deobfuscator prints the reconstructed string under "Decoded Strings".

`submission.json → decoded_marker`: `osep-m02-staged-marker`.

Reasoning: obfuscation changed *where* the indicator lives (scattered `Chr()` codes instead of a literal)
but not *whether* it exists — the string is fully recoverable. In real malware this hidden value would be
a URL, a command line, or a key; the triage method is identical.

## Exercise 4 — Catch the stomped macro

`detect.py scan samples/04_stomped.vba` prints:

```
  p-code       sidecar present: 04_stomped.pcode.txt
  !! SOURCE/P-CODE MISMATCH: source looks clean, p-code is hostile (stomping)
  VERDICT      MALICIOUS
```

The `.vba` source is a blank `Document_Open` — a naive analyst reading only the source calls it clean.
The accompanying p-code (`04_stomped.pcode.txt`) is a `Document_Open` that runs `WScript.Shell.Run
"calc.exe"`. In a real document these are two representations of the same module stored in different
OLE2 streams; **stomping** blanks/garbles the source cache while Office executes the p-code. The defence
is to read the p-code directly — `pcode2code file.docm`, or `olevba --decode file.docm` on current
versions — and to treat any source/p-code mismatch as an indicator in its own right.

`submission.json → stomped_sample`: `04_stomped.vba`.

Dead end worth knowing: older `olevba` (and plain `strings`) that read only the compressed source stream
report a stomped document as clean. "No strings found" is not "safe"; pivot to the p-code.

## Exercise 5 — Write the detections

### `solution/office_macro.yar` (model answer)

```yara
rule Office_VBA_AutoExec_Suspicious
{
    meta:
        description = "OOXML/OLE Office file with a VBA autoexec plus exec/obfuscation indicators"
        author      = "osep-lab"
        reference    = "MITRE T1059.005 / T1204.002"
    strings:
        $auto1 = "Document_Open" nocase
        $auto2 = "AutoOpen"      nocase
        $auto3 = "Auto_Open"     nocase
        $auto4 = "Workbook_Open" nocase
        $exec1 = "WScript.Shell" nocase
        $exec2 = "Shell"         nocase
        $exec3 = "CreateObject"  nocase
        $obf1  = "Chr("          nocase
        $obf2  = "StrReverse"    nocase
    condition:
        any of ($auto*) and (any of ($exec*) or any of ($obf*))
}
```

Run `yara solution/office_macro.yar samples/`: it fires on 02, 03 and 04's p-code text and leaves the
benign 01 alone (01 has an autoexec but no exec/obf atom). Note this is a *source/string* rule; a
production rule would also inspect the OLE2 structure and the OOXML relationships, but matching autoexec +
exec/obfuscation atoms is the high-value core.

### `solution/winword_child.yml` (model answer)

```yaml
title: Office application spawning a script or shell child process
id: 0e5c2f00-office-child-process
status: experimental
description: Detects Word/Excel/PowerPoint spawning a shell or script interpreter,
             the behaviour common to VBA macro loaders regardless of obfuscation.
references:
    - https://attack.mitre.org/techniques/T1059/005/
logsource:
    product: windows
    category: process_creation      # Sysmon Event ID 1
detection:
    selection:
        ParentImage|endswith:
            - '\WINWORD.EXE'
            - '\EXCEL.EXE'
            - '\POWERPNT.EXE'
        Image|endswith:
            - '\cmd.exe'
            - '\powershell.exe'
            - '\pwsh.exe'
            - '\wscript.exe'
            - '\cscript.exe'
            - '\mshta.exe'
            - '\rundll32.exe'
            - '\regsvr32.exe'
    condition: selection
falsepositives:
    - Rare legitimate Office add-ins or admin templates that shell out
level: high
```

Why this is the strong detection: obfuscation and stomping defeat *string* rules, but they cannot change
the **process relationship**. `WINWORD.EXE` as the parent of `powershell.exe` is almost always initial
access. This is the Sysmon/EDR rule the ASR rule "block Office from creating child processes" enforces at
prevention time.

`submission.json → detection` should point at both files; `detect.py grade` checks they exist and contain
the required atoms.

## Exercise 6 — Model a staged loader and detect it

Loopback server on the VM:

```bash
echo osep-lab-marker > marker.txt
python3 -m http.server 8000 --bind 127.0.0.1
```

A benign VBA downloader *shape* fetches `http://127.0.0.1:8000/marker.txt` with an `MSXML2.XMLHTTP` /
`WinHttp` object and shows the body in a message box. You should see the `GET /marker.txt 200` line in the
server log and, in Sysmon, Event ID 3 (network) and/or Event ID 1 (child) with `WINWORD.EXE` as parent.

Model paragraph: *The user opening the document and clicking Enable Content is `T1204.002` (User
Execution: Malicious File); the VBA running is `T1059.005` (Visual Basic); if the fetched second stage
were a PowerShell command it would be `T1059.001`. The controls that break this chain, in order of impact:
**Mark of the Web + the "block macros from the internet" GPO** (the macro never runs on a downloaded
file), the **ASR rule "block all Office applications from creating child processes"** (the fetch/exec
child is killed), **AMSI** (the second stage is scanned after deobfuscation as it executes), and **egress
filtering** (Office cannot reach an external stager — modelled here by binding to `127.0.0.1` only).*

No Office? Describe the same chain using `samples/02_calc.vba` for the macro step and
`curl http://127.0.0.1:8000/marker.txt` to generate the server-log line; the ATT&CK mapping and
mitigations are identical.

## Self-check quiz

1. Where is the VBA stored in a `.docm` file, and what format is that stream?
2. Why does renaming a `.docm` to `.docx` fail to remove the macro?
3. Name two autoexec handlers for Word and one for Excel.
4. A macro-bearing file you downloaded shows a red banner and will not let you enable content. What
   control is responsible, and why is that different from the yellow "Enable Content" bar?
5. Sample 01 runs on open but `detect.py` calls it benign while sample 03 (which also only shows a box)
   is malicious. Why?
6. What is VBA stomping, and which tool/flag defeats it?
7. Which single ASR rule most directly breaks a classic macro loader, and what process relationship does
   it target?
8. Where does AMSI sit in the macro kill chain, and why does runtime obfuscation not reliably beat it?
9. Why is a `WINWORD.EXE → powershell.exe` process-tree rule more robust than a YARA string rule?
10. In the staged model, which part of the attack never touches disk, and why do operators prefer that?

### Answers

1. In `word/vbaProject.bin`, which is itself an **OLE2 compound file** embedded inside the OOXML ZIP.
2. Office decides file type from the **content type / internal structure**, not the extension; the VBA
   project and its relationships are still present, so the macro still loads.
3. Word: `Document_Open` (in `ThisDocument`), `AutoOpen`/`Auto_Open` (standard module), `AutoExec` (in
   `Normal`). Excel: `Workbook_Open` (in `ThisWorkbook`) or `Auto_Open`.
4. The **Mark of the Web** plus the default "block macros from the internet" policy — macros in
   internet-sourced files are *blocked*, not merely gated. The yellow bar appears only for files without
   MOTW (e.g. created locally), where the user can still choose to enable.
5. The verdict is *on-open AND (execute OR write OR obfuscation)*. Sample 01 has none of the second
   group; sample 03 **obfuscates** its strings (`Chr()`/`StrReverse`), and concealment in an auto-run
   macro has no benign explanation.
6. Replacing/blanking the compressed **source** of a module while leaving the compiled **p-code** intact,
   so source-only analysis sees nothing. Defeat it by reading the p-code: `pcode2code`, or
   `olevba --decode`.
7. **"Block all Office applications from creating child processes."** It targets the Office-app → child
   relationship (`WINWORD.EXE`/`EXCEL.EXE`/… spawning `cmd`, `powershell`, `wscript`, etc.).
8. AMSI inspects the macro/script content **at execution time, after in-memory deobfuscation**, so the
   AV sees the real strings even if they were obfuscated or built at runtime; evasion must therefore
   defeat AMSI itself, not just static signatures.
9. Obfuscation and stomping change *strings*, defeating static YARA, but they cannot change the
   **behaviour** — Office spawning a shell/script interpreter — so the process-tree rule survives those
   evasions.
10. The **second-stage payload**, fetched and run **in memory** by the downloader macro. Keeping it off
    disk avoids on-disk AV scanning and leaves fewer forensic artefacts; the small, bland macro body also
    lowers the static-detection surface.
