# Lab: Client-Side Code Execution with Office

Course: PEN-300 (OSEP) · Module 02 · build-then-detect, fully local

You will construct a benign macro-enabled document on **your own Windows VM**, watch it execute,
then take off the attacker hat and **triage and detect** macro documents offline. The offensive half
is deliberately harmless (a message box, `calc.exe`, a loopback fetch); the graded half is the
**detection** work, which runs entirely on Linux/macOS with Python and needs no Office licence.

> **Ethics / scope.** Everything here stays on machines you own and on `127.0.0.1`. Do not send any
> document to another person, and do not point the staging server at anything but your own loopback.
> The macros you build are teaching artefacts, not payloads.

## Goal

Understand how a macro-enabled Office document is built and fired, and produce two working detections
for the technique: a **YARA** rule over the file container and a **Sigma-style** rule for the
`Office-app → child-process` relationship. Pass the offline grader 4/4.

## Requirements

- A host with **Python 3.10+** (3.12 recommended) and `git`/`unzip`. The graded exercises need only this.
- **`oletools`** for real triage: `pipx install oletools==0.60.2` (or `pip install oletools==0.60.2`).
  Optional but recommended: `apt install yara` to test your YARA rule against the samples.
- **For the construction exercises (Exercise 1 only)**, one of:
  - A **Windows 10/11 evaluation VM** (Microsoft's free dev/eval images) with **Office** — a Microsoft
    365 trial or an Office 2019/2021 eval — for true VBA fidelity; **or**
  - **LibreOffice 7.6+ / 24.x** on any OS, using `Option VBASupport 1`. LibreOffice is a faithful
    substitute for *structure and detection*, but Win32 `Declare`, `WScript.Shell` and p-code behaviour
    differ from Office, so treat Office as the reference where fidelity matters. This gap is called out
    where it bites.

  If you have no Office/LibreOffice at all, you can still do Exercises 2-6 in full: they operate on the
  provided `samples/` and on any `.docm` you can obtain or build later.

## Files in this lab

| File | What it is |
|------|------------|
| `detect.py` | Offline triage tool + grader (stdlib only). `scan <file.vba>` and `grade`. |
| `samples/01_hello.vba` | Benign on-open macro (message box only). |
| `samples/02_calc.vba` | On-open macro that spawns a child process (`calc.exe`). |
| `samples/03_obfuscated.vba` | On-open macro that hides a marker string with `Chr()`/`StrReverse`. |
| `samples/04_stomped.vba` | Blanked source for a *simulated* stomped macro. |
| `samples/04_stomped.pcode.txt` | The "p-code" that actually runs behind sample 04's blank source. |
| `submission.template.json` | Copy to `submission.json`, fill in, then `python3 detect.py grade`. |

> The `.vba` files are **source text** to triage, exactly what `olevba` would extract from a document.
> Sample 04 *simulates* VBA stomping with a sidecar p-code file because a real OLE2 p-code blob cannot
> be shipped as readable text — see the comment at the top of `04_stomped.vba`.

## Setup

```bash
# from the lab directory
python3 detect.py scan samples/01_hello.vba    # smoke-test the tool
cp submission.template.json submission.json     # your answer sheet
mkdir -p solution                               # where your detections go
# optional, for real triage:
pipx install oletools==0.60.2
```

VM macro settings for Exercise 1: **File → Options → Trust Center → Macro Settings → "Disable all with
notification"** so you get the real **Enable Content** banner. Never leave "Enable all macros" set.

## Network diagram

```
  Your single lab VM (or host) — nothing external, ever
  +-------------------------------------------------------------+
  |  Office / LibreOffice  --(Exercise 1: opens your .docm)-->   |
  |        | macro runs as you, inside the Office process        |
  |        v                                                     |
  |   calc.exe (benign child)      127.0.0.1:8000 (Exercise 1    |
  |                                 optional loopback fetch)     |
  |                                                              |
  |  Kali/Linux tools: oletools, yara, detect.py  <-- triage     |
  +-------------------------------------------------------------+
```

## Exercises

Ordered easy to hard; the last combines the module's skills. Graded checks map to `detect.py grade`.

### Exercise 1 — Build and fire a macro (construction; ungraded, needs Office/LibreOffice)

Create a new document, open the VBA editor (**Alt+F11**), and add a `Document_Open` (Word) or
`Workbook_Open` (Excel) handler that shows a message box with `Environ("USERNAME")` — the benign
primitive from `content.md`. Save as **Macro-Enabled (`.docm`/`.xlsm`)**, close, reopen, click
**Enable Content**, and confirm it fires. Then, *optionally*, extend it to launch `calc.exe` and observe
the process tree (Task Manager / Process Hacker) showing `WINWORD.EXE` as the parent.

**Success:** the box appears on open; you can describe, in one sentence each, what `Document_Open` does
and why `calc.exe` appears as a child of the Office process. (If you have no Office/LibreOffice, read
`samples/02_calc.vba` instead and answer the same two questions.)

### Exercise 2 — Triage and classify the samples (graded)

For each file in `samples/`, run `python3 detect.py scan samples/<file>` and reason about it with the
mraptor-style rule from `content.md`: an on-open macro is **malicious** if it also executes, writes, or
hides its strings. Record `benign`/`malicious` for all four in `submission.json → classification`.

**Success:** `python3 detect.py grade` reports `[1/4] Classification (4 samples) ...... PASS`, and you
can say *why* sample 01 is benign but sample 03 is not, even though neither spawns a process.

### Exercise 3 — Defeat the obfuscation (graded)

Sample 03 builds a hidden marker at runtime from `Chr()` codes and `StrReverse`, so the literal never
appears in the source. Recover the plaintext — by hand, with `olevba` (which deobfuscates it), or with
`detect.py scan`, then confirm your reasoning. Put the exact decoded string in
`submission.json → decoded_marker`.

**Success:** `[2/4] Decoded marker (Exercise 3) ...... PASS`, and you can explain why obfuscation moves
indicators rather than removing them.

### Exercise 4 — Catch the stomped macro (graded)

One sample's `.vba` source looks clean yet it is the most dangerous of the four. Use `detect.py scan` on
each (watch for the `SOURCE/P-CODE MISMATCH` warning) and, if you have `oletools`, read about
`olevba --decode` / `pcode2code`. Identify the stomped sample in `submission.json → stomped_sample`.

**Success:** `[3/4] Stomped sample id (Exercise 4) ...... PASS`, and you can state why "no indicators in
the source" is not a clean verdict.

### Exercise 5 — Write the detections (graded)

Under `solution/`, write two detections and point `submission.json → detection` at them:

1. `solution/office_macro.yar` — a **YARA** rule that matches the malicious samples' container atoms. It
   must contain a `rule`, string definitions (`$...`), at least one autoexec atom (`Document_Open`,
   `AutoOpen`, `Auto_Open`, or `Workbook_Open`), and a `condition`. If you installed `yara`, test it:
   `yara solution/office_macro.yar samples/` — it should hit 02/03/04 and ideally spare 01.
2. `solution/winword_child.yml` — a **Sigma-style** rule describing the behaviour that obfuscation can't
   hide: an Office binary (`WINWORD.EXE`/`EXCEL.EXE`/`POWERPNT.EXE`) as `ParentImage` spawning a
   suspicious child (`cmd`, `powershell`, `wscript`, `cscript`, `mshta`, `rundll32`).

**Success:** `[4/4] Detection artifacts (Exercise 4b) ...... PASS`.

### Exercise 6 — Model a staged loader and detect it (capstone; partly needs Office/LibreOffice)

Start a loopback-only server on your VM: `python3 -m http.server 8000 --bind 127.0.0.1`, serving a file
containing only the text `osep-lab-marker`. In VBA, write a macro that fetches `http://127.0.0.1:8000/`
and shows the retrieved text — the *shape* of a staged downloader, with a harmless body. Observe the
request in the server log and the `WINWORD.EXE` network/child telemetry. Then write one paragraph mapping
each step (document open → macro → fetch → run) to the matching **MITRE ATT&CK** technique and to the
control from `content.md` that would stop it (MOTW, ASR child-process block, AMSI, egress filtering).

**Success:** the loopback fetch works and is visible in the server log; your paragraph names the correct
ATT&CK IDs (T1204.002, T1059.005, T1059.001) and at least three mitigations. (No Office? Describe the
same chain from `samples/02_calc.vba` and the server log of a `curl http://127.0.0.1:8000/` instead.)

## Full pass

```
[1/4] Classification (4 samples) ............ PASS
[2/4] Decoded marker (Exercise 3) ........... PASS
[3/4] Stomped sample id (Exercise 4) ........ PASS
[4/4] Detection artifacts (Exercise 4b) ..... PASS
Score: 4/4
```

## Teardown / reset

- Stop the loopback server with **Ctrl+C**; it binds `127.0.0.1` only and leaves nothing behind.
- Delete your test documents and `rm -rf solution submission.json` to reset.
- Reset VM macro settings to "Disable all with notification" (or your baseline) and discard the VM
  snapshot if you took one. No system-wide changes are made by this lab.
