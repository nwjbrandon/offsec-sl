# Lab: Introduction to Assurance Testing

Course: SEC-100 (Cybersecurity Essentials) · Module 38 · Level 100

## Goal

Assurance is about **evidence** -- doing work that lets you say, with proof, "this
control works / this weakness is real / this system meets the standard." In this
lab you run **four different assurance techniques** against small, provided targets
and produce findings you can defend:

1. **Fuzzing** -- point a tiny mutational fuzzer at a provided parser function,
   discover an input that crashes it, and recover a marker.
2. **Configuration / compliance auditing** -- run a provided CIS-style auditor
   against a provided `sshd_config` and report which controls **pass** and **fail**.
3. **Results triage** -- take a provided **mixed SAST + DAST results file** and
   separate the **true positives** from the **false positives**, then risk-rate the
   real ones.
4. **Technique mapping** -- given several described weaknesses, name the assurance
   technique best suited to catch each one.

Everything runs **entirely offline on your own machine** using only the **Python
standard library**. There is no network target, no Docker, and nothing to install.

> **Scope / safety.** The only "target" here is a handful of files in this
> directory. Nothing in this lab scans, connects to, or touches anything beyond
> these files. The sample `sshd_config` configures nothing on your host -- it is
> just text to audit. Do not point any of these ideas at systems you do not own.

## Requirements

- **Python 3.9+** (`python3 --version`). Standard library only -- no `pip install`,
  no internet.
- A text editor for your `findings.txt`.
- Pinned "real" tools are named for awareness in `content.md` (e.g. `atheris==2.3.0`
  for coverage-guided Python fuzzing, `bandit`, `semgrep`, OpenSCAP). **You do not
  need to install any of them**; the provided stdlib harness and auditor stand in so
  the lab stays 100% offline and reproducible.

You do **not** need the `answers/` directory to solve this. Record what you recover
in a file called `findings.txt` in this directory, then run `python3 -I check.py`
to grade yourself.

## Files in this lab

| File | What it is |
|---|---|
| `parser.py` | The fuzz target: a tiny binary parser with one unhandled bug |
| `fuzz_harness.py` | Stdlib mutational fuzzer that feeds random inputs to `parser.py` |
| `sshd_config.sample` | The configuration you audit in Exercise 2 (inert text) |
| `cis_ssh_checklist.json` | CIS-style hardening checklist (10 controls) |
| `audit.py` | Stdlib config/compliance auditor: reports PASS/FAIL per control |
| `scan_results.json` | Mixed SAST + DAST findings to triage in Exercise 3 |
| `src/` | The toy app source the scanners looked at (reference for triage) |
| `check.py` | Self-checker: reads your `findings.txt` and grades each exercise |

> Reading the provided source and tools is fair game -- auditors read code and
> manuals. The fuzzer's crash marker is only revealed when a **real crash** occurs,
> and `check.py` re-runs the parser on your input to confirm it genuinely crashes,
> so you cannot shortcut it.

## Setup

```bash
cd lab
python3 parser.py                 # optional: see the parser's happy path
```

That is the whole setup. Create an empty `findings.txt` to record your answers:

```bash
: > findings.txt
```

## "Network" diagram

```
   YOUR MACHINE -- everything is local files + Python, no network
   +-----------------------------------------------------------------+
   |  Ex1 FUZZING            fuzz_harness.py  --->  parser.py         |
   |                         (random inputs)        (crashes -> mark) |
   |                                                                  |
   |  Ex2 CONFIG AUDIT       audit.py  +  cis_ssh_checklist.json      |
   |                               |-->  sshd_config.sample (PASS/FAIL)|
   |                                                                  |
   |  Ex3 TRIAGE             scan_results.json  (SAST+DAST)           |
   |                               |-->  src/*.py  (confirm TP vs FP) |
   |                                                                  |
   |  Ex4 MAPPING            described weaknesses --> technique names |
   |                                                                  |
   |  check.py  <----  findings.txt   (grades Ex1..Ex4)              |
   +-----------------------------------------------------------------+
```

## Exercises

Work them in order. Record findings in `findings.txt` using the line formats shown
(the `check.py` docstring lists them all).

### Exercise 1 -- Fuzz the parser to find a crash

`parser.py` exposes `parse_measurements(data: bytes)`, a small binary decoder. It
carefully handles short/truncated input, so the "obvious" crash is already guarded.
There is still **one** input class the author did not anticipate. Rather than hunt
for it by eye, let the fuzzer find it:

```bash
python3 -I fuzz_harness.py                 # default: seed 1337, up to 200k iters
```

The harness starts from a valid seed input and randomly mutates bytes, feeding each
to the parser and watching for an **unhandled exception**. On the first crash it
prints the **crashing input (hex)**, the exception type, and a **marker**.

**Success:** the harness reports a crash; you record both lines it prints:

```
Ex1 crash: <hex>
Ex1 marker: SEC100{...}
```

`check.py` decodes your hex and re-runs the parser to confirm it really crashes.
(Curiosity bonus: open `parser.py` afterwards and work out *why* that input crashes
when truncated input does not. The answer key explains it.)

### Exercise 2 -- Audit a configuration against a benchmark

`audit.py` is a miniature CIS-CAT/OpenSCAP: it checks a config file against a
machine-readable checklist and reports PASS/FAIL per control with a rationale.

```bash
python3 -I audit.py sshd_config.sample cis_ssh_checklist.json
```

Read the output. Each control names the directive it checks, the expected value, a
severity, and *why* it matters. Some controls pass; several fail.

**Success:** record the IDs of the controls that **FAIL**, worst-severity-first if
you like:

```
Ex2 fails: CIS-SSH-0X CIS-SSH-0Y ...
```

`check.py` re-runs the auditor itself and compares your list to the truth, so list
**exactly** the failing controls -- no more, no less. (Think about *why* a control
that is simply **absent** from the config can still pass or fail: the checklist
carries a `default_if_absent` for each one.)

### Exercise 3 -- Triage mixed SAST + DAST results

Open `scan_results.json`. It holds **eight** findings from a (fictional) SAST tool
and DAST tool that examined the toy app in `src/`. Scanners are noisy: some findings
are **true positives** (real, exploitable weaknesses) and some are **false
positives** (the rule matched something harmless). Your job is the daily reality of
assurance work: **confirm each finding against the source**, then **risk-rate** the
real ones.

For each finding, open the referenced file in `src/` and decide:
- Does the dangerous data actually reach the dangerous operation? (a real **sink**)
- Or did the rule fire on a name, a substring, or an unrelated error?

**Success:** record two lines -- the true positives and the false positives:

```
Ex3 TP: F0a F0b ...
Ex3 FP: F0c F0d ...
```

Then, in free text in `findings.txt`, assign each **true positive** a risk rating
(Critical / High / Medium / Low) and one line of justification. `check.py` grades
the TP/FP split; the answer key discusses the ratings.

### Exercise 4 -- Map the technique to the weakness

For each described weakness below, name the **single assurance technique** that is
*best* suited to catch it. Draw from: fuzzing, configuration/compliance auditing
(CIS benchmark), Software Composition Analysis (SCA), manual code review (white-box),
DAST / black-box penetration testing, SOC 2 (Type II) attestation, IAST, and formal
verification.

- **W1:** A binary parser written in C crashes on certain malformed inputs; you have
  the code and want to discover those inputs automatically.
- **W2:** Before go-live you must verify a fleet of Linux servers matches an agreed
  hardening standard.
- **W3:** A logging library with a public CVE is pulled into your build transitively,
  through a dependency of a dependency.
- **W4:** A subtle business-logic authorization flaw that no automated tool
  understands; you have full source access and time to read.
- **W5:** You must know whether a **running** web app is exploitable from the
  outside, with no source and no credentials.
- **W6:** Leadership needs independent assurance, acceptable to customers, that
  security controls **operated effectively over the past year**.
- **W7:** You want to detect vulnerable code paths **while the app runs its
  automated test suite**, correlating runtime behaviour with source.
- **W8:** A tiny but critical routine must be **proven** free of a whole class of
  errors with mathematical certainty.

**Success:** one line per weakness:

```
Ex4 W1: <technique>
Ex4 W2: <technique>
... through W8
```

### Exercise 5 -- Grade yourself and write the assurance story

Run the checker:

```bash
python3 -I check.py
```

**Success:** `5/5 checks passed.` Then add two short lines to `findings.txt`:
(a) for the toy app in Exercise 3, which **single** assurance technique would you add
to the pipeline first, and why; and (b) name one **standard or attestation** (e.g.
OWASP ASVS level, Common Criteria/EAL, SOC 2, FIPS) you would cite as evidence to a
customer, and what it would and would not prove. The answer key discusses both.

## Teardown

```bash
rm -f findings.txt            # optional: clear your notes
rm -f app.db                  # only if you experimented with src/db.py
```

Nothing in this lab writes outside this directory, opens a socket, or persists
state, so removing `findings.txt` returns it to its initial state.
