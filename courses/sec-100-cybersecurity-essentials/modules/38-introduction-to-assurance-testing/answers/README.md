# Answers: Introduction to Assurance Testing

Course: SEC-100 (Cybersecurity Essentials) · Module 38 · Level 100

Worked solutions for every lab exercise, with the reasoning and the dead ends worth
knowing. All output below was produced against the files in `../lab/`. Headline
results:

- **Ex1 fuzz marker:** `SEC100{fuzz_found_the_div_by_zero}` -- the bug is a
  `ZeroDivisionError` when `sample_count` (byte 1) is **0**.
- **Ex2 failing controls:** `CIS-SSH-01, CIS-SSH-02, CIS-SSH-05, CIS-SSH-06,
  CIS-SSH-07` (5 of 10).
- **Ex3 true positives:** `F01, F03, F05, F07`; **false positives:** `F02, F04, F06,
  F08`.
- **Ex4 mapping:** fuzzing / config-audit / SCA / code review / DAST (pentest) /
  SOC 2 / IAST / formal verification.

Work from the lab directory:

```bash
cd ../lab
: > findings.txt       # start an empty findings file
```

---

## Exercise 1 -- Fuzz the parser to find a crash

Run the harness with its defaults (seeded, so your run matches this one):

```console
$ python3 -I fuzz_harness.py
[*] fuzzing parser.parse_measurements -- seed=1337, max_iters=200000

[+] CRASH after 60 iterations
    input (hex): 01000a00d3001e
    input (len): 7 bytes
    exception  : ZeroDivisionError: division by zero
    marker     : SEC100{fuzz_found_the_div_by_zero}

    Record BOTH of these in findings.txt:
      Ex1 crash: 01000a00d3001e
      Ex1 marker: SEC100{fuzz_found_the_div_by_zero}
```

Record:

```
Ex1 crash: 01000a00d3001e
Ex1 marker: SEC100{fuzz_found_the_div_by_zero}
```

**Why that input crashes.** Decode `01 00 0a 00 d3 00 1e`:

- byte 0 = `0x01` -> **version 1** (so the parser does *not* bail out early),
- byte 1 = `0x00` -> **sample_count = 0**,
- the rest are "samples" the loop never reads, because the count is 0.

With `count = 0`, the loop body never runs, `samples` stays empty, `total = 0`, and
the final line executes `total // count` = `0 // 0` -> **ZeroDivisionError**.

**The lesson.** Look at `parser.py`: the author *did* defend against short/truncated
input (`if len(data) < 2: return None`, and the loop's `if off + 2 > len(data): break`).
Those are the crashes a careful developer anticipates. The one they missed is the
**empty-but-valid** case: a well-formed header that declares *zero* samples. No human
writing quick tests would think to send "a valid packet containing nothing," but a
fuzzer flipping byte 1 to `0x00` stumbles onto it in 60 iterations. That is the whole
value of fuzzing -- it explores the inputs your assumptions excluded.

**Reproducibility / dead ends.**
- The PRNG is seeded (`--seed 1337`), so everyone finds the *same* first crash. A
  different seed finds a different (also valid) crashing input -- any input whose byte 0
  is `0x01` and byte 1 is `0x00` crashes, so there are many. `check.py` re-runs the
  parser on whatever hex you record and only cares that it genuinely raises.
- If you pasted a *non*-crashing input (e.g. `01030a00d3001e`, a valid count=3 packet),
  `check.py` runs it, sees it return cleanly, and fails Ex1 -- exactly the point: you
  must find a real crash, not any input.
- A real-world fuzzer (`atheris`, libFuzzer) adds **coverage guidance** and a crash
  **corpus**; this harness is the stripped-down idea so the lab needs no install.

## Exercise 2 -- Audit a configuration against a benchmark

```console
$ python3 -I audit.py sshd_config.sample cis_ssh_checklist.json
Audit of sshd_config.sample against cis_ssh_checklist.json
========================================================================
[FAIL] CIS-SSH-01  (high  ) Disable root login over SSH
        observed: yes   expected (equals): no
        why     : Root login lets an attacker who guesses/steals one password own the host directly and removes per-user accountability.
[FAIL] CIS-SSH-02  (high  ) Disable password authentication (prefer keys)
        observed: yes   expected (equals): no
        why     : Passwords are brute-forceable; public-key auth resists online guessing.
[PASS] CIS-SSH-03  (high  ) Forbid empty passwords
[PASS] CIS-SSH-04  (medium) Disable host-based authentication
[FAIL] CIS-SSH-05  (medium) Limit authentication attempts
        observed: 6   expected (max): 4
[FAIL] CIS-SSH-06  (low   ) Disable X11 forwarding
        observed: yes   expected (equals): no
[FAIL] CIS-SSH-07  (low   ) Shorten the login grace period
        observed: 120   expected (max): 60
[PASS] CIS-SSH-08  (low   ) Enable an idle session timeout
[PASS] CIS-SSH-09  (medium) Ignore legacy .rhosts trust files
[PASS] CIS-SSH-10  (low   ) Log at INFO or more verbose
========================================================================
10 controls checked -- 5 PASS, 5 FAIL
Failing controls (worst severity first): CIS-SSH-01, CIS-SSH-02, CIS-SSH-05, CIS-SSH-06, CIS-SSH-07
```

Record:

```
Ex2 fails: CIS-SSH-01 CIS-SSH-02 CIS-SSH-05 CIS-SSH-06 CIS-SSH-07
```

**Reading each result (the point of a benchmark):**

- **CIS-SSH-01 FAIL** -- config has `PermitRootLogin yes`; expected `no`. High: direct
  root access + no accountability.
- **CIS-SSH-02 FAIL** -- `PasswordAuthentication yes`; expected `no`. High: passwords
  are brute-forceable; keys are the hardened choice.
- **CIS-SSH-05 FAIL** -- `MaxAuthTries 6`; the `max` predicate wants `<= 4`. Medium.
- **CIS-SSH-06 FAIL** -- `X11Forwarding yes`; expected `no`. Low.
- **CIS-SSH-07 FAIL** -- `LoginGraceTime 120`; the `max` predicate wants `<= 60`. Low.
- Passing ones: `PermitEmptyPasswords no` (03), `HostbasedAuthentication no` (04),
  `ClientAliveInterval 300` within the `range` 1-300 (08), `IgnoreRhosts yes` (09),
  `LogLevel INFO` in the allowed set (10).

**The "absent default" subtlety.** Each control carries `default_if_absent`. If a
directive is *missing* from the config, the auditor evaluates the daemon's documented
default instead of blindly passing. That mirrors reality: on real SSH, omitting
`PermitRootLogin` does not mean "secure" -- it means "whatever the shipped default is."
Here every checked directive happens to be present, but the mechanism matters: a
compliance check must reason about defaults, not just lines that exist.

**Dead ends / notes.**
- Predicate types teach how real benchmark content works: `equals` (exact value),
  `max`/`min` (numeric thresholds), `range` (bounded), `in` (allowed set). OpenSCAP's
  XCCDF/OVAL content expresses the same ideas, just more verbosely.
- `check.py` re-runs `audit.run_audit()` itself for ground truth, so you must list the
  failing IDs **exactly** -- adding a passing control (e.g. CIS-SSH-03) or missing a
  failing one both fail the check.
- Remediation would be: set `PermitRootLogin no`, `PasswordAuthentication no`,
  `MaxAuthTries 4`, `X11Forwarding no`, `LoginGraceTime 60` -- then re-audit (the
  "re-test the fix" habit).

## Exercise 3 -- Triage mixed SAST + DAST results

Confirm each finding against `src/`. Verdicts:

| ID | Source | Rule | Verdict | Why |
|---|---|---|---|---|
| **F01** | SAST | SQL via string concat | **TP** | `db.py:find_user()` concatenates `username` into SQL; reachable from `handle_user_lookup()` request param. **Critical/High.** |
| **F02** | SAST | Hardcoded secret | **FP** | `DB_PASSWORD = os.environ["DB_PASSWORD"]` -- the value is read from the environment. The rule matched the *name* `PASSWORD`. |
| **F03** | DAST | Reflected XSS | **TP** | `handle_search()` concatenates `q` into HTML with no escaping; the probe payload came back verbatim. **High.** |
| **F04** | DAST | SQLi (error-based) | **FP** | `handle_status()` reads `id` but never uses it in a query; the 500 came from an unrelated downstream timeout. Classic error-based false positive. |
| **F05** | SAST | OS command injection | **TP** | `handle_ping()` does `subprocess.check_output("ping -c 1 " + host, shell=True)` with a request param -> shell injection. **Critical.** |
| **F06** | SAST | Weak hash (MD5) for passwords | **FP** | `etag_for()` uses MD5 to build an HTTP **ETag** (a cache checksum), not to hash a password/secret. Wrong context -> not a security weakness here. |
| **F07** | DAST | Verbose error / stack-trace disclosure | **TP** | `DEBUG = True` in `app.py`; tracebacks (paths, code) are served to clients. **Medium.** |
| **F08** | SAST | Dangerous `eval()` | **FP** | `calc.py` uses `ast.literal_eval`, which only parses literals and cannot execute code. The rule matched the substring `eval`. |

Record:

```
Ex3 TP: F01 F03 F05 F07
Ex3 FP: F02 F04 F06 F08
```

**Suggested risk ratings for the true positives** (likelihood x impact, in context):

- **F05 OS command injection -- Critical.** Direct remote code execution on the server;
  trivial to exploit (`host=127.0.0.1; id`). Highest likelihood *and* highest impact.
- **F01 SQL injection -- Critical/High.** Full read/modify of the database; well-known,
  easy to exploit. Critical if the data is sensitive or the DB user is privileged.
- **F03 Reflected XSS -- High/Medium.** Runs attacker script in a victim's browser
  (session theft, phishing); needs the victim to click a crafted link, so slightly lower
  likelihood than server-side RCE/SQLi.
- **F07 Stack-trace disclosure -- Medium.** No direct compromise, but leaks paths,
  versions, and code that *accelerate* other attacks; easy to trigger. Fix by disabling
  debug in production.

**Why the FPs are instructive (not just noise):**

- **F02 / F06 / F08** are the classic SAST failure modes -- matching a **name**
  (`PASSWORD`), the **wrong context** (MD5 for a checksum, not a password), or a
  **substring** (`eval` inside `ast.literal_eval`). A reviewer who rubber-stamps tool
  output "fixes" F08 by removing a *safe* call.
- **F04** is the classic DAST failure mode -- inferring a vulnerability from an HTTP
  **500** without confirming the input reaches a database. Error-based heuristics are
  noisy; always confirm the sink.
- Note each FP is only confirmed *after* reading the source -- triage is active
  verification, not a guess. `check.py` grades the exact TP and FP sets.

## Exercise 4 -- Map the technique to the weakness

| | Weakness | Best technique | Why |
|---|---|---|---|
| **W1** | Parser crashes on malformed input; code available | **Fuzzing** | Automatically generates the edge-case inputs that trigger crashes -- exactly Ex1. |
| **W2** | Verify a server fleet matches a hardening standard | **Configuration / compliance audit (CIS benchmark)** | Checks config against a known-good baseline, control by control -- exactly Ex2. |
| **W3** | Transitive dependency with a public CVE | **SCA (Software Composition Analysis)** | Inventories direct + transitive dependencies and flags known-vulnerable ones. |
| **W4** | Subtle business-logic authZ flaw; full source, no tool understands it | **Manual code review (white-box)** | Logic/authorization flaws need human judgement reading the source. |
| **W5** | Is a running app exploitable from outside, no source/creds | **DAST / black-box penetration test** | Tests the live system from the attacker's outside-in perspective. |
| **W6** | Independent proof controls operated effectively over a year | **SOC 2 (Type II) attestation** | Type II attests controls *operated effectively over a period*, for customers. |
| **W7** | Detect vulnerable paths while the test suite runs, tied to source | **IAST** | Instruments the running app during tests and maps runtime findings to code. |
| **W8** | Prove a tiny critical routine free of a class of errors | **Formal verification** | The only technique that *proves* absence of a class of errors mathematically. |

Record (one line each):

```
Ex4 W1: fuzzing
Ex4 W2: CIS benchmark configuration audit
Ex4 W3: SCA (software composition analysis)
Ex4 W4: manual code review (white-box)
Ex4 W5: DAST / black-box penetration test
Ex4 W6: SOC 2 Type II attestation
Ex4 W7: IAST
Ex4 W8: formal verification
```

**Discussion of the near-misses** (why a *close* answer is still second-best):

- **W4** -- SAST also reads source, but the prompt says *no tool understands it*:
  business-logic authorization is precisely what SAST cannot model. Humans only.
- **W5** -- a vulnerability scan is in the family, but "exploitable from outside" with a
  human confirming impact is a **pentest/DAST**, not just a scan that lists known CVEs.
- **W6** -- a pentest proves exploitability at a moment; only an **attestation (SOC 2
  Type II)** gives an independent, customer-acceptable statement about controls *over a
  period*.
- **W7** vs SAST/DAST -- the distinguishing words are "while the app runs its test
  suite" and "correlating runtime with source": that is **IAST**'s signature.

## Exercise 5 -- Grade yourself and write the assurance story

```console
$ python3 -I check.py
SEC-100 Module 38 -- self-check
============================================================
[PASS] Ex1  fuzzing: found a genuine crashing input
[PASS] Ex1  fuzzing: recovered the crash marker
[PASS] Ex2  config audit: correct failing controls
[PASS] Ex3  triage: correct true/false positive split
[PASS] Ex4  mapping: right technique per weakness
============================================================
5/5 checks passed.
```

**(a) Which technique to add to the toy app's pipeline first?** Reasonable answer:
**SAST on every commit/PR** -- it is cheap, automated, catches the injection classes
(F01, F05) the earliest and most cheaply, and runs on every change. A strong alternative
answer is **manual code review of the request handlers**, because the worst bugs here
(command and SQL injection) sit in a handful of handler functions where focused human
review pays off immediately. Either is defensible *if you justify it by cost, coverage,
and the bug classes present*. The deeper point: one technique is a start, not a
programme -- you would layer SCA, DAST, and a CIS audit of the deployment behind it.

**(b) A standard/attestation to cite to a customer -- and its limits.** For a web app,
**OWASP ASVS Level 2** is a strong citation: "verified against ASVS L2" tells the
customer you met a concrete, published set of application-security requirements. What it
*does* prove: the listed controls were checked and met at verification time. What it
*does not* prove: that no vulnerability exists (coverage is bounded), or that the system
stays compliant as it changes. If the customer wants evidence your controls *keep*
working operationally, **SOC 2 Type II** is the better citation -- and if a FIPS-validated
crypto module or Common Criteria evaluation is contractually required (government), you
would cite those, remembering EAL measures *evaluation rigour*, not absolute security.

## Self-check quiz

1. **In one sentence, what is security assurance, and how does it differ from QA?**
   Assurance is evidence-based confidence that security controls work; it differs from QA
   by its **adversarial mindset** -- QA confirms the system does what it should, assurance
   tries to make it do what it should not.

2. **Why is "the test passed" not the same as "the system is secure"?**
   A pass means no weakness was found *within the tested scope and coverage*. Tests show
   the **presence** of flaws, not their **absence**; narrow scope or thin coverage leaves
   **false negatives** undiscovered.

3. **Define black-box, grey-box, and white-box testing.**
   They describe how much the tester knows: **black-box** = no internal knowledge
   (outsider's view), **white-box** = full knowledge (source, design, config),
   **grey-box** = partial (e.g. a user account + some docs) -- the common middle ground.

4. **Contrast SAST and DAST, and say what IAST adds.**
   **SAST** analyses source code without running it (early, whole-codebase, but noisy and
   no runtime view). **DAST** tests the running app from outside (real behaviour, but
   limited coverage and no code location). **IAST** instruments the running app so it sees
   runtime execution *and* maps findings back to the exact source line -- fewer false
   positives, precise location.

5. **What does SCA find that SAST does not, and why does it matter?**
   SCA inventories **third-party/open-source dependencies** (direct and transitive) and
   flags ones with known CVEs. It matters because most of a modern codebase is code you
   did not write (e.g. a Log4Shell-style CVE buried deep in the dependency tree).

6. **A tool reports a finding that turns out not to be real. Name that outcome, and name
   the dangerous outcome where a real flaw is *not* reported.**
   A **false positive** (reported, not real) and a **false negative** (real, not
   reported). False negatives are the dangerous ones -- a missed vulnerability.

7. **How do you turn a confirmed finding into a priority?**
   Risk-rate it by **likelihood x impact** (often via CVSS), in *your* context -- not by
   the scanner's raw severity label. Highest likelihood-and-impact gets fixed first.

8. **What are acceptance criteria, and why set them before testing?**
   A measurable, agreed bar for "passed" (e.g. "no open High/Critical findings," "all
   ASVS L1 controls met"). Set up front, they make the result an objective check rather
   than a subjective argument.

9. **What is the difference between a SOC 2 Type I and a Type II report, and what does a
   high Common Criteria EAL actually tell you?**
   SOC 2 **Type I** attests controls were *designed* appropriately at a point in time;
   **Type II** attests they *operated effectively over a period* (e.g. 6-12 months). A
   high **EAL** says the product was *evaluated rigorously* against its claimed security
   functions -- it is a measure of evaluation depth, **not** a guarantee of security.

10. **Give the three principles of a sound assurance strategy.**
    **Layered** (combine techniques so blind spots do not overlap), **continuous and
    shifted left** (cheap automation on every change, expensive human tests on a cadence),
    and **evidence-producing** (every activity yields a triaged, risk-rated artefact that
    serves engineers, management, and auditors, measured against acceptance criteria).
