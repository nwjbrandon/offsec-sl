# Introduction to Assurance Testing

Course: SEC-100 (Cybersecurity Essentials) · Module 38 · Level 100 (OSCC-SEC)
Previous: Cloud Architecture Fundamentals · Next: Starting and Developing a Career in Cybersecurity

Earlier modules taught you to *do* security work: run a penetration test (Module 17),
manage vulnerabilities (Module 26), build software securely (Module 35), validate
input (Module 36). This module steps back and asks a different question -- **how do
we gain justified confidence that a system is actually secure?** That discipline is
**security assurance**, and the activities that produce the confidence are
**assurance testing**.

The single idea to hold onto: **assurance is about evidence.** Saying "the system is
secure" is a claim. Assurance is the body of work -- tests, scans, reviews, audits,
and attestations -- that turns that claim into something you can *show* to a manager,
an auditor, or a customer. A finding without evidence is an opinion; assurance is how
opinions become defensible conclusions.

> **This module is a map, not a deep dive.** It is a Level 100 overview of the whole
> landscape of assurance techniques -- what each one is, what it is good at, and when
> to reach for it. Several of these (penetration testing, fuzzing, formal
> verification) are entire specialisms with their own courses. The goal here is that
> you can name the right technique for a situation and read a findings report without
> getting lost. The lab has you *run* a few of them in miniature, offline.

## Learning objectives

By the end of this module you should be able to:

1. Define **security assurance** as evidence-based confidence that controls work, and
   distinguish it from ordinary **quality assurance (QA)**.
2. Describe the main **assurance techniques** -- vulnerability scanning, penetration
   testing, red/purple teaming, code review, SAST/DAST/IAST/SCA, fuzzing,
   configuration/compliance auditing (CIS Benchmarks), and formal verification -- and
   say when each is the right tool.
3. Explain the **black-box / grey-box / white-box** perspectives and how much
   visibility each gives.
4. Plan a test: write **acceptance criteria**, reason about **test coverage**, and
   choose a **scope**.
5. **Triage** results -- separate true positives from false positives, reason about
   false negatives, and **risk-rate** findings by likelihood and impact.
6. Name the major **assurance standards and attestations** (Common Criteria / EAL,
   OWASP ASVS, SOC 2, FIPS) at awareness level and say what each does and does not
   prove.
7. Place assurance activities inside the **SDLC** and a **compliance** programme, and
   sketch a layered, continuous **assurance strategy**.

## Background

### What "assurance" means (and how it differs from QA)

**Assurance** is confidence backed by evidence. In security specifically, *assurance
testing* is any activity whose output is evidence that a security property holds (or
does not): that a control is present and effective, that a class of vulnerability is
absent, or that a system meets a defined standard.

It is close cousin to **Quality Assurance (QA)** but not the same:

| | Quality Assurance (QA) | Security Assurance |
|---|---|---|
| Question | "Does it do what it should?" | "Can it be made to do what it should **not**?" |
| Mindset | Confirm expected behaviour | Find the unexpected / adversarial behaviour |
| A passing result means | Features work for normal users | No evidence of weakness *within the tested scope* |
| Typical oracle | A spec / requirement | A threat model + attacker goals |

The deepest difference is the **adversarial mindset**. QA checks that the login form
accepts a valid password. Security assurance checks what happens when someone submits
a million passwords, a password with a quote in it, a password that is actually a SQL
fragment, or no password at all. QA verifies the *happy path*; assurance attacks the
*unhappy paths*.

A crucial humility lives in that table: **"no evidence of weakness within the tested
scope" is not "proven secure."** Almost every assurance technique can show a problem
*exists* but cannot prove a problem is *absent*. (The one family that aims to prove
absence -- formal verification -- pays for it with enormous effort and narrow scope.)
Testing reduces uncertainty; it rarely eliminates it. Keep that in mind every time you
read the word "passed."

### Perspective: black-box, grey-box, white-box

Every assurance activity is run from one of three vantage points, defined by **how
much the tester knows** about the target:

- **Black-box** -- no internal knowledge. The tester sees only what an outside
  attacker sees (the running app, the open ports). Realistic, but slow and shallow:
  you only find what you can reach from outside, and you waste time rediscovering
  structure the defender already knows.
- **White-box** (a.k.a. clear-box) -- full knowledge: source code, architecture
  diagrams, credentials, configs. Fast and deep -- you can read the risky function
  directly -- but it can miss how the pieces behave *when actually running*, and it
  can drown you in theoretical issues.
- **Grey-box** -- partial knowledge, the common middle ground. The tester gets some
  artefacts (say, a user account and an architecture overview) but not everything. It
  blends the realism of black-box with the efficiency of white-box and is what most
  real engagements use.

```
   knowledge of target
   none  <--------------------------------------------->  full
   BLACK-BOX            GREY-BOX                    WHITE-BOX
   outsider's view   some docs/creds           source + design + config
   realistic, slow   realistic + efficient     fast, deep, can over-report
```

The same technique can be run in any mode: a penetration test can be black- or
grey-box; code review is inherently white-box; DAST is black-box; SAST is white-box.

### The spectrum of assurance techniques

Think of the techniques as a toolbox, each suited to a different question. The map
below groups them by what they examine -- **the code at rest**, **the system
running**, or **the configuration and process** -- then the walkthroughs cover each.

```
                         ASSURANCE TECHNIQUES
   +-----------------------------+-----------------------------+
   | STATIC (code/artefact)      | DYNAMIC (running system)    |
   |  - Manual code review       |  - Vulnerability scanning   |
   |  - SAST                     |  - DAST                     |
   |  - SCA (dependencies)       |  - Fuzzing                  |
   |  - Formal verification      |  - Penetration testing      |
   |                             |  - Red / purple teaming     |
   |             IAST straddles both (instrumented runtime)    |
   +-----------------------------+-----------------------------+
   | CONFIGURATION & COMPLIANCE                                |
   |  - Config / benchmark auditing (CIS), hardening checks    |
   |  - Standards & attestations (CC/EAL, ASVS, SOC 2, FIPS)   |
   +-----------------------------------------------------------+
```

No single technique is enough. SAST reads code but cannot tell if a finding is
reachable at runtime; DAST probes the running app but cannot see why it broke; SCA
finds known-vulnerable libraries but nothing about *your* code; a config audit finds
misconfiguration but no logic bugs. Assurance is about **layering** them so their
blind spots do not line up (see *Building an assurance strategy*, below).

## Technique walkthroughs

### 1. Vulnerability scanning

**What:** automated tools (Nessus, OpenVAS, Qualys) probe hosts, services, and web
apps and match what they see against a database of known issues (missing patches,
default credentials, outdated TLS). **Perspective:** usually black/grey-box, network-
facing. **Good at:** broad, cheap, repeatable coverage of *known* problems across many
hosts. **Weak at:** depth and logic -- a scanner finds the unpatched service, not the
chained exploit; and it is **noisy** (many findings need triage).

Scanning is the workhorse of **vulnerability management** (Module 26). Assurance uses
it as the wide, shallow first pass: run it continuously, feed the output into triage.

### 2. Penetration testing

**What:** a human tester emulates an attacker to find and *exploit* weaknesses, often
chaining several to reach a goal (see Module 17 for the full process). **Perspective:**
black- or grey-box. **Good at:** depth, chaining, business-logic flaws, and
demonstrating real impact ("I reached the customer database"). **Weak at:** cost,
point-in-time coverage (a snapshot of one moment), and dependence on tester skill.

A pentest answers "*can* a determined human break in, and how far?" -- a question no
scanner can answer.

### 3. Red teaming and purple teaming

**Red teaming** is a goal-oriented, stealthy, broad-scope adversary emulation: the red
team tries to achieve an objective (e.g. "access the crown-jewel system") while
*evading detection*, testing not just the technology but the **detection and response**
(the blue team) too. It is less "find all the bugs" and more "are we defensible against
a real adversary?"

**Purple teaming** drops the secrecy: red and blue work **together**, red running
techniques while blue watches whether their tooling detects them, tuning detections in
real time. It turns an adversarial exercise into a collaborative one that measurably
improves detection coverage (often mapped to **MITRE ATT&CK**).

### 4. Manual code review

**What:** a human reads source code looking for security flaws. **Perspective:**
white-box. **Good at:** the things tools miss -- **business-logic** errors, broken
authorization, subtle trust assumptions, misuse of crypto, design flaws. **Weak at:**
scale and consistency -- humans are slow and get tired; you cannot manually review a
million lines every commit.

The sweet spot is **focused** review: the auth module, the payment flow, the new
crypto code -- the places where a bug is catastrophic and judgement matters.

### 5. SAST -- Static Application Security Testing

**What:** automated analysis of **source code (or bytecode) without running it**. SAST
tools (Semgrep, SonarQube, CodeQL, Bandit for Python) parse the code and trace how data
flows from **sources** (user input) to dangerous **sinks** (a SQL query, a shell
command), flagging unsafe paths. **Perspective:** white-box, in the pipeline.
**Good at:** running early and often (on every commit/PR), finding injection and unsafe
API use across the whole codebase cheaply. **Weak at:** **false positives** (it flags
paths that are not actually exploitable) and **no runtime view** (it cannot tell if a
flagged path is even reachable when the app runs). Triage is essential.

### 6. DAST -- Dynamic Application Security Testing

**What:** automated testing of the **running application from the outside**, with no
source access -- it sends crafted requests (malformed input, injection payloads) and
watches responses. OWASP ZAP and Burp Suite are the classic tools. **Perspective:**
black-box. **Good at:** finding issues that only appear at runtime (reflected XSS,
some injection, security headers, auth handling) and confirming real behaviour.
**Weak at:** coverage (it only tests the paths it can reach and knows to try) and
**false negatives** (what it never requests, it never tests); it also cannot tell you
*where in the code* the bug is.

SAST and DAST are complementary: SAST sees the code but not the runtime; DAST sees the
runtime but not the code. **IAST** tries to get both at once.

### 7. IAST -- Interactive Application Security Testing

**What:** the app is **instrumented** (an agent runs inside it) while it executes --
typically *while its functional tests or a DAST scan drive it*. The agent watches data
flow at runtime and correlates a dangerous runtime event back to the exact line of
source. **Perspective:** straddles white- and black-box. **Good at:** fewer false
positives than SAST (it sees the path actually execute) *and* a precise code location
(unlike DAST). **Weak at:** it needs you to exercise the code (coverage depends on your
tests), adds runtime overhead, and is language/runtime-specific.

### 8. SCA -- Software Composition Analysis

**What:** inventories your **third-party and open-source dependencies** (direct *and*
transitive) and flags ones with known vulnerabilities (CVEs) or problematic licences.
Tools: Dependabot, `npm audit`, OWASP Dependency-Check, Trivy, Snyk. **Good at:** the
huge, often-ignored risk that most of your code is code *you did not write* -- a CVE
three levels deep in your dependency tree (think Log4Shell). **Weak at:** it says
nothing about your own code, and known-vuln matching misses zero-days. SCA increasingly
consumes an **SBOM** (Software Bill of Materials) -- a machine-readable list of every
component in a build.

### 9. Fuzzing

**What:** feed a program a vast number of **malformed, random, or mutated inputs** and
watch for crashes, hangs, or assertion failures -- each one a potential bug (often a
memory-safety or unhandled-error bug). Modern fuzzers (AFL++, libFuzzer, and for Python
`atheris`) are **coverage-guided**: they watch which code paths each input reaches and
mutate toward unexplored ones, so they *learn* the input format as they go.
**Perspective:** typically grey/white-box (needs a harness and often instrumentation).
**Good at:** finding the edge-case inputs no human would think to try -- exactly the
kind of bug that hides behind "that could never happen." **Weak at:** it finds *crashes*
(you still have to judge exploitability), needs a harness, and gives no guarantee it
explored everything.

The lab's Exercise 1 is fuzzing in miniature: a tiny mutational fuzzer feeds random
bytes to a parser and finds the one input class the author forgot to handle.

### 10. Configuration and compliance auditing (CIS Benchmarks)

**What:** check that a system's **configuration** matches a known-good hardening
standard, control by control. The most widely used standards are the **CIS
Benchmarks** -- consensus, prescriptive hardening guides for operating systems,
databases, cloud services, and more (e.g. "disable root SSH login," "enforce a password
policy"). Tools automate the check: **CIS-CAT**, **OpenSCAP** (using SCAP/XCCDF
content), **Lynis**, and policy-as-code tools like **InSpec**. **Good at:** catching the
**misconfigurations** that cause a large share of real breaches, cheaply and
repeatably, with a clear pass/fail per control and a remediation note. **Weak at:**
it only checks what is in the benchmark -- it finds no logic bugs and no unknown issues.

The lab's Exercise 2 is exactly this: a small auditor checks an `sshd_config` against a
CIS-style checklist and reports PASS/FAIL per control.

### 11. Formal verification (awareness)

**What:** use **mathematics** to *prove* that a program meets a precise specification --
that a property *always* holds, for *all* inputs, not just the ones you tested.
Techniques include model checking and theorem proving; famous results include the
**seL4** verified microkernel and the **CompCert** verified C compiler. **Good at:** the
only technique that can establish the **absence** of a whole class of errors with
certainty. **Weak at:** it is extremely expensive, needs specialist skills, scales only
to small critical components, and is only as good as the specification you wrote. You
will rarely do it, but you should know it exists and what it buys.

### Test planning: coverage, scope, and acceptance criteria

Before any of the above, you plan. Three ideas matter at this level:

- **Scope** -- exactly *what* is being tested and what is off-limits (which hosts, which
  URLs, which code, during which window). Scope keeps the test legal, safe, and focused.
  Everything outside scope is, by definition, untested.
- **Coverage** -- *how much* of the target the test actually exercised. For code, people
  talk about *code coverage* (lines/branches run by tests); for assurance, think more
  broadly: which endpoints, which inputs, which attacker goals did we actually probe?
  **Low coverage is the hidden source of false negatives** -- you cannot find a bug in
  code you never ran.
- **Acceptance criteria** -- the agreed, *measurable* bar for "done / passed," written
  **before** testing. Vague: "the app should be secure." Measurable: "no High or
  Critical findings remain open," "all OWASP ASVS Level 1 controls are met," "the fuzzer
  runs 24h with no new crashes." Good acceptance criteria turn a subjective argument into
  an objective check -- the whole point of assurance.

### Interpreting results: true/false positives and risk rating

Raw tool output is not a result -- it is a to-do list for a human. Every finding falls
into one of four boxes against reality:

```
                 Finding is real?       YES              NO
   Tool reported it?   YES         True Positive     False Positive
                       NO          False Negative    True Negative
```

- **True Positive (TP):** flagged, and real. Fix it.
- **False Positive (FP):** flagged, but not real (rule matched a variable *name*, an
  unrelated error, a safe API). Noise -- but you must *confirm* it is noise, not assume.
- **False Negative (FN):** real, but *not* flagged. The dangerous one -- a missed
  vulnerability. You reduce FNs with better coverage and layered techniques, and you can
  never be sure you have none.
- **True Negative (TN):** correctly silent.

**Triage** is the work of sorting reported findings into TP vs FP by confirming each
against the evidence (the source, the running app). A tool that cries wolf trains people
to ignore it, so disciplined triage -- and tuning the tool to cut FPs -- is core
assurance craft. The lab's Exercise 3 is pure triage: eight mixed SAST/DAST findings,
four real and four noise.

Each confirmed TP then gets a **risk rating**, usually from **likelihood x impact**:

```
   RISK  ~=  LIKELIHOOD (how easily exploited, how exposed)
             x  IMPACT     (what it costs: data, money, safety, reputation)
```

Common scales are Critical / High / Medium / Low, often standardised with **CVSS**
(Module 26). Risk rating is how you *prioritise*: a Critical, internet-facing,
unauthenticated SQL injection outranks a Low-severity missing header on an internal
page -- even if the scanner labelled both "high." Risk-rating is where the human
overrules the tool.

### Assurance standards and attestations (awareness)

When you need to *show* assurance to an outside party, you reach for recognised
standards. Know these names and, roughly, what each proves:

- **Common Criteria (CC) / EAL** -- an international standard (ISO/IEC 15408) for
  evaluating security *products* against a protection profile. The **Evaluation
  Assurance Level (EAL1-7)** says *how rigorously it was evaluated* -- **not** how
  secure it is. (A high EAL means thorough evaluation of the claimed functions, nothing
  more.) Common for government/defence procurement.
- **OWASP ASVS (Application Security Verification Standard)** -- a detailed checklist of
  web-app security requirements, organised into **three levels**: **L1** (basic, broadly
  testable), **L2** (standard, for most apps handling sensitive data), **L3** (advanced,
  for high-value apps). ASVS is excellent raw material for **acceptance criteria**.
- **SOC 2** -- an **attestation** report (by a CPA firm, under the AICPA Trust Services
  Criteria) about a service organisation's controls. **Type I** says the controls were
  *designed* appropriately at a point in time; **Type II** says they *operated
  effectively over a period* (e.g. 6-12 months). Customers ask for SOC 2 Type II as
  evidence a SaaS vendor's security controls actually work over time.
- **FIPS (e.g. FIPS 140-2/140-3)** -- US government standards; FIPS 140 validates
  **cryptographic modules**. "FIPS-validated" means the crypto implementation passed a
  defined validation programme -- important for US federal systems.

The recurring lesson: these say a system was **evaluated / attested against a defined
scope and rigour** -- they are strong evidence, not a guarantee of absolute security.

### Where assurance fits: SDLC and compliance

Assurance is not a one-off gate at the end; it is woven through the **Software
Development Life Cycle** (Module 35's "shift left" idea) and the organisation's
compliance programme:

```
   SDLC PHASE        ASSURANCE ACTIVITY
   Requirements  ->  threat modelling; pick ASVS level as acceptance criteria
   Design        ->  design review; architecture risk analysis
   Code          ->  SAST + SCA on every commit/PR; peer code review
   Build/Test    ->  IAST during test runs; DAST against a staging deploy; fuzzing
   Release        ->  config/benchmark audit (CIS) of the deployment; sign-off vs criteria
   Operate        ->  continuous vuln scanning; periodic pentest / red team; SOC 2 evidence
```

Catching a flaw at **Requirements/Code** is far cheaper than at **Operate** -- the
economic argument for shifting assurance left. Meanwhile the **compliance** programme
consumes assurance *outputs* as **evidence**: the config-audit report, the pentest
report, the SAST/triage records all become artefacts that demonstrate controls to
auditors and customers.

## Tools reference

Awareness-level; you do **not** install these for the (offline) lab.

| Tool | Technique | One-line example / note |
|---|---|---|
| Nessus / OpenVAS | Vuln scanning | authenticated/unauthenticated network scans against owned hosts |
| OWASP ZAP / Burp Suite | DAST | `zap-baseline.py -t http://localhost:8080` against a staging app you own |
| Semgrep / Bandit / CodeQL | SAST | `semgrep --config auto src/` ; `bandit -r src/` |
| Dependabot / `npm audit` / Trivy / OWASP Dependency-Check | SCA | `npm audit` ; `trivy fs .` to flag known-vuln dependencies |
| AFL++ / libFuzzer / `atheris==2.3.0` | Fuzzing | wrap a target function in a harness; let coverage-guided mutation run |
| CIS-CAT / OpenSCAP / Lynis / InSpec | Config/compliance audit | `oscap xccdf eval --profile <cis_profile> ...` ; `lynis audit system` |
| MITRE ATT&CK Navigator | Red/purple teaming | map tested techniques to detection coverage |
| (lab) `fuzz_harness.py`, `audit.py`, `check.py` | stand-ins | stdlib-only, offline equivalents used in this lab |

## Common pitfalls

- **Treating tool output as truth.** Unconfirmed findings are a to-do list, not
  results. Always triage TP vs FP against the evidence.
- **Confusing "passed" with "secure."** A pass means *no weakness within the tested
  scope and coverage*. Narrow scope or thin coverage hides false negatives.
- **One technique only.** SAST-only, or scan-only, leaves whole classes of bugs
  invisible. Blind spots must not line up -- layer techniques.
- **No acceptance criteria.** Without a measurable bar agreed up front, "is it secure
  enough?" becomes an argument instead of a check.
- **Scanner severity = your risk.** The tool's "high" is a guess; *you* risk-rate by
  likelihood x impact in *your* context.
- **Point-in-time thinking.** A pentest from six months and 300 commits ago is stale.
  Assurance is continuous.
- **Misreading standards.** A high EAL or a SOC 2 report proves *evaluation rigour /
  control operation over a period against a scope* -- not absolute security.
- **Fuzzing without a crash oracle / coverage.** If nothing detects the bad state, or
  the fuzzer never reaches the risky code, it finds nothing and you feel falsely safe.

## Detection and mitigation

This is a build/assurance module rather than an attack module, so "detection and
mitigation" is about making assurance *effective and durable*:

- **Automate in CI/CD.** SAST + SCA on every pull request; DAST/IAST in the test stage;
  a CIS/config audit as a release gate. Fail the build on new High/Critical findings.
- **Tune to kill false positives.** Each confirmed FP should feed back into tool
  configuration (suppressions, better rules) so the signal-to-noise ratio improves and
  people keep trusting the output.
- **Track coverage, not just findings.** Know which endpoints/inputs/components were
  actually exercised; rising coverage is how you shrink false negatives over time.
- **Keep evidence.** Store scan reports, triage decisions, audit results, and pentest
  reports as the audit trail that satisfies compliance and shows trends.
- **Re-test and regression-test.** Confirm every fix actually closed the finding, and
  add a test so it cannot silently return.
- **Schedule the human-driven work.** Periodic penetration tests and red/purple team
  exercises on a defined cadence, because automation cannot find business-logic and
  detection gaps.

## Building an assurance strategy

The exam-worthy synthesis: **no single test makes a system secure; a layered,
continuous programme produces durable, evidence-backed confidence.** Build it on three
principles:

1. **Layered (defence-in-depth for testing).** Combine techniques so their blind spots
   do not overlap: SCA for your dependencies, SAST + code review for your code, DAST +
   pentest for the running system, config/CIS audit for the deployment, and a standard
   (ASVS) to define "good enough." Where one is blind, another sees.
2. **Continuous, shifted left.** Run the cheap, automated techniques constantly and
   early (every commit), and the expensive human ones (pentest, red team) on a schedule.
   Catch flaws when they are cheapest to fix, and keep assurance current as the system
   changes.
3. **Evidence and reporting.** Every activity produces an artefact -- a triaged findings
   list with risk ratings, an audit pass/fail report, a pentest report, an attestation.
   These feed three audiences: **engineers** (what to fix, prioritised), **management**
   (risk posture and trend over time), and **auditors/customers** (proof the controls
   work). Measure against the **acceptance criteria** you set up front.

A good report tells a story: here is what we tested (scope and coverage), here is what
we found (findings, triaged, risk-rated), here is what it means (residual risk against
the criteria), and here is the evidence. That story -- not any single green checkmark --
is assurance.

## Key takeaways

- **Assurance = evidence-based confidence** that controls work; *assurance testing* is
  the work that produces that evidence. It differs from QA by its **adversarial
  mindset** (find the unhappy path) and its humility (tests show presence of flaws, not
  absence).
- Choose the technique for the question: **scanning** (broad/known), **pentest**
  (depth/chaining), **red/purple team** (adversary emulation / detection), **code
  review** (logic flaws), **SAST** (code, early), **DAST** (runtime, outside-in),
  **IAST** (both, instrumented), **SCA** (dependencies), **fuzzing** (edge-case
  inputs), **config/CIS audit** (misconfiguration), **formal verification** (proof, for
  tiny critical code).
- **Black / grey / white-box** describes how much the tester knows -- a trade-off
  between realism and efficiency.
- Plan with **scope, coverage, and measurable acceptance criteria**; interpret with
  **TP/FP/FN** triage and **likelihood x impact** risk rating; the tool's severity is a
  starting guess, not your verdict.
- Standards and attestations (**CC/EAL, OWASP ASVS, SOC 2 Type I/II, FIPS**) are strong
  evidence against a **defined scope and rigour**, not proof of absolute security.
- A real assurance programme is **layered, continuous, and evidence-producing**, woven
  through the **SDLC** and feeding the **compliance** function.

## Further reading

Public references only.

- OWASP, *Web Security Testing Guide (WSTG)* and *Application Security Verification
  Standard (ASVS)* -- owasp.org.
- NIST SP 800-115, *Technical Guide to Information Security Testing and Assessment*.
- NIST Secure Software Development Framework (SSDF), SP 800-218.
- CIS Benchmarks and the SCAP / XCCDF content model (NIST SCAP); OpenSCAP documentation.
- ISO/IEC 15408 (Common Criteria) and the Common Criteria portal (EAL levels).
- AICPA, SOC 2 Trust Services Criteria (Type I vs Type II).
- NIST FIPS 140-3, *Security Requirements for Cryptographic Modules*; NIST CMVP.
- MITRE ATT&CK (att&ck.mitre.org) for mapping red/purple-team coverage.
- Google, *Fuzzing* resources (OSS-Fuzz) and the libFuzzer / AFL++ documentation;
  the `atheris` project for Python.
- seL4 and CompCert project pages, as landmark examples of formal verification.
