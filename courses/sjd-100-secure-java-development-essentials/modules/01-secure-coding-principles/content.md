# Secure Coding Principles

Course: SJD-100, Module 01 · Level 100 (OSCC-SJD) · First module, no prerequisites inside the course.
Assumes only the course prerequisites: working knowledge of Java, and basic HTML/JavaScript/CSS/SQL and
HTTP. This is the **foundation** module for everything that follows.

> **Scope and honesty.** This is an *overview* module. Its job is to give you the vocabulary and the
> mental model of secure coding, and to prove — with code you build and fix on your own machine — that a
> security bug is usually an ordinary coding decision made without the security question in mind. We touch
> many topics (input validation, output encoding, error handling, database access, misconfiguration,
> sessions) but we do **not** go deep on any of them: each has its own later module in this course. When a
> topic is previewed here, the text says which module owns it. Everything you run is a **tiny,
> learner-owned Java project** on your own computer. There is no remote target, no attack against anyone
> else's system, and no exploit tooling. The "attack" is simply running your own deliberately insecure
> code and watching it misbehave, so you can then fix it.

## Learning objectives

By the end of this module you should be able to:

1. Define the **CIA triad** (confidentiality, integrity, availability) and classify a given security
   failure as a loss of one or more of them.
2. Explain, in your own words and with a Java example each, the core secure-design principles:
   **defense in depth**, **least privilege**, **fail-safe defaults** (fail closed), **complete
   mediation**, **economy of mechanism**, **separation of duties**, and the **trust boundary**.
3. Describe what a **trust boundary** is, identify where one sits in a small Java program, and state the
   rule for data that crosses it (*validate input, encode output*).
4. Give a one-line definition of each **OWASP Top 10 (2021)** category and name the Java coding habit that
   most directly addresses it.
5. Place secure coding inside the **Secure Software Development Life Cycle (secure SDLC)** and explain why
   fixing a defect early is cheaper than fixing it in production ("shift left").
6. Build, run, and refactor a small Maven/JDK 21 Java project: identify which principle a deliberately
   insecure snippet violates and prove the fix with a passing unit test and a clean SAST (static analysis)
   scan.

## Background

### What "secure coding" actually means

**Secure coding** is the practice of writing software so that it keeps behaving correctly *even when
someone is deliberately trying to make it misbehave*. A normal functional requirement says "when the user
asks for note X, show note X." A security requirement adds the adversarial half: "...and when the user
asks for a note they are not allowed to see, or asks in a way designed to trick the program, do **not**
show it, and do not crash, leak, or corrupt anything."

Most vulnerabilities are not exotic. They are ordinary lines of code — a string concatenated into a query,
a file path taken straight from user input, an exception swallowed and ignored — written by a competent
developer who simply was not thinking about the adversarial case at that moment. The goal of this course is
to make the adversarial case a *habit*, so that the secure version is the one you reach for by default.

A few terms we will use constantly, defined up front:

- **Vulnerability** — a flaw in the software that an attacker can use to make it do something it should
  not. (A bug *with security consequences*.)
- **Threat** — a potential event that could harm the system (e.g. "an attacker reads another user's
  data").
- **Attacker / adversary** — anyone who sends input to your program hoping it will misbehave. They may be
  anonymous on the internet or a logged-in but malicious user.
- **Exploit** — the specific input or action that turns a vulnerability into actual harm.
- **Attack surface** — the sum of all the points where an attacker can send data into your program (web
  forms, URL parameters, HTTP headers, cookies, uploaded files, API calls, message queues, …). Smaller is
  safer.
- **Mitigation / control** — a measure that removes a vulnerability or reduces its impact.

### The CIA triad: what we are protecting

Every security goal can be sorted into one of three properties, together called the **CIA triad**:

- **Confidentiality** — information is readable only by those authorized to read it. *Broken when* one
  user can read another user's notes, or a password ends up in a log file.
- **Integrity** — information and behaviour can be changed only by those authorized, and only in intended
  ways. *Broken when* an attacker tampers with a record, escalates their own privileges, or injects a
  command the code then runs.
- **Availability** — the system is usable by authorized users when they need it. *Broken when* a single
  crafted request makes the server crash or hang (a denial of service).

```
                 CIA triad
        ┌───────────────────────────┐
        │  Confidentiality  (secret) │  who may READ
        │  Integrity       (correct) │  who may WRITE / change
        │  Availability     (usable) │  can it be USED
        └───────────────────────────┘
   A vulnerability is a way to break one or more of these.
```

When you review code, asking "which leg of CIA does this line put at risk?" is a fast way to judge
severity. A log line that prints a password is a **confidentiality** failure; a query built by string
concatenation is an **integrity** failure (the attacker can rewrite the query); an unbounded loop driven
by user input is an **availability** failure.

### The core secure-design principles

These principles were first laid out by Saltzer and Schroeder in 1975 and remain the backbone of secure
design. Learn them as a checklist you run over every design decision.

**Least privilege.** Every part of the system — a user, a process, a database account, a method — should
have the *minimum* permissions it needs to do its job, and no more. A web app that only reads a table
should connect to the database with a read-only account, so that even a successful injection cannot delete
rows. In code, this also means not handing an "unknown" or "default" caller broad powers.

**Fail-safe defaults (fail closed).** When something is undefined, missing, or goes wrong, the system
should default to the *secure* state — usually "deny" — not the convenient one. An access check that
returns `true` when it does not recognise a role is **failing open**: the error state grants access. The
secure version **fails closed**: unknown ⇒ deny. Related: a feature should be *off* by default and
switched on deliberately, and a `catch` block should never turn an error into a silent "allow."

**Defense in depth.** Do not rely on a single control. Layer them, so that if one fails another still
protects you. Input validation at the edge *and* parameterized queries at the database *and* a least-
privilege DB account *and* output encoding in the view — any one of those might stop an injection, and the
combination is far stronger than any alone.

**Complete mediation.** Check authorization on *every* access to a protected resource, every time — not
just the first time, and not only in the UI. If the "delete" button is hidden from readers but the delete
endpoint does not re-check the role, the control is not mediating completely.

**Economy of mechanism (keep it simple).** The simpler a design, the fewer places a bug can hide and the
easier it is to review. Prefer a small, well-understood library call over a clever hand-rolled scheme.

**Separation of duties / privilege separation.** Split powerful operations so that no single component (or
person) can complete a sensitive action alone, and isolate the risky parts of a system from the rest.

**Minimize the attack surface.** Expose only what must be exposed. Every extra endpoint, parameter,
enabled feature, or verbose error message is more surface for an attacker to probe.

**Don't trust, verify.** Never assume input is well-formed, in range, or benign because "the UI wouldn't
send that." The UI is not the only thing that can talk to your code.

### Trust boundaries: input and output

A **trust boundary** is the line between code/data you control and code/data you do not. Data arriving
from *outside* the boundary — an HTTP parameter, a header, a cookie, a form field, an uploaded file, a
response from a third-party API, even a value read back from a shared database — is **untrusted** until
your code has checked it.

There are two rules, and they apply at opposite edges of the boundary:

- **Validate input as it enters the boundary.** Decide what a valid value looks like and reject everything
  else — an **allowlist** ("only these characters / this format / this range are accepted"), never just a
  **denylist** ("reject these few bad things"), because you will always miss a bad thing. (Owned by
  Module 03, *Input Validation*.)
- **Encode / escape output as it leaves the boundary**, for the specific place it is going. The same
  string must be encoded differently for HTML, for a SQL query, for a shell command, or for a log line,
  because each of those interprets special characters differently. Injection flaws (XSS, SQL injection,
  command injection) are fundamentally *output* problems: untrusted data placed into a new context without
  being encoded for that context. (Owned by Module 04, *Output Encoding*.)

```
        UNTRUSTED                     │        TRUSTED
   (internet, user, headers,          │   (your app's own logic
    cookies, uploads, other apps)     │    and internal state)
                                      │
   request ──▶  [ VALIDATE INPUT ] ──▶│──▶ business logic
                                      │
   response ◀── [ ENCODE OUTPUT ] ◀──│◀── data heading to
                (for HTML? SQL?       │     a browser, DB, shell,
                 shell? log?)         │     file path, or log
                                      │
                               trust boundary
```

In the lab you will meet a `NoteStore` that takes a note *name* straight from the caller and turns it into
a file path. The name crosses a trust boundary (it originates with the user) and is used to build a path
(which decides which file is read) — but nothing validates it. That is a textbook trust-boundary
violation, and it produces a **path traversal** vulnerability (`../../etc/passwd`).

### The OWASP Top 10 — a map of what goes wrong

The **OWASP Top 10** is a widely used, freely published list from the Open Worldwide Application Security
Project (OWASP) ranking the most common and impactful web application security risks. It is a *awareness*
document, not an exhaustive standard, but it is the shared vocabulary of the field. The 2021 edition
(current at the time of writing) lists:

| # | Category (2021) | One-line meaning | Java habit that helps most |
|---|-----------------|------------------|----------------------------|
| A01 | **Broken Access Control** | Users can act outside their intended permissions | Fail-safe default **deny**; check authorization on every request (complete mediation) |
| A02 | **Cryptographic Failures** | Sensitive data not (properly) encrypted in transit or at rest | Use vetted libraries and TLS; never roll your own crypto; protect secrets |
| A03 | **Injection** | Untrusted data interpreted as code/commands (SQLi, command injection, XSS) | Parameterize queries; encode output for its context (Modules 03, 04, 08) |
| A04 | **Insecure Design** | The flaw is in the design, not just the code | Threat-model early; apply these principles before writing code |
| A05 | **Security Misconfiguration** | Insecure defaults, verbose errors, unneeded features left on | Harden config; minimize surface; safe defaults (Module 06) |
| A06 | **Vulnerable and Outdated Components** | Using libraries with known flaws | Track dependencies; patch; use a software bill of materials |
| A07 | **Identification and Authentication Failures** | Weak login, session, or credential handling | Strong session and cookie handling (Modules 05, 07) |
| A08 | **Software and Data Integrity Failures** | Trusting unverified code, updates, or deserialized data | Verify integrity; avoid unsafe deserialization |
| A09 | **Security Logging and Monitoring Failures** | Not enough (or unsafe) logging to detect/trace attacks | Log security events; never log secrets (Module 02) |
| A10 | **Server-Side Request Forgery (SSRF)** | Server tricked into making attacker-chosen requests | Validate and allowlist outbound URLs |

You do not need to memorise the ranking. You *do* need to recognise that most of these reduce to the
principles above: A01 is fail-safe defaults plus complete mediation; A03 is the trust-boundary rules; A05
is minimize-surface and safe-defaults; A04 is "apply the principles at design time."

### Secure coding inside the Secure SDLC

The **Software Development Life Cycle (SDLC)** is the sequence of phases software goes through: requirements
→ design → implementation (coding) → testing → deployment → maintenance. A **Secure SDLC** weaves a
security activity into *each* phase instead of bolting security on at the end:

```
 Requirements ─▶  Design   ─▶  Implement ─▶  Test     ─▶  Deploy   ─▶  Maintain
 security        threat       secure         SAST/DAST    hardened     patch,
 requirements    modeling     coding +       + security   config,      monitor,
 & abuse cases   (design      code review    tests        secrets      respond
                 review)                                    mgmt
```

The economic argument is **"shift left"**: a defect caught while you are typing (an IDE warning, a failing
unit test, a code-review comment) costs minutes; the same defect found in production after a breach costs
orders of magnitude more — incident response, data loss, reputational and legal cost. Secure coding is the
cheapest possible place to stop a vulnerability, which is exactly why this course exists. As a developer,
your two highest-leverage Secure-SDLC activities are **secure coding** (writing the safe version the first
time) and participating in **code review** (catching what you and others missed).

### The secure-coding mindset for Java

Java gives you real advantages: memory safety (no buffer overflows from ordinary code), strong typing, a
mature standard library, and well-maintained security libraries. But Java does **not** make you secure by
itself. The classic Java vulnerabilities come from *how the APIs are used*:

- Building SQL with `"... WHERE name = '" + input + "'"` instead of a `PreparedStatement` ⇒ SQL injection.
- Writing untrusted data into an HTML response without encoding ⇒ cross-site scripting (XSS).
- `Runtime.getRuntime().exec(userInput)` ⇒ command injection.
- `new File(baseDir, userName)` without validating `userName` ⇒ path traversal.
- Deserializing untrusted bytes with `ObjectInputStream` ⇒ remote code execution.
- `catch (Exception e) {}` or returning a permissive default on error ⇒ fail-open.
- Printing a stack trace or secret to logs ⇒ information disclosure.

The mindset is a small set of reflexes: *treat every external input as hostile; prefer the API that is
safe by construction (parameterization, canonicalization, allowlists); make the error path deny; and keep
secrets out of code, logs, and error messages.* The rest of this course turns each reflex into a concrete,
practised skill.

## Technique walkthroughs

In this module the "techniques" are the principles themselves, demonstrated as a **vulnerable snippet →
why it is risky → the secure fix**. The lab is where you *do* this; here we work one example of each of the
two principle families the lab uses.

### Walkthrough 1 — Fail-safe defaults: an access check that fails open

**Vulnerable code.** A gate decides whether a role may perform an action:

```java
public boolean canAccess(String role, String action) {
    Set<String> allowed = permissions.get(role);   // null if role is unknown
    if (allowed == null) {
        return true;        // unknown role? let it through.
    }
    return allowed.contains(action);
}
```

**Why it is risky.** The error/unknown case grants access. This is **failing open**, and it violates both
**fail-safe defaults** and **least privilege**. Any role the system does not recognise — a typo, a new
role someone forgot to configure, or a value an attacker simply made up — receives *every* permission,
including destructive ones. In CIA terms it breaks **integrity** (unauthorized writes/deletes) and can
break **confidentiality** (unauthorized reads). This is OWASP **A01: Broken Access Control**.

**Secure fix.** Default to deny; only a known role with the action explicitly listed is allowed:

```java
public boolean canAccess(String role, String action) {
    Set<String> allowed = permissions.get(role);
    if (allowed == null) {
        return false;       // unknown role ⇒ denied (fail closed)
    }
    return allowed.contains(action);
}
```

The whole fix is one word (`true` → `false`), which is the point: security is often a *default choice*,
not extra machinery. The secure default costs nothing and removes an entire class of bug.

### Walkthrough 2 — Trust boundary: a file path built from untrusted input

**Vulnerable code.** A store loads a note by name from a base directory:

```java
public String load(String noteName) throws IOException {
    Path file = baseDir.resolve(noteName);   // noteName comes from the user
    return Files.readString(file);
}
```

**Why it is risky.** `noteName` crosses a **trust boundary** (it originates outside the program) and is
used to build the path that decides *which file is read* — with no validation. A caller can pass
`../secret.txt` (or `../../../../etc/passwd`) and read files outside the notes directory. This is **path
traversal**, a form of injection, and it breaks **confidentiality**. It maps to OWASP **A01 / A03** and
to **CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)**.

**Secure fix.** Apply the input rule (allowlist the name) *and* defense in depth (canonicalize the
resolved path and confirm it stays inside the base directory):

```java
private static final Pattern SAFE_NAME = Pattern.compile("[A-Za-z0-9._-]+");

public String load(String noteName) throws IOException {
    // 1. Validate the input against an allowlist as it crosses the boundary.
    if (noteName == null || noteName.contains("..") || !SAFE_NAME.matcher(noteName).matches()) {
        throw new SecurityException("Invalid note name: " + noteName);
    }
    // 2. Defense in depth: canonicalize and confirm containment.
    Path base = baseDir.toAbsolutePath().normalize();
    Path file = base.resolve(noteName).normalize();
    if (!file.startsWith(base)) {
        throw new SecurityException("Note name escapes the base directory: " + noteName);
    }
    return Files.readString(file);
}
```

Note the two layers: the allowlist stops the bad name early, and the `startsWith(base)` check would still
catch a traversal even if the regex were later loosened. That redundancy is **defense in depth** in a
single method. (Full input-validation technique is Module 03; this is the principle-level preview.)

## Tools reference

The lab uses a deliberately minimal, pinned toolchain so results are reproducible on any machine.

| Tool | Version (pinned) | What it is / key use | One-line example |
|------|------------------|----------------------|------------------|
| **Temurin JDK** | 21 (LTS) | Eclipse Adoptium build of the Java Development Kit; compiles and runs the code | `java -version` |
| **Apache Maven** | 3.9.x | Build and dependency tool; runs the compile/test lifecycle | `mvn clean test` |
| **JUnit 5 (Jupiter)** | 5.10.2 | Unit-testing framework; the security tests you must make pass | `mvn test` |
| **SpotBugs** | 4.8.5.0 plugin | **SAST** (Static Application Security Testing): finds bug patterns in bytecode without running it | `mvn spotbugs:check` |
| **FindSecBugs** | 1.13.0 | SpotBugs plugin that adds ~140 *security* bug detectors (injection, path traversal, crypto misuse) | bundled via `mvn spotbugs:check` |
| **SpotBugs GUI** | (same plugin) | Interactive viewer for findings | `mvn spotbugs:gui` |

*SAST* = analysis of source/bytecode at rest (no execution). *DAST* (Dynamic Application Security Testing)
is the complement — probing the running app — and is previewed in later modules; it is not used here.

## Common pitfalls

- **Denylist instead of allowlist.** Filtering out `..` or `<script>` always loses to encoding tricks and
  cases you did not foresee. Define what is *valid* and reject the rest.
- **Validating in the UI only.** JavaScript validation improves UX but is trivially bypassed (the attacker
  talks to your endpoint directly). Server-side validation is the real control; client-side is a
  convenience.
- **Fail-open error handling.** `catch (Exception e) { return true; }` or returning a permissive default
  "so the feature keeps working" turns every error into a security hole. The error path should deny.
- **Trusting internal/first-party callers.** Data from another internal service, a cached value, or your
  own database can still be attacker-influenced. The trust boundary is about *origin of the data*, not the
  immediate caller.
- **Treating the OWASP Top 10 as a checklist of all risks.** It is an awareness ranking of common risks,
  not a complete standard. Passing "no Top 10 issues" is a floor, not a ceiling.
- **"Security later."** Deferring security to a hardening phase is the expensive path. Apply the
  principles while the code is being written — that is the whole shift-left argument.
- **Security by obscurity.** Hiding a button, obfuscating a parameter, or relying on a secret URL is not
  access control. Assume the attacker can read your client code and knows every endpoint.

## Detection and mitigation

Because this is a defensive course, detection and mitigation *is* the product. For secure coding, the
"detection" is finding the insecure pattern before it ships, and the "mitigation" is the secure refactor.
Three layers, from cheapest to most thorough:

**1. The secure-coding checklist (apply while writing and reviewing).** A short, repeatable set of
questions to run over any method that touches external data or a protected resource:

- [ ] **Trust boundary:** does any value here come from outside? If so, is it **validated with an
      allowlist** before use?
- [ ] **Output context:** is untrusted data being placed into HTML, SQL, a shell, a file path, or a log?
      Is it **encoded/parameterized for that exact context**?
- [ ] **Fail-safe default:** on unknown input, missing config, or an exception, does the code **deny**
      (fail closed) rather than allow?
- [ ] **Least privilege:** does this code (and its DB account / file permissions) have only the access it
      needs?
- [ ] **Complete mediation:** is authorization checked **here**, on the server, for **this** request — not
      just in the UI?
- [ ] **Secrets:** are passwords, keys, and tokens kept out of source code, logs, and error messages?
- [ ] **Errors/logging:** do error messages avoid leaking internals (stack traces, SQL, paths) to the
      user, while security-relevant events are logged safely? (Module 02.)
- [ ] **Which CIA leg** does a failure here threaten, and **which OWASP Top 10** category is it?

**2. SAST / linters (automated, in the build and IDE).** **SpotBugs** with the **FindSecBugs** plugin
scans your compiled bytecode for known-bad patterns — SQL injection, path traversal, weak crypto,
hard-coded passwords, and more — and reports them without running the program. Wire it into the Maven
build (`mvn spotbugs:check`) so a new security finding can **fail the build**, and run it in your IDE for
instant feedback. In the lab you will see FindSecBugs flag the `NoteStore` path-traversal pattern
(`PATH_TRAVERSAL_IN`) directly. SAST catches whole categories cheaply but has limits: **false positives**
(flagging safe code) and **false negatives** (missing logic-specific bugs like the fail-open access
check), which is why it does not replace the human layers.

**3. Code review (human, before merge).** A second developer reads the change with the checklist in hand.
Code review is the single most effective catch for *design and logic* flaws — such as the fail-open gate,
which no linter understands as a bug because the code is perfectly valid Java. In a Secure SDLC, the
combination is the mitigation: the checklist shapes how you write, SAST catches the mechanical patterns
automatically, and review catches the judgment calls. Each covers the others' blind spots — defense in
depth applied to the development process itself.

## Key takeaways

- Most vulnerabilities are ordinary coding decisions made without the adversarial question in mind. Secure
  coding is making that question a reflex.
- Sort every failure by the **CIA triad** (confidentiality / integrity / availability) to judge severity.
- The **core principles** — least privilege, fail-safe defaults, defense in depth, complete mediation,
  economy of mechanism, minimize attack surface — are the checklist behind almost every specific fix.
- At a **trust boundary**: *validate input* (allowlist) on the way in, *encode output* for its context on
  the way out. Injection flaws are output-context failures.
- The **OWASP Top 10** is the shared vocabulary of common web risks; most entries reduce to the principles
  above.
- Secure coding lives in a **Secure SDLC** and pays off by **shifting left** — the earlier a defect is
  caught, the cheaper it is.
- Detection = checklist + **SAST (SpotBugs/FindSecBugs)** + **code review**, layered, because each misses
  what the others catch. This module is an overview; each topic has a dedicated later module.

## Further reading

Public references only.

- **OWASP** — [OWASP Top 10](https://owasp.org/www-project-top-ten/); the
  [Secure Coding Practices Quick Reference Guide](https://owasp.org/www-project-secure-coding-practices-quick-reference-guide/);
  the [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/) (Input Validation, Injection
  Prevention, Access Control cheat sheets).
- **CERT Oracle Secure Coding Standard for Java** —
  [SEI CERT Oracle Coding Standard for Java](https://wiki.sei.cmu.edu/confluence/display/java) (rule-by-rule
  guidance with compliant/non-compliant Java examples).
- **CWE** — [Common Weakness Enumeration](https://cwe.mitre.org/), especially
  [CWE-22 Path Traversal](https://cwe.mitre.org/data/definitions/22.html),
  [CWE-284 Improper Access Control](https://cwe.mitre.org/data/definitions/284.html), and
  [CWE-20 Improper Input Validation](https://cwe.mitre.org/data/definitions/20.html).
- Saltzer & Schroeder, *The Protection of Information in Computer Systems* (1975) — the original statement
  of least privilege, fail-safe defaults, complete mediation, and economy of mechanism.
- Tool docs — [SpotBugs](https://spotbugs.github.io/) and
  [Find Security Bugs (FindSecBugs)](https://find-sec-bugs.github.io/).
