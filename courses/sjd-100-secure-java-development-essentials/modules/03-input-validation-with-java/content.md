# Input Validation with Java

Course: SJD-100, Module 03 · Level 100 (OSCC-SJD) · Builds on Module 01 (*Secure Coding Principles*) and
Module 02 (*Error Handling and Logging*). Assumes the course prerequisites: working knowledge of Java, and
basic HTML/JavaScript/CSS/SQL and HTTP.

> **Scope and honesty.** Module 01 introduced the **trust boundary** and the rule *validate input, encode
> output*. This module is the deep dive on the first half — **input validation**. We define what a valid
> value is, where that check belongs, and how to write it in Java (both by hand and with the Jakarta Bean
> Validation framework). To make the stakes concrete we show how *missing* validation sets up three
> classic problems — **path traversal**, an **array-index / integer-overflow** logic flaw, and a **format**
> flaw — and you fix each one in a tiny web app you run on your own machine. We stop at the point where
> validation would have blocked the attack. The attacks themselves — **SQL injection**, **cross-site
> scripting (XSS)**, and **output encoding** — are *output*-side problems with their own later modules
> (04 *Output Encoding*, 08 *Using Databases*). Input validation is **defense in depth**, never the only
> defense: it reduces the attack surface and stops obviously bad data early, but the authoritative fix for
> injection is parameterization and context-aware encoding at the output edge. Everything here runs
> locally; there is no remote target. The only "attack" is sending your own app a crafted request and
> watching it misbehave, using a benign marker file you placed yourself.

## Learning objectives

By the end of this module you should be able to:

1. Define **input validation** and explain **where** it must happen (server-side, at every trust boundary)
   and why client-side checks are a usability feature, not a security control.
2. Distinguish **allowlist** (accept-known-good) from **denylist** (reject-known-bad) validation and explain
   why allowlisting is the default for security.
3. Distinguish **syntactic** validation (type, length, format, range) from **semantic** validation
   (business-rule plausibility) and give a Java example of each.
4. Explain **canonicalization** — why a value must be reduced to its single canonical form *before* it is
   validated — and show how skipping it enables **path traversal (CWE-22)**.
5. Validate **type, length, format, and range** in Java both manually and with **Jakarta Bean Validation /
   Hibernate Validator** annotations, and know when to reach for each.
6. Build, run, and refactor a small JDK 21 / Maven / Javalin web app: start from endpoints that trust their
   input, add robust validation, and prove with JUnit tests that malicious inputs are **rejected** and
   valid inputs are still **accepted**.

## Background

### What input validation is (and is not)

**Input validation** is the act of checking that a piece of data entering your program matches what the
program expects — in **type**, **length**, **format**, **range**, and **meaning** — and **rejecting** it if
it does not, *before* the data is used. It is the enforcement of the first trust-boundary rule from Module
01: data arriving from outside is untrusted until checked.

Two things input validation is **not**:

- It is **not output encoding.** Validation decides whether to *accept* a value; encoding decides how to
  *safely represent* an accepted value in a particular output context (HTML, SQL, a shell, a file path).
  A username like `O'Brien` is perfectly valid input, yet still must be encoded/parameterized before it
  goes into a SQL query or an HTML page. Confusing the two leads people to "validate away" injection by
  stripping quotes — which breaks legitimate data and still misses the real fix. Injection is solved at the
  output edge (Modules 04 and 08); validation is the *first* layer, not the *only* one.
- It is **not a replacement for authorization or business logic.** "Is this a well-formed account number?"
  is validation. "Is this account number *this user's* account?" is authorization (Module 01, complete
  mediation). Both are needed.

### Where validation belongs: server-side, at the boundary

A browser can run JavaScript that checks a form before it is submitted. That is good for **user
experience** — instant feedback, fewer round trips — but it is **worthless as a security control**, because
an attacker does not use your browser. They send raw HTTP requests with `curl`, a proxy, or a script, and
your JavaScript never runs. The authoritative check must live on the **server**, at the **trust boundary**
where untrusted data first reaches trusted code:

```
      CLIENT (untrusted)                        SERVER (your trusted code)
  ┌───────────────────────┐                ┌──────────────────────────────────┐
  │ browser form + JS      │   HTTP req     │  [ VALIDATE here — authoritative ]│
  │ (UX only, bypassable) ─┼───────────────▶│            │                      │
  │ curl / proxy / script ─┼───────────────▶│            ▼                      │
  └───────────────────────┘                │       business logic              │
                                            └──────────────────────────────────┘
                                          trust boundary: validate everything
                                          that crosses it, every time
```

Validate at the point of **entry into trusted code**, and validate **again** at any inner boundary a value
crosses (another service, a job that reads from a queue, a value re-read from the database that a user once
influenced). Validation is about the **origin** of the data, not the identity of the immediate caller.

### Allowlist vs denylist

There are two ways to write a check, and the choice matters more than almost anything else in this module:

- **Allowlist (accept-known-good, also "positive" validation).** Define exactly what a *valid* value looks
  like and reject everything else. *"A username is 3–20 characters of `[a-z0-9_]`."* Anything that does not
  match is rejected — including inputs you never thought of.
- **Denylist (reject-known-bad, "negative" validation).** List the bad things and reject those; accept the
  rest. *"Reject the string `../`."*

**Allowlisting is the security default.** A denylist is a bet that you have thought of every bad input, and
you have not: attackers use encodings, mixed cases, Unicode look-alikes, and representations you never
imagined. The classic failure is "block `../`", which is trivially beaten by `....//`, URL-encoded `%2e%2e%2f`,
or an absolute path. An allowlist inverts the burden of proof: the input must *prove it is good* to be
accepted. Denylists have a place as an *extra* layer (defense in depth) and for logging known attack
signatures, but never as the primary control.

### Syntactic vs semantic validation

Validation happens at two depths, and you need both:

- **Syntactic validation** — is the value the right *shape*? Correct **type** (an integer, not the word
  "ten"), **length** (≤ 20 characters), **format** (matches an email or date pattern), and **range** (a
  month is 1–12, a quantity is 1–1000). Syntactic checks are generic and reusable, and Bean Validation
  annotations express them neatly.
- **Semantic validation** — does the value make *sense* for this operation, given the rest of the state?
  The quantity is a valid integer in range (syntactic) *and* there is enough stock to fulfil it (semantic);
  the date is well-formed (syntactic) *and* not in the past for a booking (semantic). Semantic rules are
  business logic and usually must be written by hand.

A value can be perfectly syntactic and still semantically wrong, so passing the format check is necessary
but not sufficient.

### Canonicalization: validate the *canonical* form

**Canonicalization** (sometimes "normalization") is reducing a value with many possible representations to
its **single canonical form** before you inspect it. The same file can be named `notes/a.txt`,
`notes/./a.txt`, `notes/b/../a.txt`, or `/home/app/notes/a.txt`; the same character can be written as a raw
byte, a URL escape (`%2e`), or a Unicode equivalent. If you validate the *raw* input but then *use* a
different (resolved) form, your check guarded a value the program never actually acted on — a
**time-of-check to time-of-use** mismatch.

> **Rule: canonicalize first, then validate, then use — and validate the canonical value, not the raw one.**

For file paths in Java this means: resolve the path and call `Path.normalize()` (which collapses `.` and
`..`) and/or `toRealPath()`, then confirm the result is still inside the directory you intended with
`startsWith(baseDir)`. Skipping canonicalization is the root cause of **path traversal (CWE-22)**, which you
will trigger and fix in the lab.

### Validating type, length, format, range in Java

The four syntactic dimensions, with the idiomatic Java tool for each:

| Dimension | Question | Idiomatic Java | Failure if skipped |
|-----------|----------|----------------|--------------------|
| **Type** | Is it the right kind of value? | `Integer.parseInt` in a `try/catch`; never trust a raw string to *be* a number | `NumberFormatException`; logic run on garbage |
| **Length** | Is it within size bounds? | `s.length()`; reject before processing | Denial of service, buffer/field overflow, log flooding |
| **Format** | Does it match the expected pattern? | `java.util.regex.Pattern` **anchored** with `matches()`; or `@Pattern`/`@Email` | Malformed data reaches a parser/sink |
| **Range** | Is the number within allowed bounds? | explicit `if (n < MIN || n > MAX)`; or `@Min`/`@Max` | **Array-index (CWE-129)** and **integer-overflow (CWE-190)** flaws |

Two Java-specific traps:

- **Regex anchoring.** `Pattern.matcher(s).matches()` requires the *whole* string to match; `find()` matches
  any substring. Using `find()` (or an unanchored `^...` without `$`) is a common way an allowlist regex
  silently becomes a denylist with holes. Prefer `matches()`.
- **Integer range and overflow.** Java `int` arithmetic **wraps silently** on overflow — `Integer.MAX_VALUE
  + 1` is a large negative number, no exception. A `price * quantity` that never range-checks `quantity`
  can wrap to a negative or tiny total (a logic/pricing flaw). Range-check first, and compute in `long` or
  with `Math.multiplyExact` (which throws on overflow) when a product could be large.

### Manual validation vs Bean Validation (Jakarta Validation / Hibernate Validator)

You can validate two ways in Java, and a real app uses both:

- **Manual validation** — plain `if` checks, `Objects.requireNonNull`, `parseInt`, regex `matches()`,
  throwing on failure. Full control; ideal for canonicalization, semantic rules, and one-off checks.
- **Bean Validation** — the **Jakarta Validation** standard (`jakarta.validation`, formerly "JSR 380 / Bean
  Validation"), implemented by the reference engine **Hibernate Validator**. You annotate the fields of a
  data object (a DTO) with declarative constraints and let a `Validator` enforce them:

```java
public class RegistrationRequest {
    @NotBlank
    @Size(min = 3, max = 20)
    @Pattern(regexp = "[a-z0-9_]+")   // allowlist: lowercase, digits, underscore
    private String username;

    @NotBlank @Email
    private String email;

    @Min(13) @Max(120)
    private int age;
    // getters/setters...
}
```

```java
try (ValidatorFactory f = Validation.buildDefaultValidatorFactory()) {
    Validator validator = f.getValidator();
    Set<ConstraintViolation<RegistrationRequest>> violations = validator.validate(req);
    if (!violations.isEmpty()) {
        throw new InvalidInputException(violations); // reject, fail closed
    }
}
```

Bean Validation shines for the *syntactic* layer: the constraints are declarative, reusable across layers
(the same annotations drive form, API, and persistence checks), and self-documenting. Note that each
constraint is itself an **allowlist** (`@Pattern`, `@Size`, `@Min`/`@Max`). It does **not** replace manual
validation for canonicalization or semantic rules — use both.

### How missing validation enables injection and logic flaws (preview)

Missing validation is **CWE-20, Improper Input Validation** — a broad weakness that acts as the *gateway*
to many specific ones. In the lab you will see three:

- **Path traversal — CWE-22.** A file name taken from the request and used to build a path, with no
  allowlist and no canonicalization, lets `../` escape the intended directory.
- **Improper validation of array index — CWE-129** (and its cousin **integer overflow, CWE-190**). An index
  or quantity used in arithmetic/array access without a range check causes out-of-bounds access or silent
  wraparound into a wrong (often negative) result.
- **Format flaw — CWE-20.** A field used without a format/length check accepts control characters,
  over-long strings, and malformed values that downstream code chokes on or misuses.

Validation also *reduces the surface* for the injection attacks covered later: an allowlisted integer ID
cannot carry a SQL payload, and a length-limited, format-checked field cannot carry a 10 KB script tag. But
remember the honesty note — the authoritative fix for SQLi and XSS is **parameterization and output
encoding** (Modules 04 and 08). Validation is the first layer of defense in depth, not a substitute for the
output-side control.

## Technique walkthroughs

Each walkthrough is **vulnerable code → why it is risky → the secure fix**, matching an endpoint in the lab
app. Build and run the app first to watch it misbehave, then apply the fix and prove it with the tests.

### Walkthrough 1 — Path traversal: canonicalize, then allowlist (CWE-22)

**Vulnerable code.** A `GET /download?name=<file>` endpoint serves a file from a vault directory:

```java
public String read(String name) throws IOException {
    Path file = baseDir.resolve(name);     // name comes straight from the request
    return Files.readString(file);
}
```

**Why it is risky.** `name` crosses the trust boundary and decides *which file is read*, with no validation
and no canonicalization. `name=../top-secret.txt` resolves to a file **outside** the vault, so a request for
`GET /download?name=../top-secret.txt` leaks it. This is **path traversal (CWE-22)**, a **confidentiality**
failure. A denylist that blocks `../` is not enough — `....//`, `%2e%2e%2f`, or an absolute path all slip
past it.

**Secure fix.** Allowlist the name *and*, as defense in depth, canonicalize the resolved path and confirm it
stays inside the base directory:

```java
private static final Pattern SAFE_NAME = Pattern.compile("[A-Za-z0-9._-]+");

public String read(String name) throws IOException {
    // 1. Allowlist the raw name (anchored matches(): whole string must match).
    if (name == null || !SAFE_NAME.matcher(name).matches() || name.contains("..")) {
        throw new InvalidInputException("Invalid file name");
    }
    // 2. Canonicalize, then confirm containment (defense in depth).
    Path base = baseDir.toAbsolutePath().normalize();
    Path file = base.resolve(name).normalize();
    if (!file.startsWith(base)) {
        throw new InvalidInputException("File name escapes the vault");
    }
    return Files.readString(file);
}
```

The allowlist stops the bad name early; the `normalize()` + `startsWith(base)` check would still catch a
traversal if the regex were later loosened. Two layers, one method — defense in depth. (Module 01 previewed
this on `NoteStore`; here it is the full technique, at the HTTP edge, with canonicalization made explicit.)

### Walkthrough 2 — Range and overflow: validate index and quantity (CWE-129 / CWE-190)

**Vulnerable code.** A `GET /quote?item=<i>&qty=<q>` endpoint prices an order from a fixed catalog:

```java
private final int[] priceCents = { 999, 1499, 4999 };   // 3 products

public long quote(int item, int qty) {
    return (long) (priceCents[item] * qty);   // no range check anywhere
}
```

**Why it is risky.** Two unvalidated numbers feed arithmetic and an array access:

- `item` indexes the array with **no range check** — `item=9` throws `ArrayIndexOutOfBoundsException`
  (an availability/robustness failure), and in code that does its own offset math a bad index can read or
  write the wrong element. This is **CWE-129, Improper Validation of Array Index**.
- `qty` is unbounded, and `priceCents[item] * qty` is an **`int` multiplication**. A large `qty` makes the
  product **overflow and wrap silently** (Java does not throw) to a negative or tiny number — the `(long)`
  cast happens *after* the damage. A negative `qty` yields a negative total. Either way the customer is
  charged the wrong amount: a pricing **logic flaw**, **CWE-190, Integer Overflow or Wraparound**.

**Secure fix.** Range-check both inputs (fail closed) and compute without overflow:

```java
private static final int MAX_QTY = 1_000;

public long quote(int item, int qty) {
    if (item < 0 || item >= priceCents.length) {         // CWE-129: valid index range
        throw new InvalidInputException("Unknown item");
    }
    if (qty < 1 || qty > MAX_QTY) {                       // CWE-190: bound the multiplier
        throw new InvalidInputException("Quantity out of range");
    }
    return Math.multiplyExact((long) priceCents[item], qty);  // throws, never wraps
}
```

The index check must use `>= length` (not `> length`) — an off-by-one here *is* the bug. `Math.multiplyExact`
turns any residual overflow into an exception instead of a silently wrong price. Note the parsing step
feeding this (turning the query string into an `int`) is itself a **type** check that must `try/catch`
`NumberFormatException` and reject non-numeric input.

### Walkthrough 3 — Format and length: Bean Validation on a DTO (CWE-20)

**Vulnerable code.** A `POST /register` endpoint binds a JSON body to a DTO and uses it directly:

```java
public void register(RegistrationRequest req) {
    accounts.add(req);          // no checks: any username, email, age accepted
}
```

**Why it is risky.** Nothing constrains **type, length, format, or range**. The endpoint accepts an empty or
10 KB username, control characters and newlines (which can later forge log lines — Module 02, CWE-117, or
break a downstream parser), a malformed email, and an absurd age. This is **CWE-20, Improper Input
Validation** at the field level — the malformed data is now inside your trusted state, ready to cause
trouble wherever it is next used.

**Secure fix.** Declare each field's valid shape with Bean Validation annotations (each an allowlist) and
reject on any violation:

```java
public class RegistrationRequest {
    @NotBlank @Size(min = 3, max = 20) @Pattern(regexp = "[a-z0-9_]+")
    private String username;
    @NotBlank @Email @Size(max = 254)
    private String email;
    @Min(13) @Max(120)
    private int age;
    // getters/setters
}

public void register(RegistrationRequest req) {
    Set<ConstraintViolation<RegistrationRequest>> v = validator.validate(req);
    if (!v.isEmpty()) {
        throw new InvalidInputException(v);   // fail closed: reject malformed input
    }
    accounts.add(req);
}
```

`@Size`/`@Pattern` bound length and format, `@Email` enforces the address syntax, `@Min`/`@Max` bound the
range, and `@NotBlank` rejects empty/whitespace. The business rule "this email is not already registered" is
**semantic** validation and stays as a hand-written check — Bean Validation covers the syntactic layer, not
the business layer.

## Tools reference

The lab uses a minimal, fully pinned toolchain so the build is reproducible on any machine.

| Tool | Version (pinned) | What it is / key use | One-line example |
|------|------------------|----------------------|------------------|
| **Temurin JDK** | 21 (LTS) | Eclipse Adoptium build of the JDK; compiles and runs the app | `java -version` |
| **Apache Maven** | 3.9.x | Build and dependency tool | `mvn clean test` |
| **Javalin** | 6.3.0 | Tiny web framework (embedded Jetty); exposes the three endpoints | `mvn compile exec:java` or run `App` |
| **Jakarta Validation API** | 3.0.2 | The Bean Validation standard you annotate against | `@NotBlank`, `@Size`, `@Pattern` |
| **Hibernate Validator** | 8.0.1.Final | Reference engine that enforces the annotations | `validator.validate(req)` |
| **Glassfish Jakarta EL** | 4.0.2 | Expression Language impl Hibernate Validator needs at runtime | (transitive, for messages) |
| **JUnit 5 (Jupiter)** | 5.10.2 | Test framework; the security tests you must make pass | `mvn test` |
| **SpotBugs + FindSecBugs** | 4.8.5.0 / 1.13.0 | **SAST**: flags `PATH_TRAVERSAL_IN` and related patterns | `mvn spotbugs:check` |

Key regex/validation methods: `Pattern.matcher(s).matches()` (anchored, whole-string — the allowlist
idiom), `Path.normalize()` and `Path.startsWith()` (canonicalization + containment), `Math.multiplyExact`
(overflow-checked arithmetic), `Integer.parseInt` in a `try/catch` (type check).

## Common pitfalls

- **Denylist instead of allowlist.** Blocking `../` or `<script>` always loses to an encoding or case you
  did not foresee. Define what is valid and reject the rest.
- **Validating the raw value, using the resolved one.** Skipping canonicalization means your check guarded a
  string the program never acted on. Canonicalize first, then validate, then use.
- **`find()` instead of `matches()`.** `find()` matches a *substring*, so `"../../etc/passwd".find(someRegex)`
  can pass a check you meant to anchor. Use `matches()` (or anchor with `^...$`).
- **Client-side validation as the control.** JavaScript checks are UX; the attacker bypasses them with
  `curl`. The server-side check is the real one.
- **Forgetting integer overflow.** Java `int` wraps silently; no exception. Range-check multipliers and use
  `long`/`Math.multiplyExact` for products that can grow.
- **Off-by-one on index checks.** `index > length` admits `index == length`, which is out of bounds. The
  valid range is `0 <= index < length`.
- **"Validation fixes injection."** It reduces the surface, but SQLi/XSS are solved at the output edge with
  parameterization and encoding (Modules 04, 08). Treat validation as the first layer, not the last.
- **Fail-open validation.** A validator that returns `true` on an exception, or whose "reject" path is an
  empty `catch`, is worse than none. Reject = fail closed (Module 01).
- **Over-strict rules that break real data.** Rejecting apostrophes in names, plus-addressing in emails, or
  non-ASCII letters frustrates real users and pushes developers to disable validation. Allowlist the real
  grammar of the field, not an imagined ASCII-only subset.

## Detection and mitigation

Because this is a defensive course, detection and mitigation is the product. The weakness family here is
**CWE-20 (Improper Input Validation)**, with the specific children **CWE-22 (Path Traversal)** and
**CWE-129 (Improper Validation of Array Index)** (plus the closely related **CWE-190, Integer Overflow**).
Three layers, cheapest first:

**1. Centralize and standardize validation (design + code).** Scattered, ad-hoc `if` checks are where bugs
hide — one endpoint validates, the next forgets. Make validation a *consistent, visible layer*:

- Define each field's valid shape **once** — a Bean Validation-annotated DTO, or a shared
  `Validators`/`InputValidator` utility — and reuse it everywhere that field enters the system. One
  definition means one place to review and one place to fix.
- Validate at the **boundary**, as the first thing a handler does, and **fail closed**: on any violation,
  reject with a safe, non-leaky error (Module 02) and do not proceed.
- Default to **allowlists**; canonicalize before validating; range-check every number used in arithmetic or
  as an index; bound every length. Keep **semantic** checks next to the business logic they belong to.
- Apply **defense in depth**: validation is the first layer, but keep the output-side controls
  (parameterized queries, output encoding — Modules 04, 08) regardless, because validation can be loosened
  or bypassed.

**2. SAST / linters (automated, in the build and IDE).** **SpotBugs** with the **FindSecBugs** plugin scans
your compiled bytecode for input-validation sinks without running the app — it flags `PATH_TRAVERSAL_IN`
when request data reaches a `Path`/`File`, and related tainted-data patterns. Wire `mvn spotbugs:check` into
the build so a new finding **fails the build**, and run it in the IDE for instant feedback. SAST catches the
mechanical patterns (a raw request value reaching a file API) cheaply, but it cannot judge *semantic* rules
or whether your range bound is correct — hence the human layer.

**3. Code review (human, before merge).** A reviewer with the checklist asks, for every value crossing the
boundary: *Is it validated here, server-side, with an allowlist? Is it canonicalized before the check? Are
type, length, format, and range all covered? Does an invalid value fail closed?* Review is the only layer
that catches logic-specific flaws a linter cannot — an off-by-one index check, a missing overflow guard, a
semantic rule left out. Checklist + SAST + review together are the mitigation: each covers the others' blind
spots — defense in depth applied to development itself.

## Key takeaways

- **Input validation** checks that incoming data matches the expected type, length, format, range, and
  meaning, and **rejects** it otherwise — the enforcement of the trust-boundary "validate input" rule.
- It must be **server-side, at the boundary, every time**. Client-side checks are UX, not security.
- Prefer **allowlists** (accept-known-good) over **denylists** (reject-known-bad): an allowlist rejects the
  inputs you never imagined.
- Do both **syntactic** (type/length/format/range) and **semantic** (business-rule) validation; passing the
  format check is necessary, not sufficient.
- **Canonicalize first, then validate, then use** — and validate the canonical form. Skipping this is the
  root of path traversal (CWE-22).
- Range-check numbers used as indexes or multipliers (CWE-129), and remember Java `int` **overflows
  silently** (CWE-190) — compute with `long` / `Math.multiplyExact`.
- Use **Bean Validation (Jakarta Validation / Hibernate Validator)** for the declarative syntactic layer and
  **manual** validation for canonicalization and semantics. Each annotation is itself an allowlist.
- Missing validation is **CWE-20**, the gateway weakness. Validation is the **first** layer of defense in
  depth; injection is still fixed at the output edge (Modules 04, 08).
- Mitigation = **centralized validation** + **SAST (SpotBugs/FindSecBugs)** + **code review**, layered.

## Further reading

Public references only.

- **OWASP** — [Input Validation Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html);
  [Path Traversal](https://owasp.org/www-community/attacks/Path_Traversal);
  [Mass Assignment Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html);
  the [OWASP Top 10](https://owasp.org/www-project-top-ten/) (A03 Injection, A04 Insecure Design).
- **CWE** — [CWE-20 Improper Input Validation](https://cwe.mitre.org/data/definitions/20.html),
  [CWE-22 Path Traversal](https://cwe.mitre.org/data/definitions/22.html),
  [CWE-129 Improper Validation of Array Index](https://cwe.mitre.org/data/definitions/129.html),
  [CWE-190 Integer Overflow or Wraparound](https://cwe.mitre.org/data/definitions/190.html).
- **CERT** — [SEI CERT Oracle Coding Standard for Java](https://wiki.sei.cmu.edu/confluence/display/java),
  especially IDS (input validation and data sanitization) and NUM (numeric types, overflow) rules.
- **Jakarta / Hibernate** — [Jakarta Validation specification](https://jakarta.ee/specifications/bean-validation/3.0/)
  and the [Hibernate Validator reference guide](https://hibernate.org/validator/documentation/).
- **Framework** — [Javalin documentation](https://javalin.io/documentation).
- **Tools** — [SpotBugs](https://spotbugs.github.io/) and
  [Find Security Bugs](https://find-sec-bugs.github.io/).
