# Lab: Input Validation with Java

Course: SJD-100, Module 03 · Builds on Modules 01-02.

## Goal

Start from a tiny Java web app whose three endpoints **trust their input**, make each one misbehave with a
crafted-but-benign request, then **add robust server-side validation** so malicious inputs are rejected and
valid inputs still work. You prove each fix with the JUnit tests that ship with the app. This is a
**build-then-fix** lab: the app compiles and runs as given, and some security tests are **red** until you
fix the code.

The three flaws map to the weaknesses from `content.md`:

| Endpoint | Service | Flaw | CWE |
|----------|---------|------|-----|
| `GET /download?name=` | `FileVault` | Path traversal | CWE-22 |
| `GET /quote?item=&qty=` | `OrderService` | Array index + integer overflow | CWE-129 / CWE-190 |
| `POST /register` (JSON) | `RegistrationService` / `RegistrationRequest` | Missing format/length/range validation | CWE-20 |

## Requirements

All local, all pinned. No internet target, no attack against anyone else's system.

- **Temurin (Eclipse Adoptium) JDK 21 LTS** — `java -version` should report 21.
- **Apache Maven 3.9.x** — `mvn -version`.
- About 200 MB free for the Maven dependency cache (Javalin, Hibernate Validator, JUnit) on first build.
- The lab project: `input-validation-app/` (next to this README).
- Optional: `curl` (or any HTTP client) to drive the running app by hand.

First build downloads the pinned dependencies, then works offline:

```bash
cd input-validation-app
mvn -q clean test     # compiles and runs the tests (some will be RED — that is expected)
```

## The app, and how it is laid out

```
input-validation-app/
├── pom.xml                       # pinned JDK 21 + Javalin 6.3.0 + Hibernate Validator 8 + JUnit 5
├── top-secret.txt                # BENIGN marker, OUTSIDE the vault (traversal target)
├── vault/
│   ├── welcome.txt               # a file the /download endpoint is MEANT to serve
│   └── catalog.txt
└── src/
    ├── main/java/com/example/inputval/
    │   ├── App.java              # Javalin server: wires the 3 endpoints, runs on :7070
    │   ├── FileVault.java        # Exercise 1  (CWE-22)
    │   ├── OrderService.java     # Exercise 2  (CWE-129 / CWE-190)
    │   ├── RegistrationRequest.java  # Exercise 3 DTO (annotate these fields)
    │   ├── RegistrationService.java  # Exercise 3  (runs the validator)
    │   └── InvalidInputException.java
    └── test/java/com/example/inputval/
        ├── FileVaultTest.java
        ├── OrderServiceTest.java
        └── RegistrationServiceTest.java
```

### Request flow (trust boundary)

```
   curl / browser  ──HTTP──▶  Javalin (App.java)  ──▶  FileVault / OrderService / RegistrationService
   (UNTRUSTED)                 [ validate HERE, server-side, at the boundary ]
```

### Run it by hand (optional but recommended)

```bash
cd input-validation-app
mvn -q compile exec:java        # starts http://localhost:7070  (Ctrl-C to stop)
```

On the **unfixed** app, watch each flaw fire (benign inputs only):

```bash
# Exercise 1 — serves a file OUTSIDE the vault (path traversal)
curl "http://localhost:7070/download?name=welcome.txt"              # intended file  (OK)
curl "http://localhost:7070/download?name=../top-secret.txt"        # LEAK: marker file

# Exercise 2 — array index and integer overflow
curl "http://localhost:7070/quote?item=0&qty=3"                     # 2997  (OK)
curl "http://localhost:7070/quote?item=99&qty=1"                    # 500: array index blows up
curl "http://localhost:7070/quote?item=0&qty=999999999"            # wrong/overflowed total

# Exercise 3 — malformed registration accepted
curl -X POST "http://localhost:7070/register" -H 'Content-Type: application/json' \
     -d '{"username":"","email":"not-an-email","age":999}'          # 201 Created (should be 400)
curl -X POST "http://localhost:7070/register" -H 'Content-Type: application/json' \
     -d '{"username":"alice_01","email":"alice@example.com","age":30}'   # valid
```

## Exercises

Work in order; each is self-contained. **Only edit the service/DTO classes** — do not weaken the tests. A
fix is done when the stated tests pass **and** the valid-input behaviour still works. Run a single test
class with, e.g., `mvn -q test -Dtest=FileVaultTest`.

### Exercise 1 — Stop the path traversal (CWE-22)

**Scenario.** `FileVault.read(name)` resolves the request's `name` straight against the vault directory.
`name=../top-secret.txt` escapes the vault and leaks the benign marker file.

**Task.** Add server-side validation to `FileVault.read`: (a) an **allowlist** on the raw name (anchored
`matches()`, reject anything containing `..`), and (b) **canonicalization** as defense in depth — resolve
and `normalize()` the path, then confirm it still `startsWith` the normalized base directory. Reject with
`InvalidInputException`.

**Success condition.** All of `FileVaultTest` is green:
```bash
mvn -q test -Dtest=FileVaultTest
```
`servesFileInsideVault` still passes (valid input accepted) and `rejectsPathTraversal` +
`rejectsSlashesAndParentSegments` now pass (traversal, absolute paths, and nested `..` rejected). Running
the app, `GET /download?name=../top-secret.txt` returns **400**, while `name=welcome.txt` still returns the
file.

### Exercise 2 — Range-check the index and the quantity (CWE-129 / CWE-190)

**Scenario.** `OrderService.quote(item, qty)` indexes the price array with an unchecked `item` and
multiplies by an unchecked `qty` in `int` arithmetic, which wraps silently on overflow.

**Task.** In `OrderService.quote`, reject `item` outside `0 .. priceCents.length-1` (mind the off-by-one:
use `>= length`), reject `qty` outside `1 .. MAX_QTY`, and compute the total with
`Math.multiplyExact((long) priceCents[item], qty)`. Reject with `InvalidInputException`.

**Success condition.** All of `OrderServiceTest` is green:
```bash
mvn -q test -Dtest=OrderServiceTest
```
`quotesValidOrder` still returns `2997`; `rejectsOutOfRangeIndex`, `rejectsOverflowingQuantity`, and
`rejectsNonPositiveQuantity` now pass. Running the app, `?item=99&qty=1` and `?item=0&qty=999999999` both
return **400**, while `?item=0&qty=3` still returns `2997`.

### Exercise 3 — Validate the registration DTO with Bean Validation (CWE-20)

**Scenario.** `RegistrationService.register` already runs the Jakarta `Validator`, but `RegistrationRequest`
has **no constraints**, so every value is accepted.

**Task.** Add Jakarta Validation annotations to the `RegistrationRequest` fields (import
`jakarta.validation.constraints.*`):
- `username` — `@NotBlank`, `@Size(min = 3, max = 20)`, `@Pattern(regexp = "[a-z0-9_]+")`
- `email` — `@NotBlank`, `@Email`, `@Size(max = 254)`
- `age` — `@Min(13)`, `@Max(120)`

You do **not** change `RegistrationService`. (Note it also keeps one hand-written **semantic** check: a
duplicate username.)

**Success condition.** All of `RegistrationServiceTest` is green:
```bash
mvn -q test -Dtest=RegistrationServiceTest
```
`acceptsValidRegistration` still passes; `rejectsBlankUsername`, `rejectsBadUsernameFormatAndLength`,
`rejectsMalformedEmail`, and `rejectsOutOfRangeAge` now pass. Running the app, the malformed `POST /register`
returns **400** with the field reasons, while the valid body returns **201**.

### Exercise 4 — Prove the whole app validates, and scan it (SAST)

**Scenario.** You have fixed all three endpoints individually; now confirm the app as a whole and run the
static analyzer.

**Task.**
1. Run the full suite: `mvn -q clean test` — every test passes.
2. Run the SAST scan: `mvn -q spotbugs:check`. On the **unfixed** `FileVault`, Find Security Bugs reports a
   `PATH_TRAVERSAL_IN` finding; confirm your Exercise 1 fix clears it (or understand why a remaining finding
   is a false positive).
3. Re-run the app and re-issue the three malicious `curl` commands from above; each must now return a 4xx,
   and each valid request must still succeed.

**Success condition.** `mvn -q clean test` is fully green, `mvn -q spotbugs:check` reports no
path-traversal finding on your fixed code, and every malicious `curl` returns a 400/404 while every valid
one returns 200/201.

## Teardown / reset

- Stop the running app with `Ctrl-C`.
- `cd input-validation-app && mvn -q clean` removes `target/` (compiled output).
- To start the exercises over, discard your edits to the `src/main` files (e.g. `git checkout -- src/main`)
  so the deliberate flaws return. The `vault/` files and `top-secret.txt` are inputs — leave them in place.
