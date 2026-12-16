# Answers: Input Validation with Java

Course: SJD-100, Module 03. Worked solutions for every exercise in `lab/README.md`, with the reasoning at
each decision point and the dead ends worth knowing. Paths are relative to
`lab/input-validation-app/`.

> These are reference solutions. Small variations (a slightly different allowlist regex, a helper method)
> are fine as long as the stated success condition holds: malicious inputs rejected, valid inputs accepted,
> and the shipped tests green **without being weakened**.

---

## Exercise 1 — Stop the path traversal (CWE-22)

**File:** `src/main/java/com/example/inputval/FileVault.java`

```java
package com.example.inputval;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.regex.Pattern;

public class FileVault {

    private final Path baseDir;

    // Allowlist: letters, digits, dot, underscore, hyphen. No slashes, no "..".
    private static final Pattern SAFE_NAME = Pattern.compile("[A-Za-z0-9._-]+");

    public FileVault(Path baseDir) {
        this.baseDir = baseDir;
    }

    public String read(String name) throws IOException {
        // 1. Allowlist the RAW name. matches() is anchored: the WHOLE string
        //    must match, so "a/b", "/etc/x", and "..%2f" are all rejected.
        if (name == null || !SAFE_NAME.matcher(name).matches() || name.contains("..")) {
            throw new InvalidInputException("Invalid file name");
        }
        // 2. Defense in depth: canonicalize, then confirm containment.
        Path base = baseDir.toAbsolutePath().normalize();
        Path file = base.resolve(name).normalize();
        if (!file.startsWith(base)) {
            throw new InvalidInputException("File name escapes the vault");
        }
        return Files.readString(file);
    }
}
```

**Reasoning.**
- The **allowlist** (`matches()`) is anchored by definition — it requires the entire string to match, so a
  single bad character anywhere rejects the input. `[A-Za-z0-9._-]+` has no `/` and no way to express `..`
  as a path separator, and the explicit `contains("..")` closes the dotted-name case (`..` on its own
  matches the character class but is not a file name we want).
- **Canonicalization** (`normalize()`) collapses any `.`/`..` segments *before* the containment check, and
  `startsWith(base)` confirms the resolved file is still inside the vault. This is the layer that would
  still catch a traversal if someone later loosened the regex — two independent controls in one method.
- Rejecting throws `InvalidInputException`, so the handler maps it to a safe **400** (fail closed), never a
  stack trace (Module 02).

**Why the tests move:**
- `servesFileInsideVault` — `welcome.txt` passes the allowlist and stays in the vault. Still green.
- `rejectsPathTraversal` — `../top-secret.txt` contains `..` and a `/`: rejected. Was red (the old code
  returned the marker's contents, throwing nothing).
- `rejectsSlashesAndParentSegments` — `/etc/hostname` and `sub/../../top-secret.txt` both contain `/`:
  rejected by the allowlist before the file system is ever touched.

**Dead ends.**
- **Denylist only** (`if (name.contains("../")) reject;`) passes the literal case but fails
  `rejectsSlashesAndParentSegments` for `/etc/hostname`, and in general loses to `....//`, `%2e%2e%2f`, and
  absolute paths. The test is designed to catch a denylist.
- **Canonicalize without the allowlist.** The `startsWith` check alone works here, but relying on it as the
  *only* layer is brittle (a later refactor that reads via a symlink or a different API can slip past).
  Keep both.
- **`find()` instead of `matches()`.** `SAFE_NAME.matcher("../x").find()` returns `true` (it matches the
  `x`), so the traversal would be accepted. Use `matches()`.

---

## Exercise 2 — Range-check the index and the quantity (CWE-129 / CWE-190)

**File:** `src/main/java/com/example/inputval/OrderService.java`

```java
package com.example.inputval;

public class OrderService {

    private final int[] priceCents = { 999, 1499, 4999 };
    private static final int MAX_QTY = 1_000;

    public long quote(int item, int qty) {
        if (item < 0 || item >= priceCents.length) {   // CWE-129: valid index range
            throw new InvalidInputException("Unknown item");
        }
        if (qty < 1 || qty > MAX_QTY) {                 // CWE-190: bound the multiplier
            throw new InvalidInputException("Quantity out of range");
        }
        return Math.multiplyExact((long) priceCents[item], qty);
    }
}
```

**Reasoning.**
- The index check uses `>= priceCents.length`, not `> length`. `item == length` is **out of bounds** —
  getting this off-by-one wrong is itself the CWE-129 bug.
- Bounding `qty` to `[1, MAX_QTY]` rejects non-positive quantities (which would make a negative total) and
  keeps the product small enough that it cannot overflow. `Math.multiplyExact` is the belt-and-braces: if a
  product ever did exceed `long`, it throws `ArithmeticException` instead of wrapping silently.
- Casting to `long` *before* multiplying matters: `(long)(a * b)` casts after the `int` overflow already
  happened; `(long) a * b` (or `multiplyExact((long) a, b)`) promotes first.

**Why the tests move:**
- `quotesValidOrder` — `quote(0, 3)` = `999 * 3` = `2997`. Still green.
- `rejectsOutOfRangeIndex` — the old code threw `ArrayIndexOutOfBoundsException` (wrong type, test red); now
  it throws `InvalidInputException`. `-1` is rejected by the `< 0` half.
- `rejectsOverflowingQuantity` — `Integer.MAX_VALUE` exceeds `MAX_QTY`: rejected before any multiply.
- `rejectsNonPositiveQuantity` — `0` and `-5` are below `1`: rejected (the old code returned `0` and
  `-4995`).

**Dead ends.**
- **`long` cast without a range check.** `return (long) priceCents[item] * qty;` fixes the overflow but
  leaves CWE-129 (still crashes on `item=99`) and still returns negative totals for negative `qty`. Range
  checks are the actual requirement.
- **Catching `ArrayIndexOutOfBoundsException` and rethrowing.** It would pass `rejectsOutOfRangeIndex`, but
  using an exception for ordinary range control is slower, hides intent, and does nothing for the overflow
  or negative-quantity cases. Validate explicitly.

---

## Exercise 3 — Validate the registration DTO with Bean Validation (CWE-20)

**File:** `src/main/java/com/example/inputval/RegistrationRequest.java` (only the field declarations change)

```java
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

// ...

@NotBlank
@Size(min = 3, max = 20)
@Pattern(regexp = "[a-z0-9_]+")   // allowlist: lowercase, digits, underscore
private String username;

@NotBlank
@Email
@Size(max = 254)                  // RFC-practical maximum address length
private String email;

@Min(13)
@Max(120)
private int age;
```

`RegistrationService` is left unchanged — it already builds a `Validator`, calls `validator.validate(req)`,
and throws `InvalidInputException` when the violation set is non-empty. Adding the annotations is all that
is needed.

**Reasoning.**
- Each annotation is an **allowlist** for its field: `@Pattern` says what characters are allowed (not which
  are banned), `@Size`/`@Min`/`@Max` bound length and range, `@Email` enforces address syntax, `@NotBlank`
  rejects empty/whitespace. This is the **syntactic** layer, declared once on the DTO and reusable wherever
  the type is validated.
- The service keeps a hand-written duplicate-username check — **semantic** validation, a business rule no
  annotation can express. Both layers are needed; Bean Validation does not replace manual validation.
- Rejecting on a non-empty violation set is **fail closed**: malformed input never enters
  `registeredUsernames`.

**Why the tests move:** before the annotations, `validator.validate(req)` returns an empty set for every
input, so everything is accepted and all four rejection tests are red. With the annotations, each malformed
value produces a violation and the service throws. `acceptsValidRegistration` (`alice_01` /
`alice@example.com` / `30`) satisfies every constraint, so it stays green.

**Dead ends.**
- **`@Pattern(regexp = "[A-Za-z0-9_]+")`** (adding uppercase) accepts `Alice_01`, which the test
  `rejectsBadUsernameFormatAndLength` does not probe — but note the valid fixture is lowercase, so this
  still passes. Stick to the specified `[a-z0-9_]+` to match the brief exactly.
- **Validating by hand in the service and ignoring the DTO.** It works, but it throws away the point of the
  exercise (declarative, reusable constraints) and duplicates logic the framework gives you for free.
- **Forgetting the EL provider.** If you removed `org.glassfish:jakarta.el` from the POM, Hibernate
  Validator cannot build messages and `buildDefaultValidatorFactory()` fails at runtime. Leave the pinned
  dependency in place.

---

## Exercise 4 — Whole-app proof and SAST

1. **Full suite.** From `input-validation-app/`:
   ```bash
   mvn -q clean test
   ```
   All three test classes pass. If one is still red, re-read its failure: a weakened test (edited
   assertions) does not count — restore it and fix the source.

2. **SAST.**
   ```bash
   mvn -q spotbugs:check
   ```
   On the unfixed `FileVault`, Find Security Bugs raises `PATH_TRAVERSAL_IN` (tainted request data reaching
   `Files.readString`). After the Exercise 1 fix, the taint passes through your allowlist/containment check
   and the finding clears. SpotBugs does **not** flag the CWE-129/190 range flaws or the missing DTO
   constraints — those are logic/semantic issues only tests and review catch, which is exactly why the
   "Detection and mitigation" section layers checklist + SAST + review.

3. **Manual re-check.** Restart (`mvn -q compile exec:java`) and re-issue the malicious `curl` commands:
   ```bash
   curl -i "http://localhost:7070/download?name=../top-secret.txt"     # 400
   curl -i "http://localhost:7070/quote?item=99&qty=1"                 # 400
   curl -i "http://localhost:7070/quote?item=0&qty=999999999"         # 400
   curl -i -X POST localhost:7070/register -H 'Content-Type: application/json' \
        -d '{"username":"","email":"x","age":999}'                     # 400
   ```
   And confirm the valid requests still return `200`/`201`:
   ```bash
   curl -i "http://localhost:7070/download?name=welcome.txt"           # 200
   curl -i "http://localhost:7070/quote?item=0&qty=3"                 # 200, totalCents 2997
   curl -i -X POST localhost:7070/register -H 'Content-Type: application/json' \
        -d '{"username":"alice_01","email":"alice@example.com","age":30}'   # 201
   ```

---

## Self-check quiz

1. Why is client-side (JavaScript) validation not a security control?
2. Define allowlist and denylist validation. Which is the security default, and why?
3. What is the difference between syntactic and semantic validation? Give one example of each.
4. What does canonicalization mean for a file path, and which weakness does skipping it cause?
5. In `Pattern`, what is the difference between `matches()` and `find()`, and why does it matter for an
   allowlist?
6. Why is `(long)(a * b)` not a fix for integer overflow when `a` and `b` are `int`? What is a correct fix?
7. The index check `if (item > priceCents.length)` has a bug. What is it, and what is the correct condition?
8. Which validation layer do Bean Validation annotations cover, and which layer must still be written by
   hand?
9. Validation is "defense in depth, not the only defense." For SQL injection and XSS, where does the
   authoritative fix live, and in which later modules?
10. Name the three CWEs this module centres on and give a one-line description of each.

### Answers

1. The attacker never runs your JavaScript — they send raw HTTP with `curl`, a proxy, or a script. Client
   checks are for user experience; the authoritative check must be server-side at the trust boundary.
2. An **allowlist** accepts only known-good values (define what is valid, reject the rest); a **denylist**
   rejects known-bad values and accepts everything else. Allowlisting is the default: it rejects the inputs
   you never imagined, whereas a denylist always misses a case (encodings, Unicode, new tricks).
3. **Syntactic** = right shape: type, length, format, range (e.g. "`qty` is an integer in 1..1000").
   **Semantic** = makes sense for the operation given the state (e.g. "there is enough stock for `qty`").
   A value can be syntactically valid and semantically wrong.
4. Reducing a path with many representations (`a/./b`, `a/../b`, URL-encoded, absolute) to its single
   canonical form (`normalize()` / `toRealPath()`) **before** validating and using it. Skipping it causes
   **path traversal (CWE-22)** — you validate one string but act on a different resolved path.
5. `matches()` requires the **whole** string to match (anchored); `find()` matches **any substring**. An
   allowlist built with `find()` passes `../x` because the pattern matches the `x`, so the check silently
   has holes. Use `matches()`.
6. The `int * int` multiplication overflows and **wraps silently** *before* the cast, so the `long` just
   widens an already-wrong value. Correct: promote first — `(long) a * b` — and/or use
   `Math.multiplyExact`, which throws on overflow. Best of all, range-check the multiplier first.
7. It uses `>` where it should use `>=`: `item == priceCents.length` is out of bounds (valid indices are
   `0 .. length-1`). Correct: `if (item < 0 || item >= priceCents.length)`.
8. Annotations cover the **syntactic** layer (type/length/format/range: `@Size`, `@Pattern`, `@Email`,
   `@Min`/`@Max`, `@NotBlank`). **Semantic** / business rules (duplicate username, stock availability) must
   be written by hand.
9. The authoritative fix for SQL injection is **parameterized queries / prepared statements** (Module 08,
   *Using Databases*); for XSS it is **context-aware output encoding** (Module 04, *Output Encoding*).
   Input validation reduces the surface but does not replace these output-side controls.
10. **CWE-20** Improper Input Validation — the gateway weakness: input used without checking type/length/
    format/range/meaning. **CWE-22** Path Traversal — a file path built from untrusted input escapes its
    intended directory. **CWE-129** Improper Validation of Array Index — an index used without a range
    check (with **CWE-190**, Integer Overflow, the related silent-wraparound flaw).
