# Answers: Error Handling and Logging with Java

Course: SJD-100, Module 02

Worked solutions for [`../lab/`](../lab/). Try each exercise before reading.
All edits are in `src/main`; the tests are the specification and stay untouched.

Run `mvn test` after each exercise to watch the relevant test turn green.

---

## Exercise 1 — Stop logging the password (CWE-532)

**Diagnosis.** The first log line in `AuthService.authenticate` records the
password:

```java
log.info("Login attempt for user '{}' with password '{}'", username, password);
```

The password is sensitive data; a log is a low-trust, widely-copied place
(CWE-532). We want the *event*, not the secret.

**Fix.** Drop the password from the statement entirely. The success/failure
lines already record the account and outcome, so the "attempt" line is
redundant — remove it, or keep an attempt line that names only the user:

```java
public boolean authenticate(String username, String password) {
    boolean ok = password != null && password.equals(users.get(username));
    if (ok) {
        log.info("Authentication SUCCEEDED for user '{}'", username);   // Ex 2 adds neutralize()
    } else {
        log.warn("Authentication FAILED for user '{}'", username);
    }
    return ok;
}
```

**Why not just mask it?** Masking (`****`) is acceptable for a value you must
correlate on, but a password needs no correlation at all, so the simplest secure
choice is not to log it. Never log even a *failed* password — failed attempts
are often the real password mistyped.

**Verify.** `AuthServiceLoggingTest.doesNotLogPassword` passes;
`logsTheSecurityEvent` still passes because the account name is still logged.

---

## Exercise 2 — Neutralize log injection (CWE-117)

**Diagnosis.** `username` is untrusted. SLF4J's `{}` substitutes it but does not
strip control characters, so `"attacker\nINFO - ... SUCCEEDED for user 'admin'"`
becomes two log lines — a forged event (CWE-117).

**Fix, part A — implement `LogSafe.neutralize`:**

```java
public static String neutralize(String value) {
    if (value == null) {
        return "null";
    }
    return value.replaceAll("[\\r\\n]", "_")     // no line splitting
                .replaceAll("[\\p{Cntrl}]", "_"); // no other control chars
}
```

`\p{Cntrl}` is the regex class for ASCII control characters (which includes
`\r` and `\n`; the first replace is kept for clarity). Replacing with `_`
*neutralizes* the value. If you need the original text back, encode instead of
dropping (e.g. turn a newline into the two literal characters `\n`).

**Fix, part B — route untrusted values through it** in `AuthService`:

```java
String safeUser = LogSafe.neutralize(username);
if (ok) {
    log.info("Authentication SUCCEEDED for user '{}'", safeUser);
} else {
    log.warn("Authentication FAILED for user '{}'", safeUser);
}
```

**Dead end worth knowing.** Changing the Logback `pattern` in `logback.xml` does
**not** fix this. The layout controls fields *around* the message; it cannot
un-inject newlines that are already inside `%msg`. The fix must happen in code
before the value reaches the logger. (The better long-term answer is structured
JSON logging, where the encoder escapes the field for you — out of scope for
this 100-level lab, but noted in `content.md`.)

**Verify.** `AuthServiceLoggingTest.neutralizesLogInjection` passes (no captured
message contains a CR/LF), and Exercise 1 stays green.

---

## Exercise 3 — Fail securely on errors (CWE-209)

**Diagnosis.** `ApiError.toClientMessage` serializes the whole exception and
stack trace into the caller's response, leaking class names, paths and the
secret inside the exception message (CWE-209).

**Fix.** Split the two audiences — detail inward, generic message + reference id
outward:

```java
import java.util.UUID;

public String toClientMessage(Exception e) {
    String ref = UUID.randomUUID().toString();
    // Full detail, including the stack trace, server-side only.
    // NOTE: the exception is the LAST argument, not a {} placeholder -- that is
    // how SLF4J knows to print its stack trace.
    log.error("Unhandled error ref={}", ref, e);
    // Generic, safe message for the caller.
    return "An internal error occurred. Reference: " + ref;
}
```

**Reasoning at each decision point.**
- *Why a reference id?* It lets a user report the error and an operator find the
  matching log entry, with zero information value to an attacker.
- *Why `log.error(..., e)` and not `e.getMessage()` in the message?* Passing `e`
  as the trailing argument logs the full stack trace; putting `e` in a `{}`
  would only print its `toString()` and lose the trace.
- *Why not return `e.getMessage()` "just a little"?* Exception messages routinely
  contain secrets (the test embeds `password=hunter2`). Return nothing from the
  exception to the caller.

**Verify.** All three `ApiErrorTest` tests pass: `clientMessageHidesInternals`
(no secret/class/JDBC/stack frame in the client text), `clientMessageGivesAReference`
(the word "Reference" appears), and `fullDetailIsStillLoggedServerSide`
("hunter2" appears in a captured ERROR event).

---

## Exercise 4 — Close resources on the error path (try-with-resources)

**Diagnosis.** A plain `try` that calls `close()` at the end leaks the resource
whenever the body throws first.

**Fix — read with `try-with-resources`** (add to `ApiError` or a small class):

```java
import java.io.BufferedReader;
import java.nio.file.Files;
import java.nio.file.Path;

public String firstLine(Path path) throws java.io.IOException {
    try (BufferedReader r = Files.newBufferedReader(path)) {
        return r.readLine();
    }   // r.close() runs even if readLine() throws
}
```

**A test that proves the close** — use a custom `AutoCloseable` that records it,
and force an exception inside the block:

```java
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.Test;

class TryWithResourcesTest {

    static final class Probe implements AutoCloseable {
        boolean closed = false;
        @Override public void close() { closed = true; }
    }

    @Test
    void closesEvenWhenBodyThrows() {
        Probe p = new Probe();
        assertThrows(RuntimeException.class, () -> {
            try (Probe r = p) {
                throw new RuntimeException("boom");   // fails before any manual close()
            }
        });
        assertTrue(p.closed, "try-with-resources must close on the error path");
    }
}
```

**Verify.** The test passes. If you rewrite the method body as
`Probe r = p; throw ...; r.close();` (a plain `try` with close at the end), the
assertion fails — proving the point.

---

## Exercise 5 — Catch it with SAST and log review (detection)

**SAST.** Re-add the password to a log line, then:

```
mvn spotbugs:check     # build fails; FindSecBugs reports the finding
mvn spotbugs:gui       # inspect it visually
```

FindSecBugs flags sensitive data written to a log and other information-exposure
patterns. Revert the bug and `mvn spotbugs:check` passes. Caveat: SAST has false
negatives — a value laundered through enough helper methods can slip past the
taint analysis, so keep the JUnit tests and log review as well.

**Log review.** Capture a run's log and grep for things that must never appear:

```
grep -Ei 'password|passwd|pwd|secret|token|api[_-]?key|authorization|jdbc:' app.log
```

After the fixes this returns nothing. Also eyeball the file for any event that
spans more than one line where it should be one — the signature of CWE-117 log
forging. Wire both the grep and `mvn spotbugs:check` into CI so a regression
fails the pipeline.

---

## Self-check quiz

1. What is the difference between an *exception* and an *error response*, and why
   does it matter for security?
2. Name the three CWEs in this module and the one-line fix for each.
3. Why does putting a value in an SLF4J `{}` placeholder **not** prevent log
   injection?
4. In `log.error("ref={}", ref, e)`, what does the trailing `e` do, and what
   would change if you wrote `log.error("ref={} {}", ref, e)` instead?
5. Give two examples of data that must never be written to a log.
6. Why is logging a *failed* login's password just as dangerous as logging a
   successful one's?
7. What guarantee does `try-with-resources` give that a plain `try` ... `close()`
   does not?
8. Why is a random **reference id** a good thing to return to a caller on error?
9. Your logs show a password leak. Name two detection methods that would have
   caught it in CI.
10. Why can't you fix CWE-117 by editing the Logback `pattern` in `logback.xml`?

### Answers

1. An **exception** is internal program state describing a failure (for you, the
   developer); an **error response** is what a possibly hostile caller is told.
   The response must reveal far less — ideally a generic message + reference id —
   or you leak internals (CWE-209).
2. **CWE-209** information exposure via error message → generic message + logged
   detail; **CWE-532** sensitive data in logs → never log secrets/PII; **CWE-117**
   improper neutralization for logs → strip/encode CR/LF and control chars.
3. `{}` only substitutes the value into the message; it does not strip control
   characters, so an embedded newline still splits the line and forges an event.
4. The trailing `e` makes SLF4J print `e`'s **stack trace**. Written as a second
   `{}` placeholder, `e` would be substituted as plain `toString()` text and the
   stack trace would be lost.
5. Any two of: passwords, API keys/tokens, session IDs, full card numbers, other
   PII (emails tied to accounts, government IDs, health data).
6. A failed login is frequently the user's **real** password with a typo, so it
   leaks a working-or-nearly-working credential just the same.
7. It guarantees every declared `AutoCloseable` is `close()`d when the block
   exits **by any path**, including when the body throws — a plain try closes
   only if control reaches the `close()` call.
8. It lets a user quote the error and an operator find the matching log entry,
   while giving an attacker no information about the system internals.
9. A **SAST** scan (SpotBugs + FindSecBugs flagging sensitive-data-in-log) and a
   **log-review grep** for `password|token|secret|...`, both run in CI.
10. The pattern layout only formats the fields around `%msg`; it cannot remove
    newlines already inside the message. Neutralization must happen in code
    before the value is logged (or via a structured encoder).
