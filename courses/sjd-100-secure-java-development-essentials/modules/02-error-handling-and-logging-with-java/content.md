# Error Handling and Logging with Java

Course: SJD-100, Module 02 · Level 100 (beginner; every term is defined)

Module 01 taught the mindset: trust boundaries, fail securely, least privilege,
defence in depth. This module applies two of those principles to the two places
where a program talks about things going wrong: the **error messages** it hands
back to a caller, and the **log entries** it writes for operators. Both are easy
to get wrong in a way that leaks secrets or lets an attacker rewrite the record.

## Learning objectives

By the end of this module you should be able to:

1. Explain the difference between an *exception* (an error inside the program)
   and an *error response* (what a caller is told), and why the second must
   reveal far less than the first.
2. Write exception handling that **fails securely**: `try`/`catch`/`finally`
   and `try-with-resources` that always release resources and never leak
   internal detail to the caller (CWE-209).
3. Decide what a security log *should* record for an event, and identify data
   that must **never** be logged: passwords, tokens, and other secrets or PII
   (CWE-532).
4. Explain and prevent **log injection / log forging**: neutralizing untrusted
   input so it cannot forge or split a log line (CWE-117).
5. Use SLF4J with Logback correctly: the facade/implementation split,
   parameterized messages, and log levels for security events.
6. Review logs and run a SAST tool to catch these flaws before they ship.

## Background

### Vocabulary (100-level)

- **Exception:** a Java object (a subclass of `Throwable`) that represents
  something going wrong at runtime — a missing file, a failed database
  connection, a bad argument. Code `throw`s one and other code `catch`es it.
- **Stack trace:** the list of method calls that were in progress when an
  exception was thrown, e.g. `at com.example.Db.connect(Db.java:42)`. Useful to
  a developer; a gift to an attacker, because it reveals class names, file
  paths, line numbers and library versions.
- **Error response:** the message a *caller* receives — an HTTP body, a console
  line, an API field. The caller may be an attacker, so this is an output on a
  trust boundary (Module 01).
- **Log:** an append-only record of events the program writes for operators and
  auditors. A **security event** is a log entry about something security-
  relevant: a login success or failure, an access-control denial, a
  configuration change.
- **Sensitive data:** information that causes harm if disclosed — credentials
  (passwords, API keys, tokens, session IDs), and **PII** (Personally
  Identifiable Information: names tied to accounts, emails, government IDs,
  payment data, health data).
- **Logging facade vs implementation:** **SLF4J** (Simple Logging Facade for
  Java) is the API you write code against; **Logback** is the engine that
  actually formats and writes the lines at runtime. You code to the facade so
  the engine can be swapped without touching your code.
- **CWE (Common Weakness Enumeration):** a public catalogue of software
  weakness types, each with an ID. Three matter here: **CWE-209** (information
  exposure through an error message), **CWE-532** (insertion of sensitive
  information into a log file), **CWE-117** (improper output neutralization for
  logs).

### Two trust boundaries, two mistakes

```
            +----------------------+
  caller -->|   your application   |--> log file / console
 (maybe an  |  (exceptions happen   |   (read by operators,
  attacker) |   inside here)        |    SIEM, auditors)
            +----------------------+
                 |            |
     error response          log entry
     must reveal LITTLE      must OMIT secrets and
     (CWE-209)               must NEUTRALIZE input (CWE-532, CWE-117)
```

The same failure flows two ways. Outward, to the caller, you must say *little*.
Inward, to the log, you must say *enough to debug* — but without secrets and
without trusting the text an attacker supplied.

### What "fail securely" means for errors

Failing securely (Module 01) means that when something breaks, the program ends
up in a safe, closed state and tells the outside world as little as possible.
For error handling that is three habits:

1. **Catch narrowly, where you can act.** Catch the specific exception you can
   do something about; let the rest propagate to one central handler.
2. **Separate the two audiences.** Log the full detail for operators; return a
   short, generic message plus a **reference id** to the caller.
3. **Always release resources.** Use `try-with-resources` (or `finally`) so
   files, sockets and database connections close even on the error path.

## Technique walkthroughs

Each walkthrough shows the **vulnerable** pattern, the **risk**, and the
**secure fix**, against the lab app in `lab/error-logging-app`.

### 1. Verbose error exposes internals (CWE-209)

**Vulnerable.** A caught exception is turned straight into the caller's message:

```java
public String toClientMessage(Exception e) {
    StringWriter sw = new StringWriter();
    e.printStackTrace(new PrintWriter(sw));
    return "Internal error: " + e + System.lineSeparator() + sw;   // leaks everything
}
```

**Why it works for the attacker.** The returned text names your classes, file
paths and line numbers, the library versions in the trace, and — very often —
a secret embedded in the exception message itself (a JDBC URL with a password,
a file path, a token). It is free reconnaissance and sometimes a direct secret
leak. This is also why you must never show a raw stack trace page in production.

**Secure fix.** Log the detail inward, return a generic message plus a
reference id outward:

```java
public String toClientMessage(Exception e) {
    String ref = UUID.randomUUID().toString();
    log.error("Unhandled error ref={}", ref, e);     // full detail + stack, server-side only
    return "An internal error occurred. Reference: " + ref;
}
```

The caller gets nothing useful to an attacker; an operator can grep the log for
`ref=` to find the full trace. Passing the exception as the **last** argument to
an SLF4J call logs its stack trace — do **not** put `e` in a `{}` placeholder.

### 2. Logging a password (CWE-532)

**Vulnerable.** The login path records the submitted password:

```java
log.info("Login attempt for user '{}' with password '{}'", username, password);
```

**Why it is a risk.** Logs are copied widely — to files, to a central SIEM, to
backups, to the terminals of everyone with read access. A password (or token,
API key, session id, card number, or other PII) in a log is a secret sitting in
many low-trust places at once, often for years. Logging a *failed* password is
just as bad: failures are frequently a user's real password with a typo.

**Secure fix.** Never log the credential. Log the *event*, identified by the
account, not the secret:

```java
log.info("Authentication SUCCEEDED for user '{}'", LogSafe.neutralize(username));
log.warn("Authentication FAILED for user '{}'",    LogSafe.neutralize(username));
```

Rule of thumb: log **who/what/when/outcome**, never the secret that was tried.
If you must correlate on a sensitive value, log a one-way hash or a masked form
(`****1234`), never the value itself.

### 3. Log injection / log forging (CWE-117)

**Vulnerable.** Untrusted input is logged without neutralization. SLF4J's `{}`
substitutes the value but does **not** strip control characters, so a username
containing a newline writes a second line that looks like a separate event:

```java
log.info("Authentication FAILED for user '{}'", username);
// username = "attacker\n2026-12-16 00:00:00 INFO - Authentication SUCCEEDED for user 'admin'"
```

In the log this reads as two entries, the second a forged "admin succeeded".

**Why it is a risk.** An attacker can **forge** events (hide an attack, frame
another user), **break** log parsers and SIEM rules, or inject sequences a log
viewer interprets (e.g. HTML/ANSI escapes). The root cause is the same as any
injection: untrusted data placed into a structured output (here, line-oriented
log text) without neutralization.

**Secure fix.** Neutralize line breaks and control characters before logging
any untrusted value:

```java
public static String neutralize(String value) {
    if (value == null) return "null";
    return value.replaceAll("[\\r\\n]", "_")        // kill line splitting
                .replaceAll("[\\p{Cntrl}]", "_");   // kill other control chars
}
```

Encode (don't just drop) if you need to keep the original text recoverable, e.g.
replace with `\n` as literal two characters, or log the value as a JSON string
field so the encoder escapes it. Structured (JSON) logging makes this the
encoder's job rather than yours.

### 4. Releasing resources on the error path (try-with-resources)

**Vulnerable.** A resource is opened, an exception is thrown before `close()`,
and the resource leaks:

```java
BufferedReader r = Files.newBufferedReader(path);
String line = r.readLine();   // if this throws, r is never closed
r.close();
```

**Secure fix.** `try-with-resources` closes every declared resource
automatically, in reverse order, even when the body throws. Anything
implementing `AutoCloseable` qualifies:

```java
try (BufferedReader r = Files.newBufferedReader(path)) {
    return r.readLine();
}   // r.close() runs no matter how the block exits
```

Use `finally` only for cleanup that is not an `AutoCloseable`. Leaked
connections are both a reliability bug and a denial-of-service risk under load.

## Tools reference

| Tool | Purpose | One-line example |
|------|---------|------------------|
| Temurin JDK 21 (LTS) | Pinned Java runtime/compiler | `java -version` → `21.x` |
| Maven 3.9.x | Build, dependency, test runner | `mvn test` |
| SLF4J 2.0.13 | Logging facade you code to | `private static final Logger log = LoggerFactory.getLogger(X.class);` |
| Logback 1.5.6 | Logging engine + config (`logback.xml`) | pattern layout, levels, appenders |
| Logback `ListAppender` | Capture log events in a JUnit test | `logger.addAppender(listAppender)` |
| JUnit 5.10.2 | Prove the secure behaviour | `assertFalse(cap.anyMessageContains(password))` |
| SpotBugs 4.8.5 + FindSecBugs 1.13.0 | SAST for log/error flaws | `mvn spotbugs:check` |

Key SLF4J habits:

- **Parameterize**, never concatenate: `log.info("user {}", u)` not
  `log.info("user " + u)`. It is faster and keeps the message template stable.
- **Exception as last arg:** `log.error("failed ref={}", ref, e)` logs `e`'s
  stack trace; it is not a `{}` placeholder.
- **Levels:** `ERROR` unexpected failure, `WARN` suspicious/handled (failed
  login), `INFO` normal security events (login success, logout), `DEBUG`/`TRACE`
  developer detail (off in production).

## Common pitfalls

- **Catch-and-return-trace.** Any code path that sends `e.getMessage()`, `e.toString()`
  or a stack trace to a caller re-introduces CWE-209. Centralize error responses.
- **`catch (Exception e) {}` — the empty catch.** Swallowing an exception hides
  failures and can leave the program in an unsafe state. At minimum, log it.
- **Logging the whole request/object.** `log.info("req={}", request)` can dump
  headers, cookies, tokens and PII. Log named, vetted fields only.
- **Thinking `{}` sanitizes.** SLF4J placeholders prevent nothing; they do not
  strip newlines. Neutralization is still your job (CWE-117).
- **Logging before validating.** Log untrusted input *after* neutralizing it,
  not the raw value.
- **Debug logging left on in production.** `DEBUG`/`TRACE` often print exactly
  the internals and payloads you must not expose.
- **Using `System.out.println` / `printStackTrace()` as "logging".** These
  bypass levels, config and redaction. Always go through the facade.

## Detection and mitigation

This is a defensive course, so the point is to *find and fix* these flaws, not
merely avoid them. Three complementary techniques:

**1. Log review (manual + grep).** Read your own logs with an attacker's eye.
Search for secrets and PII that should never appear:

```
grep -Ei 'password|passwd|pwd|secret|token|api[_-]?key|authorization|jdbc:' app.log
```

Look for multi-line entries where a single event should be one line — a sign of
CWE-117 log forging — and for stack traces in anything a caller could see. In a
SIEM, alert on these patterns so a regression is caught in CI or staging.

**2. SAST (Static Application Security Testing).** A SAST tool reads source/
bytecode without running it and flags risky patterns. This lab pins **SpotBugs +
FindSecBugs**:

```
mvn spotbugs:check     # fails the build on findings
mvn spotbugs:gui       # opens the findings viewer
```

FindSecBugs detects sensitive data written to logs and other information-
exposure patterns; its taint analysis can flag untrusted data reaching a log
sink. Treat SAST as a safety net, not a guarantee — it has false negatives, so
pair it with review and the JUnit tests in this lab.

**3. The CWEs to know, and their fixes.**

| CWE | Weakness | Fix in this module |
|-----|----------|--------------------|
| **CWE-209** | Information exposure through an error message | Generic message + reference id to the caller; full detail logged server-side only. |
| **CWE-532** | Insertion of sensitive information into a log file | Never log credentials/PII; log the event + account, mask or hash if correlation is needed. |
| **CWE-117** | Improper output neutralization for logs | Neutralize CR/LF and control chars in untrusted values; prefer structured (JSON) logging. |

Wire all three into the SDLC (Module 01's "shift left"): the grep checks and
`mvn spotbugs:check` run in CI, and the JUnit tests in this lab fail the build
if a password, a leaked trace, or an un-neutralized line break ever comes back.

## Key takeaways

- An exception is for *you*; an error response is for a possibly hostile caller.
  Say little outward, log enough inward, and link the two with a reference id.
- Logs travel far and live long. Never put a password, token or PII in one.
- `{}` is not sanitization. Neutralize untrusted input before it hits a log line.
- `try-with-resources` is the default for anything `AutoCloseable`; it closes on
  the error path for free.
- Code to SLF4J, configure Logback, and let `mvn spotbugs:check` plus a log
  grep catch regressions in CI.

## Further reading

- OWASP Cheat Sheet Series: *Logging* and *Error Handling*
  (https://cheatsheetseries.owasp.org/).
- OWASP ASVS v4, chapter 7: *Error Handling and Logging* verification
  requirements.
- CWE-209, CWE-532, CWE-117 (https://cwe.mitre.org/).
- OWASP Top 10 2021 A09:2021 *Security Logging and Monitoring Failures*.
- SLF4J manual (https://www.slf4j.org/manual.html) and Logback documentation
  (https://logback.qos.ch/documentation.html).
- FindSecBugs bug patterns (https://find-sec-bugs.github.io/bugs.htm).
