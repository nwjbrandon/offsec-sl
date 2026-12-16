# Lab: Error Handling and Logging with Java

Course: SJD-100, Module 02

## Goal

Start from a tiny Java app that handles errors and logging **insecurely**, then
find and fix each flaw so the pinned JUnit tests pass. You will remove a leaked
stack trace from a caller's response (CWE-209), stop a password reaching the log
(CWE-532), and neutralize log injection from untrusted input (CWE-117). This is
a **build-then-fix** lab: the project compiles and runs as shipped, and three
tests fail on purpose. Success = all tests green, with the secure behaviour
verified.

Everything runs on **your own machine** against a local project. No network, no
external or third-party systems.

## Requirements

- **Temurin (Eclipse Adoptium) JDK 21 LTS** — pinned. Check with `java -version`.
- **Maven 3.9.x** — pinned. Check with `mvn -v`.
- The project in [`error-logging-app/`](error-logging-app/). Pinned libraries
  (declared in `pom.xml`, downloaded by Maven on first build):
  - SLF4J API 2.0.13, Logback 1.5.6 (the logging facade + engine)
  - JUnit 5.10.2 (the tests)
  - SpotBugs 4.8.5.0 + FindSecBugs 1.13.0 (the SAST tool, Exercise 5)
- Roughly 200 MB of disk for the Maven dependency cache; a few minutes on the
  first build while dependencies download. No other host resources needed.

## Project layout

```
error-logging-app/
  pom.xml                                  pinned toolchain + dependencies
  src/main/resources/logback.xml           logging config (pattern, levels)
  src/main/java/com/example/errlog/
      App.java                             console demo of the vulnerable behaviour
      AuthService.java                     logs a password + raw username  (Ex 1, Ex 2)
      LogSafe.java                         neutralization helper (no-op)    (Ex 2)
      ApiError.java                        returns a stack trace to callers (Ex 3)
  src/test/java/com/example/errlog/
      LogCapture.java                      test helper: captures log events in memory
      AuthServiceLoggingTest.java          Ex 1 + Ex 2 success conditions
      ApiErrorTest.java                    Ex 3 success condition
```

## Data flow

```
   caller / attacker input                          operators / SIEM
            |                                               ^
            v                                               |
   +------------------+   error    +-----------+     log    |
   |   App / caller   |----------->| ApiError  |----------->+   (CWE-209: must NOT
   +------------------+            +-----------+                leak the trace outward)
            |
            |  username, password
            v
      +-------------+   log line   ch.qos.logback (Logback)
      | AuthService |------------------------------>  app.log / console
      +-------------+                                  ^
            |                                          |
            |  untrusted username                      CWE-532: no password here
            v                                          CWE-117: no forged lines here
        +---------+
        | LogSafe |   neutralize untrusted text before it becomes a log line
        +---------+
```

## Setup

```
cd error-logging-app

# 1. Build and watch the three target tests FAIL (this is expected on day one).
mvn test

# 2. Optional: run the console demo to SEE the vulnerable behaviour.
mvn -q compile
mvn -q exec:java -Dexec.mainClass=com.example.errlog.App \
  || java -cp "target/classes:$(find ~/.m2 -name 'slf4j-api-2.0.13.jar'):\
$(find ~/.m2 -name 'logback-classic-1.5.6.jar'):$(find ~/.m2 -name 'logback-core-1.5.6.jar')" \
     com.example.errlog.App
```

On the shipped code you should see, in `mvn test`, failures for
`doesNotLogPassword`, `neutralizesLogInjection`, `clientMessageHidesInternals`,
`clientMessageGivesAReference`, and `fullDetailIsStillLoggedServerSide`. The
`logsTheSecurityEvent` and `logsRealNote`-style baseline tests pass. Your job is
to turn every red test green **without** deleting or weakening the assertions.

## Exercises

Fix only the `src/main` classes. Do not edit the tests.

### Exercise 1 — Stop logging the password (CWE-532)

**Scenario.** `AuthService.authenticate` records the submitted password in
cleartext. Logs get copied to files, SIEMs and backups; a password there is a
leaked secret.

**Task.** Change `AuthService` so the password never reaches any log statement,
while the security event (that a login was attempted/succeeded/failed, and for
which account) is still recorded.

**Success condition.** `AuthServiceLoggingTest.doesNotLogPassword` passes and
`logsTheSecurityEvent` still passes.

### Exercise 2 — Neutralize log injection (CWE-117)

**Scenario.** The username is attacker-controlled. Logged raw, a username
containing a newline forges a second log line (e.g. a fake "admin SUCCEEDED").

**Task.** Implement `LogSafe.neutralize(String)` so carriage returns, line feeds
and other control characters can no longer start a new log line, and route every
untrusted value in `AuthService` through it before logging.

**Success condition.** `AuthServiceLoggingTest.neutralizesLogInjection` passes
(no captured log message contains a CR or LF), and Exercise 1 stays green.

### Exercise 3 — Fail securely on errors (CWE-209)

**Scenario.** `ApiError.toClientMessage` returns the full exception and stack
trace to the caller — including a secret embedded in the exception message.

**Task.** Rewrite it to **fail securely**: log the full detail (with the stack
trace) server-side at `ERROR`, and return to the caller only a generic message
plus a unique **reference id** they could quote in a support ticket.

**Success condition.** All three tests in `ApiErrorTest` pass: the client text
leaks no internals, it carries a reference id, and the real detail is still
logged server-side.

### Exercise 4 — Close resources on the error path (try-with-resources)

**Scenario.** Leaked file/connection handles are both a reliability and a DoS
risk. Prove you can release them even when the body throws.

**Task.** Add a method to `ApiError` (or a small new class) that reads the first
line of a file using **`try-with-resources`**, so the reader is closed even when
`readLine()` throws. Add your own JUnit test that opens a resource, forces an
exception, and asserts the resource was closed (e.g. a custom `AutoCloseable`
that flips a boolean in `close()`).

**Success condition.** Your new test passes, and it fails if you replace
`try-with-resources` with a plain `try` that closes only on the happy path.

### Exercise 5 — Catch it with SAST and log review (detection)

**Scenario.** You want CI to catch a regression before it ships.

**Task.**
1. Temporarily re-introduce the Exercise 1 bug (log the password), then run
   `mvn spotbugs:check` and note whether FindSecBugs flags the
   sensitive-data-in-log pattern. Revert the bug afterwards.
2. Write a `grep -Ei 'password|token|secret|jdbc:'` over a captured log and
   confirm a clean run produces no hits.

**Success condition.** You can show one detection method (SAST finding or a
grep hit) for the password leak, and both report clean after your fixes.

## Teardown / reset

- `cd error-logging-app && mvn clean` removes `target/` (compiled classes, test
  reports). The source tree is unchanged.
- To restore the original vulnerable code, discard your edits:
  `git checkout -- .` (from the repo root, scoped to this lab folder).
- The Maven dependency cache lives in `~/.m2`; delete it only if you want to
  reclaim the disk.
