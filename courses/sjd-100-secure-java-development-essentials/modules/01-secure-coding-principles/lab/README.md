# Lab: Secure Coding Principles

Course: SJD-100, Module 01 · Level 100 (OSCC-SJD)

## Goal

Build and run a tiny, self-contained Java project on your own machine, find two deliberately insecure
snippets, name the secure-coding **principle** each one violates, and **refactor** them so that two
currently-failing security tests turn green and a SAST scan stops flagging the path-traversal pattern.
This is a **build-then-fix** lab: the project compiles and runs as shipped — it is *insecure by design*,
not broken — and your job is to make it secure without breaking its normal behaviour.

Everything runs locally. There is no remote target and no attack against any system but your own code.

## Requirements

- **Temurin (Eclipse Adoptium) JDK 21 (LTS).** Verify: `java -version` should report `21`.
  (Download: <https://adoptium.net/temurin/releases/?version=21>.)
- **Apache Maven 3.9.x.** Verify: `mvn -version`.
  (Download: <https://maven.apache.org/download.cgi>.)
- Internet access on first run, so Maven can download JUnit and the SpotBugs/FindSecBugs plugins into its
  local cache (`~/.m2`). After that the lab runs offline.
- About 150 MB of disk for the Maven cache; no admin rights needed.

The project is in [`secure-notes-app/`](secure-notes-app/). It is a complete Maven project:

```
secure-notes-app/
├── pom.xml                         # pinned toolchain: JDK 21, Maven, JUnit 5, SpotBugs+FindSecBugs
└── src/
    ├── main/java/com/example/notes/
    │   ├── App.java                # console demo: run it to SEE the bugs
    │   ├── AccessGate.java         # <-- contains a principle violation (Exercise 2/3)
    │   └── NoteStore.java          # <-- contains a principle violation (Exercise 4/5)
    └── test/java/com/example/notes/
        ├── AccessGateTest.java     # unknownRoleIsDenied() fails until you fix AccessGate
        └── NoteStoreTest.java      # rejectsPathTraversal()  fails until you fix NoteStore
```

## Setup

```bash
cd secure-notes-app

# 1. Compile. This should SUCCEED — the code is insecure, not broken.
mvn -q clean compile

# 2. Run the demo app and read the output.
mvn -q exec:java -Dexec.mainClass=com.example.notes.App
#   ...or without the exec plugin:
#   mvn -q compile && java -cp target/classes com.example.notes.App
```

If Maven's `exec` plugin is not configured in your environment, use the `java -cp target/classes ...`
form shown above. Either way, read the printed lines carefully before moving on.

## "Network" diagram

There is no network. The entire trust boundary in this lab is **inside one process**: the `main` method
and the test code play the role of an untrusted caller handing values across the boundary into
`AccessGate` and `NoteStore`.

```
   UNTRUSTED caller                 │   TRUSTED app logic
   (App.main / the tests supply     │
    role, action, and note name)    │
                                    │
   "ghost","delete" ───────────────▶│ AccessGate.canAccess(...)   ← Exercise 2/3
   "../secret.txt"  ───────────────▶│ NoteStore.load(...)         ← Exercise 4/5
                                    │
                           trust boundary (in-process)
```

## Exercises

Work in order; they go from easy to hard, and the last one ties the module together. Each exercise lists a
**success condition** — a command whose output tells you objectively whether you are done. No solutions
here; worked solutions are in [`../answers/README.md`](../answers/README.md).

### Exercise 1 — Build and observe the insecure behaviour

Run the setup steps above. In the `App` output, find the two lines that prove the app misbehaves: one
where an *unknown* role is granted a destructive action, and one where a note name leaks a file that lives
*outside* the notes directory.

- **Success condition:** you can quote the two offending output lines and say, in one sentence each, what
  is wrong with them.

### Exercise 2 — Make the access-control failure visible, and name the principle

Run the test suite and read the failures:

```bash
mvn -q test
```

Two tests fail. Look at `AccessGateTest.unknownRoleIsDenied()` and the code in `AccessGate.java`.

- **Success condition:** you can state (a) which **CIA** property the bug threatens, (b) which single
  **secure-coding principle** the `canAccess` method violates, and (c) which **OWASP Top 10 (2021)**
  category it falls under. Write your three answers down before fixing anything.

### Exercise 3 — Refactor `AccessGate` to fail safe

Change `AccessGate.canAccess` so that an unrecognised role is **denied** by default, while every existing
known-role behaviour is unchanged.

- **Success condition:** `AccessGateTest` passes in full, including `knownRolesBehave()` (you must not
  break the known roles):
  ```bash
  mvn -q -Dtest=AccessGateTest test
  ```
  BUILD SUCCESS with tests run and 0 failures.

### Exercise 4 — Find the trust-boundary violation in `NoteStore`, and name the principle

Study `NoteStore.load` and `NoteStoreTest.rejectsPathTraversal()`. Identify exactly where an untrusted
value crosses a trust boundary and why that lets `../secret.txt` escape the notes directory.

- **Success condition:** you can name the **principle(s)** violated (think input trust boundary, plus what
  *defense in depth* would have added) and the **CWE** number for this flaw class. Note what the fix must
  guarantee: per the test, a rejected name must raise `SecurityException`.

### Exercise 5 — Refactor `NoteStore` to validate the input

Make `NoteStore.load` validate the note name (an **allowlist**, not a denylist) and keep the read inside
`baseDir`, throwing `SecurityException` on a rejected name — without breaking the loading of a legitimate
note.

- **Success condition:** `NoteStoreTest` passes in full, including `loadsRealNote()`:
  ```bash
  mvn -q -Dtest=NoteStoreTest test
  ```
  BUILD SUCCESS, 0 failures.

### Exercise 6 — Run the SAST scanner and confirm the mechanical finding is gone

Run the static analyser (SpotBugs + FindSecBugs) before and after your `NoteStore` fix:

```bash
mvn -q clean compile
mvn spotbugs:check          # fails the build if findings remain
# To read findings interactively instead:  mvn spotbugs:gui
```

On the *original* code the scanner reports a path-traversal pattern in `NoteStore`
(bug pattern `PATH_TRAVERSAL_IN`). After your fix, confirm whether the scanner still reports it.

- **Success condition:** you can state whether `spotbugs:check` passes after your fix, and you can explain
  one thing SAST caught here *and* one thing it did **not** catch (hint: compare with the `AccessGate`
  bug — does the scanner flag the fail-open logic?).

### Exercise 7 (capstone) — Full green build and the secure-coding checklist

Tie it together: a complete, passing, security-clean build, plus a written mapping.

```bash
mvn -q clean test            # all tests, 0 failures
mvn spotbugs:check           # no SpotBugs/FindSecBugs findings
```

Then, using the secure-coding checklist from `content.md`, write a short note (3-5 bullet points) that for
**each** of the two bugs records: the violated principle, the CIA leg, the OWASP Top 10 category, how you
fixed it, and which detection layer (checklist / SAST / code review) would most reliably have caught it.

- **Success condition:** both commands report success (all tests pass, no SAST findings), and your written
  mapping covers both bugs across all five points.

## Teardown / reset

No system changes are made outside the project directory (the demo writes only to an OS temp directory
that is discarded on reboot). To reset the build artifacts:

```bash
cd secure-notes-app
mvn -q clean               # removes target/
```

To start the exercises over from the original insecure code, restore the two source files from version
control (e.g. `git checkout -- src/main/java/com/example/notes/AccessGate.java
src/main/java/com/example/notes/NoteStore.java`), or re-copy them from a fresh clone.
