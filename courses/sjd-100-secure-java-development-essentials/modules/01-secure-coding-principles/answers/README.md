# Answers: Secure Coding Principles

Course: SJD-100, Module 01 · Level 100 (OSCC-SJD)

Worked solutions for [`../lab/README.md`](../lab/README.md). Full fixed source is in
[`solution/com/example/notes/`](solution/com/example/notes/) — copy a file over the matching one under
`secure-notes-app/src/main/java/com/example/notes/` to apply a fix. Try each exercise before reading on.

---

## Exercise 1 — Observe the insecure behaviour

Running `com.example.notes.App` on the shipped code prints:

```
reader may read?   true
reader may delete? false
ghost  may delete? true          <-- WRONG
welcome.txt => Welcome to Secure Notes.
../secret.txt => DB_PASSWORD=hunter2   <-- WRONG (leaked a file outside the notes dir)
```

- `ghost may delete? true` — `ghost` is an **unknown** role, yet it is granted the destructive `delete`
  action. The access check **fails open**.
- `../secret.txt => DB_PASSWORD=hunter2` — the note name `../secret.txt` walked *up* out of the notes
  directory and read a sibling secret file. The path was built from untrusted input with no validation
  (**path traversal**).

Both lines are the program doing exactly what the (insecure) code says — the lab is to change what the
code says.

## Exercise 2 — Name the `AccessGate` principle

Run `mvn -q test`. Two tests fail: `AccessGateTest.unknownRoleIsDenied` and
`NoteStoreTest.rejectsPathTraversal`. For the access gate:

- **CIA:** primarily **integrity** (an unauthorized role can perform `write`/`delete`), and
  **confidentiality** (it can also `read`).
- **Principle violated:** **fail-safe defaults** (the method fails *open* — the undefined case returns
  `true`). It also violates **least privilege**, since an unknown principal receives *all* permissions.
- **OWASP Top 10 (2021):** **A01 — Broken Access Control**. (Weakness class: **CWE-284 Improper Access
  Control**, and the failing-open behaviour specifically is **CWE-636 Not Failing Securely**.)

The failing test tells you the exact contract required:

```java
assertFalse(gate.canAccess("ghost", "delete"),
    "An unknown role must be denied by default (fail-safe defaults / least privilege).");
```

## Exercise 3 — Refactor `AccessGate` to fail safe

The entire fix is the unknown-role default (see
[`solution/com/example/notes/AccessGate.java`](solution/com/example/notes/AccessGate.java)):

```java
if (allowed == null) {
    return false;   // was: return true;  — now fails closed
}
```

Why this and nothing more: the known-role path (`allowed.contains(action)`) was already correct and is a
proper allowlist, so `knownRolesBehave()` keeps passing. Changing only the default is the minimal,
behaviour-preserving fix — and it is a one-word change, which is the lesson: fail-safe defaults usually
cost nothing.

Verify:

```
$ mvn -q -Dtest=AccessGateTest test
...
Tests run: 2, Failures: 0, Errors: 0, Skipped: 0
BUILD SUCCESS
```

**Dead end worth knowing:** a tempting "fix" is to special-case the bad input —
`if (role.equals("ghost")) return false;`. That is a **denylist**: it blocks the one value the test uses
and still fails open for `ghost2`, `"" `, `null`, or any other unknown role. Always fix the *default*, not
the specific bad value.

## Exercise 4 — Name the `NoteStore` principle

- **Where the boundary is crossed:** `baseDir.resolve(noteName)` — `noteName` originates with the caller
  (untrusted) and directly determines which file is read, with no validation. That is a **trust-boundary**
  violation (no **input validation**).
- **Principles violated:** the input rule (*validate untrusted input with an allowlist*) and, by its
  absence, **defense in depth** — there is no second check (containment) to catch a traversal if the first
  check is missing or wrong. Arguably **least privilege** too: the method can read any file the JVM can.
- **CWE:** **CWE-22 — Improper Limitation of a Pathname to a Restricted Directory ("Path Traversal")**.
  OWASP maps this under **A01 (Broken Access Control)** and **A03 (Injection)**.
- **Fix contract (from the test):** a rejected name must throw `SecurityException`, while a legitimate name
  still loads.

## Exercise 5 — Refactor `NoteStore`

See [`solution/com/example/notes/NoteStore.java`](solution/com/example/notes/NoteStore.java). The key
additions:

```java
private static final Pattern SAFE_NAME = Pattern.compile("[A-Za-z0-9._-]+");

public String load(String noteName) throws IOException {
    // 1. Allowlist validation at the boundary (no "..", no "/", no surprises).
    if (noteName == null || noteName.contains("..") || !SAFE_NAME.matcher(noteName).matches()) {
        throw new SecurityException("Invalid note name: " + noteName);
    }
    // 2. Defense in depth: canonicalize, then confirm the result is inside baseDir.
    Path base = baseDir.toAbsolutePath().normalize();
    Path file = base.resolve(noteName).normalize();
    if (!file.startsWith(base)) {
        throw new SecurityException("Note name escapes the base directory: " + noteName);
    }
    return Files.readString(file);
}
```

Why two layers? The allowlist regex rejects `../secret.txt` immediately (it contains `/` and `..`). The
`startsWith(base)` check is the backstop: even if someone later loosens the regex, a path that escapes the
base directory is still refused. Either layer alone would pass the test; having both is **defense in
depth** inside one method.

Verify:

```
$ mvn -q -Dtest=NoteStoreTest test
...
Tests run: 2, Failures: 0, Errors: 0, Skipped: 0
BUILD SUCCESS
```

**Dead ends worth knowing:**
- *Denylist by `replace("..","")`* — stripping `..` is defeated by inputs like `....//` (which collapses
  back to `../`) and does nothing for absolute paths. Allowlist the whole name instead.
- *Skipping `.normalize()` before the `startsWith` check* — without normalization, `base.resolve("../x")`
  yields a path whose *string* may still textually start under `base` on some platforms, or whose
  comparison is unreliable. Canonicalize both sides, then compare.
- *Validating only the length or only the extension* — neither stops traversal; the character set and
  containment are what matter.

## Exercise 6 — SAST (SpotBugs + FindSecBugs)

On the original code:

```
$ mvn -q clean compile && mvn spotbugs:check
...
[ERROR] ... NoteStore.java ... PATH_TRAVERSAL_IN: This API (java.nio.file.Files.readString)
        reads a file whose location is derived from unvalidated input ...
[ERROR] BUILD FAILURE   (1 security finding)
```

After the Exercise 5 fix, FindSecBugs no longer has an untrusted value flowing unchecked into the file
read, and `mvn spotbugs:check` reports **BUILD SUCCESS** with no findings. (If your environment still
shows a residual warning, confirm the validation happens *before* `resolve`/`readString` in the same
method — data-flow analysers follow the value from source to sink.)

**What SAST caught vs missed:**
- **Caught:** the path-traversal data-flow pattern in `NoteStore` — a mechanical "tainted input reaches a
  file sink" shape that FindSecBugs recognises.
- **Missed:** the **fail-open** logic in `AccessGate`. Returning `true` for an unknown role is perfectly
  valid Java with no suspicious API call, so no detector flags it. This is why SAST is *necessary but not
  sufficient*: logic and access-control flaws need the human layers (checklist + code review).

## Exercise 7 — Capstone: green build and the mapping

```
$ mvn -q clean test
Tests run: 4, Failures: 0, Errors: 0, Skipped: 0
BUILD SUCCESS

$ mvn spotbugs:check
BUILD SUCCESS   (no findings)
```

A model mapping:

| Bug | Principle violated | CIA leg | OWASP 2021 | Fix | Best-caught-by |
|-----|--------------------|---------|------------|-----|----------------|
| `AccessGate` fail-open | Fail-safe defaults; least privilege | Integrity (+ confidentiality) | A01 Broken Access Control | Default unknown role to **deny** (`false`) | **Code review** (logic flaw; SAST misses it) |
| `NoteStore` traversal | Input trust boundary; defense in depth | Confidentiality | A01 / A03 (CWE-22) | **Allowlist** the name + canonicalize & confirm containment | **SAST** (FindSecBugs `PATH_TRAVERSAL_IN`), reinforced by review |

The capstone point: the two bugs are caught by *different* layers, which is exactly why a Secure SDLC uses
all three (checklist while writing, SAST in the build, review before merge) rather than betting on one.

---

## Self-check quiz

1. Name the three properties of the CIA triad and give a one-line example of breaking each.
2. What is the difference between *failing open* and *failing closed*? Which does the secure-coding
   principle "fail-safe defaults" require?
3. What is a *trust boundary*, and what are the two rules for data crossing it (one on the way in, one on
   the way out)?
4. Why is an **allowlist** preferred over a **denylist** for input validation?
5. The `AccessGate` fix was a single word. Which principle(s) did it restore, and which OWASP Top 10
   category did it address?
6. Explain *defense in depth* using the two layers of the fixed `NoteStore`.
7. Which bug did SpotBugs/FindSecBugs flag, and which did it miss — and why?
8. Put these Secure-SDLC activities in order and say which are cheapest to fix in: production incident,
   failing unit test, code-review comment, IDE warning. What is the name for catching defects early?
9. Give the CWE number for path traversal and the OWASP Top 10 (2021) category for broken access control.
10. Why is client-side (JavaScript) validation not a substitute for server-side validation?

### Answers

1. **Confidentiality** (one user reads another's notes), **Integrity** (attacker tampers with a record /
   escalates privilege), **Availability** (one crafted request crashes the server).
2. *Failing open* grants access / proceeds when something is undefined or errors; *failing closed* denies
   / stops. Fail-safe defaults require **failing closed** (deny by default).
3. The line between data/code you control and data/code you do not. **In:** validate input with an
   allowlist. **Out:** encode/escape output for its destination context (HTML, SQL, shell, path, log).
4. An allowlist defines exactly what is *valid* and rejects everything else, so unforeseen malicious
   inputs are refused by default. A denylist enumerates known-bad values and inevitably misses some
   (encodings, new tricks, edge cases).
5. Changing the unknown-role default from `true` to `false` restored **fail-safe defaults** and **least
   privilege**; it addresses **A01 Broken Access Control**.
6. Layer 1 is the allowlist regex that rejects a bad name outright; layer 2 canonicalizes the path and
   confirms it stays inside `baseDir`. Either alone would block the traversal; keeping both means a
   mistake in one layer is still caught by the other.
7. Flagged: the **path-traversal** data flow in `NoteStore` (`PATH_TRAVERSAL_IN`). Missed: the **fail-open
   access check** in `AccessGate`, because it is valid code with no suspicious API — a logic/authorization
   flaw SAST does not understand.
8. IDE warning → failing unit test → code-review comment → production incident, cheapest to most
   expensive. Catching defects early is **shifting left**.
9. **CWE-22** (path traversal); **A01 — Broken Access Control**.
10. Client-side validation runs in the attacker's browser and can be bypassed by talking to the endpoint
    directly (curl, a proxy, a script). It improves UX but enforces nothing; the server must re-validate.
