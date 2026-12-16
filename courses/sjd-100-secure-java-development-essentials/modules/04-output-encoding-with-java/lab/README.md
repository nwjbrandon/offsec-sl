# Lab: Output Encoding with Java

Course: SJD-100, Module 04 · Level 100 (OSCC-SJD)

## Goal

Run a tiny Spring Boot web app **on your own machine**, prove it has a **reflected** and a **stored** XSS sink
by submitting a **benign proof payload** (a harmless `alert()` marker), then **fix each sink with correct,
context-aware output encoding** so that:

- the benign payload no longer executes — it renders as **inert, encoded text**, and
- the provided security tests, which assert the response is **encoded**, go from **red to green**.

This is a **build-then-fix** lab: the app compiles and runs exactly as shipped — it is *insecure by design*,
not broken. Everything is local. **There is no remote target and no attack on any system but your own app.**

## Requirements

- **Temurin (Eclipse Adoptium) JDK 21 (LTS).** Verify: `java -version` reports `21`.
  (Download: <https://adoptium.net/temurin/releases/?version=21>.)
- **Apache Maven 3.9.x.** Verify: `mvn -version`.
  (Download: <https://maven.apache.org/download.cgi>.)
- Internet access on first run so Maven can download Spring Boot 3.3.5, Thymeleaf, the **OWASP Java Encoder
  1.3.1**, JUnit 5, and the SpotBugs/FindSecBugs plugins into `~/.m2`. Offline afterwards.
- About 400 MB of disk for the Maven cache; no admin rights needed.
- A web browser, for the manual proof in Exercises 1 and 4. The **tests need no browser and bind no port**
  (they use MockMvc).

The project is in [`xss-guestbook-app/`](xss-guestbook-app/):

```
xss-guestbook-app/
├── pom.xml                              # pinned toolchain (JDK 21, Spring Boot 3.3.5, OWASP Encoder 1.3.1)
└── src/
    ├── main/java/com/example/xss/
    │   ├── XssLabApplication.java        # Spring Boot entry point
    │   ├── GreetingController.java       # <-- REFLECTED XSS sink  (Exercises 1-4)
    │   ├── GuestbookController.java       # stored-message endpoints
    │   └── GuestbookStore.java            # in-memory store (keeps RAW messages, on purpose)
    ├── main/resources/
    │   ├── application.properties
    │   └── templates/guestbook.html       # <-- STORED XSS sink (th:utext)  (Exercises 5-6)
    └── test/java/com/example/xss/
        ├── GreetingControllerTest.java    # reflected tests: FAIL until you fix GreetingController
        └── GuestbookControllerTest.java   # stored test: FAILS until you fix guestbook.html
```

## Setup

```bash
cd xss-guestbook-app

# 1. Compile and run the tests. The build SUCCEEDS but TESTS FAIL on purpose:
#    the shipped sinks are unencoded, so the "is it encoded?" tests are red.
mvn -q clean test        # expect test failures in GreetingControllerTest + GuestbookControllerTest

# 2. Run the app to see the bugs in a real browser:
mvn spring-boot:run
#    then open http://localhost:8080/greet?name=friend
#    and       http://localhost:8080/guestbook
#    Stop the server with Ctrl-C when done.
```

## "Network" diagram

Everything is one local process. Your browser (or the MockMvc test) is the untrusted client; the trust boundary
is the HTTP request entering your controllers.

```
   UNTRUSTED client (you)             │   TRUSTED app (localhost:8080)
   browser / MockMvc test            │
                                     │
   GET /greet?name=<payload>  ──────▶│  GreetingController.greet()  ──▶ HTML built by hand   (reflected)
                                     │                                   (no auto-escaping!)
   POST /guestbook  message=<payload>│  GuestbookController.add() ──▶ GuestbookStore (raw)
   GET  /guestbook            ──────▶│  render templates/guestbook.html (th:utext)          (stored)
                                     │
                            trust boundary (HTTP request)
```

## Benign proof payloads

Use only these harmless markers against your own app. They pop a dialog to *prove* the browser executed them,
and do nothing else:

- HTML text / stored context: `<script>alert('xss')</script>`
- HTML attribute context (the `value=""` field on `/greet`): `"><img src=x onerror=alert(1)>`

## Exercises

Work in order; the last ties the module together. Each lists an objective **success condition**. No solutions
here — worked solutions are in [`../answers/README.md`](../answers/README.md).

### Exercise 1 — Prove the reflected sink executes

Run the app (`mvn spring-boot:run`). In your browser open:

```
http://localhost:8080/greet?name=<script>alert('xss')</script>
```

- **Success condition:** a JavaScript `alert` dialog pops. View source and confirm the response contains a
  **live** `<script>` tag (not `&lt;script&gt;`). Write down, in one sentence, why input validation would not
  be a reliable fix here.

### Exercise 2 — Make the failure a red test

Run only the reflected tests and read the failures:

```bash
mvn -q -Dtest=GreetingControllerTest test
```

- **Success condition:** `reflectedNameIsEncodedInHtmlTextContext` and `reflectedNameIsEncodedInHtmlAttribute
  Context` both **fail**. From the assertions, state what each expects the response to contain (and not
  contain), and name the **two output contexts** involved.

### Exercise 3 — Fix the HTML **text** context

Edit `GreetingController.greet` so the name reflected inside the `<h1>` is encoded for the **HTML text** context
using the **OWASP Java Encoder**. Do not change the method's behaviour for ordinary names.

- **Success condition:** `reflectedNameIsEncodedInHtmlTextContext` passes:
  ```bash
  mvn -q -Dtest=GreetingControllerTest#reflectedNameIsEncodedInHtmlTextContext test
  ```
  and reloading `/greet?name=<script>alert('xss')</script>` now shows the payload as literal text (no dialog).

### Exercise 4 — Fix the HTML **attribute** context (different encoder)

The same `name` is also reflected into `value="..."`. Confirm the attribute break-out with the benign attribute
payload in your browser, then encode that occurrence for the **attribute** context. Notice it needs a
**different** encoder than Exercise 3 — this is the point of *context-aware* encoding.

- **Success condition:** the full `GreetingControllerTest` passes:
  ```bash
  mvn -q -Dtest=GreetingControllerTest test
  ```
  and `/greet?name="><img src=x onerror=alert(1)>` no longer breaks out of the `value` attribute.

### Exercise 5 — Fix the **stored** XSS sink (framework auto-escaping)

Submit the stored payload through the guestbook form (or `curl -d "message=<script>alert('stored')</script>"
http://localhost:8080/guestbook`) and reload `/guestbook` to see it execute for every visitor. Then fix it by
restoring Thymeleaf's **default, context-aware escaping** in `templates/guestbook.html` — a one-word change.
(Do **not** change `GuestbookStore`: it is correct to store the raw message; encoding belongs at output.)

- **Success condition:** `GuestbookControllerTest` passes:
  ```bash
  mvn -q -Dtest=GuestbookControllerTest test
  ```
  and the stored payload now renders as inert text on `/guestbook`.

### Exercise 6 — Run the SAST scanner and judge it honestly

Run the static analyser before and after your fixes:

```bash
mvn -q clean compile
mvn spotbugs:check          # fails the build if findings remain
# To browse findings:  mvn spotbugs:gui
```

- **Success condition:** you can state **what SpotBugs/FindSecBugs flagged and what it missed** for the two
  sinks (hand-built `@ResponseBody` HTML in `GreetingController`, and `th:utext` in the template), and explain
  in one sentence why a clean SAST run is **not** proof that the app is XSS-free (hint: SAST is one layer;
  compare with your manual browser test, which is a tiny bit of **DAST**).

### Exercise 7 (stretch) — Add a JavaScript-context sink and encode it

Add a line to `GreetingController` that injects `name` into an inline `<script>` string literal, e.g.
`<script>var greeting = "..." + name + "...";</script>`. Reproduce the break-out with a benign payload
(`";alert(1)//`), then encode it with the **correct** encoder for the **JavaScript string** context. Prove that
the HTML-context encoder from Exercise 3 would *not* have stopped this break-out.

- **Success condition:** the JavaScript payload renders inert, and you can explain in one sentence why
  `Encode.forHtml` is the wrong tool inside a `<script>` block while `Encode.forJavaScript` is the right one.

### Exercise 8 (capstone) — Full green build and a sink map

Tie it together:

```bash
mvn -q clean test            # all tests pass, 0 failures
```

Then write a short note (one row per sink) mapping, for each of the reflected and stored sinks: the **output
context**, the **encoder / mechanism** you used (OWASP Encoder method or `th:text`), the **CWE** and **OWASP
Top 10** category, and which **detection layer** (manual browser test / unit test / SAST / CSP) would most
reliably have caught or contained it.

- **Success condition:** `mvn -q clean test` reports BUILD SUCCESS with 0 failures, and your map covers both
  sinks across all four points.

## Teardown / reset

No changes are made outside the project directory; the store is in memory and is gone when the app stops.

```bash
cd xss-guestbook-app
mvn -q clean                 # removes target/
```

To restart from the original insecure code, restore the edited files from version control, e.g.:

```bash
git checkout -- src/main/java/com/example/xss/GreetingController.java \
                src/main/resources/templates/guestbook.html
```
