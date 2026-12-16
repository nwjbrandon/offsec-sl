# Answers: Output Encoding with Java

Course: SJD-100, Module 04 · Level 100 (OSCC-SJD)

Worked solutions for the lab in [`../lab/README.md`](../lab/README.md). Fixed source files are in
[`solution/`](solution/):

- [`solution/GreetingController.java`](solution/GreetingController.java) — reflected sink fixed (Exercises 3-4).
- [`solution/guestbook.html`](solution/guestbook.html) — stored sink fixed (Exercise 5).

Apply a fix by copying the solution file over the lab file, e.g.:

```bash
cd ../lab/xss-guestbook-app
cp ../../answers/solution/GreetingController.java src/main/java/com/example/xss/GreetingController.java
cp ../../answers/solution/guestbook.html          src/main/resources/templates/guestbook.html
mvn -q clean test     # BUILD SUCCESS, 0 failures
```

---

## Exercise 1 — Prove the reflected sink executes

After `mvn spring-boot:run`, opening
`http://localhost:8080/greet?name=<script>alert('xss')</script>` pops an `alert('xss')` dialog. **View
source** shows the response body contains a *live* tag:

```html
<h1>Hello, <script>alert('xss')</script>!</h1>
```

The browser parsed the injected `<script>` as a real element and executed it — classic **reflected XSS**
(**CWE-79**).

**Why validation alone is not a reliable fix:** the greeting field legitimately accepts arbitrary display
names, and real names contain characters that are special to HTML (`O'Brien`, `Ben & Jerry`, `a<b`). An
allowlist strict enough to block every XSS payload would also reject legitimate users, and a denylist
(stripping `<script>`) is trivially bypassed (`<img onerror=...>`, `<svg onload=...>`). The right control is to
**encode at output**, which keeps the data intact and renders it inert.

## Exercise 2 — Read the red tests

`GreetingControllerTest` fails on the shipped code. The assertions:

- `reflectedNameIsEncodedInHtmlTextContext` sends `<script>alert('xss')</script>` and expects the body to
  **contain** `&lt;script&gt;` (inert, encoded form) and to **not contain** `<script>alert` (a live tag). On
  the vulnerable code the body has the live tag and no encoded form, so both expectations fail.
- `reflectedNameIsEncodedInHtmlAttributeContext` sends `"><img src=x onerror=alert(1)>` and expects the body to
  **not contain** `value=""><img` — i.e. the attacker must not be able to close the `value="..."` attribute and
  open a new tag. On the vulnerable code that exact break-out string is present, so it fails.

The **two output contexts**: HTML **text content** (inside `<h1>`) and HTML **attribute value** (the
`value="..."` of the `<input>`). Same value, two contexts, two encoders.

## Exercise 3 — Fix the HTML text context

In `GreetingController.greet`, encode the `<h1>` occurrence for HTML text with the OWASP Java Encoder:

```java
import org.owasp.encoder.Encode;
...
<h1>Hello, %s!</h1>     ->  formatted with  Encode.forHtml(name)
```

The body now reads `<h1>Hello, &lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;!</h1>`. The browser displays
the payload as literal text; no dialog. `reflectedNameIsEncodedInHtmlTextContext` turns green.

## Exercise 4 — Fix the HTML attribute context

The same `name` is also written into `value="..."`. The attribute-ending character is the double quote, so the
break-out payload `"><img src=x onerror=alert(1)>` escapes the attribute and injects a tag. HTML-text encoding
is the wrong tool here; use the **attribute** encoder:

```java
<input name="name" value="%s">   ->  formatted with  Encode.forHtmlAttribute(name)
```

`forHtmlAttribute` encodes `"` to `&#34;` (and other attribute-significant characters), so the value can no
longer break out. The complete solution — both occurrences, each with its own encoder — is in
[`solution/GreetingController.java`](solution/GreetingController.java):

```java
"""
...
  <h1>Hello, %s!</h1>
  ...
  <input name="name" value="%s">
...
""".formatted(Encode.forHtml(name), Encode.forHtmlAttribute(name));
```

`mvn -q -Dtest=GreetingControllerTest test` → BUILD SUCCESS. (For *this* double-quoted attribute `forHtml` would
also happen to neutralise the quote, but `forHtmlAttribute` is the correct, context-specific choice and is safe
even for single-quoted or unquoted attributes — choose the encoder for the context, not by coincidence.)

## Exercise 5 — Fix the stored XSS sink

Submitting `<script>alert('stored')</script>` through the guestbook stores it, and `/guestbook` executes it for
every visitor because the template opted out of escaping with `th:utext`. The fix is Thymeleaf's default,
context-aware HTML escaping — one word, in `templates/guestbook.html`:

```html
<!-- vulnerable -->
<li th:each="m : ${messages}" th:utext="${m}">example message</li>
<!-- fixed -->
<li th:each="m : ${messages}" th:text="${m}">example message</li>
```

`th:text` renders `&lt;script&gt;alert(&#39;stored&#39;)&lt;/script&gt;` — inert text. See
[`solution/guestbook.html`](solution/guestbook.html). `mvn -q -Dtest=GuestbookControllerTest test` → BUILD
SUCCESS.

**Why `GuestbookStore` is left unchanged:** it stores the *raw* message deliberately. Encoding is an **output**
concern. If you encoded at storage time, the value would be wrong for any other consumer (a JSON API, a plain-
text export) and could even double-encode when rendered. Store raw; encode late, at the point and context of
output.

## Exercise 6 — SAST, judged honestly

`mvn spotbugs:check` with FindSecBugs may flag tainted-data patterns, but **be honest about what it catches**:

- It does **not** reliably flag the hand-built `@ResponseBody` string concatenation in `GreetingController`
  (Spring controller string returns are not the servlet `response.getWriter()` sink its XSS detectors key on),
  nor the `th:utext` template choice (template-engine misuse is hard for bytecode SAST to see).
- What it *does* do well elsewhere in the course is mechanical patterns (Module 01's path traversal, Module
  02's sensitive-data-in-logs).

**Why a clean SAST run is not proof:** SAST is one layer with **false negatives** — it missed both XSS sinks
here. Your **manual browser test** in Exercises 1/4 (submit a benign payload, observe the live behaviour) is a
tiny piece of **DAST**, which catches what SAST cannot see because it exercises the running app. And the
**unit tests** (`containsString("&lt;script&gt;")` / `not(containsString("<script>"))`) lock the fix in as a
regression guard. Defense in depth: no single detector is sufficient.

## Exercise 7 (stretch) — JavaScript context

Add, inside `greet`, a value injected into an inline script literal:

```java
<script>var greeting = "%s";</script>   // formatted with name
```

The payload `";alert(1)//` closes the JS string and injects a statement: `var greeting = "";alert(1)//";`.
`Encode.forHtml` would **not** stop this — `"` is not special in HTML text, so HTML encoding leaves the JS
break-out intact (and inside `<script>` the browser does not HTML-decode entities anyway). The right encoder is
the **JavaScript string** one:

```java
import org.owasp.encoder.Encode;
...
<script>var greeting = "%s";</script>   // formatted with  Encode.forJavaScript(name)
```

`forJavaScript` escapes `"`, `'`, `\`, newlines, and the `</script>` break-out, so the payload becomes an inert
string literal. **Lesson:** the correct encoder is chosen by the context the data lands in, not by what the
surrounding file "looks like."

## Exercise 8 (capstone) — Sink map

`mvn -q clean test` → BUILD SUCCESS, 0 failures. Example map:

| Sink | Output context | Fix (mechanism) | CWE / OWASP | Best-catching layer |
|------|----------------|-----------------|-------------|---------------------|
| `/greet` `<h1>` | HTML text content | `Encode.forHtml` (OWASP Encoder) | CWE-79 / A03 | unit test + manual DAST |
| `/greet` `value=""` | HTML attribute value | `Encode.forHtmlAttribute` | CWE-79 / A03 | unit test + manual DAST |
| guestbook list item | HTML text (template) | `th:text` (Thymeleaf auto-escape) | CWE-79 / A03 | unit test; CSP would *contain* it |
| (stretch) inline `<script>` | JavaScript string | `Encode.forJavaScript` | CWE-79 / A03 | manual DAST + unit test |

CSP (a strict `Content-Security-Policy` with no `unsafe-inline`) would have *contained* the stored inline-script
case even before the fix — defense in depth — but is not a substitute for encoding.

---

## Self-check quiz

1. **Is XSS caused by bad input or bad output? Explain.**
2. **Name the three classic forms of XSS and the one-line difference between reflected and stored.**
3. **Why can't input validation (Module 03) be your primary XSS defence?** Give a concrete example of
   legitimate data that is dangerous in an output context.
4. **The same username is written into (a) `<h1>...</h1>` and (b) `<input value="...">`. Which OWASP Java
   Encoder method for each, and why are they different?**
5. **What is the difference between output *encoding* and *sanitization*, and when do you need sanitization?**
6. **In Thymeleaf, what is the difference between `th:text` and `th:utext`, and which one caused the stored XSS
   in the lab?**
7. **Should you encode a comment when you store it, or when you render it? Why?**
8. **What does a Content-Security-Policy header add, and why is it *not* a replacement for output encoding?**
9. **The SpotBugs/FindSecBugs scan passed but the app still had XSS. What does that tell you about SAST, and
   what other layer catches what it missed?**
10. **Which CWE and which OWASP Top 10 (2021) category does XSS map to?**

### Answers

1. **Bad output.** XSS happens when untrusted data is written into an output context (HTML/JS/URL/CSS) without
   being encoded for that context, so the browser interprets it as code. Input is the *source*; the bug is at
   the **output sink**.
2. **Reflected, stored (persistent), DOM-based.** Reflected: the payload in a request is echoed back in the
   same response (one victim, needs a lure). Stored: the payload is saved server-side and served to every later
   visitor (persistent, many victims).
3. Because legitimate data contains context-special characters and the danger depends on the *destination*, not
   the source. Example: a name `O'Brien` or a comment `if (a < b)` is valid input but breaks HTML/JS contexts;
   you cannot reject it without rejecting real users. Validate for validity; **encode** for safety.
4. (a) `Encode.forHtml` for HTML text content; (b) `Encode.forHtmlAttribute` for the attribute value. They
   differ because the two contexts have different "break-out" characters — the attribute ends on a quote, so
   the attribute encoder must neutralise `"`/`'`; HTML text break-out is via `<`/`>`.
5. **Encoding** transforms special characters so the context treats them as data (lossless, for plain text).
   **Sanitization** parses untrusted HTML and removes/rewrites dangerous parts, keeping a safe allowlist
   (lossy). You need sanitization only when the field is *meant* to contain HTML (rich text) — and then use a
   vetted library, never a regex.
6. `th:text` HTML-escapes by default (safe); `th:utext` writes the value as **unescaped** raw HTML. `th:utext`
   caused the stored XSS.
7. **When you render it (output), in the destination context.** Encoding at storage corrupts the value for
   other consumers and can double-encode; the right rendering encoder also depends on where it is shown. Store
   raw, encode late.
8. CSP tells the browser which script sources to trust and can block injected inline scripts from executing — a
   containment layer. It is not a replacement because it is easy to misconfigure, does not cover every
   injection case, and varies across browsers; correct encoding stops the injection in the first place.
9. SAST has **false negatives** — it missed the hand-built response and the `th:utext` template. It is one
   layer, not proof. **DAST / manual testing** against the running app (submit a benign payload, observe
   behaviour) and **regression unit tests** catch what SAST misses.
10. **CWE-79** (Improper Neutralization of Input During Web Page Generation / XSS); OWASP Top 10 (2021)
    **A03: Injection**.
