# Output Encoding with Java

Course: SJD-100, Module 04 · Level 100 (OSCC-SJD) · Previous: *03 Input Validation* · Next: *05 HTTP Cookie Security*.
Assumes the course prerequisites (working Java; basic HTML/JavaScript/CSS/SQL and HTTP) and the first three
modules — especially **Module 01's trust-boundary rule** (*validate input, encode output*) and **Module 03's
input validation**. This module owns the *second half* of that rule.

> **Scope and honesty.** This is a level-100 *defensive* module. We stay on one injection family — **cross-site
> scripting (XSS)** — because it is the clearest way to learn the idea that generalises to all injection:
> *untrusted data placed into a new context without being encoded for that context*. We cover the output
> contexts a Java web developer meets daily (HTML text, HTML attribute, JavaScript, URL, CSS), a vetted encoder
> (**OWASP Java Encoder**), and framework auto-escaping (**Thymeleaf**, **JSP/JSTL**). We do **not** cover SQL
> injection (Module 08), command injection, or exotic XSS such as DOM-based sinks and mutation XSS beyond a
> definition. Everything you run is a **tiny, learner-owned Spring Boot app on your own machine**. The only
> "attacker" is you, typing a **benign proof payload** (a harmless `alert()` marker) into your own app to watch
> it misbehave, then fixing it. There is no remote target and no exploit tooling.

## Learning objectives

By the end of this module you should be able to:

1. Define **cross-site scripting (XSS)** and its three classic forms (**reflected**, **stored**, **DOM-based**),
   and explain why XSS is fundamentally an **output-encoding** failure, not an input problem.
2. Explain the difference between **input validation**, **output encoding**, and **sanitization**, and state
   why validation alone (Module 03) cannot stop XSS.
3. Identify the **output context** (HTML text, HTML attribute, JavaScript, URL, CSS) into which a value is
   written, and choose the **correct context-aware encoder** for it.
4. Use the **OWASP Java Encoder** (`Encode.forHtml`, `forHtmlAttribute`, `forJavaScript`, `forUriComponent`,
   `forCssString`) where you build output by hand, and rely on **framework auto-escaping** (Thymeleaf `th:text`,
   JSP/JSTL `<c:out>`) where a template renders it.
5. Build a small Java web app, prove a **reflected** and a **stored** XSS sink with a benign payload, and fix
   each with the right encoding so a passing test asserts the response is **encoded** (inert text).
6. Describe defense-in-depth for XSS — **Content Security Policy (CSP)**, auto-escaping frameworks, and
   **SAST/DAST** — and map the flaw to **CWE-79**.

## Background

### What cross-site scripting is

**Cross-site scripting (XSS)** is a vulnerability in which an attacker gets their own content — usually
JavaScript, but any active markup — to run in another user's browser *in the context of your site*. The browser
cannot tell the difference between script your application intended to send and script an attacker smuggled into
the page, so it runs both with the same privileges: the attacker's code can read the page, read cookies the
page can read, make requests as the logged-in user, deface the page, or redirect the victim.

A few terms up front (level 100):

- **Payload** — the attacker-supplied content that, if it reaches the page unencoded, does something. In this
  module every payload is **benign**: a harmless marker such as `<script>alert('xss')</script>` that pops a
  dialog to *prove* the page executed it, and nothing more.
- **Sink** — the place in your code where untrusted data is written into output (the HTTP response, the DOM).
  An unprotected sink is where XSS happens.
- **Source** — where the untrusted data came in (a query parameter, form field, header, cookie, stored record).
- **Output context** — *where in the output* the data lands: inside HTML text, inside an HTML attribute, inside
  a `<script>` block, inside a URL, inside CSS. Each context has different special characters, so each needs
  **different encoding**. This is the central idea of the module.

### The three classic forms of XSS

```
 REFLECTED                          STORED                           DOM-BASED
 ---------                          ------                           ---------
 payload in the request            payload saved on the server      payload never leaves the browser
 is echoed straight back in        (DB, file, memory) and later      client-side JS reads a source
 the SAME response                 served to EVERY visitor           (location.hash, etc.) and writes
                                                                     it to a sink (innerHTML) unsafely
 e.g. /greet?name=<script>..       e.g. a guestbook comment          e.g. el.innerHTML = location.hash
 one victim (must click a link)    many victims, persistent          server never sees the payload
```

- **Reflected XSS** — the payload arrives in a request and is echoed back in the immediate response. The victim
  must be lured into sending the crafted request (a malicious link). *Lab: the `/greet` endpoint.*
- **Stored (persistent) XSS** — the payload is saved server-side and served to everyone who views the affected
  page later. More dangerous because it needs no lure and hits many users. *Lab: the guestbook.*
- **DOM-based XSS** — the injection happens entirely in client-side JavaScript: a script reads an
  attacker-influenced **source** (e.g. `location.hash`) and writes it to a dangerous **sink** (e.g.
  `element.innerHTML`) without encoding. The server may never see the payload. This module defines it and shows
  the safe-sink habit; the deep treatment belongs to a front-end security course.

All three share one root cause: **data crosses into an output context and is interpreted as code because it was
not encoded for that context.** Reflected and stored differ only in *when* and *to whom* the unencoded data is
served.

### Why input validation is not enough

Module 03 taught **input validation**: at the trust boundary, decide what a valid value looks like and reject
the rest with an **allowlist**. It is essential and it is your first layer — but it **cannot** be your XSS
defence, for three reasons:

1. **Valid data can still be dangerous in some contexts.** Many fields legitimately contain characters that are
   special to HTML or JavaScript. A name like `O'Brien` (apostrophe), a comment that legitimately discusses
   `a < b`, a product description with an `&`, a URL with a `#` — all are *valid input* yet all can break an
   output context if written raw. You cannot reject them without rejecting legitimate users.
2. **The danger depends on the destination, not the source.** The same stored string is safe in a database,
   safe in a JSON API consumed by a native app, and dangerous in an HTML page. Validation happens once at
   input; the right defence happens at each **output**, and differs per context. One input check cannot know
   every place the value will later be rendered.
3. **Denylists lose.** Trying to validate away XSS by stripping `<script>` or `"` is a denylist, and attackers
   have endless encodings and contexts (`<img onerror>`, `<svg onload>`, event handlers, `javascript:` URLs,
   mutation XSS) that slip past. Module 01 and 03 already warned: allowlist for *validity*, do not denylist for
   *safety*.

The correct model is **defense in depth**: *validate input* for business validity on the way in (Module 03),
**and** *encode output* for its specific context on the way out (this module). Output encoding is the control
that actually neutralises XSS; validation reduces the attack surface that reaches it.

### Encoding vs. escaping vs. sanitization

These three words are used loosely in the wild; keep them distinct:

- **Output encoding (a.k.a. escaping)** — transforming characters that are *special in the target context* into
  a form that the context treats as **data, not markup**. In HTML text, `<` becomes `&lt;`, so the browser
  shows a literal less-than sign instead of starting a tag. Encoding **does not remove** anything — the user's
  text is preserved exactly, just rendered inert. This is the default, lossless, correct tool for untrusted
  data going into a page. ("Encoding" and "escaping" mean the same thing here.)
- **Sanitization** — *parsing* untrusted markup and **removing or rewriting** the dangerous parts while keeping
  a safe subset. You need this only when the data is **supposed to contain HTML** — a rich-text comment where
  the user may legitimately use `<b>` and `<a>`. Sanitization is lossy (it deletes `<script>`, `onclick`, etc.)
  and is *much* harder to get right, so you use a **vetted library** (e.g. OWASP Java HTML Sanitizer) with an
  allowlist policy — never a hand-rolled regex. If the data is **not** meant to be HTML (the common case), do
  **not** sanitize; just **encode**.

> Rule of thumb: **encode by default; sanitize only when the field is intentionally rich text.** Never do both
> to the same value in the same context (double-encoding shows `&lt;` to the user; encoding already-sanitized
> HTML turns your safe `<b>` into visible `&lt;b&gt;`).

### Context is everything

The same untrusted string must be encoded **differently** depending on where it is written, because each
context has different "stop" characters that end data and begin code:

```
 Output context          Example sink                         Dangerous chars      OWASP Java Encoder
 --------------          ------------                         ---------------      ------------------
 HTML text content       <h1>Hello, DATA</h1>                 < > & " '            Encode.forHtml
 HTML attribute value    <input value="DATA">                 " ' < > & (space)    Encode.forHtmlAttribute
 JavaScript string       <script>var n = "DATA";</script>     " ' \ < / newline    Encode.forJavaScript
 URL parameter value     <a href="/p?q=DATA">                 everything non-safe  Encode.forUriComponent
 CSS string value        <style>.x{content:"DATA"}</style>    " ' \ < newline      Encode.forCssString
```

Using the *wrong* encoder is a real bug: HTML-encoding a value that lands inside a `<script>` block does **not**
stop a JavaScript-context breakout (a `</script>` sequence or a quote can still escape), and URL-encoding
something in HTML text leaves `<` untouched. **Encode for the context the data actually lands in.** When a value
sits in *nested* contexts — e.g. a URL built inside a JavaScript string inside an HTML attribute — it must be
encoded for each layer, inner-most first. (Level-100 takeaway: recognise the context and pick the matching
encoder; the nested case is rare and a sign you should let a template engine render it instead.)

### Two ways to encode in Java: a vetted encoder, and framework auto-escaping

You have two practical mechanisms, and good code uses both:

**1. A vetted output encoder — the OWASP Java Encoder.** A small, focused, widely reviewed library
(`org.owasp.encoder:encoder`) whose `Encode.forXxx(...)` methods implement each context's rules correctly. You
reach for it when you **build output by hand** — concatenating strings into an HTML response, assembling a URL,
writing into a manually constructed `<script>` — because then no framework is escaping for you. Never hand-roll
your own `replace("<","&lt;")`: you will miss a context or a character (this is *economy of mechanism* from
Module 01 — prefer the small, well-understood library).

**2. Framework auto-escaping.** Modern server-side template engines escape for the **HTML context by default**,
so the ordinary case is safe automatically:

- **Thymeleaf** (Spring Boot's default): `th:text="${value}"` HTML-escapes the value; `<p th:text="${c}">` is
  safe. The *unescaped* variant `th:utext` deliberately turns escaping **off** and writes raw HTML — a frequent
  source of stored XSS when misused. (Lab Exercise 5.)
- **JSP / JSTL**: `<c:out value="${value}"/>` HTML-escapes by default. Writing `${value}` directly with raw EL,
  or `<c:out ... escapeXml="false"/>`, does **not**. (Legacy stacks; the same principle.)

Auto-escaping handles the dominant HTML-text and attribute cases for free. Its limits: it escapes for **HTML**,
so a value you inject into an inline `<script>` or a `javascript:`/`href` URL inside a template still needs the
right context handling (Thymeleaf offers `th:inline="javascript"` and treats URL attributes specially; when in
doubt, encode explicitly). The rule: **let the template auto-escape the HTML; use the OWASP Encoder for the
contexts the template does not cover and for any output you build by hand.**

### Safe handling of rich text

Sometimes the field is *meant* to contain HTML — a formatted comment, a wiki page. You cannot just encode it
(that would show the user their own `<b>` as text), and you must not trust it. The answer is **sanitization
with a vetted library and an allowlist policy**: parse the HTML, keep an explicit set of safe elements and
attributes (`b`, `i`, `a[href]`, `p`, …), and drop everything else (`script`, `onclick`, `style`, `javascript:`
URLs). In Java the standard choice is the **OWASP Java HTML Sanitizer**. Store the *sanitized* HTML and render
it without further encoding. This is out of scope for the lab (it introduces a second large dependency), but
know the decision rule: **plain text field → encode; rich-text field → sanitize with a vetted allowlist
library; never hand-written regex "stripping".**

## Technique walkthroughs

Each walkthrough is **vulnerable code → why it is risky → secure fix**, mirroring the lab. All of it runs
against your own local app.

### Walkthrough 1 — Reflected XSS in HTML text context

**Vulnerable code.** A controller builds an HTML page by hand and reflects a request parameter:

```java
@GetMapping(value = "/greet", produces = MediaType.TEXT_HTML_VALUE)
@ResponseBody
public String greet(@RequestParam(defaultValue = "friend") String name) {
    return "<h1>Hello, " + name + "!</h1>";     // name is untrusted
}
```

**Why it is risky.** `name` crosses the trust boundary from the query string and is written straight into HTML
text. A request to `/greet?name=<script>alert('xss')</script>` returns `<h1>Hello, <script>alert('xss')
</script>!</h1>`; the browser parses the injected `<script>` as a real element and runs it. Because the HTML is
built by hand, **no framework auto-escaping is involved** — nothing protects this sink. This is **reflected
XSS**, **CWE-79**, OWASP **A03: Injection**. Validation alone would not help: a legitimate name can contain `&`
or `<`.

**Secure fix.** Encode for the **HTML text** context with the vetted encoder:

```java
import org.owasp.encoder.Encode;
...
return "<h1>Hello, " + Encode.forHtml(name) + "!</h1>";
```

Now the response is `<h1>Hello, &lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;!</h1>`: the browser shows the
payload as **inert text**. Nothing was removed — a real name still displays correctly.

### Walkthrough 2 — The same value in an HTML attribute context

**Vulnerable code.** The greeting page also reflects the name into an attribute:

```java
return "<input name=\"name\" value=\"" + name + "\">";   // attribute-value context
```

**Why it is risky.** Inside a double-quoted attribute, the character that ends the value is `"`. A payload of
`"><img src=x onerror=alert(1)>` closes the attribute *and* the tag, then injects a new element — a different
break-out from the HTML-text case, so it needs attribute-aware handling. HTML-encoding `<`/`>` alone is not the
point here; the quote is.

**Secure fix.** Encode for the **attribute** context:

```java
return "<input name=\"name\" value=\"" + Encode.forHtmlAttribute(name) + "\">";
```

`forHtmlAttribute` encodes `"` (to `&#34;`) and the other attribute-significant characters, so the value can no
longer escape the attribute. This is the lesson of **context-aware** encoding: *one value, two places, two
encoders.*

### Walkthrough 3 — Stored XSS and framework auto-escaping (Thymeleaf)

**Vulnerable code.** A guestbook stores messages and renders them with Thymeleaf's **unescaped** output:

```html
<li th:each="m : ${messages}" th:utext="${m}">example</li>
```

**Why it is risky.** `th:utext` writes the stored value as **raw HTML** (the `u` is for *unescaped*). A stored
message of `<script>alert('stored')</script>` runs in **every** visitor's browser — persistent, no lure needed.
This is **stored XSS**, **CWE-79**. The sink is the template; the developer explicitly opted out of Thymeleaf's
default protection.

**Secure fix.** Use Thymeleaf's default, context-aware escaping — a one-word change:

```html
<li th:each="m : ${messages}" th:text="${m}">example</li>
```

`th:text` HTML-escapes automatically, so the stored payload renders as inert text. Note the store still keeps
the **raw** message: encoding is an **output** concern applied at render time, so the same record can be shown
safely in HTML today and returned raw to a native-app JSON client tomorrow.

### Walkthrough 4 — JavaScript and URL contexts (reference)

Two more contexts you will meet, with the matching encoder (demonstrated in the lab's stretch exercise):

```java
// Value injected into an inline <script> string literal:
String js = "<script>var greeting = \"" + Encode.forJavaScript(name) + "\";</script>";

// Value injected into a URL/query-string position:
String url = "<a href=\"/profile?u=" + Encode.forUriComponent(user) + "\">profile</a>";
```

`forJavaScript` neutralises `"`, `'`, `\`, and the `</script>` break-out; `forUriComponent` percent-encodes
everything that is not URL-safe so the value cannot add parameters or switch to a `javascript:` scheme. Picking
`forHtml` here would be the *wrong encoder* and would not stop the break-out — again, **context decides**.

## Tools reference

Pinned, minimal, reproducible toolchain (same spirit as Modules 01-03).

| Tool | Version (pinned) | What it is / key use | One-line example |
|------|------------------|----------------------|------------------|
| **Temurin JDK** | 21 (LTS) | Eclipse Adoptium build of the JDK; compiles and runs the app | `java -version` |
| **Apache Maven** | 3.9.x | Build/dependency tool; runs compile/test and the app | `mvn clean test` |
| **Spring Boot** | 3.3.5 | Web framework + embedded Tomcat; brings Spring MVC and Thymeleaf | `mvn spring-boot:run` |
| **Thymeleaf** | 3.1.x (via starter) | Server-side templates; `th:text` auto-escapes, `th:utext` does not | `th:text="${m}"` |
| **OWASP Java Encoder** | 1.3.1 | The vetted context-aware output encoder | `Encode.forHtml(s)` |
| **JUnit 5 + MockMvc** | 5.10.x (via starter-test) | Tests that assert the response is **encoded**; no port, no browser | `mvn test` |
| **SpotBugs + FindSecBugs** | 4.8.5.0 / 1.13.0 | **SAST**: static scan for XSS and other patterns | `mvn spotbugs:check` |

Key OWASP Java Encoder methods: `forHtml`, `forHtmlContent`, `forHtmlAttribute`, `forJavaScript`,
`forUriComponent`, `forCssString`, `forXml`. Each one line, each context-specific.

## Common pitfalls

- **"I validated the input, so I'm safe."** Validation (Module 03) limits what reaches the sink but cannot make
  legitimate `&`, `<`, or `'` safe in every output context. Encoding at output is the control that stops XSS.
- **Wrong-context encoding.** HTML-encoding a value that lands in a `<script>` block, or in a URL, does not stop
  that context's break-out. Match the encoder to where the data actually goes.
- **Turning auto-escaping off.** `th:utext`, JSTL `escapeXml="false"`, raw `${}` in JSP, React's
  `dangerouslySetInnerHTML`, `innerHTML`/`document.write` — every framework has an "unescaped" door. Opening it
  for untrusted data is the #1 cause of stored XSS.
- **Encoding too early / in the wrong place.** Encoding at *input* or at *storage* corrupts the data for other
  consumers and still breaks when rendered into a different context. Store raw; **encode late, at output, for
  the destination context.**
- **Hand-rolled escaping.** `replace("<","&lt;")` misses characters and contexts. Use the vetted encoder.
- **Double-encoding.** Encoding an already-escaped (or already-sanitized) value shows users `&lt;b&gt;` instead
  of a bold word. Encode exactly once, at the final output step, in one context.
- **Confusing encoding with sanitization.** If the field is plain text, encode (lossless). Only sanitize when
  the field is *intended* to hold HTML — and then with a vetted allowlist library, never a regex.
- **Trusting "internal" data.** A value read back from your own database (stored XSS!) is still attacker-
  influenced. The trust boundary is about the data's origin, not the immediate source.

## Detection and mitigation

Detection and mitigation *is* the product of this defensive module. Layer these controls — no single one is
sufficient, which is **defense in depth** applied to XSS.

**1. Correct output encoding (the primary fix).** Encode every untrusted value for its exact output context, at
the point of output: framework auto-escaping (`th:text`, `<c:out>`) for template-rendered HTML, and the **OWASP
Java Encoder** for anything you build by hand or for non-HTML contexts (JS, URL, CSS). Sanitize (vetted
allowlist library) *only* for intentional rich text. This directly removes **CWE-79 (Improper Neutralization of
Input During Web Page Generation, i.e. XSS)**, OWASP **A03: Injection**.

**2. Auto-escaping frameworks as a safe default.** Prefer a template engine that escapes by default (Thymeleaf,
JSP/JSTL `<c:out>`) over building HTML with string concatenation. The safe path then becomes the *default*
path, and the audit shrinks to "find every place auto-escaping was turned **off** (`th:utext`, `escapeXml=
false`, raw EL) or bypassed (hand-built HTML, `@ResponseBody` strings)."

**3. Content Security Policy (CSP) — defense in depth, not a fix.** CSP is an HTTP response header
(`Content-Security-Policy`) that tells the browser which script sources to trust. A strict policy (e.g. no
`unsafe-inline`, scripts only from your origin or a nonce) can **stop an injected inline `<script>` from
running even if encoding fails** — a valuable second layer. But CSP is **not** a substitute for encoding: it is
easy to misconfigure, does not cover every injection (e.g. some attribute/DOM cases), and older browsers vary.
Treat it as a seatbelt that limits damage, while correct encoding is not crashing in the first place. (Response
headers and their security relate to Module 05/06.)

**4. SAST and DAST (automated detection).**
- **SAST** (Static Application Security Testing) scans source/bytecode at rest. **SpotBugs + FindSecBugs**
  (wired into this lab's `pom.xml`) ships XSS detectors and can flag some tainted-data-to-output flows and
  template issues. Run `mvn spotbugs:check` in the build to fail on findings. **Be honest about its limits**
  (Lab Exercise 6): SAST does not reliably catch every Spring/Thymeleaf sink — it may miss the hand-built
  `@ResponseBody` string concatenation or the `th:utext` template — so a clean SAST run is a floor, not proof.
- **DAST** (Dynamic Application Security Testing) probes the *running* app with payloads and watches the
  responses — conceptually what you do by hand in the lab when you submit a benign marker and see whether it
  executes or renders as text. Automated DAST scanners (e.g. OWASP ZAP, against *your own* app only) complement
  SAST by testing the live behaviour SAST cannot see.

**5. Code review and tests.** A reviewer asks, for every sink: *what context is this, and is it encoded for that
context? Was auto-escaping turned off?* Lock the fix in with a **regression test** that asserts the response is
**encoded** — exactly the MockMvc tests in this lab (`content().string(containsString("&lt;script&gt;"))` and
`not(containsString("<script>"))`). The test turns "we fixed it" into "it stays fixed."

Layered: **encode (primary) + auto-escaping defaults + CSP (containment) + SAST/DAST (detection) + review &
tests (assurance).** Each covers the others' blind spots.

## Key takeaways

- **XSS is an output-encoding failure**: untrusted data placed into an output context and interpreted as code.
  Reflected, stored, and DOM-based differ only in *when/where* the unencoded data is served.
- **Input validation (Module 03) is necessary but not sufficient.** Legitimate data contains context-special
  characters; the danger depends on the destination. **Validate in, encode out** — defense in depth.
- **Context decides the encoder.** HTML text, HTML attribute, JavaScript, URL, and CSS each need their own
  encoding. The wrong-context encoder is a real bug.
- Use **framework auto-escaping** (`th:text`, `<c:out>`) for template HTML, and the **OWASP Java Encoder** for
  hand-built output and non-HTML contexts. Never hand-roll escaping.
- **Encode, don't sanitize** — unless the field is intentionally rich text, which needs a **vetted allowlist
  sanitizer**. Store raw; encode late, at output, for the destination context.
- Defend in depth: encoding (primary) + auto-escaping defaults + **CSP** (containment) + **SAST/DAST**
  (detection) + review and regression **tests**. The flaw is **CWE-79**, OWASP **A03**.

## Further reading

Public references only.

- **OWASP** — [Cross Site Scripting (XSS)](https://owasp.org/www-community/attacks/xss/);
  [XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html);
  [DOM-based XSS Prevention](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html);
  [Content Security Policy Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html).
- **OWASP Java Encoder** — [project page](https://owasp.org/www-project-java-encoder/) and
  [GitHub](https://github.com/OWASP/owasp-java-encoder). **OWASP Java HTML Sanitizer** (for rich text) —
  [project page](https://owasp.org/www-project-java-html-sanitizer/).
- **CWE** — [CWE-79: Improper Neutralization of Input During Web Page Generation (XSS)](https://cwe.mitre.org/data/definitions/79.html).
- **Thymeleaf** — [Standard Dialect: text vs. utext / escaping](https://www.thymeleaf.org/doc/tutorials/3.1/usingthymeleaf.html).
- **Spring** — [Spring Security: default security headers / CSP](https://docs.spring.io/spring-security/reference/servlet/exploits/headers.html).
- **MDN** — [Content-Security-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy).
- Tooling — [FindSecBugs](https://find-sec-bugs.github.io/) and [OWASP ZAP](https://www.zaproxy.org/) (DAST,
  for use against your own applications only).
