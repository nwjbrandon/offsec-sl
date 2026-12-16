# Answers: Security Misconfigurations with Java

Course: SJD-100, Module 06 · Level 100

Worked solutions for every exercise in `../lab/README.md`. The full hardened files are in
[`solution/`](solution/):

- [`solution/application.properties`](solution/application.properties) — fixes 1, 2, 3, 6
- [`solution/PermissiveCorsConfig.java`](solution/PermissiveCorsConfig.java) — fix 4
- [`solution/SecurityHeadersFilter.java`](solution/SecurityHeadersFilter.java) — fix 5 (a new file)

Apply them by copying each over the matching file in `../lab/misconfig-app/` (and adding the new filter),
then restart the app (`Ctrl-C`, then `APP_API_KEY='local-only-test-value' mvn spring-boot:run`).

---

## Exercise 1 — Reconnaissance

Running the probes against the shipped app reveals six misconfigurations:

| # | Probe | What it shows | Misconfiguration |
|---|-------|---------------|------------------|
| 1 | `GET /actuator` | a long list of endpoints (`env`, `beans`, `heapdump`, `mappings`, `configprops`, `loggers`, ...) | **Actuator fully exposed** (CWE-16/200) |
| 2 | `GET /actuator/env` | the full property list, including `app.api-key` with its value shown | **Secret leaked via env** (CWE-798/200) |
| 3 | `GET /api/boom` | JSON with `"trace": "java.lang.IllegalStateException: simulated internal failure...\n\tat ..."` | **Stack trace in error** (CWE-200) |
| 4 | `GET /api/hello` with `Origin: http://evil.example` | `Access-Control-Allow-Origin: http://evil.example` + `Access-Control-Allow-Credentials: true` | **Permissive CORS** (CWE-942) |
| 5 | headers on `GET /api/hello` | none of `X-Content-Type-Options`, `X-Frame-Options`, `Content-Security-Policy`, `Referrer-Policy` | **Missing security headers** |
| 6 | headers on any response | `Server: Apache-Tomcat/10.1.31 (Java/21)` | **Verbose server banner** |

Reasoning: an attacker always enumerates before exploiting. Each probe is a question — *what is reachable,
what does it tell me, what protections are off* — and the shipped app answers all of them generously. That
free reconnaissance is exactly what hardening removes.

## Exercise 2 — Lock down Actuator

In `application.properties`, replace the three `management.*` lines with:

```properties
management.endpoints.web.exposure.include=health
management.endpoint.env.show-values=NEVER
management.endpoint.health.show-details=never
```

Restart, then verify:

```bash
$ curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8080/actuator/env
404
$ curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8080/actuator/heapdump
404
$ curl -s http://localhost:8080/actuator/health
{"status":"UP"}
```

Reasoning — **least functionality.** `include=*` was a convenience default that exposed the entire
management plane unauthenticated. `env`/`configprops` leak secrets; `heapdump` streams a copy of live
memory (session tokens, keys) to anyone. Narrowing exposure to `health` removes all of that while keeping
monitoring alive. `show-values=NEVER` is defence in depth: even if exposure is widened later, `env` will
not print secret values. In production you would additionally require authentication (Spring Security) for
any endpoint beyond `health`, and often move the management endpoints to a separate, non-public port
(`management.server.port`).

Dead end worth knowing: trying to "fix" this by blocking `/actuator/env` at a reverse proxy while leaving
`include=*` is brittle — `/actuator/beans`, `/heapdump`, and new endpoints in future Spring versions stay
open. Fix it at the source (exposure), not downstream.

## Exercise 3 — Stop leaking stack traces

Replace the `server.error.*` block with:

```properties
server.error.include-stacktrace=never
server.error.include-message=never
server.error.include-exception=false
server.error.include-binding-errors=never
```

Restart, then:

```bash
$ curl -s http://localhost:8080/api/boom
{"timestamp":"2026-...","status":500,"error":"Internal Server Error","path":"/api/boom"}
```

No `trace`, no exception class, no message. The full stack trace still prints in the terminal running the
app — operators keep their diagnostics, attackers get nothing.

Reasoning: this is the configuration face of Module 02's logging lesson. `include-stacktrace=always` was an
insecure, developer-friendly default (CWE-1188). The generic body still carries enough for a legitimate
client (status, path, timestamp) but nothing that aids reconnaissance.

## Exercise 4 — CORS allowlist

Replace the body of `PermissiveCorsConfig.addCorsMappings` with the allowlist (see
[`solution/PermissiveCorsConfig.java`](solution/PermissiveCorsConfig.java)):

```java
registry.addMapping("/api/**")
        .allowedOrigins("http://localhost:8080")
        .allowedMethods("GET", "POST")
        .allowedHeaders("Content-Type")
        .allowCredentials(true);
```

Restart, then:

```bash
$ curl -si http://localhost:8080/api/hello -H 'Origin: http://evil.example' | grep -i access-control-allow-origin
$          # (nothing printed — the untrusted origin gets no ACAO header)
```

Reasoning: the dangerous combination was `allowedOriginPatterns("*")` + `allowCredentials(true)`, which
reflects *any* origin and lets it carry cookies. `allowedOrigins("http://localhost:8080")` is an explicit
allowlist, so Spring's CORS processor returns 403 (and no `Access-Control-Allow-Origin`) for any other
origin. Note Spring forbids `allowedOrigins("*")` together with credentials outright; the *pattern* form
was the loophole the shipped code abused. Keep the allowlist to the origins you actually serve.

## Exercise 5 — Security headers + silence the banner

Add a new file `SecurityHeadersFilter.java` to the app's package (see
[`solution/SecurityHeadersFilter.java`](solution/SecurityHeadersFilter.java)):

```java
@Component
public class SecurityHeadersFilter extends OncePerRequestFilter {
    @Override protected void doFilterInternal(HttpServletRequest request,
            HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        response.setHeader("X-Content-Type-Options", "nosniff");
        response.setHeader("X-Frame-Options", "DENY");
        response.setHeader("Content-Security-Policy", "default-src 'self'");
        response.setHeader("Referrer-Policy", "no-referrer");
        filterChain.doFilter(request, response);
    }
}
```

Then **delete** the `server.server-header=Apache-Tomcat/10.1.31 (Java/21)` line from
`application.properties`. Restart, then:

```bash
$ curl -si http://localhost:8080/api/hello | grep -iE 'x-content-type-options|x-frame-options|content-security-policy|referrer-policy'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Content-Security-Policy: default-src 'self'
Referrer-Policy: no-referrer
$ curl -si http://localhost:8080/api/hello | grep -i '^server:'
$          # (nothing — no Server header)
```

Reasoning: the protective headers are opt-in, so their absence is the misconfiguration. A `@Component`
filter extending `OncePerRequestFilter` is registered by Spring Boot automatically and runs on every
response — one central place, no per-controller duplication. Removing `server.server-header` makes embedded
Tomcat send no `Server` header, denying the version-fingerprint. `Strict-Transport-Security` is omitted
deliberately because the lab is plain HTTP on localhost; add it only when serving over TLS. In a project
already using Spring Security you would configure these via its `headers()` DSL instead of a hand-written
filter.

## Exercise 6 — Externalize the secret

In `application.properties` replace the hardcoded value with a placeholder referencing an environment
variable:

```properties
app.api-key=${APP_API_KEY:}
```

Verify:

```bash
$ curl -s http://localhost:8080/api/hello
{"message":"hello from the SJD-100 misconfig lab","apiKeyConfigured":false}

$ # stop the app, then:
$ APP_API_KEY='local-only-test-value' mvn spring-boot:run
$ curl -s http://localhost:8080/api/hello
{"message":"hello from the SJD-100 misconfig lab","apiKeyConfigured":true}
```

Reasoning: the repository must hold the secret's *name*, never its *value*. `${APP_API_KEY:}` reads the
variable at runtime and falls back to empty if unset (so the app still starts for a quick check). The
`.gitignore` already excludes `.env` so a local secret file cannot be committed. Crucially, because the old
placeholder value was once committed, in the real world you would **rotate** the credential — deleting the
line does not erase it from git history. Stronger still: a secrets manager (Vault, cloud key vault) for
rotation and audit.

## Exercise 7 — Full hardening pass

With all fixes applied and the app started as `APP_API_KEY='local-only-test-value' mvn spring-boot:run`:

```bash
$ mvn test
...
Tests run: 5, Failures: 0, Errors: 0, Skipped: 0
BUILD SUCCESS

$ for e in env beans heapdump; do \
    printf '%s -> ' $e; curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8080/actuator/$e; done
env -> 404
beans -> 404
heapdump -> 404
$ curl -s -o /dev/null -w 'health -> %{http_code}\n' http://localhost:8080/actuator/health
health -> 200

$ grep -rn 'S3cr3t-DEV-PLACEHOLDER' . --include='*.properties' --include='*.java'
$          # (no matches)
```

All five tests pass — including `healthIsStillUp`, proving the hardening did not break functionality. This
is the acceptance gate: locked down **and** still working.

## Exercise 8 — SAST and its limits

```bash
$ mvn spotbugs:check
```

SpotBugs/FindSecBugs scans compiled **bytecode**. In this app it finds little or nothing security-relevant,
because the controller and CORS code are not the sort of taint-flow sinks it specializes in — and, more
importantly, **it never reads `application.properties`**. The actuator exposure, error verbosity, server
banner, and secret are all property settings; the CORS policy and the missing headers are design/config
choices. None are bytecode patterns SpotBugs matches.

The lesson (the point of the exercise):

- SAST catches **code-level** sink patterns (it *would* flag an XML parser built without
  `disallow-doctype-decl`, or native `readObject()` on untrusted input — the XXE/deserialization items from
  the content) but is **blind to configuration**.
- **Configuration review** (a human with the hardening checklist, diffing against a baseline profile) is
  what catches actuator exposure, error verbosity, CORS, headers, and the banner.
- **Runtime checks** (`curl -i`, the MockMvc tests, a passive scan) confirm the live app actually behaves
  as the config intends.
- **Secret scanning** (gitleaks, truffleHog) catches the committed credential — including in git history —
  which SAST does not look for.

Defense in depth applied to tooling: each layer covers the others' blind spots.

---

## Self-check quiz

1. What distinguishes a *security misconfiguration* from a code vulnerability, and which two CWE IDs anchor
   the family?
2. Why is `management.endpoints.web.exposure.include=*` so dangerous? Name two specific Actuator endpoints
   and what each leaks.
3. A teammate "fixes" verbose errors by setting `server.error.include-stacktrace=on-param`. Why is that
   still risky, and what is the safe value?
4. What exact combination makes a CORS policy dangerous, and why does `allowedOriginPatterns("*")` with
   credentials defeat the browser's protection?
5. Name the four security response headers added in the lab and, in one phrase each, what they do.
6. The server defaults to **not** listing directories in embedded Tomcat. Is "it's the default" a
   sufficient reason to stop worrying about directory listing? Why or why not?
7. You deleted a hardcoded API key from `application.properties` and committed. Is the secret safe now?
   What must you actually do?
8. Which misconfigurations in this lab does SpotBugs/FindSecBugs **not** catch, and why? Which tool layer
   catches each?
9. What is the config-level fix for XXE (CWE-611) on a Java XML parser?
10. State the two secure-coding principles this whole module is built on, in your own words.

### Answers

1. A misconfiguration is a weakness in **settings** (how the app/framework/server is configured), not in
   the code logic; the fix is a config change. It is anchored by **CWE-16 (Configuration)** and **CWE-1188
   (Insecure Default Initialization of Resource)**, under OWASP A05:2021.
2. It exposes **every** Actuator endpoint over HTTP with no authentication. `/actuator/env` leaks all
   configuration properties (including secrets); `/actuator/heapdump` streams a dump of live memory
   (tokens, session data). (`/actuator/beans`, `/configprops`, `/mappings` also reveal internals.)
3. `on-param` lets a client *request* the stack trace with a query parameter — so an attacker just adds the
   parameter and gets the trace. The safe value is **`never`** (plus `include-message=never`,
   `include-exception=false`).
4. Reflecting any origin (`allowedOriginPatterns("*")`) **together with** `allowCredentials(true)`. It
   echoes the caller's `Origin` back and permits cookies, so any site the victim visits can make
   authenticated requests to your API and read the responses. Fix: an explicit origin allowlist.
5. `X-Content-Type-Options: nosniff` (stop MIME-sniffing); `X-Frame-Options: DENY` (block framing /
   clickjacking); `Content-Security-Policy: default-src 'self'` (restrict where resources load from — XSS
   defense in depth); `Referrer-Policy: no-referrer` (limit URL leakage in the `Referer` header).
6. No. Defaults can change between versions, and a reverse proxy, a custom `web.xml`, or a `server.tomcat`
   setting can turn listing on. You still verify it is off (least functionality), rather than assuming.
7. Not safe — the value remains in **git history** forever. You must **rotate** the credential (issue a new
   one, revoke the old) and keep only a placeholder/env-var reference in the repo going forward.
8. It misses actuator exposure, error verbosity, the server banner, the permissive CORS policy, and the
   missing headers — because those live in `application.properties` / config, which SAST does not read.
   Configuration **review** catches the config items, runtime **curl/header checks** confirm live behavior,
   and **secret scanning** catches the committed key. SAST *would* catch code-level XXE/deserialization
   sinks.
9. Disable DOCTYPE declarations and external entities on the parser, e.g.
   `factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)` (and disable external
   general/parameter entities), so crafted XML cannot pull in local files or remote resources.
10. **Secure defaults** — the default state of the system is the safe state; you open things up
    deliberately. **Least functionality** — enable only the endpoints, features, and dependencies you
    actually use; everything else is attack surface and stays off.
