# Security Misconfigurations with Java

Course: SJD-100, Module 06 · Level 100 (OSCC-SJD) · Builds on Module 01 (*Secure Coding Principles*),
Module 02 (*Error Handling and Logging*), Module 03 (*Input Validation*), Module 04 (*Output Encoding*)
and Module 05 (*HTTP Cookie Security*). Assumes the course prerequisites: working knowledge of Java, and
basic HTML/JavaScript/CSS/SQL and HTTP.

> **Scope and honesty.** The first five modules were about the *code* you write — validating input,
> encoding output, setting cookie flags. This module is about everything *around* the code: the
> **configuration** that decides how your application and its framework behave once deployed. A single
> property left at a convenient development value — an exposed management endpoint, a stack trace shown to
> the world, a wildcard CORS rule, a secret pasted into a config file — can hand an attacker as much as any
> code bug. We define each common misconfiguration, explain the risk, and show the secure value, all
> demonstrated against a tiny Spring Boot 3.x app you run on **your own machine**. There is no remote
> target: the only "attack" is sending your own app a `curl` request and reading what it leaks. The lab is
> **build-then-fix** — the app ships deliberately misconfigured, you identify each problem, and you harden
> the configuration until the checks pass. We stay at the configuration layer; deep topics such as XML
> External Entity (XXE) parsing and Java native-deserialization gadget chains are *defined* here and
> *fixed* at the config level (disable the dangerous feature), but their full exploitation belongs to later,
> higher-level material. Configuration hardening is **defense in depth**: it shrinks the attack surface and
> removes free wins, but it never replaces the input/output controls from Modules 03–05.

## Learning objectives

By the end of this module you should be able to:

1. Define **security misconfiguration** and explain why **insecure defaults** and **leftover development
   settings** are a distinct weakness class (CWE-16, CWE-1188) separate from code bugs.
2. Identify the common Java/Spring misconfigurations: **verbose errors and stack traces** in production,
   **exposed Actuator / management endpoints**, **default or hardcoded credentials**, **directory listing**,
   **permissive CORS**, **missing security response headers**, **unnecessary enabled features/dependencies**,
   **insecure deserialization/XML (XXE) parser defaults** (CWE-611), and **verbose server banners**.
3. Explain the risk of each and state the **secure default** or hardened value that removes it.
4. Externalize **secrets** out of source and configuration files into environment variables / a secrets
   manager, using placeholders in the repository.
5. Harden a Spring Boot 3.x application's configuration and **prove** it with MockMvc tests and `curl`
   checks against `localhost`: endpoints locked down, headers present, errors not leaking.
6. Build a **detection and mitigation** routine: configuration review, security-header checks, and
   dependency/secret scanning wired into the build.

## Background

### What a security misconfiguration is

A **security misconfiguration** is a weakness that comes not from a flaw in the code you wrote but from the
**settings** that govern how your application, framework, server, or dependencies run. The code can be
perfectly validated and encoded and still be insecure because a switch is in the wrong position: an
administrative endpoint is reachable by anyone, errors print internal detail to the client, or a feature you
never use is turned on and exposed.

Two root causes dominate, and they map to two CWE identifiers worth knowing at this level:

- **Insecure defaults (CWE-1188, Insecure Default Initialization of Resource).** A component ships with a
  setting chosen for *convenience* — easy local development, quick demos — not for *production safety*. If
  you deploy without changing it, you deploy the insecure value. Verbose error pages and broad management
  endpoints are classic insecure defaults.
- **Leftover development / misapplied configuration (CWE-16, Configuration).** A value that was fine on a
  laptop (debug logging, `*` origins, a test password) rides along into production because nobody reviewed
  the config as part of shipping. The broad family is **OWASP Top 10 A05:2021 – Security Misconfiguration**.

The defining trait: the fix is almost always a **configuration change**, not a code rewrite. That makes
misconfigurations cheap to fix *and* cheap to re-introduce, which is exactly why they are so common.

### The principle: secure defaults and least functionality

Two secure-coding principles from Module 01 do most of the work here:

- **Secure defaults.** The *default* state of the system must be the *safe* state. A new endpoint, a new
  dependency, a fresh install should start locked down, and you open things deliberately. "Fail closed"
  applied to configuration.
- **Least functionality (economy of mechanism / minimize attack surface).** Enable only the features,
  endpoints, and dependencies you actually use. Everything that is on is something that can be attacked,
  misconfigured, or carry its own vulnerability. Turn the rest *off*.

Every hardening step below is one of these two principles made concrete.

```
   An HTTP request to your Spring Boot app meets many configurable layers.
   A misconfiguration at ANY layer is a free win for the attacker.

   client ─▶ [ server banner ]      verbose version string?        (info leak)
           ─▶ [ CORS policy ]        who may call cross-origin?      (* = anyone)
           ─▶ [ security headers ]   X-Frame, nosniff, CSP present?  (missing = weaker)
           ─▶ [ your controller ]    (the code from Modules 03–05)
           ─▶ [ error handling ]     stack trace to client?          (info leak)
           ─▶ [ management plane ]   /actuator/* exposed? authed?    (RCE-adjacent)
           ─▶ [ config & secrets ]   password/API key in the file?   (credential leak)
```

### The common Java/Spring misconfigurations

Each is defined with its risk and its secure value. The lab makes four of them concrete; the rest you must
be able to recognize and state the fix for.

#### 1. Verbose errors and stack traces in production

A stack trace is a developer's best friend and an attacker's reconnaissance gift. Spring Boot can be told to
include the exception class, message, full stack trace, and binding errors in the error response. Returned
to a client, that leaks framework versions, internal class and package names, file paths, SQL fragments, and
the shape of your code — a map for the next attack, and sometimes the secret itself in an exception message.
This is **information exposure (CWE-200)** driven by configuration. Secure value: **never** include the
stack trace, exception, or message in a response sent to clients (`server.error.include-stacktrace=never`,
message and exception off); show a generic error and log the detail server-side (Module 02).

#### 2. Exposed management / Actuator endpoints

**Spring Boot Actuator** adds operational endpoints under `/actuator` — health, metrics, and far more
sensitive ones: `/actuator/env` (every configuration property, including secrets), `/actuator/beans`,
`/actuator/mappings`, `/actuator/configprops`, `/actuator/heapdump` (a downloadable dump of live memory),
and `/actuator/loggers`. Exposing them all over HTTP, unauthenticated, is one of the highest-impact
misconfigurations in the Java world: `env`/`configprops` leak credentials, `heapdump` leaks live memory
(tokens, session data), and historically some actuator endpoints have enabled remote code execution. The
insecure value is `management.endpoints.web.exposure.include=*`. Secure value: expose **only** what you need
(typically `health`), keep sensitive values masked, and require authentication for anything beyond health.

#### 3. Default or hardcoded credentials

Shipping with a built-in `admin/admin`, a framework's auto-generated-but-committed password, or a database
account left at its vendor default means anyone who reads the manual can log in. Closely related:
**hardcoding secrets** (passwords, API keys, tokens) directly in `application.properties` or `.java`
source — which also lands them in version control forever. This is **CWE-798 (Use of Hard-coded
Credentials)** and **CWE-1188**. Secure approach: no default credentials; force a credential to be set at
install; and **externalize** every secret out of the repo (next section).

#### 4. Directory listing / static-content exposure

A web server configured to list the contents of a directory when no index file is present turns your static
folder into a file browser — source, backups, `.git`, config files, all enumerable. Embedded Tomcat in
Spring Boot does **not** list directories by default (a secure default), but a misconfigured `web.xml`,
reverse proxy, or `server.tomcat` setting can turn it on. Secure value: directory listing **off**; serve
only an explicit allowlist of static resources.

#### 5. Permissive CORS

**Cross-Origin Resource Sharing (CORS)** is the browser mechanism that decides which *other* origins may
read responses from your API. A permissive policy — reflecting any `Origin` back
(`allowedOriginPatterns("*")`) *and* allowing credentials — lets any malicious website make
authenticated requests to your API in a logged-in victim's browser and read the responses. This is
**CWE-942 (Permissive Cross-domain Policy with Untrusted Domains)**. Secure value: allowlist the **specific**
trusted origins, allow only the methods/headers you need, and never combine a wildcard origin with
`allowCredentials(true)`.

#### 6. Missing security response headers

A handful of HTTP response headers instruct the browser to enable built-in protections. Their *absence* is a
misconfiguration because the safe behavior is opt-in:

| Header | What it does | Hardened value (example) |
|--------|--------------|--------------------------|
| `X-Content-Type-Options` | Stops MIME-sniffing a response into a different type | `nosniff` |
| `X-Frame-Options` | Blocks framing of your pages (clickjacking) | `DENY` |
| `Content-Security-Policy` | Restricts where scripts/resources may load from (defense in depth vs XSS, Module 04) | `default-src 'self'` |
| `Referrer-Policy` | Limits how much URL is leaked in the `Referer` header | `no-referrer` |
| `Strict-Transport-Security` | Forces HTTPS for future visits (set only when served over TLS) | `max-age=31536000` |

Secure value: set these centrally (a filter, or Spring Security's header support) so every response carries
them.

#### 7. Unnecessary enabled features and dependencies

Every enabled feature and every dependency on the classpath is attack surface and a potential source of its
own CVEs. Shipping DevTools, an in-memory admin console (e.g. the H2 web console), sample/demo endpoints, or
unused starters into production widens the target for no benefit. Secure value: **least functionality** —
remove unused dependencies, disable developer-only features in production profiles, and treat every addition
as a decision.

#### 8. Insecure deserialization and XML (XXE) parser defaults

Two dangerous behaviors are governed by configuration, not by your application logic:

- **XML External Entities (XXE), CWE-611.** A default-configured Java XML parser (`DocumentBuilderFactory`,
  `SAXParserFactory`, `XMLInputFactory`) will, unless told otherwise, resolve external entities and DOCTYPE
  declarations in input XML — letting an attacker read local files or reach internal systems through a
  crafted document. Secure value: **disable DOCTYPEs and external entities** on every XML parser
  (`setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)` and related).
- **Java native deserialization.** Calling `ObjectInputStream.readObject()` on attacker-controlled bytes can
  trigger "gadget chains" that run code during deserialization. Secure value: do not deserialize untrusted
  data with native Java serialization at all; prefer a data format like JSON with a safe, type-restricted
  mapper.

At this level you need to *recognize* these and know the config-level fix is "turn the dangerous default
off"; the exploitation internals are later material.

#### 9. Verbose server banners

By default or by misconfiguration, a server can advertise its exact product and version in the `Server`
response header (e.g. `Apache-Tomcat/10.1.x (Java/21)`) or in `X-Powered-By`. This hands an attacker a
precise version to match against known CVEs. Low severity alone, but free reconnaissance. Secure value:
suppress or genericize the `Server` header and remove `X-Powered-By`.

### Externalizing secrets

A secret belongs in the **runtime environment**, never in the source tree. The pattern, in increasing order
of strength:

1. **Environment variables / an untracked `.env`.** Reference them in config with a placeholder:
   `app.api-key=${APP_API_KEY}`. The repo holds the *name*, never the *value*.
2. **A secrets manager** (HashiCorp Vault, AWS Secrets Manager, cloud key vault) for rotation and auditing.

In the repository you commit only a **placeholder** (`APP_API_KEY=changeme-local-only`) and a sample file.
The real value is injected at deploy time. This keeps secrets out of version control — where, once
committed, they live in history forever even after being "removed" — and lets each environment hold its own.
If a secret ever lands in the repo, treat it as compromised: **rotate it**, do not merely delete the line.

## Technique walkthroughs

Each walkthrough is **insecure config → why it is risky → the secure fix**, matching the lab app. Run the app
first and watch it leak, then harden the configuration and confirm with the tests and `curl`.

### Walkthrough 1 — Lock down Actuator exposure

**Insecure config** (`application.properties`):

```properties
# Convenient for a demo, catastrophic in production: exposes EVERY actuator
# endpoint over HTTP with no authentication.
management.endpoints.web.exposure.include=*
management.endpoint.env.show-values=ALWAYS
management.endpoint.health.show-details=always
```

**Why it is risky.** With `include=*`, `GET /actuator/env` dumps every property (including the hardcoded API
key below), `GET /actuator/configprops` and `/beans` reveal the app's internals, and `GET /actuator/heapdump`
downloads a snapshot of live memory. None of it requires a login. This is the single highest-impact item in
the lab.

**Secure fix.** Expose only `health`, mask values, and hide details:

```properties
# Least functionality: health is all the outside needs. Everything else off.
management.endpoints.web.exposure.include=health
management.endpoint.env.show-values=NEVER
management.endpoint.health.show-details=never
```

After this, `GET /actuator/env` returns **404** and `GET /actuator/health` still returns `{"status":"UP"}`,
so monitoring keeps working. In a real deployment you would additionally put any remaining management
endpoint behind authentication (Spring Security) and/or a separate, non-public management port.

### Walkthrough 2 — Stop leaking stack traces in errors

**Insecure config.** The app forces full error detail into every response:

```properties
server.error.include-stacktrace=always
server.error.include-message=always
server.error.include-exception=true
```

**Why it is risky.** `GET /api/boom` throws on purpose. With these settings the JSON error response contains
the exception class, its message, and the entire stack trace — framework versions, package names, line
numbers. That is **CWE-200** reconnaissance, served to anyone. (Module 02 taught the same lesson for logging;
this is its configuration face.)

**Secure fix.**

```properties
server.error.include-stacktrace=never
server.error.include-message=never
server.error.include-exception=false
```

Now the client gets a generic error body (status, timestamp, path) and the detail stays in the server log
where operators — not attackers — can read it.

### Walkthrough 3 — Tighten CORS to an allowlist

**Insecure config** (`PermissiveCorsConfig.java`):

```java
registry.addMapping("/**")
        .allowedOriginPatterns("*")   // reflects ANY origin back
        .allowedMethods("*")
        .allowCredentials(true);      // ...and lets it send cookies
```

**Why it is risky.** A preflight from `http://evil.example` is answered with
`Access-Control-Allow-Origin: http://evil.example` and `Access-Control-Allow-Credentials: true`. Any website
a victim visits can now make credentialed calls to your API and read the responses — **CWE-942**.

**Secure fix.** Allowlist the exact origin(s) you serve, and the methods you use:

```java
registry.addMapping("/api/**")
        .allowedOrigins("http://localhost:8080")  // explicit, not a wildcard
        .allowedMethods("GET", "POST")
        .allowCredentials(true);
```

Now a preflight from `http://evil.example` gets **no** `Access-Control-Allow-Origin` header (Spring returns
403 for the disallowed origin), while your own origin still works.

### Walkthrough 4 — Add the missing security headers (and silence the banner)

**Insecure config.** The app sends none of the protective headers, and it advertises its server version:

```properties
# A verbose banner hands attackers an exact version to match CVEs against.
server.server-header=Apache-Tomcat/10.1.31 (Java/21)
```

**Why it is risky.** No `X-Content-Type-Options`, `X-Frame-Options`, `Content-Security-Policy`, or
`Referrer-Policy` means the browser's built-in protections stay off (clickjacking, MIME-sniffing, weaker XSS
defense in depth). The `Server` header leaks the exact stack.

**Secure fix.** Add a small filter that sets the headers on every response, and **remove** the banner line so
no `Server` header is sent:

```java
@Component
public class SecurityHeadersFilter extends OncePerRequestFilter {
    @Override protected void doFilterInternal(HttpServletRequest req,
            HttpServletResponse res, FilterChain chain) throws ServletException, IOException {
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader("X-Frame-Options", "DENY");
        res.setHeader("Content-Security-Policy", "default-src 'self'");
        res.setHeader("Referrer-Policy", "no-referrer");
        chain.doFilter(req, res);
    }
}
```

Delete the `server.server-header=...` line and embedded Tomcat sends no `Server` header. (In a Spring
Security app you would use its `headers()` DSL instead of a hand-written filter; the filter keeps this lab
dependency-light.)

### Walkthrough 5 — Externalize the secret

**Insecure config.** A real-looking secret sits in the committed properties file:

```properties
app.api-key=S3cr3t-DEV-PLACEHOLDER-do-not-use
```

**Why it is risky.** Anyone with repository access has the key, it is in git history forever, and (combined
with Walkthrough 1) `/actuator/env` serves it over HTTP. **CWE-798.**

**Secure fix.** Reference an environment variable; keep only a placeholder name in the repo:

```properties
# Value is injected at runtime from the APP_API_KEY environment variable.
app.api-key=${APP_API_KEY:}
```

Run with `APP_API_KEY=... mvn spring-boot:run`. The repo now contains the variable's *name*, not its value.
Because the old value was committed, in the real world you would also **rotate** it.

## Tools reference

The lab uses a minimal, fully pinned toolchain so the build is reproducible on any machine.

| Tool | Version (pinned) | What it is / key use | One-line example |
|------|------------------|----------------------|------------------|
| **Temurin JDK** | 21 (LTS) | Eclipse Adoptium build of the JDK; compiles and runs the app | `java -version` |
| **Apache Maven** | 3.9.x | Build and dependency tool | `mvn clean test` |
| **Spring Boot** | 3.3.5 | App framework (Spring Framework 6.1.x + embedded Tomcat); all config lives here | `mvn spring-boot:run` |
| **Spring Boot Actuator** | (via parent) | The management endpoints you must lock down | `curl localhost:8080/actuator/health` |
| **JUnit 5 + MockMvc** | via `starter-test` | The hardening tests you must make pass; no port bound | `mvn test` |
| **curl** | system | Manual verification of headers, errors, and endpoints against `localhost` | `curl -i localhost:8080/api/hello` |
| **SpotBugs + FindSecBugs** | 4.8.5.0 / 1.13.0 | **SAST**: flags insecure patterns in bytecode | `mvn spotbugs:check` |

Key properties: `management.endpoints.web.exposure.include` (what Actuator exposes),
`server.error.include-stacktrace` (error leakage), `server.server-header` (banner). Key classes:
`OncePerRequestFilter` (set headers), `WebMvcConfigurer#addCorsMappings` (CORS allowlist),
`${ENV_VAR:default}` property placeholder (externalized secrets).

## Common pitfalls

- **Treating config as "not code."** Configuration is reviewed, version-controlled, and tested like code —
  because it is as security-critical as code. A config change ships a security change.
- **Hardening only the happy path.** Fix the error page but forget the 404/415 paths, or lock `/actuator`
  but leave `/actuator/` (trailing slash) or a management port open. Verify every variant.
- **Wildcard CORS with credentials.** `allowedOriginPatterns("*")` *plus* `allowCredentials(true)` is the
  dangerous combination. An allowlist of explicit origins is the fix; never the wildcard.
- **Leaving Actuator wide "just for staging."** Staging is internet-reachable often enough that "temporary"
  exposure is a breach. Expose `health` only, everywhere.
- **Secrets removed but not rotated.** Deleting a committed secret leaves it in git history. Rotate it; the
  old value is compromised.
- **Relying on "default is safe."** Some Spring Boot defaults are safe (directory listing off, Actuator
  exposure limited to `health`), but `server.error.*` and any CORS/headers you add are on *you*. Know which
  is which; don't assume.
- **Different config per environment, untracked.** Drift between dev and prod profiles is where
  misconfigurations hide. Keep profiles explicit and reviewed (`application-prod.properties`).
- **Disabling a protection to "make it work."** Turning off CSP or CORS checks to unblock a frontend is how
  the misconfiguration is born. Fix the allowlist instead.

## Detection and mitigation

Because this is a defensive course, detection and mitigation is the product. The weakness family is **OWASP
A05:2021 – Security Misconfiguration**, anchored by **CWE-16 (Configuration)** and **CWE-1188 (Insecure
Default Initialization)**, with specific children seen in the lab: **CWE-200** (info exposure via errors and
Actuator), **CWE-942** (permissive CORS), **CWE-798** (hardcoded credentials), and **CWE-611 (XXE)** for the
XML-parser defaults. Four layers, cheapest first.

**1. Configuration review (design + code review).** Treat every configuration file as reviewable code with a
checklist: *Are management endpoints limited to what's needed and authenticated? Do error responses hide
stack traces, messages, and exception types? Is CORS an explicit allowlist, never a wildcard-plus-credentials?
Are the security headers present? Is directory listing off? Are only needed features/dependencies enabled?
Are all secrets externalized (placeholders only in the repo)? Is the server banner suppressed?* Maintain a
**hardened baseline** (a reviewed `application-prod.properties`) and diff every change against it. This is the
only layer that catches intent — a bound that is wrong, an origin that should not be trusted.

**2. Security-header and endpoint checks (automated against a running app).** A smoke test — `curl -i` or a
scanner such as OWASP ZAP's passive scan, or Mozilla Observatory's methodology run locally — confirms, on
every deploy, that the protective headers are present, the `Server` banner is quiet, `/actuator/env` and
`/actuator/heapdump` return 404, and an error response carries no stack trace. The lab's MockMvc tests encode
these as build-time assertions; `curl` covers the few (banner, heapdump) that need a real server. Wire the
checks into CI so a regression **fails the build**.

**3. Dependency and secret scanning (automated, in the build and CI).**

- **Dependency scanning (SCA).** Unused and outdated dependencies are misconfiguration-adjacent attack
  surface. Run **OWASP Dependency-Check** or `mvn versions:display-dependency-updates` to flag vulnerable and
  stale libraries, and remove dependencies you do not use (least functionality).
- **Secret scanning.** Tools such as **gitleaks** or **truffleHog** scan the working tree *and git history*
  for committed credentials and keys. Run them pre-commit and in CI so a hardcoded secret (Walkthrough 5) is
  caught before it merges — and remember that a hit means **rotate**, not just delete.
- **SAST.** **SpotBugs + FindSecBugs** flags insecure code-level patterns (including XXE sinks — a parser
  built without `disallow-doctype-decl` — and native deserialization) directly in the bytecode. Run
  `mvn spotbugs:check` in the build.

**4. Secure defaults and least functionality (prevention by design).** The durable mitigation is to make the
*safe* state the *default* state: start from a locked-down baseline profile, enable features deliberately,
externalize secrets from day one, and keep a production profile that differs from development only in ways
you have reviewed. For XXE and native deserialization specifically, the mitigation is to disable the
dangerous capability at the source — DOCTYPEs/external entities off on every XML parser, and no native
deserialization of untrusted data. Layered, these four — review + runtime checks + scanning + secure
defaults — cover each other's blind spots: defense in depth applied to configuration itself.

## Key takeaways

- A **security misconfiguration** is a weakness in *settings*, not code: an insecure default (CWE-1188) or a
  leftover development value (CWE-16). The fix is a config change — cheap to make and cheap to re-introduce.
- Two principles cover the field: **secure defaults** (the default state is the safe state) and **least
  functionality** (enable only what you use).
- The high-impact items in Java/Spring: **exposed Actuator** (`env`, `heapdump` → credential and memory
  leak), **verbose errors/stack traces** (CWE-200), **permissive CORS** (CWE-942), **missing security
  headers**, **default/hardcoded credentials** (CWE-798), **unnecessary features**, **insecure XML/deser
  defaults** (CWE-611), **directory listing**, and **verbose server banners**.
- **Externalize every secret**: placeholders and env-var names in the repo, real values injected at runtime;
  a committed secret must be **rotated**, not just deleted.
- Verify with both **MockMvc tests** (endpoints locked, headers present) and **`curl`** against `localhost`
  (banner quiet, heapdump gone, no stack trace).
- Mitigation = **configuration review** + **security-header/endpoint checks** + **dependency/secret
  scanning** + **secure-default baseline**, layered.
- Configuration hardening is **defense in depth**; it shrinks the attack surface but never replaces input
  validation and output encoding (Modules 03–05).

## Further reading

Public references only.

- **OWASP** — [Top 10 A05:2021 Security Misconfiguration](https://owasp.org/Top10/A05_2021-Security_Misconfiguration/);
  [REST Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html);
  [HTTP Security Response Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html);
  [XML External Entity Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html);
  [Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html).
- **CWE** — [CWE-16 Configuration](https://cwe.mitre.org/data/definitions/16.html),
  [CWE-1188 Insecure Default Initialization of Resource](https://cwe.mitre.org/data/definitions/1188.html),
  [CWE-200 Exposure of Sensitive Information](https://cwe.mitre.org/data/definitions/200.html),
  [CWE-611 Improper Restriction of XML External Entity Reference](https://cwe.mitre.org/data/definitions/611.html),
  [CWE-798 Use of Hard-coded Credentials](https://cwe.mitre.org/data/definitions/798.html),
  [CWE-942 Permissive Cross-domain Policy](https://cwe.mitre.org/data/definitions/942.html).
- **Spring** — [Spring Boot Actuator: Production-ready Features](https://docs.spring.io/spring-boot/reference/actuator/index.html);
  [Spring Boot application properties reference](https://docs.spring.io/spring-boot/appendix/application-properties/index.html);
  [Spring Security HTTP response headers](https://docs.spring.io/spring-security/reference/servlet/exploits/headers.html).
- **MDN** — [Cross-Origin Resource Sharing (CORS)](https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS).
- **Tools** — [OWASP Dependency-Check](https://owasp.org/www-project-dependency-check/),
  [gitleaks](https://github.com/gitleaks/gitleaks),
  [SpotBugs](https://spotbugs.github.io/) and [Find Security Bugs](https://find-sec-bugs.github.io/).
