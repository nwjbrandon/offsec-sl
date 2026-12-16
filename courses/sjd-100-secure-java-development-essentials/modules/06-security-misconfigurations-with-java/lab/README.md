# Lab: Security Misconfigurations with Java

Course: SJD-100, Module 06 · Level 100

## Goal

A tiny Spring Boot 3.x API (`misconfig-app`) ships **deliberately misconfigured**. You will probe it on
your own machine, identify each misconfiguration, and **harden the configuration** until the management
plane is locked down, protective headers are present, errors no longer leak internals, CORS is an
allowlist, the server banner is quiet, and the secret is externalized. This is **build-then-fix**: you
start from the insecure app and make it secure. Success is verified by the JUnit/MockMvc tests and by
`curl` checks against `localhost`.

Everything runs locally. **There is no remote target.** The only "attacker" is you, sending your own app
requests and reading what it reveals. The one credential in the repo is a labelled placeholder, not a real
secret.

## Requirements

- **Temurin (Eclipse Adoptium) JDK 21 LTS** — `java -version` should report 21.
- **Apache Maven 3.9.x** — `mvn -version`.
- **curl** (any recent version) for the manual checks.
- Internet access on first build only (Maven downloads pinned dependencies, Spring Boot 3.3.5).
- No Docker, no VM, no admin rights. ~300 MB for the Maven dependency cache.

The toolchain is pinned in `misconfig-app/pom.xml` (Spring Boot 3.3.5, JUnit 5 via `starter-test`,
SpotBugs 4.8.5.0 + FindSecBugs 1.13.0).

## Setup

```bash
cd misconfig-app

# 1. Build and run the shipped (misconfigured) app.
mvn spring-boot:run
#    Leave it running in this terminal. It listens on http://localhost:8080

# 2. In a SECOND terminal, confirm it is up:
curl -i http://localhost:8080/api/hello
```

To run the hardening tests at any time (in a second terminal; does not need the app running — MockMvc
binds no port):

```bash
mvn test
```

As shipped, `mvn test` **fails**: that is expected. Your job is to make it pass without breaking the
`healthIsStillUp` sanity test.

## What is where

```
misconfig-app/
├── pom.xml                                  pinned toolchain
├── src/main/resources/application.properties  <-- misconfigs 1-4 live here
└── src/main/java/com/example/misconfig/
    ├── MisconfigApplication.java            entry point
    ├── HelloController.java                 /api/hello and /api/boom
    └── PermissiveCorsConfig.java            <-- the wildcard CORS misconfig
    (no SecurityHeadersFilter exists yet     <-- the "missing headers" misconfig)
```

## Network diagram

```
   ┌───────────────────────────┐          ┌──────────────────────────────────────┐
   │  you (curl / browser /     │  HTTP    │  misconfig-app  (Spring Boot 3.3.5)    │
   │  mvn test via MockMvc)     │ ───────▶ │  http://localhost:8080                 │
   │                            │          │   /api/hello    /api/boom              │
   │  all traffic stays on      │          │   /actuator/**  (exposed as shipped)   │
   │  the loopback interface    │          └──────────────────────────────────────┘
   └───────────────────────────┘             no external network; loopback only
```

## Exercises

Work in order; each builds on the last. Exercise 1 is pure reconnaissance (no fix). Exercises 2–6 each fix
one misconfiguration. Exercise 7 combines everything and is the acceptance gate.

### Exercise 1 — Reconnaissance: map what the app leaks

Scenario: before fixing anything, catalogue the misconfigurations the way an attacker would — by probing.

With the app running, send each probe and record what comes back:

```bash
curl -i  http://localhost:8080/api/hello                 # note the response headers
curl -s  http://localhost:8080/actuator                  # how many endpoints are listed?
curl -s  http://localhost:8080/actuator/env | head -c 400
curl -s  http://localhost:8080/api/boom                  # read the error body
curl -si http://localhost:8080/api/hello \
     -H 'Origin: http://evil.example' | grep -i access-control
```

**Success condition:** you have written down, with evidence from the output, at least **six** distinct
misconfigurations (expected: exposed actuator; `env` leaking the API key; stack trace in the `/api/boom`
error; permissive CORS reflecting `http://evil.example`; missing security headers on `/api/hello`; the
verbose `Server` banner). No code changed yet.

### Exercise 2 — Lock down the Actuator management plane

Scenario: `GET /actuator/env` currently dumps every property (including `app.api-key`), and other endpoints
expose internals. Restrict Actuator to the one endpoint the outside world needs.

Edit `application.properties` so only `health` is exposed and values are not shown.

**Success condition:**

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8080/actuator/env       # -> 404
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8080/actuator/beans     # -> 404
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8080/actuator/heapdump  # -> 404
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8080/actuator/health    # -> 200
```

and the tests `actuatorEnvIsNotExposed`, `actuatorBeansIsNotExposed`, and `healthIsStillUp` pass.
(Restart the app after editing properties: stop with Ctrl-C and `mvn spring-boot:run` again.)

### Exercise 3 — Stop errors from leaking stack traces

Scenario: `GET /api/boom` returns the exception class, message, and full stack trace to the client
(CWE-200). Configure errors to reveal nothing to the caller while the detail still reaches the server log.

Edit the `server.error.*` properties.

**Success condition:** after restart,

```bash
curl -s http://localhost:8080/api/boom
```

returns a generic error body with **no** `trace` field, **no** exception class name, and **no** exception
message (`simulated internal failure...` must be gone). The stack trace still appears in the terminal
running the app (operators can see it; clients cannot).

### Exercise 4 — Turn permissive CORS into an allowlist

Scenario: the API reflects any `Origin` back and allows credentials, so any website can make credentialed
calls to it (CWE-942). Restrict CORS in `PermissiveCorsConfig.java` to the exact origin you serve
(`http://localhost:8080`) and only the methods you use.

**Success condition:** after restart,

```bash
# Untrusted origin: NO Access-Control-Allow-Origin header reflecting it.
curl -si http://localhost:8080/api/hello -H 'Origin: http://evil.example' \
     | grep -i 'access-control-allow-origin'       # -> prints nothing
```

and the test `corsRejectsUntrustedOrigin` passes.

### Exercise 5 — Add the missing security headers and silence the banner

Scenario: responses carry none of the protective headers, and the `Server` header advertises the exact
version. Add a `SecurityHeadersFilter` (a `@Component` extending `OncePerRequestFilter`) that sets
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy: default-src 'self'`,
and `Referrer-Policy: no-referrer` on every response. Then remove the `server.server-header` line so no
`Server` header is sent.

**Success condition:** after restart,

```bash
curl -si http://localhost:8080/api/hello | grep -iE \
  'x-content-type-options|x-frame-options|content-security-policy|referrer-policy'   # all four present
curl -si http://localhost:8080/api/hello | grep -i '^server:'                        # -> prints nothing
```

and the test `securityHeadersArePresent` passes.

### Exercise 6 — Externalize the secret

Scenario: `app.api-key` holds a hardcoded value in the committed config file (CWE-798). Move the value out
of the repo: reference the `APP_API_KEY` environment variable in `application.properties`, keeping only the
variable name in the file.

**Success condition:** `application.properties` no longer contains any secret value (only
`app.api-key=${APP_API_KEY:}` or equivalent), and the app reports the key as configured **only** when the
env var is supplied:

```bash
# No env var -> not configured:
curl -s http://localhost:8080/api/hello                     # "apiKeyConfigured": false

# Stop the app, then start it WITH the env var:
APP_API_KEY='local-only-test-value' mvn spring-boot:run
curl -s http://localhost:8080/api/hello                     # "apiKeyConfigured": true
```

### Exercise 7 — Full hardening pass (acceptance gate)

Scenario: prove the whole app is hardened and still works.

**Success condition:** all of the following hold at once, with the app started as
`APP_API_KEY='local-only-test-value' mvn spring-boot:run`:

1. `mvn test` passes **every** test, including `healthIsStillUp` (nothing broke).
2. `/actuator/env`, `/actuator/beans`, `/actuator/heapdump` all return **404**; `/actuator/health` returns
   **200**.
3. `/api/boom` leaks no stack trace, exception, or message.
4. An `Origin: http://evil.example` preflight gets no reflecting `Access-Control-Allow-Origin`.
5. All four security headers are present and no `Server` header is sent.
6. No secret value appears anywhere in the tracked files (grep the tree):
   ```bash
   grep -rn 'S3cr3t-DEV-PLACEHOLDER' . --include='*.properties' --include='*.java'   # -> no matches
   ```

### Exercise 8 — Detection: run the SAST and reason about its limits

Scenario: a linter is one layer, not the whole answer.

```bash
mvn spotbugs:check
```

**Success condition:** you can state, in writing, (a) what SpotBugs/FindSecBugs did or did not flag, and
(b) **why** most of this module's misconfigurations (actuator exposure, error verbosity, CORS, headers,
the banner) are **not** caught by it — they live in `application.properties`, which SpotBugs does not read.
Name the two other layers that do catch them (configuration review; runtime `curl`/header checks) and the
one layer that catches committed secrets (secret scanning, e.g. gitleaks). This reasoning *is* the
deliverable — it is the point of the exercise.

## Teardown / reset

- Stop the app with **Ctrl-C** in the terminal running `mvn spring-boot:run`.
- Remove build output: `mvn clean` (deletes `target/`).
- To restart the lab from the original misconfigured state, discard your edits to the tracked files
  (`git checkout -- .` inside the module) or re-clone. The app writes no files and opens no network
  sockets other than the loopback listener on port 8080, so there is nothing else to clean up.
- Unset the env var if you exported it: `unset APP_API_KEY`.
