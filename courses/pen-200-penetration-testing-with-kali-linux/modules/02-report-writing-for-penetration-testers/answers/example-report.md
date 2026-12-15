# Penetration Test Report (excerpt) - Acme Ops Console

## Executive summary

A security assessment of the Acme Ops Console web application was performed on
2026-12-16. The application's overall security posture is **poor**: a single
unauthenticated request to the application allows a remote attacker to take
complete control of the server hosting it.

The most serious issue is that the console's built-in network "ping" tool runs
whatever a visitor types as a command on the server, with the highest level of
system access and without asking anyone to log in. In practice this means anyone
able to reach the application over the network can read or destroy the data it
holds and use the server to attack the rest of the environment. A second issue —
the administrative login still accepts the factory-default username and password
— would, on its own, let an outsider sign in as an administrator.

Both issues are straightforward to fix. We recommend treating the command-
execution issue as an emergency.

Findings by severity: **1 Critical, 1 Medium.**

See the remediation summary for the recommended order of work.

## Scope and methodology

- **In scope:** a single host, the Acme Ops Console, reachable as `app.local` on
  `tcp/8080` (local container `pen200-m02-target`).
- **Window:** 2026-12-16, 09:00–17:00 local.
- **Rules of engagement:** enumeration and HTTP requests permitted; proof-of-
  concept command execution limited to non-destructive commands (`id`,
  `hostname`, `uname`); no denial of service, no destructive actions, no activity
  against anything outside the single in-scope host.
- **Approach:** manual black-box testing following the standard lifecycle —
  reconnaissance of the exposed web content, enumeration of functionality,
  controlled exploitation to prove impact, and documentation. No automated
  scanner was relied on for findings; each issue was manually verified.

### Limitations / out of scope

The following were **not tested** and their absence from this report does not
imply they are secure: transport security / TLS configuration (the service was
plain HTTP), fuzzing of parameters other than the one reported, and
authentication testing beyond confirming the default credential. The Docker host,
the tester's LAN and the internet were out of scope.

## Findings summary

| # | Finding | Severity | CVSS |
|---|---------|----------|------|
| 1 | Unauthenticated OS command injection in `/diag/ping` (`host` parameter) | Critical | 9.8 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| 2 | Default administrative credentials (`admin`/`admin`) accepted at `/login` | Medium | 6.5 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` |

## Remediation summary / recommendations

Fix in this order:

1. **Immediately (Critical):** remediate the command injection in `/diag/ping`.
   As an emergency mitigation, disable or firewall the `/diag` endpoint now; as the
   durable fix, call the OS with an argument list instead of a shell, validate the
   `host` input, and run the web process as a non-root user. (See finding #1.)
2. **Short term (Medium):** remove the default `admin`/`admin` credential, force a
   strong password on first use, and review for other default accounts.
3. **General:** serve the console over TLS and add server-side input validation
   and request logging that flags shell metacharacters, so a future attempt is
   both harder and detectable.
