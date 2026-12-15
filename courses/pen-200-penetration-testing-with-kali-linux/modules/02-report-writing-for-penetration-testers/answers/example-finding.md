# Unauthenticated OS command injection in /diag/ping (host parameter)

**Severity:** Critical

**CVSS v3.1:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`  (base score: 9.8)

## Affected asset / location

- Host: `app.local` (local container `pen200-m02-target`), HTTP service on `tcp/8080`
- Endpoint: `GET /diag/ping`
- Parameter: `host`

## Description

The "Ping a host" network tool at `/diag/ping` passes the user-supplied `host`
query parameter directly into an operating-system shell command without any
validation or neutralisation of shell metacharacters. This is OS command
injection (CWE-78). Because the endpoint requires no authentication and the web
process runs as `root`, any shell command appended to `host` (for example with
`;`, `|` or `` ` ``) executes on the server with root privileges.

## Impact

An unauthenticated attacker who can reach `tcp/8080` can run arbitrary operating
system commands as `root` on the server. This is a full compromise of the host:
the attacker can read, modify or destroy any data the server holds or can reach,
install persistence, capture credentials, and use the server as a foothold to
attack other systems on the internal network. For a management console this is
the worst-case outcome.

## Steps to reproduce

1. From the attacker host, with no authentication, confirm the endpoint runs the
   input as a command by sending a benign host:
   ```
   curl -s "http://app.local:8080/diag/ping?host=127.0.0.1"
   ```
   The response body contains normal `ping` output, showing the server runs
   `ping` against the supplied value.
2. Append a second shell command with `;` to prove injection:
   ```
   curl -s "http://app.local:8080/diag/ping?host=127.0.0.1;id"
   ```
3. Observe that the response body ends with the output of `id`:
   ```
   uid=0(root) gid=0(root) groups=0(root)
   ```
   This confirms the `host` parameter is concatenated into a shell command and
   that the injected `;id` executed as a second command, as `root`.

## Evidence

- `artifacts/req-ping-injection.txt` — the request sent (note: no `Authorization`
  header or session cookie; the request is anonymous).
- `artifacts/resp-ping-injection.txt` — the response, whose trailing
  `uid=0(root) gid=0(root) groups=0(root)` is the output of the injected `id`.

Testing was limited to non-destructive proof-of-concept commands (`id`,
`hostname`, `uname`) per the rules of engagement.

## Remediation

- **Root cause (durable fix):** never pass user input to a shell. Call the OS with
  an argument list and no shell, e.g. in Python
  `subprocess.run(["ping", "-c", "1", host])` (no `shell=True`), so metacharacters
  are treated as literal data, not syntax. Additionally validate `host` against a
  strict allowlist / hostname-or-IP format before use, and drop privileges so the
  web process does not run as `root` (principle of least privilege).
- **Quick mitigation (until the fix ships):** disable the `/diag/ping` endpoint or
  restrict it with authentication and a host/network firewall allowlist.

## References

- CWE-78: Improper Neutralization of Special Elements used in an OS Command
- OWASP WSTG — Testing for Command Injection
- MITRE ATT&CK T1190: Exploit Public-Facing Application
