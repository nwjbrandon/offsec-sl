# Lab: Server-Side Template Injection (SSTI)

Course: WEB-200 (Web Attacks with Kali Linux) · Module 09 · Level 200 (OSWA)

## Goal

Two tiny, intentionally vulnerable "Greeting Card Studio" apps render user input through a template
engine the wrong way. You will walk the full SSTI staircase against both: **detect** the sink,
**fingerprint** the engine from evaluation differentials, **confirm** expression evaluation, **read a
planted server-side secret**, and finally **execute commands to read a planted flag file** — all inside
containers you own. The Python/Flask + **Jinja2** app is the primary worked example; the Ruby/**ERB**
app is the contrast engine that shows the same methodology with different payloads.

Everything runs on `localhost`. These apps are deliberately broken — never expose them beyond
`127.0.0.1`.

## Requirements

- Docker + Docker Compose v2 (`docker compose version`).
- `curl` and a URL-encoder habit (or Burp Suite Repeater with Ctrl-U encoding). Payloads contain
  `{ } ' " < % /` and spaces that must be encoded on the wire.
- Optional: `python3` on the host (the provided exploit scripts use it to URL-encode).
- ~1 GB disk, minimal RAM. No internet needed after the images build.

## Setup

```bash
cd lab/
docker compose up -d --build

# confirm both services are up
docker compose ps
curl -s http://127.0.0.1:8090/        # Jinja2 app  (Flask)
curl -s http://127.0.0.1:8091/        # ERB app     (Ruby)
```

| Service | Engine | URL | Vulnerable endpoint |
|---|---|---|---|
| `ssti-lab-jinja` | Python 3.12 / Flask 3.0.3 / **Jinja2 3.1.4** | `http://127.0.0.1:8090` | `GET /greet?name=` |
| `ssti-lab-erb` | Ruby 3.3.5 / **ERB** (stdlib) | `http://127.0.0.1:8091` | `GET /greet?name=` |

Planted objectives (do not read the source to find them — recover them through the vulnerability):

- Jinja2 app: a secret in Flask's `config`, and a flag file at `/flag.txt` inside the container.
- ERB app: a secret in a Ruby constant, and a flag file at `/flag.txt` inside the container.

### Network diagram

```
                       host  (127.0.0.1)
   +--------------------------------------------------------+
   |   curl / Burp Repeater                                 |
   |        |                         |                     |
   |     :8090                      :8091                   |
   +--------|-------------------------|---------------------+
            v                         v
   [ ssti-lab-jinja ]        [ ssti-lab-erb ]
     Flask + Jinja2            Ruby + ERB
     /greet?name=              /greet?name=
     secret in config          secret in constant
     flag at /flag.txt         flag at /flag.txt

   Both container ports are published on 127.0.0.1 only.
```

## Exercises

Work in order; each builds on the last. Every exercise has a **measurable success condition** — a
specific value, HTTP behaviour, or flag you must produce. Solutions are in `../answers/`; do not read
them first. Remember to URL-encode payloads (`{`=`%7B`, `}`=`%7D`, space=`%20`, `'`=`%27`).

### Exercise 1 — Detect: is `name` a template sink or just reflected? (Jinja app)

Send the polyglot probe `${{<%[%'"}}%\` to `/greet?name=` on the Jinja app and observe the HTTP status
and body. Then send a plain string (`name=hello`) for comparison.

**Success condition:** you can state, with evidence, that the polyglot causes a **different** result
from benign input (a server-side error / HTTP 500), and you can explain why that points to SSTI rather
than reflected XSS — i.e. the input is being *parsed by a template engine*, not merely echoed.

### Exercise 2 — Fingerprint the engine from evaluation differentials

Against **both** apps, send the arithmetic differentials `{{7*7}}`, `${7*7}`, `<%= 7*7 %>` and (on the
Jinja app) the Python tell `{{7*'7'}}`. Record which delimiter each app evaluates and how `7*'7'`
behaves.

**Success condition:** you correctly identify the Jinja app as **Jinja2 (Python)** — because `{{7*7}}`
returns `49` *and* `{{7*'7'}}` returns `7777777` — and the ERB app as **ERB (Ruby)** — because
`{{7*7}}` is returned **literally** while `<%= 7*7 %>` returns `49`. You can name one confirming error
string for each engine.

### Exercise 3 — Evaluate: prove the server runs expressions

On the Jinja app, make the server compute and return a value that could not have been guessed from your
input alone (not `7*7`). On the ERB app, do the same with an ERB expression.

**Success condition:** each app returns the *computed* result of an expression you supplied (e.g. a
multi-operand arithmetic result or a string operation), demonstrating server-side evaluation on both.

### Exercise 4 — Read the planted server-side secret (no RCE yet)

Recover the secret each app holds **without** running an OS command:

- Jinja app: read the value the application stored in Flask's `config` (key `LAB_SECRET`).
- ERB app: read the Ruby constant the application defined (`LAB_SECRET`).

**Success condition:** you retrieve a value of the form `JINJA-LAB{...}` from the Jinja app via the
`config` object, and a value of the form `ERB-LAB{...}` from the ERB app via the constant. You can
explain why this is *information disclosure* and does not by itself prove code execution.

### Exercise 5 — Traverse to the OS and achieve command execution (Jinja app)

On the Jinja app, climb from a template-reachable object to the `os` module, then run a command. First
demonstrate reaching the base object and the `os` module; then run `id`.

**Success condition:** you can display the Python base `object` class and the `<module 'os' ...>`
object through the template, and you can make `/greet` return the output of `id` (showing the process
UID). You can describe why the index-based `__subclasses__()[N]` route is brittle and name an
index-free gadget.

### Exercise 6 — Capstone: RCE to read the flag, on both engines, then propose the fix

Read `/flag.txt` from **both** containers purely through the SSTI:

- Jinja app: via `os.popen(...).read()` through a template-reachable global.
- ERB app: via a Ruby command primitive (backtick / `IO.popen` / `File.read`).

Then write a 3–5 sentence finding: the vulnerable sink, the exact root cause (user input concatenated
into template *source*), the impact you demonstrated, and the specific code change that fixes it.

**Success condition:** you produce `JINJA-LAB{...}` (the flag file, not the config secret) from the
Jinja container and `ERB-LAB{...}` from the ERB container, and your finding names the fix: pass user
input as **bound data** to a constant template, never concatenate it into the template string
(plus one defence-in-depth control: sandboxed/logic-less engine, allowlist, or least-privilege
isolation).

## Teardown

```bash
cd lab/
docker compose down            # stop and remove both containers
docker rmi ssti-lab-jinja:1.0 ssti-lab-erb:1.0   # optional: remove images too
```

The flag files and secrets live only inside the (now-removed) containers; nothing persists on the host.
A later `docker compose up -d --build` recreates everything from scratch.
