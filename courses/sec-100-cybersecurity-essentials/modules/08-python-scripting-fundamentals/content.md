# Python Scripting Fundamentals

Course: SEC-100 (Cybersecurity Essentials) · Module 08 · Level 100 (OSCC-SEC)

**Official description:** *Master the basics of Python, a versatile programming language used for
automation, scripting security tools, and developing exploits.*

Almost every tool a security practitioner reaches for is either written in Python or can be driven by
it. Exploit frameworks, scanners, log parsers, API clients, and the quick one-off scripts you write to
answer "how many times did this IP fail to log in?" are overwhelmingly Python. It is the *lingua
franca* of security tooling because it is readable, ships with a huge standard library ("batteries
included"), runs on every platform you will meet, and lets you go from idea to working script in
minutes.

This module teaches enough Python to **read other people's security scripts and write your own small
automations**. You do not need to be a software engineer. You need to be comfortable reading a script,
understanding what it does, changing it, and building little tools that parse logs, decode values,
hash files, and talk to services. That is exactly what the lab has you do.

Module 05 (Linux Basics) gave you the shell; module 07 (Data Transformation Fundamentals) covered
encodings and data formats conceptually. This module is where you start *programming* those ideas.
PowerShell — the Windows-native equivalent — is the next module (09), and the networking you will
automate is module 10. We stay in Python's standard library throughout so everything runs offline with
no packages to install.

Everything here is introductory but genuinely hands-on. Read a section, then type the example into a
Python prompt or a script and run it. Fluency comes from running code, not from reading about it.

---

## Learning objectives

By the end of this module you will be able to:

1. **Write and run Python 3 programs**, using variables, the core data types (strings, numbers,
   booleans, `bytes`), and the core containers (`list`, `dict`, `set`, `tuple`).
2. **Control program flow** with `if`/`elif`/`else`, `for` and `while` loops, and **functions**, and
   handle errors with `try`/`except` instead of letting a script crash.
3. **Read and write files**, parse structured data (`json`, `csv`) and unstructured text (string
   methods and the `re` regular-expression module).
4. **Apply security-relevant standard-library modules**: `hashlib` (hashing), `base64` (encoding),
   `urllib`/`http` (HTTP requests), `socket` (raw network I/O), and `argparse` (command-line tools).
5. **Package a script as a small CLI tool** with arguments and sub-commands, and manage a project with
   a **virtual environment** and **pinned dependencies**.
6. **Write Python safely**: validate input, avoid `eval`/`exec` and `shell=True` on untrusted data,
   and never hard-code secrets.

---

## Background

### Why Python, and why for security

Python is an **interpreted, dynamically typed** language. "Interpreted" means you run source code
directly (`python3 script.py`) with no separate compile step — the edit/run loop is instant.
"Dynamically typed" means a variable takes whatever type you assign to it; you do not declare types up
front. Both properties make Python fast to *write*, which is why it dominates the kind of
throwaway-but-essential scripting security work is full of.

Three concrete reasons it became the field's default language:

- **The standard library is enormous.** Hashing, Base64, HTTP, sockets, JSON, CSV, regular
  expressions, argument parsing, zip files, SQLite — all ship with Python. Most security scripts need
  no third-party packages at all. (This whole module's lab uses only the standard library.)
- **It is readable.** A Python script usually reads close to pseudocode, so you can understand a
  stranger's exploit or parser quickly — a huge advantage when you are learning from public tooling.
- **It is everywhere.** Linux and macOS ship it; it installs trivially on Windows; and major security
  projects (e.g. the Impacket network-protocol toolkit, the `pwntools` exploitation library, countless
  scanners) are written in it, so Python literacy lets you read and extend them.

> **Versions matter.** This course uses **Python 3**. Python 2 reached end of life in 2020 and is
> dead — if you ever see `print "hello"` (no parentheses) you are looking at Python 2 and should not
> use it. Run `python3 --version`; anything 3.8 or newer is fine, and the lab pins **3.12.8** for
> reproducibility.

### Running Python: the REPL and scripts

There are two ways to run Python, and you will use both:

```
$ python3                     # the interactive interpreter (the "REPL")
>>> 2 + 2
4
>>> print("hello")
hello
>>> exit()                    # or Ctrl-D

$ python3 myscript.py         # run a saved script file
```

The **REPL** (Read-Eval-Print Loop) is perfect for experimenting with one line at a time. A **script**
is a `.py` text file you run start-to-finish — that is how you save and share a tool.

A common script skeleton:

```python
#!/usr/bin/env python3
"""One-line description of what this script does."""

def main():
    print("hello from a script")

if __name__ == "__main__":   # only run main() when executed directly,
    main()                   # not when imported as a module
```

The `if __name__ == "__main__":` line is a Python idiom worth learning now: it lets a file be *both* a
runnable program and an importable library. When you run the file directly, `__name__` is the string
`"__main__"` and `main()` runs; when another script imports it, `__name__` is the module name and
`main()` does **not** run automatically.

### Values, variables, and types

A **variable** is just a name bound to a value. You assign with `=`:

```python
host = "web01"          # str  (text)
port = 22               # int  (whole number)
load = 0.75             # float (decimal)
is_up = True            # bool (True / False)
nothing = None          # None (the "no value" value)
```

Check a value's type with `type(x)`. The core scalar types you will use constantly:

| Type    | Example            | Notes                                              |
|---------|--------------------|----------------------------------------------------|
| `str`   | `"admin"`          | Unicode text; immutable                            |
| `int`   | `443`              | Arbitrary-precision integer                        |
| `float` | `1.5`              | Decimal number                                     |
| `bool`  | `True` / `False`   | A subtype of `int` (True == 1)                     |
| `bytes` | `b"\x00\x01"`      | Raw bytes — **what the network and hashes speak**  |
| `None`  | `None`             | Absence of a value                                 |

The `str` vs `bytes` distinction trips up every beginner and matters enormously in security. **Text**
(`str`) is human-readable characters; **bytes** are raw binary. The network, files opened in binary
mode, hashing functions, and Base64 all work on `bytes`. You convert between them explicitly:

```python
"admin".encode()            # -> b'admin'   (text  -> bytes, UTF-8 by default)
b"admin".decode()           # -> 'admin'    (bytes -> text)
```

Forget to `.encode()` and `hashlib` will raise `TypeError: Strings must be encoded before hashing` —
a rite of passage you will hit in the lab.

### Strings

Strings are central because so much security work is text wrangling. Useful operations:

```python
s = "Failed password for root from 10.0.0.5"
s.split()                   # ['Failed', 'password', 'for', 'root', 'from', '10.0.0.5']
s.split(" from ")           # ['Failed password for root', '10.0.0.5']
s.startswith("Failed")      # True
"root" in s                 # True  (substring test)
s.lower()                   # lowercase copy
s.strip()                   # remove surrounding whitespace/newline
"-".join(["a", "b", "c"])  # 'a-b-c'
```

**f-strings** are the modern way to build strings from values — put an `f` before the quotes and
`{expressions}` inside:

```python
ip, n = "10.0.0.5", 42
print(f"{ip} had {n} failed logins")   # 10.0.0.5 had 42 failed logins
```

### Containers: list, dict, set, tuple

These four hold collections of values, and choosing the right one is half of writing clean Python:

```python
ips   = ["10.0.0.5", "10.0.0.6", "10.0.0.5"]   # list: ordered, changeable, allows duplicates
counts = {"10.0.0.5": 2, "10.0.0.6": 1}        # dict: key -> value lookups
unique = {"10.0.0.5", "10.0.0.6"}              # set: unordered, no duplicates
pair  = ("10.0.0.5", 22)                        # tuple: fixed, ordered (e.g. host+port)
```

- **`list`** — an ordered, mutable sequence. Append with `ips.append(x)`, index with `ips[0]`, slice
  with `ips[1:3]`, loop with `for ip in ips:`.
- **`dict`** — key→value mapping, the workhorse of Python. `counts["10.0.0.5"]` looks up a value;
  `counts.get(k, 0)` looks up with a default (no crash if the key is missing); `counts.items()` yields
  `(key, value)` pairs for looping. Counting occurrences of things — IPs, error codes, usernames — is
  a dict (or `collections.Counter`) job.
- **`set`** — like a dict with keys only. Instant membership tests (`ip in seen`) and automatic
  de-duplication. Great for "which unique IPs appeared?".
- **`tuple`** — an immutable list, often used to group a few related values (a host/port pair, a
  coordinate). You cannot change it after creation.

A tiny but extremely common pattern — counting with a dict:

```python
counts = {}
for ip in ips:
    counts[ip] = counts.get(ip, 0) + 1
# counts == {'10.0.0.5': 2, '10.0.0.6': 1}
```

`collections.Counter` does exactly this for you: `Counter(ips).most_common(1)` returns the single most
frequent item — which is how the lab finds the worst brute-force source IP.

### Control flow

**Conditionals** branch on a test; **indentation** (4 spaces, consistently) defines the block — Python
has no braces:

```python
if n > 100:
    print("high")
elif n > 10:
    print("medium")
else:
    print("low")
```

**Loops** repeat work. `for` iterates over a collection; `while` repeats until a condition is false:

```python
for line in open("auth.log"):      # loop over each line of a file
    if "Failed password" in line:
        print(line.strip())

n = 3
while n > 0:                        # loop until n reaches 0
    print(n); n -= 1
```

**Comprehensions** are a compact, very "Pythonic" way to build a list/dict/set from a loop:

```python
failed = [l for l in lines if "Failed password" in l]      # list comprehension
octets = {ip: ip.split(".")[-1] for ip in ips}             # dict comprehension
```

### Functions

A **function** is a named, reusable block of code. Define it with `def`, give it parameters, return a
value with `return`:

```python
def count_failures(lines):
    """Return how many lines mention a failed password."""
    return sum(1 for line in lines if "Failed password" in line)

total = count_failures(open("auth.log"))
```

Functions keep scripts readable and testable. A **docstring** (the `"""..."""` on the first line)
documents what the function does; `help(count_failures)` prints it. Parameters can have defaults
(`def connect(host, port=443):`), and functions can return multiple values as a tuple
(`return ip, count`).

### Files

Open files with a `with` block so they are always closed, even on error:

```python
with open("auth.log", encoding="utf-8") as fh:   # text mode
    for line in fh:                               # iterate line by line
        process(line)

with open("report.txt", "w", encoding="utf-8") as fh:
    fh.write("summary\n")                         # "w" = write (truncates!)
```

Modes: `"r"` read (default), `"w"` write (overwrites!), `"a"` append, and add `"b"` for **binary**
(`"rb"`, `"wb"`) when the file is not text — images, executables, anything you will hash. Text mode
gives you `str`; binary mode gives you `bytes`. The modern `pathlib` module wraps this neatly:
`Path("auth.log").read_text()` and `Path("x.bin").read_bytes()`.

### Exceptions

When something goes wrong — a missing file, bad input, a network timeout — Python raises an
**exception**. Unhandled, it crashes the script with a traceback. Catch the ones you expect and handle
them gracefully:

```python
try:
    with open(path) as fh:
        data = fh.read()
except FileNotFoundError:
    print(f"[!] {path} not found, skipping")
except PermissionError:
    print(f"[!] no permission to read {path}")
```

Catch **specific** exceptions, not a bare `except:` that swallows everything (including the Ctrl-C you
press to stop the script and the bugs you need to see). A good rule: only catch what you can actually
do something about.

### A tour of the standard library

"Batteries included" means the modules below ship with Python — no `pip install` needed. These are the
ones that come up constantly in security scripting:

| Module      | What it gives you                                   | Security use                          |
|-------------|-----------------------------------------------------|---------------------------------------|
| `re`        | Regular expressions                                 | Extract IPs/users/tokens from logs    |
| `json`      | Parse/emit JSON                                      | API responses, config, event data     |
| `csv`       | Read/write CSV                                       | Spreadsheets, exported tables          |
| `hashlib`   | MD5/SHA-1/SHA-256/… hashing                          | File integrity, IoC matching           |
| `base64`    | Base64/Base32/hex encoding                           | Decode payloads, tokens                |
| `urllib`    | HTTP requests (stdlib)                               | Talk to web services/APIs              |
| `socket`    | Raw TCP/UDP sockets                                  | Banner grabbing, simple clients        |
| `argparse`  | Command-line argument parsing                        | Turn a script into a real tool         |
| `collections`| `Counter`, `defaultdict`, …                         | Tally and group data                   |
| `pathlib`   | Object-oriented filesystem paths                     | Read/write files portably              |
| `subprocess`| Run external programs                                | Wrap existing CLI tools (carefully!)   |

Import what you need at the top of the file: `import json`, `from collections import Counter`.

---

## Technique walkthroughs

Each technique is a small, runnable pattern you will reuse. Type them out — do not just read them.

### Technique 1: Parse a log with string methods and `re`

Logs are the raw material of defensive work. Two tools: simple string methods for simple structure, and
regular expressions (`re`) when you need to pull a specific pattern out of messy text.

```python
import re
from collections import Counter

pattern = re.compile(r"Failed password .* from (\d{1,3}(?:\.\d{1,3}){3})")
counts = Counter()
with open("auth.log", encoding="utf-8") as fh:
    for line in fh:
        m = pattern.search(line)       # look for the pattern anywhere in the line
        if m:
            counts[m.group(1)] += 1    # group(1) = the captured IP
print(counts.most_common(1))           # the single worst source IP
```

**Why it works.** `re.compile` builds the pattern once (efficient in a loop). `\d{1,3}` matches 1–3
digits; the `( ... )` **capture group** remembers the IP so `m.group(1)` can retrieve it;
`Counter.most_common(1)` returns the highest-tallied key. Expected output is a one-element list like
`[('198.51.100.23', 12)]`.

> When a pattern isn't needed, plain string methods are clearer and faster:
> `line.split(" from ")[1].split()[0]` also extracts that IP. Use the simplest tool that is reliable.

### Technique 2: Work with JSON

Modern tools and APIs speak JSON. `json.load` turns JSON text into Python dicts and lists; `json.dump`
goes the other way.

```python
import json
with open("events.json", encoding="utf-8") as fh:
    doc = json.load(fh)                # -> a dict
suspicious = [e for e in doc["events"] if e.get("suspicious")]
for e in suspicious:
    print(e["id"], e["cmdline"])
```

**Why it works.** JSON objects become dicts, arrays become lists, so you navigate the data with normal
indexing and comprehensions. `.get("suspicious")` returns `None` (falsey) if the key is missing, so it
never crashes on an event that lacks the field. (CSV is the same idea via `csv.DictReader`, which yields
one dict per row.)

### Technique 3: Hash a file with `hashlib`

A cryptographic hash is a fixed-length fingerprint of data. Identical input → identical hash, so hashes
verify integrity and match known-bad files (indicators of compromise).

```python
import hashlib
h = hashlib.sha256()
with open("dropper.bin", "rb") as fh:              # "rb" -> binary, yields bytes
    for chunk in iter(lambda: fh.read(65536), b""):# read in 64 KB chunks
        h.update(chunk)
print(h.hexdigest())                                # 64-char hex string
```

**Why it works.** Feeding the file in chunks means even a huge file never loads fully into memory.
`update()` can be called repeatedly; `hexdigest()` renders the result as hex. Comparing that string to a
vendor-published SHA-256 tells you whether a download was tampered with. (Use SHA-256, not MD5/SHA-1,
for security — the older two are broken for collision resistance.)

### Technique 4: Encode and decode with `base64`

Base64 turns arbitrary bytes into ASCII text so they survive transport that only allows text. Attackers
Base64-encode payloads constantly; defenders decode them constantly. **Base64 is encoding, not
encryption — it provides zero confidentiality.**

```python
import base64
secret = base64.b64encode(b"payload bytes")   # bytes -> Base64 text(as bytes)
print(secret.decode())                          # cGF5bG9hZCBieXRlcw==
raw = base64.b64decode("cGF5bG9hZCBieXRlcw==") # Base64 -> original bytes
print(raw.decode())                             # payload bytes
```

**Why it works.** `b64encode`/`b64decode` operate on `bytes`, so you `.encode()`/`.decode()` around
them when you have text. In the lab you will decode a Base64 blob pulled from a suspicious command line
and recover the hidden instruction inside it.

### Technique 5: Make an HTTP request with the standard library

You can talk to a web service with zero installed packages using `urllib.request`:

```python
import urllib.request
req = urllib.request.Request(
    "http://127.0.0.1:8000/",
    headers={"User-Agent": "sec100-lab"},
)
with urllib.request.urlopen(req, timeout=5) as resp:
    print(resp.status)              # 200
    body = resp.read().decode()     # response body as text
```

**Why it works.** `Request` lets you set the URL, method, headers, and body; `urlopen` performs the
request and returns a response object you read like a file. The `timeout` stops a script hanging forever
on a dead server.

> In the real world most people use the third-party **`requests`** library because its API is friendlier
> (`requests.get(url).text`). It is excellent, but it is a dependency you must install and pin. This
> course and lab stay on `urllib` so everything runs with no installation — know that `requests` exists
> and why teams choose it.

### Technique 6: Open a raw socket with `socket`

Below HTTP sits the raw TCP connection. The `socket` module lets you connect to a port and read/write
bytes directly — the basis of banner grabbing and simple protocol clients.

```python
import socket
with socket.create_connection(("127.0.0.1", 8000), timeout=5) as s:
    s.sendall(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")  # send bytes
    data = s.recv(1024)                                      # receive up to 1 KB
print(data.decode(errors="replace"))
```

**Why it works.** `create_connection` opens a TCP socket to host/port; `sendall` writes raw bytes and
`recv` reads them. Note everything is **bytes**, not text. This is how a scanner reads the banner a
service prints on connect to identify its software and version. *(All lab network activity stays on
`127.0.0.1` — your own machine only.)*

### Technique 7: Turn a script into a CLI with `argparse`

A real tool takes arguments instead of hard-coded values. `argparse` parses them, generates `--help`,
and validates input for you.

```python
import argparse
parser = argparse.ArgumentParser(description="Count failed logins in a log file.")
parser.add_argument("logfile", help="path to the auth log")
parser.add_argument("-t", "--top", type=int, default=1, help="how many offenders to show")
args = parser.parse_args()
print(args.logfile, args.top)
```

Run it as `python3 tool.py auth.log --top 3`. For a multi-function tool, **sub-commands** (via
`add_subparsers`) give you `tool.py report`, `tool.py decode`, etc. — the pattern the lab's `triage.py`
uses. `argparse` also prints usage and errors automatically if the user calls it wrong, so you get a
polished CLI for almost no code.

### Technique 8: Project hygiene — virtualenv and pinned dependencies

When a script does need third-party packages, isolate them in a **virtual environment** so they do not
pollute your system Python or collide between projects:

```
python3 -m venv .venv                 # create an isolated environment
. .venv/bin/activate                  # activate it (Windows: .venv\Scripts\activate)
pip install requests==2.32.3          # install a PINNED version
pip freeze > requirements.txt         # record exact versions for reproducibility
deactivate                            # leave the environment
```

**Why it matters.** Pinning exact versions (`requests==2.32.3`, not `requests`) means your tool behaves
identically next month and on a teammate's machine — and it limits your exposure to a malicious or
broken package update. A `requirements.txt` of pinned versions is the minimum professional standard.
(This module's lab needs no installs — everything is standard library — but it ships a `requirements.txt`
to show the convention.)

---

## Tools reference

| Tool / module | What it does | One-line example |
|---------------|--------------|------------------|
| `python3`     | Run a script or open the REPL | `python3 tool.py auth.log` |
| `python3 -c`  | Run a one-liner from the shell | `python3 -c "import this"` |
| `python3 -I`  | Run in isolated mode (ignores env + script dir on path) | `python3 -I untrusted.py` |
| `re`          | Regular expressions | `re.search(r"from (\S+)", line).group(1)` |
| `json`        | Parse/emit JSON | `json.load(open("x.json"))` |
| `csv`         | Read/write CSV | `csv.DictReader(open("x.csv"))` |
| `hashlib`     | Hashing | `hashlib.sha256(b"data").hexdigest()` |
| `base64`      | Base64 encode/decode | `base64.b64decode("aGk=")` |
| `urllib.request` | HTTP (stdlib) | `urllib.request.urlopen(url).read()` |
| `socket`      | Raw TCP/UDP | `socket.create_connection(("127.0.0.1", 80))` |
| `argparse`    | CLI arguments | `parser.add_argument("target")` |
| `collections.Counter` | Tally items | `Counter(ips).most_common(1)` |
| `pathlib.Path`| Filesystem paths | `Path("x").read_text()` |
| `venv` / `pip`| Isolate + install deps | `python3 -m venv .venv` |

---

## Common pitfalls

- **`str` vs `bytes` confusion.** Hashing, sockets, and Base64 want `bytes`; files opened in text mode
  and `input()` give `str`. The fix is always an explicit `.encode()` or `.decode()`. The error
  `TypeError: Strings must be encoded before hashing` means you passed text where bytes were expected.
- **Indentation errors.** Python uses indentation to define blocks. Mixing tabs and spaces, or
  inconsistent indents, raises `IndentationError`/`TabError`. Configure your editor to insert 4 spaces.
- **Mutable default arguments.** `def f(items=[]):` reuses the *same* list across calls — a classic
  bug. Use `def f(items=None): items = items or []` instead.
- **Bare `except:`.** Swallowing every exception hides real bugs and even traps Ctrl-C. Catch specific
  exceptions.
- **`"w"` nukes your file.** Opening in write mode truncates it immediately. Use `"a"` to append, and
  double-check the mode before pointing it at anything you care about.
- **Reading a giant file with `.read()`.** Loading a multi-gigabyte log fully into memory can hang the
  box. Iterate line by line (`for line in fh:`) or read in chunks.
- **Assuming `python` means Python 3.** On some systems `python` is Python 2 or absent. Use `python3`
  (Linux/macOS) or `py` (Windows) explicitly.

## Detection and mitigation

Scripting is a dual-use skill: the same Python that automates defense also automates attacks, and
**attacker tooling leaves traces a scripter can learn to read**.

- **Secure scripting habits (write safe code):**
  - **Validate and constrain input.** Never trust a filename, URL, or field from a log/API without
    checking it. Convert and bound values (`int(x)`, allow-list of expected hosts) before use.
  - **Never `eval`/`exec` untrusted input**, and never build a shell command by string-concatenating
    user data. `eval("...")` on attacker-controlled text is remote code execution; `os.system("ping " +
    user_ip)` is command injection.
  - **Avoid `subprocess` with `shell=True` on untrusted data.** If you must call an external program,
    pass arguments as a list (`subprocess.run(["ping", "-c", "1", host])`) so the shell never parses
    them. Module 36 (Input Validation) goes deeper.
  - **Do not hard-code secrets.** API keys and passwords in source get committed to Git and leaked. Read
    them from environment variables (`os.environ["API_KEY"]`) or a secrets file kept out of version
    control.
  - **Dependency hygiene.** Pin versions, install into a virtual environment, and be wary of
    typo-squatted package names — a malicious `reqeusts` is a real supply-chain risk.
- **Detecting malicious scripting (read the traces):**
  - Base64-encoded commands (`echo <blob> | base64 -d | sh`, or PowerShell `-enc`) are a strong signal
    worth decoding and investigating — exactly the lab's suspicious event.
  - Interpreters spawning network clients or shells (python/bash launching `curl`, `nc`, or a reverse
    shell) are classic post-exploitation patterns; log process creation and alert on them.
  - Bursts of failed authentication from one source (the lab's brute-force signature) are detectable by
    counting log events per IP — the very script you will write defends as well as it probes.

---

## Key takeaways

- Python is the default language of security tooling because it is readable, cross-platform, and ships
  a huge standard library — most scripts need no third-party packages.
- The building blocks are small: variables and types, the containers (`list`/`dict`/`set`/`tuple`),
  control flow, functions, files, and exceptions. Master these and you can read and write real tools.
- The `str` vs `bytes` boundary is the single most important detail: hashing, sockets, and Base64 speak
  bytes; convert explicitly with `.encode()`/`.decode()`.
- A handful of standard-library modules — `re`, `json`, `csv`, `hashlib`, `base64`, `urllib`, `socket`,
  `argparse` — cover the overwhelming majority of day-to-day security scripting.
- `argparse` turns a script into a proper CLI tool; `venv` + pinned `requirements.txt` make it
  reproducible and safe to share.
- Write safely: validate input, never `eval`/`exec` or `shell=True` on untrusted data, keep secrets out
  of source, and pin dependencies.

## Further reading

Public references only.

- Python Software Foundation — *The Python Tutorial* (official): https://docs.python.org/3/tutorial/
- Python — *The Python Standard Library* reference: https://docs.python.org/3/library/
- Python — module docs: [`re`](https://docs.python.org/3/library/re.html),
  [`json`](https://docs.python.org/3/library/json.html),
  [`hashlib`](https://docs.python.org/3/library/hashlib.html),
  [`base64`](https://docs.python.org/3/library/base64.html),
  [`urllib.request`](https://docs.python.org/3/library/urllib.request.html),
  [`socket`](https://docs.python.org/3/library/socket.html),
  [`argparse`](https://docs.python.org/3/library/argparse.html),
  [`venv`](https://docs.python.org/3/library/venv.html).
- Python Packaging Authority — *Installing packages with pip and virtual environments*:
  https://packaging.python.org/en/latest/guides/installing-using-pip-and-virtual-environments/
- OWASP — *Secure Coding Practices Quick Reference Guide* (input validation, injection):
  https://owasp.org/www-project-secure-coding-practices-quick-reference-guide/
- MITRE ATT&CK — T1059.006 *Command and Scripting Interpreter: Python*:
  https://attack.mitre.org/techniques/T1059/006/
- MITRE ATT&CK — T1027 *Obfuscated Files or Information* (Base64-encoded payloads):
  https://attack.mitre.org/techniques/T1027/
- MITRE ATT&CK — T1110 *Brute Force* (failed-login bursts):
  https://attack.mitre.org/techniques/T1110/
