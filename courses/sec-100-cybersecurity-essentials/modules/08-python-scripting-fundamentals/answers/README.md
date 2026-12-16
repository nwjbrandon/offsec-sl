# Answers: Python Scripting Fundamentals

Course: SEC-100, Module 08 · Level 100 (Foundational)

Worked solutions for every lab exercise. Reference scripts sit beside this file and are referenced by
name; each is written to run from the `lab/` directory (copy it there) **or** from `answers/` (it finds
`../lab/data/` automatically). Your own output will match the markers below exactly — the data is
fixed.

Reference scripts in this directory:

```
count_lines.py   failed_logins.py   parse_events.py   decode.py   verify_hash.py   triage.py
```

> Reminder: everything reads the local `data/` files and makes no external calls. Never aim any of this
> at a host you do not own.

## Exercise 1 — Confirm your environment

```
python3 --version
# -> e.g. Python 3.12.8

# count the files in data/ (one line):
python3 -c "import os; print(len(os.listdir('data')))"
# -> 5
```

**Reasoning.** `os.listdir` returns the directory entries as a list; `len()` counts them. `data/` holds
`auth.log`, `events.json`, `encoded.txt`, `dropper.bin`, and `dropper.sha256` — five files. If you get
`FileNotFoundError: 'data'`, you are not in the `lab/` directory; `cd` there first. If `python3` is not
found, try `python` or `py` (Windows).

## Exercise 2 — Read a file and count lines

Reference: **`count_lines.py`**

```
python3 count_lines.py
# -> auth.log has 19 lines
```

The core of it:

```python
with logfile.open(encoding="utf-8") as fh:
    count = sum(1 for _ in fh)      # count lines without loading the whole file
```

**Reasoning.** Iterating the file object yields one line per step; `sum(1 for _ in fh)` counts them
memory-efficiently. You could also write `len(fh.readlines())`, but that reads the whole file into a
list — fine for 19 lines, a bad habit for a multi-gigabyte log. The `with` block guarantees the file is
closed afterwards. Expected count: **19**.

## Exercise 3 — Find the brute-force source

Reference: **`failed_logins.py`**

```
python3 failed_logins.py
```

Output:

```
Failed logins per source IP:
  198.51.100.23    12
  203.0.113.9      3
  192.0.2.5        1

Top offender: 198.51.100.23 with 12 failed attempts
```

The core:

```python
pattern = re.compile(r"Failed password .* from (\d{1,3}(?:\.\d{1,3}){3})")
counts = Counter()
for line in fh:
    m = pattern.search(line)
    if m:
        counts[m.group(1)] += 1
top_ip, top_n = counts.most_common(1)[0]
```

**Reasoning.** The regex matches any `Failed password ... from <IP>` line and **captures** the IP in
group 1. `Counter` tallies each captured IP; `most_common(1)` returns the single highest as a
`[(ip, count)]` list, so `[0]` unpacks the pair. **Top offender: `198.51.100.23`, 12 attempts.**

Dead ends worth knowing: a bare `.` in the IP regex would match any character, so `\.` escapes it to
mean a literal dot. And `Accepted password` lines must *not* be counted — the `Failed password` prefix
in the pattern excludes them. A pure string-method version also works:
`ip = line.split(" from ")[1].split()[0]` for lines containing `"Failed password"`.

## Exercise 4 — Parse the JSON event feed

Reference: **`parse_events.py`**

```
python3 parse_events.py
```

Output:

```
Host: web01 -- 2 suspicious event(s):
  id=5 user=backupsvc pid=2544
      echo ZWNobyBTRUMxMDB7YjY0X3BheWxvYWRfZGVjb2RlZH0gfCBsb2dnZXIgLXQgdXBkYXRl | base64 -d | sh
  id=6 user=backupsvc pid=2560
      curl -s http://127.0.0.1:8080/stage2 -o /tmp/.s2
```

The core:

```python
doc = json.load(fh)
suspicious = [e for e in doc["events"] if e.get("suspicious")]
```

**Reasoning.** `json.load` turns the file into a Python dict; `doc["events"]` is a list of event dicts.
The list comprehension keeps those where `suspicious` is true. Using `e.get("suspicious")` (not
`e["suspicious"]`) means an event missing that key yields `None` instead of raising `KeyError`.
Suspicious ids are **5** and **6**. Event 5's command line Base64-decodes to the payload you recover in
Exercise 5; event 6 is the staging download that matches the dropper from Exercise 6.

## Exercise 5 — Decode the recovered payload

Reference: **`decode.py`**

```
python3 decode.py
# -> Decoded: echo SEC100{b64_payload_decoded} | logger -t update
```

The core:

```python
encoded = (DATA / "encoded.txt").read_text(encoding="utf-8").strip()
raw = base64.b64decode(encoded)
print("Decoded:", raw.decode("utf-8"))
```

**Reasoning.** `.strip()` removes the trailing newline so Base64 decoding does not choke on whitespace.
`b64decode` returns **bytes**, which you `.decode()` to text to print. The recovered command hides the
marker **`SEC100{b64_payload_decoded}`**. Dead end: passing the raw file text to `b64decode` with a
stray newline can raise `binascii.Error: Invalid base64-encoded string`; strip first. This is a
real-world pattern — attackers Base64-encode commands (ATT&CK T1027) to slip past simple keyword
filters; decoding is step one of understanding what ran.

## Exercise 6 — Fingerprint and verify the dropper

Reference: **`verify_hash.py`**

```
python3 verify_hash.py
```

Output:

```
computed: d13944975ea28748be05580bf89e7c0a38c0fc4b35cdc0a369c67d7d3a79f622
expected: d13944975ea28748be05580bf89e7c0a38c0fc4b35cdc0a369c67d7d3a79f622
MATCH
```

The core:

```python
h = hashlib.sha256()
with target.open("rb") as fh:
    for chunk in iter(lambda: fh.read(65536), b""):
        h.update(chunk)
digest = h.hexdigest()
expected = (DATA / "dropper.sha256").read_text().split()[0]
print("MATCH" if digest == expected else "MISMATCH")
```

**Reasoning.** Open in binary (`"rb"`) because a hash is over raw bytes, not decoded text — opening in
text mode could corrupt the bytes (e.g. newline translation on Windows) and change the hash. The chunked
read scales to huge files. `dropper.sha256` is in `sha256sum` format (`<hex>  <filename>`), so
`.split()[0]` takes just the hash. They match: **`MATCH`** — this file is the known-bad dropper, so the
host is confirmed compromised. Use SHA-256, not MD5/SHA-1, which are broken for collision resistance.

## Exercise 7 — Grab a banner over a local socket (optional)

Terminal 1 (server), from the lab directory:

```
python3 -m http.server 8000 --bind 127.0.0.1
```

Reference approach for **`banner.py`**:

```python
import socket
with socket.create_connection(("127.0.0.1", 8000), timeout=5) as s:
    s.sendall(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
    data = s.recv(1024)
print(data.decode(errors="replace").splitlines()[0])
```

Terminal 2:

```
python3 banner.py
# -> HTTP/1.0 200 OK
```

**Reasoning.** `create_connection` opens a TCP socket to loopback; the request and the reply are both
**bytes**, so you send `b"..."` and `.decode()` what you receive. `splitlines()[0]` prints just the
status line — the "banner." This is the primitive behind service/version identification in a scanner.
Dead end: if you see `ConnectionRefusedError`, the server is not running or you used the wrong port;
start the `http.server` first and match the port. Stop the server with `Ctrl+C`.

## Exercise 8 — Build the triage CLI (capstone)

Reference: **`triage.py`**

```
python3 triage.py report
```

Output:

```
=== web01 triage report ===
Brute-force source : 198.51.100.23 (12 failed attempts)
Account compromised: backupsvc
Suspicious events  : [5, 6]
Decoded payload    : echo SEC100{b64_payload_decoded} | logger -t update
Dropper hash match : True

Final marker: SEC100{23-12-backupsvc}
```

The sub-command wiring (the pattern that matters):

```python
parser = argparse.ArgumentParser(description="Mini host-triage tool.")
sub = parser.add_subparsers(dest="command", required=True)
sub.add_parser("report", help="run all checks").set_defaults(func=cmd_report)
# ... logins / events / decode / hash the same way ...
args = parser.parse_args()
args.func(args)          # dispatch to the chosen sub-command's function
```

And building the capstone marker from the evidence:

```python
ip, n = top_offender()               # 198.51.100.23, 12
user = compromised_user(ip)          # backupsvc (from the 'Accepted ... from <ip>' line)
flag = f"SEC100{{{ip.split('.')[-1]}-{n}-{user}}}"   # SEC100{23-12-backupsvc}
```

**Reasoning.** `add_subparsers` plus `set_defaults(func=...)` is the idiomatic way to dispatch
sub-commands: each sub-command stores the function to call, and `args.func(args)` runs it. The marker is
assembled from three independent findings — the attacker IP's last octet (`23`), its failed-login count
(`12`), and the account it finally logged in as (`backupsvc`, found by matching the `Accepted password
... from 198.51.100.23` line). Note the doubled braces `{{ }}` in the f-string: they produce literal
`{` and `}` around the marker. Reusing your earlier functions here is the real lesson — small, correct
building blocks compose into a tool. **Final marker: `SEC100{23-12-backupsvc}`.**

## Verifying with the checker

From the `lab/` directory, with all six scripts present:

```
python3 check.py
# [PASS] Exercise 2 (line count)
# [PASS] Exercise 3 (top offender)
# [PASS] Exercise 4 (suspicious events)
# [PASS] Exercise 5 (decode)
# [PASS] Exercise 6 (hash verify)
# [PASS] Exercise 8 (triage CLI)
#
# Result: ALL 6 CHECKS PASSED -- lab complete.
```

## Self-check quiz

1. Why does `hashlib.sha256("abc")` raise a `TypeError`, and what is the fix?
2. What is the difference between a `list`, a `set`, and a `dict`, and which would you use to count how
   many times each IP appears?
3. Is Base64 a form of encryption? What security property does it provide?
4. Why open a file in `"rb"` mode (not `"r"`) when hashing it?
5. What does the `if __name__ == "__main__":` guard do?
6. Name two reasons to avoid `subprocess.run(cmd, shell=True)` with a value that came from user input.
7. In the regex `r"from (\d{1,3}(?:\.\d{1,3}){3})"`, what does the outer `( ... )` do and how do you
   retrieve what it matched?
8. Why pin dependency versions in `requirements.txt` instead of listing bare package names?
9. What is the practical difference between the standard-library `urllib` and the third-party
   `requests`, and why does this lab use `urllib`?
10. Where should an API key live if not hard-coded in the script?

### Answers

1. `sha256` operates on **bytes**, not text; passing a `str` raises `TypeError: Strings must be encoded
   before hashing`. Fix: `hashlib.sha256("abc".encode())` (or `b"abc"`).
2. A `list` is ordered and allows duplicates; a `set` is unordered with no duplicates and fast
   membership tests; a `dict` maps keys to values. To count occurrences per IP, use a `dict`
   (`key=IP, value=count`) or `collections.Counter`.
3. No — Base64 is an **encoding**, fully reversible with no key, so it provides **zero
   confidentiality**. It only makes arbitrary bytes safe to carry as ASCII text.
4. Hashing is over the exact raw bytes. Text mode may apply encoding/newline translation (e.g. CRLF↔LF
   on Windows), which changes the bytes and therefore the hash. Binary mode reads the bytes verbatim.
5. It makes the code under it run only when the file is executed directly (`python3 file.py`), not when
   the file is imported as a module — letting a file be both a runnable tool and an importable library.
6. (a) **Command injection** — `shell=True` lets the shell interpret metacharacters (`;`, `|`, `` ` ``),
   so attacker input can run arbitrary commands; (b) it is unnecessary — passing args as a list
   (`["ping", "-c", "1", host]`) avoids the shell entirely and is safer and more portable.
7. The parentheses are a **capture group** that remembers the matched IP; retrieve it with
   `match.group(1)` (group 0 is the whole match). The inner `(?:...)` is a *non-capturing* group used
   only for repetition.
8. Pinning (`pkg==1.2.3`) makes the environment **reproducible** — the same versions everywhere and over
   time — and limits exposure to a malicious or breaking update. Bare names float to whatever is latest,
   so results drift and supply-chain risk rises.
9. `urllib` ships with Python (no install) but has a more verbose API; `requests` is friendlier
   (`requests.get(url).text`) but is a third-party dependency you must install and pin. The lab uses
   `urllib` so everything runs with **no installation**, fully offline.
10. In an **environment variable** (`os.environ["API_KEY"]`) or a secrets file/secret manager kept out
    of version control — never committed in source, where it would leak via Git history.
