# Answers: Advanced Usage

Course: PEN-103 (Kali Linux Revealed) · Module 09 · Level 100 (KLCP)

Full worked solutions to the lab. Reference scripts are beside this file:
[`greet.sh`](greet.sh), [`count.sh`](count.sh), [`classify.sh`](classify.sh), [`report.sh`](report.sh).
Try each exercise yourself before reading on. All numeric answers are for the bundled `data/`, which
is fixed, so your numbers should match exactly. (`wc -l` prints the count with leading spaces; that
is cosmetic — the number is what matters.)

---

## Exercise 1 — Your first script

Reference: [`greet.sh`](greet.sh)

```bash
#!/usr/bin/env bash
set -euo pipefail

name="$1"
today="$(date +%F)"
echo "Hello, ${name}! Today is ${today}"
```

```console
$ chmod +x greet.sh
$ ./greet.sh Kali
Hello, Kali! Today is 2026-12-16
$ echo $?
0
```

Reasoning:

- The **shebang** `#!/usr/bin/env bash` must be the first line, or the kernel does not know this is a
  bash program.
- `date +%F` is the ISO date (`%F` = `%Y-%m-%d`); wrapping it in `$(...)` is **command
  substitution** — the command runs and its output becomes the value of `today`.
- `"$1"` is the first argument. Quoting it means a name with a space ("Kali Linux") still arrives as
  one value.
- The exit code is `0` because `echo` succeeded and nothing set it otherwise. A script with no
  explicit `exit` returns the code of its last command.

Dead end worth knowing: writing `name = "$1"` (spaces around `=`) fails with `name: command not
found`. Assignment takes no spaces.

---

## Exercise 2 — Validate input and return exit codes

Reference: [`count.sh`](count.sh)

```bash
#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "usage: $0 <file>" >&2
    exit 2
fi

file="$1"
if [[ ! -f "$file" ]]; then
    echo "error: no such file: $file" >&2
    exit 1
fi

lines=$(wc -l < "$file")
echo "$file has $lines lines"
```

```console
$ ./count.sh data/access.log ; echo "exit=$?"
data/access.log has 30 lines
exit=0
$ ./count.sh ; echo "exit=$?"
usage: ./count.sh <file>
exit=2
$ ./count.sh /no/such/file ; echo "exit=$?"
error: no such file: /no/such/file
exit=1
```

**Answers:** `data/access.log` has **30** lines; exit codes are **0 / 2 / 1**.

Reasoning:

- `$#` is the argument count; `-ne 1` means "not exactly one".
- Diagnostics go to **stderr** with `>&2` so that if someone does `./count.sh x | something`, the
  error is still visible and does not get mixed into the piped data.
- `[[ ! -f "$file" ]]` is true when the path is *not* an existing regular file.
- `wc -l < "$file"` feeds the file in via redirection, so `wc` prints just the number (no filename).
- Distinct exit codes (2 for misuse, 1 for a runtime error) let an automated caller tell *why* it
  failed — a convention borrowed from real tools.

---

## Exercise 3 — Loop over a file with a function

Reference: [`classify.sh`](classify.sh)

```bash
#!/usr/bin/env bash
set -euo pipefail

verdict() {                 # $1 = status code
    if [[ "$1" == "200" ]]; then
        echo "OK"
    else
        echo "ATTN"
    fi
}

while read -r line; do
    code=$(echo "$line" | awk '{print $9}')
    echo "$code $(verdict "$code")"
done < data/access.log
```

```console
$ ./classify.sh | head -4
200 OK
200 OK
200 OK
401 ATTN
$ ./classify.sh | grep -c ATTN
8
```

**Answer:** **8** `ATTN` lines — which equals the number of non-200 responses (4× `401` + 4× `404`).

Reasoning:

- The decision lives in the **function** `verdict`, called once per line; this keeps the loop body to
  one line and would let you reuse the logic elsewhere.
- `while read -r line; do … done < file` is the correct line-by-line idiom. `-r` stops backslashes
  from being interpreted. Contrast with `for line in $(cat file)`, which would split each line on its
  spaces and give you one iteration *per word*.
- Pulling field 9 with `awk '{print $9}'` (or `cut -d' ' -f9`) isolates the HTTP status code.

A tidier one-liner that avoids per-line `awk` (worth knowing): `awk '{print $9, ($9==200?"OK":"ATTN")}'
data/access.log`.

---

## Exercise 4 — Top talkers pipeline

1. **Busiest client IP:**

```console
$ awk '{print $1}' data/access.log | sort | uniq -c | sort -rn | head -1
     11 203.0.113.7
```

**Answer: `203.0.113.7` with 11 requests.**

2. **Status-code counts:**

```console
$ awk '{print $9}' data/access.log | sort | uniq -c | sort -rn
     22 200
      4 404
      4 401
```

**Answer: 200 → 22, 404 → 4, 401 → 4.**

Reasoning: this is the canonical **`… | sort | uniq -c | sort -rn`** pattern. `awk '{print $N}'`
selects the field (1 = IP, 9 = status). `sort` brings identical values together so `uniq -c` can
count each run; the final `sort -rn` orders by count, highest first. `uniq` *without* the preceding
`sort` would miss duplicates that are not already adjacent — the most common text-processing mistake.

---

## Exercise 5 — awk parsing + update-alternatives

**Part A — auth.log**

1. Total `Failed password` lines:

```console
$ grep -c "Failed password" data/auth.log
8
```

**Answer: 8.**

2. Failed attempts per source IP:

```console
$ grep "Failed password" data/auth.log | grep -oE 'from [0-9.]+' | awk '{print $2}' \
    | sort | uniq -c | sort -rn
      5 203.0.113.9
      2 198.51.100.4
      1 198.51.100.99
```

**Answer:** `203.0.113.9` → 5, `198.51.100.4` → 2, `198.51.100.99` → 1. The busiest source is
**`203.0.113.9`** with **5** failed attempts.

Reasoning: `grep` first narrows to the failed-login lines; `grep -oE 'from [0-9.]+'` prints *only*
the matched `from <ip>` substring; `awk '{print $2}'` keeps just the IP; then the familiar count
pattern. An all-`awk` alternative: `awk '/Failed password/{print $(NF-3)}'` (the IP is four fields
from the end, before `port N ssh2`).

> **Cross-reference worth noticing:** `203.0.113.9` is also the top source of HTTP `401`s in
> `access.log`. Correlating two logs to the same source IP is exactly the kind of insight scripting
> makes quick — and it feeds Exercise 7's brute-force flag.

**Part B — update-alternatives**

3. Current `editor` target:

```console
$ update-alternatives --query editor | grep '^Value:'
Value: /usr/bin/nano
```

(On the stock Kali image `editor` points at `/usr/bin/nano`.)

4. Switch it to vim and prove it:

```console
$ update-alternatives --set editor /usr/bin/vim.basic
update-alternatives: using /usr/bin/vim.basic to provide /usr/bin/editor (editor) in manual mode
$ readlink -f "$(command -v editor)"
/usr/bin/vim.basic
```

**Answer:** before = `/usr/bin/nano`, after = `/usr/bin/vim.basic`, proven by resolving the
`editor` symlink chain with `readlink -f`. (Inside the container you are already root, so no `sudo`
is needed; on a normal install prefix the `--set` with `sudo`.) `update-alternatives --config editor`
does the same thing interactively. The exact vim alternative name may be `vim.basic` or `vim.tiny`
depending on what is installed — use whatever `--query editor` lists.

---

## Exercise 6 — Reading the live-build config tree

```console
$ find data/live-build-config -type f | sort
data/live-build-config/auto/config
data/live-build-config/kali-config/common/hooks/normal/0100-set-motd.hook.chroot
data/live-build-config/kali-config/common/hooks/normal/0200-disable-bluetooth.hook.chroot
data/live-build-config/kali-config/common/package-lists/my-tools.list.chroot
```

1. **Packages added** — `nmap`, `tcpdump`, `jq`, `tmux`, `git`, listed in
   `kali-config/common/package-lists/my-tools.list.chroot`.

```console
$ grep -v '^#' data/live-build-config/kali-config/common/package-lists/my-tools.list.chroot
nmap
tcpdump
jq
tmux
git
```

2. **The two hooks** (both run *during the build*, inside the image's chroot — not at boot):
   - `0100-set-motd.hook.chroot` — writes a custom `/etc/motd` login banner into the image.
   - `0200-disable-bluetooth.hook.chroot` — disables `bluetooth.service` so the built image does not
     start Bluetooth on boot.

   The `.chroot` suffix means the hook executes in the chroot while the root filesystem is being
   assembled; the numeric prefix (`0100`, `0200`) sets the order. Whatever a hook changes becomes a
   baked-in part of the finished ISO.

3. **Archive areas** (from `auto/config`): `main contrib non-free non-free-firmware`.

```console
$ grep archive-areas data/live-build-config/auto/config
    --archive-areas "main contrib non-free non-free-firmware" \
```

Reasoning: a `live-build` config is just an editable directory. Package lists say *what tools go in*;
hooks say *what to tweak*; `auto/config` records the build options (distribution, architecture,
archive areas). You never had to build a 4 GB ISO to understand what the build would produce — you
read it.

---

## Exercise 7 — Capstone: scheduled log-report script

Reference: [`report.sh`](report.sh)

Key parts of the script (full file beside this README):

```bash
total_requests() { wc -l < "$1"; }
top_ips()        { awk '{print $1}' "$1" | sort | uniq -c | sort -rn | head -3; }
status_counts()  { awk '{print $9}' "$1" | sort | uniq -c | sort -rn; }

flag_brute_force() {
    local log="$1" total_401 distinct top_ip
    total_401=$(awk '$9==401' "$log" | wc -l)
    [[ "$total_401" -eq 0 ]] && { echo "No 401 responses in this log."; return; }
    distinct=$(awk '$9==401 {print $1}' "$log" | sort -u | wc -l)
    top_ip=$(awk '$9==401 {print $1}' "$log" | sort | uniq -c | sort -rn | head -1 | awk '{print $2}')
    if [[ "$distinct" -eq 1 ]]; then
        echo "POSSIBLE BRUTE FORCE: $top_ip owns all $total_401 of the 401 responses."
    else
        echo "401 responses span $distinct source IPs; no single owner."
    fi
}
```

Run it:

```console
$ ./report.sh data/access.log
Access-log report for: data/access.log
----------------------------------------
Total requests: 30
----------------------------------------
Top 3 client IPs (count IP):
     11 203.0.113.7
      6 198.51.100.4
      4 203.0.113.9
----------------------------------------
HTTP status codes (count code):
     22 200
      4 404
      4 401
----------------------------------------
POSSIBLE BRUTE FORCE: 203.0.113.9 owns all 4 of the 401 responses.

$ ./report.sh ; echo "exit=$?"
usage: ./report.sh <access-log>
exit=2
$ ./report.sh /no/such/log ; echo "exit=$?"
error: cannot read file: /no/such/log
exit=1
```

**Expected report values:** total **30**; top 3 IPs `203.0.113.7` (11), `198.51.100.4` (6),
`203.0.113.9` (4); statuses 200→22, 404→4, 401→4; brute-force flag names **`203.0.113.9`** as the
owner of all 4 `401`s.

Reasoning: the script reuses the Exercise 2 validation pattern (exit 2 on misuse, exit 1 on an
unreadable file), builds each section from a small **function** wrapping one **pipeline**, and
detects the brute-force case by counting distinct source IPs among the 401 lines — if there is
exactly one, that IP owns them all. This is the module's whole toolkit in one file: arguments,
validation, exit codes, functions, and the `sort | uniq -c | sort -rn` pattern.

**Schedule it with cron:**

```console
$ service cron start
$ ( crontab -l 2>/dev/null; \
    echo '*/15 * * * * /root/lab/report.sh /root/lab/data/access.log > /root/lab/report-$(date +\%s).txt' ) \
    | crontab -
$ crontab -l | tail -1
*/15 * * * * /root/lab/report.sh /root/lab/data/access.log > /root/lab/report-$(date +%s).txt
```

Notes: cron needs the daemon running (`service cron start` in the container). In a crontab, `%` has a
special meaning and must be written `\%`. Use **absolute paths** (`/root/lab/report.sh`, not
`report.sh`) because cron runs with a minimal environment and a bare `PATH` — "works in my shell,
silent under cron" is almost always a missing absolute path.

Systemd-timer equivalent (for a VM with systemd): a `report.service` running the script plus a
`report.timer` with `OnCalendar=*:0/15` and `Persistent=true`, enabled with `systemctl enable --now
report.timer` and confirmed with `systemctl list-timers`.

---

## Self-check quiz

1. Why must the first line of a script be `#!/usr/bin/env bash`, and what happens if you omit it?
2. What is wrong with `name = "value"`, and what is the correct form?
3. What does each option in `set -euo pipefail` do?
4. A command just ran. How do you read whether it succeeded, and what value means success?
5. Explain the difference between `cmd1 && cmd2` and `cmd1 ; cmd2`.
6. Why must `sort` almost always come before `uniq -c`? What does `uniq` do on its own?
7. In `awk -F: '{print $1}' /etc/passwd`, what do `-F:` and `$1` mean?
8. Why is `while read -r line; do …; done < file` preferred over `for line in $(cat file)`?
9. Is a `chroot` a security sandbox? Explain in one sentence.
10. Name one defensive reason to audit cron jobs and systemd timers on a host.

### Answers

1. The shebang tells the kernel which interpreter to run the file with. Omit it and the file is run
   by whatever shell happens to invoke it (or you get "exec format" / unexpected behaviour) —
   portability and correctness are not guaranteed.
2. The spaces around `=` make the shell read `name` as a **command** with arguments `=` and
   `"value"`. Assignment must have **no spaces**: `name="value"`.
3. `-e` exit on the first failed command; `-u` error on use of an unset variable; `-o pipefail` make
   a pipeline fail if **any** stage fails (not only the last).
4. Read `$?` (the exit code of the last command). **0 = success**; any non-zero value = failure.
5. `&&` runs `cmd2` **only if `cmd1` succeeded** (exit 0); `;` runs `cmd2` **unconditionally**, after
   `cmd1`, regardless of whether it succeeded.
6. `uniq` collapses/counts only **adjacent** duplicate lines, so identical values must first be
   brought together with `sort`; otherwise non-adjacent duplicates are counted separately.
7. `-F:` sets the input field separator to `:`; `$1` is the first field of each line (the username,
   in `/etc/passwd`).
8. `for line in $(cat file)` splits on **whitespace**, so a line with spaces becomes several
   iterations and blank lines vanish; `while read -r` processes **one line at a time** and `-r`
   preserves backslashes.
9. **No** — a chroot only changes a process's view of `/` (filesystem isolation); a root process can
   generally break out of it, so it must never be relied on to contain untrusted code.
10. Attackers commonly plant cron jobs and systemd timers for **persistence** (re-running their
    payload); auditing `crontab -l`, `/etc/cron.*`, `/etc/crontab` and `systemctl list-timers --all`
    surfaces unexpected scheduled execution.
