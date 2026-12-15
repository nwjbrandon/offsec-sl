# Advanced Usage

Course: PEN-103 (Kali Linux Revealed) · Module 09 · Level 100 (KLCP)

> Official description: *Advanced command-line techniques, scripting, and customization for efficient Kali usage.*

Module 03 taught you to *drive* the shell: move around the filesystem, read files, chain commands
with a pipe. Modules 05–08 taught you to *run* Kali: configure it, secure it, keep it patched. This
module is where those two threads join. "Advanced usage" does not mean obscure or dangerous — it
means doing the same work **without typing it out by hand every time**. A penetration tester runs
the same handful of commands against the first host, the second host, the hundredth host. The
difference between a slow day and a fast one is whether those commands live in your fingers or in a
**script**.

So this module has one organising idea: *the shell is a programming language, and most of your
repetitive work can be written down once and replayed.* We build that up from first principles —
variables, conditionals, loops, functions, arguments and exit codes — then turn to the other half of
command-line power, **text processing**: the small, sharp tools (`grep`, `cut`, `sort`, `uniq`,
`sed`, `awk`) that slice logs and tool output into exactly the lines and fields you need. We finish
with three Kali customisation techniques every operator eventually reaches for — `chroot` to work
inside another root filesystem, the **alternatives** system to choose between competing programs,
and **live-build** (conceptually) to roll your own Kali ISO — and with how to put a script on a
schedule so it runs without you. Every term is defined the first time it appears, and the companion
lab runs all of it inside a throwaway Kali container.

## Learning objectives

By the end of this module you should be able to:

1. Write a **bash script** from scratch: a shebang line, **variables** and command substitution,
   **positional arguments** (`$1`, `$@`), `if`/`test` **conditionals**, `for`/`while` **loops**, and
   **functions**, and make it executable.
2. Use and reason about **exit codes** (`$?`), `&&`/`||` short-circuiting, and the `set -euo
   pipefail` safety options, and explain what each one protects you from.
3. Build **text-processing pipelines** that extract and summarise data from logs and command output
   using `grep`, `cut`, `sort`, `uniq -c`, `wc`, `tr`, `sed` and `awk`, choosing the right tool for
   each job.
4. Use **`update-alternatives`** to query and switch the default program behind a generic name (for
   example which editor `editor` points to).
5. Explain what a **`chroot`** is, enter one safely with the pseudo-filesystems mounted, and describe
   its security limits.
6. Explain at a conceptual level how **`live-build`** assembles a custom Kali ISO (the config tree,
   package lists, hooks) and when you would build one.
7. **Schedule** a script to run unattended with `cron` and with a `systemd` timer, and read back the
   schedule to confirm it.

## Background

### The shell is a language

In Module 03 you typed commands one at a time and the shell ran them. Those same commands, saved in a
file, are a **shell script** — a program the shell reads top to bottom. Kali's default shell is
**bash** (the *Bourne-Again SHell*), so "shell script" here means "bash script". Nothing new is
happening when you run a script: the shell executes each line exactly as if you had typed it. A
script simply removes the typing, the typos, and the forgetting.

A script becomes genuinely useful once it can **make decisions** (do X only if a file exists),
**repeat work** (do X for every host in this list), and **take input** (run against whatever target
I name on the command line). Those three capabilities — conditionals, loops and arguments — are the
whole of basic scripting. Everything else is detail.

### Anatomy of a script

```bash
#!/usr/bin/env bash           # 1. shebang: which interpreter runs this file
set -euo pipefail             # 2. safety options (explained below)

greeting="hello"              # 3. a variable (NO spaces around =)
name="$1"                     # 4. the first command-line argument

echo "$greeting, $name"       # 5. expand the variables and print
```

Line by line:

- **The shebang** `#!/usr/bin/env bash` is the first line of every script. The two characters `#!`
  tell the kernel "run the rest of this line as the interpreter for this file". Using
  `/usr/bin/env bash` finds bash on the `PATH` rather than hard-coding a path, which is the portable
  habit.
- **Variables** store text. Assignment is `name=value` with **no spaces** around the `=` (`name = value`
  is read as *run the command `name`*). You read a variable back with a `$` and you almost always
  wrap it in double quotes: `"$name"`. The quotes stop the shell from splitting a value that
  contains spaces into separate words — the single most common beginner bug.
- **Comments** start with `#` and run to the end of the line.

Make it runnable and run it:

```console
$ chmod +x hello.sh          # add the execute permission (Module 03)
$ ./hello.sh world
hello, world
```

The `./` is required: it says "the file *here*, not a command on my `PATH`".

### Variables, quoting and command substitution

Three kinds of value show up constantly:

```bash
target="192.0.2.10"                 # a literal string
count=$(grep -c Failed auth.log)    # command substitution: run the command,
                                    #   capture its OUTPUT into the variable
today="$(date +%F)"                 # same, nested quotes are fine
```

**Command substitution** `$(...)` is the glue of scripting: it turns the *output* of one command into
a *value* you can store, test, or pass to another command. The older backtick form `` `...` `` means
the same thing but does not nest cleanly — prefer `$(...)`.

Quoting rules you can rely on:

| You write | The shell does |
|-----------|----------------|
| `"$x"` | expand `$x`, keep it as one word |
| `'$x'` | **literal** — no expansion at all |
| `$x` (unquoted) | expand, then split on spaces and glob — usually a bug |

### Positional arguments: `$1`, `$@`, `$#`

When you run `./scan.sh 192.0.2.10 fast`, bash fills in special variables:

| Variable | Value in that example |
|----------|-----------------------|
| `$0` | `./scan.sh` (the script's own name) |
| `$1`, `$2` | `192.0.2.10`, `fast` |
| `$#` | `2` (how many arguments) |
| `$@` | all arguments, each as a separate quoted word (`"$@"`) |

This is how a script takes input, so it is reusable: write the logic once, feed it a different target
each run.

### Exit codes: how the shell knows success from failure

Every command returns an **exit code** when it finishes: a number from 0 to 255 where **0 means
success** and **anything else means failure**. You read the last command's code from the special
variable `$?`:

```console
$ ls /etc/hostname ; echo $?
/etc/hostname
0
$ ls /does/not/exist ; echo $?
ls: cannot access '/does/not/exist': No such file or directory
2
```

Exit codes are what make conditionals and chaining work:

- `cmd1 && cmd2` runs `cmd2` **only if** `cmd1` succeeded (code 0).
- `cmd1 || cmd2` runs `cmd2` **only if** `cmd1` failed (non-zero).
- `if cmd; then ...` branches on `cmd`'s exit code — not on its text output.

Your own script sets its exit code with `exit N` (and `exit 0` at a clean end is good manners, so
whatever calls your script can tell it worked).

### The `set -euo pipefail` safety line

Put this near the top of every non-trivial script:

```bash
set -euo pipefail
```

- `set -e` — exit immediately if any command fails, instead of blundering on.
- `set -u` — treat the use of an **unset** variable as an error (catches typos like `$targett`).
- `set -o pipefail` — a pipeline fails if **any** stage fails, not just the last one.

Without these, a script whose first step failed will happily run every later step against garbage.
With them, it stops at the first sign of trouble. This one line prevents a large share of "my script
did something horrifying" stories.

### Conditionals and tests

```bash
if [[ -f "$file" ]]; then
    echo "$file exists and is a regular file"
elif [[ -d "$file" ]]; then
    echo "$file is a directory"
else
    echo "$file is neither"
fi
```

`[[ ... ]]` is bash's **test** construct. Common tests:

| Test | True when |
|------|-----------|
| `-f path` | path exists and is a regular file |
| `-d path` | path exists and is a directory |
| `-z "$s"` | the string is empty |
| `-n "$s"` | the string is non-empty |
| `"$a" == "$b"` | strings equal |
| `"$n" -gt 10` | integer greater-than (`-lt`, `-ge`, `-eq`, `-ne` …) |

Use **`[[ ]]`** in bash scripts; it is safer about empty variables than the older single-bracket
`[ ]`.

### Loops

```bash
# for over a fixed list
for host in web db dns; do
    echo "checking $host"
done

# for over the lines of a file (read is the safe way)
while read -r line; do
    echo "got: $line"
done < hosts.txt

# counting loop
for i in $(seq 1 5); do echo "attempt $i"; done
```

The `while read -r line; do ... done < file` idiom is the correct way to process a file line by line;
the `-r` stops backslashes being mangled. (Avoid `for line in $(cat file)` — it splits on spaces, not
lines.)

### Functions

A **function** is a named block you can call many times:

```bash
log() {                       # define
    echo "[$(date +%T)] $*"   # $* = all the arguments passed to the function
}

log "starting scan"           # call
log "done"
```

Functions keep a script readable and stop you repeating yourself. They take arguments exactly like a
script does (`$1`, `$2`, `$@`) and return an exit code with `return N`.

### Text processing: the Unix pipeline philosophy

The second pillar of command-line power is **text processing**. Unix tools are small and each does
one thing; you combine them with the pipe `|` (Module 03) so the output of one becomes the input of
the next. Security work produces mountains of text — scan output, log files, word lists — and the
job is almost always "find the interesting lines and summarise them". A short table of the workhorses:

| Tool | One-line job |
|------|--------------|
| `grep` | keep (or drop, `-v`) lines that match a pattern |
| `cut` | keep certain **columns/fields** of each line |
| `awk` | field-aware mini-language: filter, compute, reformat by column |
| `sed` | stream editor: substitute/delete text line by line |
| `sort` | order lines (`-n` numeric, `-r` reverse, `-k` by field) |
| `uniq` | collapse **adjacent** duplicate lines (`-c` to count them) |
| `tr` | translate or delete characters (e.g. uppercase, squeeze) |
| `wc` | count lines (`-l`), words, bytes |
| `head`/`tail` | first / last N lines |

The canonical pattern — "which values appear most often?" — is **sort then uniq -c then sort -rn**:

```console
$ cut -d' ' -f1 access.log | sort | uniq -c | sort -rn | head
    412 203.0.113.7
     88 198.51.100.4
     17 203.0.113.9
```

`uniq -c` only counts **adjacent** duplicates, which is why you `sort` first. This single pipeline —
cut out the field, sort it, count runs, sort the counts — answers an enormous number of "top N"
questions.

```
  log file
     │
     ▼  cut -d' ' -f1        take the first field (the IP)
   IPs, one per line
     │
     ▼  sort                 bring identical IPs together
   sorted IPs
     │
     ▼  uniq -c              collapse runs, prefix each with its count
   "412 203.0.113.7" ...
     │
     ▼  sort -rn             highest count first
     ▼  head                 keep the top 10
   the busiest clients
```

### Customising Kali: alternatives, chroot and live-build

Three customisation ideas round out "efficient Kali usage":

**The alternatives system.** Many jobs have several programs that can do them — several text editors,
several `java` versions. Debian's **`update-alternatives`** lets a generic name like `editor` or
`x-www-browser` point at *one* real program that you can switch system-wide, without editing every
config that uses it. It is a managed set of symbolic links under `/etc/alternatives`.

**`chroot`.** A **`chroot`** ("change root") runs a command with a *different* directory treated as
`/`. Everything inside that command then sees only the files under that directory. You use it to
repair a broken install from a live USB, to build packages in a clean root, or to work inside the
unpacked filesystem of another system. A chroot is a convenience and a light isolation, **not** a
security boundary — root inside a chroot can usually escape it — so it is not a sandbox for untrusted
code.

**`live-build`.** Kali itself is produced by **`live-build`**, a set of scripts that assembles a
bootable ISO from a **config tree**: lists of packages to include, **hooks** (scripts run during the
build to tweak the image), and settings for the installer and desktop. You build a custom Kali — your
exact toolset, your wallpaper, your pre-seeded answers — by copying Kali's `live-build-config`,
editing the package lists and hooks, and running the build. The lab covers this *conceptually* (a
real build needs many gigabytes and a long download); you will read and reason about a config tree
rather than produce an ISO.

### Automation: running a script without you

A finished script earns its keep when it runs **on a schedule**. Two mechanisms:

- **`cron`** — the classic time-based scheduler. You add a line to a *crontab* (`crontab -e`); five
  time fields then a command: `minute hour day-of-month month day-of-week`.
  ```
  # m h  dom mon dow   command
    0 2  *   *   *     /opt/backup.sh      # every day at 02:00
  ```
- **`systemd` timers** — the modern equivalent (Module 05/07). A `.timer` unit says *when*, a
  matching `.service` unit says *what*. Timers log to the journal, survive missed runs
  (`Persistent=true`), and are easier to inspect (`systemctl list-timers`).

Use cron for quick personal jobs; prefer a systemd timer when you want logging and robustness.

## Technique walkthroughs

### Walkthrough 1 — A reusable script with arguments and an exit code

Goal: a script that takes a filename, checks it exists, and reports its line count — failing cleanly
if the argument is missing or wrong.

```bash
#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "usage: $0 <file>" >&2        # messages to humans go to stderr
    exit 2                             # non-zero: the caller knows it failed
fi

file="$1"
if [[ ! -f "$file" ]]; then
    echo "error: no such file: $file" >&2
    exit 1
fi

lines=$(wc -l < "$file")               # < feeds the file to wc; no filename in output
echo "$file has $lines lines"
```

Run it three ways and watch `$?`:

```console
$ ./count.sh /etc/hostname ; echo "exit=$?"
/etc/hostname has 1 lines
exit=0
$ ./count.sh ; echo "exit=$?"
usage: ./count.sh <file>
exit=2
$ ./count.sh /nope ; echo "exit=$?"
error: no such file: /nope
exit=1
```

Why it works: the script validates input *before* using it, writes diagnostics to **stderr** (`>&2`)
so they don't pollute data piped out of it, and returns a distinct exit code so an automated caller
can react.

### Walkthrough 2 — A loop over a list, with a function

Goal: ping a list of names and print which are up. (In the lab this runs against container names on a
private network, never third-party hosts.)

```bash
#!/usr/bin/env bash
set -uo pipefail                       # NOTE: no -e here; we WANT to handle failures

check() {
    if ping -c1 -W1 "$1" >/dev/null 2>&1; then
        echo "UP   $1"
    else
        echo "DOWN $1"
    fi
}

for host in "$@"; do
    check "$host"
done
```

```console
$ ./sweep.sh web db ghost
UP   web
UP   db
DOWN ghost
```

Teaching points: we drop `-e` because a failed ping is *expected* and we handle it ourselves with
`if`; `ping -c1 -W1` sends one packet with a one-second timeout; the function keeps the loop body to
one readable line.

### Walkthrough 3 — Top talkers from a log (the sort | uniq -c pattern)

Goal: given a web access log, find the ten busiest client IPs.

```console
$ awk '{print $1}' access.log | sort | uniq -c | sort -rn | head
    412 203.0.113.7
     88 198.51.100.4
     17 203.0.113.9
```

`awk '{print $1}'` is the field-aware way to pull column one (whitespace-separated); it is tidier
than `cut -d' ' -f1` when columns are separated by runs of spaces. The rest is the canonical count
pattern from the Background.

### Walkthrough 4 — Extract and reshape with cut, sed and awk

Goal: from `/etc/passwd`, list the usernames and their home directories, for accounts with a real
login shell.

```console
$ awk -F: '$7 ~ /sh$/ {print $1, $6}' /etc/passwd
root /root
kali /home/kali
```

- `-F:` sets the field separator to `:` (passwd is colon-delimited).
- `$7 ~ /sh$/` is a condition: keep rows whose 7th field (the shell) **ends in** `sh`.
- `{print $1, $6}` prints the username and home directory.

The same selection with `cut` + `grep` is clumsier, which is exactly when you reach for `awk`:

```console
$ grep 'sh$' /etc/passwd | cut -d: -f1,6 --output-delimiter=' '
```

And a `sed` substitution to redact the home-directory path, as a stream edit:

```console
$ awk -F: '{print $1, $6}' /etc/passwd | sed 's#/home/[^ ]*#/home/REDACTED#'
```

`sed 's#old#new#'` substitutes; using `#` as the delimiter instead of `/` avoids backslash-escaping
every slash in a path.

### Walkthrough 5 — Switch a default program with update-alternatives

Goal: see what the generic `editor` command points to, then change it.

```console
$ update-alternatives --query editor | grep -E 'Value|Alternative'
Value: /usr/bin/nano
Alternative: /usr/bin/nano
Alternative: /usr/bin/vim.basic
$ sudo update-alternatives --set editor /usr/bin/vim.basic
update-alternatives: using /usr/bin/vim.basic to provide /usr/bin/editor (editor) in manual mode
$ readlink -f "$(command -v editor)"
/usr/bin/vim.basic
```

`--config editor` gives the same choice interactively. The point: tools that "open your editor" (like
`crontab -e` or `git`) consult `editor`; set it once here instead of in a dozen configs.

### Walkthrough 6 — Enter a chroot safely

Goal: work inside another root filesystem mounted at `/mnt/root` (for example, to repair it).

```console
# mount the pseudo-filesystems the chrooted programs expect
$ sudo mount --bind /dev  /mnt/root/dev
$ sudo mount --bind /proc /mnt/root/proc
$ sudo mount --bind /sys  /mnt/root/sys

$ sudo chroot /mnt/root /bin/bash       # now '/' means /mnt/root
# ... do repair work; the environment sees only that filesystem ...
# exit

# unmount in reverse when done
$ sudo umount /mnt/root/{sys,proc,dev}
```

Why the bind mounts: a bare `chroot` gives the inner shell no `/proc`, `/dev` or `/sys`, so many
programs (anything that reads process info or devices) break. Bind-mounting the host's versions in
makes the chroot usable. Remember it is **not** a security sandbox.

### Walkthrough 7 — Read a live-build config tree (conceptual)

A Kali `live-build` config is a directory, not magic. The parts you edit:

```
live-build-config/
├── auto/                      # wrapper scripts: config, build, clean
├── kali-config/
│   ├── common/
│   │   ├── package-lists/     # *.list.chroot files: tools to include
│   │   │   └── kali.list.chroot
│   │   └── hooks/             # scripts run DURING the build to tweak the image
│   └── variant-xfce/          # per-desktop settings
└── ...
```

To make a custom build you would: add your tools to a `*.list.chroot` package list, drop a hook to
(say) set a wallpaper or disable a service, then run `./build.sh`. In the lab you will *read* such a
tree and answer what a given change would do — no multi-gigabyte build required.

### Walkthrough 8 — Schedule a script two ways

Cron:

```console
$ crontab -l            # show current entries
$ ( crontab -l 2>/dev/null; echo "*/15 * * * * /opt/collect.sh" ) | crontab -
$ crontab -l | tail -1
*/15 * * * * /opt/collect.sh        # every 15 minutes
```

Systemd timer (`/etc/systemd/system/collect.timer` + `collect.service`):

```ini
# collect.timer
[Unit]
Description=Run collect every 15 minutes
[Timer]
OnCalendar=*:0/15
Persistent=true
[Install]
WantedBy=timers.target
```

```console
$ sudo systemctl enable --now collect.timer
$ systemctl list-timers collect.timer --no-pager
NEXT                        LEFT     ... UNIT           ACTIVATES
Tue 2026-12-16 14:15:00 UTC 7min     ... collect.timer  collect.service
```

## Tools reference

| Tool / builtin | Key flags | One-line example |
|----------------|-----------|------------------|
| `bash` | `-n` syntax-check, `-x` trace | `bash -n script.sh` (parse without running) |
| `chmod` | `+x` add execute | `chmod +x script.sh` |
| `set` | `-e -u -o pipefail` | `set -euo pipefail` at the top of a script |
| `test` / `[[ ]]` | `-f -d -z -n -eq -gt` | `[[ -f "$f" ]] && echo exists` |
| `grep` | `-c` count, `-v` invert, `-E` regex, `-o` only-match | `grep -c Failed auth.log` |
| `cut` | `-d` delimiter, `-f` fields | `cut -d: -f1 /etc/passwd` |
| `awk` | `-F` sep, `$N` fields, patterns+actions | `awk -F: '{print $1}' /etc/passwd` |
| `sed` | `s/old/new/`, `-n` + `p`, `d` | `sed 's/foo/bar/g' file` |
| `sort` | `-n` numeric, `-r` reverse, `-k` field, `-u` unique | `sort -rn counts.txt` |
| `uniq` | `-c` count, `-d` dups only | `sort x \| uniq -c` |
| `tr` | delete/translate sets | `tr 'a-z' 'A-Z'` |
| `wc` | `-l` lines, `-w` words | `wc -l < file` |
| `update-alternatives` | `--query --config --set` | `update-alternatives --config editor` |
| `chroot` | `chroot DIR CMD` | `sudo chroot /mnt/root /bin/bash` |
| `crontab` | `-e` edit, `-l` list | `crontab -l` |
| `systemctl` | `list-timers`, `enable --now` | `systemctl list-timers` |

## Common pitfalls

- **Spaces around `=`.** `name = value` runs a command called `name`. Assignment is `name=value`.
- **Unquoted variables.** `rm $file` when `$file` is empty or contains a space is how scripts delete
  the wrong thing. Quote: `rm "$file"`. Turn on `set -u` to catch the empty case.
- **`for line in $(cat file)`** splits on spaces, not newlines. Use `while read -r line; do …; done <
  file`.
- **Forgetting the shebang or `chmod +x`.** No shebang → the wrong interpreter; no execute bit →
  `Permission denied`. Run with `bash script.sh` while developing to sidestep both.
- **`uniq` without `sort`.** `uniq` only collapses **adjacent** duplicates; always `sort` first.
- **Confusing exit code with output.** `if grep foo file` branches on whether grep *found* something
  (its exit code), not on the matched text. That is usually what you want — but know which you are
  testing.
- **Treating a chroot as a sandbox.** It isolates the filesystem view only; root can break out. Never
  rely on it to contain untrusted or malicious code.
- **Hard-coded paths in scheduled scripts.** cron runs with a minimal `PATH` and no desktop
  environment. Use absolute paths (`/usr/bin/nmap`, not `nmap`) and set any variables the script
  needs — "works in my terminal, silent under cron" is almost always this.

## Detection and mitigation

Scripting and automation cut both ways: the same mechanisms you use to work efficiently are what an
intruder uses for **persistence**. As the defender of your own Kali box (and as practice for assessing
others), know where to look:

- **Persistence via scheduler.** Attackers plant cron jobs and systemd timers to re-run their code.
  Enumerate them: `crontab -l` for the user, `ls -l /etc/cron.*` and `/etc/crontab` for the system,
  and `systemctl list-timers --all`. An unexpected timer pointing at a script in `/tmp` or a user's
  home is a classic red flag.
- **Review before you run.** Scripts and one-liners copied from the internet run with your
  privileges. Read a script before executing it (`less script.sh`), be wary of `curl … | bash`, and
  syntax-check with `bash -n` and trace with `bash -x` when unsure.
- **Least privilege for automation.** A scheduled job rarely needs root. Run it as a dedicated
  low-privilege user; a script running as root is a bigger prize if it is ever subverted.
- **Integrity of your toolbox.** Keep your scripts in version control (git) so unexpected changes are
  visible, and set sane permissions so others can't edit a script you run as root.
- **Logging.** Prefer systemd timers for anything important: their runs and output land in the
  journal (`journalctl -u collect.service`), giving you an audit trail cron does not.

## Key takeaways

- A shell script is just the commands you already know, written down so you stop retyping them. The
  core is three ideas: conditionals, loops, and arguments.
- Start every real script with `#!/usr/bin/env bash` and `set -euo pipefail`; quote your variables.
- Exit codes (0 = success) drive everything: `if`, `&&`, `||`, and how other programs judge your
  script. Set yours deliberately with `exit`.
- Text-processing is pipelines of small tools. Memorise one pattern — `… | sort | uniq -c | sort
  -rn` — and you can answer most "top N" questions on the spot. Reach for `awk` when the data has
  columns.
- `update-alternatives` switches the default behind a generic command; `chroot` runs in another
  root (convenience, not a sandbox); `live-build` assembles custom Kali ISOs from an editable config
  tree.
- Put finished scripts on a schedule with cron (quick) or a systemd timer (logged, robust) — and
  remember the attacker uses those same schedulers for persistence, so audit them.

## Further reading

- GNU Bash Reference Manual — <https://www.gnu.org/software/bash/manual/>
- `man bash`, `man test`, `man awk`, `man sed`, `man crontab`, `man 5 crontab`
- The GNU Coreutils manual (`cut`, `sort`, `uniq`, `tr`, `wc`) — <https://www.gnu.org/software/coreutils/manual/>
- Debian `update-alternatives(1)` — <https://manpages.debian.org/update-alternatives>
- Kali live-build-config repository and docs — <https://www.kali.org/docs/development/live-build-a-custom-kali-iso/>
- systemd timer units — `man systemd.timer`, `man systemd.time`
- Google Shell Style Guide (conventions worth adopting) — <https://google.github.io/styleguide/shellguide.html>
- MITRE ATT&CK: Scheduled Task/Job: Cron (T1053.003) — <https://attack.mitre.org/techniques/T1053/003/>
