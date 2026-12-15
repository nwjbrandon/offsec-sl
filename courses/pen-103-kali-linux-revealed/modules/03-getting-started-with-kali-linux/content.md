# Getting Started with Kali Linux

Course: PEN-103 (Kali Linux Revealed) · Module 03 · Level 100 (KLCP)

> Official description: *Basic navigation, command-line interface (CLI) usage, and essential Linux commands.*

Module 01 told you what Linux is and Module 02 introduced the Kali distribution. You can already
start a Kali system and answer "what box is this and who am I?" using `uname`, `/etc/os-release`,
`whoami` and `id`. This module turns that orientation into **fluency**: how the command line actually
works, how files are organised, and the dozen or so commands you will type thousands of times. Every
term is defined the first time it appears, and every command is shown with the output you should
expect.

By the end you should be comfortable moving around a Linux system, reading and searching files,
copying and deleting them safely, chaining commands together, and reading and setting file
permissions — the bedrock skills every later PEN-103 module assumes.

## Learning objectives

By the end of this module you should be able to:

1. Explain the relationship between **terminal**, **shell** and **command**, and read a shell
   **prompt** to tell who you are, where you are, and whether you are root.
2. Navigate the Linux **filesystem hierarchy** using **absolute** and **relative paths**, and name
   what lives in `/`, `/etc`, `/home`, `/root`, `/var`, `/tmp`, `/bin` and `/usr`.
3. Use the core navigation and inspection commands — `pwd`, `cd`, `ls`, `cat`, `less`, `head`,
   `tail` — and get help on any command with `man` and `--help`.
4. Search **inside** files with `grep` and search **for** files with `find`, using the common flags.
5. Combine commands with **pipes** (`|`) and **redirection** (`>`, `>>`, `<`) to build small
   one-line pipelines that produce a specific file or value.
6. Read a `ls -l` permission string, convert between **symbolic** and **octal** permissions, and
   change ownership and mode with `chmod` and `chown`.

## Background

### Terminal, shell, and command

Three words get used loosely; keep them straight:

- A **terminal** (or *terminal emulator*) is the window that shows text and accepts your keystrokes.
  In Kali's desktop it is the app called *Terminal* / *QTerminal*; in the lab it is your
  `docker exec` session. The terminal itself does no work — it is just the screen and keyboard.
- A **shell** is the program running *inside* the terminal that reads what you type, interprets it,
  runs programs, and prints their output. Kali's default shell is **Zsh** (`/usr/bin/zsh`); the
  other shell you will meet constantly is **Bash** (`/bin/bash`). For everything in this module they
  behave identically.
- A **command** is one instruction you give the shell: a program name, optionally followed by
  **options** (also called *flags*, e.g. `-l`) and **arguments** (e.g. a filename). The shell finds
  the program, runs it, waits for it to finish, and returns you to the prompt.

```
   You type:        ls -l /etc
                    │   │   └── argument  (what to act on)
                    │   └────── option / flag  (how to behave)
                    └────────── command  (which program to run)
```

### Reading the prompt

The **prompt** is the text the shell prints when it is ready for a command. A typical Kali prompt:

```
┌──(root㉿kali)-[~]
└─#
```

or, written on one line as this module will for brevity:

```
root@kali:~#
```

Read it left to right: **`root`** is your username, **`kali`** is the hostname, **`~`** is your
current directory (`~` is shorthand for your home directory), and the final character tells you your
privilege level: **`#` means you are root**, **`$` means you are an ordinary user**. Learning to
glance at the prompt instead of running `whoami`/`pwd` every time is the first habit to build.

> Throughout this file, lines that begin with `$` or `#` are things *you type* (the prompt is shown
> only to indicate privilege); lines without are the program's output.

### The filesystem hierarchy

Unlike Windows, which has separate drive letters (`C:`, `D:`), Linux arranges **everything in one
tree** that starts at the **root directory**, written `/` (a single forward slash). Disks, USB
sticks and network shares are *mounted* into this one tree rather than appearing as separate drives.

The layout is standardised by the **Filesystem Hierarchy Standard (FHS)**, so the same directories
mean the same things on Kali, Debian, Ubuntu and most other distributions. The ones you must know:

```
/                       the root of everything (not to be confused with /root)
├── bin  -> usr/bin     essential user commands (ls, cp, cat ...)
├── sbin -> usr/sbin    system/admin commands
├── etc/                system-wide configuration files (text; e.g. os-release, passwd)
├── home/               ordinary users' home directories (/home/alice, /home/bob)
├── root/               the root user's home directory (NOT the same as /)
├── tmp/                temporary files; world-writable; wiped on reboot
├── var/                variable data that grows: logs (/var/log), spools, caches
├── usr/                the bulk of installed software: usr/bin, usr/sbin, usr/share
├── opt/                optional/third-party software
├── dev/                device files (disks, terminals) — hardware as files
├── proc/               a virtual view of running processes and the kernel
└── mnt, media/         mount points for external/removable filesystems
```

Two traps for beginners:

1. **`/` is not `/root`.** `/` is the top of the whole tree; `/root` is just one directory in it —
   the home directory of the root user.
2. **`/etc` is configuration, `/var/log` is logs.** When you need to change how something behaves,
   look in `/etc`; when you need to see what happened, look in `/var/log`.

### Absolute vs. relative paths, and the special names

A **path** is how you name a file or directory. There are two kinds:

- An **absolute path** starts at the root and begins with `/`: `/etc/os-release`,
  `/home/kali/notes.txt`. It means the same thing no matter where you currently are.
- A **relative path** starts from your **current working directory** (the directory you are "in")
  and does *not* begin with `/`: `notes.txt`, `configs/app.conf`.

Four special names appear in paths:

| Name | Means |
|------|-------|
| `.`  | the current directory |
| `..` | the parent directory (one level up) |
| `~`  | your home directory (`/root` for root, `/home/<name>` otherwise) |
| `-`  | (with `cd`) the previous directory you were in |

So from `/home/kali`, the file `/etc/os-release` can be reached as `../../etc/os-release`
(up to `/home`, up to `/`, down into `etc`) — but the absolute path is clearer and this module
prefers it.

### The permission model

Every file and directory has an **owner** (a user), a **group**, and a set of **permissions** that
say what the owner, the group, and everyone else may do with it. This is the foundation of Linux
security and is covered in depth in the walkthroughs below. The one-sentence version: permissions
are three sets of **read (r)**, **write (w)** and **execute (x)** bits — one set for the **owner**,
one for the **group**, one for **others** — and `ls -l` prints them.

## Technique walkthroughs

Each walkthrough names the command, says what it is for and why it works, and shows expected output.
Run them inside your Kali lab container. Your exact output (hostnames, dates) will differ.

### 1. Knowing and changing where you are: `pwd`, `cd`, `ls`

`pwd` ("print working directory") answers "where am I?" by printing the absolute path of your
current directory. `cd` ("change directory") moves you. `ls` ("list") shows what is in a directory.

```
# where am I?
root@kali:~# pwd
/root

# move into a directory (relative), then confirm
root@kali:~# cd /var
root@kali:/var# pwd
/var

# shortcuts
root@kali:/var# cd          # no argument -> home directory
root@kali:~# cd -           # dash -> the directory you were just in
/var
root@kali:/var# cd ..       # one level up
root@kali:/#
```

`ls` has a handful of flags you will use constantly:

```
root@kali:~# ls              # names only, in columns
Desktop  notes  logs

root@kali:~# ls -l           # "long" format: one per line with details
drwxr-xr-x 2 root root 4096 Dec 16 09:00 notes

root@kali:~# ls -a           # include hidden entries (names starting with ".")
.  ..  .bashrc  .zshrc  notes

root@kali:~# ls -lh          # long + human-readable sizes (K/M/G instead of bytes)
root@kali:~# ls -la /etc     # combine flags; list another directory
```

**Why this works:** the shell always maintains one "current working directory" for your session.
`cd` changes it; `pwd` reports it; `ls` defaults to listing it. A **hidden file** is simply one
whose name starts with a dot (`.`) — `ls` skips those unless you pass `-a`. The `-l` long listing is
where you will later read permissions.

### 2. Getting help: `man`, `--help`, `apropos`

You are not expected to memorise flags. Every proper command ships documentation.

```
root@kali:~# man ls          # full manual; press Space to page, "/" to search, "q" to quit
root@kali:~# ls --help       # a shorter usage summary printed straight to the terminal
root@kali:~# apropos copy    # search manual page descriptions by keyword
cp (1)    - copy files and directories
```

**Why this works:** `man` ("manual") opens the reference page for a command in a pager (a program
that shows text one screen at a time). Manual pages are grouped into numbered **sections** — section
1 is user commands, section 5 is file formats (e.g. `man 5 passwd` documents the *file*, `man 1
passwd` the *command*). `--help` is a convention most GNU tools follow for a quick summary. When you
do not even know the command's name, `apropos <keyword>` (equivalently `man -k`) searches the short
descriptions. Knowing how to *find* an answer is more valuable at this level than memorising one.

### 3. Viewing file contents: `cat`, `less`, `head`, `tail`

```
root@kali:~# cat /etc/hostname          # dump a whole (small) file to the screen
kali

root@kali:~# less /var/log/syslog       # page through a large file (q to quit)
root@kali:~# head -n 5 /etc/services     # first 5 lines
root@kali:~# tail -n 5 /etc/services     # last 5 lines
root@kali:~# tail -f /var/log/syslog     # follow: keep printing new lines as they arrive
```

**Why this works:** `cat` ("concatenate") writes the file's bytes straight to your terminal — fine
for short files, overwhelming for huge ones. For large files use `less`, which shows one screen at a
time and lets you scroll and search. `head`/`tail` show just the top or bottom N lines (default 10);
`tail -f` is invaluable for watching a log file update live. Reaching for `cat` on a 50,000-line log
is the classic beginner mistake — use `less`, `head` or `grep` instead.

### 4. Searching *inside* files: `grep`

`grep` prints the lines of its input that match a **pattern**. It is the single most-used text tool
on the command line.

```
# find lines containing "root" in a file
root@kali:~# grep root /etc/passwd
root:x:0:0:root:/root:/usr/bin/zsh

# case-insensitive, and show the line number
root@kali:~# grep -in error /var/log/syslog
42:Dec 16 09:01:10 kali kernel: EDAC error reported

# recurse through a directory tree, printing filename:line
root@kali:~# grep -rn "TOKEN" /root/pen103
/root/pen103/logs/auth.log:7:session TOKEN=KLCP-EXAMPLE issued

# invert: lines that do NOT match; and count matches
root@kali:~# grep -v "^#" /etc/ssh/sshd_config    # drop comment lines
root@kali:~# grep -c error /var/log/syslog        # just the count
```

**Why this works:** `grep` reads its input line by line and tests each line against the pattern,
printing the ones that match. The flags you will reuse: `-i` (ignore case), `-n` (show line
numbers), `-r` (recurse into directories), `-v` (invert — show non-matches), `-c` (count), and
`-o` (print only the matched part). Patterns can be plain text or **regular expressions** (a
mini-language for describing text, e.g. `^#` means "a line that starts with `#`"); plain text is
enough for this module.

### 5. Searching *for* files: `find`

Where `grep` looks inside files, `find` locates the files themselves by name, type, size, time or
permissions, searching a directory tree top to bottom.

```
# by name, anywhere under /etc
root@kali:~# find /etc -name "*.conf"

# case-insensitive name, only regular files
root@kali:~# find /root/pen103 -type f -iname "readme*"

# by size: files larger than 1 megabyte
root@kali:~# find /var/log -type f -size +1M

# by permission: files that are world-writable (a security check)
root@kali:~# find /root/pen103 -type f -perm -o+w

# run a command on each match
root@kali:~# find /root/pen103 -name "*.tmp" -delete        # delete matches
root@kali:~# find /root/pen103 -name "*.log" -exec wc -l {} \;   # count lines of each
```

**Why this works:** `find <where> <tests>` walks the directory given as the first argument and keeps
every entry that passes all the tests. `-name`/`-iname` match the filename (use quotes so the shell
doesn't expand `*` itself), `-type f` restricts to regular files (`d` for directories), `-size +1M`
means larger than one mebibyte, `-perm -o+w` matches anything others can write. `-exec ... {} \;`
runs a command once per match, with `{}` standing for the filename — the `\;` ends the command.
`find` is also how you *audit* a system: "what is world-writable?" is a `find -perm` away.

### 6. Chaining commands: pipes and redirection

This is where the command line becomes powerful. By default a program reads from **standard input
(stdin)** and writes to **standard output (stdout)**, with errors going to **standard error
(stderr)**. You can rewire those streams.

- A **pipe** `|` connects one command's stdout to the next command's stdin, so you build a pipeline.
- **Redirection** sends a stream to (or from) a file instead of the terminal:
  - `> file`  — write stdout to `file`, **overwriting** it
  - `>> file` — **append** stdout to `file`
  - `< file`  — read stdin from `file`
  - `2> file` — redirect stderr
  - `2>&1`    — merge stderr into stdout

```
# pipeline: list, keep only .log names, count them
root@kali:~# ls /var/log | grep "\.log$" | wc -l
7

# take the usernames column of /etc/passwd, sort, save to a file
root@kali:~# cut -d: -f1 /etc/passwd | sort > /root/users.txt

# append a timestamped line to a report
root@kali:~# echo "checked $(date)" >> /root/report.txt

# count unique source IPs in a log (classic triage pipeline)
root@kali:~# grep "Failed password" /var/log/auth.log | awk '{print $NF}' | sort | uniq -c | sort -rn
```

**Why this works:** every program speaks the same three streams, so they compose like building
blocks — the Unix philosophy of "small tools that do one thing, joined together". `wc -l` counts
lines, `sort` orders them, `uniq -c` collapses adjacent duplicates and counts them, `cut` and `awk`
slice columns. The distinction that bites beginners: **`>` overwrites** (and silently empties an
existing file), while **`>>` appends**. Command substitution `$( ... )` runs a command and drops its
output in place, as with `$(date)` above.

### 7. Creating, copying, moving and deleting: `mkdir`, `touch`, `cp`, `mv`, `rm`

```
root@kali:~# mkdir -p project/src          # make directories, -p creates parents as needed
root@kali:~# touch project/src/main.c      # create an empty file (or update its timestamp)
root@kali:~# cp notes.txt project/         # copy a file into a directory
root@kali:~# cp -r configs/ backup/        # -r copies a directory and everything inside
root@kali:~# mv draft.txt final.txt        # rename (move within the same dir)
root@kali:~# mv final.txt project/          # move into another directory
root@kali:~# rm temp.txt                    # delete a file
root@kali:~# rm -r oldproject/              # delete a directory and its contents
root@kali:~# rm -i important.txt            # -i: ask before each deletion (safer)
```

**Why this works:** `cp src dst` copies, `mv src dst` moves or renames (there is no separate rename
command — renaming *is* moving within one directory), and `rm` removes. Directories need `-r`
("recursive") for `cp` and `rm` because the tools refuse to touch a whole tree by accident.

> **`rm` has no undo and no recycle bin.** `rm -rf /some/path` deletes everything under that path
> permanently and without asking. Double-check the path before pressing Enter; use `rm -i` while you
> are learning. The mistake people never forget is a stray space or `*` in an `rm -rf` line.

### 8. Users and permissions: reading `ls -l`, `chmod`, `chown`

Run `ls -l` and read the first column — the **mode string**:

```
root@kali:~# ls -l script.sh
-rwxr-xr-- 1 kali devs 128 Dec 16 09:00 script.sh
│└┬┘└┬┘└┬┘   │    │
│ │  │  │    │    └── group that owns the file
│ │  │  │    └─────── user that owns the file
│ │  │  └──────────── permissions for OTHERS  (r--  = read only)
│ │  └─────────────── permissions for the GROUP (r-x = read + execute)
│ └────────────────── permissions for the OWNER (rwx = read + write + execute)
└──────────────────── file type: - regular file, d directory, l symlink
```

Each of the three groups is three bits in the fixed order **read, write, execute** (`rwx`); a `-`
means that permission is absent. Meanings differ slightly for directories:

| Bit | On a file | On a directory |
|-----|-----------|----------------|
| `r` (read, 4)    | read the contents | list the names inside |
| `w` (write, 2)   | modify the contents | create/delete/rename entries inside |
| `x` (execute, 1) | run it as a program | enter it (`cd` into it) / traverse it |

**Octal** notation sums the numbers in each group: `rwx` = 4+2+1 = **7**, `r-x` = 4+0+1 = **5**,
`rw-` = 4+2+0 = **6**, `r--` = **4**, `---` = **0**. So `-rwxr-xr--` is **754**, and the very common
`-rw-------` (owner-only, no one else) is **600**.

```
# change mode with octal (set owner rwx, group r-x, others ---)
root@kali:~# chmod 750 script.sh
root@kali:~# ls -l script.sh
-rwxr-x--- 1 kali devs 128 Dec 16 09:00 script.sh

# change mode symbolically: u=user/owner, g=group, o=others, a=all; + add, - remove
root@kali:~# chmod u+x script.sh         # add execute for the owner
root@kali:~# chmod go-rwx secret.key     # remove all access from group & others
root@kali:~# chmod 600 secret.key        # the canonical "private key / secret" mode

# change ownership (needs root)
root@kali:~# chown kali script.sh         # set owner to kali
root@kali:~# chown kali:devs script.sh    # set owner kali AND group devs
```

**Why this works:** the kernel checks these bits on every access. It decides which set applies by
asking, in order: *are you the owner?* then *are you in the group?* then *you are "other"*. The
first matching set is used — so if you are the owner, only the owner bits apply to you, even if
"others" has more. `chmod` ("change mode") edits the bits; `chown` ("change owner") edits ownership.
The practical rules: a script needs `x` to run; a secret (SSH key, password file) should be `600` so
only its owner can read it, and tools like `ssh` will **refuse** an over-permissive key. This is why
`find -perm -o+w` matters in an assessment: world-writable files are a foothold for an attacker.

## Tools reference

| Command | What it does | Key flags | One-line example |
|---------|--------------|-----------|------------------|
| `pwd`   | print current directory | — | `pwd` |
| `cd`    | change directory | `cd`, `cd ..`, `cd -` | `cd /etc` |
| `ls`    | list directory | `-l -a -h -R -t -S` | `ls -lah /var/log` |
| `man`   | read a manual page | `-k` (apropos), section nums | `man 5 passwd` |
| `cat`   | print a whole file | `-n` number lines | `cat /etc/hostname` |
| `less`  | page through a file | `/` search, `q` quit | `less /var/log/syslog` |
| `head`/`tail` | first/last N lines | `-n N`, `tail -f` | `tail -f /var/log/syslog` |
| `grep`  | search inside files | `-i -n -r -v -c -o` | `grep -rn TODO .` |
| `find`  | search for files | `-name -type -size -perm -exec` | `find / -name "*.conf"` |
| `cp`    | copy | `-r -i -v` | `cp -r a/ b/` |
| `mv`    | move / rename | `-i -v` | `mv old new` |
| `rm`    | delete | `-r -i -f` | `rm -ri dir/` |
| `mkdir` | make directory | `-p` | `mkdir -p a/b/c` |
| `touch` | create/timestamp file | — | `touch file` |
| `chmod` | change permissions | octal or `u/g/o +/-` | `chmod 600 key` |
| `chown` | change owner/group | `-R`, `user:group` | `chown kali:kali f` |
| `wc`    | count lines/words/bytes | `-l -w -c` | `wc -l file` |
| `sort`/`uniq` | order / dedupe lines | `uniq -c`, `sort -rn` | `sort f \| uniq -c` |

## Common pitfalls

- **`>` destroys data.** `cmd > file` empties `file` first, every time. Use `>>` to append.
- **Confusing "inside" vs. "for".** `grep` searches *inside* files for text; `find` searches *for*
  files by their properties. Picking the wrong one is the most common early mistake.
- **Quoting globs.** In `find . -name *.conf`, the shell expands `*.conf` before `find` sees it.
  Quote it: `find . -name "*.conf"`.
- **`cd` into a file.** `cd` only works on directories; "Not a directory" means you aimed at a file.
- **Forgetting `-r`.** `cp dir/ dest` and `rm dir/` fail (or warn) on directories without `-r`.
- **Case and spaces matter.** `Notes.txt` and `notes.txt` are different files; a space in a filename
  must be quoted or escaped (`"my file.txt"` or `my\ file.txt`).
- **Running as root unnecessarily.** The Kali Docker image logs you in as root (`uid=0`), which
  bypasses permission checks — convenient, but it means a typo in `rm -rf` has no safety net, and
  permission *experiments* behave differently than for a normal user.
- **`rm` is permanent.** There is no trash can. Confirm the path; prefer `rm -i` while learning.

## Detection and mitigation

This module is about safe, correct use of the shell rather than attacking anything, but the
permission skills are directly a security control:

- **Least privilege.** Give files the *fewest* permissions that still work. Secrets (keys, password
  files) should be `600` (owner read/write only) or `640` at most; `ssh` refuses keys that are
  group- or world-readable. Scripts get `750`/`700`, not `777`.
- **Audit for weak permissions.** `find <path> -type f -perm -o+w` lists world-writable files, a
  classic privilege-escalation foothold; `find / -perm -4000 -type f 2>/dev/null` lists **setuid**
  binaries (programs that run as their owner regardless of who starts them) — a standard early check
  on any box you are assessing or hardening.
- **Prefer a normal user + `sudo`.** On a real install, work as an ordinary user and elevate with
  `sudo` only for the specific commands that need it, so routine mistakes cannot touch the whole
  system. Running everything as root removes that safety layer.
- **Know what logs where.** Authentication events land in `/var/log/auth.log`, general system
  messages in `/var/log/syslog`. Being able to `grep` these is the first step of both triage and
  incident response.

## Key takeaways

- The **terminal** shows text; the **shell** (Zsh/Bash) runs your commands; a **command** is a
  program plus options and arguments. Read the prompt to know who/where you are (`#` = root).
- Linux is **one tree from `/`**; the FHS fixes what each directory means. Configuration lives in
  `/etc`, logs in `/var/log`, your files in `/root` or `/home/<you>`.
- Navigate with `pwd`/`cd`/`ls`; view with `cat`/`less`/`head`/`tail`; always reachable help with
  `man` and `--help`.
- **`grep` searches inside files; `find` searches for files.** Learn the handful of flags for each.
- **Pipes `|`** join commands; **`>`/`>>`** redirect output to files (`>` overwrites, `>>` appends).
- Permissions are **owner/group/other × read/write/execute**, read with `ls -l`, set with `chmod`
  (octal `600`/`750` or symbolic `u+x`), ownership with `chown`. Least privilege is a real control.
- `rm` is permanent and `>` is destructive — think before Enter.

## Further reading

Public references only:

- Filesystem Hierarchy Standard 3.0 — https://refspecs.linuxfoundation.org/fhs.shtml
- Debian Reference, "The Unix-like filesystem" and "Basic Unix commands" — https://www.debian.org/doc/manuals/debian-reference/
- The Linux `man-pages` project — https://www.kernel.org/doc/man-pages/
- GNU Coreutils manual (`ls`, `cp`, `rm`, `cat`, `chmod`, `chown`, …) — https://www.gnu.org/software/coreutils/manual/
- GNU Grep and GNU Findutils manuals — https://www.gnu.org/software/grep/manual/ and https://www.gnu.org/software/findutils/manual/
- POSIX utilities and shell (The Open Group Base Specifications) — https://pubs.opengroup.org/onlinepubs/9699919799/
- Kali Linux documentation — https://www.kali.org/docs/
