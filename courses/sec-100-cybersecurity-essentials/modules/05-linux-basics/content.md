# Linux Basics

Course: SEC-100 (Cybersecurity Essentials) · Module 05 · Level 100 (OSCC-SEC)

**Official description:** *Master the fundamentals of the Linux operating system, a critical skill for
cybersecurity professionals due to its prevalence in server environments.*

Linux runs most of the infrastructure a security practitioner will ever touch: web servers, databases,
containers, cloud instances, network appliances, and the attacker's own toolkit. Kali Linux — the
distribution OffSec builds for offensive work — is Debian underneath, and so are the targets you will
spend most of your career assessing or defending. This module is about becoming *comfortable at a
Linux shell*: moving around the filesystem, reading and changing files, understanding who is allowed
to do what, watching processes, installing tools, and stitching small commands together to answer a
question quickly. No scripting yet (that is module 08) and nothing Windows-specific (module 06) — just
the command-line literacy everything else in the course assumes.

Everything here is introductory but genuinely hands-on. Read a section, then try the command in the
lab container. The goal is muscle memory, not memorising flags.

---

## Learning objectives

By the end of this module you will be able to:

1. **Navigate the Linux filesystem** from a shell using `pwd`, `cd`, `ls`, and the Filesystem
   Hierarchy Standard (FHS), and locate files anywhere on disk with `find`.
2. **Read, create, move, copy, and delete** files and directories, and make small edits with `nano`
   and the survival subset of `vi`.
3. **Explain the Linux permission model** — users, groups, the `rwx` bits, and the special
   SUID/SGID/sticky bits — and change ownership and permissions with `chown` and `chmod`.
4. **Observe and control processes** with `ps`, `top`, `jobs`, and `kill`, and read process details
   from `/proc`.
5. **Combine commands** with redirection and pipes, and extract specific values from text and logs
   using `grep`, `cut`, `sort`, `uniq`, `wc`, and a first look at `sed` and `awk`.
6. **Install software** with `apt`, inspect `PATH` and environment variables, and run basic network
   checks with `ip`, `ss`, `ping`, and `curl`.
7. **Apply basic Linux security hygiene** — least privilege, sane permissions, and knowing what a
   SUID binary is and why it matters.

---

## Background

### Why Linux literacy matters for security work

A penetration tester lands a shell on a compromised host and needs to figure out, in seconds, who they
are (`id`), what else is running (`ps`), and where the interesting files live (`find`). A SOC analyst
greps through gigabytes of logs to pull out the one source IP that matters. A cloud engineer hardens a
Debian image before it ships. None of that is possible without fluency at the shell. Linux skills are
the quiet prerequisite behind information gathering, privilege escalation, log analysis, and system
hardening — every later module in SEC-100 leans on them.

### The shell

When you open a terminal you are talking to a **shell** — a program that reads the commands you type,
runs them, and prints the results. The default shell on Kali and most Debian systems is **Bash** (the
*Bourne Again SHell*). The text it prints before each command is the **prompt**, and it is packed with
information:

```
analyst@sandbox:/opt/acme$
└──┬──┘ └──┬──┘ └───┬───┘└┬┘
 user    host   working   prompt char: $ = normal user, # = root
                directory
```

A command line is a command name followed by **options** (flags like `-l`, `--all`) and **arguments**
(the things the command acts on, such as filenames):

```
ls   -l   /var/log
└┬┘  └┬┘   └───┬──┘
cmd  option  argument
```

### The filesystem hierarchy (FHS)

Linux has no drive letters. Everything hangs off a single root directory, `/`, in a layout defined by
the **Filesystem Hierarchy Standard**. Knowing where things live tells you where to look during an
assessment:

```
/
├── bin   -> usr/bin   core user commands (ls, cp, cat)
├── sbin  -> usr/sbin  system/admin commands (ip, useradd)
├── boot              kernel and bootloader
├── dev               device files (disks, terminals)
├── etc               system-wide configuration (passwd, shadow, ssh)
├── home              regular users' home directories (/home/analyst)
├── lib   -> usr/lib  shared libraries
├── media, mnt        mount points for removable / temporary media
├── opt               optional / third-party software (/opt/acme)
├── proc              virtual: live kernel & process info (/proc/<pid>)
├── root              the root user's home directory
├── run, var/run      runtime state (PID files, sockets)
├── srv               data served by the system (web/ftp roots)
├── tmp               world-writable scratch space (cleared on reboot)
├── usr               installed programs, libraries, docs
└── var               variable data: logs (/var/log), mail, spools
```

Security-relevant stops on this map:

- `/etc/passwd` — one line per account (world-readable; *not* where passwords live).
- `/etc/shadow` — the hashed passwords (root-readable only; a classic post-exploitation target).
- `/var/log/` — auth logs, web logs, syslog; the SOC analyst's hunting ground.
- `/tmp` and `/dev/shm` — world-writable, so attackers love dropping payloads here.
- `/proc/<pid>/` — everything about a running process, including its command line and environment.

### Users, groups, and permissions

Linux is multi-user by design. Every user has a numeric **UID** and belongs to one or more **groups**
(each with a **GID**). UID `0` is **root**, the superuser, who bypasses permission checks entirely —
which is exactly why gaining root is the goal of most privilege-escalation work.

Every file has an **owner**, a **group**, and three sets of permission bits — for the owner, the
group, and everyone else ("other"):

```
-rwxr-x r--   1 webadmin  staff   2048  Dec 16 09:00  deploy.sh
│└─┬─┘└┬┘└┬┘      └───┬──┘  └─┬─┘
│owner grp oth      owner    group
type

r = read (4)   w = write (2)   x = execute (1, or "enter" for a directory)
```

The first character is the file **type** (`-` file, `d` directory, `l` symlink). The next nine are
three `rwx` triples. They are often written as an octal number by adding the values: `rwx` = 7,
`r-x` = 5, `r--` = 4, so `-rwxr-x r--` is `754`. On a **directory**, `x` means "may enter / traverse",
and `r` means "may list the names inside" — you can need one without the other.

Three **special bits** sit on top of the normal nine and matter a lot for security:

- **SUID** (`chmod u+s`, shows as `s` in the owner's `x` slot): an executable runs with the *owner's*
  identity, not the caller's. A SUID-root binary that can read files or run commands is a privilege-
  escalation primitive — this is why `find / -perm -4000` is one of the first commands an attacker
  runs.
- **SGID** (`chmod g+s`): on a file, run as the group; on a directory, new files inherit the
  directory's group.
- **Sticky bit** (`chmod +t`, shows as `t` on "other"): on a directory like `/tmp`, only a file's
  owner may delete it, even though everyone can write there.

### Processes

A running program is a **process** with a numeric **PID**. Each process has a parent (its **PPID**),
an owning user, a command line, and an environment. The kernel exposes all of this under `/proc/<pid>/`
as readable files — `cmdline`, `environ`, `status` — which is often where secrets accidentally leak
(an API token passed as a command-line argument is visible to anyone who can read that process's
`/proc` entry).

### Streams, redirection, and pipes

Every process has three standard streams: **stdin** (0, input), **stdout** (1, normal output), and
**stderr** (2, errors). The shell lets you rewire them:

```
command > file      send stdout to file (overwrite)
command >> file     append stdout to file
command 2> file     send stderr to file
command < file      feed file in as stdin
cmd1 | cmd2         pipe: stdout of cmd1 becomes stdin of cmd2
```

Pipes are the heart of the Unix philosophy: small tools that each do one thing, chained into a one-line
answer. `cat access.log | grep "401" | cut -d' ' -f1 | sort | uniq -c | sort -rn` reads a log, keeps
the failed requests, pulls the source IP, and ranks who failed most — a complete mini-investigation in
one line.

---

## Technique walkthroughs

Each walkthrough shows the *what*, the *why*, and the commands with expected output. Try them in the
lab container as you read.

### 1. Orienting yourself and navigating

**What:** figure out where you are and move around.

```console
$ whoami
analyst
$ id
uid=1001(analyst) gid=1001(analyst) groups=1001(analyst),1003(staff)
$ pwd
/home/analyst
$ ls -la
drwxr-xr-x 1 analyst analyst 4096 Dec 16 09:00 .
drwxr-xr-x 1 root    root    4096 Dec 16 09:00 ..
-rw-r--r-- 1 analyst analyst  220 Dec 16 09:00 .bash_logout
-rw-r--r-- 1 analyst analyst  180 Dec 16 09:00 notes.txt
$ cd /var/log && pwd
/var/log
$ cd -        # jump back to the previous directory
/home/analyst
```

**Why it works:** `ls -la` is the workhorse — `-l` gives the long form (permissions, owner, size,
date), `-a` shows hidden "dotfiles" (names starting with `.`). Attackers hide data in dotfiles and
dot-directories precisely because a bare `ls` skips them. `~` is shorthand for your home directory;
`.` is "here" and `..` is "the parent".

### 2. Finding files anywhere on disk

**What:** locate files by name, type, owner, permission, or recency.

```console
$ find / -name "flag*.txt" 2>/dev/null         # by name, hide permission errors
/opt/acme/reports/flag_reports.txt
$ find /home -type f -name "*.conf"             # only regular files
$ find / -perm -4000 -type f 2>/dev/null        # SUID binaries (priv-esc hunt)
/usr/bin/passwd
/usr/local/bin/pcat
$ find /var -mmin -10                           # changed in the last 10 minutes
```

**Why it works:** `find` walks the tree and tests each entry against your criteria. `2>/dev/null`
throws away the flood of "Permission denied" errors (sent on stderr/2) so the matches stand out. The
`-perm -4000` test — the `-` means "these bits at least" — is the single most important `find`
invocation in offensive Linux.

### 3. Viewing and editing files

**What:** read files without opening a full editor, then make small edits.

```console
$ cat /etc/hostname              # dump a whole (small) file
$ less /var/log/syslog           # page through a big file: /search, q to quit
$ head -n 5 access.log           # first 5 lines
$ tail -n 20 access.log          # last 20 lines
$ tail -f access.log             # follow a growing log live (Ctrl-C to stop)
```

Editing with **nano** (beginner-friendly): `nano notes.txt`, type, then `Ctrl-O` `Enter` to save and
`Ctrl-X` to quit. The shortcuts are listed along the bottom (`^` means Ctrl).

Survival **vi/vim** (you *will* meet a box that only has `vi`): `vi notes.txt` opens in *normal* mode.
Press `i` to insert text, `Esc` to leave insert mode, then `:wq` `Enter` to write and quit, or `:q!`
to quit without saving. That is enough to not get stuck.

### 4. Creating, copying, moving, and deleting

```console
$ mkdir -p project/logs          # -p makes parent dirs as needed
$ touch project/logs/run.log     # create an empty file / bump its timestamp
$ cp notes.txt project/notes.bak # copy (use -r for directories)
$ mv notes.bak project/old.txt   # move or rename
$ rm project/old.txt             # delete a file
$ rm -r project                  # delete a directory and its contents
```

**Why it matters:** `rm` has no undo and no recycle bin. `rm -rf /` is the canonical catastrophe. Get
in the habit of checking `pwd` and what you typed before you hit Enter, especially with wildcards —
`rm -rf * .bak` (note the stray space) does not mean what the author hoped.

### 5. Ownership and permissions

**What:** fix a file nobody can read, or lock one down.

```console
$ ls -l deploy.sh
---------- 1 analyst analyst 48 Dec 16 09:00 deploy.sh   # mode 000: no one can read/run it
$ chmod u+rx deploy.sh          # add read+execute for the owner (symbolic)
$ chmod 750 deploy.sh           # or set it absolutely: rwx r-x ---
$ ls -l deploy.sh
-rwxr-x--- 1 analyst analyst 48 Dec 16 09:00 deploy.sh
$ sudo chown root:staff report.txt   # change owner to root, group to staff
```

**Why it works:** `chmod` accepts either *symbolic* changes (`u+rx`, `g-w`, `o=r`) or an absolute
*octal* mode (`750`). You can only change permissions on files you own, or as root (hence `sudo` for
`chown`). This is also the fix side of a common finding: config files or private keys left
world-readable (`chmod 600` is the right answer for a secret).

### 6. Watching and controlling processes

```console
$ ps aux                         # every process: user, PID, %CPU, command
$ ps aux | grep health           # filter to the ones you care about
$ top                            # live, sorted view (press q to quit)
$ sleep 300 &                    # run in the background; shell prints [1] 1234
$ jobs                           # list this shell's background jobs
$ kill 1234                      # ask PID 1234 to terminate (SIGTERM)
$ kill -9 1234                   # force kill (SIGKILL) if it ignores you
```

**Why it matters:** inspecting processes tells you what a host *does* and often leaks secrets:

```console
$ ps aux | grep backup
svc-backup 812 ... /usr/local/bin/healthcheck --token s3cr3t-aBc123
$ cat /proc/812/environ | tr '\0' '\n'    # the process's environment, one per line
```

Secrets passed as arguments or environment variables are visible to other users through `ps` and
`/proc` — a real and common exposure.

### 7. Redirection, pipes, and text tools

**What:** turn a pile of log lines into a specific answer.

```console
$ wc -l access.log                              # how many lines?
$ grep "401" access.log                         # lines containing "401"
$ grep -c "POST" access.log                     # count matches instead of printing
$ grep -r "password" /etc 2>/dev/null           # recursive search
$ cut -d' ' -f1 access.log                      # field 1, space-delimited (the IP)
$ cut -d' ' -f1 access.log | sort | uniq -c | sort -rn | head   # top talkers
$ grep "token=" access.log | sed 's/.*token=//' # strip everything up to token=
$ awk '{print $1, $9}' access.log               # columns 1 and 9 (IP and status)
$ awk '$9 == 500 {print $7}' access.log         # URLs that returned HTTP 500
```

**Why it works:** each tool does one job — `grep` filters lines, `cut`/`awk` pick columns, `sort`
orders, `uniq -c` counts runs of identical lines (so it must come *after* `sort`), `sed` edits the
stream. Piped together they compose into exactly the query you need. `awk` is a tiny language of its
own: `awk 'CONDITION {ACTION}'` runs the action on lines matching the condition, and `$1`, `$9` are
whitespace-separated fields. This is the core skill module 07 (Data Transformation) builds on.

### 8. Environment variables and PATH

```console
$ echo $HOME                     # expand a variable
/home/analyst
$ env | sort                     # the whole environment
$ echo $PATH                     # where the shell looks for commands
/usr/local/bin:/usr/bin:/bin
$ export API_URL=http://localhost:8080   # set a variable for this shell + children
$ which curl                     # which file would run for this command name?
/usr/bin/curl
```

**Why it matters:** `PATH` is a security boundary. If a writable directory appears early in `PATH`, an
attacker can plant a malicious `ls` that runs before the real one. `which` / `type` tell you exactly
which binary a name resolves to.

### 9. Installing software with apt

```console
$ sudo apt update                        # refresh the package index first
$ sudo apt install -y net-tools tree     # install packages
$ apt list --installed 2>/dev/null | grep curl
$ dpkg -l | grep nmap                    # query installed packages the low-level way
$ sudo apt remove net-tools              # uninstall
```

**Why it works:** Debian and Kali use **APT** over the **dpkg** package database. `apt update`
refreshes the catalog of what is available; `apt install` resolves dependencies and fetches packages.
Always `update` before `install`, or you may pull stale versions.

### 10. Basic networking commands

```console
$ ip addr                        # this host's interfaces and IP addresses
$ ip route                       # the routing table (default gateway)
$ ss -tlnp                       # listening TCP sockets, numeric, with owning process
$ ping -c 4 127.0.0.1            # 4 pings and stop
$ curl -s http://localhost:8080/ # fetch a URL quietly
$ curl -sI http://localhost:8080/   # headers only
```

**Why it matters:** `ss -tlnp` ("what is listening, and which program owns it?") is the first thing to
run when assessing or defending a host — every open port is attack surface. `ip` replaces the older
`ifconfig`/`route`; `curl` is the Swiss-army client for poking at any HTTP service.

---

## Tools reference

| Tool | Does | Key flags | One-line example |
|------|------|-----------|------------------|
| `ls` | list directory contents | `-l` long, `-a` all, `-h` human sizes | `ls -lah /var/log` |
| `cd` / `pwd` | change / print working dir | `cd -` previous dir | `cd /etc && pwd` |
| `find` | search the tree | `-name`, `-type`, `-perm`, `-mmin` | `find / -perm -4000 2>/dev/null` |
| `cat` / `less` | dump / page a file | `less`: `/` search, `q` quit | `less /var/log/syslog` |
| `head` / `tail` | first / last lines | `-n N`, `tail -f` follow | `tail -f app.log` |
| `nano` | friendly editor | `^O` save, `^X` quit | `nano notes.txt` |
| `vi` / `vim` | ubiquitous editor | `i` insert, `Esc`, `:wq` | `vi /etc/hosts` |
| `cp` / `mv` / `rm` | copy / move / delete | `-r` recursive, `-i` prompt | `cp -r src bak` |
| `mkdir` / `touch` | make dir / empty file | `mkdir -p` parents | `mkdir -p a/b/c` |
| `chmod` | change permissions | symbolic `u+x` or octal `750` | `chmod 600 id_rsa` |
| `chown` | change owner/group | `user:group`, `-R` recursive | `chown root:staff f` |
| `ps` | snapshot processes | `aux`, `-ef` | `ps aux | grep ssh` |
| `top` | live process view | `q` quit, `k` kill | `top` |
| `kill` | signal a process | `-9` SIGKILL, `-15` default | `kill -9 1234` |
| `jobs` / `&` / `fg` | shell job control | `&` background, `fg` foreground | `sleep 60 &` |
| `grep` | filter lines | `-i`, `-r`, `-c`, `-v`, `-n` | `grep -ri todo src/` |
| `cut` | pick fields/chars | `-d` delim, `-f` field | `cut -d: -f1 /etc/passwd` |
| `sort` / `uniq` | order / dedupe | `sort -rn`, `uniq -c` | `sort f | uniq -c` |
| `wc` | count | `-l` lines, `-w` words | `wc -l access.log` |
| `sed` | stream edit | `s/old/new/`, `-n` | `sed 's/foo/bar/g' f` |
| `awk` | field processing | `'$9==500{print $7}'` | `awk '{print $1}' f` |
| `env` / `export` | environment vars | `export VAR=val` | `echo $PATH` |
| `apt` / `dpkg` | packages | `update`, `install`, `-l` | `sudo apt install tree` |
| `ip` / `ss` | interfaces / sockets | `ip addr`, `ss -tlnp` | `ss -tlnp` |
| `ping` / `curl` | reachability / HTTP | `-c N`, `curl -sI` | `curl -s localhost:8080` |
| `id` / `whoami` | current identity | `id -u`, `id -nG` | `id` |
| `sudo` | run as another user | `-l` list rights | `sudo -l` |
| `man` | read the manual | `/` search, `q` quit | `man find` |

When you do not know a tool's flags, `man <tool>` or `<tool> --help` is faster than guessing. `apropos
<keyword>` searches the manuals by topic.

---

## Common pitfalls

- **Forgetting where you are.** A relative path like `rm config` acts on the *current* directory. Run
  `pwd` before destructive commands.
- **`rm` is permanent.** No recycle bin. Use `rm -i` while learning, and be ruthless about checking
  wildcards and stray spaces.
- **`uniq` without `sort`.** `uniq` only collapses *adjacent* duplicates, so `sort | uniq` is almost
  always what you want.
- **Confusing directory `r` and `x`.** You can hold `r` on a directory (list the names) but lack `x`
  (cannot enter it to read the files), or vice versa. Permission puzzles often hinge on this.
- **Octal vs symbolic confusion.** `chmod 777` is not "fix it" — it is "let the entire world read,
  write, and run this", a frequent root cause of findings. Grant the least that works.
- **Editing as the wrong user.** You cannot save changes to a root-owned file as a normal user;
  `sudo nano` (or `sudoedit`) is required, and the failure can be silent until `:w`.
- **`kill` does not always kill.** The default signal (`SIGTERM`, 15) *asks* a process to stop; a
  misbehaving one may ignore it. Escalate to `kill -9` (`SIGKILL`) only when needed.
- **Lost in `vi`.** If you open `vi` by accident and are stuck, press `Esc` then type `:q!` and Enter.

---

## Detection and mitigation — Linux security hygiene

This is a foundational module rather than an attack module, so the defensive angle is the habits that
keep a Linux host safe. They recur throughout SEC-100 and the rest of your career:

- **Least privilege.** Do everyday work as a normal user; reach for `root`/`sudo` only when a task
  truly needs it. Grant users and services the *minimum* rights that let them do their job. Audit who
  can escalate with `sudo -l`.
- **Sane permissions.** Secrets (private keys, credential files) should be `600` and owned by the one
  account that needs them — never world-readable, never `777`. Review with
  `find / -perm -o+w -type f 2>/dev/null` (world-writable files are a red flag).
- **Know your SUID set.** Enumerate SUID/SGID binaries (`find / -perm -4000 -o -perm -2000`) and keep
  the list short and expected. Every extra SUID-root binary is a potential privilege-escalation path;
  remove the bit where it is not needed.
- **Don't pass secrets on the command line.** They land in `ps`, shell history, and `/proc/<pid>/
  cmdline`. Use environment files with tight permissions, or secret managers, instead.
- **Mind writable `PATH` entries.** A writable directory early in `PATH` lets an attacker shadow real
  commands.
- **Watch the logs and the listeners.** `/var/log/auth.log` records authentication; `ss -tlnp` shows
  what is exposed. Reducing listening services shrinks the attack surface.
- **Patch.** `sudo apt update && sudo apt upgrade` closes known vulnerabilities; stale packages are
  the most common way hosts get owned.

The attacker's enumeration playbook (`id`, `sudo -l`, `find ... -perm -4000`, read `/etc/passwd`,
grep configs for passwords) *is* the defender's hardening checklist, run from the other side. Learning
these commands teaches you both jobs at once.

---

## Key takeaways

- The **shell** is your primary interface to Linux; the **FHS** tells you where things live, and `/etc`,
  `/var/log`, `/tmp`, and `/proc` are the security-relevant stops.
- Files are owned by a **user** and a **group** and carry **`rwx`** bits for owner/group/other; special
  **SUID/SGID/sticky** bits change *who* an executable runs as and matter enormously for privilege
  escalation.
- **Processes** have PIDs, owners, command lines, and environments, all visible via `ps`/`top` and
  `/proc` — a frequent place for secrets to leak.
- **Pipes and redirection** compose small tools (`grep`, `cut`, `sort`, `uniq`, `wc`, `sed`, `awk`)
  into precise answers; this is the backbone of log analysis.
- **`PATH` and environment variables**, **`apt`** package management, and the **`ip`/`ss`/`curl`/`ping`**
  network commands round out day-one competence.
- **Security hygiene** is mostly least privilege and sensible permissions; the attacker's enumeration
  commands are the defender's audit checklist.

---

## Further reading

- Filesystem Hierarchy Standard 3.0 — Linux Foundation: <https://refspecs.linuxfoundation.org/fhs.shtml>
- GNU Coreutils manual (ls, cp, mv, chmod, sort, cut, …): <https://www.gnu.org/software/coreutils/manual/>
- GNU Bash Reference Manual: <https://www.gnu.org/software/bash/manual/>
- `man` pages — `man 7 hier` (the FHS on your own box), `man find`, `man 5 proc`, `man 1 chmod`.
- Debian Administrator's Handbook (free, APT/dpkg and system basics): <https://debian-handbook.info/>
- Kali Linux documentation: <https://www.kali.org/docs/>
- MITRE ATT&CK — techniques that rely on these primitives: *Unix Shell* (T1059.004), *Setuid and
  Setgid* (T1548.001), *File and Directory Permissions Modification* (T1222.002): <https://attack.mitre.org/>
- `grep`/`sed`/`awk` — GNU manuals at <https://www.gnu.org/software/grep/manual/>,
  <https://www.gnu.org/software/sed/manual/>, <https://www.gnu.org/software/gawk/manual/>.
