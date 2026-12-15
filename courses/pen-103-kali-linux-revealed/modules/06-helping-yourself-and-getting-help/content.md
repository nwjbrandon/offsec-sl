# Helping Yourself and Getting Help

Course: PEN-103 (Kali Linux Revealed) · Module 06 · Level 100 (KLCP)

> Official description: *Learning how to troubleshoot issues, find resources, and utilize the Kali community.*

Modules 01-05 taught you what Linux and Kali are, how to move around the command line, how to install
Kali, and how to configure it. Sooner or later something will not behave the way you expect: a
command errors out, a tool is missing a flag you need, a service will not start, the network goes
quiet. This module is about the single most valuable skill a Linux user has — **the ability to help
themselves** — and about where to turn, and how to turn there well, when self-help runs out.

Almost every answer you need is already on your own machine. Linux ships with a layered
documentation system (manual pages, `info` manuals, `--help` output, and lookup tools like `apropos`
and `whatis`), plus detailed records of everything that happens (log files under `/var/log` and the
systemd journal). Learning to read these first is faster than any forum, and it is what separates
someone who *uses* Kali from someone who *understands* it. When the machine genuinely cannot answer,
the Kali project maintains public documentation, community forums, and a bug tracker — and knowing
how to ask a good question there is itself a skill worth learning.

Everything in this module is first-principles: every term is defined the first time it appears, and
every command in the lab runs locally on a Kali container or VM you own.

## Learning objectives

By the end of this module you should be able to:

1. Explain the **layers of built-in documentation** (man pages, `info`, `--help`) and choose the
   right one for a given question.
2. Navigate a **manual page** confidently — read its standard sections, jump to a specific flag, and
   understand what the **manual section numbers (1-8)** mean and why the same name can appear in two
   of them.
3. **Discover** an unknown command with `apropos` and `whatis`, and read a terse one-line summary
   with `tldr`.
4. Use **log files** under `/var/log` and the **systemd journal** (`journalctl`) to diagnose a
   problem yourself — find when an event happened, why a service failed, and what the kernel saw.
5. Describe the official **Kali resources** (documentation site, forums, bug tracker, IRC/Discord)
   and know which one fits which kind of question.
6. Write a **good help request**: a minimal reproducible description that gets a useful answer
   quickly.

## Background

### A troubleshooting mindset: narrow before you ask

The fastest way to solve a problem is to make it smaller. A vague "my wifi doesn't work" can take an
hour of back-and-forth; "`wlan0` shows up in `ip link` but `nmcli` says *device not ready*, and
`journalctl -u NetworkManager` logs *no suitable device found*" almost answers itself. The whole
point of the tools in this module is to turn the first kind of statement into the second kind —
**before** you ever post a question.

A reliable loop looks like this:

```
   Something is wrong
          │
          ▼
   What exactly did I run, and what EXACTLY did it say?   ──►  copy the real error text
          │
          ▼
   Is there built-in help for this?   ──►  man / --help / info / tldr / apropos
          │
          ▼
   Did the system record what happened?   ──►  /var/log/*  and  journalctl
          │
          ▼
   Can I reproduce it in one or two steps?   ──►  minimal repro
          │
          ▼
   Still stuck?  ──►  Kali docs → forum/bug tracker, WITH the above attached
```

Most problems never reach the last box.

### The layers of built-in documentation

Linux does not have one help system; it has several, layered by how much depth you want.

```
 Quickest ┌─────────────────────────────────────────────────────────┐ Deepest
          │                                                         │
   tldr   │  cmd --help   │     man cmd      │      info cmd        │
 (example │ (flag summary │ (full reference, │ (book-length manual, │
  recipes)│  from the     │  one screen-ful  │  hyperlinked, for    │
          │  program      │  reference page) │  GNU tools)          │
          │  itself)      │                  │                     │
          └─────────────────────────────────────────────────────────┘
```

- **`cmd --help`** (or sometimes `-h`): printed by the program itself, usually a short list of
  options. Always available, even offline, even for tools with no man page. Fastest sanity check.
- **`man cmd`** (short for *manual*): the canonical reference page for a command, file format, or
  system call. One well-structured document per topic. This is the workhorse.
- **`info cmd`**: a longer, hyperlinked manual format used mainly by GNU tools (`coreutils`, `bash`,
  `gcc`). Often the *fullest* documentation when a man page is only a summary.
- **`tldr cmd`**: a community project that shows a handful of real example commands instead of a
  full reference. Not installed by default; great for "I just need the common incantation".

### Manual pages, and the section numbers

A **man page** is a single reference document. You read one with:

```bash
man ls
```

Press **Space** to page down, **b** to page up, **/word** then **Enter** to search forward, **n**
for the next match, and **q** to quit. (The pager is `less`, the same one you met in Module 03.)

Man pages follow a predictable layout, so you learn to jump straight to what you need:

| Heading | What it tells you |
|---------|-------------------|
| **NAME** | the command and a one-line description |
| **SYNOPSIS** | how to invoke it; `[ ]` means optional, `...` means repeatable |
| **DESCRIPTION** | what it does, in prose |
| **OPTIONS** | every flag, what it does — usually where you are headed |
| **EXAMPLES** | worked invocations (not every page has these) |
| **EXIT STATUS** | what the return codes mean |
| **FILES** | config files and paths the tool uses |
| **SEE ALSO** | related man pages — follow these to learn the neighbourhood |

The manual is divided into numbered **sections**, because the same name can mean different things:

| Section | Contents | Example |
|--------:|----------|---------|
| **1** | user commands (programs you run) | `man 1 passwd` → the `passwd` *command* |
| **2** | system calls (kernel entry points) | `man 2 read` |
| **3** | library functions (C library) | `man 3 printf` |
| **4** | device/special files (`/dev`) | `man 4 null` |
| **5** | file formats and config files | `man 5 passwd` → the `/etc/passwd` *file* |
| **6** | games | `man 6 fortune` |
| **7** | miscellany, conventions, overviews | `man 7 hier` → the filesystem layout |
| **8** | system administration commands | `man 8 mount` |

Note `passwd` in both section 1 (the command you type) and section 5 (the format of the
`/etc/passwd` file). To force a section, put the number first: `man 5 passwd`. To see which sections
a name exists in, use `whatis passwd` or `man -f passwd`; to read every one in turn, `man -a passwd`.

The **SEE ALSO** line uses the same notation: `crontab(5)` means "the crontab *file format*, section
5", which you open with `man 5 crontab`.

### Finding a command when you don't know its name

Half of self-help is discovering that a tool exists at all. Two commands search the *descriptions* of
every installed man page:

- **`whatis <name>`** prints the one-line NAME summary for an exact name. "What is this thing?"
- **`apropos <keyword>`** searches all man page descriptions for a keyword and lists matches. "What
  deals with this topic?"

```bash
apropos "list directory"      # discover ls, dir, vdir ...
apropos -s 8 firewall         # restrict the search to section 8 (sysadmin)
```

Both rely on an index database. If `apropos` complains that nothing is appropriate on a fresh
install, build the index once with `sudo mandb`.

### `tldr`: the common case, fast

`man` is a reference; it tells you *everything*. Often you only want the three flags everyone
actually uses. `tldr` (install with `sudo apt install tldr`) shows example-driven cheat sheets:

```bash
tldr tar      # shows: create archive, extract, list, gzip ... with real commands
```

Use it to get moving, then reach for `man` when you need the full truth.

### Log files: the machine already wrote it down

When a program fails, it almost always says *why* somewhere — just not always on your screen.
Linux keeps that record in two places.

**1. Text log files under `/var/log/`.** Plain files you read with the tools from Module 03:

| Path | What it records |
|------|-----------------|
| `/var/log/syslog` | general system and service messages (Debian/Kali) |
| `/var/log/auth.log` | logins, `sudo` use, authentication |
| `/var/log/kern.log` | kernel messages |
| `/var/log/apt/history.log` | package installs/removals (useful after an update breaks something) |
| `/var/log/Xorg.0.log` | the graphical display server |
| `/var/log/dpkg.log` | low-level package operations |

```bash
sudo tail -n 50 /var/log/syslog          # the last 50 lines
sudo tail -f /var/log/auth.log           # follow live as new lines arrive
sudo grep -i error /var/log/syslog       # pull out error lines
```

**2. The systemd journal, read with `journalctl`.** Modern Kali uses **systemd** to start and
supervise services. systemd keeps its own structured, queryable log — the **journal** — which often
has more than the text files and understands the concept of a "unit" (a service). This is usually the
single most useful troubleshooting tool on the system.

```bash
journalctl                       # the whole journal, oldest first
journalctl -e                    # jump to the end (newest)
journalctl -r                    # newest first
journalctl -f                    # follow live (like tail -f)
journalctl -u ssh                # only messages from the ssh service (unit)
journalctl -b                    # only this boot
journalctl -b -1                 # the PREVIOUS boot (why did it crash last time?)
journalctl -p err                # only priority "error" and worse
journalctl --since "10 min ago"  # time window
journalctl -k                    # kernel messages only (like dmesg)
```

Reading the journal usually needs privilege; add yourself to the `systemd-journal` group or use
`sudo`. The priority levels, from most to least severe, are: `emerg`, `alert`, `crit`, `err`,
`warning`, `notice`, `info`, `debug`.

A typical diagnosis: a service won't start, so you run `systemctl status <name>` for the summary,
then `journalctl -u <name> -b` for the full story of this boot.

### The Kali community: which door to knock on

When the machine genuinely can't answer, Kali's project resources are organised by the *kind* of
help you need:

| Resource | Use it for | Not for |
|----------|------------|---------|
| **Kali Docs** (`kali.org/docs`) | official how-to guides, installation, tool usage, FAQs | asking a person a question |
| **Kali Forums** (`forums.kali.org`) | "how do I…", "is this expected…", usage and config help | confidential or illegal-target questions |
| **Bug Tracker** (`bugs.kali.org`) | a genuine, reproducible *defect* in Kali or a packaged tool | "how do I use this" — that's the forum |
| **Kali Tools** (`kali.org/tools`) | per-tool reference pages and usage | general Linux questions |
| **Discord / IRC** (`#kali-linux`) | quick, live, informal questions | anything you need a durable record of |

A rule of thumb: **documentation first, forum for usage, bug tracker for defects.** Filing a "bug"
that is really a usage question (or vice versa) just slows everyone down, including you.

### How to ask a question that gets answered

The people who answer are volunteers reading dozens of posts. Make yours the easy one to answer.
A good request includes:

1. **What you are trying to do** — the actual goal, not only the step you're stuck on.
2. **Exact environment** — `kali-rolling`, the output of `uname -a`, how you installed (VM? Docker?
   bare metal?).
3. **Exact command and exact output** — copied as text, not a screenshot, not paraphrased.
4. **What you already tried** — the man page you read, the log lines you found.
5. **A minimal reproduction** — the fewest steps that trigger it.

This is sometimes called a **minimal reproducible example**. It also solves an underrated problem:
the act of writing it out this clearly solves a large fraction of problems on its own. (There is even
a folk name for this — the "rubber-duck" effect: explaining the problem to a rubber duck forces you
to find the answer yourself.)

Two etiquette points worth stating: **don't paste secrets** (keys, passwords, client data) into a
public post, and **don't ask the community to help you attack a target you don't own** — that is both
against the forum rules and, as Module 10 will cover, potentially illegal.

## Technique walkthroughs

### Walkthrough 1 — Find the exact flag you need with `man`

**What:** You want `ls` to show file sizes in human-readable units (KB/MB) and you've forgotten the
flag. **Why it works:** every option a command accepts is documented in the OPTIONS section of its
man page; searching inside the pager jumps straight there.

```bash
man ls
# in the pager: type   /human   then Enter
# less highlights "--human-readable, -h"; press n for the next match, q to quit
```

Confirm what you found:

```bash
ls -lh /var/log
# -rw-r----- 1 root adm 1.2M Dec 16 09:14 syslog     <-- "1.2M" because of -h
```

Expected result: you located the `-h` / `--human-readable` flag without leaving the terminal, and
the sizes now read `1.2M` instead of `1234567`.

### Walkthrough 2 — Pick the right manual section

**What:** You want to understand the *format* of the `/etc/passwd` file, not the `passwd` command.
**Why it works:** the same name lives in two sections; naming the section number disambiguates.

```bash
whatis passwd
# passwd (1)            - change user password
# passwd (5)            - the password file

man 5 passwd        # the file-format page you actually wanted
```

Expected result: `man 5 passwd` opens a page describing the colon-separated fields of `/etc/passwd`
(username, UID, GID, GECOS, home, shell), rather than the command for changing a password.

### Walkthrough 3 — Discover a tool you didn't know existed

**What:** You need to edit the partition table but can't remember any partitioning tool's name.
**Why it works:** `apropos` searches every man page's description for your keyword.

```bash
apropos partition
# fdisk (8)        - manipulate disk partition table
# parted (8)       - a partition manipulation program
# lsblk (8)        - list block devices
# ...
whatis fdisk       # confirm the one you want
man 8 fdisk
```

Expected result: a shortlist of partitioning tools, from which you pick `fdisk` and read its page.
If `apropos` says "nothing appropriate", run `sudo mandb` once and retry.

### Walkthrough 4 — Diagnose a failed service with `journalctl`

**What:** A service you enabled refuses to come up. **Why it works:** systemd records exactly why a
unit failed, and `journalctl -u` replays it.

```bash
systemctl status ssh
#   Active: failed (Result: exit-code)
#   ...

sudo journalctl -u ssh -b --no-pager | tail -n 20
# sshd[812]: /etc/ssh/sshd_config line 14: Missing argument.
# sshd[812]: fatal: ... configuration file parse failure
```

Expected result: the journal names the file and line number of the real fault (here a broken
`sshd_config`), so you fix the cause rather than guess. `--no-pager` prints straight to the terminal
so you can copy the text into notes — or into a well-formed help request.

### Walkthrough 5 — Trace a boot-time problem after a reboot

**What:** Something failed during the *last* boot and the screen scrolled past it. **Why it works:**
the journal is persistent across reboots, so you can read a previous boot.

```bash
journalctl --list-boots           # numbered list of recorded boots
journalctl -b -1 -p err           # errors from the previous boot
journalctl -k -b -1               # kernel ring buffer from the previous boot
```

Expected result: you see the error messages from before the reboot without having to reproduce the
crash.

## Tools reference

| Tool | What it does | Key flags | One-line example |
|------|--------------|-----------|------------------|
| `man` | read a manual page | `-f` (whatis), `-k` (apropos), `-a` (all sections), `man N name` (section) | `man 5 crontab` |
| `whatis` | one-line NAME summary for an exact name | — | `whatis ls` |
| `apropos` | search man-page descriptions by keyword | `-s N` (limit to section) | `apropos "copy files"` |
| `info` | read a hyperlinked GNU manual | navigate with `n`/`p`/`u`, `q` to quit | `info coreutils` |
| `tldr` | example-driven cheat sheet for a command | `--update` (refresh cache) | `tldr tar` |
| `mandb` | (re)build the apropos/whatis index | — | `sudo mandb` |
| `journalctl` | query the systemd journal | `-u`, `-b`, `-f`, `-p`, `-k`, `--since`, `-e`, `-r` | `journalctl -u NetworkManager -b` |
| `systemctl` | inspect/control services | `status`, `is-active`, `list-units --failed` | `systemctl status ssh` |
| `dmesg` | kernel ring buffer | `-T` (human timestamps), `-l err` | `dmesg -T -l err` |
| `tail` | end of a text log | `-n N`, `-f` (follow) | `tail -f /var/log/syslog` |
| `grep` | filter log lines | `-i`, `-n`, `-C N` (context) | `grep -i error /var/log/syslog` |

## Common pitfalls

- **Reading the wrong section.** `man passwd` gives you the command; you wanted `man 5 passwd` for
  the file. Check `whatis <name>` first when a name feels overloaded.
- **`apropos` returns nothing on a fresh system.** The index isn't built yet — run `sudo mandb` once.
- **Confusing `/var/log` files with the journal.** They overlap but aren't identical; a service may
  log only to the journal. If a text file is silent, check `journalctl -u <unit>`.
- **Journal looks empty or read-only.** You likely need `sudo`, or the journal isn't persistent.
  Persistent storage lives under `/var/log/journal`; if it's missing, past boots aren't kept.
- **Pasting a screenshot instead of text.** Answerers can't search or copy an image, and `tldr`/man
  text is trivial to paste. Always copy the real text.
- **Filing a usage question as a bug.** "How do I use X?" belongs on the forum or in the docs, not
  the bug tracker. Reserve the tracker for reproducible defects.
- **Leaking secrets in a public post.** Scrub keys, passwords, hostnames and client data before you
  share logs.

## Detection and mitigation

This is a defensive/foundational module, so the "detection" angle is about reading your own system's
telemetry — the same logs a defender reads are the ones you use to help yourself:

- **Build the habit of logs-first diagnosis.** `systemctl status` → `journalctl -u … -b` resolves a
  large share of "it won't start" problems without any external help.
- **Keep the journal persistent.** Ensure `Storage=persistent` (or `auto` with `/var/log/journal`
  present) in `/etc/systemd/journald.conf` so you can investigate *after* a reboot. This is also a
  security control: an attacker who can't erase history is easier to catch (expanded in Module 07).
- **Watch `auth.log` and `journalctl -u ssh`** for authentication events; unexpected logins or
  `sudo` use show up here first.
- **Rebuild the man index after installing tools** (`sudo mandb`) so discovery keeps working.
- **Prefer official sources.** Copy-pasting a fix from a random forum can itself be the next
  incident; read the man page or Kali docs to understand *why* a command is suggested before you run
  it, especially anything with `sudo`, `curl | sh`, or `rm`.

## Key takeaways

- The answer is usually already on the machine. Reach for `--help`, then `man`, then `info`, and use
  `tldr` for the common case.
- Man pages have a fixed layout and **numbered sections (1-8)**; naming the section (`man 5 passwd`)
  resolves ambiguous names. Follow **SEE ALSO** to learn the neighbourhood.
- `whatis` identifies a known name; `apropos` discovers unknown tools by keyword. Run `sudo mandb` if
  the index is empty.
- `/var/log/*` and especially **`journalctl`** let you diagnose problems yourself. `journalctl -u
  <unit> -b` is the first command to run when a service fails.
- Kali's resources are role-specific: **docs** for how-to, **forum** for usage, **bug tracker** for
  defects. Match the question to the venue.
- A good help request is a minimal, reproducible one with exact commands and exact output — and
  writing it often solves the problem before you post it.

## Further reading

- The Linux `man-pages` project: https://man7.org/linux/man-pages/ (and `man 7 man-pages`).
- `man 7 hier` — the filesystem hierarchy; `man 5 journald.conf` — journal configuration.
- systemd journal documentation: https://www.freedesktop.org/software/systemd/man/journalctl.html
- Debian Reference, ch. on documentation: https://www.debian.org/doc/manuals/debian-reference/
- Kali documentation: https://www.kali.org/docs/ · Kali forums: https://forums.kali.org/ · Bug
  tracker: https://bugs.kali.org/
- tldr pages project: https://tldr.sh/
- Eric S. Raymond, *How To Ask Questions The Smart Way*:
  http://www.catb.org/~esr/faqs/smart-questions.html
