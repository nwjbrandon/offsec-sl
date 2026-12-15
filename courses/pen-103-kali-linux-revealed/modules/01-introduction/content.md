# Introduction

Course: PEN-103 (Kali Linux Revealed) · Module 01 · Level 100 (KLCP)

> Official description: *Read an overview of Linux, its history, and its role in cybersecurity.*

This is the first module of PEN-103. It assumes nothing. Its job is to tell you **what Linux
actually is**, **where it came from**, and **why nearly every security tool and every penetration
tester's workstation runs on it**. Later modules go deep on Kali specifically; here we build the
vocabulary and the mental model everything else stands on. Every term is defined the first time it
appears.

## Learning objectives

By the end of this module you should be able to:

1. Define **operating system**, **kernel**, **shell**, **distribution** and **open source**, and
   explain how they relate.
2. Summarise the history of Unix, the GNU project and the Linux kernel, and why "GNU/Linux" is the
   technically accurate name for the system.
3. Explain what a **Linux distribution** is and place Kali within the Debian family.
4. State at least four concrete reasons Linux dominates cybersecurity and penetration testing.
5. Run a Linux system locally and report its **kernel version**, **distribution**, **current shell**
   and **current user** using command-line tools.

## Background

### What an operating system is

A computer is just hardware: a CPU that executes instructions, RAM that holds data, disks that store
it, and devices (network card, keyboard, screen). On its own, hardware does nothing useful. An
**operating system (OS)** is the software that sits between your programs and that hardware. It
decides which program gets the CPU and when, hands out memory, reads and writes files, and talks to
devices so that your programs don't have to know the electrical details of a specific disk.

Linux, Windows and macOS are all operating systems. They solve the same problem in different ways.

### Kernel vs. the rest of the system

The OS is not one lump. At its centre is the **kernel** — the single most privileged program,
always running, that directly controls the hardware and enforces the rules. When a program wants to
read a file or send a network packet, it asks the kernel to do it through a **system call** (a
request from an ordinary program into the kernel). Everything else — the programs you type commands
into, the file-copy utility, the web browser — runs *on top of* the kernel as ordinary software.

```
   You type a command
        |
        v
   +-----------------------------+
   |  Shell / applications       |   user space (unprivileged)
   +-----------------------------+
        |  system calls (open, read, write, ...)
        v
   +-----------------------------+
   |  Linux kernel               |   kernel space (privileged)
   |  (processes, memory, files, |
   |   drivers, networking)      |
   +-----------------------------+
        |
        v
   +-----------------------------+
   |  Hardware (CPU, RAM, disk)  |
   +-----------------------------+
```

Strictly speaking, **"Linux" is only the kernel.** The thing you install and use is the kernel plus
thousands of other programs bundled around it.

### The shell

The **shell** is a program that reads the commands you type, runs them, and shows you the output. It
is your main interface to a Linux system when you work from the command line. The most common shell
is **Bash** (the *Bourne Again SHell*). Kali's default interactive shell is **Zsh** (the Z shell),
which behaves very similarly. When you open a terminal and see a **prompt** like `kali@kali:~$`,
a shell is waiting for your next command.

### A short history: Unix, GNU and Linux

- **1969–1970s — Unix.** Researchers at AT&T Bell Labs built **Unix**, an operating system whose
  design (small single-purpose tools, everything represented as files, a tree of directories, a
  powerful shell) became hugely influential. Most of the ideas you will learn in this course come
  from Unix.
- **1983 — the GNU project.** Richard Stallman launched **GNU** ("GNU's Not Unix") to build a
  completely free, Unix-like operating system — free as in **freedom**: anyone may run, study,
  modify and share the software. This is the origin of **open source**: software whose source code
  (the human-readable instructions) is published so anyone can inspect and change it. GNU produced
  the compilers, the shell and most of the core command-line tools, but by the early 1990s it still
  lacked a finished kernel.
- **1991 — the Linux kernel.** A Finnish student, **Linus Torvalds**, wrote a Unix-like kernel as a
  hobby and released it under a free licence (the **GNU GPL**). Combined with the GNU tools, it
  formed a complete, free operating system. This is why the system is accurately called
  **GNU/Linux**: GNU tools + Linux kernel. In everyday speech people just say "Linux".
- **Today.** Linux runs the majority of web servers, nearly all of the top supercomputers, most
  cloud infrastructure, and (via the Linux kernel inside Android) billions of phones. It is
  developed in the open by thousands of contributors worldwide.

### What a "distribution" is

Nobody downloads "Linux" as a single file. Instead you install a **distribution (distro)**: the
Linux kernel, a set of GNU and other tools, a **package manager** (software that installs, updates
and removes programs), default configuration, and a chosen look and feel, all bundled together and
maintained by a project or company. Different distros make different choices.

```
  Debian  --------------------->  Ubuntu
    |                               |
    |                               +--> Linux Mint, Pop!_OS, ...
    |
    +-----------------------------> Kali Linux   (security-focused)
    +-----------------------------> Parrot OS    (security-focused)

  Red Hat / Fedora -------------> RHEL, CentOS Stream, Rocky, Alma
  Arch -------------------------> Manjaro
```

**Kali Linux is built on Debian.** That matters for the whole course: Kali uses Debian's package
format (`.deb`) and Debian's package tools (`apt`, `dpkg`), which Module 08 covers in depth.
Kali's distinguishing feature is that it ships preconfigured with hundreds of security and
penetration-testing tools and is maintained by **OffSec**.

> **Rolling release.** Kali is a *rolling* distribution: instead of big numbered versions released
> every few years, it receives a continuous stream of updates. The official Docker image you use in
> the lab is named `kali-rolling` for exactly this reason.

### Why Linux dominates cybersecurity

You will spend this course on Linux because the security industry runs on it. The concrete reasons:

1. **Open source and auditable.** You can read the source of the OS and of the tools. Defenders can
   verify what software does; researchers can find and fix flaws. Trust comes from inspection, not
   from a vendor's promise.
2. **Free to run and modify.** No per-seat licence. You can spin up ten disposable Linux machines
   for a lab (as you are about to do) at zero cost, and modify any of them freely.
3. **Built for the command line and automation.** Linux exposes a rich, scriptable command-line
   interface. Security work is repetitive and must be reproducible — scanning hundreds of hosts,
   parsing logs — and the shell plus small composable tools make that natural.
4. **The tooling lives here.** The overwhelming majority of security tools (nmap, Wireshark,
   Metasploit, John the Ripper, aircrack-ng and thousands more) are developed for Linux first.
   Kali exists precisely to package them in one place.
5. **It is also the target.** Most servers on the internet run Linux, so understanding Linux is
   understanding what you are assessing and defending. Offence and defence both require it.

### Ethics and legality (read this before you touch any tool)

Kali is a toolkit. The same scanner that helps a company find its own weaknesses is, pointed at a
system you do not own, a crime in most jurisdictions. The rule for this entire course and for your
career is simple: **only ever test systems you own or have explicit, written authorisation to
test.** Every lab in this repo runs on machines you create locally for exactly this reason. Module
10 ("Kali Linux in the Enterprise") formalises the legal and ethical frameworks; internalise the
rule now, before you learn the techniques.

## Technique walkthroughs

"Technique" here means *orienting yourself on a Linux system*: the first thing any practitioner does
on an unfamiliar machine is work out what it is. These commands are your lab exercises in miniature.
Prompts below use `$` for an ordinary user and `#` for root; do not type the prompt character.

### 1. Identify the kernel

**What:** report the kernel name, version and CPU architecture.
**Why it works:** `uname` ("Unix name") asks the kernel to describe itself; it is present on every
Linux and Unix system.

```bash
$ uname -a
Linux kali 6.x.x-kaliN-amd64 #1 SMP ... x86_64 GNU/Linux
#     |     |                               |
#     |     |                               +-- architecture (64-bit x86)
#     |     +-- kernel version/release
#     +-- hostname
```

Useful narrower forms: `uname -s` (kernel name, e.g. `Linux`), `uname -r` (release/version only),
`uname -m` (machine architecture).

### 2. Identify the distribution

**What:** determine *which distro* this is (the kernel alone does not tell you).
**Why it works:** by convention every modern distro ships a file `/etc/os-release` with
machine-readable identification fields.

```bash
$ cat /etc/os-release
PRETTY_NAME="Kali GNU/Linux Rolling"
NAME="Kali GNU/Linux"
ID=kali
ID_LIKE=debian          # <-- confirms Kali is Debian-based
...
```

The `ID_LIKE=debian` line is the proof, from the system itself, of the family tree drawn above.

### 3. Identify your shell and user

**What:** find out which shell is running your commands and who you are.
**Why it works:** the shell records its own program path in the `$SHELL` environment variable; the
`whoami` command prints the username the kernel has associated with your session; `id` prints the
numeric user and group IDs that the kernel actually uses for permission checks.

```bash
$ echo "$SHELL"
/usr/bin/zsh            # Kali's default login shell

$ whoami
kali

$ id
uid=1000(kali) gid=1000(kali) groups=1000(kali),...
```

`uid=0` would mean you are **root**, the all-powerful administrative account. In the official Kali
Docker image you typically start *as* root, so expect `whoami` to print `root` and `id` to show
`uid=0` there — a difference worth noticing and explaining.

### 4. Basic navigation of the filesystem

**What:** move around and see where you are.
**Why it works:** Linux arranges all files in a single tree starting at `/` (the **root
directory**). You always have a **current working directory**; `pwd` prints it, `ls` lists a
directory's contents, and `cd` changes directory.

```bash
$ pwd            # print working directory
/root
$ ls /           # list the top of the filesystem tree
bin  etc  home  root  tmp  usr  var  ...
$ cd /etc        # change into /etc (system configuration lives here)
$ ls             # list it
os-release  passwd  hostname  ...
$ cd             # with no argument, return to your home directory
```

Key directories to recognise: `/etc` (configuration), `/home` (ordinary users' personal files),
`/root` (root's home), `/bin` and `/usr/bin` (programs), `/var` (logs and variable data), `/tmp`
(temporary files).

## Tools reference

| Tool | What it does | Key flags | One-line example |
|------|--------------|-----------|------------------|
| `uname` | Print kernel/system information | `-a` all, `-r` release, `-m` arch | `uname -r` |
| `cat` | Print a file's contents | — | `cat /etc/os-release` |
| `whoami` | Print the current username | — | `whoami` |
| `id` | Print current user/group IDs | `-u` uid only, `-un` name | `id -un` |
| `echo` | Print text / the value of a variable | — | `echo "$SHELL"` |
| `pwd` | Print the current working directory | — | `pwd` |
| `ls` | List directory contents | `-l` long, `-a` include hidden | `ls -la /etc` |
| `cd` | Change the working directory | (shell builtin) | `cd /var/log` |
| `hostnamectl` / `hostname` | Show the machine's name | — | `hostname` |
| `docker` | Run containers (used to launch Kali locally) | `run`, `exec`, `ps` | `docker exec -it kali bash` |

## Common pitfalls

- **Confusing the kernel with the OS.** `uname` tells you the *kernel* version. It does **not** tell
  you the distribution — that is what `/etc/os-release` is for. Both are "the Linux version" to a
  beginner; they are different things.
- **Typing the prompt.** `$` and `#` are prompts the shell prints, not part of the command. Copy
  only what follows them.
- **Case sensitivity.** Linux filenames and commands are case-sensitive: `OS-release` is not
  `os-release`, and `LS` is not `ls`.
- **Assuming you are a normal user.** Minimal/Docker images often run as **root** (`uid=0`). Root
  bypasses permission checks, so mistakes there are more dangerous. Notice which account you are in.
- **`$SHELL` vs. the running shell.** `$SHELL` is your *configured login* shell. If you then launch
  a different shell (e.g. type `bash`), `$SHELL` can still show the old value. To see what is running
  right now, inspect the process (e.g. `ps -p $$`), where `$$` is the current shell's process ID.
- **Expecting tools to be preinstalled in the Docker base image.** The `kali-rolling` base image is
  deliberately minimal; the full tool set is a separate metapackage. For this module you only need
  the core commands above, which are present.

## Detection and mitigation

This is a conceptual, non-offensive module, so there is nothing to "attack". The relevant defensive
idea is **host identification and inventory**: the very commands you just learned (`uname`,
`/etc/os-release`, `id`, `hostname`) are exactly what both a defender inventorying their fleet and an
attacker who has just landed on a host run first, to answer "what is this machine and who am I on
it?" Recognising that these are reconnaissance primitives — benign in your own lab, a signal worth
logging on a production server — is the first step toward thinking like both sides. Later PEN-103
modules (07, "Securing and Monitoring Kali Linux") return to monitoring in practice.

## Key takeaways

- An **operating system** manages hardware for your programs; its privileged core is the **kernel**.
  "Linux" strictly means the kernel; the usable system is **GNU/Linux**.
- Linux grew from **Unix** ideas, the **GNU** project's free tools, and Linus Torvalds' **1991
  kernel**, all released as **open source**.
- You install a **distribution**: kernel + tools + package manager + config. **Kali is
  Debian-based**, security-focused, maintained by OffSec, and **rolling**.
- Linux dominates security because it is **open, free, scriptable**, hosts the **tooling**, and is
  itself the most common **target**.
- The ethical rule is absolute: **test only what you own or are authorised to test.**
- To orient on any Linux host: `uname -a` (kernel), `/etc/os-release` (distro), `whoami`/`id`
  (identity), `pwd`/`ls`/`cd` (navigation).

## Further reading

- The Linux Kernel Archives — https://www.kernel.org/ (official kernel source and releases)
- GNU Project, "What is free software?" — https://www.gnu.org/philosophy/free-sw.html
- Debian, "About Debian" — https://www.debian.org/intro/about
- `os-release` specification (freedesktop.org) — https://www.freedesktop.org/software/systemd/man/latest/os-release.html
- Filesystem Hierarchy Standard (FHS) 3.0 — https://refspecs.linuxfoundation.org/fhs.shtml
- Official Kali Docker image — https://hub.docker.com/r/kalilinux/kali-rolling
- Kali Linux documentation, "What is Kali Linux?" — https://www.kali.org/docs/introduction/what-is-kali-linux/
- MITRE ATT&CK, T1082 *System Information Discovery* — https://attack.mitre.org/techniques/T1082/
