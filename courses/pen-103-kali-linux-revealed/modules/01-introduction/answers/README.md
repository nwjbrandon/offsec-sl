# Answers: Introduction — run Kali locally and get oriented

Course: PEN-103 (Kali Linux Revealed) · Module 01 · Level 100 (KLCP)

Worked solutions for every lab exercise, then a self-check quiz. Exact version/hash strings depend
on the day you pulled the rolling image, so match the **shape** of the output, not the digits. All
commands are run from inside the container shell (`docker exec -it pen103-m01-kali bash`) unless they
start with `docker`, which run on your host.

---

## Exercise 1 — Start Kali and confirm it is running

On the host, from the `lab/` directory:

```bash
$ docker compose up -d
[+] Running 2/2
 ✔ Network lab_default      Created
 ✔ Container pen103-m01-kali  Started

$ docker compose ps
NAME               IMAGE                           COMMAND            SERVICE   STATUS         PORTS
pen103-m01-kali    kalilinux/kali-rolling:latest   "sleep infinity"   kali      Up 3 seconds
```

The `STATUS` column showing `Up` (equivalently `running`) is the success condition. If instead you
see the container exit immediately, the usual cause is the Docker daemon not running — start Docker
Desktop / the Docker service and retry. Record the `pen103-m01-kali ... Up` line.

**Why this works:** the compose file runs `sleep infinity` as the container's command, so the
container has a long-lived foreground process and does not exit. A container stops the moment its
main process ends; `sleep infinity` keeps it alive with no CPU cost so you can `exec` into it.

---

## Exercise 2 — Report the kernel version

```bash
# everything in one go:
$ uname -a
Linux f3c1a2b4d5e6 6.12.13-amd64 #1 SMP PREEMPT_DYNAMIC ... x86_64 GNU/Linux

# the two specific values asked for:
$ uname -r        # kernel release/version
6.12.13-amd64
$ uname -m        # machine architecture
x86_64
```

Record something like: `Kernel: 6.12.13-amd64 (uname -r); Arch: x86_64 (uname -m)`.

**Why this works:** `uname` ("Unix name") asks the running kernel to describe itself. `-r` isolates
the release string and `-m` the hardware architecture, so you don't have to parse the full `-a`
line. The exact numbers will differ from the example — that is expected on a rolling release.

**Dead end worth knowing:** reading `/proc/version` also shows the kernel, but it is more verbose and
includes the compiler version; `uname -r` is the clean, portable answer.

---

## Exercise 3 — Identify the operating system / distribution

```bash
$ cat /etc/os-release
PRETTY_NAME="Kali GNU/Linux Rolling"
NAME="Kali GNU/Linux"
VERSION="2025.x"
ID=kali
ID_LIKE=debian
HOME_URL="https://www.kali.org/"
...
```

- `PRETTY_NAME` → `Kali GNU/Linux Rolling`
- `ID` → `kali`
- The Debian-lineage proof → `ID_LIKE=debian`
- File it all came from → `/etc/os-release`

Record: `Distro: Kali GNU/Linux Rolling (ID=kali, ID_LIKE=debian) from /etc/os-release`.

**Why this works:** `/etc/os-release` is a standardised, machine-readable identification file
present on essentially every modern Linux distribution. `ID` is the short canonical name and
`ID_LIKE` names the parent distribution(s) the system is derived from — `debian` here, confirming
from the system itself the family tree taught in `content.md`.

**Dead ends worth knowing:** `uname` does **not** tell you the distribution (it only knows the
kernel). Older guides mention `/etc/lsb-release` or the `lsb_release -a` command; those may be
absent on a minimal image, whereas `/etc/os-release` is the reliable modern source.

---

## Exercise 4 — Identify your user and your shell

```bash
$ whoami
root

$ id
uid=0(root) gid=0(root) groups=0(root)

$ echo "$SHELL"
/usr/bin/zsh          # the login shell configured for this account
```

Record: `User: root, uid=0 -> yes, this is root (id); configured shell: /usr/bin/zsh (echo $SHELL)`.

**Why this works:** `whoami` prints the username the kernel associates with your session, and `id`
prints the numeric IDs the kernel actually uses for permission checks. **`uid=0` is the definition of
root** — the account that bypasses permission checks — so seeing `uid=0(root)` is how you know you
are root. `$SHELL` holds the path of your configured login shell.

**Expected difference from `content.md`:** the write-up showed a normal `kali` user (`uid=1000`)
because that is what a full desktop install gives you. The official **Docker base image starts you as
root**, so here you correctly see `root` / `uid=0`. Noticing and explaining that difference is the
point of the exercise.

**Subtlety (the `$SHELL` trap):** `$SHELL` is your *configured* shell, not necessarily the one
running right now. You `exec`'d in with `bash`, so the process actually running is bash even though
`$SHELL` may say zsh. To see the running shell, inspect the current process:

```bash
$ ps -p $$ -o comm=
bash
```

`$$` is the current shell's process ID, so `ps -p $$` describes the shell you are in at this moment.

---

## Exercise 5 — Navigate the filesystem

```bash
$ cd                 # ensure we start at home
$ pwd
/root
$ cd /etc            # the system configuration directory
$ pwd
/etc
$ ls os-release      # confirm the Exercise-3 file lives here
os-release
$ cd                 # no argument -> back to home in one command
$ pwd
/root
```

Record each step with its command: start `/root` (`pwd`), changed into `/etc` (`cd /etc`), confirmed
`os-release` present (`ls os-release`), returned to `/root` (`cd`).

**Why this works:** Linux lays every file out in one tree rooted at `/`. You always have a current
working directory; `pwd` prints it, `cd <path>` moves you, and `cd` with **no argument** is a
shortcut that returns you to your home directory (`/root` for root). `ls os-release` succeeding (it
echoes the name back with no error) proves the file is in `/etc`, matching where Exercise 3 read it.

**Dead end worth knowing:** `ls /etc/os-release` from anywhere does the same check without changing
directory; the exercise walks you through `cd` deliberately so you practise navigation.

---

## Exercise 6 — Orientation report (the deliverable)

A correct `findings.txt` orientation block looks like this (your values will differ):

```
Kernel:   6.12.13-amd64                       # uname -r
Distro:   Kali GNU/Linux Rolling (base: debian)  # cat /etc/os-release  (PRETTY_NAME, ID_LIKE)
Hostname: f3c1a2b4d5e6                         # hostname
User:     root (uid=0 -> yes, root)            # id -un ; id -u
CWD:      /root                                # pwd
```

One compact way to generate most of it:

```bash
$ echo "Kernel:   $(uname -r)"
$ echo "Distro:   $(. /etc/os-release; echo "$PRETTY_NAME (base: $ID_LIKE)")"
$ echo "Hostname: $(hostname)"
$ echo "User:     $(id -un) (uid=$(id -u))"
$ echo "CWD:      $(pwd)"
```

**Why this works:** it reuses the same primitives from Exercises 2–5. The `$( ... )` is **command
substitution** — the shell runs the command inside and drops its output in place. `. /etc/os-release`
*sources* the file so its `KEY=value` lines become shell variables you can print (a common idiom for
reading that file programmatically). In the Docker container the hostname is the container's short
ID, which is expected. The success condition is five correct lines, each naming its command.

---

## Self-check quiz

Try to answer before reading the solutions below.

1. "Linux" strictly refers to only one component of the system. Which one, and what is the
   technically accurate name for the full operating system?
2. What is the difference between the **kernel** and the **shell**?
3. Which command and file would you use to tell (a) the kernel version and (b) which distribution a
   machine runs? Why can't one answer both?
4. Kali Linux is derived from which parent distribution, and which field in `/etc/os-release` proves
   it?
5. What does `uid=0` mean, and why does it matter for security?
6. Name three concrete reasons Linux is the dominant platform in cybersecurity.
7. What is a "rolling release," and how is that visible in the Docker image name you used?
8. In the container, `echo "$SHELL"` prints `/usr/bin/zsh` but you believe you are in bash. How do
   you check which shell is actually running, and why can the two differ?
9. What single rule governs where you are allowed to point Kali's tools?
10. Why does the lab's container use `sleep infinity` as its command?

### Answers

1. "Linux" is just the **kernel**. The full OS is **GNU/Linux** — the Linux kernel combined with the
   GNU project's tools.
2. The **kernel** is the privileged core that controls hardware and services system calls; the
   **shell** is an ordinary user-space program that reads your typed commands and runs them. The
   shell talks to the kernel on your behalf.
3. (a) `uname -r` (or `uname -a`) reports the **kernel** version. (b) `cat /etc/os-release` reports
   the **distribution**. They are different layers: the kernel knows nothing about which distro
   packaged it, so the distro records its own identity in `/etc/os-release`.
4. **Debian**. The field `ID_LIKE=debian` in `/etc/os-release` proves the lineage (and Kali uses
   Debian's `.deb` packages and `apt`/`dpkg`).
5. `uid=0` is the **root** user — the administrative account that bypasses permission checks. It
   matters because actions as root are unrestricted, so mistakes or compromised processes running as
   root can damage or fully control the system.
6. Any three of: open source / auditable; free to run and modify; built for the command line and
   automation; the security tooling is developed for Linux first; Linux is also the most common
   server target, so understanding it is understanding what you assess and defend.
7. A **rolling release** ships continuous updates rather than big numbered versions on a fixed
   schedule. The official image is named `kalilinux/kali-rolling` precisely because Kali rolls.
8. Run `ps -p $$ -o comm=` (or just `ps -p $$`) to see the process of the **currently running**
   shell. They differ because `$SHELL` holds your *configured login* shell, while you may have
   started a different shell afterwards (here, `bash` via `docker exec`).
9. **Only test systems you own or have explicit, written authorisation to test.**
10. A container stops when its main process exits. `sleep infinity` is a cheap, never-ending process
    that keeps the container alive (using no CPU) so you can `docker exec` into it whenever you like.
