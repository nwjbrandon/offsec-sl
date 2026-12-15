# Answers: Helping Yourself and Getting Help

Course: PEN-103 (Kali Linux Revealed) · Module 06 · Level 100 (KLCP)

Full worked solutions for the lab, with the reasoning at each step and the dead ends worth knowing.
Commands assume you have run `setup.sh`. Output is lightly trimmed. Don't read this until you have
attempted the exercise.

---

## Exercise 1 — Make the help system work

```bash
man ls | head -5
# LS(1) ... NAME  ls - list directory contents ...

apropos checksum
# apropos: nothing appropriate.        <-- on a fresh system the index is empty
```

If `apropos` returns "nothing appropriate", the keyword database has not been built. Build it once:

```bash
sudo mandb -q
apropos checksum
# cksum (1)     - checksum and count the bytes in a file
# md5sum (1)    - compute and check MD5 message digest
# sha256sum (1) - compute and check SHA256 message digest
# ...
```

**Reasoning.** `man` reads a page directly from disk and always works. `apropos`/`whatis` instead
read a pre-built index (`/var/cache/man/index.*`). `mandb` is what builds it. The `setup.sh` script
already runs `mandb`, so on this lab it should be populated — this exercise makes sure you recognise
and fix the empty-index symptom, which is common on minimal installs and containers.

**Success:** `man ls` shows "list directory contents"; `apropos checksum` lists several tools.

## Exercise 2 — Find the exact flag with `man`

```bash
man tar
# in the pager type:   /list      then Enter
# less jumps to:  -t, --list   List the contents of an archive
# press q to quit
```

Use it:

```bash
tar -tf ~/m06/sample.tar.gz
# payload/
# payload/alpha.txt
# payload/bravo.txt
# payload/charlie.conf
```

**Answer:** the flag is **`-t`** (long form **`--list`**). `-f` names the archive file.

**Reasoning / dead ends.** Searching `/contents` also lands on it. A common wrong turn is `-x`
(extract) — that writes files to disk, which the scenario explicitly forbids; `-t` only reads.
Adding `-v` (`tar -tvf`) shows a long listing with permissions and sizes, which is fine. Note you did
not extract anything: `ls` in your current directory is unchanged.

**Success:** output includes `payload/charlie.conf`; nothing was extracted.

## Exercise 3 — Pick the correct manual section

```bash
whatis fstab
# fstab (5) - static information about the filesystems

man 5 fstab
```

**Answer:** the file format is documented in **section 5**. (`man fstab` happens to open section 5
here because no section-1 `fstab` command exists, but naming the section is the robust habit —
compare `passwd`, which exists in both 1 and 5.)

Fields in an `/etc/fstab` line, in order: **fs_spec** (device/UUID), **fs_file** (mount point),
**fs_vfstype** (filesystem type, e.g. `ext4`), **fs_mntops** (mount options, e.g. `defaults`),
**fs_freq** (dump flag), **fs_passno** (fsck order). Naming any two satisfies the exercise.

**Reasoning.** Section 5 is always "file formats and conventions". When a name could be a command or
a file, `whatis <name>` lists every section it lives in so you can choose; `man -a fstab` would show
all of them in turn.

**Success:** you state section **5** and name ≥2 fields.

## Exercise 4 — Discover an unknown tool with `apropos`

```bash
apropos "virtual memory"
# vmstat (8) - Report virtual memory statistics

# a broader keyword also works:
apropos "system activity"
# ... vmstat (8), mpstat, sar (if installed) ...

whatis vmstat
# vmstat (8) - Report virtual memory statistics
man 8 vmstat
vmstat 1 3          # three one-second samples
# procs ---memory---- -swap- ... 
#  r  b  swpd  free   ...
```

**Answer:** the tool is **`vmstat`** (from the `procps` package, section 8).

**Reasoning / dead ends.** The art is choosing a keyword that appears in the NAME line. "memory"
alone returns dozens of matches (every library function that mentions memory); quoting a phrase like
`"virtual memory"` narrows it hard. `free` reports memory too but is a one-shot snapshot, not the
activity report the scenario describes — reading the `whatis` summaries is how you tell them apart.

**Success:** you identify `vmstat`, confirm with `whatis`, and see live stats.

## Exercise 5 — Find an event in the logs / journal

**Container path (read the text log):**

```bash
grep sshd /var/log/auth.log
# ... Connection from 10.13.37.209 port 51210
# ... Failed password for invalid user admin from 10.13.37.209 port 51210 ssh2
# ... Failed password for invalid user admin from 10.13.37.209 port 51210 ssh2
# ... Failed password for invalid user admin from 10.13.37.209 port 51210 ssh2
# ... Disconnected from invalid user admin 10.13.37.209 ...

grep -c "Failed password" /var/log/auth.log       # count them
# 3
grep sudo /var/log/auth.log
# ... student : TTY=pts/0 ; PWD=/home/student ; USER=root ; COMMAND=/usr/bin/apt update
```

**VM path (read the journal) — same answers:**

```bash
journalctl -u ssh -b --no-pager | grep "Failed password"
# (or, since logger tagged the entries:)
journalctl -t sshd -b --no-pager
journalctl _COMM=sshd --since "today" | grep -c "Failed password"
journalctl -u sudo --no-pager          # or: grep sudo in the journal
```

**Answers:**
- Targeted username: **`admin`** (an "invalid user", i.e. no such account).
- Source IP: **`10.13.37.209`**.
- Number of failed password attempts: **3**.
- Privileged command run via sudo: **`/usr/bin/apt update`**, run by user `student` as root.

**Reasoning.** Authentication events land in `/var/log/auth.log` (Debian/Kali) and, on a systemd
host, in the journal. `grep -c` counts matching lines so you don't miscount by eye. The `invalid
user` wording is the tell that `admin` is not a real account — useful to recognise, as it is the
signature of a brute-force sweep (a point Module 07 returns to). On the VM, `journalctl -u ssh`
filters to the ssh *unit*; `_COMM=sshd` filters by program name — either works.

**Success:** all four values stated and recorded.

## Exercise 6 — Diagnose a service that will not start

**Container path (read the captured failure):**

```bash
cat ~/m06/sshd-failure.log
# sshd[3120]: /root/m06/etc-ssh/sshd_config.broken line 6: Missing argument.
# sshd[3120]: fatal: Failed to parse config file .../sshd_config.broken
# systemd[1]: ssh.service: ... status=255/EXCEPTION
```

**VM path (reproduce it live):**

```bash
sshd -t -f ~/m06/etc-ssh/sshd_config.broken
# /root/m06/etc-ssh/sshd_config.broken line 6: Missing argument.
# (sshd -t = test mode: parse the config and report errors without starting)

# or, if you copied it over the real config and restarted the unit:
systemctl status ssh --no-pager
journalctl -u ssh -b --no-pager | tail -n 5
```

Look at the file:

```bash
sed -n '6p' ~/m06/etc-ssh/sshd_config.broken
# MaxAuthTries
```

**Answer:** the defect is on **line 6**, the directive **`MaxAuthTries`**. It is given **no value**.
`MaxAuthTries` must be followed by an integer (e.g. `MaxAuthTries 6`); with no argument the parser
aborts, so the service never starts. The fix: supply a number, e.g. `MaxAuthTries 6`, or remove the
line to accept the default.

**Reasoning / dead ends.** The method matters more than this specific bug: `systemctl status` gives
the one-line verdict ("failed, exit-code 255"), and `journalctl -u ssh -b` (or `sshd -t`) gives the
*cause* with a file and line number. Guessing by re-reading the whole config is the slow path;
letting the program tell you the exact line is the fast one. Note the error points at line 6 even
though the blank value "belongs" conceptually to the whole directive — the parser reports where it
ran out of tokens.

**Success:** you state line **6**, directive **`MaxAuthTries`**, and a correct one-sentence fix.

## Exercise 7 — Write a help request that could be answered (capstone)

A model `~/m06/help-request.md` (yours will differ in wording — the structure is what matters):

```markdown
# ssh.service fails to start after editing sshd_config

## Goal
I am trying to get the OpenSSH server to start on Kali after editing its config.

## Environment
- Kali Linux, kali-rolling, running in a VM (systemd active).
- `uname -a`: Linux kali-lab 6.x.x-kali ... x86_64 GNU/Linux
- Installed openssh-server from the kali-rolling repo.

## Exact command and output
$ sudo systemctl restart ssh
Job for ssh.service failed because the control process exited with error code.
$ sudo sshd -t -f /etc/ssh/sshd_config
/etc/ssh/sshd_config line 6: Missing argument.
fatal: Failed to parse config file /etc/ssh/sshd_config

## What I already tried
- Read `man 5 sshd_config` for the MaxAuthTries directive.
- Ran `journalctl -u ssh -b`, which pointed at line 6.

## Minimal reproduction
1. Put a bare `MaxAuthTries` line (no value) in sshd_config.
2. Run `sudo sshd -t`.  -> "Missing argument" on that line.

## Where I would ask
The Kali **Forums** (usage/config help), not the bug tracker: this is my own
config mistake, not a defect in Kali or the sshd package, so it is not a bug.
```

**Why this is a good request.** It states the goal (not just the symptom), pins the environment,
pastes the *exact* command and output as text, shows the doc and log already consulted, and gives a
two-step reproduction. A stranger can recreate and fix it in under a minute. It also routes correctly:
a user error goes to the **forum**; the **bug tracker** is only for reproducible defects in Kali
itself; the **docs** are where you'd look *first* but not somewhere you "ask".

**Success:** `check.sh` reports all checks PASS. Example run:

```bash
/opt/lab/check.sh
# == findings.txt ==
#   [PASS] findings.txt exists
#   [PASS] has an entry labelled for Exercise 2
#   ...
# == help-request.md (Exercise 7) ==
#   [PASS] states the GOAL ...
#   ...
# Result: 13 passed, 0 failed.
```

---

## Reproducibility / pinning

- Kali is a rolling release, so the image tag (`kalilinux/kali-rolling:latest`) moves over time.
  After `docker compose up -d`, capture the exact image with `docker compose images` and reuse the
  **digest** if you need the identical environment again.
- The lab tools are base/standard packages (`man-db`, `procps`, `openssh-server`) whose option names
  and manual sections are stable across versions, so the answers above do not depend on a specific
  release.
- The seeded values (user `admin`, IP `10.13.37.209`, 3 failed attempts, broken line 6) are written
  by `setup.sh` and are identical on every run and on both paths.

## Self-check quiz

1. You want the documentation for the **`crontab` file format**, not the command. What exactly do you
   type?
2. `apropos firewall` prints `apropos: nothing appropriate.` on a new system. What is wrong and how
   do you fix it?
3. What is the difference between `whatis` and `apropos`?
4. Which single `journalctl` invocation shows only this boot's messages from the `NetworkManager`
   service?
5. A service fails to start. Name the two-command sequence that first gives the verdict and then the
   cause.
6. In a man page, what does the **SEE ALSO** entry `signal(7)` tell you, and how do you open it?
7. Where should each go — docs, forum, or bug tracker: (a) "how do I configure X?"; (b) "tool Y
   crashes with the same backtrace every time on a clean install"?
8. Name three things a good help request must contain.
9. What does `journalctl -b -1` show, and why is it useful?
10. Why should you paste error text rather than a screenshot when asking for help?

### Answers

1. `man 5 crontab` (section 5 = file formats). `man crontab` alone may give you the section-1
   command instead.
2. The `apropos`/`whatis` index has not been built. Run `sudo mandb` once, then retry.
3. `whatis` prints the one-line NAME summary for an **exact** command name; `apropos` searches **all**
   man-page descriptions for a **keyword** and lists every match — use it to discover a tool whose
   name you don't know.
4. `journalctl -u NetworkManager -b` (`-u` selects the unit, `-b` limits to the current boot).
5. `systemctl status <unit>` (the verdict: active/failed and a few recent lines), then
   `journalctl -u <unit> -b` (the full cause for this boot).
6. It refers to the manual page *signal*, section 7 (overviews/conventions). Open it with
   `man 7 signal`.
7. (a) Forum (or the docs if an official how-to already exists) — it's a usage question. (b) Bug
   tracker — a reproducible defect on a clean install is exactly what it's for.
8. Any three of: the goal; exact environment (Kali version / `uname -a`, install method); the exact
   command and exact output as text; what you already tried; a minimal reproduction; no secrets.
9. The messages from the **previous** boot. Useful when the machine crashed or rebooted and the error
   scrolled past — the persistent journal still has it.
10. Answerers can't copy, search, or quote an image; text can be grepped, pasted into a reproduction,
    and quoted in the reply. (It's also smaller and accessible to screen readers.)
