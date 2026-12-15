# Lab: Helping Yourself and Getting Help

Course: PEN-103 (Kali Linux Revealed) · Module 06 · Level 100 (KLCP)

## Goal

Build the self-help reflex. You will answer real questions **without a search engine**, using only
the documentation and logging tools that ship with Kali: find a specific flag in a man page, pick
the correct manual section, discover an unknown tool with `apropos`, read logs and the systemd
journal to diagnose a seeded problem, and finally write a help request good enough that a stranger
could solve it. Each exercise has a measurable success condition you can check yourself.

Everything runs **locally** on a Kali container or VM you own. No external target is contacted.

## Requirements

Pick one path:

- **Container path (recommended, fastest).** Docker Engine or Docker Desktop. ~1 GB disk, ~1 GB RAM.
  Uses the provided `docker-compose.yml`. Covers every exercise; the journal (Exercise 5) is read
  from the seeded `/var/log/auth.log`, and Exercise 6's service failure is read from a captured log,
  because a plain container does not run systemd.
- **VM path (fuller experience).** Any Kali VM from Module 04 with systemd running. Here
  `journalctl` and `systemctl` are fully live, so Exercises 5 and 6 use the real journal and you can
  actually start/stop the service.

Both paths use the same seeder, so the exercises and their answers are identical.

Provided files in this directory:

| File | Purpose |
|------|---------|
| `docker-compose.yml` | Brings up a local Kali container with no published ports |
| `setup.sh` | Installs the tools, builds the man index, and seeds the scenarios (run once) |
| `check.sh` | Validates the *structure* of your findings and help request (no answer spoilers) |

## Topology

```
          Your host machine (you own it)
          ┌───────────────────────────────────────────────┐
          │   Kali container (or VM)  — hostname kali-lab  │
          │   ┌─────────────────────────────────────────┐ │
          │   │ man / apropos / whatis / info / tldr     │ │
          │   │ /var/log/*        journalctl  systemctl  │ │
          │   │ seeded: ~/m06/sample.tar.gz              │ │
          │   │         /var/log/auth.log (events)       │ │
          │   │         ~/m06/etc-ssh/sshd_config.broken │ │
          │   └─────────────────────────────────────────┘ │
          │   No ports published. No external target.      │
          └───────────────────────────────────────────────┘
```

## Setup

**Container path:**

```bash
cd lab
docker compose up -d
docker compose exec kali /opt/lab/setup.sh     # seed the scenarios (run once)
docker compose exec kali bash                  # drop into a shell to work
# optional, for reproducibility: docker compose images   (note the DIGEST)
```

**VM path:**

```bash
# copy this lab directory into the VM, then inside it:
sudo ./setup.sh
```

Record your answers as you go in `~/m06/findings.txt`, one line per exercise (for example
`2: --list / -t`). The exercises are ordered easy to hard; the last one combines the module's skills.

---

## Exercise 1 — Make the help system work

**Scenario.** Before you can help yourself, the tools must be present and indexed. A fresh system's
`apropos` index is often empty until it is built.

**Tasks.**
1. Confirm you can open a manual page at all.
2. Confirm the keyword index is built (so `apropos`/`whatis` return results).

**Success condition.** `man ls` opens a page whose NAME line mentions "list directory contents", and
`apropos checksum` prints **one or more** lines. If `apropos` prints nothing, you have not met the
condition yet — recall from the content what single command builds the index.

## Exercise 2 — Find the exact flag with `man`

**Scenario.** You have the archive `~/m06/sample.tar.gz` and you want to see **what is inside it
without extracting it**. You have forgotten the flag.

**Tasks.**
1. Open the manual page for `tar` and search *inside the pager* for the option that lists an
   archive's contents.
2. Use that flag to list the archive.

**Success condition.** Your command prints the three member names in the archive, including the file
named `charlie.conf`, and you have recorded the flag (both its short and long form) in
`findings.txt`. You did **not** extract anything to disk.

## Exercise 3 — Pick the correct manual section

**Scenario.** You want to understand the **format of the `/etc/fstab` file** (the fields in each
line), not any command named after it.

**Tasks.**
1. Determine which manual section(s) document the name `fstab`.
2. Open the page that describes the **file format**, and read what the fields mean.

**Success condition.** You can state the **section number** that documents the `fstab` file format,
and name at least two of the fields in an `fstab` line. Record the section number in `findings.txt`.

## Exercise 4 — Discover an unknown tool with `apropos`

**Scenario.** You need a command-line tool that **reports virtual-memory and system activity
statistics** (how much memory is free, swap activity, CPU time split). You do not know its name.

**Tasks.**
1. Use `apropos` with a sensible keyword to find candidate tools.
2. Confirm the right one with `whatis`, then open its man page.

**Success condition.** You have identified the tool's name, confirmed it with `whatis`, and run it
once to see live statistics. Record the tool name in `findings.txt`.

## Exercise 5 — Find an event in the logs / journal

**Scenario.** The seeder recorded some authentication activity. Someone made repeated failed login
attempts, and a user ran a privileged command. You must reconstruct what happened.

**Tasks.**
1. Read the authentication log. On the **VM path**, use `journalctl` (filter to the ssh service or
   the `sshd` program, this boot); on the **container path**, read `/var/log/auth.log`.
2. Determine: the **username** that was targeted, the **source IP** of the failed logins, **how many
   failed attempts** there were, and **which command** a user ran via `sudo`.

**Success condition.** You can state all four values, and they are recorded in `findings.txt`. (Hint
for the measurable part: the number of failed password attempts is a specific small integer, and the
source IP is a single address in the `10.x` range.)

## Exercise 6 — Diagnose a service that will not start

**Scenario.** A teammate edited the SSH server configuration and now the service is broken. The bad
file is at `~/m06/etc-ssh/sshd_config.broken`.

**Tasks.**
1. Find out **why** it fails. On the **VM path** you may validate the config with the server's own
   test mode and/or read `systemctl status` and `journalctl -u ssh`; on the **container path** read
   the captured failure in `~/m06/sshd-failure.log`.
2. Identify the **line number** of the defect and the **directive** that is wrong, and explain in one
   sentence what is wrong with it.

**Success condition.** You can state the offending **line number** and **directive name**, and
describe the fix in one sentence. Record the line number and directive in `findings.txt`.

## Exercise 7 — Write a help request that could be answered (capstone)

**Scenario.** Imagine Exercise 6 had stumped you and you must now ask the Kali community. Combine
everything: you will produce a help request good enough that a stranger could reproduce and fix the
problem — and you will choose the right venue for it.

**Tasks.**
1. Write `~/m06/help-request.md` containing: the **goal**, your **environment** (include the output
   of `uname -a` and whether you are on the VM or container), the **exact command** you ran and its
   **exact output**, **what you already tried** (name the man page/log you consulted), and a
   **minimal reproduction** (the fewest steps to trigger it). Do not include any secret.
2. In the same file, state **which Kali resource** you would post this to (docs, forum, or bug
   tracker) and one sentence on **why** that venue and not the others.

**Success condition.** Run `/opt/lab/check.sh` (container) or `./check.sh` (VM). It reports **all
checks PASS** for both `findings.txt` (entries for Exercises 2-6) and `help-request.md` (all six
required parts present). The checker validates structure only — compare the *content* of your answers
against `answers/README.md` afterwards.

---

## Teardown / reset

**Container path:**

```bash
docker compose down            # stop and remove the container
docker compose down --rmi all  # also remove the pulled image to reclaim disk
```

**VM path:** the seeder only appended to `/var/log/auth.log` and wrote under `~/m06`. To reset:

```bash
rm -rf ~/m06
# optionally trim the lines the seeder appended to the auth log:
sudo sed -i '/10.13.37.209/d;/student : TTY/d' /var/log/auth.log
```

To re-run the lab from scratch, start again from **Setup**. On a VM, take a snapshot before you begin
(Module 04) so you can roll back cleanly.
