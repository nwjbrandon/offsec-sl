# Lab: Linux Privilege Escalation — enumerate a misconfigured host and escalate to root

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 14 · Level 200 (OSCP)

## Goal

You have a foothold as the unprivileged user **`student`** on a single, deliberately-misconfigured
Linux host (`pen200-m14-target`, hostname `debian-fileserver`). Your objective is **root**, proven by
reading the root-only flag:

```
/root/flag.txt      mode 600, owned root:root     ->  PEN200-M14-ROOT{...}
```

Along the way you will also recover the intermediate user flag `/home/devops/user.txt`
(`PEN200-M14-USER{...}`). The host contains **six** independent escalation-relevant findings; several
lead all the way to root on their own. You will enumerate them, exploit the ones that work locally,
and *identify* (not run) the two that only make sense off-container.

This lab is **local, legal and self-contained**: one unprivileged Docker container on a private
network, SSH published to loopback only. Point your tools at this container and nothing else, ever.

| # | Exercise | What it proves | Success condition |
|---|----------|----------------|-------------------|
| 1 | Enumeration | You can map a host's escalation surface | A findings file listing ≥5 vectors with evidence |
| 2 | SUID / SGID & capabilities | Abuse owner-privilege binaries | Root shell via a SUID binary **and** via a capability; read the flag |
| 3 | sudo misconfiguration | GTFOBins shell-escape under sudo | Root shell via the sudo rule; read the flag |
| 4 | Cron & writable files | Turn a root-run job into your code | A SUID root shell dropped by cron; read the flag |
| 5 | Credential / SSH-key harvest + chain | Pivot `student`→`devops`→root | Both `user.txt` and the root flag via the pivot chain |
| 6 | Kernel & NFS identification | Reason about unsafe-to-run vectors | Documented kernel CVE candidate(s) + the NFS root-squash explanation |
| 7 | Capstone | End-to-end, unaided | Root flag from a clean start + a vector report with fixes |

## Requirements

- **Docker** with the Compose v2 plugin:
  ```bash
  docker --version
  docker compose version
  ```
- About **700 MB disk** (one Ubuntu-based image) and ~512 MB RAM free. No `--privileged`, no added
  capabilities, no host networking.
- Internet is needed **once**, only to pull the base image and (optionally) to download `linpeas.sh`.
  All exercises then run offline.
- A text editor on your host for your deliverable, `privesc-notes.md`. Record each finding with the
  exact command that produced it.

## Setup

From this `lab/` directory:

```bash
./setup.sh
```

By hand:

```bash
docker compose up -d --build
docker compose ps                 # pen200-m14-target should be "Up"
```

Get your foothold shell (unprivileged `student`):

```bash
docker exec -it -u student pen200-m14-target bash
# student@debian-fileserver:~$  id    ->  uid=1000(student) ...
```

The SSH service (used in Exercise 5) is published to **loopback only** on `127.0.0.1:2222`:

```bash
ssh devops@127.0.0.1 -p 2222      # once you have harvested devops' password or key
```

> **Reproducibility / pinning.** The image is built `FROM ubuntu:22.04`. The `22.04` tag moves over
> time; for a byte-for-byte reproducible build, pin a digest in `Dockerfile` (there is a commented
> example), e.g. find it with:
> ```bash
> docker image inspect --format '{{index .RepoDigests 0}}' ubuntu:22.04
> ```

> **Why this is safe and inert.** Every weakness is intentional and confined to the container: the
> SUID/sudo/cron/capability bugs act only inside it, the leaked SSH key is generated at build and
> authorises only the lab's own `devops` account, the NFS `no_root_squash` is a *text file*
> (`/etc/exports`) with no server behind it, and the "kernel" is an inventory note — a container
> shares the host kernel, so **no kernel exploit is run in this lab**. Nothing listens off loopback.

## Network diagram

```
  Your host machine
  +-----------------------------------------------------------------------------+
  |  docker exec -u student ...  ---> foothold shell on the target               |
  |  ssh devops@127.0.0.1:2222   ---> pivot (loopback only)                      |
  |                                                                             |
  |  Docker Engine                                                              |
  |    private bridge network: pen200-m14-net                                   |
  |    +--------------------------------------------------------------------+   |
  |    | pen200-m14-target   (hostname debian-fileserver, UNPRIVILEGED)     |   |
  |    |   user student (uid 1000)  <- you start here                       |   |
  |    |   user devops  (uid 1001)  <- pivot target                         |   |
  |    |   root         (uid 0)     <- objective: /root/flag.txt (600)      |   |
  |    |                                                                    |   |
  |    |   Vectors baked in:                                                |   |
  |    |     1 SUID find           4 world-writable cron script             |   |
  |    |     2 cap_setuid python   5 leaked devops password + SSH key       |   |
  |    |     3 sudo less (GTFO)      + custom SUID netcheck (PATH hijack)    |   |
  |    |     6 /opt/notes kernel note + /etc/exports no_root_squash (ID only)|   |
  |    +--------------------------------------------------------------------+   |
  |                                                                             |
  |  In scope: THIS container only. Internet/LAN/public IPs are OUT of scope.   |
  +-----------------------------------------------------------------------------+
```

## Exercises

Do them in order; each reinforces the last, and the capstone combines all of them. Work from the
foothold shell (`docker exec -it -u student pen200-m14-target bash`) unless a step says otherwise.
Record every finding — with the exact command — in `privesc-notes.md` on your host. Do not read
`answers/` until you have attempted all seven.

### Exercise 1 — Enumerate the escalation surface

Without exploiting anything yet, build a complete picture of how you might escalate. Run the manual
enumeration (at minimum: `id`, `sudo -l`, the SUID and SGID `find`, `getcap -r /`, the cron files,
writable locations, and a sweep for credentials/keys). Optionally pull a **pinned** `linpeas.sh`
(see `content.md` §1), copy it in with `docker cp`, and compare its findings to yours.

- **Success condition:** `privesc-notes.md` lists **at least five** distinct candidate vectors, each
  with the command that revealed it and a one-line note on how it might be abused (SUID binary, a
  capability, a sudo rule, a writable cron script, a leaked credential/key, a kernel/NFS note).

### Exercise 2 — SUID/SGID and capability abuse

Escalate to root **two different ways** using owner-privilege binaries:

1. via a SUID-root binary that appears in your Exercise 1 list (use GTFOBins for the exact escape),
   and
2. via a binary carrying a POSIX capability that lets it change its UID.

Then, for a third path, abuse the custom SUID helper that resolves a command through `PATH`.

- **Success condition:** you obtain a shell with `euid=0` through **both** a SUID binary and a
  capability, and read `/root/flag.txt`. Your notes record the GTFOBins technique for each and why
  the SUID-`PATH` hijack needed the binary's own `setuid(0)`.

### Exercise 3 — sudo misconfiguration (GTFOBins)

Use `sudo -l` to find exactly what `student` may run as root, then use the GTFOBins *Sudo* entry for
that program to break out to a root shell.

- **Success condition:** you obtain a root shell via the permitted `sudo` command and read
  `/root/flag.txt`. Your notes name the program, quote the `sudoers` line, and give the shell-escape
  used.

### Exercise 4 — Cron and writable files

Find the task root's cron runs every minute and the permission mistake on what it executes. Modify
that resource so the next run leaves you a reliable root path (a SUID shell is cleanest), wait for the
cron window, and use it.

- **Success condition:** a root-owned **SUID** shell (e.g. `/tmp/rootbash`) exists, created by root's
  cron as a result of your edit, and running it (`-p`) gives `euid=0` and reads `/root/flag.txt`.
  Your notes show the before/after permissions and the line you added.

### Exercise 5 — Credential / SSH-key harvesting and the pivot chain

Not every path is a direct jump to root. Harvest the credentials and SSH private key that the host
leaks for the `devops` account, use them to become `devops` (via `su` **or** SSH on `127.0.0.1:2222`),
read the user flag, then escalate from `devops` to root using that account's own sudo rule.

- **Success condition:** `privesc-notes.md` records the two locations the `devops` secrets leaked
  from, the contents of `/home/devops/user.txt` (`PEN200-M14-USER{...}`), and a final root shell
  reached **through the devops pivot** that reads `/root/flag.txt`.

### Exercise 6 — Identify the kernel and NFS vectors (no exploitation)

Two findings must not be exploited in this container. Using the on-host evidence
(`uname -a`, `/etc/os-release`, `/opt/notes/system-build.txt`, and `/etc/exports`), *identify* them
and explain the privilege model, without running anything.

- **Success condition:** your notes state (a) the kernel/distro version from the build note and **at
  least one named local-root CVE candidate** that version suggests, with a one-line reason you would
  not run it here (shared host kernel); and (b) the exact `no_root_squash` line from `/etc/exports`
  plus a 2–3 line explanation of how a remote root would abuse it (mount, drop SUID binary, execute).

### Exercise 7 — Capstone: unaided escalation and a vector report

Reset the lab (`./teardown.sh && ./setup.sh`) so nothing you dropped earlier remains. From a clean
`student` foothold, escalate to root by **any single path** of your choice, from enumeration to flag,
without looking at your earlier notes for that path. Then write the report an engagement would need.

- **Success condition:** `privesc-notes.md` ends with (a) the full command trail of one clean
  escalation from `student` to reading `/root/flag.txt`; (b) a table of **all six** findings with,
  for each, the vector, the evidence, and a **one-line remediation** (remove the SUID bit / tighten
  the sudo rule / fix the cron script permissions / rotate the key & stop shipping backups / patch
  the kernel / re-enable root_squash); and (c) the MITRE ATT&CK technique ID for at least three of
  them.

## Teardown

```bash
./teardown.sh            # stop and remove the container (docker compose down)
./teardown.sh --purge    # also delete the built image to reclaim disk
```

Your `privesc-notes.md` lives on your host, so teardown does not touch it — keep it as proof you
completed the module. Re-running `./setup.sh` always gives a clean, freshly-built target.
