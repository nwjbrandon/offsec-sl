# Lab: Advanced Usage

Course: PEN-103 (Kali Linux Revealed) · Module 09 · Level 100 (KLCP)

## Goal

Turn the commands you already know into **scripts** and **pipelines**, on a machine you can safely
break. You will write bash scripts that take arguments and return meaningful exit codes, build
text-processing pipelines that pull answers out of a provided web log and auth log, switch a system
default with `update-alternatives`, reason about a `live-build` config tree, and finally combine all
of it into one report-generating script that you put on a schedule. Every exercise ends in a
concrete, checkable result: an exit code, an exact number, a program path, or a file your script
produced.

Everything is **local and self-contained**: a single Kali container on a private Docker network,
with the sample data baked in. The container needs the internet only once, at build time (to install
a couple of packages); the exercises themselves run fully offline. Nothing is published to your host,
and no command in this lab touches any machine you do not own.

## Requirements

- **Docker** with the Compose v2 plugin:
  ```bash
  docker --version
  docker compose version
  ```
  On Windows/macOS this means Docker Desktop; on Linux, Docker Engine.
- **Outbound internet access at build time only** (the Dockerfile installs `nano`, `vim`, `cron`
  and a few utilities). After the image is built you can run the exercises offline.
- About **1 GB of disk** (Kali base image + extras) and ~512 MB RAM.
- A text file on your host, `findings.txt`, where you record each answer as you go (create it
  yourself).

> **Kali VM fallback.** If you prefer, run every command in a Kali **VM** from Module 04 instead of
> the container. Copy the `data/` directory from this lab into the VM and skip the `docker` lines.
> The scripting and text-processing commands are identical. Snapshot the VM first so you can roll
> back after the customisation exercise.

## Setup

From this `lab/` directory:

```bash
./setup.sh
```

That builds the image, starts the container, and checks the sample data is present. Then enter it:

```bash
docker exec -it pen103-m09-kali bash
```

By hand instead of the script:

```bash
docker compose up -d --build
docker exec -it pen103-m09-kali bash
```

Inside, your workspace is `/root/lab` and the provided data is in `/root/lab/data`:

```bash
cd /root/lab
ls data/
# access.log  auth.log  live-build-config/
```

> **Where to write your scripts.** Create your scripts in `/root/lab` (for example
> `/root/lab/count.sh`), `chmod +x` them, and run them with `./count.sh`. The `data/` directory is
> your read-only input — do not edit the provided logs; your scripts should read them.

> **Reproducibility / pinning.** The Dockerfile builds `FROM kalilinux/kali-rolling:latest`. Because
> Kali is a *rolling* release, `latest` moves over time. For a run you can reproduce exactly, record
> and pin the digest you pulled:
> ```bash
> docker image inspect --format '{{index .RepoDigests 0}}' kalilinux/kali-rolling:latest
> # -> kalilinux/kali-rolling@sha256:<hash>  ; put that in the Dockerfile's FROM line
> ```
> The sample data (`data/`) is fixed, so the numeric answers in the exercises do **not** move even
> though package versions might.

## Network diagram

```
  Your host machine (Windows / macOS / Linux)
  +-------------------------------------------------------------+
  |  Docker Engine                                              |
  |                                                             |
  |   private bridge network  pen103-m09-net                    |
  |   +-----------------------------------------------------+   |
  |   |  Container: pen103-m09-kali   (hostname kali-adv)   |   |
  |   |  image: built FROM kalilinux/kali-rolling (pinned)  |   |
  |   |  PID 1: sleep infinity    (you use: docker exec)    |   |
  |   |                                                     |   |
  |   |  /root/lab          <- your scripts                 |   |
  |   |  /root/lab/data     <- access.log, auth.log,        |   |
  |   |                        live-build-config/           |   |
  |   +-----------------------------------------------------+   |
  |         ^  docker exec -it ... bash                         |
  +---------|---------------------------------------------------+
            |
         you, at a terminal   (no ports published to the host;
                               internet used only at build time)
```

## Exercises

Record each answer in `findings.txt` on your host as you go. "Success condition" is how you know you
got it right. All commands run **inside** the container (`/root/lab`) unless they start with
`docker`. Do the exercises **in order** — later ones build on earlier ones. Do not read `answers/`
until you have attempted all seven.

### Exercise 1 — Your first script: shebang, variable, argument (warm-up)

Write `/root/lab/greet.sh` that takes one argument — a name — and prints `Hello, <name>! Today is
<date>` where `<date>` is today's date in `YYYY-MM-DD` form (use command substitution with `date
+%F`). Make the script executable and run it as `./greet.sh Kali`.

- **Success condition:** `findings.txt` contains the script's exact output for `./greet.sh Kali`, and
  you confirm (and record) that the script's exit code afterwards is `0` (`echo $?`). The script must
  begin with a `#!/usr/bin/env bash` shebang and must use `"$1"` (not a hard-coded name).

### Exercise 2 — Validate input and return exit codes

Write `/root/lab/count.sh` that takes exactly one argument (a path) and prints how many lines that
file has. It must:

- print a usage message to **stderr** and `exit 2` if the number of arguments is not exactly 1;
- print an error to stderr and `exit 1` if the path is not an existing regular file;
- otherwise print `<path> has <N> lines` and exit 0.

- **Success condition:** `findings.txt` records the output **and** exit code for all three cases:
  (a) `./count.sh data/access.log`, (b) `./count.sh` with no argument, (c) `./count.sh /no/such/file`.
  The three exit codes must be `0`, `2`, `1` respectively, and case (a) must report the correct line
  count of `data/access.log`.

### Exercise 3 — Loop over a file with a function

Write `/root/lab/classify.sh` that reads `data/access.log` line by line (use `while read -r`) and, for
each request, prints the status code followed by `OK` if the code is `200` or `ATTN` otherwise. Put
the OK/ATTN decision in a **function** that takes the status code as its argument. Then, using your
script's output (pipe it into `grep -c`), record how many requests were `ATTN`.

- **Success condition:** `findings.txt` records the number of `ATTN` lines your script produced for
  `data/access.log`, and that number equals the count of non-200 responses in the log. The decision
  must live in a shell function, and the file must be read with `while read -r`, not `for line in
  $(cat ...)`.

### Exercise 4 — Top talkers: a text-processing pipeline

Without writing a script — build a **single pipeline** on the command line — answer these from
`data/access.log`:

1. The client IP that made the **most** requests, and how many.
2. The count of each **HTTP status code** (200 / 401 / 404), highest first.

Use the `… | sort | uniq -c | sort -rn` pattern, and `awk`/`cut` to select the right field (the IP
is field 1; the status code is field 9).

- **Success condition:** `findings.txt` records (a) the top IP and its exact request count, and (b)
  the three status codes with their exact counts. Include the one-line pipeline you used for each.

### Exercise 5 — Field extraction with awk, and switch a default with update-alternatives

Part A — parsing. From `data/auth.log`:

1. Count the total number of `Failed password` lines.
2. Produce a table of **source IP → number of failed attempts**, highest first, using `grep` to find
   the failed lines and `grep -oE`/`awk` to pull the IP after `from`.

Part B — customisation. The container has both `nano` and `vim` installed.

3. Show which program the generic `editor` command currently points to (`update-alternatives
   --query editor` or `--config editor`).
4. Switch the default `editor` to the other one and **prove** the change by resolving the symlink
   (`readlink -f "$(command -v editor)"`).

- **Success condition:** `findings.txt` records (a) the total `Failed password` count, (b) the
  per-source-IP table (the busiest source and its count must be correct), (c) the `editor` target
  before and after the switch, with the resolved path proving the switch took effect.

### Exercise 6 — Read a live-build config tree (conceptual)

Explore `data/live-build-config/` — a trimmed, illustrative Kali `live-build` configuration (you will
**not** build an ISO). Answer, from reading the files:

1. Which **five packages** would be added to the custom image, and which file lists them?
2. There are two **hooks**. In one sentence each, state what each hook changes in the built image,
   and explain *when* (at build time or at boot) that change happens.
3. In `auto/config`, which **archive areas** are enabled for the build?

- **Success condition:** `findings.txt` records the five package names and the file that lists them,
  a one-sentence description of each of the two hooks (and that hooks run *during the build*, inside
  the image's chroot), and the archive-areas string from `auto/config`.

### Exercise 7 — Capstone: a scheduled log-report script

Combine everything. Write `/root/lab/report.sh` that takes **one argument** — the path to a web access
log — and writes a report to **stdout** containing, clearly labelled:

- the total number of requests;
- the top 3 client IPs with their request counts;
- the count of each HTTP status code;
- a line flagging any single IP responsible for **all** of the `401` responses (a possible
  brute-force source), naming that IP — or stating that no single IP owns all the 401s.

It must start with `#!/usr/bin/env bash` and `set -euo pipefail`, validate that it received exactly
one argument that is a readable file (reuse your Exercise 2 pattern, exit non-zero on misuse), and use
functions and pipelines internally. Run it as `./report.sh data/access.log > report.txt`.

Then **schedule** it with `cron` so it runs every 15 minutes writing to a timestamped file (you do
not need to wait for it to fire — adding and reading back the crontab entry is enough). Start the
cron daemon first with `service cron start`.

- **Success condition:** `findings.txt` (or the attached `report.txt`) shows a report for
  `data/access.log` with the correct total request count, the correct top-3 IPs and counts, the
  correct per-status-code counts, and a correctly identified single IP that owns **all** four `401`
  responses. Running `./report.sh` with no argument (or a bad path) exits non-zero. `crontab -l`
  shows your scheduled entry running every 15 minutes.

## Teardown / reset

From this `lab/` directory, on your host:

```bash
./teardown.sh            # stops and removes the container + private network
# or, to also delete the locally built image:
./teardown.sh --purge
```

Everything you created lived inside the container, so teardown removes all of it. To start fresh
without a full rebuild, just run `./setup.sh` again. If you used the Kali VM fallback instead,
restore the snapshot you took before Exercise 5 to undo the `update-alternatives` change and the
crontab entry.
