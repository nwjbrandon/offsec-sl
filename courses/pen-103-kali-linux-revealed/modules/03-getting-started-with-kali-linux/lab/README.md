# Lab: Getting Started — command-line drills in Kali

Course: PEN-103 (Kali Linux Revealed) · Module 03 · Level 100 (KLCP)

## Goal

Build real muscle memory for the Linux command line on your **own** machine. You will navigate the
filesystem, read and search files, chain commands with pipes and redirection, and read and set
permissions — each exercise ending in a concrete, checkable result (a file you produced, a value you
retrieved, a permission you set).

Everything here is **local and self-contained**: a single Kali container and a practice directory
tree under `/root/pen103` that the setup script creates. No targets, no network services, nothing
outside your own container is ever touched.

## Requirements

- **Docker** with the Compose v2 plugin:
  ```bash
  docker --version
  docker compose version
  ```
  On Windows/macOS this means Docker Desktop; on Linux, Docker Engine. A **Kali VM** works too:
  boot it, open a terminal, copy `seed.sh` into it and run `bash seed.sh`, then skip the `docker`
  lines below — every exercise command is identical inside a VM.
- About **1.5 GB of disk** (Kali image + the practice tree) and a few hundred MB of RAM.
- A text editor on your host to keep your `findings.txt` answers (create it yourself).

## Setup

From this `lab/` directory:

```bash
./setup.sh
```

That pulls the pinned Kali image, starts the container, and seeds `/root/pen103`. Then enter it:

```bash
docker exec -it pen103-m03-kali bash
cd /root/pen103 && ls -R        # look around
```

By hand instead of the script:

```bash
docker compose up -d
docker exec -i pen103-m03-kali bash < seed.sh   # build the practice tree
docker exec -it pen103-m03-kali bash            # drop into a shell
```

> **The `man` exercise needs one extra step.** The minimal Kali base image ships without manual
> pages. If you want to do Exercise 3 with `man` (rather than `--help`), run this once inside the
> container (the only step that uses the internet): `apt update && apt install -y man-db less`.
> Every other exercise works offline on the base image.

> **Reproducibility / pinning.** The compose file pins `kalilinux/kali-rolling:latest`. Because Kali
> is a *rolling* release, `latest` moves over time. For a run you can reproduce exactly, record and
> pin the digest you pulled:
> ```bash
> docker image inspect --format '{{index .RepoDigests 0}}' kalilinux/kali-rolling:latest
> # -> kalilinux/kali-rolling@sha256:<hash>  ; put that in docker-compose.yml's "image:"
> ```

## Environment diagram

```
  Your host machine (Windows / macOS / Linux)
  +---------------------------------------------------+
  |  Docker Engine                                    |
  |   +-------------------------------------------+   |
  |   |  Container: pen103-m03-kali               |   |
  |   |  image: kalilinux/kali-rolling (pinned)   |   |
  |   |  running: sleep infinity                  |   |
  |   |                                           |   |
  |   |  Practice tree (created by seed.sh):      |   |
  |   |    /root/pen103/                          |   |
  |   |      notes/   logs/   configs/            |   |
  |   |      data/    scripts/                    |   |
  |   +-------------------------------------------+   |
  |         ^  docker exec -it ... bash               |
  +---------|-----------------------------------------+
            |
         you, at a terminal
```

## Exercises

Record each answer in a `findings.txt` on your host as you go. "Success condition" is how you know
you got it right. All commands run **inside** the container unless they start with `docker`. Do not
read `answers/` until you have attempted all seven. The practice tree is fixed, so the exact values
below are reproducible — if you need a clean slate, re-run `seed.sh`.

### Exercise 1 — Orient yourself and map the tree (warm-up)

From inside the container, confirm who you are and where you are, then list the whole practice tree.

- **Success condition:** `findings.txt` records (a) your username and whether the prompt character
  shows you are root, (b) the absolute path printed by `pwd` when you are in `/root/pen103`, and
  (c) the **number of regular files** contained anywhere under `/root/pen103`. Name the command you
  used for each.

### Exercise 2 — Navigation and hidden files

Starting from your home directory, change into `/root/pen103/notes` using a **relative** path (not
the full absolute path). List everything in it, including entries that a plain `ls` hides. Then
return to your home directory with a single command that takes no path argument.

- **Success condition:** `findings.txt` shows the relative `cd` command you used, the full listing
  of `notes/` including the hidden file's name, and the directory you landed in after returning
  home (proved with `pwd`).

### Exercise 3 — Read the manual to find a flag

Without guessing, determine the `ls` option that **sorts entries by modification time** (newest
first) and the option that appends a **human-readable** size. Use `man ls` (if you installed man
pages) or `ls --help`.

- **Success condition:** `findings.txt` names both flags and shows one `ls` command on
  `/root/pen103/data` that uses them together, plus the source you read to find them
  (`man ls` or `ls --help`).

### Exercise 4 — Search inside files with `grep`

A session token was logged in the practice logs. Find it. It has the form `KLCP-XXXX-XXXX`. Search
the `logs/` directory recursively so you also learn which file and line it is on.

- **Success condition:** `findings.txt` records the exact token value, the file it is in, and the
  line number — all produced by a single `grep` command whose flags you can explain.

### Exercise 5 — Find files by property

Using `find` on `/root/pen103`, answer two questions, each with one command:

1. Which file is **larger than 1 MB**?
2. Which file is **world-writable** (writable by "others")?

- **Success condition:** `findings.txt` gives the absolute path of each file and the exact `find`
  command (with its test flag) that located it.

### Exercise 6 — Build a report with a pipeline

The `logs/auth.log` file contains several `Failed password ... from <IP>` lines. Using a single
pipeline of `grep`, field extraction, `sort` and `uniq`, produce a count of failed attempts **per
source IP, sorted most-frequent first**, and save it to a new file `/root/pen103/report.txt` using
redirection.

- **Success condition:** `/root/pen103/report.txt` exists and its **first line** names the IP with
  the most failed attempts together with its count. `findings.txt` records the one-line pipeline you
  used and that top IP + count.

### Exercise 7 — Copy, protect a secret, and make a script runnable (combines everything)

Pull the module's skills together:

1. Make a new directory `/root/pen103/secure` and **copy** (do not move) `configs/secret.key` into
   it.
2. Lock the **copy** down so that **only its owner can read or write it** and no one else has any
   access. Verify the result with a long listing.
3. The script `scripts/hello.sh` is not currently executable. Give it execute permission **for the
   owner only**, then run it and capture its output.
4. Write a short `findings.txt` summary block: the copy's final permission string (from `ls -l`),
   its octal equivalent, the command that made the script runnable, and the line the script printed.

- **Success condition:** `ls -l /root/pen103/secure/secret.key` shows mode `-rw-------` (octal
  `600`); `ls -l /root/pen103/scripts/hello.sh` shows the owner `x` bit set; running the script
  prints its greeting; and the four-line summary block in `findings.txt` is complete and correct.
  This block is your deliverable.

## Teardown

When you are finished, remove the container (this also deletes the practice tree):

```bash
./teardown.sh            # or:  docker compose down
```

To also delete the downloaded Kali image and reclaim the disk:

```bash
./teardown.sh --purge    # or:  docker compose down && docker rmi kalilinux/kali-rolling:latest
```

Using a Kali VM instead of Docker? Delete the `/root/pen103` tree (`rm -rf /root/pen103`) or just
power the VM off (and delete it if you want the space back).
