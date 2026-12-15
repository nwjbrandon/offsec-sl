# Lab: Introduction — run Kali locally and get oriented

Course: PEN-103 (Kali Linux Revealed) · Module 01 · Level 100 (KLCP)

## Goal

Get a real Kali Linux system running **on your own machine** and prove you can orient yourself on
it: identify the operating system, the kernel, your shell, your user, and move around the
filesystem. By the end you will be able to answer "what is this box and who am I on it?" — the first
question anyone asks on an unfamiliar Linux host.

Everything here is **local and self-contained**. No targets, no network services, no internet access
needed after the one image download. You are only ever touching a container you created.

## Requirements

- **Docker** with the Compose v2 plugin. Check with:
  ```bash
  docker --version
  docker compose version
  ```
  On Windows or macOS this means Docker Desktop; on Linux, Docker Engine. If you would rather use a
  **Kali virtual machine** instead of Docker, that works too — download the official Kali VM image
  from kali.org, boot it, open a terminal, and skip the `docker` lines below. Every exercise command
  is identical inside a Kali VM.
- About **1 GB of disk** for the Kali rolling image and a few hundred MB of RAM.
- A text editor on your host to record your answers in `findings.txt` (create it yourself).

## Setup

From this `lab/` directory:

```bash
./setup.sh
```

That script pulls the pinned Kali image, starts the container, and prints the command to enter it.
If you prefer to do it by hand:

```bash
docker compose up -d
docker compose ps                     # "pen103-m01-kali" should show "running"
docker exec -it pen103-m01-kali bash  # drop into a shell inside Kali
```

You now have a shell **inside Kali**. Your prompt will change (e.g. to a `#`). Type `exit` to leave
the container at any time; it keeps running until you tear it down.

> **Reproducibility / pinning.** The compose file pins `kalilinux/kali-rolling:latest`. Because Kali
> is a *rolling* release, `latest` moves over time. For a run you can reproduce exactly, record the
> digest you actually pulled and pin that:
> ```bash
> docker image inspect --format '{{index .RepoDigests 0}}' kalilinux/kali-rolling:latest
> # -> kalilinux/kali-rolling@sha256:<hash>  ; put that in docker-compose.yml's "image:"
> ```

## Environment diagram

```
  Your host machine (Windows / macOS / Linux)
  +-------------------------------------------------+
  |  Docker Engine                                  |
  |   +-----------------------------------------+   |
  |   |  Container: pen103-m01-kali             |   |
  |   |  image: kalilinux/kali-rolling (pinned) |   |
  |   |  running: sleep infinity                |   |
  |   |  no published ports, no volumes         |   |
  |   +-----------------------------------------+   |
  |         ^  docker exec -it ... bash             |
  +---------|---------------------------------------+
            |
         you, at a terminal
```

## Exercises

Record each answer in a `findings.txt` on your host as you go. "Success condition" is how you know
you got it right. Do not look at `answers/` until you have attempted all six.

### Exercise 1 — Start Kali and confirm it is running (warm-up)

Bring the container up and confirm Docker reports it as running.

- **Success condition:** `docker compose ps` lists `pen103-m01-kali` with state `running` (or
  `Up`). Record that one line in `findings.txt`.

### Exercise 2 — Report the kernel version

From inside the Kali shell, find the kernel **release/version** string and the CPU **architecture**.

- **Success condition:** `findings.txt` contains a kernel version string (looks like
  `6.x.x-kaliN-amd64`) and an architecture (e.g. `x86_64`), each produced by a command you can name.

### Exercise 3 — Identify the operating system / distribution

Prove, from a file on the system itself, that this box is **Kali** and that Kali is **Debian-based**.

- **Success condition:** `findings.txt` records the distro's `PRETTY_NAME`, its `ID`, and the field
  whose value is `debian` that proves the Debian lineage. Name the file these came from.

### Exercise 4 — Identify your user and your shell

Determine **who you are** (username and numeric UID) and **which shell** is configured for you.
Note whether you are the all-powerful `root` account and how you can tell.

- **Success condition:** `findings.txt` records your username, your UID number, whether that UID
  makes you root, and the path of your configured shell — each tied to the command that produced it.

### Exercise 5 — Navigate the filesystem

Starting from your home directory, print where you are, go to the system configuration directory,
confirm the OS-identification file from Exercise 3 lives there, then return home in a single command.

- **Success condition:** `findings.txt` shows your starting directory, the path you changed into,
  the listing confirming the file is present there, and the directory you landed in after returning
  home — with the command used at each step.

### Exercise 6 — Orientation report (combines everything)

Without re-opening the earlier exercises, write a short 5-line "host orientation" block in
`findings.txt` that answers, each on its own line, with the command beside it:

1. Kernel version
2. Distribution (pretty name) and its base family
3. Hostname of the machine
4. Current user and whether it is root
5. Current working directory

- **Success condition:** all five lines are present, each value is correct for your running
  container, and each line names the command that produced it. This block is your deliverable.

## Teardown

When you are finished, remove the container:

```bash
./teardown.sh            # or:  docker compose down
```

To also delete the downloaded Kali image and reclaim the disk:

```bash
./teardown.sh --purge    # or:  docker compose down && docker rmi kalilinux/kali-rolling:latest
```

A Kali VM instead of Docker? Just power it off (and delete the VM if you want the space back).
