# Lab: About Kali Linux — inspect what makes Kali *Kali*

Course: PEN-103 (Kali Linux Revealed) · Module 02 · Level 100 (KLCP)

## Goal

Run a real Kali Linux system **on your own machine** and prove, from the system itself, what
distinguishes Kali from plain Debian: where it gets its software (**repositories**), how its tools
are packaged for bulk install (**metapackages**), which metapackages are already installed, and what
**version** of Kali and of individual tools you are running. By the end you will be able to produce a
short "distro profile" of any Kali host.

Everything here is **local and self-contained**: you only ever touch a container you created. The
one difference from Module 01 is that this lab runs `apt update`, so the container needs **outbound
internet access** to reach Kali's package mirrors. It never exposes any inbound service.

## Requirements

- **Docker** with the Compose v2 plugin. Check with:
  ```bash
  docker --version
  docker compose version
  ```
  On Windows/macOS this means Docker Desktop; on Linux, Docker Engine. If you would rather use a
  **Kali virtual machine** from kali.org instead of Docker, that works too — boot it, open a
  terminal, and skip the `docker` lines below. Every exercise command is identical inside a Kali VM
  (prefix admin commands with `sudo` there if you are not root).
- About **1 GB of disk** for the Kali rolling image, a few hundred MB of RAM, and a working internet
  connection for `apt update`.
- A text editor on your host to record answers in a `findings.txt` (create it yourself).

## Setup

From this `lab/` directory:

```bash
./setup.sh
```

The script pulls the pinned Kali image, starts the container, and prints the command to enter it. By
hand:

```bash
docker compose up -d
docker compose ps                         # "pen103-m02-kali" should show "running"
docker exec -it pen103-m02-kali bash      # drop into a shell inside Kali
```

You now have a shell **inside Kali** (usually as `root`). Type `exit` to leave; the container keeps
running until you tear it down.

> **Reproducibility / pinning.** The compose file pins `kalilinux/kali-rolling:latest`. Because Kali
> is a *rolling* release, `latest` moves over time. For a run you can reproduce exactly, record the
> digest you pulled and pin that:
> ```bash
> docker image inspect --format '{{index .RepoDigests 0}}' kalilinux/kali-rolling:latest
> # -> kalilinux/kali-rolling@sha256:<hash>  ; put that in docker-compose.yml's "image:"
> ```

## Environment diagram

```
  Your host machine (Windows / macOS / Linux)
  +----------------------------------------------------+
  |  Docker Engine                                     |
  |   +--------------------------------------------+   |
  |   |  Container: pen103-m02-kali                |   |
  |   |  image: kalilinux/kali-rolling (pinned)    |   |
  |   |  running: sleep infinity                   |   |
  |   |  no inbound ports, no volumes              |   |
  |   +--------------------------------------------+   |
  |         ^  docker exec -it ... bash                |
  |         |                        | apt update      |
  +---------|------------------------|-----------------+
            |                        v
      you, at a terminal     Kali package mirrors (outbound only)
```

## Exercises

Record each answer in `findings.txt` on your host as you go. "Success condition" is how you know you
got it right. Do not look at `answers/` until you have attempted all of them. Everything you need is
in this module's `content.md`.

### Exercise 1 — Start Kali and confirm its version (warm-up)

Bring the container up, confirm Docker reports it running, then from inside confirm this is Kali and
read its release/version and codename from the system itself (two different sources).

- **Success condition:** `findings.txt` contains (a) the `docker compose ps` line showing
  `pen103-m02-kali` as `running`/`Up`, (b) the distro `PRETTY_NAME` and `ID`, and (c) the Kali
  release and codename — each value tied to the file or command that produced it.

### Exercise 2 — List the repository sources

Determine exactly where this system installs software from. Find the active repository line(s),
record the **mirror URL**, the **suite** (branch) and all the **components** on that line, and check
whether any extra repository files are present beyond Kali's default.

- **Success condition:** `findings.txt` records the full `deb` line, broken into mirror / suite /
  components, names the file(s) it came from, and states whether `/etc/apt/sources.list.d/` contains
  any additional repositories.

### Exercise 3 — Verify repository trust (signing key)

Kali only trusts its repositories because their indexes are cryptographically signed. Confirm the
package that provides Kali's archive signing key is installed, and locate the keyring file on disk.

- **Success condition:** `findings.txt` records the keyring **package name** with its installed
  status/version, and the **path** of the keyring file, each tied to the command used.

### Exercise 4 — Refresh the index and enumerate Kali's metapackages

Refresh the package index, then list Kali's **scope** metapackages (the `kali-linux-*` family) and
count how many **category** metapackages (the `kali-tools-*` family) exist.

- **Success condition:** `findings.txt` lists the `kali-linux-*` metapackages with their one-line
  descriptions, and gives a count of `kali-tools-*` metapackages, each with the command used. (If
  `apt update` fails on signatures, fix that first — see Exercise 3.)

### Exercise 5 — Prove a metapackage is (almost) empty

Pick one scope metapackage (e.g. `kali-linux-default`) and show that it installs almost nothing
itself and that its real effect is its dependency list. Report its own installed size and **count**
how many packages it directly depends on.

- **Success condition:** `findings.txt` records the metapackage's own `Installed-Size` (tiny) and
  the number of packages in its `Depends:` list (large), with the commands used — and a one-sentence
  explanation, in your own words, of why those two numbers together define a "metapackage".

### Exercise 6 — Report which metapackages are installed

Determine which `kali-linux-*` / `kali-tools-*` metapackages are **already installed** on this
particular system (as opposed to merely available). Then pick any one security tool, check whether
it is installed, and if so report its upstream version.

- **Success condition:** `findings.txt` lists the installed kali metapackage(s) with status `ii`,
  and records one tool's installed-or-not state plus its version if installed — each tied to the
  command used. Note in one line whether the base image is "minimal" based on what you found.

### Exercise 7 — Build a Kali distro profile (combines everything)

Without re-opening the earlier exercises, write a compact "Kali distro profile" block in
`findings.txt`, each item on its own line with the command beside it:

1. Distribution and release/version (one line).
2. Debian lineage — the field/value that proves it.
3. Repository: mirror URL, suite, and components.
4. Repository trust: keyring package present (yes/no).
5. Installed kali metapackage(s).
6. One category metapackage of your choice and how many packages it would install.
7. One-sentence verdict: is this host a minimal Kali or a full tool set, and why.

- **Success condition:** all seven lines are present, each value is correct for your running
  container, and each line names the command that produced it. This block is your deliverable.

## Teardown

When finished, remove the container:

```bash
./teardown.sh            # or:  docker compose down
```

To also delete the downloaded Kali image and reclaim disk:

```bash
./teardown.sh --purge    # or:  docker compose down && docker rmi kalilinux/kali-rolling:latest
```

Using a Kali VM instead of Docker? Just power it off (and delete the VM if you want the space back).
