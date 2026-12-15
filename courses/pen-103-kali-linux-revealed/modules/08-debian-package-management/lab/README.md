# Lab: Debian Package Management

Course: PEN-103 (Kali Linux Revealed) · Module 08 · Level 100 (KLCP)

## Goal

Drive Kali's package system end to end on a machine you can safely break: read the sources list,
refresh the index, search and inspect packages, install a named package and verify its exact
version, handle a raw `.deb`, freeze a package with a hold and a pin, repair a deliberately broken
package state, and confirm APT's signature-based chain of trust. Every exercise ends in a concrete,
checkable result (a version string, a status code, a policy line, an error message).

Everything is **local and self-contained**: a single Kali container on a private Docker network. The
only external traffic is the container downloading packages from the official Kali mirrors over the
signed repository — exactly as a real Kali install does. Nothing is published back to your host.

> **Why no systemd this time?** Unlike the Module 05 lab, package management does not need an init
> system, so this container is a plain `sleep infinity` box. That means it is **not** privileged and
> works in locked-down environments where Module 05's systemd container did not.

## Requirements

- **Docker** with the Compose v2 plugin:
  ```bash
  docker --version
  docker compose version
  ```
  On Windows/macOS this means Docker Desktop; on Linux, Docker Engine.
- **Outbound internet access** from the container to the Kali mirrors (`http.kali.org`). `apt` must
  be able to download; if you are fully offline these exercises cannot run.
- About **1.5 GB of disk** (Kali base image + the packages you install) and ~512 MB RAM.
- A text file on your host, `findings.txt`, where you record each answer as you go (create it
  yourself).

> **Kali VM fallback.** If you prefer, run every command in a Kali **VM** from Module 04 instead of
> the container. The commands are identical; just skip the `docker` lines and run the rest in a
> terminal. Snapshot the VM first so you can roll back after the "break" exercise.

## Setup

From this `lab/` directory:

```bash
./setup.sh
```

That builds the image, starts the container, and checks that `apt update` works. Then enter it:

```bash
docker exec -it pen103-m08-kali bash
```

By hand instead of the script:

```bash
docker compose up -d --build
docker exec -it pen103-m08-kali apt update     # confirm repos are reachable + signed
docker exec -it pen103-m08-kali bash
```

> **Reproducibility / pinning.** The Dockerfile builds `FROM kalilinux/kali-rolling:latest`. Because
> Kali is a *rolling* release, `latest` moves over time, and so do the package versions you will see.
> For a run you can reproduce exactly, record and pin the digest you pulled:
> ```bash
> docker image inspect --format '{{index .RepoDigests 0}}' kalilinux/kali-rolling:latest
> # -> kalilinux/kali-rolling@sha256:<hash>  ; put that in the Dockerfile's FROM line
> ```
> Because versions move, success conditions below are written as "whatever version you see" plus a
> check that it is consistent — not hard-coded version numbers.

## Network diagram

```
  Your host machine (Windows / macOS / Linux)
  +-------------------------------------------------------------+
  |  Docker Engine                                              |
  |                                                             |
  |   private bridge network  pen103-m08-net                    |
  |   +-----------------------------------------------------+   |
  |   |  Container: pen103-m08-kali   (hostname kali-pkg)   |   |
  |   |  image: built FROM kalilinux/kali-rolling (pinned)  |   |
  |   |  PID 1: sleep infinity    (you use: docker exec)    |   |
  |   |                                                     |   |
  |   |  apt/dpkg  --------- outbound HTTPS/HTTP ----------> |   |  Kali mirrors
  |   |                                                     |   |  (http.kali.org)
  |   +-----------------------------------------------------+   |
  |         ^  docker exec -it ... bash                         |
  +---------|---------------------------------------------------+
            |
         you, at a terminal   (no ports published to the host)
```

## Exercises

Record each answer in `findings.txt` on your host as you go. "Success condition" is how you know you
got it right. All commands run **inside** the container unless they start with `docker`. Do the
exercises **in order** — later ones build on earlier ones. Do not read `answers/` until you have
attempted all eight.

### Exercise 1 — Read the sources and refresh the index (warm-up)

Before installing anything, understand where packages come from and prove the index is current.

1. Print the active repository configuration and identify the **suite** name and the **components**.
2. Refresh the package index and note how many packages are reported upgradable.

- **Success condition:** `findings.txt` records (a) the single `deb` line from `/etc/apt/sources.list`
  with the suite (`kali-rolling`) and its components identified, and (b) the final summary line from
  `apt update` showing the upgradable count. State in one sentence what `apt update` changed on the
  system (and what it did **not**).

### Exercise 2 — Inspect a package without installing it

Pick the package **`tree`** (you will install it next). Using only inspection commands:

1. Show its repository metadata and record the **candidate version** APT would install.
2. Confirm it is **not yet installed** on this system.

- **Success condition:** `findings.txt` shows the candidate version from `apt show tree` (or
  `apt-cache policy tree`), and the output of a `dpkg` query that proves `tree` is currently **not
  installed**. Note which command read the *repository* and which read the *local database*.

### Exercise 3 — Install a package and verify its exact version

Install **`tree`**, then prove it is installed and record its exact version two different ways.

- **Success condition:** `findings.txt` contains (a) the version reported by the program itself
  (`tree --version`) and (b) the `Version:` line from `dpkg -s tree`, and the two agree. Also record
  the full path of the installed binary using a `dpkg` query (not `which`).

### Exercise 4 — Inspect and install a raw `.deb`

Without installing it yet, fetch the **`cowsay`** package as a `.deb` file, examine it, then install
it from that file.

1. Download the `.deb` into a working directory (do **not** install during the download step).
2. Read its control metadata and list the files it would install — from the `.deb`, before
   installing.
3. Install it from the local `.deb`, then make the system consistent if anything was missing.

- **Success condition:** `findings.txt` records the `.deb` filename, one line from its control
  metadata (e.g. its `Depends:` or `Maintainer:`), one path from its file listing, and a final
  `dpkg -s cowsay` showing status `install ok installed`. Note which command inspected the `.deb`
  read-only and which one actually installed it.

### Exercise 5 — Hold and pin a package, and verify

Protect two packages from change, each a different way.

1. Put a **hold** on `tree` so upgrades skip it, and list the held packages to confirm.
2. Create an APT **pin** for `cowsay` in `/etc/apt/preferences.d/` and verify the pin priority is in
   effect.

- **Success condition:** `findings.txt` shows (a) `tree` appearing in `apt-mark showhold` output, and
  (b) `apt-cache policy cowsay` reporting your pin priority on the pinned version. In one sentence
  each, say what a *hold* does and what a *pin* does differently.

### Exercise 6 — Repair a deliberately broken package

Create a broken package state, confirm it, diagnose it, then repair it.

1. Run the provided helper to break a package:
   ```bash
   /opt/break-package.sh        # unpacks 'sl' without configuring it
   ```
2. Find the broken package in the dpkg listing and identify its two-letter status code.
3. Return it to a healthy, configured state.

- **Success condition:** `findings.txt` records (a) the broken status code before the fix (expect
  something other than `ii`), (b) the exact command you used to repair it, and (c) `dpkg -l sl`
  afterwards showing status `ii`. State which part of installation was missing while the package was
  broken.

### Exercise 7 — Confirm the chain of trust, and the error when it is missing

Prove that APT verifies repositories, then see what happens when a repository cannot be verified.

1. Show that the Kali signing key is present (which package provides it) and that a normal
   `apt update` completes **without** any signature warning.
2. Add a throwaway, **unsigned** repository line to a file in `/etc/apt/sources.list.d/` that points
   at a suite with no matching key, run `apt update`, and capture the error.
3. **Remove** your throwaway line and confirm `apt update` is clean again.

- **Success condition:** `findings.txt` contains (a) the `kali-archive-keyring` status line proving
  the key package is installed, (b) the verbatim error APT prints for the unsigned repo (it will
  mention `NO_PUBKEY` and/or "is not signed"), and (c) a final clean `apt update` after you remove
  the line. Explain in one sentence why this error is APT working correctly, not a bug to silence.

### Exercise 8 — Clean up and inventory (combines everything)

Undo your changes the proper way and leave a tidy, documented system state.

1. Release the hold on `tree` and remove your `cowsay` pin file.
2. **Purge** `cowsay` and `sl` (remove their config too), then run `autoremove --purge` to drop any
   now-unused auto-installed dependencies.
3. Produce a short inventory proving the cleanup: that `cowsay` and `sl` are gone (or only `rc`),
   that `tree` is no longer held, and that no package is left in a broken (`iU`/`iF`) state.

- **Success condition:** a results block in `findings.txt` that shows: `apt-mark showhold` now empty;
  the pin file gone; `dpkg -s cowsay` / `dpkg -s sl` reporting not-installed (or `rc`); and a
  `dpkg -l` filter demonstrating **no** packages remain with a status other than `ii`. This block is
  your deliverable.

## Teardown

When you are finished, remove the container and its network (this deletes every package change you
made):

```bash
./teardown.sh            # or:  docker compose down
```

To also delete the locally built image and reclaim the disk:

```bash
./teardown.sh --purge    # or:  docker compose down && docker rmi pen103-m08-kali:local
```

Using a Kali VM instead of Docker? Roll back to the snapshot you took before Exercise 6, or undo by
hand: `apt-mark unhold tree`, delete `/etc/apt/preferences.d/99-pin-*`, `apt purge cowsay sl`,
`apt autoremove --purge`, and remove any file you added under `/etc/apt/sources.list.d/`.
