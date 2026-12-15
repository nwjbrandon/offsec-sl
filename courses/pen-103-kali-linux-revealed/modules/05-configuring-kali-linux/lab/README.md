# Lab: Configuring Kali Linux

Course: PEN-103 (Kali Linux Revealed) · Module 05 · Level 100 (KLCP)

## Goal

Take a freshly-built Kali system and **configure it**: put an interface on a static address, turn a
service on and off, create a user with the right group memberships, set the timezone and keyboard,
personalize the shell, and — the theme that ties it all together — prove which changes **persist**
across a reboot and which do not. Every exercise ends in a concrete, checkable result (a value you
read back, a service state, a file that exists).

Everything is **local and self-contained**: a single Kali container on a private Docker network.
Nothing is published to your host or the internet — the SSH server you enable is reachable only from
inside the lab network. You are root inside the container, so you can break things freely and reset
with a teardown.

> **Why a real init system?** This module is about services and system settings, so the container
> runs **systemd as PID 1**. That means `systemctl`, `nmcli` and `timedatectl` behave exactly as on
> a real Kali install — unlike a plain `sleep infinity` container where `systemctl` would fail.

## Requirements

- **Docker** with the Compose v2 plugin:
  ```bash
  docker --version
  docker compose version
  ```
  On Windows/macOS this means Docker Desktop; on Linux, Docker Engine.
- The ability to run a **privileged** container (needed for systemd). Docker Desktop allows this by
  default. If your environment forbids privileged containers (some locked-down hosts do), use a
  **Kali VM** from Module 04 instead: boot it, open a terminal, and run every exercise command
  exactly as written — skip only the `docker` lines. This is the honest fallback the systemd
  requirement forces, and it is in no way second-best; a VM is the most faithful environment of all.
- About **2 GB of disk** (Kali image + installed packages) and ~512 MB RAM.
- A text file on your host, `findings.txt`, where you record each answer as you go (create it
  yourself).

## Setup

From this `lab/` directory:

```bash
./setup.sh
```

That builds the image, starts the container, and waits for systemd to boot. Then enter it:

```bash
docker exec -it pen103-m05-kali bash
```

By hand instead of the script:

```bash
docker compose up -d --build
# wait a few seconds for systemd, then:
docker exec -it pen103-m05-kali systemctl is-system-running   # expect: running or degraded
docker exec -it pen103-m05-kali bash
```

> **Reproducibility / pinning.** The Dockerfile builds `FROM kalilinux/kali-rolling:latest`. Because
> Kali is a *rolling* release, `latest` moves over time. For a run you can reproduce exactly, record
> and pin the digest you pulled:
> ```bash
> docker image inspect --format '{{index .RepoDigests 0}}' kalilinux/kali-rolling:latest
> # -> kalilinux/kali-rolling@sha256:<hash>  ; put that in the Dockerfile's FROM line
> ```

## Network diagram

```
  Your host machine (Windows / macOS / Linux)
  +-------------------------------------------------------------+
  |  Docker Engine                                              |
  |                                                             |
  |   private bridge network  pen103-m05-net  172.28.5.0/24     |
  |   gateway 172.28.5.1                                        |
  |   +-----------------------------------------------------+   |
  |   |  Container: pen103-m05-kali   (hostname kali-lab)   |   |
  |   |  image: built FROM kalilinux/kali-rolling (pinned)  |   |
  |   |  PID 1: /sbin/init (systemd)                        |   |
  |   |                                                     |   |
  |   |   eth0  172.28.5.10/24   <- Docker-assigned, fixed  |   |
  |   |   lo    127.0.0.1/8                                 |   |
  |   |   dummy0  (you create it in Exercise 5)             |   |
  |   +-----------------------------------------------------+   |
  |         ^  docker exec -it ... bash                         |
  +---------|---------------------------------------------------+
            |
         you, at a terminal   (no ports published to the host)
```

## Exercises

Record each answer in `findings.txt` on your host as you go. "Success condition" is how you know you
got it right. All commands run **inside** the container unless they start with `docker`. Do not read
`answers/` until you have attempted all seven. Do the exercises **in order** — Exercise 7 checks what
the earlier ones built.

### Exercise 1 — Read the current configuration (warm-up)

Before changing anything, record the machine's starting state. Find and write down:

1. The IPv4 address and prefix on `eth0`.
2. The default gateway.
3. The DNS nameserver(s) the system is currently using.
4. The current system timezone.

- **Success condition:** `findings.txt` lists all four values, each with the command that produced
  it. (Hint: the address/prefix, the gateway and the DNS resolver each come from a different place;
  Walkthrough 1 in `content.md` shows all three.)

### Exercise 2 — Turn the SSH service on, then confirm it is really listening

Kali ships SSH **disabled**. Enable it so that it is both running now **and** set to start on boot,
then prove a daemon is actually accepting connections on port 22.

- **Success condition:** `findings.txt` records the output of `systemctl is-enabled ssh` (must be
  `enabled`) and `systemctl is-active ssh` (must be `active`), plus one line from a socket-listing
  command showing something listening on port **22**. Note which single command set both the
  boot behaviour and the running state.

### Exercise 3 — Create a user in specific groups

Create a user account named **`analyst`** with:

- a home directory,
- the Zsh shell (`/usr/bin/zsh`) as its login shell,
- membership in the **`sudo`** group (so it can act as administrator),
- membership in a **new** group you create called **`pentest`**.

Set a password for the account.

- **Success condition:** `id analyst` output in `findings.txt` shows the account's UID and a groups
  list that includes **both** `sudo` and `pentest`; and the account's line from the user database
  (`getent passwd analyst`) shows the home directory `/home/analyst` and the shell `/usr/bin/zsh`.

### Exercise 4 — Set the timezone and keyboard layout

Change the system timezone to **`Europe/London`** and the keyboard layout to **`gb`** (United
Kingdom). Make both changes in the proper, persistent way (not just for this shell).

- **Success condition:** `findings.txt` shows (a) `timedatectl` reporting the `Europe/London` time
  zone and the matching contents of `/etc/timezone`, and (b) the `XKBLAYOUT` line of
  `/etc/default/keyboard` set to `"gb"`. Name the command you used to set the timezone.

### Exercise 5 — Configure a static address with NetworkManager

Using `nmcli`, create **one** NetworkManager connection profile named **`lab-static`** on a new
**dummy** interface called **`dummy0`**, configured with:

- a **static** (manual) IPv4 address of **`10.13.37.5/24`**,
- a gateway of **`10.13.37.1`**,
- a DNS server of **`1.1.1.1`**.

Activate it. (We use a dummy interface so you never disturb the container's real `eth0`.)

- **Success condition:** `ip -brief addr show dummy0` shows `10.13.37.5/24` live on the interface;
  `nmcli connection show lab-static` confirms `ipv4.method` is `manual` and lists your DNS; and a
  profile file `lab-static.nmconnection` exists under
  `/etc/NetworkManager/system-connections/`. Record all three in `findings.txt`.

### Exercise 6 — Customize the shell so it persists

Add the following to the correct per-user Zsh startup file so they apply in **every future shell**:

- an alias `ll` that runs `ls -lah`,
- an environment variable `EDITOR` set to `nano`.

Then prove they take effect in a **fresh** shell (not just the one you typed them in).

- **Success condition:** a brand-new interactive Zsh reports the alias and the variable — e.g.
  `zsh -ic 'alias ll; echo "EDITOR=$EDITOR"'` prints both. `findings.txt` records that output and
  the name of the file you edited.

### Exercise 7 — Prove persistence across a reboot (combines everything)

This capstone checks your mental model of runtime vs. persistent state.

1. First, make a deliberately **non-persistent** change: add a throwaway address to `eth0` at
   runtime with `ip addr add 10.99.99.99/24 dev eth0` and confirm it is present.
2. Now **restart the whole machine**. From your host:
   ```bash
   docker restart pen103-m05-kali
   # wait a few seconds for systemd to boot, then re-enter:
   docker exec -it pen103-m05-kali bash
   ```
3. After the reboot, check each thing you configured and decide, for each, whether it **survived**:
   the SSH service (enabled and running?), the `analyst` user, the timezone, the `lab-static`
   static address on `dummy0`, your shell alias — and the throwaway `10.99.99.99` address.

- **Success condition:** a results block in `findings.txt` lists each of the six items above with
  "survived" or "gone" and a one-line reason. It must correctly show the five configured items
  surviving (because each wrote a file on disk) and the hand-added `10.99.99.99` address **gone**
  (because `ip addr add` changed only runtime state). This block is your deliverable.

## Teardown

When you are finished, remove the container and its network (this deletes every change you made):

```bash
./teardown.sh            # or:  docker compose down
```

To also delete the locally built image and reclaim the disk:

```bash
./teardown.sh --purge    # or:  docker compose down && docker rmi pen103-m05-kali:local
```

Using a Kali VM instead of Docker? Snapshot it before you start so you can roll back, or simply undo
your changes (disable ssh, `userdel -r analyst`, delete the nmcli profile, reset the timezone).
