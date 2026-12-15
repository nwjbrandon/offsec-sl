# Lab: Securing and Monitoring Kali Linux

Course: PEN-103 (Kali Linux Revealed) · Module 07 · Level 100 (KLCP)

## Goal

Take a freshly-built Kali system and **secure and monitor it**: write a one-page security policy,
shrink the attack surface, harden SSH, stand up a default-deny firewall, lock down an account, and
then **prove you can detect intrusion** — in the journal, with the kernel audit system, with a
file-integrity baseline, and with fail2ban banning a brute-forcer in real time. Every exercise ends
in a concrete, checkable result (a port that is gone, a config value, a banned IP, a detection that
fires).

Everything is **local and self-contained**: a single Kali container on a private Docker network.
Nothing is published to your host or the internet — the SSH server you harden is reachable only from
inside the lab network. You are root inside the container, so you can lock things down, break them,
and reset with a teardown.

> **Why a real init system?** This module is about services, firewalls, the journal and fail2ban, so
> the container runs **systemd as PID 1**. That means `systemctl`, `journalctl`, `ufw`,
> `fail2ban-client` and friends behave exactly as on a real Kali install — unlike a plain
> `sleep infinity` container where they would fail.

## Requirements

- **Docker** with the Compose v2 plugin:
  ```bash
  docker --version
  docker compose version
  ```
  On Windows/macOS this means Docker Desktop; on Linux, Docker Engine.
- The ability to run a **privileged** container (needed for systemd, firewall rules and the audit
  subsystem). Docker Desktop allows this by default. If your environment forbids privileged
  containers, use a **Kali VM** from Module 04 instead: boot it, open a terminal, and run every
  exercise command exactly as written — skip only the `docker` lines. The VM is the most faithful
  environment of all, and it is the required fallback for Exercise 6 (auditd), which the kernel's
  global audit subsystem may not fully support inside a container.
- About **2.5 GB of disk** (Kali image + installed packages) and ~1 GB RAM.
- A text file on your host, `findings.txt`, where you record each answer as you go (create it
  yourself).

## Setup

From this `lab/` directory:

```bash
./setup.sh
```

That builds the image, starts the container, and waits for systemd to boot. Then enter it:

```bash
docker exec -it pen103-m07-kali bash
```

By hand instead of the script:

```bash
docker compose up -d --build
# wait a few seconds for systemd, then:
docker exec -it pen103-m07-kali systemctl is-system-running   # expect: running or degraded
docker exec -it pen103-m07-kali bash
```

What the setup seeds for you:

- a local user **`analyst`** (password `analyst123`, in the `sudo` group) — the account you will
  harden and monitor;
- a deliberately **unnecessary** web service (`lab-webish.service`) listening on **port 8000** — your
  attack-surface target in Exercise 1;
- SSH, ufw, fail2ban and auditd all **installed but disabled** — you turn each on in its exercise.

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
  |   private bridge network  pen103-m07-net  172.28.7.0/24     |
  |   gateway 172.28.7.1                                        |
  |   +-----------------------------------------------------+   |
  |   |  Container: pen103-m07-kali   (hostname kali-lab)   |   |
  |   |  image: built FROM kalilinux/kali-rolling (pinned)  |   |
  |   |  PID 1: /sbin/init (systemd)                        |   |
  |   |                                                     |   |
  |   |   eth0  172.28.7.10/24   <- Docker-assigned, fixed  |   |
  |   |   lo    127.0.0.1/8                                 |   |
  |   |                                                     |   |
  |   |   port 22   sshd      (you harden in Ex 2)          |   |
  |   |   port 8000 python3   (you disable in Ex 1)         |   |
  |   |   ufw / nftables      (you build in Ex 3)           |   |
  |   |   fail2ban            (you arm in Ex 7)             |   |
  |   +-----------------------------------------------------+   |
  |         ^  docker exec -it ... bash                         |
  +---------|---------------------------------------------------+
            |
         you, at a terminal   (no ports published to the host)
```

## Exercises

Record each answer in `findings.txt` on your host as you go. "Success condition" is how you know you
got it right. All commands run **inside** the container (`docker exec -it pen103-m07-kali bash`) as
root unless they start with `docker`. Do not read `answers/` until you have attempted all seven. Do
the exercises **in order** — Exercise 7 relies on what the earlier ones built.

### Exercise 1 — Write a security policy and shrink the attack surface

First, the policy. In `findings.txt`, write a short (6-10 line) security policy for this machine
that lists: (a) at least two **assets** worth protecting, (b) at least two **threats**, and (c) the
**controls** you will apply in Exercises 2-7. This is your map for the rest of the lab.

Then act on it. Enumerate every listening network port and the service that owns each, decide which
are necessary, and **minimize** the surface by shutting down the one the setup planted for you:

1. List all listening TCP/UDP ports with their owning process.
2. Identify the **unnecessary** service (a web server on port 8000) and the systemd unit behind it.
3. Stop it **and** prevent it from starting at boot, in one step.
4. Prove the port is gone.

- **Success condition:** `findings.txt` contains the written policy; a "before" listing showing
  something on **port 8000**; the single command that shut it down for good; and an "after" listing
  where port 8000 **no longer appears**. `systemctl is-enabled lab-webish.service` must report
  `disabled`.

### Exercise 2 — Harden the SSH server and verify it

Kali ships SSH disabled. Turn it on, but only after hardening it. Create a drop-in configuration
(do **not** edit the stock `sshd_config`) that enforces all of:

- root login **disabled**,
- a maximum of **3** authentication attempts per connection,
- X11 forwarding **off**.

Validate the configuration *before* restarting, then enable and start the service.

- **Success condition:** `findings.txt` records the output of `sshd -t` (no output = valid) and of
  an `sshd -T | grep ...` command showing `permitrootlogin no`, `maxauthtries 3` and
  `x11forwarding no` in the **effective** config. `systemctl is-active ssh` must be `active` and
  something must be listening on port **22**.

> We keep password authentication **on** in this lab on purpose — Exercise 7's fail2ban brute-force
> needs a password prompt to attack. On a real machine you would set `PasswordAuthentication no` and
> use keys; note that in your policy.

### Exercise 3 — Build a default-deny host firewall

Using `ufw`, configure the firewall so that:

- the default policy for **incoming** traffic is **deny**,
- the default policy for **outgoing** traffic is **allow**,
- inbound **TCP port 22** (your SSH) is explicitly allowed,

then enable it. Finally, confirm the policy is really loaded into the kernel's packet filter, not
just recorded by `ufw`.

- **Success condition:** `findings.txt` shows `ufw status verbose` reporting `Status: active`,
  `deny (incoming)`, and an `ALLOW IN` rule for `22/tcp`; **and** a line from the underlying ruleset
  (`iptables -L -n` or `nft list ruleset`) that corresponds to your allow-22 rule. State which
  backend (iptables-nft or nftables) your Kali is using.

### Exercise 4 — Lock down the `analyst` account

The `analyst` account exists with a weak password. Apply account hardening:

1. Inspect the account's current password status.
2. Set password **aging** so the password must change every **90 days** with a **7-day** warning.
3. Simulate an incident response: **lock** the account so it cannot authenticate, then confirm it is
   locked, then **unlock** it.

- **Success condition:** `findings.txt` records (a) `chage -l analyst` showing a 90-day maximum and
  7-day warning, and (b) the `passwd -S analyst` status line showing `L` (locked) after you lock it
  and `P` after you unlock it. Name the field in the `passwd -S` output that tells you the lock
  state.

### Exercise 5 — Detect a failed authentication in the journal

Generate a real authentication-failure event and then find it using both the classic log and the
systemd journal:

1. As the `analyst` user, attempt a `sudo` command with the **wrong** password (let it fail), or
   attempt to `su` to another account with a wrong password.
2. Find the resulting failure line in `/var/log/auth.log`.
3. Find the same event in the journal, filtered so you see **only** the relevant messages (by tag,
   unit, or priority — not by scrolling the whole journal).

- **Success condition:** `findings.txt` contains the failure line from `auth.log` **and** the exact
  `journalctl` command (with a filter) that isolates it, plus its output. The two must describe the
  same event (same user, same approximate time).

### Exercise 6 — Watch a sensitive file with auditd

Use the kernel audit framework to detect any modification of a sensitive file:

1. Start auditd and add a **watch** on `/etc/shadow` for write and attribute changes, labelled with
   a key you choose.
2. Confirm the rule is loaded.
3. Trigger it (for example, change the `analyst` password, which writes `/etc/shadow`).
4. Retrieve the audit event by its key, in human-readable form.

- **Success condition:** `findings.txt` shows your `auditctl -l` output listing the watch, and an
  `ausearch -k <key> -i` result showing an event against `/etc/shadow` with the user and time.

> **Container limitation / fallback.** The Linux audit subsystem is global to the kernel, so inside
> Docker `auditctl` may refuse to load rules or produce no events even when privileged. If that
> happens, this exercise does not fail *you* — it fails the *container*. Run it on a **Kali VM**
> instead (every command is identical), and note in `findings.txt` which environment you used.

### Exercise 7 — Capstone: catch a brute-force attack and prove integrity

Chain the module together. Arm automated response, launch a (local, self-inflicted) brute-force
against your own SSH, confirm the attacker is banned, and then prove no files were tampered with.

1. **Baseline integrity.** Build an AIDE file-integrity database of the system (at least `/etc`) and
   promote it to the trusted baseline. Run a check immediately and confirm it reports **no changes**.
2. **Arm fail2ban.** Configure and enable a `sshd` jail with `maxretry = 3` using the systemd
   backend, and confirm the jail is up.
3. **Attack yourself.** From inside the container, make repeated failed SSH logins against
   `127.0.0.1` as a non-existent or wrong-password user — enough to cross the threshold. (A short
   loop of `ssh` attempts is fine; each will be rejected.)
4. **Detect and respond.** Show that fail2ban **banned** the source address, and find the matching
   firewall rule the ban created.
5. **Reconstruct.** Using the journal, produce a short timeline of the failed SSH attempts that
   triggered the ban.
6. **Confirm integrity.** Re-run the AIDE check and reason about what (if anything) legitimately
   changed since the baseline.

- **Success condition:** a results block in `findings.txt` containing: the initial `aide --check`
  reporting a clean baseline; `fail2ban-client status sshd` listing the banned address under
  "Banned IP list"; the firewall rule (`iptables`/`nft`) that enforces the ban; a `journalctl`
  timeline of the failed attempts; and a final `aide --check` with a one-line explanation of any
  reported change. This block is your deliverable and demonstrates the full detect-and-respond loop.

## Teardown

When you are finished, remove the container and its network (this deletes every change you made):

```bash
./teardown.sh            # or:  docker compose down
```

To also delete the locally built image and reclaim the disk:

```bash
./teardown.sh --purge    # or:  docker compose down && docker rmi pen103-m07-kali:local
```

Using a Kali VM instead of Docker? Snapshot it before you start so you can roll back, or simply undo
your changes (re-enable the stray service if you like, `ufw disable`, `systemctl disable --now
fail2ban auditd ssh`, remove the SSH drop-in, `passwd -u analyst`).
