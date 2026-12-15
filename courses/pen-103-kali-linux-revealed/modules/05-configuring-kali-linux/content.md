# Configuring Kali Linux

Course: PEN-103 (Kali Linux Revealed) · Module 05 · Level 100 (KLCP)

> Official description: *Customizing your Kali environment, network settings, and updating tools.*

Module 04 got Kali **installed**. You can boot it, log in, and run the command-line skills from
Module 03. This module is about the layer between "it boots" and "it is *my* machine set up the way
I need it": how Linux gets on the network, how background programs (services) are started and
stopped, how user accounts and groups work, how the system knows its timezone and keyboard layout,
and how you bend the shell to your habits. Crucially, it is also about **persistence** — knowing
which changes survive a reboot and which evaporate, because that is the single most common source of
"it worked yesterday" confusion for beginners.

Every term is defined the first time it appears, and every command is shown with the output you
should expect. The companion lab runs all of this on a local Kali container you build and throw
away, so you can break things safely.

## Learning objectives

By the end of this module you should be able to:

1. Describe how Linux configures a network interface — the difference between **DHCP** and a
   **static** address — and configure an interface both with **NetworkManager** (`nmcli`) and the
   classic **ifupdown** files, including DNS.
2. Explain what a **service** (daemon) is and manage one with **systemd**: start, stop, enable at
   boot, disable, and check status, using SSH as the worked example.
3. Create and modify **user accounts** and **groups**, read `/etc/passwd`, `/etc/group` and
   `/etc/shadow`, and grant administrative rights by group membership (`sudo`).
4. Set the system **timezone**, **locale** and **keyboard layout**, and name the files and commands
   that control each.
5. Customize the **shell** with aliases, environment variables and prompt changes in the right
   startup file, and explain why the change persists.
6. Predict whether any given configuration change is **persistent** (survives a reboot) or merely
   **runtime** state, and state the reason.

## Background

### What "configuring" means: runtime state vs. persistent config

A running Linux system holds two very different kinds of settings, and telling them apart is the key
idea of this whole module:

- **Runtime state** lives only in the kernel's and running programs' memory. The address on an
  interface *right now*, whether a service is *currently* running, an alias you typed into this one
  shell — all runtime. A reboot (or restarting the program) wipes it and rebuilds from config.
- **Persistent configuration** lives in **files on disk**, almost always under `/etc` (system-wide)
  or in your home directory (per-user, "dotfiles" like `~/.zshrc`). On boot, programs read these
  files and recreate the runtime state from them.

```
   boot / service start
        │   reads
        ▼
  ┌───────────────┐      creates / applies      ┌──────────────────┐
  │ config files  │ ───────────────────────────▶│  runtime state   │
  │ /etc, ~/.*    │                              │ (kernel + procs) │
  └───────────────┘                              └──────────────────┘
        ▲                                                 │
        │  you edit a file, OR a tool writes it for you    │ a reboot discards this
        └──────────────────────────────────────────────────┘
```

So there are two ways to change something:

1. **Imperatively, at runtime** — e.g. `ip addr add ...` adds an address immediately but writes no
   file, so it is gone after reboot.
2. **Declaratively, in config** — e.g. an `nmcli` connection profile or an `/etc/network/interfaces`
   stanza is a file; the address comes back on every boot.

Good configuration tools (NetworkManager, systemd) do *both at once*: they change runtime now **and**
write the file, so what you see is also what returns after a reboot.

### Networking from first principles

To put a Linux box on a network you need four things:

| Thing | What it is | Where you see it |
|-------|-----------|------------------|
| **Interface** | A network card (real or virtual), e.g. `eth0`, `wlan0`, `lo` | `ip link` |
| **IP address + prefix** | The box's address and how big its subnet is, e.g. `192.168.1.50/24` | `ip addr` |
| **Default gateway (route)** | Where to send traffic bound for other networks | `ip route` |
| **DNS resolver** | Which server turns names like `kali.org` into addresses | `/etc/resolv.conf` |

An address can be obtained two ways:

- **DHCP** (Dynamic Host Configuration Protocol): the interface comes up and *asks* a server on the
  LAN for an address, gateway and DNS, on a time-limited **lease**. Zero configuration, but the
  address can change. This is the default on most networks and in VMs.
- **Static**: *you* fix the address, prefix, gateway and DNS yourself. The address never changes —
  which is what you want for a server, or a host you will connect back to during a test.

Kali has **two** stacks that can manage all of this. You must know both and, importantly, **not let
them fight over the same interface**:

- **NetworkManager** — the modern, default manager on a desktop Kali install. It keeps named
  **connection profiles** (stored as files in `/etc/NetworkManager/system-connections/`), applies
  them to devices, and is driven from the CLI by `nmcli` (and a tray applet in the GUI). It handles
  Wi-Fi, VPNs and per-network settings cleanly.
- **ifupdown** — the classic Debian scheme. Interfaces are described in `/etc/network/interfaces`
  (and `/etc/network/interfaces.d/*`), brought up with `ifup` and down with `ifdown`. Simple,
  scriptable, and common on servers and minimal installs. **Rule of thumb:** an interface listed in
  `/etc/network/interfaces` is normally left alone by NetworkManager, so you pick *one* manager per
  interface.

DNS resolver addresses end up in **`/etc/resolv.conf`** (lines like `nameserver 1.1.1.1`). On a
desktop Kali this file is usually generated for you by NetworkManager or `systemd-resolved`, so you
set DNS *through* the manager rather than by hand-editing the file.

### Services and systemd

A **service** (or **daemon**) is a program that runs in the background rather than in your terminal —
a web server, the SSH server, the network manager itself. On modern Kali the program that starts,
stops and supervises all services is **systemd**, the system and service manager that runs as
process ID 1 (the first process the kernel starts).

systemd describes each service as a **unit** (e.g. `ssh.service`). You control units with
**`systemctl`**, and the four verbs you will use constantly are:

| Verb | Effect | Persistent? |
|------|--------|-------------|
| `systemctl start X` | Start X **now** | No — runtime only |
| `systemctl stop X` | Stop X **now** | No — runtime only |
| `systemctl enable X` | Start X **automatically on boot** | Yes — writes a symlink |
| `systemctl disable X` | Do **not** start X on boot | Yes |

"Enabled" and "active" are independent axes, and mixing them up is the classic beginner trap:

```
                 active now?
                 yes          no
  enabled   ┌───────────┬───────────────┐
  on boot?  │ running & │ will come back │   yes
            │ permanent │ after reboot   │
            ├───────────┼───────────────┤
            │ running   │ not running,   │   no
            │ this boot │ won't return   │
            └───────────┴───────────────┘
```

So `systemctl start ssh` runs SSH now but it will **not** return after a reboot; you also need
`systemctl enable ssh` for that. `systemctl enable --now ssh` does both in one go. Check state with
`systemctl status ssh`, or scriptably with `systemctl is-enabled ssh` and `systemctl is-active ssh`.

> **Why Kali ships most services disabled.** A penetration-testing box should not advertise itself.
> Kali deliberately installs network services (SSH, PostgreSQL, etc.) **disabled** so nothing
> listens until *you* turn it on. Enabling SSH is therefore a conscious decision, not a default.

### Users, groups and privilege

Linux is multi-user. Every account is a line in **`/etc/passwd`**:

```
analyst:x:1001:1001:Security Analyst:/home/analyst:/usr/bin/zsh
   │    │   │    │          │               │              └ login shell
   │    │   │    │          │               └ home directory
   │    │   │    │          └ comment / full name (GECOS)
   │    │   │    └ primary group ID (GID)
   │    │   └ user ID (UID)
   │    └ 'x' = password is in /etc/shadow, not here
   └ username
```

- **UID 0** is special: it is **root**, the superuser, who bypasses all permission checks. (Module 03
  showed the `#` prompt means root.)
- Encrypted passwords live in **`/etc/shadow`**, readable only by root — never in `/etc/passwd`.
- A **group** is a named set of users (in **`/etc/group`**) used to share access. Each user has one
  **primary** group and any number of **supplementary** groups. Membership in the right group is how
  you grant a capability — most importantly **`sudo`**: a user in the `sudo` group may run commands
  as root with `sudo`.

Two command styles create users:

- **`adduser`** — a friendly Debian wrapper that prompts for a password and details and creates the
  home directory. Best for humans doing it interactively.
- **`useradd`** — the low-level tool; scriptable but you must pass every option (`-m` to make the
  home dir, `-s` for the shell, `-G` for extra groups) and set the password separately with
  `passwd`. Modify an existing account with **`usermod`** (e.g. `usermod -aG sudo analyst` adds a
  supplementary group — the **`-a`** means *append*; forget it and you *replace* all their groups).
  Inspect any account with **`id`** and **`groups`**.

### Locale, keyboard and timezone

Three separate "where/how am I" settings, each with its own file and tool:

| Setting | What it controls | Command | File |
|---------|------------------|---------|------|
| **Timezone** | The local clock / `date` output | `timedatectl set-timezone` | `/etc/timezone`, `/etc/localtime` |
| **Locale** | Language, date/number formats, character set | `dpkg-reconfigure locales`, `localectl` | `/etc/default/locale`, `/etc/locale.gen` |
| **Keyboard** | Which physical key types which character | `dpkg-reconfigure keyboard-configuration`, `localectl` | `/etc/default/keyboard` |

The clock itself is best kept in **UTC** internally; the *timezone* just controls how that instant is
displayed. `timedatectl` (part of systemd) shows and sets the timezone and whether time is synced
over the network (NTP). The keyboard layout matters more than beginners expect: a wrong layout turns
every `|`, `/` and `-` into the wrong symbol, which breaks commands silently.

### Shell customization

Your **shell** (Kali's default is **Zsh**; Bash is the other one you will meet) reads a startup file
every time it launches and runs the lines in it. That is where personalization lives:

- `~/.zshrc` — read by every **interactive** Zsh (the normal case).
- `~/.bashrc` — the Bash equivalent.
- `/etc/profile`, `/etc/zsh/*`, `~/.profile` — system-wide and login-shell variants.

The three customizations you will make all the time:

- **Alias** — a short name for a longer command: `alias ll='ls -lah'`. Typing `ll` now runs
  `ls -lah`.
- **Environment variable** — a named value programs read, exported so child programs inherit it:
  `export EDITOR=nano`.
- **Prompt** — the text before your cursor, in `PROMPT` (Zsh) or `PS1` (Bash).

Because these lines live in a **file in your home directory**, they are reapplied in every new shell
and survive reboots — the persistence idea again. Type the same `alias` straight into a shell and it
works, but only until that shell closes.

## Technique walkthroughs

Each walkthrough is a self-contained recipe: what you are doing, why it works, the commands, and the
output to expect. Prompts show the lab host (`root@kali-lab`).

### Walkthrough 1 — Inspect the current network configuration

Before changing anything, read the current state. These four commands answer "what is my network?":

```bash
root@kali-lab:~# ip -brief addr          # addresses, one line per interface
lo               UNKNOWN        127.0.0.1/8 ::1/128
eth0             UP             172.28.5.10/24
root@kali-lab:~# ip route                 # routing table; 'default' is the gateway
default via 172.28.5.1 dev eth0
172.28.5.0/24 dev eth0 proto kernel scope link src 172.28.5.10
root@kali-lab:~# cat /etc/resolv.conf     # DNS resolvers
nameserver 127.0.0.11
root@kali-lab:~# nmcli device status      # what NetworkManager sees
DEVICE  TYPE      STATE                   CONNECTION
eth0    ethernet  connected (externally)  ...
lo      loopback  unmanaged               ...
```

**Why this works:** `ip` is the modern tool for the kernel's networking state (the older `ifconfig`
is deprecated). `addr` shows addresses, `route` shows where traffic goes, and the gateway is the
`default` line. DNS is a plain text file. `nmcli device status` shows which interfaces
NetworkManager is managing versus leaving alone.

### Walkthrough 2 — Configure a static address with NetworkManager

We will not touch the live interface (that could cut your connection); instead we configure a safe
**dummy** interface — a virtual card that exists only in software — exactly as you would a real one.

```bash
# Create one connection profile: a dummy device, manual (static) IPv4, with DNS.
root@kali-lab:~# nmcli connection add type dummy ifname dummy0 con-name lab-static \
    ipv4.method manual ipv4.addresses 10.13.37.5/24 ipv4.gateway 10.13.37.1 \
    ipv4.dns "1.1.1.1 9.9.9.9"
Connection 'lab-static' (…) successfully added.

# Activate it.
root@kali-lab:~# nmcli connection up lab-static
Connection successfully activated (…)

# Verify: the address is live on dummy0…
root@kali-lab:~# ip -brief addr show dummy0
dummy0           UNKNOWN        10.13.37.5/24

# …and the profile is a real file that will come back after a reboot.
root@kali-lab:~# ls /etc/NetworkManager/system-connections/
lab-static.nmconnection
```

**Why this works:** `ipv4.method manual` is NetworkManager's name for *static* (as opposed to
`auto`, which is DHCP). `nmcli connection add` both configures the device **and** writes the
`.nmconnection` profile file, so the setting is persistent. The classic ifupdown equivalent would be
a stanza in `/etc/network/interfaces`:

```
auto dummy0
iface dummy0 inet static
    address 10.13.37.5/24
    gateway 10.13.37.1
```

…brought up with `ifup dummy0`. Use one scheme per interface, never both.

### Walkthrough 3 — Manage the SSH service with systemd

SSH lets you log into the box remotely. Kali ships it **disabled**; here is the full lifecycle.

```bash
root@kali-lab:~# systemctl is-enabled ssh        # starts disabled
disabled
root@kali-lab:~# systemctl is-active ssh
inactive

root@kali-lab:~# systemctl enable --now ssh      # enable at boot AND start now
Created symlink /etc/systemd/system/multi-user.target.wants/ssh.service → /usr/lib/systemd/system/ssh.service.

root@kali-lab:~# systemctl is-enabled ssh
enabled
root@kali-lab:~# systemctl is-active ssh
active

root@kali-lab:~# ss -tlnp | grep :22             # prove it is listening
LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=…,fd=…))
```

**Why this works:** `enable` writes a symlink into a `*.target.wants/` directory so systemd starts
the unit on the next boot; `--now` also starts it immediately. `ss -tlnp` lists **t**CP **l**istening
sockets **n**umerically with the owning **p**rocess — the evidence that the daemon is actually
accepting connections, not merely "enabled". To reverse it: `systemctl disable --now ssh`.

### Walkthrough 4 — Create a user in specific groups

```bash
# Make the account, its home dir (-m), Zsh as its shell (-s), a full name (-c).
root@kali-lab:~# useradd -m -s /usr/bin/zsh -c "Security Analyst" analyst
root@kali-lab:~# passwd analyst
New password: …
passwd: password updated successfully

# Make a project group and add analyst to it AND to sudo (append with -aG).
root@kali-lab:~# groupadd pentest
root@kali-lab:~# usermod -aG sudo,pentest analyst

# Verify.
root@kali-lab:~# id analyst
uid=1001(analyst) gid=1001(analyst) groups=1001(analyst),27(sudo),1002(pentest)
root@kali-lab:~# getent passwd analyst
analyst:x:1001:1001:Security Analyst:/home/analyst:/usr/bin/zsh
```

**Why this works:** `useradd -m` creates the home directory from `/etc/skel`; `-s` and `-c` set the
shell and comment fields you saw in `/etc/passwd`. `usermod -aG` **appends** supplementary groups —
omitting `-a` would *replace* the user's whole group list, a common way to accidentally lock a user
out of `sudo`. `id` reads the live group membership; `getent passwd` reads the account database.

### Walkthrough 5 — Set timezone and keyboard layout

```bash
root@kali-lab:~# timedatectl set-timezone Europe/London
root@kali-lab:~# timedatectl | grep -i "time zone"
                Time zone: Europe/London (GMT, +0000)
root@kali-lab:~# cat /etc/timezone
Europe/London

# Keyboard layout lives in one file; set it and confirm.
root@kali-lab:~# sed -i 's/^XKBLAYOUT=.*/XKBLAYOUT="gb"/' /etc/default/keyboard
root@kali-lab:~# grep XKBLAYOUT /etc/default/keyboard
XKBLAYOUT="gb"
```

**Why this works:** `timedatectl set-timezone` repoints `/etc/localtime` at the right zone data and
records the name in `/etc/timezone` — a persistent file, so the zone is correct after reboot. The
keyboard layout is a single persistent variable in `/etc/default/keyboard`; on a graphical install
you would normally run `dpkg-reconfigure keyboard-configuration` for a menu, but editing the file is
the same result.

### Walkthrough 6 — Customize the shell persistently

```bash
# Append an alias and an environment variable to the per-user Zsh startup file.
root@kali-lab:~# cat >> ~/.zshrc <<'EOF'

# --- my customizations ---
alias ll='ls -lah'
export EDITOR=nano
EOF

# A brand-new shell reads the file and the alias exists:
root@kali-lab:~# zsh -ic 'alias ll; echo "EDITOR=$EDITOR"'
ll='ls -lah'
EDITOR=nano
```

**Why this works:** every interactive Zsh sources `~/.zshrc` on startup, so lines written there are
reapplied in every future shell and after every reboot — that is the whole point of a dotfile. (In
the current shell you can apply them without opening a new one using `source ~/.zshrc`.) The same
pattern with `~/.bashrc` customizes Bash.

### Walkthrough 7 — Tell persistent from runtime

The decisive test is: **restart and look again.** Anything written to a config file returns; anything
done only at runtime does not.

```bash
# A runtime-only change: add an address by hand. No file is written.
root@kali-lab:~# ip addr add 10.99.99.99/24 dev eth0
root@kali-lab:~# ip -brief addr show eth0 | grep 10.99
eth0  UP  172.28.5.10/24 10.99.99.99/24      # present now…

# …now reboot the machine and check: the hand-added address is gone,
# but the nmcli profile, the enabled ssh service and the analyst user all return,
# because each wrote a file on disk.
```

**Why this works:** `ip addr add` changes kernel runtime state and writes nothing, so a reboot
rebuilds the interface from config without it. The `nmcli` profile, `systemctl enable` symlink, and
`/etc/passwd` entry are all files, so they are read back on boot.

## Tools reference

| Tool | Purpose | Example |
|------|---------|---------|
| `ip` | Inspect/modify interfaces, addresses, routes (replaces `ifconfig`) | `ip -brief addr` |
| `nmcli` | NetworkManager CLI: connection profiles, device state | `nmcli connection up lab-static` |
| `ifup` / `ifdown` | Bring ifupdown interfaces up/down per `/etc/network/interfaces` | `ifup dummy0` |
| `systemctl` | Control systemd services (start/stop/enable/disable/status) | `systemctl enable --now ssh` |
| `ss` | Show listening/established sockets (replaces `netstat`) | `ss -tlnp` |
| `useradd` / `adduser` | Create accounts (low-level / interactive wrapper) | `useradd -m -s /usr/bin/zsh bob` |
| `usermod` | Modify an account, e.g. add groups | `usermod -aG sudo bob` |
| `passwd` | Set or change a password | `passwd bob` |
| `id` / `groups` / `getent` | Inspect user, groups, account database | `id bob` |
| `timedatectl` | Show/set timezone and NTP sync | `timedatectl set-timezone UTC` |
| `localectl` | Show/set locale and keyboard layout | `localectl set-keymap gb` |
| `dpkg-reconfigure` | Re-run a package's setup menu (locales, keyboard) | `dpkg-reconfigure locales` |

## Common pitfalls

- **Confusing `start` with `enable`.** `start` runs a service now but it will not come back after a
  reboot; `enable` sets boot behaviour but does not start it now. Use `enable --now` for both, and
  verify with *both* `is-active` and `is-enabled`.
- **`usermod -G` without `-a`.** Without `-a` you **replace** the user's entire supplementary group
  list instead of adding to it — a quick way to drop someone from `sudo`. Always `usermod -aG`.
- **Editing `/etc/resolv.conf` by hand on a desktop Kali.** NetworkManager or `systemd-resolved`
  regenerate that file and will overwrite your edits. Set DNS through the manager (e.g.
  `nmcli ... ipv4.dns ...`) instead.
- **Two managers, one interface.** Configuring the same interface in both `/etc/network/interfaces`
  and NetworkManager makes them fight; pick one manager per interface.
- **Expecting runtime changes to persist.** `ip addr add`, a typed-in alias, `systemctl start`
  (without `enable`) all vanish on reboot. If you want it back, it has to be written to a file.
- **Group changes not taking effect.** Adding a user to a group only affects **new** login sessions.
  The user must log out and back in (or run `newgrp`) before the new membership is active.
- **Wrong keyboard layout wrecks commands.** If `|`, `/`, `"` or `-` produce the wrong character,
  fix `XKBLAYOUT` in `/etc/default/keyboard` before blaming the command.

## Detection and mitigation

Configuration *is* security posture — every service you enable and account you add widens or narrows
the attack surface. Treat this section as hardening, and as what a defender would look for:

- **Minimize listening services.** Each enabled network service is a door. `ss -tlnp` lists every
  open door and the process behind it — run it after configuring and ask "do I need this?". Disable
  what you do not use: `systemctl disable --now <svc>`. Kali's disabled-by-default stance is exactly
  this principle.
- **Harden SSH if you enable it.** Regenerate host keys on a freshly imaged machine, set
  `PermitRootLogin prohibit-password` (or `no`) and prefer key authentication over passwords in
  `/etc/ssh/sshd_config`; then `systemctl restart ssh`. An exposed SSH with root password login is a
  classic foothold.
- **Least privilege for accounts.** Give each person their own account, grant `sudo` only to those
  who need it, and use strong passwords (stored hashed in `/etc/shadow`, mode `640`/`600`). Audit who
  has admin rights with `getent group sudo`.
- **Watch the config files.** The files this module edits — `/etc/passwd`, `/etc/group`,
  `/etc/ssh/sshd_config`, `/etc/NetworkManager/system-connections/*` and the `*.wants` symlinks — are
  exactly what a defender baselines and monitors (e.g. with `auditd` or file-integrity tools). An
  unexpected new UID-0 account or a newly enabled service is a red flag, mappable to MITRE ATT&CK
  **T1136** (Create Account) and **T1543.002** (Create or Modify System Process: systemd Service).

## Key takeaways

- Every setting is either **runtime** (in memory, lost on reboot) or **persistent** (a file in
  `/etc` or your home dir, reread on boot). Good tools change both at once.
- Networking needs four pieces: interface, address+prefix, gateway, DNS — obtained by **DHCP**
  (automatic) or set **static** (fixed). Manage it with **NetworkManager** (`nmcli`) *or* ifupdown,
  one manager per interface.
- A **service** is a background program; **systemd**/`systemctl` controls it. `start`/`stop` are
  now-only; `enable`/`disable` are boot behaviour; `enable --now` does both.
- Users live in `/etc/passwd`, passwords (hashed) in `/etc/shadow`, groups in `/etc/group`. Grant
  admin by adding to the `sudo` group with `usermod -aG`.
- Timezone, locale and keyboard each have their own file and `*ctl`/`dpkg-reconfigure` tool.
- Shell personalization goes in a dotfile (`~/.zshrc`/`~/.bashrc`) so it persists.

## Further reading

Public references only:

- Debian Administrator's Handbook — *Network Configuration* and *Unix Services*:
  <https://www.debian.org/doc/manuals/debian-handbook/>
- systemd `systemctl(1)` and `systemd.service(5)` man pages:
  <https://www.freedesktop.org/software/systemd/man/>
- NetworkManager `nmcli(1)` reference:
  <https://networkmanager.dev/docs/api/latest/nmcli.html>
- `ip(8)` from iproute2: <https://man7.org/linux/man-pages/man8/ip.8.html>
- Debian wiki, *NetworkConfiguration* (ifupdown and `/etc/network/interfaces`):
  <https://wiki.debian.org/NetworkConfiguration>
- `shadow` suite man pages — `useradd(8)`, `usermod(8)`, `passwd(5)`:
  <https://man7.org/linux/man-pages/man8/useradd.8.html>
- `timedatectl(1)` and `localectl(1)`:
  <https://www.freedesktop.org/software/systemd/man/timedatectl.html>
- MITRE ATT&CK: T1136 (Create Account) <https://attack.mitre.org/techniques/T1136/>,
  T1543.002 (systemd Service) <https://attack.mitre.org/techniques/T1543/002/>
