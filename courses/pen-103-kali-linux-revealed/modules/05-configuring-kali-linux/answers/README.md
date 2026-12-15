# Answers: Configuring Kali Linux

Course: PEN-103 (Kali Linux Revealed) · Module 05 · Level 100 (KLCP)

Full worked solutions for every lab exercise, then a self-check quiz. The lab container is
deterministic (fixed hostname `kali-lab`, Docker address `172.28.5.10`), so the values below are
what you should see — only timestamps and the rolling image's version strings vary. All commands run
**inside** the container (`docker exec -it pen103-m05-kali bash`) as root unless they start with
`docker`.

---

## Exercise 1 — Read the current configuration

```bash
root@kali-lab:~# ip -brief addr show eth0
eth0             UP             172.28.5.10/24
root@kali-lab:~# ip route
default via 172.28.5.1 dev eth0
172.28.5.0/24 dev eth0 proto kernel scope link src 172.28.5.10
root@kali-lab:~# cat /etc/resolv.conf
# (Docker-managed) ...
nameserver 127.0.0.11
root@kali-lab:~# timedatectl | grep -i "time zone"
                Time zone: UTC (UTC, +0000)
```

Record: address **`172.28.5.10/24`** (from `ip addr`); gateway **`172.28.5.1`** (the `default`
line of `ip route`); nameserver **`127.0.0.11`** (from `/etc/resolv.conf` — this is Docker's
embedded DNS proxy, normal inside a container); timezone **`UTC`** (from `timedatectl`).

**Why this works:** the kernel's live networking state is read with `ip` — `addr` for addresses,
`route` for where traffic goes (the gateway is the `default` route). DNS is just a text file.
`timedatectl` is systemd's clock/timezone tool. These four sources are deliberately different
because each setting is owned by a different part of the system.

> On a real Kali VM on a home LAN you would instead see something like `192.168.1.x/24`, a gateway
> of `192.168.1.1`, and your router or ISP's resolver — obtained over **DHCP**. The container's
> address is fixed by Docker (see `docker-compose.yml`), which is itself a form of static assignment.

---

## Exercise 2 — Turn the SSH service on

```bash
root@kali-lab:~# systemctl is-enabled ssh
disabled
root@kali-lab:~# systemctl is-active ssh
inactive

# One command sets BOTH boot behaviour (enable) and running state (--now):
root@kali-lab:~# systemctl enable --now ssh
Created symlink /etc/systemd/system/multi-user.target.wants/ssh.service → /usr/lib/systemd/system/ssh.service.

root@kali-lab:~# systemctl is-enabled ssh
enabled
root@kali-lab:~# systemctl is-active ssh
active

root@kali-lab:~# ss -tlnp | grep ':22'
LISTEN 0  128  0.0.0.0:22  0.0.0.0:*  users:(("sshd",pid=…,fd=3))
LISTEN 0  128     [::]:22     [::]:*  users:(("sshd",pid=…,fd=4))
```

Record: `is-enabled` → **`enabled`**, `is-active` → **`active`**, and an `ss -tlnp` line showing
**`0.0.0.0:22`** owned by `sshd`. The single command that did both was **`systemctl enable --now
ssh`**.

**Why this works:** `enable` writes a symlink into `multi-user.target.wants/`, which is how systemd
knows to start the unit at boot; `--now` additionally starts it immediately. `is-enabled` and
`is-active` are independent — a service can be one without the other — so checking both is the only
honest confirmation. `ss -tlnp` (TCP, listening, numeric, process) is the proof the daemon is truly
accepting connections, not merely "enabled on paper".

**Dead end worth knowing:** `systemctl start ssh` alone turns it on *now* but leaves `is-enabled`
as `disabled`, so it would not come back after Exercise 7's reboot — which is exactly the trap that
exercise is designed to expose.

---

## Exercise 3 — Create a user in specific groups

```bash
root@kali-lab:~# groupadd pentest
root@kali-lab:~# useradd -m -s /usr/bin/zsh -c "Security Analyst" analyst
root@kali-lab:~# usermod -aG sudo,pentest analyst
root@kali-lab:~# passwd analyst
New password:
Retype new password:
passwd: password updated successfully

root@kali-lab:~# id analyst
uid=1000(analyst) gid=1000(analyst) groups=1000(analyst),27(sudo),1001(pentest)
root@kali-lab:~# getent passwd analyst
analyst:x:1000:1000:Security Analyst:/home/analyst:/usr/bin/zsh
```

Record: `id analyst` shows groups including **`sudo`** and **`pentest`**; `getent passwd analyst`
shows home **`/home/analyst`** and shell **`/usr/bin/zsh`**. (Your numeric UID/GIDs may differ,
e.g. 1000 or 1001, depending on what the base image already has — the *names* are what matter.)

**Why this works:** `useradd -m` creates the home directory (copying `/etc/skel`); `-s` sets the
login shell and `-c` the comment/full-name field you see in `/etc/passwd`. `usermod -aG` **appends**
the two supplementary groups. The `-a` is critical: `usermod -G sudo,pentest` *without* it would
*replace* the user's entire supplementary group list — here harmless, but on an existing admin
account it would silently strip every other group. `passwd` writes the hashed password into
`/etc/shadow` (not `/etc/passwd`).

You could equally have used the interactive **`adduser analyst`** wrapper, which prompts for the
password and details and makes the home dir in one step; then `adduser analyst sudo` and
`adduser analyst pentest` for the groups.

> Remember group membership only applies to **new** login sessions: if you `su - analyst` *before*
> the `usermod`, you must log out and back in (or `newgrp sudo`) before `sudo` works.

---

## Exercise 4 — Set the timezone and keyboard layout

```bash
root@kali-lab:~# timedatectl set-timezone Europe/London
root@kali-lab:~# timedatectl | grep -i "time zone"
                Time zone: Europe/London (GMT, +0000)
root@kali-lab:~# cat /etc/timezone
Europe/London

# Keyboard layout: one variable in one file.
root@kali-lab:~# sed -i 's/^XKBLAYOUT=.*/XKBLAYOUT="gb"/' /etc/default/keyboard
root@kali-lab:~# grep '^XKBLAYOUT' /etc/default/keyboard
XKBLAYOUT="gb"
```

Record: `timedatectl` reports **`Europe/London`**, `/etc/timezone` contains **`Europe/London`**, and
`/etc/default/keyboard` has **`XKBLAYOUT="gb"`**. Command used to set the timezone:
**`timedatectl set-timezone Europe/London`**.

**Why this works:** `timedatectl set-timezone` repoints the symlink `/etc/localtime` at
`/usr/share/zoneinfo/Europe/London` and records the name in `/etc/timezone` — both persistent, so
the clock displays correctly after a reboot. The keyboard layout is a single persistent variable;
on a desktop install you would normally run `dpkg-reconfigure keyboard-configuration` for a menu, or
`localectl set-keymap gb`, but editing `XKBLAYOUT` directly is the same end result and easy to verify.

**Dead end:** setting the timezone with `export TZ=Europe/London` changes it only for the current
shell and nothing is written — it would be gone next login. Use `timedatectl` for a real change.

---

## Exercise 5 — Configure a static address with NetworkManager

```bash
root@kali-lab:~# nmcli connection add type dummy ifname dummy0 con-name lab-static \
    ipv4.method manual ipv4.addresses 10.13.37.5/24 ipv4.gateway 10.13.37.1 ipv4.dns 1.1.1.1
Connection 'lab-static' (…) successfully added.

root@kali-lab:~# nmcli connection up lab-static
Connection successfully activated (D-Bus active path: …)

root@kali-lab:~# ip -brief addr show dummy0
dummy0           UNKNOWN        10.13.37.5/24

root@kali-lab:~# nmcli connection show lab-static | grep -E 'ipv4.method|ipv4.dns'
ipv4.method:                            manual
ipv4.dns:                               1.1.1.1

root@kali-lab:~# ls /etc/NetworkManager/system-connections/
lab-static.nmconnection
```

Record: `dummy0` carries **`10.13.37.5/24`**; the profile's `ipv4.method` is **`manual`** with DNS
**`1.1.1.1`**; and the profile file **`lab-static.nmconnection`** exists in
`/etc/NetworkManager/system-connections/`.

**Why this works:** `ipv4.method manual` is NetworkManager's term for a **static** address (versus
`auto` = DHCP). `nmcli connection add` creates the profile *and* `nmcli connection up` applies it,
so you get both the runtime address and the persistent on-disk profile in two commands. The
`.nmconnection` file (mode `600`, root-only, because it can hold secrets) is why this configuration
returns after Exercise 7's reboot.

**Why a dummy interface:** a dummy device is a real kernel interface that goes nowhere, so you can
practise full static configuration without any risk of cutting the container's actual `eth0`
(which Docker manages and NetworkManager is told to leave alone, see the Dockerfile's
`10-unmanage-eth0.conf`).

The classic **ifupdown** alternative, for comparison, would be a stanza in
`/etc/network/interfaces` brought up with `ifup dummy0`:

```
auto dummy0
iface dummy0 inet static
    address 10.13.37.5/24
    gateway 10.13.37.1
```

You would use one scheme *or* the other on a given interface, never both.

---

## Exercise 6 — Customize the shell so it persists

```bash
root@kali-lab:~# cat >> ~/.zshrc <<'EOF'

# --- PEN-103 M05 customizations ---
alias ll='ls -lah'
export EDITOR=nano
EOF

# Prove it in a BRAND-NEW interactive shell (not the current one):
root@kali-lab:~# zsh -ic 'alias ll; echo "EDITOR=$EDITOR"'
ll='ls -lah'
EDITOR=nano
```

Record: the `zsh -ic` output shows **`ll='ls -lah'`** and **`EDITOR=nano`**; the file edited was
**`~/.zshrc`** (i.e. `/root/.zshrc`).

**Why this works:** every interactive Zsh sources `~/.zshrc` at startup, so anything written there
is reapplied in all future shells and after reboots — that is what makes it persistent. `zsh -i`
forces an interactive shell (which reads `.zshrc`) and `-c` runs a command in it, so it is a clean
test that the file — not your current session — holds the settings. Using `>>` (append) rather than
`>` (overwrite) is important: `>` would wipe the existing `.zshrc`.

**Dead end:** typing `alias ll='ls -lah'` directly at the prompt works, but only in that one shell;
close it and the alias is gone. To take effect in the current shell *without* opening a new one you
would `source ~/.zshrc`.

---

## Exercise 7 — Prove persistence across a reboot

```bash
# 1) A deliberately non-persistent, runtime-only change:
root@kali-lab:~# ip addr add 10.99.99.99/24 dev eth0
root@kali-lab:~# ip -brief addr show eth0
eth0             UP             172.28.5.10/24 10.99.99.99/24      # present now

# 2) Reboot the machine (from the HOST):
#    docker restart pen103-m05-kali
#    ...wait a few seconds...
#    docker exec -it pen103-m05-kali bash

# 3) After the reboot, check each item:
root@kali-lab:~# systemctl is-enabled ssh && systemctl is-active ssh
enabled
active
root@kali-lab:~# id analyst >/dev/null && echo "analyst exists"
analyst exists
root@kali-lab:~# cat /etc/timezone
Europe/London
root@kali-lab:~# ip -brief addr show dummy0
dummy0           UNKNOWN        10.13.37.5/24
root@kali-lab:~# zsh -ic 'alias ll'
ll='ls -lah'
root@kali-lab:~# ip -brief addr show eth0 | grep 10.99 || echo "10.99.99.99 is GONE"
10.99.99.99 is GONE
```

Expected results block:

| Item | After reboot | Why |
|------|--------------|-----|
| SSH service | **survived** (enabled + active) | `enable` wrote a `*.wants` symlink on disk |
| `analyst` user | **survived** | account is a line in `/etc/passwd` (+ `/etc/shadow`) |
| Timezone `Europe/London` | **survived** | recorded in `/etc/timezone` + `/etc/localtime` |
| `dummy0` static `10.13.37.5` | **survived** | NetworkManager profile file reactivated on boot |
| `ll` alias | **survived** | lives in `~/.zshrc`, sourced by every new shell |
| `10.99.99.99` on eth0 | **GONE** | `ip addr add` changed only runtime state; no file written |

**Why this works:** this is the whole module in one experiment. Everything configured through a
proper tool wrote a file in `/etc` or your home directory, and systemd/NetworkManager/the shell read
those files back on boot and rebuilt the runtime state. The one thing done "by hand at runtime"
(`ip addr add`) wrote nothing, so it simply never returned. When you want a change to stick, ask:
*which file did this write?* If the answer is "none", it is runtime-only.

> `docker restart` reboots the container but keeps its filesystem, which is exactly why the
> persistent changes survive. A full `docker compose down && up` (or `./teardown.sh` then
> `./setup.sh`) rebuilds the container from the image and would reset *everything* — a useful way to
> get a clean slate, and a reminder that container images, not running containers, are the source of
> truth.

---

## Self-check quiz

Try to answer before reading the solutions.

1. What four pieces of information does a Linux host need to communicate on a network beyond its own
   subnet?
2. What is the difference between a **DHCP** and a **static** address, and when would you prefer
   static?
3. A teammate runs `systemctl start postgresql`, reboots, and complains the database is down again.
   What did they forget, and what single command fixes it properly?
4. Explain the difference between `systemctl is-enabled X` and `systemctl is-active X`.
5. Why is `usermod -aG sudo bob` correct but `usermod -G sudo bob` dangerous?
6. Which file holds users' **hashed passwords**, and why is it not `/etc/passwd`?
7. You set `export TZ=Europe/London` in your shell and the clock looks right, but after a reboot the
   timezone is wrong again. Why, and what should you have run?
8. Where does NetworkManager store a connection profile on disk, and why does that location explain
   the Exercise 7 result?
9. You add `alias gobuster-fast='...'` by typing it at the prompt; it works, but it is gone after
   you close the terminal. What happened, and where should the alias go to persist?
10. In one sentence, give the test that decides whether any configuration change will survive a
    reboot.

### Answers

1. An **interface** to send on, an **IP address with prefix** (e.g. `/24`), a **default gateway**
   (route to other networks), and a **DNS resolver** (to turn names into addresses).
2. **DHCP** obtains the address automatically from a server on a time-limited lease, so it can
   change; **static** means you fix the address, prefix, gateway and DNS yourself so they never
   change. Prefer static for servers or any host something must reliably connect back to.
3. They used `start` (runtime only), not `enable`, so the service was not set to launch at boot. Fix
   it with **`systemctl enable --now postgresql`** (enables for boot *and* starts it now).
4. `is-enabled` reports the **boot** behaviour — whether the unit is set to start automatically on
   the next boot. `is-active` reports whether it is **running right now**. The two are independent.
5. `-aG` **appends** `sudo` to bob's existing supplementary groups. `-G` *without* `-a` **replaces**
   his entire supplementary group list with just `sudo`, silently removing every other group he was
   in — a common way to break an account.
6. **`/etc/shadow`**, which is readable only by root. `/etc/passwd` is world-readable (many programs
   need the username↔UID mapping), so putting password hashes there would expose them to every user.
7. `export TZ=...` only sets an environment variable in that one shell and writes no file, so it
   vanishes on logout/reboot. You should have run **`timedatectl set-timezone Europe/London`**, which
   writes `/etc/timezone` and `/etc/localtime`.
8. In **`/etc/NetworkManager/system-connections/<name>.nmconnection`**. Because it is a file on disk,
   NetworkManager reads it on boot and reactivates the static address — which is why `dummy0`'s
   `10.13.37.5` came back in Exercise 7.
9. Typing it at the prompt defines it only in that running shell's memory (runtime state), so closing
   the shell discards it. To persist, put the `alias` line in your shell's startup file —
   **`~/.zshrc`** for Zsh (or `~/.bashrc` for Bash).
10. **Ask which file on disk the change wrote** — if it wrote a config file (in `/etc` or your home
    dir) it persists; if it changed only runtime state and wrote nothing, it is lost on reboot.
