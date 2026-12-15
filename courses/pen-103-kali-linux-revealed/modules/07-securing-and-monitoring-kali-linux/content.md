# Securing and Monitoring Kali Linux

Course: PEN-103 (Kali Linux Revealed) · Module 07 · Level 100 (KLCP)

> Official description: *Best practices for securing your Kali system and monitoring for unauthorized access.*

Modules 01-06 got you to a working, configured, self-supporting Kali machine: you can install it,
put it on the network, run services, create users, and troubleshoot it yourself. This module turns
the question around. Instead of *"how do I make this work?"* it asks *"how do I keep this machine
safe, and how would I **know** if someone got in?"*

That question matters more for Kali than for an ordinary laptop. A penetration tester's machine
holds client credentials, scoping documents, captured hashes, VPN keys and tool output — a shopping
list for anyone who compromises it. An attacker who owns *your* box inherits everything you are
trusted to touch. So the defensive posture of the tester's own machine is a professional
responsibility, not an afterthought. This module is entirely **defensive**: every technique hardens
the learner's *own* system or helps them detect tampering with it. Nothing here attacks anyone else.

Securing a machine is two jobs that work together:

- **Hardening** — shrinking what an attacker can reach and making each remaining door stronger:
  patching, turning off services you do not need, tightening remote access, standing up a firewall,
  enforcing good passwords, and encrypting the disk.
- **Monitoring** — assuming some attempt will get through anyway, and arranging that it leaves a
  trace you can find: logs, the systemd journal, the kernel audit system, file-integrity checks and
  automated intrusion response.

Neither is enough alone. Hardening with no monitoring means a breach is silent; monitoring with no
hardening means you watch yourself get owned. A **security policy** is simply the written decision
about how much of each you will do, and why. Every term is defined the first time it appears, and
every command is shown with the output you should expect. The companion lab runs all of this on a
local Kali container you build and throw away, so you can lock things down and break them safely.

## Learning objectives

By the end of this module you should be able to:

1. Explain what a **security policy** is and write a minimal one for a single machine: assets,
   threats, and the specific controls you will apply (the **CIA triad** as the organizing idea).
2. **Harden a host** from first principles: keep it patched, enumerate and **minimize running
   services** (reduce the *attack surface*), and harden the **SSH** server with a validated
   configuration.
3. Stand up a **host firewall** with `ufw`, state the default-deny principle, and read the
   underlying `iptables`/`nftables` rules it generates.
4. Apply **password and account security**: a password policy, account locking and expiry, and the
   roles of `/etc/shadow`, `login.defs` and PAM.
5. Describe **full-disk encryption** (LUKS) at rest — what it does and does not protect — and
   where it fits in the policy (recap from Module 04).
6. **Monitor** a host and detect unauthorized activity using log files, the **systemd journal**
   (`journalctl`), the kernel audit framework (**auditd**/`ausearch`), a **file-integrity** baseline
   (AIDE), and automated response with **fail2ban**.

## Background

### The idea behind all of it: the CIA triad

Security is usually framed around three properties you are trying to preserve. They are worth
naming because every control in this module protects at least one of them:

- **Confidentiality** — only the right people can read the data. (Disk encryption, file permissions,
  SSH key auth.)
- **Integrity** — data and the system cannot be changed without authorization or detection. (File
  permissions, AIDE, auditd.)
- **Availability** — the system and data are there when you need them. (Backups, not locking
  yourself out, a firewall that drops floods.)

A control that improves one can hurt another — encrypt a disk and lose the passphrase, and you have
destroyed *availability* to protect *confidentiality*. That trade-off is exactly what a policy is
for: it records which property you are willing to spend to buy another, and why.

### What a security policy actually is

A **security policy** is a short written answer to four questions:

1. **What am I protecting?** (assets — client data, keys, tool output, the machine's integrity)
2. **From whom, and how might they get in?** (threats — stolen laptop, exposed SSH, malicious
   download, a shared network)
3. **What controls will I apply?** (the concrete settings from this module)
4. **How will I know if a control failed?** (what I will monitor, and how often I will look)

It does not need to be long. For a single tester's laptop, one page is plenty. Its value is that it
turns "be secure" — which is unmeasurable — into a checklist you can actually verify. The lab's
first exercise has you write one, then spend the rest of the lab implementing it.

```
   POLICY (what & why)                      CONTROLS (how)                 EVIDENCE (did it work?)
   ────────────────────                     ──────────────                ─────────────────────
   protect client data   ──────────────▶   disk encryption, 0600 keys  ──▶ file perms, LUKS status
   limit remote access   ──────────────▶   SSH hardening + firewall    ──▶ sshd -T, ufw status
   detect intrusion      ──────────────▶   auditd, fail2ban, AIDE      ──▶ ausearch, bans, aide --check
```

### Attack surface: the thing you are shrinking

Every program listening on a network port, every enabled service, every account with a password, is
a **door** an attacker can try. The sum of all those doors is the machine's **attack surface**. The
single most effective hardening step is also the cheapest: *turn off the doors you are not using.*
A service that is not installed cannot be exploited; a service that is installed but stopped and
disabled cannot be reached. This is why hardening always starts with an **inventory** — you cannot
shrink what you have not listed.

### Full-disk encryption at rest (recap)

Module 04 introduced encrypting the install with **LUKS** (Linux Unified Key Setup — the standard
Linux disk-encryption format). It is worth restating *what problem it solves* because beginners
routinely over- or under-estimate it:

- **It protects data at rest** — a powered-off or stolen laptop. Without the passphrase, the disk is
  indistinguishable from random noise, so the thief gets the hardware but not the client data.
- **It does NOT protect a running, unlocked machine.** Once you have booted and entered the
  passphrase, the data is decrypted in use; malware running as you, or someone at your unlocked
  screen, sees everything. LUKS is a lock on the door you use when you leave, not a guard who stays
  while you are home.

So disk encryption is one line in the policy ("client data confidentiality if the laptop is lost"),
and it is complementary to — not a substitute for — the runtime controls in the rest of this module.
The lab cannot reproduce LUKS inside a container (there is no real block device to encrypt), so this
part is covered here and in the VM note in the lab; the honest substitute is to do it on a Kali VM
from Module 04.

### Where the evidence lives: logs and the journal

Linux records what happens in two overlapping places, both of which you met in Module 06:

- **Text log files under `/var/log/`** — `/var/log/auth.log` for authentication (logins, `sudo`,
  SSH), `/var/log/syslog` for general messages, and service-specific files. Written by the logging
  daemon (`rsyslog`).
- **The systemd journal** — a structured, indexed binary log read with `journalctl`. It captures the
  same events plus per-unit output, and can filter by service, time, priority and even the audit
  identifier.

For security monitoring the key insight is that **an authentication attempt, successful or failed,
is logged**. A failed `sudo`, a rejected SSH password, a locked account — each leaves a line. The
monitoring half of this module is largely about knowing which line to look for and how to find it
fast.

## Technique walkthroughs

### 1. Inventory and minimize the attack surface

Before changing anything, list every listening port and map each to the service that owns it:

```bash
ss -tulpn
```

- `-t` TCP, `-u` UDP, `-l` listening, `-n` numeric ports (no name lookup), `-p` show the owning
  process. Expected output names a program and PID for each port:

```
Netid State  Local Address:Port  Peer Address:Port Process
tcp   LISTEN 0.0.0.0:22          0.0.0.0:*         users:(("sshd",pid=301,fd=3))
tcp   LISTEN 0.0.0.0:8000        0.0.0.0:*         users:(("python3",pid=355,fd=3))
```

For each line, ask: *do I need this reachable?* If not, find and disable the unit:

```bash
systemctl list-units --type=service --state=running   # what is running
systemctl disable --now lab-webish.service             # stop now AND prevent start at boot
```

`disable --now` is the mirror of Module 05's `enable --now`: it stops the service immediately **and**
removes the boot symlink so it stays off. Re-run `ss -tulpn` and confirm the port is gone — that is
your measurable proof the door is shut. If the service is genuinely never needed, go further and
remove its package (`apt purge`, Module 08), so it cannot be started by accident.

**Keep patched.** The other half of shrinking risk is closing known holes:

```bash
sudo apt update          # refresh the package lists
apt list --upgradable    # see what has fixes waiting
sudo apt full-upgrade    # apply them (full-upgrade handles rolling Kali's changing deps)
```

Kali is a **rolling** distribution, so there are no "patch Tuesdays" — updates arrive continuously
and the discipline is simply to run this regularly and before any engagement.

### 2. Harden the SSH server

SSH is the single most attacked service on the internet, so if it is on, it must be tight. Never edit
the main `/etc/ssh/sshd_config` directly for your own changes; drop a file into
`/etc/ssh/sshd_config.d/` so upgrades do not clobber you:

```bash
sudo tee /etc/ssh/sshd_config.d/99-hardening.conf >/dev/null <<'EOF'
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
KbdInteractiveAuthentication no
MaxAuthTries 3
X11Forwarding no
LoginGraceTime 20
EOF
```

What each line buys you:

- `PermitRootLogin no` — an attacker must first compromise an ordinary account *and then* escalate;
  it also means the universally-known username `root` is useless to them.
- `PasswordAuthentication no` + `PubkeyAuthentication yes` — only holders of a private key get in, so
  password-guessing (the attack fail2ban defends against) becomes impossible. **Set up your key
  first** or you will lock yourself out.
- `MaxAuthTries 3`, `LoginGraceTime 20` — fewer guesses per connection, less time to make them.

Validate **before** restarting — a syntax error can lock you out:

```bash
sudo sshd -t                       # syntax check; silence = OK
sudo sshd -T | grep -Ei 'permitrootlogin|passwordauthentication|maxauthtries'
```

`sshd -T` prints the *effective* configuration after all drop-ins are merged — this is the honest
proof your setting took, not just that the file exists. Then apply it:

```bash
sudo systemctl restart ssh
```

### 3. Stand up a host firewall with ufw

A **firewall** decides, per packet, whether to allow or drop traffic. The guiding rule is
**default-deny inbound**: block everything coming in, then open only the ports you consciously need.
`ufw` ("Uncomplicated Firewall") is a friendly front-end over the kernel's packet filter.

```bash
sudo ufw default deny incoming     # drop inbound by default
sudo ufw default allow outgoing    # you can still reach out
sudo ufw allow 22/tcp              # permit SSH (the one door you kept)
sudo ufw enable                    # turn it on (survives reboot)
sudo ufw status verbose            # read back the policy
```

Expected:

```
Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)
To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
```

`ufw` is only a front-end; it writes real rules into the kernel. On modern Kali that is `nftables`,
historically `iptables`. You can read the generated rules directly — proof that `ufw status` is not
lying:

```bash
sudo iptables -L -n          # legacy view (via the iptables-nft shim)
sudo nft list ruleset        # native nftables view
```

You will see your allow-22 rule and a default drop/reject policy. Knowing both layers matters: `ufw`
is what you *configure*, `iptables`/`nftables` is what actually *runs*, and in an incident you read
the running ruleset to see what the box is really enforcing.

### 4. Password and account security

Three mechanisms work together:

- **`/etc/shadow`** stores password hashes (root-only; recap from Module 05). You never edit it by
  hand — tools do.
- **`/etc/login.defs`** sets system-wide defaults for *new* passwords: maximum age, minimum length
  warning window.
- **PAM** (Pluggable Authentication Modules, `/etc/pam.d/`) enforces *strength* at the moment a
  password is set — e.g. `pam_pwquality` rejects short or dictionary passwords.

Useful operations:

```bash
passwd -S analyst                     # status: locked? last change? expiry?
sudo passwd -l analyst                # LOCK the account (disable password login)
sudo passwd -u analyst                # unlock
sudo chage -M 90 -W 7 analyst         # expire password every 90 days, warn 7 days before
sudo chage -l analyst                 # list aging settings
```

`passwd -S` prints a status line whose second field is `L` (locked), `P` (usable password) or `NP`
(no password) — a one-glance audit of an account. Locking is the fast response when you suspect an
account is compromised: it stays on the system (for forensics) but cannot log in.

### 5. Monitor: find an event in the logs and the journal

Every authentication event is recorded. To find failed logins and `sudo` misuse:

```bash
# text log (auth.log), classic approach:
sudo grep -Ei 'authentication failure|failed password|sudo:.*incorrect' /var/log/auth.log

# systemd journal, same events, more precisely:
journalctl -t sudo --since "10 min ago"            # messages tagged 'sudo'
journalctl _SYSTEMD_UNIT=ssh.service --since today # everything sshd logged today
journalctl -p warning --since "1 hour ago"         # priority 'warning' and worse
```

- `-t TAG` filters by syslog tag; `-p` by priority (`emerg`..`debug`); `_SYSTEMD_UNIT=` by the
  service that produced the line; `--since`/`--until` by time. A failed `sudo` looks like:

```
sudo: analyst : 1 incorrect password attempt ; TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/id
```

The skill is knowing that *this line exists* and reaching it in one command instead of scrolling.
That is the whole difference between "I think nothing happened" and "nothing happened, and here is
the query that proves it."

### 6. The kernel audit framework: auditd

Logs record what *programs choose* to report. **auditd** records what the *kernel* sees, at the
syscall level, and it cannot be talked out of it by a misbehaving program. You tell it to **watch**
a file or a syscall, and every access is written to `/var/log/audit/audit.log` with who, when and
how.

```bash
# watch a sensitive file for any write or attribute change, tag it 'shadow-watch':
sudo auditctl -w /etc/shadow -p wa -k shadow-watch
sudo auditctl -l                       # list active rules

# ... something touches /etc/shadow ...

# find every event with that key:
sudo ausearch -k shadow-watch -i       # -i = interpret UIDs/syscalls into names
```

- `-w FILE` watch a path, `-p wa` on *w*rite and *a*ttribute change, `-k KEY` a label you search by.
  `ausearch -k KEY` pulls back exactly those events; `-i` makes them human-readable.

Persistent rules go in `/etc/audit/rules.d/*.rules`. auditd is the tool that answers "*who changed
this file, and when?*" long after the fact — the backbone of integrity monitoring and incident
forensics.

> **Honest limitation.** The kernel audit subsystem is *global to the kernel*, not per-container, so
> auditd often cannot run cleanly inside a Docker container (you may see `auditctl` refuse, or rules
> that never produce events). The lab flags this and gives a Kali-VM fallback for the auditd
> exercise; everything else in the lab runs in the container.

### 7. File-integrity monitoring with AIDE

A **file-integrity** tool takes a cryptographic fingerprint (hash) of important files *now*, while
you trust the system, and later re-hashes them to see what changed. **AIDE** (Advanced Intrusion
Detection Environment) is the standard choice.

```bash
sudo aideinit                           # build the baseline DB from /etc/aide/aide.conf
sudo mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db   # promote it to "the trusted state"

# ... time passes, a file is added/changed/removed ...

sudo aide --check                       # compare current reality to the baseline
```

`aide --check` reports every added, removed or changed file with which attributes differed (size,
hashes, permissions, mtime). The subtlety beginners miss: the baseline DB is only trustworthy if the
system was clean when you built it, and it must be stored where an attacker cannot quietly rewrite it
(ideally off-box or read-only). A matching baseline is also your fastest "nothing was touched" proof
after an incident.

### 8. Automated intrusion response with fail2ban

Monitoring tells you after the fact; **fail2ban** reacts in real time. It watches a log (or the
journal) for a pattern of failure — say, repeated bad SSH passwords from one IP — and when a
threshold is crossed it **bans** that address by inserting a firewall rule. A "jail" is one
pattern+response pairing.

Minimal SSH jail in `/etc/fail2ban/jail.local`:

```ini
[DEFAULT]
bantime  = 10m
findtime = 10m
maxretry = 3

[sshd]
enabled  = true
backend  = systemd
```

- `maxretry` failures within `findtime` → banned for `bantime`. `backend = systemd` reads the
  journal (robust on Kali, no dependence on a text log path).

```bash
sudo systemctl enable --now fail2ban
sudo fail2ban-client status sshd        # jail stats: currently failed / banned, and the IP list
```

After a few bad logins from an address, `fail2ban-client status sshd` lists it under "Banned IP
list", and you will find a matching DROP/REJECT rule in the firewall. That ban rule — appearing on
its own, from a real attempt — is the measurable "it worked" of the whole monitoring stack.

## Tools reference

| Tool | Purpose | One-line example |
|------|---------|------------------|
| `ss` | list sockets / listening ports | `ss -tulpn` |
| `systemctl` | enable/disable/stop services | `systemctl disable --now lab-webish.service` |
| `apt` | update and patch packages | `apt update && apt full-upgrade` |
| `sshd -T` / `-t` | print effective SSH config / syntax-check | `sshd -T \| grep -i permitrootlogin` |
| `ufw` | host firewall front-end | `ufw default deny incoming; ufw allow 22/tcp; ufw enable` |
| `iptables` / `nft` | read the running packet-filter rules | `iptables -L -n` · `nft list ruleset` |
| `passwd` | set / lock / unlock / inspect accounts | `passwd -S analyst` · `passwd -l analyst` |
| `chage` | password aging and expiry | `chage -M 90 -W 7 analyst` |
| `journalctl` | query the systemd journal | `journalctl -t sudo --since "10 min ago"` |
| `grep` on `/var/log/auth.log` | classic auth-event search | `grep -i 'failed password' /var/log/auth.log` |
| `auditctl` / `ausearch` | kernel audit rules / search | `auditctl -w /etc/shadow -p wa -k sh` · `ausearch -k sh -i` |
| `aide` | file-integrity baseline & check | `aideinit` · `aide --check` |
| `fail2ban-client` | inspect/control intrusion-response jails | `fail2ban-client status sshd` |

## Common pitfalls

- **Locking yourself out of SSH.** Setting `PasswordAuthentication no` *before* installing your
  public key means no one, including you, can log in. Always add the key and test a second session
  before closing your current one.
- **Trusting `ufw enable` without reading it back.** On a host with a running SSH session, enabling a
  default-deny firewall without first allowing 22 can cut your own connection. Allow your management
  port first, and confirm with `ufw status verbose`.
- **Confusing `stop` with `disable`.** `systemctl stop` turns a service off *now*; it comes back at
  the next boot. Use `disable --now` to shut the door for good (mirror of Module 05's lesson).
- **A stale or dirty AIDE baseline.** A baseline built on an already-compromised system blesses the
  attacker's files as "known good". Build it on a clean install, and protect the DB from tampering.
- **Assuming logs are complete and tamper-proof.** A root-level attacker can edit `/var/log`. That is
  exactly why auditd (kernel-level) and off-box log shipping exist; never treat a local text log as
  definitive in a serious incident.
- **`iptables` vs `nftables` confusion.** Kali uses `nftables` by default with an `iptables-nft`
  compatibility shim. `iptables -L` showing rules and `nft list ruleset` showing them are the same
  firewall seen two ways — not two firewalls.
- **Encryption false comfort.** LUKS protects a *powered-off* disk only. It does nothing for a
  running, unlocked machine; plan separate controls for that threat.

## Detection and mitigation

This is a defensive module, so detection *is* the subject, but it is worth tabulating how each
hardening control is verified and how its failure would show up:

| Control | How you verify it | How failure/attack shows up |
|---------|-------------------|-----------------------------|
| Service minimization | `ss -tulpn` shows only intended ports | an unexpected listener appears |
| SSH hardening | `sshd -T` shows your directives | `auth.log`/journal shows accepted password logins you forbade |
| Firewall | `ufw status verbose`, `nft list ruleset` | traffic reaches a port you meant to block |
| Account security | `passwd -S`, `chage -l` | journal shows logins to an account you locked |
| File integrity | `aide --check` returns clean | `aide --check` reports changed/added files in `/etc`, `/bin` |
| Intrusion response | `fail2ban-client status sshd` | repeated failures with **no** ban = jail misconfigured |

The incident-response reflex this builds: when something feels wrong, you do not guess — you run the
verification command for each control and let the evidence (or its absence) tell you what happened.

## Key takeaways

- Security is **hardening** (shrink and strengthen the attack surface) plus **monitoring** (make sure
  a breach leaves a trace you can find). A **security policy** is the one-page decision about how much
  of each you do and why, framed by the **CIA triad**.
- The cheapest, highest-value hardening is **minimizing services** — inventory with `ss -tulpn`,
  then `disable --now` everything you do not need — and **staying patched** with `apt full-upgrade`.
- **SSH** is the most-attacked door: forbid root login and passwords, require keys, and *validate
  with `sshd -T` before restarting*.
- A **default-deny firewall** (`ufw`) over the kernel's `nftables` opens only the ports you chose;
  read the real rules with `nft list ruleset` to trust what is running.
- **Disk encryption (LUKS)** protects data at rest only — a stolen, powered-off machine — and is no
  substitute for runtime controls.
- Monitoring layers: **journald/auth.log** for authentication events, **auditd** for kernel-level
  "who touched this file", **AIDE** for file-integrity baselines, and **fail2ban** to ban repeat
  offenders automatically. Each has a one-command proof it is working.

## Further reading

- Debian Administrator's Handbook, "Security Policy" and "Monitoring" chapters — https://www.debian.org/doc/manuals/debian-handbook/
- Kali Linux documentation — https://www.kali.org/docs/
- `man` pages: `sshd_config(5)`, `ufw(8)`, `auditctl(8)`, `ausearch(8)`, `aide(1)`, `jail.conf(5)`,
  `pam_pwquality(8)`, `login.defs(5)`, `chage(1)`
- OpenSSH server configuration — https://man.openbsd.org/sshd_config
- Linux Audit documentation (auditd/auditctl) — https://github.com/linux-audit/audit-documentation/wiki
- AIDE manual — https://aide.github.io/
- fail2ban documentation — https://github.com/fail2ban/fail2ban/wiki
- nftables wiki — https://wiki.nftables.org/
- CIS Benchmarks (Debian/Linux hardening checklists, free PDFs) — https://www.cisecurity.org/cis-benchmarks
- MITRE ATT&CK: Valid Accounts (T1078), Brute Force (T1110), Account Manipulation (T1098) —
  https://attack.mitre.org/
