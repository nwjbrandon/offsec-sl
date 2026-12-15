# Answers: Securing and Monitoring Kali Linux

Course: PEN-103 (Kali Linux Revealed) · Module 07 · Level 100 (KLCP)

Full worked solutions for every lab exercise, then a self-check quiz. The lab container is
deterministic (hostname `kali-lab`, Docker address `172.28.7.10`, user `analyst`), so the values
below are what you should see — only timestamps, PIDs and the rolling image's version strings vary.
All commands run **inside** the container (`docker exec -it pen103-m07-kali bash`) as root unless
they start with `docker`.

---

## Exercise 1 — Security policy and attack-surface minimization

A reasonable one-page policy for this machine:

```
SECURITY POLICY - pen103-m07 lab host
Assets:   (1) the analyst account's credentials and sudo rights
          (2) system integrity of /etc and /bin
Threats:  (1) remote login brute-force against exposed services
          (2) a planted/forgotten service widening the attack surface
          (3) tampering with sensitive files (/etc/shadow)
Controls: minimize services (Ex1); harden SSH (Ex2); default-deny firewall (Ex3);
          account aging + locking (Ex4); monitor auth events (Ex5);
          audit sensitive files (Ex6); fail2ban + AIDE integrity (Ex7)
Evidence: ss -tulpn, sshd -T, ufw status, passwd -S, journalctl, ausearch, aide --check
```

Now the surface. Before:

```bash
root@kali-lab:~# ss -tulpn
Netid State  Local Address:Port Peer Address:Port Process
tcp   LISTEN 0.0.0.0:8000       0.0.0.0:*         users:(("python3",pid=355,fd=3))
```

(SSH is *not* here yet — it is disabled until Exercise 2. The only listener is the stray web
service.) Map port 8000 to its unit and shut it for good:

```bash
root@kali-lab:~# systemctl list-units --type=service --state=running | grep -i webish
  lab-webish.service loaded active running Lab stray web service (unnecessary; disable me in Exercise 1)

root@kali-lab:~# systemctl disable --now lab-webish.service
Removed "/etc/systemd/system/multi-user.target.wants/lab-webish.service".

root@kali-lab:~# systemctl is-enabled lab-webish.service
disabled
```

After:

```bash
root@kali-lab:~# ss -tulpn | grep ':8000' || echo "port 8000 closed"
port 8000 closed
```

**Why this works:** `ss -tulpn` is the authoritative list of doors — every listening socket with
its owning program. Minimizing the attack surface means removing doors you do not use;
`disable --now` is the correct single step because it both stops the service *now* and removes the
`multi-user.target.wants` boot symlink so it stays off (the mirror of Module 05's `enable --now`).
`systemctl stop` alone would have left it to return at the next boot — the classic trap.

> On a real system you would also `apt purge` a package you never want, so it cannot be started by
> accident at all. Record it in the policy as "not installed" — the strongest form of minimization.

---

## Exercise 2 — Harden the SSH server

```bash
root@kali-lab:~# cat > /etc/ssh/sshd_config.d/99-hardening.conf <<'EOF'
PermitRootLogin no
MaxAuthTries 3
X11Forwarding no
EOF

root@kali-lab:~# sshd -t          # syntax check: no output means valid
root@kali-lab:~#

root@kali-lab:~# sshd -T | grep -Ei 'permitrootlogin|maxauthtries|x11forwarding'
permitrootlogin no
maxauthtries 3
x11forwarding no

root@kali-lab:~# systemctl enable --now ssh
Created symlink /etc/systemd/system/multi-user.target.wants/ssh.service → /usr/lib/systemd/system/ssh.service.

root@kali-lab:~# systemctl is-active ssh
active
root@kali-lab:~# ss -tlnp | grep ':22'
LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=...,fd=3))
```

Record: `sshd -t` silent (valid); the three effective directives from `sshd -T`; `is-active` →
`active`; a listener on port 22.

**Why this works:** the drop-in under `/etc/ssh/sshd_config.d/` is merged into the effective config
by the stock `Include` line, so your settings survive package upgrades that rewrite the main file.
`sshd -t` catches typos *before* you restart — essential, because a bad config plus a restart can
lock you out of a remote box. `sshd -T` is the honest proof: it prints the *computed* configuration
after all includes, so you are checking what SSH will actually enforce, not merely that a file
exists. We left `PasswordAuthentication` on deliberately so Exercise 7 has something to brute-force;
the `sshd_config.d` comment in the lab README reminds you that production should be key-only.

**Dead end worth knowing:** editing `/etc/ssh/sshd_config` directly "works" until the next upgrade
presents a conffile prompt or silently reverts your change — the drop-in directory exists precisely
to avoid that.

---

## Exercise 3 — Default-deny host firewall

```bash
root@kali-lab:~# ufw default deny incoming
Default incoming policy changed to 'deny'
root@kali-lab:~# ufw default allow outgoing
Default outgoing policy changed to 'allow'
root@kali-lab:~# ufw allow 22/tcp
Rules updated
Rules updated (v6)
root@kali-lab:~# ufw --force enable
Firewall is active and enabled on system startup

root@kali-lab:~# ufw status verbose
Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
22/tcp (v6)                ALLOW IN    Anywhere (v6)
```

Confirm it is loaded into the kernel's packet filter (Kali uses the nftables backend; `iptables`
here is the `iptables-nft` compatibility shim pointing at the same ruleset):

```bash
root@kali-lab:~# iptables -L -n | grep -A2 ufw-user-input
Chain ufw-user-input (1 references)
target     prot opt source       destination
ACCEPT     tcp  --  0.0.0.0/0    0.0.0.0/0    tcp dpt:22

root@kali-lab:~# nft list ruleset | grep -i 'dport 22'
        tcp dport 22 counter packets 0 bytes 0 accept
```

Record: `ufw status verbose` showing active + deny-incoming + the 22/tcp ALLOW rule; a matching line
from the underlying ruleset; the backend name (iptables-nft / nftables).

**Why this works:** default-deny inbound means the machine ignores every unsolicited packet except
the ports you consciously opened — the smallest possible surface. `ufw` is only a front-end: it
*compiles* your intent into real `nftables` rules and loads them. Reading the ruleset directly proves
`ufw status` is telling the truth and teaches you the layer you would inspect during an incident,
when the running kernel rules — not the convenience tool — are ground truth.

**Dead end worth knowing:** on a host you reach *over* SSH, running `ufw enable` before `ufw allow
22/tcp` drops your own session. Always open your management port first. (`--force enable` just skips
the interactive "this may disrupt connections" prompt.)

---

## Exercise 4 — Lock down the `analyst` account

```bash
root@kali-lab:~# passwd -S analyst
analyst P 2026-12-16 0 99999 7 -1

root@kali-lab:~# chage -M 90 -W 7 analyst
root@kali-lab:~# chage -l analyst
...
Maximum number of days between password change          : 90
Number of days of warning before password expires       : 7

# Incident response: lock, confirm, unlock.
root@kali-lab:~# passwd -l analyst
passwd: password expiry information changed.
root@kali-lab:~# passwd -S analyst
analyst L 2026-12-16 0 90 7 -1

root@kali-lab:~# passwd -u analyst
passwd: password expiry information changed.
root@kali-lab:~# passwd -S analyst
analyst P 2026-12-16 0 90 7 -1
```

Record: `chage -l` showing the 90-day maximum and 7-day warning; the `passwd -S` status going
`P` → `L` → `P`. The field that tells you the lock state is the **second** field of `passwd -S`:
`P` = usable password, `L` = locked, `NP` = no password.

**Why this works:** `chage` edits the aging fields in `/etc/shadow` (max age, warning window), so a
stale password is forced to rotate. `passwd -l` prepends a `!` to the stored hash, which can never
match any input — a reversible disable that keeps the account present for forensics while denying
login. `passwd -u` removes the `!`. This is the correct first move when you suspect an account is
compromised: cut off access without destroying evidence.

**Dead end worth knowing:** `usermod -L`/`-U` do the same lock/unlock; deleting the user (`userdel`)
would also stop logins but throws away the account you may need to investigate — lock, do not delete.

---

## Exercise 5 — Detect a failed authentication

Generate a failure, e.g. a wrong-password `sudo` as `analyst`:

```bash
root@kali-lab:~# su - analyst -c 'echo wrongpass | sudo -S id' 2>/dev/null
# (type a wrong password / feed a wrong one; it is rejected)
```

Find it in the text log:

```bash
root@kali-lab:~# grep -Ei 'sudo:.*incorrect|authentication failure' /var/log/auth.log | tail -2
Dec 16 10:42:01 kali-lab sudo:  analyst : 1 incorrect password attempt ; TTY=pts/1 ; PWD=/home/analyst ; USER=root ; COMMAND=/usr/bin/id
```

Find the same event in the journal with a filter (any of these isolate it):

```bash
root@kali-lab:~# journalctl -t sudo --since "10 min ago"
Dec 16 10:42:01 kali-lab sudo[1234]:  analyst : 1 incorrect password attempt ; TTY=pts/1 ; USER=root ; COMMAND=/usr/bin/id

# alternatives that work equally well:
root@kali-lab:~# journalctl _COMM=sudo --since "10 min ago"
root@kali-lab:~# journalctl -p warning --since "10 min ago"
```

Record: the `auth.log` line and the filtered `journalctl` command plus its matching output.

**Why this works:** authentication is security-relevant, so both `rsyslog` (into `/var/log/auth.log`)
and the systemd journal record every attempt, success or failure. The point of the exercise is not
that logs exist — it is reaching the one line that matters with a *filter* (`-t`/`_COMM` by program,
`-p` by priority, `--since` by time) rather than scrolling. That is the difference between "I think
nothing happened" and "nothing happened, and here is the query that proves it." (If you used `su`
instead, grep for `authentication failure` and filter the journal with `journalctl -t su`.)

---

## Exercise 6 — Watch a sensitive file with auditd

```bash
root@kali-lab:~# systemctl start auditd
root@kali-lab:~# auditctl -w /etc/shadow -p wa -k shadow-watch
root@kali-lab:~# auditctl -l
-w /etc/shadow -p wa -k shadow-watch

# trigger it by writing /etc/shadow:
root@kali-lab:~# echo 'analyst:analyst123' | chpasswd

root@kali-lab:~# ausearch -k shadow-watch -i | tail
type=SYSCALL msg=audit(12/16/2026 10:50:11.__:__) : arch=x86_64 syscall=openat success=yes ...
  auid=root uid=root gid=root ... comm=chpasswd exe=/usr/sbin/chpasswd key=shadow-watch
type=PATH ... name=/etc/shadow ... nametype=NORMAL
```

Record: the `auditctl -l` output listing the watch, and an `ausearch -k shadow-watch -i` event
showing `/etc/shadow`, the `comm`/`exe` that touched it, and the time.

**Why this works:** auditd records at the **kernel/syscall** level, so it captures the access no
matter which program did it and whether that program chose to log anything. `-w /etc/shadow -p wa`
watches for writes and attribute changes; `-k` labels events so `ausearch -k` retrieves exactly
them; `-i` interprets raw numbers (UIDs, syscall numbers) into names. This answers the forensic
question logs often cannot: *who changed this file, with what program, and when?*

**Container limitation (expected):** inside Docker you may see `auditctl` print `Error (Operation not
permitted)` or add the rule but never produce events, because the audit subsystem is global to the
kernel and not namespaced per container. That is a limitation of the environment, not a mistake in
your commands. Run the exercise on a **Kali VM** (identical commands) and note in `findings.txt`
which environment produced the event. Making persistent rules survive reboots uses
`/etc/audit/rules.d/audit.rules` (e.g. a line `-w /etc/shadow -p wa -k shadow-watch`).

---

## Exercise 7 — Capstone: catch a brute-force and prove integrity

**1. Baseline integrity with AIDE.**

```bash
root@kali-lab:~# aideinit -y -f
Running aide --init...
AIDE initialized database at /var/lib/aide/aide.db.new
root@kali-lab:~# mv -f /var/lib/aide/aide.db.new /var/lib/aide/aide.db
root@kali-lab:~# aide --check
...
AIDE found NO differences between database and filesystem. Looks okay!!
```

**2. Arm fail2ban.**

```bash
root@kali-lab:~# cat > /etc/fail2ban/jail.local <<'EOF'
[DEFAULT]
bantime  = 10m
findtime = 10m
maxretry = 3

[sshd]
enabled  = true
backend  = systemd
EOF
root@kali-lab:~# systemctl enable --now fail2ban
root@kali-lab:~# fail2ban-client status sshd
Status for the jail: sshd
|- Filter
|  |- Currently failed: 0
|  `- Total failed:     0
`- Actions
   |- Currently banned: 0
   `- Banned IP list:
```

**3. Attack yourself** (local, self-inflicted; each attempt is rejected):

```bash
root@kali-lab:~# for i in $(seq 1 5); do \
    ssh -o StrictHostKeyChecking=no -o PreferredAuthentications=password \
        -o PubkeyAuthentication=no nosuchuser@127.0.0.1 true 2>/dev/null; \
  done
# five rejected password prompts; fail2ban is counting them in the journal
```

(If `ssh` returns instantly without a prompt, add `-o NumberOfPasswordPrompts=1`; the goal is to
make sshd log repeated failures, which it does for a bad user/password.)

**4. Detect and respond.**

```bash
root@kali-lab:~# fail2ban-client status sshd
Status for the jail: sshd
|- Filter
|  |- Currently failed: 0
|  `- Total failed:     5
`- Actions
   |- Currently banned: 1
   `- Banned IP list:   127.0.0.1

# the ban is a real firewall rule fail2ban inserted:
root@kali-lab:~# iptables -L -n | grep -i f2b
Chain f2b-sshd (1 references)
REJECT  all -- 127.0.0.1  0.0.0.0/0  reject-with icmp-port-unreachable
# (nftables view: nft list ruleset | grep -A3 f2b-sshd)
```

**5. Reconstruct the timeline** from the journal:

```bash
root@kali-lab:~# journalctl -u ssh --since "10 min ago" | grep -Ei 'invalid user|failed|authentication failure'
Dec 16 11:05:01 kali-lab sshd[...]: Invalid user nosuchuser from 127.0.0.1 port 51022
Dec 16 11:05:02 kali-lab sshd[...]: Failed password for invalid user nosuchuser from 127.0.0.1 ...
... (x5)
```

**6. Confirm integrity.**

```bash
root@kali-lab:~# aide --check
...
Changed entries:
f   ...    : /etc/fail2ban/jail.local      (added)
f   ...    : /etc/ssh/sshd_config.d/99-hardening.conf
f   ...    : /etc/passwd  (if accounts changed)
```

Explanation to record: AIDE reports exactly the files *you* legitimately changed during the lab —
the new `jail.local`, your SSH drop-in, perhaps `/etc/shadow`/`/etc/passwd` from the account work.
**That is a success, not an alarm:** integrity monitoring tells you *what* changed; you supply the
judgement of whether each change was authorized. An entry you could *not* explain is the one that
would start an investigation.

Record: the clean initial `aide --check`; the `fail2ban-client status sshd` with `127.0.0.1` under
Banned IP list; the `f2b-sshd` REJECT rule; the journal timeline; the final `aide --check` with your
one-line explanation of each change.

**Why this works — the whole loop:** AIDE gives you a trusted "before" snapshot; fail2ban watches
the journal for the brute-force pattern and, at the threshold, *acts* by writing a firewall rule to
drop the attacker — detection joined to response. The journal lets you reconstruct precisely what
happened, and the second AIDE check proves the attacker changed nothing on disk. Hardening
(Exercises 1-4) shrank what the attacker could reach; monitoring (5-7) guaranteed the attempt left a
trace you found. That pairing is the entire module.

---

## Self-check quiz

Try to answer before reading the solutions.

1. Name the three properties of the **CIA triad** and give one control from this module that
   protects each.
2. What is an **attack surface**, and what is the single cheapest way to reduce it?
3. You run `systemctl stop apache2` on a server and move on. Why might the service be back tomorrow,
   and what command would have shut it for good?
4. Why should SSH changes go in `/etc/ssh/sshd_config.d/` and be checked with `sshd -T` rather than
   just editing `sshd_config`?
5. In a default-deny firewall, what is the one rule you must add *before* enabling it on a host you
   administer over SSH, and why?
6. What does LUKS full-disk encryption protect against, and what does it explicitly **not** protect?
7. In `passwd -S bob` output, which field tells you whether the account is locked, and what are its
   possible values?
8. What does **auditd** record that ordinary log files may miss, and name one reason it can fail
   inside a Docker container.
9. A colleague says "fail2ban banned the attacker." Where, concretely, does that ban live, and how
   would you see it?
10. `aide --check` reports three changed files in `/etc`. Is this automatically a security incident?
    Explain.

### Answers

1. **Confidentiality** (LUKS disk encryption, SSH key auth, `/etc/shadow` permissions),
   **Integrity** (AIDE baselines, auditd watches, file permissions), **Availability** (a firewall
   that drops floods, not locking yourself out, backups). Any one control per property is fine.
2. The **attack surface** is the sum of all the ways an attacker can interact with the machine —
   every listening port, enabled service and accessible account. The cheapest reduction is to **turn
   off / remove services you do not need** (`systemctl disable --now`, then `apt purge`), found by
   inventorying listeners with `ss -tulpn`.
3. `systemctl stop` changes only the **runtime** state; the service is still *enabled*, so the boot
   symlink restarts it at the next reboot. **`systemctl disable --now apache2`** stops it now *and*
   removes the boot symlink.
4. The stock `sshd_config` can be rewritten by package upgrades, silently reverting hand edits;
   drop-ins in `sshd_config.d/` are preserved and merged in. `sshd -T` prints the **effective**
   configuration after all includes, so it proves your setting is actually in force — and `sshd -t`
   catches a syntax error *before* a restart can lock you out.
5. The rule **allowing your management port** (e.g. `ufw allow 22/tcp`). Default-deny blocks all
   inbound traffic, so enabling it without first permitting SSH would drop your own live connection
   and you could not get back in.
6. LUKS protects **data at rest** — a powered-off or stolen disk, which without the passphrase is
   unreadable. It does **not** protect a running, unlocked machine: once booted and unlocked, the
   data is decrypted in use and visible to any malware running as you or anyone at your unlocked
   screen.
7. The **second field** of `passwd -S`. Values: **`P`** = usable password, **`L`** = locked,
   **`NP`** = no password set.
8. auditd records events at the **kernel/syscall** level — e.g. every write to `/etc/shadow` with
   the user, program and time — so it captures access even when the program involved logs nothing
   (or has been tampered with). It can fail in Docker because the kernel audit subsystem is
   **global, not per-container**, so `auditctl` may be refused or produce no events; use a VM.
9. The ban is a **firewall rule** fail2ban inserted into the kernel's packet filter — a REJECT/DROP
   for that source IP, typically in an `f2b-sshd` chain. See it with `fail2ban-client status sshd`
   (Banned IP list) and `iptables -L -n` / `nft list ruleset` (the `f2b-*` chain).
10. **Not automatically.** AIDE reports *what changed*; it cannot know whether a change was
    authorized. If the three files are ones you knowingly edited (a new jail config, your SSH
    drop-in), that is expected. It becomes an incident when a reported change is one **no one can
    account for** — that is the signal to investigate.
