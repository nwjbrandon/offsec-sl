# Incident Eradication and Recovery

Course: IR-200, Module 10 · Level 200 (OSIR)

> Official description: *Focus on identifying and eliminating threats quickly to restore normal
> operations.*

Module 09 stopped the bleeding: the compromised host was **contained** — isolated from the network,
its C2 cut, accounts frozen — so the adversary could do no further damage while you investigated.
Containment is deliberately *reversible* and deliberately *incomplete*: the attacker's tools, accounts
and persistence are all still sitting on the box. **Eradication** is the phase where you remove every
one of them, fix the hole that let them in, and prove the host is clean. **Recovery** is the controlled
process of putting the host back into production without re-introducing the compromise — and watching
to be sure it does not come back.

This is the phase where incidents are won or lost quietly. A containment that holds for a week means
nothing if you lift it with one forgotten cron job still beaconing, or restore a host from a backup
taken *after* the attacker was already inside, or bring a still-unpatched server back onto the
production network for the same adversary to walk straight back in. The discipline of this module is
**completeness** (find *all* the footholds, not most of them), **root-cause thinking** (remove the
*reason* you were compromised, not just the symptoms), and **sequencing** (do things in the one order
that does not re-open the incident).

The modelled host for the lab is a Linux web server, but the method — enumerate every persistence
mechanism, map each to a remediation, remediate the root cause, decide rebuild-vs-clean, validate, then
restore under monitoring — is identical on Windows (where persistence lives in Run keys, scheduled
tasks, services, WMI subscriptions and the registry instead of cron, systemd, SUID binaries and
`ld.so.preload`).

## Learning objectives

By the end of this module you should be able to:

1. **Enumerate every foothold and persistence mechanism** an adversary has planted on a contained host
   from host-state telemetry — the initial-access web shell, cron and systemd persistence, rogue
   accounts, backdoor SSH keys, SUID backdoors and a userland rootkit — and tell them apart from benign
   look-alikes.
2. Identify the **root cause** (the initial-access vector and the specific vulnerability) and
   distinguish root-cause remediation from symptom removal.
3. Make and justify the **rebuild-vs-clean** decision against a clear trust threshold, and map each
   foothold to the correct **eradication action**.
4. **Sequence a recovery plan** so that evidence is preserved, footholds are eradicated, the root cause
   is fixed and credentials are rotated *before* containment is lifted, with monitoring live before
   restoration.
5. **Validate eradication** — prove each mechanism is gone and stays gone — and define **exit criteria**
   and **recurrence monitoring** that say when the incident can be closed.

## Background

### Where eradication sits in the lifecycle

```
  NIST SP 800-61 phases          what you hold at the start of this module
  --------------------           ----------------------------------------
  Detection & Analysis  (M06-08)  a scoped, documented incident + evidence
  Containment           (M09)     host isolated; damage stopped; attacker tools STILL PRESENT
  Eradication           (M10) ◀── remove all footholds + fix root cause + decide rebuild/clean
  Recovery              (M10) ◀── validate clean, rotate creds, restore to prod, monitor
  Post-Incident         (M12)     lessons learned
```

Containment and eradication are often collapsed into one in casual conversation, but they answer
different questions. Containment asks *"how do I stop this from getting worse right now?"* and accepts a
degraded, isolated state as the price. Eradication asks *"how do I make this host trustworthy again?"*
and is not finished until nothing the attacker left behind remains. You generally do not eradicate until
you have **scoped** the incident (Module 06) and **preserved evidence** (Modules 07-08), because
eradication is destructive — deleting a web shell or rebuilding a host destroys forensic artifacts you
may still need.

### Foothold vs. persistence vs. root cause

Three terms that are easy to blur and expensive to confuse:

- **Foothold** — the attacker's *current* access to the host. The initial-access artifact (here, an
  uploaded web shell) is a foothold.
- **Persistence** — mechanisms that **re-establish** access after a reboot, a killed process or a
  password change. Cron jobs, systemd units/timers, Run keys, services, scheduled tasks, startup
  scripts, rogue accounts, backdoor SSH keys, SUID backdoors and rootkits are all persistence.
- **Root cause** — the *reason* the compromise was possible: the unpatched vulnerability, the exposed
  service, the weak or reused credential, the misconfiguration. Removing persistence without fixing the
  root cause means the attacker re-enters by the same door tomorrow.

The single most common eradication failure is treating a *symptom* as the root cause: you kill the C2
beacon (symptom), feel done, and miss that the beacon is relaunched every ten minutes by a cron job
(persistence) which exists because an unauthenticated file-upload flaw (root cause) is still live in the
web app. You must peel all three layers.

```
   ROOT CAUSE            PERSISTENCE                        FOOTHOLD / EFFECT
   ----------            -----------                        -----------------
   unauth file upload ─▶ web shell dropped              ─▶  interactive RCE as www-data
   (CVE in the app)      ├─ /etc/cron.d beacon          ─▶  re-contacts C2 every 10 min
                         ├─ systemd service + timer     ─▶  survives reboot
                         ├─ rogue UID-0 account         ─▶  root login retained
                         ├─ backdoor SSH key in /root   ─▶  key-based root login
                         ├─ SUID-root backdoor binary   ─▶  instant privesc for any user
                         └─ /etc/ld.so.preload rootkit  ─▶  hides files/procs from you
```

### Why "find them all" is the hard part

Adversaries deliberately plant **redundant, diverse** persistence precisely so that a defender who
removes the obvious mechanism feels finished while a quieter one survives. A mature actor will not rely
on a single cron job; they will combine a cron job, a systemd timer, a modified login script and a
backdoored account, often with at least one mechanism (a rootkit via `LD_PRELOAD` or
`/etc/ld.so.preload`, a kernel module, a WMI event subscription on Windows) designed specifically to
**hide the others** from your enumeration. Completeness, not cleverness, is the skill. Enumerate every
persistence class systematically rather than hunting for "the" backdoor:

| Linux persistence class | Where to look |
|-------------------------|---------------|
| Scheduled tasks | user crontabs, `/etc/crontab`, `/etc/cron.d/`, `/etc/cron.*`, `at`, systemd **timers** |
| Services / daemons | `/etc/systemd/system/`, `*.service`, enabled unit list, init scripts |
| Accounts | `/etc/passwd` (extra UID-0 users, new service accounts), `sudoers`, group membership |
| Remote access keys | `~/.ssh/authorized_keys` for **every** user (esp. root), host SSH config |
| Startup / login scripts | `/etc/rc.local`, `/etc/profile.d/`, `~/.bashrc`, `~/.bash_profile` |
| Privilege backdoors | SUID/SGID binaries (`find / -perm -4000`), capability grants |
| Loader / rootkit | `/etc/ld.so.preload`, `LD_PRELOAD` in env/scripts, loaded kernel modules |
| Web application | web shells / unexpected scripts in the web root and upload directories |

The equivalent Windows classes are Run/RunOnce keys, Scheduled Tasks, Windows services, WMI event
subscriptions, startup folder, winlogon/userinit, and backdoored local accounts — enumerated with the
same "cover every class" mindset (ATT&CK tactic **TA0003 Persistence** catalogues them).

### Rebuild vs. clean: the trust decision

For every compromised host you make one decision: **rebuild** it from a known-good image and restore
data, or **clean** it in place by removing the attacker's artifacts. The deciding question is *can I
still trust the integrity of this operating system?*

| Clean in place may be acceptable when… | Rebuild is required when… |
|----------------------------------------|---------------------------|
| Compromise was shallow (single unprivileged web shell, no privesc) | Attacker gained **root/SYSTEM** |
| You have **complete, high-confidence** scope of every change | A **rootkit / kernel module / loader hook** is present |
| No kernel-level or loader-level tampering | Scope is uncertain — you cannot prove you found everything |
| The host is quick to re-verify | A **UID-0 / admin backdoor account** existed |
|  | Host is high-value / internet-facing |

When in doubt, **rebuild**. A rootkit (such as an `/etc/ld.so.preload` hook) is disqualifying on its
own: once the thing you use to inspect the system can itself be lying to you, in-place cleaning is
unprovable. Cleaning is faster; rebuilding is trustworthy. Note that rebuilding still requires you to
(a) know the root cause so the fresh host is patched before it faces the network, and (b) restore data
from a backup predating the intrusion — a backup taken during the compromise window may itself carry the
web shell.

### Sequencing: the order that does not re-open the incident

Recovery steps are not interchangeable. A handful of ordering rules prevent the classic self-inflicted
re-compromise:

```
  preserve_evidence
        │   (eradication is destructive — image/collect first)
        ▼
  eradicate_footholds  ──┐
        │                │  (remove every mechanism; or rebuild, which subsumes this)
  remediate_root_cause ──┤  (patch the app / close the vector — a clean host on an unpatched
        │                │   app is re-owned in minutes)
  rotate_credentials  ───┤  (every secret the attacker could have read: app DB creds, SSH keys,
        │                │   service-account passwords, API tokens)
  validate_eradication ──┘  (prove each mechanism is gone BEFORE you trust the host)
        │
  enhanced_monitoring       (detections live BEFORE you expose the host, so recurrence is caught)
        │
  restore_connectivity      (phased: lift containment in stages, verify at each step)
        │
  close_incident            (only when exit criteria are met)
```

The load-bearing constraints: **preserve before eradicate** (don't destroy evidence); **eradicate and
patch and rotate before you lift containment** (never return a dirty or still-vulnerable or
still-trusted-credential host to production); **validate before restore** (trust is earned, not
assumed); and **monitor before restore** (you want the net up before the fish is back in the water, so a
re-compromise attempt trips an alert instead of succeeding silently). Restoration itself is **phased** —
you lift isolation in stages (e.g. limited egress first, then full), verifying at each step, rather than
flipping the host back to full production in one move.

### Validation: proving the negative

Eradication is only finished when you can *demonstrate* it, not assert it. For each mechanism you
removed, define a concrete check that proves absence, and re-run your whole enumeration from scratch
expecting it to come up empty:

- File-based (web shell, SUID backdoor, rootkit lib, cron file): the path is gone and a fresh
  filesystem sweep / integrity baseline finds no equivalent.
- Unit-based (systemd service + timer): `systemctl list-unit-files` no longer lists it, the unit files
  are deleted, and the daemon is reloaded.
- Account-based (rogue user): absent from `/etc/passwd`/`shadow`, no residual cron/keys owned by it.
- Key-based (SSH): the attacker key is absent from every `authorized_keys`.
- Behavioural: no beacon to the C2 after the host is (carefully, in a controlled way) observed; the
  listening backdoor port is closed.

Because a rootkit can make a compromised host lie about its own state, high-assurance validation is done
**from outside** the suspect OS — mount the disk read-only from a trusted system, or validate the fresh
rebuilt image — rather than trusting commands run on the box itself.

### Exit criteria and recurrence monitoring

The incident does not close when the host is back online; it closes when a pre-agreed **exit criteria**
checklist is satisfied, typically: every identified foothold removed *and validated*; root cause
remediated and verified; credentials rotated; the host restored and stable; enhanced monitoring in place;
and **no recurrence observed over a defined watch window** (commonly 14-30 days). That last point is why
you convert the incident's indicators into lasting detections — C2 domains/IPs, file hashes, the specific
persistence paths — so that any attempt to re-establish the same foothold fires an alert. Recurrence
within the watch window means eradication was incomplete: you return to enumeration, not to closing the
case.

## Technique walkthroughs

The lab gives you host-state telemetry from a contained server as flat files; you enumerate against it.
The commands below are what produced that telemetry and what you would run on a live (contained) host.

### Enumerating scheduled-task persistence (cron + systemd timers)

```bash
# Every cron source, not just the user's crontab
ls -la /etc/cron.d/ /etc/cron.daily/ /etc/cron.hourly/
cat /etc/crontab /etc/cron.d/*
for u in $(cut -f1 -d: /etc/passwd); do crontab -l -u "$u" 2>/dev/null; done
# systemd timers are the modern, often-missed cron equivalent
systemctl list-timers --all
```

Expected finding: a file such as `/etc/cron.d/certbot-renew` whose *name* mimics a legitimate job but
whose command curls an attacker IP and pipes it to a shell every 10 minutes — a persistence mechanism,
not a symptom. Contrast with `/etc/cron.daily/logrotate`, which is benign.

### Enumerating service persistence (systemd units)

```bash
systemctl list-unit-files --state=enabled           # what starts at boot
ls -la /etc/systemd/system/                          # attacker-dropped unit files live here
systemctl cat netcheck.service netcheck.timer        # read the suspicious unit + its timer
```

Expected finding: `netcheck.service` with `ExecStart=` pointing at a dropper script, paired with
`netcheck.timer` that activates it. A timer **and** its service are *two* mechanisms — removing the
service but leaving the timer (or vice-versa) is incomplete.

### Enumerating account and key persistence

```bash
# UID-0 accounts other than root are a loud backdoor
awk -F: '($3 == 0) {print $1}' /etc/passwd
# Recently added service-looking accounts
getent passwd | sort -t: -k3 -n | tail
# Backdoor keys in EVERY user's authorized_keys, root first
for h in /root /home/*; do echo "== $h =="; cat "$h/.ssh/authorized_keys" 2>/dev/null; done
```

Expected finding: a rogue account (e.g. `ftpadmin`) with UID 0, and an unrecognised key in
`/root/.ssh/authorized_keys`. Do **not** flag the legitimate `deploy` admin key — tell them apart by the
key comment, the account's provenance and your asset inventory.

### Enumerating privilege-escalation and loader backdoors

```bash
find / -xdev -perm -4000 -type f 2>/dev/null         # all SUID-root binaries
cat /etc/ld.so.preload 2>/dev/null                   # any lib here is force-loaded into EVERY process
```

Expected finding: a hidden SUID-root binary (e.g. `/usr/local/sbin/.sysd`) that is *not* on the distro's
SUID baseline, and an `/etc/ld.so.preload` entry pointing at a rogue library — the userland rootkit that
hides the attacker's other artifacts. `/usr/bin/sudo`, `/usr/bin/passwd` and `/usr/bin/ping` are
expected SUID binaries; `.sysd` is not.

### Finding the web shell and the root cause

```bash
# Unexpected scripts in the web root / upload dirs, newest first
find /var/www -name '*.php' -newermt '2026-12-10' -printf '%TY-%Tm-%Td %p\n' 2>/dev/null
grep -RilE 'eval\(|base64_decode|system\(|passthru|\$_(GET|POST|REQUEST)\[' /var/www
# Root cause: which app version, and is it a known-vulnerable one?
dpkg -l | grep -i parceltrack ; cat /var/www/html/VERSION
```

Expected finding: a web shell in the upload directory (`/var/www/html/uploads/thumb.php`), and an app
version pinned to a release with a known unauthenticated file-upload vulnerability — the **root cause**.
Eradication is not complete until that upload flaw is patched (upgrade to the fixed release) or the
upload capability is removed, independent of deleting the shell.

### Mapping, sequencing and validating

With every mechanism enumerated, build the plan: map each foothold to its eradication action, order the
recovery phases against the sequencing rules, and write a validation check per mechanism. The lab's
grader is the stand-in for the reviewer who will not lift containment until the plan is complete,
correctly ordered, and validated — exactly as a change-advisory board would gate a production
restoration.

## Tools reference

| Tool | Role in eradication/recovery | One-line example |
|------|------------------------------|------------------|
| `systemctl` | Enumerate/disable services and **timers**; reload after removal | `systemctl list-timers --all` |
| `crontab` / `ls /etc/cron.d` | Enumerate every scheduled-task source | `for u in $(cut -f1 -d: /etc/passwd); do crontab -lu $u; done` |
| `find` | SUID sweep, recently-modified files, web-root scan | `find / -xdev -perm -4000 -type f` |
| `awk` / `getent` | Spot rogue UID-0 and new accounts in passwd | `awk -F: '$3==0{print $1}' /etc/passwd` |
| `grep -R` | Hunt web-shell signatures in the web root | `grep -RilE 'base64_decode\|eval\(' /var/www` |
| `cat /etc/ld.so.preload` | Detect the userland-rootkit loader hook | `cat /etc/ld.so.preload` |
| `sha256sum` | Confirm an artifact's identity against the IOC list; baseline after rebuild | `sha256sum /var/www/html/uploads/thumb.php` |
| `debsums` / AIDE / Tripwire | Integrity-verify system files vs. a known-good baseline | `debsums -c` |
| `apt` / package manager | Root-cause remediation — patch the vulnerable app | `apt install parceltrack=2.3.4` |
| Flask grader (this lab) | Deterministically scores your `remediation_plan.json` | `curl -s localhost:8690/grade --data-binary @plan.json` |

## Common pitfalls

- **Stopping at the symptom.** Killing the beacon process while the cron job, timer and web shell that
  relaunch it remain. Enumerate persistence by class; don't chase the running process.
- **Missing one of a redundant set.** Removing the systemd service but leaving its timer, or removing one
  backdoor key but missing another user's `authorized_keys`. Completeness is the whole game.
- **Ignoring the rootkit's implication.** Finding an `/etc/ld.so.preload` hook and then *trusting* the
  same host's command output to verify cleanup. A rootkit means rebuild, and means validating from
  outside the suspect OS.
- **Cleaning instead of rebuilding after root compromise.** A UID-0 backdoor account or SUID-root
  backdoor means the attacker had full control; you cannot prove you found every change. Rebuild.
- **Fixing symptoms, not root cause.** Deleting the web shell but leaving the unpatched upload flaw —
  the host is re-compromised through the same door within minutes of coming back online.
- **Restoring from a backup inside the compromise window.** The "clean" backup already contains the web
  shell. Restore data from a point *before* first activity, or restore data (not system state) onto a
  freshly built, patched host.
- **Lifting containment before validating / patching / rotating.** Reconnecting a host that is still
  dirty, still vulnerable, or still trusting attacker-known credentials simply resumes the incident.
- **Not rotating credentials.** The attacker had root and could read every secret on the box — DB
  passwords, SSH private keys, service-account creds, API tokens. All of them are burned.
- **Closing with no watch window.** Declaring victory the moment the host is back, with no recurrence
  monitoring. Eradication is confirmed by the *absence* of recurrence over time, not by the restore.

## Detection and mitigation

This is a defensive module; the lab *gives* you the attacker's planted persistence as host-state
telemetry and asks you to eradicate it correctly. The forward-looking controls that make the next
eradication faster — and that catch a recurrence of this one — are:

- **Integrity monitoring / baselining.** AIDE, Tripwire or `debsums` plus a known-good SUID baseline
  turn "find all persistence" from an unbounded hunt into a diff against a trusted state. Alert on any
  new file in `/etc/cron.d`, `/etc/systemd/system`, any new UID-0 account, any change to
  `authorized_keys` or `/etc/ld.so.preload`.
- **Persistence-focused detections (EDR / auditd).** Watch the persistence classes directly: writes to
  cron/systemd directories, `useradd`/passwd changes, SUID-bit creation, new listening sockets. Map
  them to ATT&CK TA0003 so coverage is auditable.
- **Immutable, pre-intrusion backups** and golden images, so rebuild-and-restore is fast and a clean
  restore point always exists.
- **Recurrence detections from this incident's IOCs** — the C2 domain/IP, the artifact hashes, the exact
  persistence paths — deployed *before* the host is restored, feeding the watch-window monitoring that
  underwrites the exit criteria.
- **Patch/configuration management** that closes the root cause fleet-wide, not just on the one host, so
  the same vulnerability is not sitting on the server next to it.

## Key takeaways

- Containment froze the incident; eradication removes **every** foothold and persistence mechanism and
  fixes the **root cause**, and recovery restores the host under monitoring without re-opening the
  incident.
- Enumerate persistence by **class** (scheduled tasks, services/timers, accounts, keys, startup scripts,
  SUID, loader/rootkit, web shells) so you find the redundant and the hidden ones, not just the obvious.
- Separate **foothold**, **persistence** and **root cause**; removing persistence without remediating
  the root cause guarantees re-compromise.
- A rootkit, a root/SYSTEM compromise, a backdoor admin account, or uncertain scope means **rebuild**,
  not clean — when the OS's integrity is in doubt, in-place cleaning is unprovable.
- **Sequence** matters: preserve → eradicate → remediate root cause → rotate credentials → validate →
  (monitoring live) → phased restore → close. Never lift containment on a dirty, unpatched or
  still-trusted-credential host.
- Eradication is finished only when **validated** (prove absence, ideally from outside the suspect OS)
  and the incident is closed only against **exit criteria** including **no recurrence over a watch
  window**.

## Further reading

- NIST SP 800-61 Rev. 2, *Computer Security Incident Handling Guide* — §3.3 (Containment, Eradication &
  Recovery), including evidence preservation, choosing a containment/eradication strategy, and recovery.
- NIST SP 800-184, *Guide for Cybersecurity Event Recovery* — recovery planning, phased restoration and
  recovery metrics.
- NIST SP 800-83 Rev. 1, *Guide to Malware Incident Prevention and Handling* — eradication of malware and
  persistence, and the rebuild-vs-clean trade-off.
- SANS *Incident Handler's Handbook* (six-step PICERL process) — the Eradication and Recovery steps.
- MITRE ATT&CK tactic **TA0003 Persistence** and relevant techniques: T1505.003 (Web Shell), T1053.003
  (Cron) / T1053.006 (Systemd Timers), T1543.002 (Systemd Service), T1136.001 (Create Local Account),
  T1098.004 (SSH `authorized_keys`), T1548.001 (Setuid/Setgid), T1574.006 (Dynamic Linker Hijacking /
  `LD_PRELOAD` / `ld.so.preload`).
- MITRE ATT&CK mitigation **M1053** (Data Backup) and the "Remediation" guidance in ATT&CK's mitigations.
- `ld.so(8)` and `cron(8)` / `systemd.timer(5)` man pages — the exact mechanisms the persistence abuses.
