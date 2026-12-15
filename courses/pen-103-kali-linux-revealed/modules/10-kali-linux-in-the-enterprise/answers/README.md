# Answers: Kali Linux in the Enterprise

Course: PEN-103 (Kali Linux Revealed) · Module 10 · Level 100 (KLCP)

Full worked solutions for every lab exercise, then a self-check quiz. Kali is a **rolling** release,
so exact version strings and upgrade counts you see will differ from the samples below — only the
*shape* of the output, the exit codes and the `changed=`/status markers are fixed. Unless a command
starts with `docker`, run it **inside the control node** (`docker exec -it pen103-m10-control bash`,
working directory `/root/lab`). A complete reference preseed accompanies this file:
[`preseed.cfg`](preseed.cfg).

---

## Exercise 1 — Reach the fleet

```bash
# (1) Who is in the inventory?
root@control:~/lab# ansible nodes --list-hosts
  hosts (2):
    node1
    node2

# (2) Can we reach them? (the 'ping' MODULE, not ICMP)
root@control:~/lab# ansible nodes -m ping
node1 | SUCCESS => {
    "ansible_facts": {"discovered_interpreter_python": "/usr/bin/python3"},
    "changed": false,
    "ping": "pong"
}
node2 | SUCCESS => {
    "changed": false,
    "ping": "pong"
}
```

Record: the two hosts are **`node1`** and **`node2`**; each returns `"ping": "pong"`.

**Why this works:** the `ping` module does **not** send an ICMP echo. It opens an **SSH** session to
the host (using the key and user from `ansible.cfg`), runs a tiny Python module there, and checks it
replies `pong`. A success therefore proves the three things push-based management needs at once: name
resolution (`node1` resolved over Docker's DNS), SSH authentication (the lab key is authorized), and a
working Python 3 on the target. "Agentless" means nothing was pre-installed on the nodes to make this
work — only `sshd` and `python3`, which any Linux host already has or can trivially get. If this step
fails, every later step will too, so it is always first.

---

## Exercise 2 — Write and validate an unattended-install preseed

Create `/root/lab/preseed.cfg`. The full reference file is [`preseed.cfg`](preseed.cfg); the required
areas and the shape of each line:

```bash
# Generate a real password hash first (you will be prompted for the password):
root@control:~/lab# openssl passwd -6
Password: ********
$6$abcd1234efgh5678$Qn....longhash....xZ/
```

Put that hash on the `passwd/user-password-crypted` line. Then validate:

```bash
root@control:~/lab# debconf-set-selections --checkonly preseed.cfg
root@control:~/lab# echo $?
0
```

No output plus exit status `0` means **every line parsed and every `type` field is valid**. Compare a
deliberate typo to see the check working:

```bash
root@control:~/lab# sed 's/^d-i debian-installer\/locale.*/d-i debian-installer\/locale srting en_US.UTF-8/' preseed.cfg \
                    | debconf-set-selections --checkonly
debconf: Unknown type srting, skipping line ...
```

Record: exit status `0`; the areas covered (locale, keyboard, network/hostname, Kali mirror
`kali-rolling`, clock/timezone, automatic LVM partitioning with its `confirm`/`confirm_nooverwrite`
directives, a non-root `assessor` account, package selection including `openssh-server`, and
finish/reboot); and the password line stored as a `$6$...` **hash**, e.g.:

```
d-i passwd/user-password-crypted password $6$...redacted...
```

**Why this works:** `debconf-set-selections` is the exact mechanism the installer uses to pre-load
answers into its debconf database; `--checkonly` runs the line parser and **type validation** (`string`,
`boolean`, `select`, `password`, …) without writing anything. It catches typos, missing fields and bad
types — the mistakes that otherwise abort an install twenty minutes in. What it **does not** check:
that the question names are real installer questions, that your partitioning recipe is sane, or that
the mirror exists. Those you only learn by dry-running against a throwaway VM — which is why you never
point an untested preseed at real hardware. The password is a hash because a preseed is a file that
may travel over a network (PXE) and sit in a repo; a plaintext password there is a credential leak.

---

## Exercise 3 — Apply the baseline playbook and prove idempotence

`site.yml` ensures three things on every node: the packages `nmap`/`tcpdump`/`dnsutils` are present,
`/etc/motd` holds the authorization banner, and `/opt/engagements` exists (mode `0750`).

```bash
# (2) First application - it makes the changes:
root@control:~/lab# ansible-playbook site.yml
PLAY [Standard Kali fleet baseline] ********************************************
TASK [Gathering Facts] *********************************************************
ok: [node1]
ok: [node2]
TASK [Ensure baseline recon tools are present] *********************************
changed: [node1]
changed: [node2]
TASK [Deploy the authorization banner] *****************************************
changed: [node1]
changed: [node2]
TASK [Ensure the engagements working directory exists] *************************
changed: [node1]
changed: [node2]
PLAY RECAP *********************************************************************
node1  : ok=4  changed=3  unreachable=0  failed=0 ...
node2  : ok=4  changed=3  unreachable=0  failed=0 ...

# (3) Second application - nothing left to do:
root@control:~/lab# ansible-playbook site.yml
PLAY RECAP *********************************************************************
node1  : ok=4  changed=0  unreachable=0  failed=0 ...
node2  : ok=4  changed=0  unreachable=0  failed=0 ...

# (4) Verify convergence across the fleet:
root@control:~/lab# ansible nodes -m command -a "dpkg -s nmap" | grep -E 'node[12] \||Status:'
node1 | CHANGED | rc=0 >>
Status: install ok installed
node2 | CHANGED | rc=0 >>
Status: install ok installed

root@control:~/lab# ansible nodes -m command -a "cat /etc/motd"
node1 | CHANGED | rc=0 >>
AUTHORIZED USE ONLY. Activity on this host is logged and must remain within the signed rules of engagement.
node2 | CHANGED | rc=0 >>
AUTHORIZED USE ONLY. ...
```

Record: first recap `changed=3` per node; second recap **`changed=0`** per node; and the verification
showing `nmap` installed and the banner present on both.

**Why this works:** each module **checks then acts**. On the first run `apt` finds the three tools
missing (installs them → changed), `copy` finds `/etc/motd` absent or different (writes it → changed),
`file` finds `/opt/engagements` missing (creates it → changed). On the second run every check finds the
host already correct, so nothing is done and `changed=0`. That `changed=0` is the defining property of
configuration management: the playbook describes the **desired state**, not a sequence of actions, so
applying it is **idempotent** and therefore always safe to re-run — on a schedule, after a reboot, or to
correct drift. (The `command` module always reports `CHANGED` because Ansible cannot know whether a raw
command altered anything; that is exactly why you prefer real modules like `apt`/`copy`/`file` for
*doing* things and reserve `command` for *checking*.)

---

## Exercise 4 — Build a custom metapackage

```bash
# (1) The control file already depends on the standard toolset:
root@control:~/lab# grep -E '^(Package|Version|Depends):' acme-recon-tools.ctl
Package: acme-recon-tools
Version: 1.0
Depends: nmap, tcpdump, dnsutils

# (2) Build it (equivs is already installed in the control image):
root@control:~/lab# equivs-build acme-recon-tools.ctl
...
dpkg-deb: building package 'acme-recon-tools' in '../acme-recon-tools_1.0_all.deb'.
...
The package has been created.
root@control:~/lab# ls acme-recon-tools_1.0_all.deb
acme-recon-tools_1.0_all.deb

# (3a) Read the control info back - the Depends: proves it is a metapackage:
root@control:~/lab# dpkg -I acme-recon-tools_1.0_all.deb | grep -E 'Package|Version|Depends'
 Package: acme-recon-tools
 Version: 1.0
 Depends: nmap, tcpdump, dnsutils

# (3b) ...and it ships essentially NO files of its own:
root@control:~/lab# dpkg -c acme-recon-tools_1.0_all.deb
drwxr-xr-x root/root  0  .../usr/share/doc/acme-recon-tools/   # only package metadata/docs
-rw-r--r-- root/root ...  .../usr/share/doc/acme-recon-tools/changelog.gz
# (no /usr/bin/..., no tools - the package itself installs nothing runnable)
```

Record: the built filename `acme-recon-tools_1.0_all.deb`; the `Package:`/`Version:`/`Depends:` lines;
and that `dpkg -c` shows only documentation metadata, no actual tool binaries.

**Why this works:** `equivs-build` turns the control file into a valid `.deb` whose **only meaningful
content is its `Depends:` line** — that is precisely what makes it a *metapackage*. `dpkg -I` (capital
i, Module 08) reads the control archive so you can confirm the dependency list; `dpkg -c` reads the data
archive and shows it carries no real payload (just the boilerplate doc files every Debian package has).
Kali's own `kali-linux-headless`, `kali-linux-default`, `kali-tools-web` and friends are built the same
way (from the `kali-meta` source): empty packages that depend on a curated tool list. Changing the
fleet's toolset is then a one-line edit to `Depends:` plus a version bump — not a change to any host.

---

## Exercise 5 — Distribute the metapackage and patch the whole fleet

```bash
# (1) Push the .deb to every node:
root@control:~/lab# ansible nodes -m copy \
    -a "src=acme-recon-tools_1.0_all.deb dest=/tmp/acme-recon-tools.deb" --become
node1 | CHANGED => {"changed": true, "dest": "/tmp/acme-recon-tools.deb", ...}
node2 | CHANGED => {"changed": true, ...}

# (2) Install it via the apt module's deb= option so dependencies resolve:
root@control:~/lab# ansible nodes -m apt -a "deb=/tmp/acme-recon-tools.deb" --become
node1 | CHANGED => {"changed": true, ...}        # nmap/tcpdump/dnsutils pulled in too
node2 | CHANGED => {"changed": true, ...}

# (3) Patch the whole fleet in one pass (= apt full-upgrade, everywhere):
root@control:~/lab# ansible nodes -m apt -a "update_cache=yes upgrade=dist" --become
node1 | CHANGED => {"changed": true, ...}
node2 | CHANGED => {"changed": true, ...}

# (4) Verify convergence on BOTH nodes - metapackage + each dependency:
root@control:~/lab# ansible nodes -m shell \
    -a "for p in acme-recon-tools nmap tcpdump dnsutils; do dpkg -s \$p 2>/dev/null | grep -H --label=\$p '^Status:'; done"
node1 | CHANGED | rc=0 >>
acme-recon-tools:Status: install ok installed
nmap:Status: install ok installed
tcpdump:Status: install ok installed
dnsutils:Status: install ok installed
node2 | CHANGED | rc=0 >>
acme-recon-tools:Status: install ok installed
nmap:Status: install ok installed
tcpdump:Status: install ok installed
dnsutils:Status: install ok installed
```

Your deliverable is that verification block showing, **for each node**, the metapackage and all three
dependencies at `install ok installed`, plus the fleet-wide upgrade recap.

**Why this works:** `copy` distributes the file; the `apt` module's **`deb=`** option installs a local
`.deb` *and resolves its dependencies* — the enterprise-safe equivalent of "`dpkg -i` then
`apt --fix-broken install`" from Module 08, in one idempotent step. Because the metapackage depends on
`nmap`/`tcpdump`/`dnsutils`, installing it drags those in automatically, so one package provisions the
whole baseline toolset. The final `apt update_cache=yes upgrade=dist` is Module 08's `apt full-upgrade`
run against every host at once. On a real fleet you would first `ansible-playbook ... --limit canary`
(or set `serial:` in the play) to patch a **small canary group**, verify it still works, and only then
roll out to the rest — so a bad upgrade cannot take the entire fleet down simultaneously.

---

## Self-check quiz

Try to answer before reading the solutions.

1. What is the difference between a **preseed file** and **PXE**, and how do they work together?
2. Which single command validates a preseed file's *syntax* without booting an installer, and what
   does a result of "no output, exit 0" prove — and *not* prove?
3. Define **idempotence**. When you apply a playbook a second time, what number in the `PLAY RECAP`
   should you look at, and what value confirms the fleet already matches the description?
4. Ansible is **agentless** and uses **push over SSH**; classic SaltStack uses a **master/minion**
   model. In one sentence each, what does a managed host need for Ansible versus for Salt?
5. What is a **metapackage**, how does it differ from an ordinary package, and name a Kali example.
6. Why do you install a local `.deb` across the fleet with Ansible's `apt` module (`deb=`) rather than
   the `command` module running `dpkg -i`?
7. When you run `ansible nodes -m command -a "..."`, the recap always says `CHANGED` even for a
   read-only command. Why, and what does that tell you about choosing modules?
8. What is a **staged (canary) rollout** of updates, and which Ansible mechanism(s) implement it?
9. The module insists the password in a preseed be a **crypted hash**, not plaintext. Give the command
   that produces the hash and one reason plaintext is unacceptable here.
10. "Scale multiplies capability, so it must be matched by authorization." Name two concrete controls
    from this module that keep a fleet of Kali hosts legally and ethically defensible.

### Answers

1. A **preseed file** is the *answer sheet* — it supplies every answer the installer would otherwise
   ask a human, so the install runs unattended. **PXE** (Preboot eXecution Environment) is a *delivery
   mechanism* — it network-boots the installer onto a machine with no local media, via DHCP + TFTP +
   HTTP. Together, PXE boots the installer and points it at the preseed (`preseed/url=...`), so a whole
   room of machines installs itself hands-off.
2. **`debconf-set-selections --checkonly preseed.cfg`**. No output and exit status `0` proves every
   line **parsed** and every `type` field is **valid**. It does **not** prove the question names are
   real, that the partitioning recipe is sane, or that the mirror exists — only a dry-run install
   against a throwaway VM shows that.
3. **Idempotence**: applying the same description any number of times leaves the system in the same
   state, and the tool only acts when reality differs from the description. On a second run, look at
   **`changed=`** in the `PLAY RECAP`; **`changed=0`** confirms every host already matches, so nothing
   was done.
4. **Ansible**: the host needs only **SSH access and Python 3** — nothing Ansible-specific is installed
   (agentless, push). **Salt**: the host needs a running **`salt-minion`** daemon that connects to the
   master (the classic agent model; Salt also has an agentless `salt-ssh` mode).
5. A **metapackage** is an (essentially) empty package whose only real content is a **`Depends:`** list;
   installing it pulls in that whole list. Unlike an ordinary package it ships no runnable files of its
   own. Kali example: **`kali-linux-headless`** (or `kali-linux-default`, `kali-tools-web`, …).
6. Raw **`dpkg -i` does not resolve or fetch dependencies** (Module 08), so it would install the
   metapackage but leave `nmap`/`tcpdump`/`dnsutils` missing and the package broken. The `apt` module's
   **`deb=`** option installs the local `.deb` *and* resolves its dependencies, in one idempotent step.
7. The `command`/`shell` modules run an arbitrary command and Ansible **cannot know** whether it changed
   anything, so it conservatively reports `CHANGED`. The lesson: use **real idempotent modules**
   (`apt`, `copy`, `file`, `user`, `service`) to *do* things so `changed` is meaningful, and reserve
   `command`/`shell` for *checks* and for the rare action no module covers.
8. A **staged (canary) rollout** patches a **small subset** of the fleet first, verifies it still works,
   then rolls out to the rest — so a bad update cannot take everyone down at once. In Ansible, use
   **`--limit <group>`** (e.g. a `[canary]` group) and/or the play's **`serial:`** keyword to control
   how many hosts upgrade at a time.
9. Produce the hash with **`openssl passwd -6`** (SHA-512), and put it on
   `passwd/user-password-crypted`. Plaintext is unacceptable because a preseed travels over the network
   (PXE) and lives in a repository/on media; a plaintext password there is a directly reusable
   credential leak for every machine built from it.
10. Any two of: a signed **rules-of-engagement / scope** gate before any host is provisioned; an
    **authorization banner** deployed to every host by config management; **dedicated, least-privilege
    SSH keys** and network **segmentation** for the fleet; building custom packages from a **signed,
    reviewed internal repo**; **auditability** via version-controlled inventory/playbooks; and **secure
    decommissioning/wiping** of hosts (and client data) at engagement end.
