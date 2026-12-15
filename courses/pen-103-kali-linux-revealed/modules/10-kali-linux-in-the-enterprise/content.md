# Kali Linux in the Enterprise

Course: PEN-103 (Kali Linux Revealed) · Module 10 · Level 100 (KLCP)

> Official description: *Utilizing Kali Linux in professional settings, ethical considerations, and legal frameworks.*

Every earlier module in this course looked after **one** Kali machine: you installed it (Module 04),
configured it (Module 05), secured it (Module 07), managed its packages (Module 08) and scripted it
(Module 09). That is exactly the right mental model for a laptop or a single VM. A professional
security team, however, rarely runs one Kali box. A consultancy may spin up a fresh, identically
configured Kali instance for every client engagement; an internal red team may keep a fleet of
assessment hosts across several offices; a training provider may need forty identical student VMs on
Monday morning. The moment you have **more than one** machine that must look the same, the by-hand
workflow from Module 04 stops scaling, and three questions appear:

1. **How do I install many machines without clicking through the installer forty times?**
2. **How do I make them all end up configured identically — and keep them that way?**
3. **How do I package my own tooling, patch the whole fleet, and fold all of this into a repeatable
   engagement workflow — safely and with authorization?**

This module answers those questions from first principles. It is the "at scale" counterpart to the
single-host skills you already have: **unattended installation** (preseeding and PXE), **configuration
management** (the ideas behind Ansible and SaltStack), **custom images and metapackages** for a fleet,
**fleet-wide updates**, and the **enterprise assessment workflow** that ties them together. Because the
official description also names *ethical considerations and legal frameworks*, the module keeps
returning to one non-negotiable rule: scale multiplies capability, so it must be matched by explicit
**authorization and scope**. The companion lab builds a tiny three-machine "fleet" of pinned Kali
containers on your own laptop so you can practise every idea locally and safely.

## Learning objectives

By the end of this module you should be able to:

1. Explain what **unattended installation** is, read and **write a valid Debian/Kali preseed file**,
   and describe how **PXE network boot** delivers an installer to many machines without media.
2. Describe the purpose of **configuration management** and define **idempotence**, **inventory**,
   **playbook/state** and **push vs pull**, contrasting **Ansible** (agentless, push, over SSH) with
   **SaltStack** (master/minion agent) at a conceptual level.
3. **Write and run a simple Ansible playbook** against more than one host, verify the result, and
   demonstrate that re-running it reports **no changes** (idempotence).
4. **Build a small custom metapackage** with `equivs` that pulls in a chosen set of tools, and explain
   how Kali's own `kali-meta` metapackages (`kali-linux-*`) use the same mechanism to define a fleet's
   toolset.
5. Describe how to **manage updates across many hosts** at once and the idea of a **staged rollout**,
   and outline a safe **enterprise assessment workflow** (per-engagement instances, data isolation,
   authorization banners, and decommissioning) including the **legal/ethical** controls it depends on.

## Background

### What changes when you go from one host to many

A single machine is managed **imperatively**: you type commands, in order, and the machine ends up in
whatever state those commands produced. You hold the "correct" state in your head. That does not
survive contact with a fleet, because:

- **repetition** — doing the same forty manual steps forty times guarantees human error and drift;
- **drift** — machines that started identical slowly diverge as people tweak them by hand;
- **no record** — "how was this box set up?" has no answer except one person's memory;
- **turnover** — engagements start and end, so machines must be **created and destroyed on demand**,
  not lovingly hand-maintained.

The enterprise answer is to stop describing *steps* and start describing the **desired end state** in
files you keep under version control. Those files become the single source of truth, and tooling makes
reality match them. This is **declarative**, **repeatable** and **auditable**. Four pillars do the
work:

```
  ENTERPRISE KALI AT SCALE
  ┌──────────────────────────────────────────────────────────────────────┐
  │  1. PROVISIONING          get an OS onto bare metal / a VM, unattended │
  │     preseed + PXE         (no human clicking the installer)            │
  │                                                                        │
  │  2. CONFIGURATION MGMT    make every host match a described state      │
  │     Ansible / SaltStack   (packages, files, users, services) + keep it │
  │                                                                        │
  │  3. PACKAGING             ship your own toolset as .deb / metapackages │
  │     dpkg / equivs / repo  (so "install our standard tools" is one cmd) │
  │                                                                        │
  │  4. LIFECYCLE             patch the whole fleet, then DESTROY it        │
  │     fleet updates +       cleanly when the engagement ends             │
  │     decommissioning                                                    │
  └──────────────────────────────────────────────────────────────────────┘
```

### Pillar 1 — Unattended installation: preseeding and PXE

The Debian installer (which Kali uses) normally asks a human a series of questions: language, keyboard,
disk partitioning, user account, and so on. **Preseeding** supplies all of those answers *in advance*
from a file, so the installer runs start to finish with **no interaction**. That file is a **preseed
file** (conventionally `preseed.cfg`), and each line answers one installer question:

```
  template owner  ·  question name  ·  value type  ·  value
        │                 │              │            │
  d-i   debian-installer/locale  string  en_US.UTF-8
```

A line reads as: *for the installer component `d-i`, set the debconf question
`debian-installer/locale`, which is a `string`, to `en_US.UTF-8`.* A complete preseed answers at least
locale and keyboard, networking, mirror, clock, **partitioning** (the one most people get wrong), the
root/user accounts, and which package sets to install. You can validate the *syntax* of a preseed file
before you ever boot an installer with it — a quick win the lab uses:

```bash
debconf-set-selections --checkonly preseed.cfg   # parses every line; prints nothing on success
```

How does the preseed file reach the installer? Three common routes:
- **baked into custom installation media** (an ISO you rebuild — Kali provides tooling for this);
- **fetched over the network** by an installer told `preseed/url=http://.../preseed.cfg`;
- **delivered by PXE**, below, which is how you install a whole room of machines at once.

**PXE (Preboot eXecution Environment)** lets a machine boot *from the network* instead of a local disk.
The sequence, conceptually:

```
   New machine powers on, NIC set to "network boot"
        │  1. DHCP DISCOVER  ───────────────▶  DHCP server
        │                                        replies with IP + "next-server" (TFTP) + boot filename
        │  2. TFTP download of bootloader  ──▶  TFTP server  (e.g. pxelinux / iPXE)
        │  3. bootloader fetches kernel + initrd (the Debian installer)
        │  4. installer reads  preseed/url=http://.../preseed.cfg  ──▶  HTTP server
        │  5. unattended install runs to completion, reboots into Kali
        ▼
   Forty machines do steps 1-5 in parallel from one set of servers.
```

So PXE is the *delivery mechanism* and preseed is the *answer sheet*. Together they turn "install Kali
on N machines" into "rack the machines, set them to network-boot, and walk away." Building a real PXE
server needs its own DHCP/TFTP/HTTP infrastructure and is beyond a beginner lab, so this module teaches
PXE conceptually and has you **write and validate the preseed** that PXE would deliver.

### Pillar 2 — Configuration management (Ansible and SaltStack)

Provisioning gets an OS onto a machine. **Configuration management** then makes that machine — and
every other one — match a described **desired state**, and *keeps* it there. The defining property of a
good configuration-management tool is **idempotence**: applying the same description twice leaves the
machine in the same state, and the tool only *acts* when reality differs from the description. "Install
package X" becomes "ensure package X is present" — run it a hundred times and it installs X once, then
reports "nothing to do."

Two tools dominate, and you should know the shape of both even though the lab uses one:

| | **Ansible** | **SaltStack (Salt)** |
|---|---|---|
| Architecture | **Agentless** — nothing installed on managed hosts | **Master + minion agent** on each host (also agentless "salt-ssh" mode) |
| Transport | **Push** over **SSH** | Minions connect to a master; master **pushes/targets**, minions apply |
| Needs on target | Python + SSH access | A running `salt-minion` daemon (for the classic model) |
| State is written in | **YAML playbooks** | **YAML "states" (SLS)** |
| Good when | Simple, few prerequisites, ad-hoc + repeatable | Very large fleets, event-driven, fast at scale |

The vocabulary is shared:

- **Inventory** — the list of hosts to manage, often grouped (`[assessors]`, `[nodes]`).
- **Playbook / state** — the YAML file describing the desired state as a list of **tasks**.
- **Task / module** — one unit ("ensure this package", "copy this file"); the **module** (`apt`,
  `copy`, `user`, `service`) is the idempotent building block that knows how to check-then-act.
- **Run / converge** — applying the playbook so the host **converges** on the described state.

Ansible's loop in one picture:

```
  Control node (your laptop / a "control" host)
    reads inventory  ──▶  for each host, over SSH:
        push small modules ──▶  managed host runs them with Python
                                 each module: CHECK current state
                                              │
                                   matches? ──┴── no ──▶ CHANGE it   (report "changed")
                                              │
                                             yes ──▶ do nothing      (report "ok")
    collects results ◀── summary:  ok=.. changed=.. failed=..
```

A **second** run of the same playbook should report `changed=0` — proof the fleet already matches the
description. That is the single most important thing to verify, and the lab does.

### Pillar 3 — Packaging a fleet's toolset: metapackages

You met `.deb` packages and `apt`/`dpkg` in Module 08. A **metapackage** is a special, *empty* package:
it ships no files of its own and exists only to **depend on** a list of other packages. Installing the
metapackage therefore pulls in that whole list. This is exactly how Kali defines its tool groupings —
`kali-linux-default`, `kali-linux-headless`, `kali-tools-web`, and so on are all metapackages whose
only job is to depend on the right set of tools (the `kali-meta` source package builds them).

For an enterprise, metapackages turn "set up our standard assessment toolkit" into a single install:
you build a metapackage — say `acme-recon-tools` — that depends on `nmap`, `tcpdump`, `dnsutils` and
your in-house helpers, host it on an internal repository, and then configuration management installs
*that one package* on every host. Change the fleet's toolset by editing the metapackage's dependency
list and bumping its version — not by editing forty machines.

The quickest way to build one by hand is **`equivs`**, a small Debian tool made exactly for this:

```
  equivs control file                       built .deb (metapackage)
  ───────────────────                       ────────────────────────
  Package: acme-recon-tools                 acme-recon-tools_1.0_all.deb
  Version: 1.0                     equivs-   ├─ control: Depends: nmap, tcpdump, dnsutils
  Depends: nmap, tcpdump, dnsutils  build─▶  └─ data:    (empty — no files)
  Description: ACME standard recon toolkit
```

Install it with `apt install ./acme-recon-tools_1.0_all.deb` and `apt` resolves and installs every
dependency. The lab builds a miniature version of this.

### Pillar 4 — Fleet lifecycle: updates and decommissioning

Module 08 taught `apt update && apt full-upgrade` on **one** host. Across a fleet the command is the
same; what changes is **how you run it everywhere at once** and **how carefully**. With Ansible, one
line patches the whole inventory:

```bash
ansible all -m apt -a "update_cache=yes upgrade=dist" --become
```

Two enterprise ideas sit on top of that:

- **Staged rollout.** Never patch the entire fleet simultaneously — a bad update would take everyone
  down. Patch a small **canary** group first, verify it still works, then roll out to the rest
  (Ansible's `--limit` and `serial` do this).
- **Decommissioning.** Assessment hosts accumulate client data (scan output, captured credentials,
  screenshots). When an engagement ends, machines are not just switched off — they are **securely
  destroyed/wiped** so client data cannot leak. For ephemeral VMs/containers this means *destroy the
  instance*; for reused hardware it means a documented wipe. This is both a security control and, very
  often, a **contractual and legal** requirement.

### Ethical and legal framing (why scale raises the stakes)

The official description pairs "professional settings" with "ethical considerations and legal
frameworks" for good reason. A single tester who runs `nmap` without permission is a problem; an
enterprise that can provision forty authorized attack hosts with one command is forty times the
problem if scope is wrong. Three controls make fleet-scale Kali defensible, and they are managed with
the same tooling as everything else:

- **Authorization and scope first.** Every engagement has a signed authorization (a *rules of
  engagement* / scope document naming the IPs, domains and dates you may touch). A legal **banner** on
  each host — deployed by configuration management — restates that only authorized activity is
  permitted. (Module 11 formalises assessment types; here we just make sure the fleet *announces* its
  constraints.)
- **Least privilege and segmentation.** Fleet hosts hold powerful tools and client data, so they get
  dedicated SSH keys, restricted network paths, and are kept off general corporate networks.
- **Auditability.** Because the whole fleet is defined in version-controlled files and patched/built
  from known sources, you can answer "what was on that box, and who changed it?" — essential for both
  incident response and client trust.

These are not add-ons; they are the reason the engineering in Pillars 1-4 is done in auditable files in
the first place.

## Technique walkthroughs

The lab runs all of this locally against a small container "fleet." Commands below show the shape and
the output you should expect; exact version strings differ because Kali is a rolling release (Module
08).

### Walkthrough 1 — Write and validate a preseed file

A minimal-but-real preseed. Read each line against the "owner · question · type · value" shape from
the Background.

```
# ----- Localisation -----
d-i debian-installer/locale        string  en_US.UTF-8
d-i keyboard-configuration/xkb-keymap select us

# ----- Network -----
d-i netcfg/choose_interface        select  auto
d-i netcfg/get_hostname            string  kali-fleet
d-i netcfg/get_domain              string  lab.local

# ----- Mirror (Kali) -----
d-i mirror/country                 string  manual
d-i mirror/http/hostname           string  http.kali.org
d-i mirror/http/directory          string  /kali
d-i mirror/suite                   string  kali-rolling

# ----- Clock -----
d-i clock-setup/utc                boolean true
d-i time/zone                      string  Etc/UTC

# ----- Partitioning (WIPES THE DISK - automatic, whole-disk LVM) -----
d-i partman-auto/method            string  lvm
d-i partman-auto/choose_recipe     select  atomic
d-i partman-lvm/device_remove_lvm  boolean true
d-i partman/confirm                boolean true
d-i partman/confirm_nooverwrite    boolean true

# ----- Accounts -----
d-i passwd/root-login              boolean false
d-i passwd/user-fullname           string  Lab Assessor
d-i passwd/username                string  assessor
d-i passwd/user-password-crypted   password $6$REPLACE_WITH_A_REAL_HASH

# ----- Package selection: install our fleet toolset -----
d-i pkgsel/include                 string  openssh-server kali-linux-headless
d-i pkgsel/upgrade                 select  full-upgrade

# ----- Bootloader + finish -----
d-i grub-installer/bootdev         string  default
d-i finish-install/reboot_in_progress note
```

Validate the **syntax** before trusting it:

```bash
debconf-set-selections --checkonly preseed.cfg
echo $?        # 0 and NO output = every line parsed correctly
```

**Why it works:** `debconf-set-selections` is the same mechanism the installer uses to pre-load answers
into the debconf database; `--checkonly` parses each line and validates the *type* field without
changing anything. It catches the common mistakes — a typo in the type (`srting`), a missing field, a
stray tab — long before you waste twenty minutes on a failed install. It does **not** verify that the
question names exist or that partitioning is sane; those you learn from the installer logs. The
password line must hold a real hash (`openssl passwd -6`), never a plaintext password.

### Walkthrough 2 — Define an inventory and reach the fleet

Ansible needs to know which hosts exist. An **inventory** file lists them, grouped:

```ini
# inventory.ini
[nodes]
node1 ansible_host=node1
node2 ansible_host=node2

[nodes:vars]
ansible_user=root
ansible_ssh_private_key_file=./.ssh/lab_key
ansible_python_interpreter=/usr/bin/python3
```

Confirm you can reach every host before trying to change anything:

```bash
ansible -i inventory.ini nodes -m ping
# node1 | SUCCESS => { "ping": "pong" }
# node2 | SUCCESS => { "ping": "pong" }
```

**Why it works:** `ansible ... -m ping` runs the `ping` **module** (not ICMP — it opens an SSH session
and checks Python responds) against every host in the group. A `pong` from each proves the three things
a push-based tool needs: name resolution, SSH authentication, and a working Python on the target. If
this fails, nothing else will, so it is always step one.

### Walkthrough 3 — Write and apply a simple playbook, then prove idempotence

A playbook describes desired state as a list of idempotent tasks:

```yaml
# site.yml
- name: Standard Kali fleet baseline
  hosts: nodes
  become: true
  vars:
    banner: "AUTHORIZED USE ONLY. Activity on this host is logged and must stay within signed scope."
  tasks:
    - name: Ensure baseline recon tools are present
      ansible.builtin.apt:
        name: [nmap, tcpdump, dnsutils]
        state: present
        update_cache: true

    - name: Deploy the authorization banner
      ansible.builtin.copy:
        content: "{{ banner }}\n"
        dest: /etc/motd

    - name: Ensure the engagements working directory exists
      ansible.builtin.file:
        path: /opt/engagements
        state: directory
        mode: "0750"
```

Apply it, then apply it again:

```bash
ansible-playbook -i inventory.ini site.yml
# PLAY RECAP
# node1 : ok=4 changed=3 ...          <- first run: it made the changes
# node2 : ok=4 changed=3 ...

ansible-playbook -i inventory.ini site.yml
# PLAY RECAP
# node1 : ok=4 changed=0 ...          <- second run: nothing to do = IDEMPOTENT
# node2 : ok=4 changed=0 ...
```

**Why it works:** each module (`apt`, `copy`, `file`) **checks** the host's current state and only acts
on a mismatch. The first run finds the tools missing, the banner absent and the directory not there, so
it changes three things. The second run finds everything already correct, so `changed=0`. That
`changed=0` is the whole point of configuration management: the description, not the history of
commands, defines the machine, and re-running is always safe.

### Walkthrough 4 — Verify convergence across the fleet

Trust, but verify — from the control node, with ad-hoc commands:

```bash
# Is the tool really installed everywhere? (dpkg query, Module 08)
ansible -i inventory.ini nodes -m command -a "dpkg -s nmap" | grep -E 'node|Status'
# node1 | ... Status: install ok installed
# node2 | ... Status: install ok installed

# Did the banner land identically?
ansible -i inventory.ini nodes -m command -a "cat /etc/motd"
```

**Why it works:** ad-hoc `command`/`shell` modules run the same check on every host and tag each line
with the host name, so a single command audits the whole fleet at once. This is how you answer "is the
fleet actually in the state I think it is?" without logging into each box.

### Walkthrough 5 — Build a custom metapackage with `equivs`

Define the fleet's standard toolkit as one package. First the control file:

```
# acme-recon-tools.ctl
Section: metapackages
Priority: optional
Standards-Version: 3.9.2
Package: acme-recon-tools
Version: 1.0
Maintainer: Lab Team <lab@lab.local>
Depends: nmap, tcpdump, dnsutils
Description: ACME standard reconnaissance toolkit (metapackage)
 Empty metapackage that pulls in the team's standard recon tools so a single
 install provisions a host's baseline toolset.
```

Build and inspect it:

```bash
sudo apt-get install -y equivs          # provides equivs-build
equivs-build acme-recon-tools.ctl       # -> acme-recon-tools_1.0_all.deb

dpkg -I acme-recon-tools_1.0_all.deb | grep -E 'Package|Version|Depends'
# Package: acme-recon-tools
# Version: 1.0
# Depends: nmap, tcpdump, dnsutils
dpkg -c acme-recon-tools_1.0_all.deb    # (data archive is essentially empty - no files)
```

**Why it works:** `equivs-build` turns the control file into a valid `.deb` whose *only* content is the
`Depends:` line — the defining feature of a metapackage. `dpkg -I` (Module 08) reads that control info
back so you can confirm the dependency list. Because the package ships no files, `dpkg -c` shows an
essentially empty data archive. This is the exact pattern Kali's own `kali-linux-*` packages use, just
hand-rolled.

### Walkthrough 6 — Distribute the metapackage and patch the whole fleet

Push the `.deb` to every host and install it — then patch everything:

```bash
# Copy the metapackage to each node...
ansible -i inventory.ini nodes -m copy \
  -a "src=acme-recon-tools_1.0_all.deb dest=/tmp/acme-recon-tools.deb" --become

# ...and install it (apt resolves its dependencies on each host).
ansible -i inventory.ini nodes -m apt \
  -a "deb=/tmp/acme-recon-tools.deb" --become

# Patch the entire fleet in one line (Module 08's upgrade, fleet-wide).
ansible -i inventory.ini nodes -m apt \
  -a "update_cache=yes upgrade=dist" --become
```

**Why it works:** the `copy` module distributes the file; the `apt` module's `deb=` option installs a
local `.deb` *and* resolves its dependencies (so `nmap`, `tcpdump`, `dnsutils` arrive too), which raw
`dpkg -i` would not do. The final `apt upgrade=dist` is `apt full-upgrade` run everywhere at once. In
production you would `--limit` a canary group first (staged rollout) before hitting `all`.

### Walkthrough 7 — The enterprise assessment workflow, end to end

Putting the pillars in order for a real engagement:

```
  1. Authorization  -> signed scope / rules of engagement (IPs, domains, dates)  [LEGAL GATE]
  2. Provision      -> preseed + PXE (or a golden VM/container image) build N identical Kali hosts
  3. Converge       -> ansible-playbook site.yml  (baseline config + AUTHORIZATION BANNER)
  4. Toolset        -> install the team metapackage (acme-recon-tools) fleet-wide
  5. Assess         -> do the authorized work; keep client data under /opt/engagements, isolated
  6. Patch          -> ansible ... apt upgrade, staged (canary first) during long engagements
  7. Decommission   -> export findings, then DESTROY/WIPE every host so client data cannot leak
```

**Why it works:** each step is a file or a command you have now practised, and every step is
auditable. The flow is deliberately bracketed by **authorization** at the start and **secure
destruction** at the end — the ethical/legal frame the module opened with. Scale is only safe when it
is bounded by scope and cleaned up afterwards.

## Tools reference

| Tool / command | What it does | One-line example |
|----------------|--------------|------------------|
| `debconf-set-selections --checkonly` | validate a preseed file's syntax | `debconf-set-selections --checkonly preseed.cfg` |
| `openssl passwd -6` | make a SHA-512 password hash for a preseed | `openssl passwd -6` |
| preseed `preseed/url=` (installer boot param) | tell the installer where to fetch its answers | `auto url=http://10.0.0.1/preseed.cfg` |
| PXE stack (DHCP + TFTP + HTTP) | network-boot an installer onto many machines | conceptual in this module |
| `ansible` (ad-hoc) | run one module against a host group | `ansible -i inv nodes -m ping` |
| `ansible-playbook` | apply a YAML playbook (desired state) | `ansible-playbook -i inv site.yml` |
| `ansible ... -m apt` | manage packages / upgrade over SSH | `ansible nodes -m apt -a "upgrade=dist update_cache=yes" --become` |
| `ansible ... -m copy` / `-m file` | push a file / ensure a path exists | `ansible nodes -m copy -a "src=a dest=/b"` |
| `ansible-playbook --limit` | restrict a run to a subset (canary/staged rollout) | `ansible-playbook -i inv site.yml --limit canary` |
| `equivs-build` | build a metapackage from a control file | `equivs-build acme-recon-tools.ctl` |
| `dpkg -I` / `-c` | read a built `.deb`'s control info / file list | `dpkg -I acme-recon-tools_1.0_all.deb` |
| Kali `kali-linux-*` metapackages | ready-made fleet toolsets | `apt install kali-linux-headless` |

## Common pitfalls

- **An untested preseed that "looks right."** The partitioning section is the usual killer — it
  silently **wipes disks** and tiny mistakes abort the install late. Always `--checkonly` the syntax,
  and dry-run against a throwaway VM before any real hardware.
- **Plaintext passwords in a preseed.** Use `passwd/user-password-crypted` with an
  `openssl passwd -6` hash, and treat the preseed as a secret — it defines your fleet's accounts.
- **Confusing push and pull / Ansible and Salt.** Ansible pushes over SSH with no agent; classic Salt
  uses a master and a minion daemon on each host. Picking the wrong mental model leads to "why isn't
  my agent installed?" questions that do not apply to Ansible.
- **Non-idempotent habits.** Using `command`/`shell` to *do* things ("run `apt install`") instead of
  the idempotent module (`apt: state=present`) breaks the `changed=0` guarantee and makes re-runs
  unsafe. Prefer real modules; reserve `command`/`shell` for *checks*.
- **`dpkg -i` through Ansible.** Installing a local `.deb` with raw `dpkg` skips dependency
  resolution (Module 08). Use the `apt` module's `deb=` option so dependencies are pulled in.
- **Patching the whole fleet at once.** One bad upgrade then takes **everything** down. Stage it:
  canary group first (`--limit`), verify, then the rest.
- **Forgetting decommissioning.** Leaving old assessment hosts (and their client data) lying around is
  a breach waiting to happen and often a contract violation. Destroy/wipe on engagement end.
- **Scaling capability past authorization.** Spinning up a fleet does not widen your scope. Every host
  still operates only within the signed rules of engagement.

## Detection and mitigation

This is a defensive-administration topic, so the "mitigation" is how to run a Kali fleet *securely* —
and how a defender would spot one being run badly:

- **Treat preseed and inventory files as secrets, in version control.** They define accounts, keys and
  hosts. Keep them in a repo with history (auditability), but keep password hashes and private keys out
  of the clear (use a vault/secrets store in production).
- **Dedicated, rotated SSH keys; least privilege.** Fleet access uses purpose-made keys, not personal
  logins; management hosts are segmented away from general networks. A sudden new SSH key authorized
  across many hosts is exactly the lateral-movement signal a defender watches for — so control and log
  it deliberately.
- **Known-good supply chain for custom packages.** A metapackage is trusted software you install
  everywhere; build it from reviewed control files and host it on a **signed** internal repository
  (Module 08's chain of trust). An unsigned "tools" repo pushed to a fleet is a supply-chain risk.
- **Authorization banners and logging.** Deploy the legal banner by configuration management so every
  host states its constraints, and centralise logs so fleet activity is attributable.
- **Inventory and lifecycle discipline.** Know every host that exists (the inventory *is* the asset
  list), patch on a staged schedule, and **securely destroy** hosts at end-of-engagement. An
  unaccounted-for or un-wiped assessment host is the finding you do not want in your own report.

## Key takeaways

1. **One host is imperative; a fleet is declarative.** Describe the desired end state in
   version-controlled files and let tooling make reality match — repeatable, auditable, drift-free.
2. **Preseed + PXE = unattended installation.** The preseed file is the answer sheet (validate it with
   `debconf-set-selections --checkonly`); PXE (DHCP + TFTP + HTTP) is how that installer reaches many
   machines with no media.
3. **Configuration management is defined by idempotence.** Ansible (agentless, push, over SSH) and
   SaltStack (master/minion) both converge hosts on a described state; a second run reporting
   `changed=0` is the proof it worked.
4. **Metapackages define a fleet's toolset.** An empty `.deb` whose only content is a `Depends:` list
   turns "install our standard tools" into one package — exactly how Kali's `kali-linux-*` packages
   work; build your own with `equivs`.
5. **Scale demands lifecycle and authorization.** Patch in staged rollouts, decommission and wipe at
   the end, and bracket the whole workflow with signed scope and on-host banners — ethics and legality
   are engineering requirements at fleet scale, not afterthoughts.

## Further reading

- Debian Installer preseeding guide (the authoritative `preseed.cfg` reference, including a full
  example): <https://www.debian.org/releases/stable/amd64/apb.en.html>
- Kali documentation — "Network PXE Install" and "Recovering preseeded / unattended installs":
  <https://www.kali.org/docs/installation/>
- Kali metapackages (`kali-linux-*`, `kali-tools-*`): <https://www.kali.org/docs/general-use/metapackages/>
- Ansible documentation — Getting Started, the `apt`/`copy`/`file` modules, and inventories:
  <https://docs.ansible.com/ansible/latest/getting_started/index.html>
- Salt Project documentation — states (SLS), the master/minion model: <https://docs.saltproject.io/>
- `equivs` and the Debian New Maintainers' Guide (building `.deb` packages):
  <https://www.debian.org/doc/manuals/maint-guide/> · `man equivs-build`
- PXE / network boot overview: <https://wiki.debian.org/PXEBootInstall>
- MITRE ATT&CK — context for the defensive angle: Remote Services: SSH (T1021.004), Account
  Manipulation: SSH Authorized Keys (T1098.004), Supply Chain Compromise (T1195):
  <https://attack.mitre.org/techniques/T1021/004/>
