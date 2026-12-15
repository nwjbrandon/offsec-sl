# Lab: Kali Linux in the Enterprise

Course: PEN-103 (Kali Linux Revealed) · Module 10 · Level 100 (KLCP)

## Goal

Manage a small **fleet** of Kali machines the way an enterprise does, on your own laptop. You will
stand up a three-container fleet (one **control** node and two **managed** nodes), then: prove you can
reach the fleet with Ansible; write and **validate an unattended-install preseed file**; apply a
**configuration-management playbook** to every node and prove it is **idempotent**; **build a custom
metapackage** that defines the fleet's standard toolset; and finally **distribute that metapackage and
patch the whole fleet** in one pass. Every exercise ends in a concrete, checkable result (an exit code,
a `changed=0` recap line, a `Depends:` line, a status code, a converged value on every host).

Everything is **local and self-contained**: three containers on one private Docker network. The nodes
reach the official Kali mirrors over the signed repository (Module 08) to install packages — exactly as
a real Kali host does. Nothing is published back to your host, and no third-party or remote system is
ever touched.

> **Scope reminder (this is the point of the module).** Fleet tooling multiplies capability, so it only
> ever runs against machines you own — here, your own containers. The playbook even deploys an
> "authorized use only" banner to drive the habit home.

## Requirements

- **Docker** with the Compose v2 plugin:
  ```bash
  docker --version
  docker compose version
  ```
  On Windows/macOS this means Docker Desktop; on Linux, Docker Engine.
- **Outbound internet access** from the containers to the Kali mirrors (`http.kali.org`): the nodes
  download `nmap`, `tcpdump`, `dnsutils` and the metapackage's dependencies. If you are fully offline
  these exercises cannot run.
- About **2.5 GB of disk** (two Kali images + installed packages) and ~1 GB RAM.
- A text file on your host, `findings.txt`, where you record each answer as you go (create it
  yourself).

> **Kali VM fallback.** No Docker? Run the *control* side in a single Kali **VM** from Module 04 and
> treat `localhost` (plus one more VM) as your "fleet": install `ansible equivs debconf-utils`, put
> `node1`/`node2` entries in the inventory pointing at reachable VMs over SSH, and run the same
> commands. Preseed validation (Exercise 2) and the metapackage build (Exercise 4) need no fleet at all
> and work in one VM. Snapshot first so you can roll back.

## Setup

From this `lab/` directory:

```bash
./setup.sh
```

That builds the images, starts the three containers, generates a lab-only SSH key inside the control
node, authorizes it on both managed nodes, and confirms Ansible can reach them. Then drive the fleet
from the control node:

```bash
docker exec -it pen103-m10-control bash
# you land in /root/lab  (inventory.ini, site.yml, ansible.cfg, acme-recon-tools.ctl)
```

By hand instead of the script (the key-injection step is why `setup.sh` exists — do read it):

```bash
docker compose up -d --build
docker exec -it pen103-m10-control bash
```

> **Reproducibility / pinning.** Both Dockerfiles build `FROM kalilinux/kali-rolling:latest`. Because
> Kali is a *rolling* release, `latest` and the package versions you see move over time. For a run you
> can reproduce exactly, record and pin the digest you pulled:
> ```bash
> docker image inspect --format '{{index .RepoDigests 0}}' kalilinux/kali-rolling:latest
> # -> kalilinux/kali-rolling@sha256:<hash>  ; put that in each FROM line
> ```
> Success conditions below are written as "whatever you see" plus a consistency check, not hard-coded
> versions.

## Network diagram

```
  Your host machine (Windows / macOS / Linux)
  +----------------------------------------------------------------------------+
  |  Docker Engine                                                             |
  |                                                                            |
  |   private bridge network  pen103-m10-net                                   |
  |   +--------------------+        SSH push        +----------------------+   |
  |   |  control           |  --------------------> |  node1  (sshd+py3)   |   |
  |   |  (Ansible, equivs, |  --------------------> |  node2  (sshd+py3)   |   |
  |   |   debconf tools)   |        over SSH        +----------------------+   |
  |   |  key: /root/.ssh/  |            |  managed Kali hosts (the "fleet")    |
  |   +--------------------+            |  apt --- outbound to Kali mirrors -> |  http.kali.org
  |         ^  docker exec -it control bash                                    |
  +---------|------------------------------------------------------------------+
            |
         you, at a terminal        (no ports published to the host)
```

## Exercises

Record each answer in `findings.txt` on your host as you go. "Success condition" is how you know you
got it right. Unless a command starts with `docker`, run it **inside the control node**
(`docker exec -it pen103-m10-control bash`, working directory `/root/lab`). Do the exercises **in
order** — later ones build on earlier ones. Do not read `answers/` until you have attempted all five.

### Exercise 1 — Reach the fleet (warm-up)

Before changing anything, prove the control node can manage every host.

1. From the control node, list the hosts Ansible will target from the inventory.
2. Run the Ansible `ping` module against the whole `nodes` group.

- **Success condition:** `findings.txt` records (a) the two host names in the `[nodes]` group, and (b)
  a `SUCCESS => {"ping": "pong"}` line for **each** node. In one sentence, explain what this `ping`
  actually tested (hint: it is **not** ICMP) and why "agentless" means nothing had to be installed on
  the nodes first.

### Exercise 2 — Write and validate an unattended-install preseed

Create a preseed file that would let the Debian/Kali installer run with **no human interaction**, and
prove its syntax is valid. (No installer is booted here — you are producing and validating the answer
sheet that PXE would deliver.)

1. In `/root/lab`, create `preseed.cfg`. It must answer, at minimum: **locale**, **keyboard**,
   **hostname**, the **Kali mirror** (suite `kali-rolling`), **clock/timezone**, **automatic
   partitioning** with the required confirmation directives, a **non-root user account** (with a
   **crypted** password, not plaintext), a **package selection** that includes `openssh-server`, and a
   **finish/reboot** directive. (content.md Walkthrough 1 shows the line shape; generate the password
   hash with `openssl passwd -6`.)
2. Validate the file's syntax.

- **Success condition:** `debconf-set-selections --checkonly preseed.cfg` produces **no output and exit
  status 0** (`echo $?` → `0`). `findings.txt` records that exit status, the list of question areas
  your file covers, and the fact that the user password is stored as a **hash** (quote the
  `passwd/user-password-crypted` line, hash redacted). State in one sentence what `--checkonly`
  verifies and what it does **not** (e.g. that partitioning is sane).

### Exercise 3 — Apply the baseline playbook and prove idempotence

Converge both nodes on a described baseline, then show that re-running changes nothing.

1. Read `site.yml` and note the three things it ensures (packages, a banner, a directory).
2. Apply it to the fleet with `ansible-playbook`.
3. Apply it **a second time** without changing anything.
4. Verify convergence from the control node: confirm `nmap` is installed and the banner is present on
   **both** nodes (use an ad-hoc `command` run against the `nodes` group).

- **Success condition:** `findings.txt` records (a) the first run's `PLAY RECAP` showing
  `changed=` a non-zero number for each node, (b) the second run's recap showing **`changed=0`** for
  each node, and (c) proof from an ad-hoc command that `dpkg -s nmap` reports `install ok installed`
  and `/etc/motd` holds the banner on **both** nodes. Explain in one sentence why `changed=0` on the
  second run is the property that makes configuration management safe to re-run.

### Exercise 4 — Build a custom metapackage

Define the fleet's standard toolset as a single installable package.

1. Read `acme-recon-tools.ctl` and confirm (or edit) its `Depends:` line — it should pull in at least
   `nmap`, `tcpdump` and `dnsutils`.
2. Build the metapackage with `equivs`.
3. Inspect the built `.deb` to prove it is a metapackage (its dependency list is present and it ships
   essentially **no files**).

- **Success condition:** `findings.txt` records (a) the built filename (`acme-recon-tools_1.0_all.deb`),
  (b) the `Package:`, `Version:` and `Depends:` lines read back from the `.deb` with a `dpkg` query,
  and (c) evidence that its data archive is essentially empty (no installed files). In one sentence,
  explain how this is the same mechanism Kali's `kali-linux-*` packages use.

### Exercise 5 — Distribute the metapackage and patch the whole fleet (combines everything)

Roll your toolset out to every node and bring the fleet fully up to date — then verify every host
converged, the way you would at the start and middle of an engagement.

1. Copy `acme-recon-tools_1.0_all.deb` from the control node to **both** nodes (Ansible `copy` module).
2. Install it on both nodes so `apt` resolves and pulls in its dependencies (use the `apt` module's
   local-`.deb` option — **not** raw `dpkg -i`, which would skip dependencies).
3. Patch the entire fleet in one command (fleet-wide `apt update` + `full-upgrade`).
4. Verify convergence: prove that on **both** nodes the metapackage **and** each of its dependencies
   are installed.

- **Success condition:** a results block in `findings.txt` that shows, **for each node**: the
  metapackage installed (`dpkg -s acme-recon-tools` → `install ok installed`), each dependency
  installed (`nmap`, `tcpdump`, `dnsutils`), and the fleet-wide upgrade command's `PLAY RECAP`/summary.
  This block is your deliverable. In one sentence, say why you would use `--limit` to patch a **canary**
  group first on a real fleet.

## Teardown

When you are finished, remove the fleet and its network (this deletes every change you made inside the
containers — mirroring the "decommission and destroy" step of a real engagement):

```bash
./teardown.sh            # or:  docker compose down
```

To also delete the locally built images and reclaim the disk:

```bash
./teardown.sh --purge    # or:  docker compose down && docker rmi pen103-m10-control:local pen103-m10-node:local
```

Using a Kali VM instead of Docker? Roll back to the snapshot you took before setup, or undo by hand:
`apt purge acme-recon-tools nmap tcpdump dnsutils`, remove `/etc/motd`'s banner and `/opt/engagements`,
and delete `preseed.cfg` and the built `.deb`.
