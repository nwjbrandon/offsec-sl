# Lab: Installing Kali Linux

Course: PEN-103 (Kali Linux Revealed) · Module 04 · Level 100 (KLCP)

## Goal

Get a Kali system of your own the right way: **choose** a method, **verify** the image you download,
**perform** a real guided install into a VM (with LUKS encryption), and **finish** it with the
post-install checklist. You will prove each step with a measurable check. By the end you will have a
clean, updated, snapshotted Kali VM and will understand what every install decision bought you.

Everything here runs **locally on hardware you own**. No cloud, no third-party systems.

## Requirements

Pick the path that your machine supports. Exercises are marked with the path they belong to.

- **VM path (recommended).** A 64-bit host with virtualization enabled in the BIOS/UEFI, ~6 GB free
  RAM and ~40 GB free disk. One of:
  - VirtualBox 7.x (free) **or** VMware Workstation Player / Fusion **or** KVM/QEMU; **and**
  - optionally Vagrant 2.4+ for the reproducible pre-built-box path (`Vagrantfile` provided).
- **Docker path (fallback).** Docker Engine or Docker Desktop. For a Kali *userland* only — use this
  if you cannot run a hypervisor. `docker-compose.yml` provided.
- `gpg` and `sha256sum` on the host (pre-installed on Linux/macOS; on macOS use `gpg` from GnuPG and
  `shasum -a 256`). Used by `verify.sh`.
- An internet connection to download the Kali image / box (large: 3-4 GB for the installer ISO).

Provided files in this directory:

| File | Purpose |
|------|---------|
| `verify.sh` | Runs the checksum + signature checks and prints PASS/FAIL |
| `Vagrantfile` | Brings up a pinned, pre-installed Kali VM reproducibly |
| `docker-compose.yml` | Lightweight Kali userland container (no-hypervisor fallback) |

## Topology

```
          Your host machine (you own it)
          ┌───────────────────────────────────────────────┐
          │                                               │
          │   Exercise 1: download + verify an image      │
          │        (sha256sum + gpg --verify)             │
          │                     │                         │
          │        ┌────────────┴─────────────┐          │
          │   VM path                      Docker path    │
          │   ┌───────────────┐            ┌────────────┐ │
          │   │ Kali VM        │            │ Kali       │ │
          │   │ (installer ISO │            │ container  │ │
          │   │  or Vagrant)   │            │ (userland) │ │
          │   │  LUKS disk     │            └────────────┘ │
          │   └───────────────┘                            │
          └───────────────────────────────────────────────┘
          No bridged networking required. All targets are local.
```

## Honest limitation (read this first)

A **full graphical guided install clicks through screens** that differ between VirtualBox, VMware and
KVM, so it cannot be perfectly scripted for everyone. This lab handles that honestly:

- **Exercises 3-4** have you do the real install by hand once (the learning that matters), with
  measurable checks on the result.
- **Exercise 5 (Vagrant)** reproduces an *installed* Kali VM deterministically, so you always have a
  known-good result even if your manual install hit hardware quirks.
- **Exercise 2 (Docker)** is the fallback for anyone who cannot virtualize at all; it is a userland,
  not an install, and is labelled as such.

Do Exercise 1 regardless of path. Then do the VM exercises (3-5) if you can; otherwise do Exercise 2.
Exercise 6 is the capstone and has a VM form and a Docker form.

---

## Exercise 1 — Verify an image you can trust (all paths)

**Scenario.** Before any OS image touches your disk you must prove it is intact *and* authentic. You
will practise the exact logic on a tiny stand-in file (so there is no multi-GB wait), then, if you
downloaded a real Kali image, run the same check on it.

**Tasks.**
1. Create a practice "image" and its checksum file:
   ```console
   $ echo "pretend this is a kali iso" > practice.img
   $ sha256sum practice.img > SHA256SUMS.practice
   ```
2. Run `./verify.sh --image practice.img --sum SHA256SUMS.practice` and read the output.
3. Now **tamper**: append a byte to `practice.img` (`echo x >> practice.img`) and re-run the same
   command *without* regenerating the checksum.
4. If you downloaded a real Kali image: fetch Kali's `SHA256SUMS` and `SHA256SUMS.gpg`, import Kali's
   signing key, look up its fingerprint on **kali.org** (not the mirror), and run:
   ```console
   $ ./verify.sh --image kali-...-installer-amd64.iso --sum SHA256SUMS \
                 --sig SHA256SUMS.gpg --fpr <fingerprint-from-kali.org>
   ```

**Success condition.**
- Step 2 prints `[PASS] SHA-256 matches`.
- Step 3 prints `[FAIL] SHA-256 mismatch` — you can demonstrate that one changed byte breaks the
  check.
- You can state, in one sentence each, what the checksum proves and what the signature adds. If you
  ran step 4, `verify.sh` prints `Good signature` **and** the fingerprint-match PASS line.

---

## Exercise 2 — Kali userland with Docker (fallback path)

**Scenario.** You cannot run a hypervisor. You still want Kali's tools and to inspect a Kali system.

**Tasks.**
1. From this directory, bring up the container: `docker compose up -d`.
2. Open a shell in it: `docker compose exec kali bash`.
3. Confirm the system: `cat /etc/os-release`, `uname -a`, `id`.
4. Note three things this container does **not** have that a real install does (think disk, boot,
   encryption, desktop).

**Success condition.** `/etc/os-release` reports `Kali GNU/Linux Rolling`, and you can list at least
three capabilities a full install has that the container does not. (Teardown in the last section.)

---

## Exercise 3 — Create and boot the installer VM (VM path)

**Scenario.** Build an empty virtual machine and boot the **verified** installer ISO into it.

**Tasks.**
1. In your hypervisor, create a new Linux/Debian-64 VM: 2+ vCPUs, 2-4 GB RAM, a new **20-40 GB**
   dynamically-allocated virtual disk, EFI enabled.
2. Attach the Kali installer ISO (the one that PASSED Exercise 1) to the VM's virtual optical drive.
3. Start the VM and reach the Kali installer's first menu; choose *Graphical install*.

**Success condition.** The VM powers on from the ISO and you see the Kali installer's language/menu
screen. Record the VM's disk size and RAM — you will need them in the report.

---

## Exercise 4 — Guided install with LUKS encryption (VM path)

**Scenario.** Perform the standard guided install, choosing **encrypted LVM** so the disk is
protected by LUKS.

**Tasks.**
1. Work through the installer: locale/keyboard, hostname (`kali-lab`), a **non-root user** with a
   **strong password**, and time zone.
2. At partitioning, choose **Guided — use entire disk and set up encrypted LVM**, and set a LUKS
   passphrase you will not forget.
3. Accept the default software selection, install **GRUB** to the VM's disk, finish, and reboot.
4. Detach the ISO, enter the LUKS passphrase at boot, and log in.
5. In a terminal, confirm the encryption layer:
   ```console
   $ lsblk -f
   $ sudo cryptsetup status <the dm-crypt name shown by lsblk>
   ```

**Success condition.**
- The VM prompts for a **LUKS passphrase before login** on boot.
- `lsblk -f` shows a `crypt` device above the root filesystem, and `cryptsetup status` reports an
  active LUKS device with a cipher (e.g. `aes-xts-plain64`).
- `whoami`/`id` show your non-root user in the `sudo` group (not a root login).

---

## Exercise 5 — Reproducible VM with Vagrant (VM path, optional but recommended)

**Scenario.** Hand-installs vary by hardware. Produce a deterministic, pinned Kali VM so you always
have a known-good result, and compare it to what you built by hand.

**Tasks.**
1. From this directory: `vagrant up` (first run downloads the pinned box; be patient).
2. `vagrant ssh` into it; read the baseline the provisioner printed (`os-release`, kernel, `lsblk`).
3. Compare: does the Vagrant box use LUKS? Why might a pre-built box skip full-disk encryption while
   your Exercise-4 install used it?

**Success condition.** `vagrant status` shows the VM `running`, `vagrant ssh` logs you in, and
`cat /etc/os-release` inside it reports Kali. You can explain one difference between the Vagrant box
and your hand-built, encrypted VM.

---

## Exercise 6 — Post-install first steps and baseline (capstone)

**Scenario.** An install is not finished when it boots. Apply the post-install checklist and capture
a baseline you could later use to detect change. Do this on your Exercise-4 VM (preferred) or, if you
are on the Docker path, on the container (note which steps do not apply).

**Tasks.**
1. Update fully: `sudo apt update && sudo apt full-upgrade -y`.
2. Capture a baseline to a file: OS version, kernel, block devices, sudo-group membership, and the
   count of installed packages. For example:
   ```console
   $ { cat /etc/os-release; uname -a; lsblk -f; id; dpkg -l | grep -c '^ii'; } > ~/baseline-after-install.txt
   ```
3. **VM only:** take a snapshot named `clean-install` (`vagrant snapshot save clean-install`, or your
   hypervisor's snapshot feature).
4. Deliberately change something small (e.g. `sudo apt install -y cowsay`), then, on the VM, restore
   the snapshot and show the change is gone.

**Success condition.**
- `apt full-upgrade` completes with the system fully up to date.
- `~/baseline-after-install.txt` exists and contains all five items.
- **VM:** you demonstrate a snapshot restore — the package you added is present before restore and
  absent after. **Docker:** you can state which of steps 3-4 do not apply and why.

---

## Teardown / reset

- **Docker:** from this directory, `docker compose down` (stops and removes the container). The image
  remains cached; `docker rmi kalilinux/kali-rolling:latest` removes it too. Remove practice files:
  `rm -f practice.img SHA256SUMS.practice`.
- **Hand-built VM:** power off the VM, then delete it from your hypervisor (VirtualBox: *Remove →
  Delete all files*) to reclaim the disk.
- **Vagrant VM:** `vagrant destroy -f` removes the VM; `vagrant box remove kalilinux/rolling` removes
  the cached box.
- Delete any downloaded ISO and checksum files you no longer need.
