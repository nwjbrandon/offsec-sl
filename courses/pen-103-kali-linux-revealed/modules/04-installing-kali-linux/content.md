# Installing Kali Linux

Course: PEN-103 (Kali Linux Revealed) · Module 04 · Level 100 (KLCP)

> Official description: *Different installation methods (virtual machine, bare metal, etc.) and troubleshooting tips.*

Module 02 told you what Kali is and how it is released; Module 03 made you fluent at the command
line *inside* a running Kali. This module is about getting a Kali system of your own in the first
place: **which installation method to choose**, **how to download an image you can trust**, **how
the disk is laid out and encrypted during a guided install**, and **what to do in the first ten
minutes after the install finishes**. Everything is still first-principles — every term is defined
the first time it appears — and the lab lets you carry out a real, verifiable install that you own.

Installing an operating system is where a surprising amount of security goes right or wrong. A
tampered image, an un-encrypted laptop, or a default password left in place can undo everything a
penetration tester does later. So this module treats installation as a security task, not just a
chore.

## Learning objectives

By the end of this module you should be able to:

1. Compare the main ways to run Kali — **bare metal**, **virtual machine**, **WSL**, **live**,
   **cloud** and **ARM** — and choose the right one for a given situation.
2. Identify the Kali **image types** (installer, live, virtual-machine, WSL, ARM) and explain which
   problem each one solves.
3. **Verify an image** you have downloaded using a **SHA-256 checksum** and a **GPG signature**, and
   explain what each check does and does not prove.
4. Describe how a disk is divided into **partitions** and **filesystems**, and explain what **LUKS
   full-disk encryption** protects against and what it does not.
5. Walk through a **standard guided install** of Kali, naming each decision (disk, partitioning,
   encryption, user account, bootloader) and its consequence.
6. Perform the essential **post-install first steps**: update the system, confirm the install,
   create and use a non-default account, and take a VM snapshot.

## Background

### Where Kali can run: the installation methods

"Installing Kali" does not mean one thing. Kali can live in several places, and the right choice
depends on how much of your machine you want to give it, how disposable you want it to be, and what
hardware you need to reach.

```
                        Do you need Kali to touch real hardware
                        (wireless cards, full GPU, a whole laptop)?
                                      │
                 ┌────────────────────┴────────────────────┐
                yes                                        no
                 │                                          │
          Bare-metal install                    Do you want it isolated and
          (Kali is the only / main               disposable, easy to snapshot
           OS on the disk)                        and throw away?
                                                           │
                                          ┌────────────────┴───────────────┐
                                        yes                               no / lightweight
                                          │                                  │
                                  Virtual machine                   WSL (a Kali userland
                                 (a whole emulated PC                inside Windows) or a
                                  inside your host OS)               Docker container
```

The common options, in plain terms:

- **Bare metal** — Kali is installed directly onto a physical computer's disk, as the main or only
  operating system. You get full hardware access (every CPU core, the real GPU, built-in and USB
  wireless cards) and best performance. The cost is commitment: the disk is repartitioned, and a
  mistake can wipe another OS. This is the right choice for a dedicated testing laptop.

- **Virtual machine (VM)** — a **hypervisor** (software such as VirtualBox, VMware Workstation/Fusion,
  or KVM/QEMU) creates a whole emulated computer that runs *inside* your normal desktop OS. Kali
  installs into that emulated computer. You keep your host OS untouched, you can **snapshot** (save
  the exact state of the VM and roll back to it later), and you can delete the whole thing in
  seconds. The cost is some performance overhead and clumsier access to real wireless hardware
  (USB adapters can be passed through; the built-in Wi-Fi card usually cannot). For most learners,
  and for this lab, a VM is the recommended method.

- **WSL (Windows Subsystem for Linux)** — Microsoft's feature that runs a real Linux **userland**
  (the programs and libraries, but not a separate kernel) on top of Windows. A Kali WSL image gives
  you Kali's command-line tools alongside Windows with almost no overhead. It is excellent for
  CLI-only work but is not a full system: no desktop by default, and limited access to hardware and
  to raw networking, so many network/wireless tools behave differently or not at all.

- **Live** — Kali runs **directly from the USB stick or DVD** without installing to the internal
  disk at all. Boot it, use it, shut down, and (by default) nothing is written back. It is perfect
  for a quick look, for forensics on a machine whose own disk you must not alter, or for rescue
  work. An optional **persistence** partition lets a live stick remember changes between boots.

- **Cloud** — Kali images are published for cloud providers (for example as an AWS AMI or an Azure
  image), so you can launch a Kali instance on rented infrastructure. Useful when you need a public
  IP, a lot of compute, or a testing box that is not your own laptop. (Out of scope for this local
  lab — we never point exercises at cloud or third-party systems — but you should know it exists.)

- **ARM** — Kali builds for ARM devices such as the Raspberry Pi and various single-board computers
  and phones. These are small, cheap, low-power Kali machines, popular as drop boxes and portable
  rigs. They need an ARM board and a specific image flashed to an SD card.

A rough rule of thumb:

| You want to…                                   | Best method            |
|------------------------------------------------|------------------------|
| Learn safely, snapshot and roll back           | Virtual machine        |
| Use Kali's tools on your existing Windows PC    | WSL (CLI) or a VM      |
| Get full hardware / best performance            | Bare-metal install     |
| Try Kali or do forensics without touching a disk| Live USB               |
| Run only command-line tools very lightly        | Docker container       |
| Need a public IP or lots of compute             | Cloud image            |
| Build a small portable/drop device              | ARM image              |

### Image types: what you actually download

The Kali download page offers several **images** (an image is a single file that is a complete,
byte-for-byte copy of installation media or a pre-built system). Picking the wrong one is the most
common beginner mistake, so match the image to the method:

- **Installer image** (`kali-linux-<version>-installer-amd64.iso`) — a bootable `.iso` that runs
  the Debian/Kali installer. You write it to a USB stick (or attach it to a VM) and it *installs*
  Kali onto a disk. Use this for bare-metal and for building your own VM. A *NetInstaller* variant
  is a tiny image that downloads packages during the install.

- **Live image** (`kali-linux-<version>-live-amd64.iso`) — boots straight into a running Kali
  desktop from the media, without installing. It can also launch the installer, but its purpose is
  the live, run-from-USB experience.

- **Virtual-machine image** — a pre-installed Kali packaged for a specific hypervisor (a VirtualBox
  `.ova`/`.vbox`, or a VMware `.vmwarevm`/`.vmdk` set, usually inside a `.7z` archive). You *import*
  it and a ready-made Kali VM appears — no install walkthrough at all. The fastest way to a working
  VM, at the cost of not practising the install.

- **WSL image** — distributed for the Windows Subsystem for Linux (via the Microsoft Store or the
  `wsl` command).

- **ARM image** — a disk image you flash to an SD card for a Raspberry Pi or similar board.

> `.iso` vs `.ova`/`.vmdk`: an **installer `.iso` makes you do the install** (and is what this
> module teaches); a **VM image is already installed** and you just import it. Both end in a working
> Kali — they differ only in how much you do by hand.

### Trusting what you downloaded: checksums and signatures

Before you run an operating-system image you must be sure it is **the file Kali published**, not a
corrupted download and not a malicious one slipped in by a tampered mirror. There are two
independent checks, and they prove different things.

**1. Checksum (integrity).** A **checksum** (or **hash**) is a fixed-length fingerprint computed
from a file's bytes by a one-way function such as **SHA-256**. Change a single bit of the file and
the SHA-256 changes completely. Kali publishes the expected SHA-256 for each image. You compute the
hash of *your* copy and compare:

```console
$ sha256sum kali-linux-2025.3-installer-amd64.iso
b1946ac92492d2347c6235b4d2611184...  kali-linux-2025.3-installer-amd64.iso
```

If your number matches Kali's published number, the file arrived **intact**. A checksum catches a
truncated or corrupted download — but on its own it proves nothing about *who* wrote the number.
An attacker who replaced the image on a mirror could also replace the checksum text next to it. So:

**2. GPG signature (authenticity).** This is the check that actually proves the file came from Kali.
It relies on **public-key cryptography**: the Kali team holds a secret **private key** and publishes
the matching **public key**. They sign the file of checksums with the private key, producing a
**signature file** (`SHA256SUMS.gpg` signing `SHA256SUMS`). **GPG** (the GNU Privacy Guard, command
`gpg`) lets you verify, using Kali's *public* key, that the checksum file was signed by whoever holds
the *private* key — and only they could have produced a valid signature.

The full chain of trust, done in order, is:

```
  Kali's official GPG key  ──(you import it, and confirm its fingerprint
                              against kali.org / the Kali docs)
            │
            ▼
  gpg --verify SHA256SUMS.gpg SHA256SUMS      → "Good signature" means the
            │                                   SHA256SUMS file is authentic
            ▼
  sha256sum -c SHA256SUMS                      → confirms your .iso matches the
                                                 now-trusted checksum
```

What each step proves:

- The **signature** check proves the checksum list was produced by Kali and has not been altered.
- The **checksum** check then proves your downloaded image matches that trusted list.
- The one thing *you* must still do by hand: confirm the **key fingerprint** is really Kali's, by
  comparing it against the fingerprint published on kali.org. If you blindly import whatever key a
  mirror hands you, an attacker who controls the mirror can hand you *their* key and *their*
  signature, and every check will say "Good". Verifying the fingerprint out-of-band is the anchor
  of the whole chain.

> "Good signature" from `gpg --verify` can still be followed by a yellow **WARNING: This key is not
> certified with a trusted signature**. That warning is about your personal *web of trust* settings,
> not about the signature itself — the signature is still mathematically valid. It disappears once
> you mark the key as trusted, which you should only do after checking the fingerprint.

### Disks, partitions, filesystems, and encryption

To install to a disk you need a few storage concepts.

- A **disk** (or **drive**) is the physical block of storage: `/dev/sda` (a SATA/USB disk) or
  `/dev/nvme0n1` (an NVMe SSD) in Linux naming.
- A **partition** is a section of a disk treated as an independent unit: `/dev/sda1`, `/dev/sda2`,
  and so on. Splitting a disk into partitions lets you put different things in different places —
  for example a small **boot** partition and a large **root** partition.
- A **filesystem** is the structure written *into* a partition that organises files and directories
  (on Linux, commonly **ext4**). "Formatting" a partition means writing a fresh, empty filesystem
  into it. A **mount point** is the directory where a filesystem is attached to the tree — the root
  filesystem mounts at `/`.
- **Swap** is disk space the system uses as overflow when RAM is full (and for hibernation). It may
  be a dedicated partition or a swap file.

A minimal single-disk Kali install often looks like this:

```
  /dev/sda   (the whole disk)
  ├── /dev/sda1   EFI system partition   (~512 MB, holds the bootloader)   → /boot/efi
  ├── /dev/sda2   /boot                  (~1 GB, kernels; unencrypted so the
  │                                        machine can start to boot)
  └── /dev/sda3   LUKS-encrypted container
                   └── root filesystem (ext4)  → /
                       and swap
```

**Full-disk encryption with LUKS.** **LUKS** (Linux Unified Key Setup) is Linux's standard **disk
encryption** scheme. It scrambles everything written to a partition using a key derived from a
**passphrase** you set at install time. On boot you are prompted for that passphrase; without it the
data is unreadable ciphertext.

What LUKS protects against, and what it does not:

- It **protects data at rest**. If a laptop is lost, stolen, or seized while powered **off**,
  someone with the disk cannot read your engagement notes, client data, credentials or tools without
  the passphrase. For a penetration tester carrying sensitive client data, this is essential.
- It does **not** protect a machine that is powered **on and unlocked** — once you have entered the
  passphrase, the data is decrypted in use. It does not stop malware you run, and it does not hide
  *that* the disk is encrypted. It also will not save you if you pick a weak passphrase.
- A VM disk can be LUKS-encrypted too, though the stronger reason for encryption is portable
  physical hardware. We still practise it in the lab because the install prompts are identical.

### A standard guided install, decision by decision

The Kali installer offers a **guided** partitioning path that makes sensible defaults; you mostly
confirm choices. Here is each decision and why it matters. (The lab walks you through the real
screens; this is the map.)

1. **Boot the installer** from the `.iso` and choose *Graphical install* (or *Install*).
2. **Language, location, keyboard** — cosmetic and locale settings; they affect formatting and
   keymap, nothing security-critical.
3. **Hostname and domain** — the machine's name on the network (e.g. `kali`). Pick something that is
   not obviously "the pentester's box" if that matters operationally.
4. **User account and password** — modern Kali creates a **non-root user** (you choose the username,
   historically `kali`) with a password, and uses `sudo` for admin tasks. This is a security
   improvement over the old "log in as root" model: you work as a normal user and elevate only when
   needed. **Choose a strong password** — this is the login to your tools and client data.
5. **Clock / time zone** — affects log timestamps; get it right so your evidence timestamps are
   sane.
6. **Partitioning** — the big decision:
   - *Guided – use entire disk*: the simplest; Kali takes the whole (virtual) disk. Fine for a VM or
     a dedicated machine.
   - *Guided – use entire disk and set up encrypted LVM*: the same, but wrapped in **LUKS** full-disk
     encryption (you set the passphrase here). This is the recommended choice for anything portable.
   - *Manual*: you create every partition yourself — for dual-boot, custom layouts, or an existing
     EFI partition you must not destroy.
   - The installer then shows a summary and asks you to **confirm writing changes to disk**. This is
     the point of no return: everything on the chosen disk is erased. Read the summary.
7. **Software selection** — which desktop environment (Xfce by default) and which tool
   **metapackages** to include (recall metapackages from Module 02). Accept the defaults unless you
   have a reason not to.
8. **GRUB bootloader** — **GRUB** is the program that loads the operating system at power-on. The
   installer offers to install it to the disk's boot area; say yes (on the main disk, e.g.
   `/dev/sda`) so the machine can boot Kali.
9. **Finish and reboot** — remove the installer media and boot into your new system. If you chose
   encryption, you are prompted for the LUKS passphrase before login.

### First steps after install

The install is not "done" when it boots. A short, repeatable checklist:

1. **Log in** with the account you created, open a terminal.
2. **Confirm what you installed** — `cat /etc/os-release`, `uname -a`, `whoami`, `id` (all from
   Module 03). You should see Kali, your user, and membership of the `sudo` group.
3. **Update the system.** Kali is a rolling release (Module 02), and an install image is a snapshot
   in time, so update immediately:
   ```console
   $ sudo apt update
   $ sudo apt full-upgrade -y
   ```
4. **Verify encryption**, if you enabled it — `lsblk` shows a `crypt` layer, and
   `sudo cryptsetup status <name>` confirms the cipher. (Module 07 goes deeper on hardening.)
5. **Snapshot the VM** (VM only) — take a clean snapshot now, so after you break something
   experimenting you can roll back to a fresh, updated install in seconds. This single habit saves
   more time than any other in the course.
6. **Change any default credential** and, on a real machine, set a lock-screen timeout. Never leave
   a default or shared password in place on a box that holds client data.

## Technique walkthroughs

### Walkthrough 1 — Verify a Kali image (checksum + signature)

**What:** Confirm a downloaded image is intact (checksum) and authentic (GPG signature).
**Why it works:** SHA-256 detects any change to the bytes; the GPG signature, verified with Kali's
public key whose fingerprint you confirmed independently, proves Kali produced the checksum list.

Compute and compare the checksum:

```console
$ sha256sum kali-linux-2025.3-installer-amd64.iso
<64-hex-characters>  kali-linux-2025.3-installer-amd64.iso
```

Compare `<64-hex-characters>` to the value Kali publishes. If you have the `SHA256SUMS` file, let the
tool do it:

```console
$ sha256sum -c SHA256SUMS 2>/dev/null | grep OK
kali-linux-2025.3-installer-amd64.iso: OK
```

Now import Kali's key, **confirm its fingerprint against kali.org**, and verify the signature:

```console
$ gpg --import kali-archive-keyring.gpg          # or fetch the signing key
$ gpg --fingerprint 44C6513A8E4FB3D30875F758ED444FF07D8D0BF6   # compare to kali.org
$ gpg --verify SHA256SUMS.gpg SHA256SUMS
gpg: Good signature from "Kali Linux Repository <devel@kali.org>"
```

**Expected result:** `OK` from the checksum check **and** `Good signature` from `gpg --verify`, with
a fingerprint you matched to Kali's published value. Only then should you boot the image.

> The lab provides a `verify.sh` helper that runs these checks for you and prints PASS/FAIL, so you
> can practise the logic even on a small stand-in file.

### Walkthrough 2 — Build a Kali VM from the installer image

**What:** Create a virtual machine and install Kali into it from the `.iso`.
**Why it works:** The hypervisor presents an empty virtual disk and a virtual optical drive; the
installer treats them exactly like real hardware, so the guided install runs unchanged — but on
storage you can snapshot and delete at will.

High-level steps (VirtualBox naming; VMware/KVM are equivalent — the lab gives exact clicks):

1. Create a new VM: type *Linux*, version *Debian (64-bit)*, 2+ vCPUs, 2–4 GB RAM, a new 20–40 GB
   dynamically-allocated virtual disk, EFI enabled.
2. Attach the verified `kali-...-installer-amd64.iso` to the VM's virtual optical drive.
3. Start the VM; it boots the installer. Run the guided install from the Background section, choosing
   **encrypted LVM** so you can practise LUKS.
4. On reboot, detach the ISO, enter the LUKS passphrase, and log in.
5. Run the post-install checklist, then take a snapshot named `clean-install`.

**Expected result:** A VM that boots to a Kali login, prompts for the LUKS passphrase first, and
reports Kali in `/etc/os-release`.

> **Honest limitation:** a full graphical guided install cannot be fully scripted in a way that works
> for *everyone's* hypervisor and hardware — the clicking-through is the point, and it differs between
> VirtualBox, VMware and KVM. The lab therefore gives (a) a precise manual VM recipe, (b) a Vagrant
> recipe that automates the *VM creation and a pre-installed Kali box* so the result is reproducible,
> and (c) a Docker alternative for anyone who cannot run virtualization at all. Each is clearly
> labelled with what it does and does not teach.

### Walkthrough 3 — A Kali userland with Docker (no hypervisor needed)

**What:** Run Kali's command-line environment in a local container.
**Why it works:** A **container** shares your host's Linux kernel but has Kali's own files and
packages, so Kali's CLI tools run with almost no overhead and nothing is installed on your disk.

```console
$ docker run -it --rm kalilinux/kali-rolling:latest
┌──(root㉿<id>)-[/]
└─# cat /etc/os-release | grep PRETTY
PRETTY_NAME="Kali GNU/Linux Rolling"
```

**Expected result:** A root shell inside Kali. Note what this is **not**: there is no install, no
disk, no LUKS, no GRUB, no desktop, and shared-kernel networking — so it is a way to *use* Kali's
tools and practise commands, not a way to practise *installing* Kali. The lab uses it as the
lightweight fallback and to rehearse the verification logic.

## Tools reference

| Tool | Purpose | One-line example |
|------|---------|------------------|
| `sha256sum` | Compute / check SHA-256 hashes | `sha256sum -c SHA256SUMS` |
| `gpg` | Import keys, verify signatures | `gpg --verify SHA256SUMS.gpg SHA256SUMS` |
| `lsblk` | List block devices, partitions and crypt layers | `lsblk -f` |
| `cryptsetup` | Manage LUKS encrypted volumes | `sudo cryptsetup status sda3_crypt` |
| `blkid` | Show a partition's filesystem type and UUID | `blkid /dev/sda2` |
| `apt` | Install / update packages | `sudo apt update && sudo apt full-upgrade` |
| `vagrant` | Create and manage VMs from a recipe | `vagrant up` then `vagrant ssh` |
| `docker` | Run Kali in a container | `docker run -it --rm kalilinux/kali-rolling:latest` |
| `VBoxManage` | Script VirtualBox from the CLI | `VBoxManage list vms` |

## Common pitfalls

- **Skipping verification, or doing only the checksum.** A matching checksum next to a tampered
  image on a tampered mirror still "matches". Always do the GPG signature check *and* confirm the key
  fingerprint against kali.org. The checksum alone proves integrity, not authenticity.
- **Downloading the wrong image type.** Grabbing a VM `.ova` when you meant to practise installing,
  or an installer `.iso` when you wanted a ready-made VM. Match the image to the method first.
- **Writing the installer to the wrong disk.** On bare metal, choosing the wrong `/dev/sdX` at the
  partition step erases the wrong drive. Read the confirmation summary; know your disk sizes. In the
  lab this is harmless because the target is a virtual disk.
- **Forgetting the LUKS passphrase.** There is no recovery and no backdoor. If you forget it, the
  data is gone. Use something strong *and* memorable, or record it in a password manager.
- **Treating the install as finished.** Not running `apt update && apt full-upgrade` right away
  leaves you on a stale snapshot with known-fixed bugs. Not taking a snapshot means your next mistake
  costs a full reinstall.
- **Expecting a container or WSL to behave like a full install.** No kernel of its own, limited
  hardware and raw-network access; many wireless and some network tools will not work. Right tool,
  right job.

## Detection and mitigation

This is a setup module, but it has a clear defensive core: **supply-chain integrity and data-at-rest
protection**, both of which a defender audits on any managed fleet.

- **Verify before you run.** The signature-then-checksum chain is exactly how organisations stop a
  compromised mirror or a man-in-the-middle from delivering a backdoored OS image. The same logic —
  signed artifacts, fingerprints confirmed out-of-band — underpins secure software distribution
  generally (and Debian's own signed-repository model from Module 02).
- **Encrypt data at rest.** LUKS full-disk encryption is the control that makes a lost or stolen
  pentest laptop a non-incident rather than a client-data breach. Pair it with a strong passphrase,
  a screen lock, and powering the machine *off* (not just sleeping) when it leaves your control.
- **Remove defaults.** Default or shared credentials, and leftover installer accounts, are a classic
  finding in assessments. The non-root-user-plus-`sudo` model, a unique strong password, and
  disabling unused services are the baseline. Module 07 builds this into a hardening routine.
- **Know your baseline.** `/etc/os-release`, `lsblk -f`, installed-package inventories and the
  bootloader configuration are what let you later tell "this is the system I built" from "something
  changed". Snapshot a known-good state so you can compare and roll back.

## Key takeaways

- Kali runs **many ways** — bare metal, VM, WSL, live, cloud, ARM, and (for CLI only) Docker. Choose
  by how much hardware you need, how disposable you want it, and your performance needs. For learning,
  a **VM** is the safe default.
- **Image type must match the method:** installer `.iso` to perform an install, live `.iso` to run
  from USB, a VM image to import a ready-made Kali, WSL/ARM for those platforms.
- **Verify every image** with two independent checks: **SHA-256** for integrity and a **GPG
  signature** for authenticity — and confirm the signing key's **fingerprint** against kali.org, or
  the whole chain is worthless.
- A disk is split into **partitions**, each holding a **filesystem**; **LUKS** encrypts data at rest
  and protects a powered-off machine, but not one that is on and unlocked, nor against a weak
  passphrase.
- A **guided install** is a series of named decisions — disk, partitioning (plain vs encrypted LVM),
  user account, software selection, GRUB — ending at a confirmation that erases the target disk.
- **Finish the job after boot:** confirm the system, `apt full-upgrade`, verify encryption, change
  defaults, and **snapshot** a clean VM so mistakes are cheap.

## Further reading

Public references only:

- Kali Linux documentation, "Installing Kali Linux" — https://www.kali.org/docs/installation/
- Kali Linux documentation, "Kali Linux Hard Disk Install" — https://www.kali.org/docs/installation/hard-disk/
- Kali Linux documentation, "Full Disk Encryption" / "Encrypting Kali" — https://www.kali.org/docs/installation/
- Kali Linux documentation, "Verifying the Integrity of a Kali Image" — https://www.kali.org/docs/introduction/download-images-securely/
- Kali Linux downloads and image types — https://www.kali.org/get-kali/
- Kali Linux documentation, "Kali inside VirtualBox / VMware / WSL / Cloud / ARM" — https://www.kali.org/docs/virtualization/ and https://www.kali.org/docs/wsl/
- The GNU Privacy Guard (GnuPG) manual — https://www.gnupg.org/documentation/
- cryptsetup / LUKS documentation (FAQ and man pages) — https://gitlab.com/cryptsetup/cryptsetup
- Debian Installation Guide (the installer Kali is built on) — https://www.debian.org/releases/stable/installmanual
- Vagrant documentation — https://developer.hashicorp.com/vagrant/docs
- Official Kali Docker image — https://hub.docker.com/r/kalilinux/kali-rolling
