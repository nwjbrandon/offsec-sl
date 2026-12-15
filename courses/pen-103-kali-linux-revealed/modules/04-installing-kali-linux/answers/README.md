# Answers: Installing Kali Linux

Course: PEN-103 (Kali Linux Revealed) · Module 04 · Level 100 (KLCP)

Full worked solutions to the lab. Commands are shown with the output you should expect; version
numbers and hashes will differ on your machine. Do the exercises before reading these.

---

## Exercise 1 — Verify an image you can trust

**1-2. Create the practice file and verify it.**

```console
$ echo "pretend this is a kali iso" > practice.img
$ sha256sum practice.img > SHA256SUMS.practice
$ cat SHA256SUMS.practice
2c7f...e9a1  practice.img

$ ./verify.sh --image practice.img --sum SHA256SUMS.practice
== Step 1: checksum (integrity) ==
  [PASS] SHA-256 matches (2c7f...e9a1)
== Step 2: signature (authenticity) ==
  [skip] no --sig given; checksum alone proves integrity, NOT authenticity

RESULT: all requested checks PASSED
```

The checksum file lists the hash the tool expects; `verify.sh` recomputes the hash of
`practice.img` and compares. They match because nothing changed.

**3. Tamper and re-check.**

```console
$ echo x >> practice.img            # one extra byte, checksum NOT regenerated
$ ./verify.sh --image practice.img --sum SHA256SUMS.practice
== Step 1: checksum (integrity) ==
  [FAIL] SHA-256 mismatch: expected 2c7f...e9a1, got 9b44...1d02
...
RESULT: at least one check FAILED - do not boot this image
```

This is the whole point of a checksum: a single changed byte produces a completely different hash,
so corruption or tampering is caught. (Note it does **not** tell you *who* changed it — a mirror that
altered the image could also alter the number in `SHA256SUMS.practice`. That is what the signature is
for.)

**4. The real image (if downloaded).**

```console
# Import Kali's signing key (one way shown; use the method in the Kali docs)
$ wget -q https://archive.kali.org/archive-keyring.gpg -O kali-keyring.gpg
$ gpg --import kali-keyring.gpg

# CRUCIAL: look up the fingerprint on kali.org and compare it here
$ gpg --fingerprint
pub   rsa4096 ...
      44C6 513A 8E4F B3D3 0875  F758 ED44 4FF0 7D8D 0BF6
uid   Kali Linux Repository <devel@kali.org>

$ ./verify.sh --image kali-2025.3-installer-amd64.iso --sum SHA256SUMS \
              --sig SHA256SUMS.gpg --fpr 44C6513A8E4FB3D30875F758ED444FF07D8D0BF6
== Step 1: checksum (integrity) ==
  [PASS] SHA-256 matches (...)
== Step 2: signature (authenticity) ==
      gpg: Good signature from "Kali Linux Repository <devel@kali.org>"
  [PASS] GPG reports Good signature on SHA256SUMS
  [PASS] signing key fingerprint matches the expected value

RESULT: all requested checks PASSED
```

**Decision point / dead end.** A very common mistake is to accept the key the download mirror offers
and stop at "Good signature". If the mirror is compromised it can hand you *its* key and *its*
signature, and `gpg` will happily say "Good signature from …" for whatever name that key carries.
The fingerprint comparison against kali.org is the out-of-band anchor that makes the whole chain
meaningful — that is why `verify.sh` has a dedicated `--fpr` check.

**Success recap.** Checksum proves **integrity** (the bytes are unchanged); the GPG signature, with
a fingerprint you confirmed independently, proves **authenticity** (Kali produced the checksum list).

---

## Exercise 2 — Kali userland with Docker

```console
$ docker compose up -d
$ docker compose exec kali bash

┌──(root㉿pen104-m04-kali)-[/]
└─# cat /etc/os-release | grep PRETTY
PRETTY_NAME="Kali GNU/Linux Rolling"

└─# uname -a
Linux pen104-m04-kali 6.x ... GNU/Linux       # NOTE: this is the HOST kernel

└─# id
uid=0(root) gid=0(root) groups=0(root)
```

**Three things this container does not have, compared with a full install:**
1. **No separate kernel** — `uname` shows the *host's* kernel; the container shares it. A real
   install boots its own kernel.
2. **No disk / partitions / LUKS** — there is nothing to encrypt; it uses the host's storage via the
   image layers. No full-disk encryption, no `cryptsetup status`.
3. **No GRUB / no boot process and no desktop** — nothing boots and there is no Xfce session; it is a
   process namespace, not a machine. (Also: shared-kernel networking, so many raw-socket and wireless
   tools behave differently or not at all.)

**Success recap.** `PRETTY_NAME="Kali GNU/Linux Rolling"` confirms you are in Kali; naming three
missing capabilities shows you understand that a container is a *userland*, not an install.

---

## Exercise 3 — Create and boot the installer VM

Worked with VirtualBox; VMware/KVM equivalents noted.

1. *New* → Name `kali-lab`, Type **Linux**, Version **Debian (64-bit)**. (VMware: "Debian 12 64-bit";
   KVM/virt-manager: generic Debian.)
2. Memory 2048-4096 MB; Processors 2+.
3. Create a **new virtual hard disk**, VDI/qcow2, dynamically allocated, **20-40 GB**.
4. In the VM's *Settings → System → Motherboard*, tick **Enable EFI**.
5. *Settings → Storage* → attach the verified `kali-...-installer-amd64.iso` to the optical drive.
6. *Start*. The installer boot menu appears; choose **Graphical install**.

**Success recap.** You reach the installer language screen booted from the ISO. Record e.g. "disk 40
GB, RAM 4096 MB" for the report.

**Dead end worth knowing.** If the VM shows "no bootable medium" or drops to a UEFI shell, the ISO is
not attached to the boot order, or Secure Boot is interfering — detach/reattach the ISO to the
primary optical controller and disable Secure Boot for the VM.

---

## Exercise 4 — Guided install with LUKS encryption

Walking the installer:

1. Language/location/keyboard → your locale.
2. **Hostname** `kali-lab`; leave domain blank for the lab.
3. **User account:** create a user (e.g. `student`), set a **strong password**. (Modern Kali does not
   use a root login by default; your user gets `sudo`.)
4. Time zone → yours.
5. **Partitioning → Guided - use entire disk and set up encrypted LVM.** Select the VM's virtual
   disk. Set the **LUKS passphrase**. The installer erases the disk, creates the encrypted container,
   and lays LVM (root + swap) inside it. Confirm *Write the changes to disks → Yes*.
6. Software selection → accept defaults (Xfce + default tools).
7. **GRUB** → install to the VM disk (`/dev/sda`), *Yes*.
8. Finish → the VM reboots. Detach the ISO (VirtualBox usually auto-ejects).

After reboot you are prompted for the LUKS passphrase, then the login screen. Verify:

```console
$ lsblk -f
NAME            FSTYPE      MOUNTPOINT
sda
├─sda1          vfat        /boot/efi
├─sda2          ext4        /boot
└─sda3          crypto_LUKS
  └─sda3_crypt  LVM2_member
    ├─kali--vg-root  ext4   /
    └─kali--vg-swap_1 swap  [SWAP]

$ sudo cryptsetup status sda3_crypt
/dev/mapper/sda3_crypt is active and is in use.
  type:    LUKS2
  cipher:  aes-xts-plain64
  keysize: 512 bits
  device:  /dev/sda3
  ...

$ id
uid=1000(student) gid=1000(student) groups=1000(student),27(sudo),...
```

**Decision points.**
- *Encrypted LVM vs plain guided:* the encrypted option is the one that gives you LUKS; the plain
  "use entire disk" does not. Choosing plain is the usual reason a learner's Exercise-4 check fails
  the `crypto_LUKS`/`cryptsetup` test.
- *`/boot` is unencrypted* (see `sda2`): it must be readable before the passphrase is entered so the
  machine can start to boot and ask for the passphrase. The sensitive data (root, swap) lives inside
  the LUKS container.

**Success recap.** Passphrase prompt before login + `crypto_LUKS`/active LUKS cipher in
`lsblk`/`cryptsetup` + non-root user in the `sudo` group.

---

## Exercise 5 — Reproducible VM with Vagrant

```console
$ vagrant up
Bringing machine 'default' up with 'virtualbox' provider...
==> default: Importing base box 'kalilinux/rolling'...
...
    default: === /etc/os-release ===
    default: PRETTY_NAME="Kali GNU/Linux Rolling"
    default: === block devices ===
    default: NAME   FSTYPE ... (no crypto_LUKS layer)

$ vagrant status
default                   running (virtualbox)

$ vagrant ssh
$ cat /etc/os-release | grep PRETTY
PRETTY_NAME="Kali GNU/Linux Rolling"
```

**Does the Vagrant box use LUKS? No.** A pre-built distributable box *cannot* be full-disk encrypted:
LUKS needs an interactive passphrase at boot, which would break unattended `vagrant up`, and a shared
box with a hard-coded passphrase would protect nothing. So Vagrant boxes ship with a plain disk and a
well-known `vagrant` credential — convenient and reproducible, but **not** how you would run a laptop
that carries client data. That contrast is exactly the point: encryption is a property *you* choose
at install time (Exercise 4), not something a convenience image can do for you.

**Success recap.** `running` + SSH login + Kali in `os-release`; and you can explain the
no-LUKS-in-a-shared-box reasoning.

---

## Exercise 6 — Post-install first steps and baseline

```console
$ sudo apt update
$ sudo apt full-upgrade -y
...
$ { cat /etc/os-release; uname -a; lsblk -f; id; dpkg -l | grep -c '^ii'; } \
    > ~/baseline-after-install.txt
$ tail -n 3 ~/baseline-after-install.txt
uid=1000(student) ... groups=...,27(sudo)
2637                      # installed-package count
```

**VM snapshot + restore (VirtualBox example, or Vagrant):**

```console
# before change
$ vagrant snapshot save clean-install
$ which cowsay            # (nothing)
$ sudo apt install -y cowsay
$ which cowsay
/usr/games/cowsay

# roll back
$ vagrant snapshot restore clean-install
$ which cowsay            # (nothing) - the change is gone
```

**Why this matters.** `apt full-upgrade` brings the install-image snapshot current (Kali is rolling,
Module 02). The baseline file is a known-good record you could `diff` against later to spot
unexpected changes — the same idea defenders use for fleet integrity. The snapshot makes mistakes
free: break the box experimenting, restore in seconds.

**Docker form.** Steps 1-2 work (`apt update && apt full-upgrade`), but step 3-4 **do not apply**:
containers do not snapshot like VMs. The container's equivalent of "roll back" is to discard it
(`docker compose down`) and recreate from the pinned image — there is no in-place state to protect,
which is itself a reason Docker is a rehearsal tool, not an install.

**Success recap.** Fully upgraded; baseline file holds all five items; VM shows a working
snapshot-restore (package present → absent), or Docker learner explains why 3-4 do not apply.

---

## Reproducibility / pinning

- `docker-compose.yml` pins `kalilinux/kali-rolling:latest`. Because `kali-rolling` *is* a rolling
  tag, for a byte-identical run also pin the digest: `kalilinux/kali-rolling@sha256:<digest>` (get it
  from `docker inspect`).
- `Vagrantfile` pins `box_version`. Bump it deliberately, never by accident.
- Image verification (`verify.sh`) is the real reproducibility guarantee for an install: the SHA-256
  ties you to an exact published image regardless of mirror.

---

## Self-check quiz

1. You download a Kali ISO and its SHA-256 matches the number on the download page, but you never
   checked a signature. What have you proven, and what have you **not** proven?
2. Put these in order and say what each proves: `sha256sum -c SHA256SUMS`,
   `gpg --verify SHA256SUMS.gpg SHA256SUMS`, comparing the key fingerprint to kali.org.
3. Which Kali image type do you download to **perform an install**, and which to get a **ready-made
   VM** you just import?
4. A laptop with LUKS full-disk encryption is stolen. In which state is the data protected, and in
   which state is it not?
5. During a guided install, which partitioning option gives you LUKS encryption, and why does the
   installer leave `/boot` unencrypted?
6. Name the post-install step that makes every later mistake cheap, and the one that brings a fresh
   install up to date.
7. Give two capabilities a full Kali **install** has that a Kali **Docker container** does not.
8. Why can a distributed Vagrant/VM box not ship with full-disk encryption enabled?
9. What does `gpg --verify` reporting "Good signature" **not** guarantee on its own?
10. You are choosing how to run Kali: (a) on a dedicated pentest laptop needing built-in Wi-Fi,
    (b) to try Kali without touching the internal disk, (c) to run just CLI tools on your Windows PC
    with minimal overhead. Which method fits each?

### Answers

1. You proved **integrity** — the file was not corrupted or truncated in transit and matches the
   number published. You did **not** prove **authenticity**: if the mirror/page was tampered with,
   both the image and the number could have been replaced together. Only the GPG signature (with a
   fingerprint confirmed against kali.org) proves Kali produced that number.
2. Order: (1) **fingerprint vs kali.org** — proves the key you hold is really Kali's;
   (2) **`gpg --verify SHA256SUMS.gpg SHA256SUMS`** — proves the checksum list was signed by that key
   and is unaltered; (3) **`sha256sum -c SHA256SUMS`** — proves your image matches the now-trusted
   list.
3. **Installer `.iso`** to perform an install; a **virtual-machine image** (VirtualBox `.ova` / VMware
   `.vmdk` set) to import a ready-made VM.
4. Protected when the machine is **powered off** (or hibernated) — the disk is ciphertext without the
   passphrase. **Not** protected when it is **powered on and unlocked** — the data is decrypted in use
   (and LUKS does nothing against malware you run or a weak passphrase).
5. **Guided — use entire disk and set up encrypted LVM.** `/boot` is left unencrypted because it must
   be readable *before* any passphrase is entered, so the machine can start to boot and present the
   LUKS prompt; the sensitive root/swap live inside the encrypted container.
6. Taking a **VM snapshot** of the clean install makes mistakes cheap (roll back in seconds);
   **`sudo apt update && sudo apt full-upgrade`** brings the install current.
7. Any two of: its **own kernel**; a **real disk with partitions and LUKS encryption**; a **boot
   process / GRUB**; a **desktop environment**; full/raw **networking and hardware** access.
8. LUKS requires an **interactive passphrase at boot**, which would break unattended `vagrant up`; and
   a shared box with a hard-coded passphrase protects nothing — so distributable boxes ship with a
   plain disk. Encryption is a choice you make during your own install.
9. It does **not** guarantee the key is really Kali's. `gpg` reports "Good signature from <whatever
   name the key carries>"; an attacker's key would also produce a "Good signature". You must confirm
   the fingerprint out-of-band.
10. (a) **Bare-metal install** (full hardware/Wi-Fi, best performance); (b) **Live USB** (run without
    touching the internal disk); (c) **WSL** (Kali CLI on Windows with minimal overhead) — a Docker
    container is also acceptable for (c).
