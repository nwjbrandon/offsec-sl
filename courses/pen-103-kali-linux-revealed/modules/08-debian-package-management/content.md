# Debian Package Management

Course: PEN-103 (Kali Linux Revealed) · Module 08 · Level 100 (KLCP)

> Official description: *Understanding the package management system, installing, updating, and removing software.*

Module 05 ended with a one-line promise: "updating tools" is really a package-management job, and
this module is where we keep it. Kali is built on **Debian**, and almost every piece of software on
the system — the kernel, the shell, `nmap`, `wireshark`, the desktop itself — arrives, updates and
leaves as a **package**. Understanding how packages work is therefore not an optional extra on Kali;
it is how you install a tool a client engagement suddenly needs, how you keep hundreds of tools
patched, and how you dig yourself out when an update goes wrong at the worst possible moment.

This module explains the system from first principles. We start with *what a package even is*, then
work up through the two programs that manage them — low-level **`dpkg`** and high-level **`apt`** —
and the chain of trust that stops a network attacker from feeding you malicious software. Every term
is defined the first time it appears, and every command is shown with the output you should expect.
The companion lab runs all of it inside a throwaway Kali container, so you can install, break and
repair packages without touching anything you care about.

## Learning objectives

By the end of this module you should be able to:

1. Explain what a **`.deb` package** is and describe the **division of labour** between `dpkg` (the
   low-level tool that installs one package) and `apt` (the high-level tool that resolves
   dependencies and talks to repositories).
2. Read and reason about the **package sources** in `/etc/apt/sources.list`, explain the single
   correct Kali repository line, and describe what `apt update` versus `apt upgrade` versus
   `apt full-upgrade` each actually do on a **rolling** release.
3. **Search, inspect and install** packages: find a package, read its metadata and file list, install
   a named version and verify it, and **remove** or **purge** it cleanly, including
   `autoremove`.
4. **Hold and pin** a package so an upgrade leaves it alone, using both `apt-mark hold` and an
   `/etc/apt/preferences.d` pin, and verify the result.
5. Diagnose and **repair a broken package state** (`half-installed`/`unpacked`) with
   `dpkg --configure -a` and `apt --fix-broken install`, and explain what each fixes.
6. Describe **APT's security model** — signed repositories, release files and the archive keyring —
   and recognise the error APT raises when a repository is unsigned or its key is missing.

## Background

### What a package is

A **package** is a single file that bundles a piece of software together with everything the system
needs to know to install it correctly: the files themselves, a list of other packages it depends on,
and small scripts that run before and after installation. On Debian and Kali the format is the
**`.deb`** file, and the file name encodes a lot:

```
nmap_7.94+dfsg1-1kali1_amd64.deb
└┬─┘ └──────┬───────┘ └─┬─┘
 │          │           └─ architecture (amd64, arm64, all, ...)
 │          └───────────── version  (upstream version + Debian/Kali revision)
 └──────────────────────── package name
```

A `.deb` is just an archive. Inside it are two main parts:

- the **control information** — metadata: the package's name, version, architecture, a description,
  its **dependencies** (other packages that must be present), and the **maintainer scripts**
  (`preinst`, `postinst`, `prerm`, `postrm`) that configure the package; and
- the **data archive** — the actual files, laid out exactly as they will appear on disk
  (`/usr/bin/nmap`, `/usr/share/...`, and so on).

### Two tools, two jobs: `dpkg` and `apt`

Debian splits package management into two layers, and the single most useful thing a beginner can
learn is which layer does what.

```
  You type a command
        │
        ▼
  ┌──────────────────────────────────────────────────────────┐
  │  apt   (high level)                                        │
  │  - talks to REPOSITORIES over the network                 │
  │  - RESOLVES dependencies (works out the full set to add)   │
  │  - downloads every needed .deb                             │
  │  then hands the .deb files to...                           │
  └───────────────────────────┬──────────────────────────────┘
                              │
                              ▼
  ┌──────────────────────────────────────────────────────────┐
  │  dpkg  (low level)                                         │
  │  - installs/removes ONE .deb that is already on disk       │
  │  - unpacks files, runs maintainer scripts                 │
  │  - records state in the dpkg DATABASE (/var/lib/dpkg)      │
  │  - does NOT fetch anything and does NOT resolve deps       │
  └──────────────────────────────────────────────────────────┘
```

- **`dpkg`** is the engine. It installs or removes a `.deb` that is *already on your disk*, unpacks
  its files, runs its maintainer scripts, and records what it did in the **dpkg database** under
  `/var/lib/dpkg/`. It knows nothing about the network, and it will **not** fetch or resolve
  dependencies — if you hand it a package whose dependencies are missing, it installs it anyway and
  leaves it in a broken state.
- **`apt`** (Advanced Package Tool) is the manager that sits on top. It knows about **repositories**
  (servers full of packages), it **resolves dependencies** (works out the complete set of packages
  needed and in what order), it downloads them, and only then does it call `dpkg` to do the actual
  installation. In day-to-day use you type `apt`; `dpkg` is what you reach for to inspect a package
  or to repair things when `apt` cannot.

> **A note on names.** You will see `apt`, `apt-get` and `apt-cache`. `apt-get` and `apt-cache` are
> the older, script-stable commands; `apt` is the newer, friendlier front-end (progress bars,
> colour, sensible defaults) meant for humans at a terminal. For this course, prefer `apt`
> interactively; know that `apt-get`/`apt-cache` exist and are what you use in scripts.

### Where packages come from: repositories and the sources list

A **repository** (repo) is a web server holding thousands of `.deb` files plus index files that
describe them. APT learns which repositories to use from **`/etc/apt/sources.list`** and any files
in **`/etc/apt/sources.list.d/`**. On Kali, the one correct line is:

```
deb http://http.kali.org/kali kali-rolling main contrib non-free non-free-firmware
```

Reading it left to right:

| Field | Value | Meaning |
|-------|-------|---------|
| type | `deb` | binary packages (as opposed to `deb-src`, source code) |
| URL | `http://http.kali.org/kali` | the mirror to download from |
| suite | `kali-rolling` | the Kali branch — a **rolling** release (see below) |
| components | `main contrib non-free non-free-firmware` | sections by licensing/freeness |

> **Kali is a rolling release.** Unlike a fixed release (e.g. "Debian 12") that is frozen and only
> gets security fixes, **kali-rolling** receives a continuous stream of updates. There are no big
> version jumps; you simply upgrade often. This is why `apt update && apt full-upgrade` is a routine
> habit on Kali, and why pinning image/tool versions matters for reproducibility (as the lab does).

**Important for Kali specifically:** use **only** the official `kali-rolling` repository. Mixing in
Ubuntu or other Debian repositories, or adding random third-party lines, is the classic way to turn
a working Kali into an unbootable mess, because packages from different distributions are built
against different library versions. The Kali docs are blunt about this, and so are we.

### The chain of trust: how APT knows a package is genuine

APT downloads software over the network, so it must defend against an attacker who tampers with that
download (a malicious mirror, a man-in-the-middle). It does this with **digital signatures**:

```
  Repository
    Release file  ──signed──▶  detached signature (Release.gpg) / InRelease
       │  contains checksums of ▼
    Packages index  ──checksum──▶  each .deb's expected SHA256
       │
    nmap_...deb     ──checksum verified on download
```

1. The repository publishes a **Release** file that lists cryptographic checksums (SHA256) of every
   index it serves.
2. That Release file is **signed** with the repository's private GPG key (as `InRelease`, or a
   detached `Release.gpg`).
3. Your machine holds the matching **public key** in a trusted keyring (modern location:
   `/etc/apt/trusted.gpg.d/` and `/usr/share/keyrings/`; on Kali the key comes from the
   `kali-archive-keyring` package).
4. On `apt update`, APT verifies the Release signature with that public key, then trusts the
   checksums inside it, then verifies each downloaded `.deb` against its checksum. If the signature
   does not verify, or you have no matching key, APT **refuses** the repository and tells you so
   (`NO_PUBKEY`, or "repository is not signed").

The practical upshot: you should never "just make the warning go away." An unsigned-repository error
is APT doing exactly its job. On Kali the fix is almost always to install/refresh
`kali-archive-keyring` from a trusted source, never to disable verification.

### The dpkg database and package states

`dpkg` records the state of every known package in `/var/lib/dpkg/status`. `dpkg -l` shows each with
a **two-letter status code** in the first column; the ones you must recognise:

| Code | Meaning |
|------|---------|
| `ii` | **i**nstalled and configured — the normal, healthy state |
| `un` | not installed (unknown) |
| `rc` | **r**emoved, but **c**onfig files remain (you did `remove`, not `purge`) |
| `iU` | desired **i**nstalled but only **U**npacked, **not configured** — a *broken* state |
| `iF` | installed but **F**ailed configuration — also broken |

The last two matter because repairing them (`dpkg --configure -a`) is a core skill, drilled in the
lab.

## Technique walkthroughs

All commands assume you are root (or prefix with `sudo`). Output is trimmed for length; versions and
timestamps will differ on your rolling system.

### Walkthrough 1 — Refresh the index, then see what would change

```bash
# 1. Update the local copy of every repository's package index.
#    This changes NOTHING on your system except APT's knowledge of what exists.
apt update
# ...
# Get:5 http://http.kali.org/kali kali-rolling/main amd64 Packages [...]
# Reading package lists... Done
# 42 packages can be upgraded. Run 'apt list --upgradable' to see them.

# 2. See exactly which packages are out of date, old -> new version.
apt list --upgradable
# nmap/kali-rolling 7.95+dfsg1-1kali2 amd64 [upgradable from: 7.94+dfsg1-1kali1]
```

**Why it works:** `apt update` only downloads index files and verifies their signatures; it never
installs anything. It is the mandatory first step, because every later decision APT makes is based on
this index. Running an install against a stale index is the top cause of "package not found" on a
rolling distro.

### Walkthrough 2 — Upgrade: `upgrade` vs `full-upgrade`

```bash
# Upgrade packages, but NEVER remove an installed package to do it.
apt upgrade

# Upgrade everything, AND allow removing packages if that is required to
# complete the upgrade (needed on rolling systems when dependencies change).
apt full-upgrade          # == the old 'apt-get dist-upgrade'
```

**Why it works:** `apt upgrade` is conservative — if upgrading package A would require *removing*
package B, it holds A back rather than remove anything. `apt full-upgrade` (historically
`dist-upgrade`) is allowed to add and remove packages to satisfy changed dependencies. On a rolling
release, library transitions happen constantly, so the recommended Kali routine is:

```bash
apt update && apt full-upgrade -y
```

### Walkthrough 3 — Search and inspect before you install

```bash
# Search names and descriptions in the index.
apt search 'network scanner'

# Read a package's full metadata: version, size, dependencies, description.
apt show nmap
# Package: nmap
# Version: 7.95+dfsg1-1kali1
# Depends: libc6 (>= 2.34), liblua5.4-0, ...
# Description: The Network Mapper ...

# Is it installed, and exactly which version? (dpkg = the authority on what IS installed)
dpkg -s nmap | grep -E '^(Status|Version):'
# Status: install ok installed
# Version: 7.95+dfsg1-1kali1
```

Two more inspection commands you will use constantly:

```bash
# Which package OWNS a file already on disk?
dpkg -S /usr/bin/nmap
# nmap: /usr/bin/nmap

# Which files did a package PUT on disk?
dpkg -L nmap | head
# /usr/bin/nmap
# /usr/share/nmap/...
```

**Why it works:** `apt search`/`apt show` read the *repository* index (what you *could* install);
`dpkg -s`/`-S`/`-L` read the *local database* (what *is* installed and where its files went). Knowing
which tool answers which question is the whole game.

### Walkthrough 4 — Install a specific version and verify it

```bash
# Install the latest available version.
apt install -y tree

# Verify it is really installed and note the version.
tree --version
dpkg -s tree | grep '^Version:'

# To install a PARTICULAR version (if more than one is available):
apt install tree=2.1.1-2
```

**Why it works:** `apt install` resolves and pulls in any dependencies, calls `dpkg` to install, and
records the package as **manually installed** (relevant later to `autoremove`). The `name=version`
syntax asks for an exact version; it only succeeds if that version is in the index.

### Walkthrough 5 — Work with a raw `.deb` file

Sometimes you have a `.deb` directly (a vendor download, or one you fetched for offline use). Inspect
it *before* trusting it:

```bash
# Fetch a .deb into the current directory without installing it.
apt download cowsay          # -> cowsay_<version>_all.deb

# Look at its control info (metadata/dependencies) WITHOUT installing.
dpkg -I cowsay_*.deb

# List the files it WOULD install, with their paths.
dpkg -c cowsay_*.deb

# Install the local .deb with dpkg (note: dpkg does NOT fetch dependencies).
dpkg -i cowsay_*.deb

# If that reported missing dependencies, let apt pull them in and repair:
apt --fix-broken install
```

**Why it works:** `dpkg -I` (capital i) reads the control archive and `dpkg -c` reads the data
archive — both read-only, so they are safe for inspecting an untrusted file. `dpkg -i` actually
installs, but because `dpkg` does not resolve dependencies, the idiomatic Kali pattern is
`dpkg -i ... ; apt --fix-broken install` to let `apt` clean up any gaps.

### Walkthrough 6 — Hold and pin: keep a package where it is

Two mechanisms, for two situations.

```bash
# (a) apt-mark hold: freeze a package at its current version across upgrades.
apt-mark hold nmap
apt-mark showhold            # -> nmap
# Now 'apt upgrade' will KEEP BACK nmap. Release it with:
apt-mark unhold nmap
```

```bash
# (b) APT pinning via a preferences file: a finer, policy-based control.
cat >/etc/apt/preferences.d/99-pin-tree <<'EOF'
Package: tree
Pin: version 2.1.1-2
Pin-Priority: 1001
EOF
# Verify the policy APT now applies:
apt-cache policy tree
# tree:
#   Installed: 2.1.1-2
#   Candidate: 2.1.1-2
#   Version table:  ...  (priority 1001)
```

**Why it works:** `apt-mark hold` sets a flag in the dpkg database that tells APT "never change this
package." A **pin** is a rule in `/etc/apt/preferences.d/` that assigns a **priority** to specific
versions/suites; a priority above 1000 forces that version even if it means a *downgrade*, a priority
of 1001 effectively pins it hard. Holds are the simple everyday tool; pins are for when you need to
prefer a particular version or repository as policy.

### Walkthrough 7 — Repair a broken package state

Suppose a package was unpacked but never configured (status `iU`) — a power cut mid-upgrade, or a
`dpkg -i` that hit an error. `apt`/`dpkg` will nag you until it is resolved:

```bash
# See the damage: look for codes other than 'ii'.
dpkg -l | awk '$1 !~ /^ii/ && NR>5 {print}'
# iU  cowsay  3.03+dfsg2-8  all  ...

# Fix A: finish configuring every half-done package.
dpkg --configure -a

# Fix B (for UNMET DEPENDENCIES specifically): let apt fetch and install
# whatever is missing to make the system consistent again.
apt --fix-broken install     # or: apt-get -f install
```

**Why it works:** `dpkg --configure -a` runs the pending `postinst` scripts for every package stuck
in the `unpacked` state, moving them to `ii`. `apt --fix-broken install` is broader — it recomputes
dependencies and *downloads and installs* anything missing — so it is the right tool when the break
is a missing dependency rather than an unconfigured package. In practice you try `dpkg --configure -a`
first, then `apt --fix-broken install`.

### Walkthrough 8 — Remove cleanly, and tidy up

```bash
# Remove the program but KEEP its config files (status becomes 'rc').
apt remove cowsay

# Remove the program AND its system config files.
apt purge cowsay

# Remove dependencies that were pulled in automatically and are now unused.
apt autoremove --purge
```

**Why it works:** `remove` deletes the program's files but deliberately keeps `/etc` config so you
can reinstall without losing settings; `purge` deletes those too. `autoremove` cleans up the
*automatically installed* dependencies that nothing needs any more — the counterpart to `apt`
recording your explicit installs as "manual."

### Walkthrough 9 — Confirm the chain of trust

```bash
# Which package provides Kali's signing key, and is it installed?
dpkg -s kali-archive-keyring | grep -E '^(Status|Version):'

# Where trusted keys live (modern layout):
ls -l /etc/apt/trusted.gpg.d/ /usr/share/keyrings/ 2>/dev/null

# A clean 'apt update' silently verifies every Release signature. If a key is
# missing you get a loud error instead:
#   W: ... NO_PUBKEY ABCD1234...
#   E: The repository '... kali-rolling Release' is not signed.
```

**Why it works:** a successful, warning-free `apt update` *is* the proof that every repository's
signature verified against a key you already trust. The `kali-archive-keyring` package is how that
trusted key gets onto your system in the first place; keeping it current is the correct response to
signature errors.

## Tools reference

| Tool / command | What it does | One-line example |
|----------------|--------------|------------------|
| `apt update` | refresh repo indexes (installs nothing) | `apt update` |
| `apt upgrade` | upgrade packages, never removing any | `apt upgrade` |
| `apt full-upgrade` | upgrade, allowing removals (old `dist-upgrade`) | `apt full-upgrade -y` |
| `apt search` | search names/descriptions in the index | `apt search 'port scanner'` |
| `apt show` | show a package's repo metadata | `apt show nmap` |
| `apt install` | resolve deps and install | `apt install -y tree` / `apt install tree=2.1.1-2` |
| `apt download` | fetch a `.deb` without installing | `apt download cowsay` |
| `apt remove` / `purge` | remove (keep config) / remove + config | `apt purge cowsay` |
| `apt autoremove` | drop unused auto-installed deps | `apt autoremove --purge` |
| `apt --fix-broken install` | repair unmet dependencies | `apt --fix-broken install` |
| `apt-cache policy` | show pin priorities / candidate version | `apt-cache policy tree` |
| `apt-mark hold`/`unhold`/`showhold` | freeze/unfreeze/list held packages | `apt-mark hold nmap` |
| `dpkg -i` | install a local `.deb` (no dep resolution) | `dpkg -i pkg.deb` |
| `dpkg -I` (cap i) | read a `.deb`'s control info | `dpkg -I pkg.deb` |
| `dpkg -c` | list files inside a `.deb` | `dpkg -c pkg.deb` |
| `dpkg -l` | list installed packages + status codes | `dpkg -l \| grep nmap` |
| `dpkg -s` | show status/version of an installed package | `dpkg -s nmap` |
| `dpkg -L` | list files a package installed | `dpkg -L nmap` |
| `dpkg -S` | find which package owns a file | `dpkg -S /usr/bin/nmap` |
| `dpkg --configure -a` | configure all half-installed packages | `dpkg --configure -a` |

## Common pitfalls

- **Forgetting `apt update`.** A stale index makes `apt install` fail with "package not found" or
  install an old version. On rolling Kali, update first, every time.
- **Adding non-Kali repositories.** Mixing Ubuntu/Debian/third-party repos into `sources.list` is
  the number-one way to break Kali. Use only official `kali-rolling`.
- **Using `apt upgrade` and wondering why things are "kept back."** That is `upgrade` refusing to
  remove anything. Use `apt full-upgrade` on a rolling release.
- **`dpkg -i` then surprise breakage.** `dpkg` does not fetch dependencies. After a manual `dpkg -i`,
  run `apt --fix-broken install`.
- **`remove` vs `purge`.** `remove` leaves config behind (status `rc`); if you truly want it gone,
  `purge`. A reinstall onto leftover `rc` config can resurrect old settings.
- **Silencing signature errors.** Disabling verification or blindly trusting a key defeats APT's
  entire security model. Fix the key (`kali-archive-keyring`) instead.
- **`-G` style mistakes carry over to packages too:** piping `apt` through `yes` or forcing with
  `--force-*` to "just make it work" can leave the dpkg database inconsistent. Prefer the repair
  commands.

## Detection and mitigation

Package management is where **software supply-chain** risk meets the desktop, so the defensive angle
is concrete:

- **Prefer signed, official repositories.** The signed-Release mechanism is your defence against a
  tampered mirror or a man-in-the-middle. Keep `kali-archive-keyring` current; never add a repo you
  cannot verify a key for.
- **Inspect before you install.** For any `.deb` from outside the official repo, read it first with
  `dpkg -I` (metadata, maintainer, dependencies) and `dpkg -c` (file list) — an unexpected
  maintainer script or files landing in strange locations is a red flag.
- **Audit what is installed.** `dpkg -l` and `apt list --installed` give you an inventory;
  `dpkg -V` verifies installed files against the package's recorded checksums and flags tampering.
  `apt list --upgradable` shows your patch debt.
- **Patch routinely.** On rolling Kali the mitigation for most package-level CVEs is simply
  `apt update && apt full-upgrade`. Unpatched tools are the most common real-world exposure.
- **Watch the states.** A package stuck in `iU`/`iF` (from `dpkg -l`) is both a reliability and a
  security problem — half-configured software may be running with a broken or insecure default.
  `dpkg --configure -a` / `apt --fix-broken install` is the remediation.

## Key takeaways

1. **`dpkg` installs one local `.deb` and resolves nothing; `apt` talks to repositories, resolves
   dependencies, and then calls `dpkg`.** Reach for `apt` to install things, `dpkg` to inspect and
   repair.
2. **Kali is rolling.** Update often, and use `apt full-upgrade` (not plain `upgrade`) so dependency
   transitions can complete. Use only the official `kali-rolling` repository.
3. **The repository index and the local database answer different questions.** `apt search`/`show`
   read what you *could* install; `dpkg -s`/`-S`/`-L` read what *is* installed.
4. **Holds and pins keep a package where you want it** — `apt-mark hold` for the simple case, an
   `/etc/apt/preferences.d` pin for policy.
5. **Broken states are routine and fixable:** `dpkg --configure -a` for half-configured packages,
   `apt --fix-broken install` for unmet dependencies.
6. **APT's security is cryptographic signatures.** A clean `apt update` *is* the verification; an
   unsigned-repo error means fix the key, not disable the check.

## Further reading

- Debian Administrator's Handbook, ch. 6 "Maintenance and Updates: The APT Tools" — public, freely
  licensed: <https://www.debian.org/doc/manuals/debian-handbook/>
- Debian Policy Manual (package format, dependency fields, maintainer scripts):
  <https://www.debian.org/doc/debian-policy/>
- `apt(8)`, `apt-get(8)`, `apt-cache(8)`, `apt_preferences(5)`, `dpkg(1)`, `sources.list(5)` manual
  pages (`man apt`, etc.) — the authoritative local reference (see Module 06).
- Kali documentation, "Kali Linux Package Management" and "Kali's Default Repositories":
  <https://www.kali.org/docs/general-use/>
- Debian SecureAPT / repository signing overview: <https://wiki.debian.org/SecureApt>
- MITRE ATT&CK — Supply Chain Compromise (T1195) and Compromise Software Supply Chain (T1195.002):
  <https://attack.mitre.org/techniques/T1195/>
