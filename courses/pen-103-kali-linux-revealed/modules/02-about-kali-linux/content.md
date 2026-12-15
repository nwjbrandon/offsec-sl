# About Kali Linux

Course: PEN-103 (Kali Linux Revealed) · Module 02 · Level 100 (KLCP)

> Official description: *Introduction to the Kali Linux distribution, its purpose, and its features.*

Module 01 told you what Linux is and placed Kali in the Debian family. This module is about **Kali
itself**: what it is *for*, why it is built on Debian, how it is released and updated, how its
hundreds of tools are organised into **metapackages**, what its branding and defaults add on top of
plain Debian, and — just as important — **when you should not use it**. Everything here is still
first-principles: every term is defined the first time it appears, and the lab lets you confirm each
claim against a real Kali system you run yourself.

## Learning objectives

By the end of this module you should be able to:

1. State the **purpose** of Kali Linux and name at least three situations where a different Linux
   distribution would be the better choice.
2. Explain Kali's **Debian lineage** and what it inherits (package format, package tools, filesystem
   layout) versus what Kali adds.
3. Define **release model**, **rolling release** and **point release**, and explain which one Kali
   uses and why that suits a security toolkit.
4. Define **package**, **repository** and **metapackage**, and describe how Kali's
   `kali-linux-*` and `kali-tools-*` metapackages let you install tools in bulk.
5. Describe what Kali's **branding and default configuration** (the `kali-defaults` and related
   packages) change compared with stock Debian.
6. Inspect a running Kali system and report its **repository sources**, its **installed
   metapackages**, and the **version** of Kali and of selected tools using command-line tools.

## Background

### What Kali Linux is, and what it is for

**Kali Linux** is a free, open-source Linux **distribution** (recall from Module 01: a distribution
is the kernel plus tools, a package manager, default configuration and a chosen look-and-feel,
bundled and maintained as a unit). Kali's specific purpose is **security work**: penetration
testing, security research, computer forensics and reverse engineering. It is maintained by
**OffSec** and descends from earlier security distributions (BackTrack, and before that WHAX and
Auditor Security Collection).

What makes Kali *Kali* is not a special kernel — under the hood it is ordinary Debian GNU/Linux.
It is the **curation**: hundreds of security tools packaged, tested and kept up to date in one
place, plus defaults and conveniences tuned for a security practitioner rather than a desktop user
or a server admin. Instead of installing Debian and then hunting down, compiling and configuring
`nmap`, Wireshark, Metasploit, `aircrack-ng`, Burp Suite, John the Ripper and a thousand more, you
install Kali and they are already there, already working together.

> **Key idea.** Kali's value is *integration and curation*, not novelty. You could, in principle,
> turn a Debian box into something Kali-like by hand. Kali is the project that does that work for
> you and maintains it.

### Why Debian?

A distribution has to be built *on* something. Kali is built on **Debian**, one of the oldest and
most stable community Linux distributions. Kali rebuilds a slice of Debian and layers its own
packages and configuration on top. From Debian, Kali inherits:

- **The package format `.deb`** — a *package* is a single archive bundling a program, its files and
  instructions for installing it (Module 08 covers packages in depth).
- **The package tools `apt` and `dpkg`** — the programs that install, upgrade and remove packages.
  Anything you learn about `apt` on Debian applies directly to Kali.
- **The Filesystem Hierarchy** — `/etc` for configuration, `/usr/bin` for programs, and so on, exactly
  as introduced in Module 01.
- **A huge, well-tested software archive** and years of packaging discipline.

Choosing a mature base means Kali's maintainers can spend their effort on the security tooling
instead of reinventing the plumbing of an operating system.

```
  Debian  (stable, mature base: kernel, apt/dpkg, core system)
     |
     |  Kali rebuilds part of it and adds:
     v
  Kali Linux
     + hundreds of security tools, packaged and tested together
     + kali-* metapackages (install tools in bulk)
     + kali-defaults / branding / tuned configuration
     + a rolling release stream
```

### Release models: point release vs. rolling release

A **release model** is *how a distribution decides when and how users get new software*. There are
two broad styles:

- A **point release** distribution ships a numbered version (say "11", then "12") every so often.
  Between those versions the software mostly stays frozen except for security fixes. Debian's
  *stable* branch works this way: predictable and rock-solid, but the packaged tools can be months
  or years behind their latest upstream versions. (**Upstream** means the original project that
  develops a piece of software, as opposed to the distribution that packages it.)
- A **rolling release** distribution has no big numbered jumps. It delivers a *continuous* stream of
  updates, so the system is always moving gradually forward and tools stay close to their latest
  versions.

**Kali is a rolling release.** This is why the official Docker image is called `kali-rolling` and
why you run `apt update && apt full-upgrade` rather than waiting for a "next version". For a
security toolkit this is the right trade-off: an exploit framework, a scanner or a password cracker
that is six months stale may simply not work against current targets, so freshness matters more than
the frozen-in-amber stability a production server wants.

> **Kali's release stream, in brief.** Day to day, Kali tracks a repository branch named
> `kali-rolling`. OffSec also publishes **weekly images** and a handful of **versioned snapshot
> releases per year** (e.g. `2026.x`) — these snapshots are just convenient, tested starting points
> cut from the rolling stream; the system you keep updating is still rolling underneath. You will see
> the version in `/etc/os-release` and via the `lsb_release` tool.

### Packages, repositories and the sources list

Software on Kali comes from **repositories** (**repos**): servers that host collections of `.deb`
packages plus signed index files describing them. Your machine knows which repos to use from its
**sources list** — the files `/etc/apt/sources.list` and anything under
`/etc/apt/sources.list.d/`. A Kali sources line looks like this:

```
deb http://http.kali.org/kali kali-rolling main contrib non-free non-free-firmware
#   |                          |            |
#   |                          |            +-- components (sections of the archive, see below)
#   |                          +-- the suite / branch: the rolling stream
#   +-- the mirror (server) that actually hosts the packages
```

The **components** divide the archive by licensing and content:

- **main** — fully free/open-source software that the distribution supports.
- **contrib** — free software that depends on something non-free to work.
- **non-free** — software that is not free/open-source (restrictive licences).
- **non-free-firmware** — non-free hardware firmware (e.g. some Wi-Fi/GPU blobs), split out into its
  own component in recent Debian/Kali.

To stop anyone tampering with packages in transit, repos are **signed**: the index files carry a
cryptographic signature, and your machine trusts them only if they match Kali's archive signing key
(shipped in the `kali-archive-keyring` package). If that key is missing or wrong, `apt update`
refuses the repo — a security feature, not a bug.

> **Pitfall preview.** The single most common way beginners break Kali is editing the sources list —
> adding Ubuntu or other Debian repos, or extra "PPAs". Kali is *not* Ubuntu and its packages are
> built against Kali's exact library versions. Mixing archives produces an unbootable, unfixable mess
> ("FrankenDebian"). Use **only** Kali's official repositories.

### Metapackages: installing tools in bulk

A normal package installs one program. A **metapackage** installs *almost nothing itself* — it is an
empty package whose only job is to **depend on** a curated list of other packages, so installing it
pulls in the whole set. Kali uses metapackages to group its tools so you can install "everything you
need for web testing" or "the standard tool set" with one command instead of a hundred.

Kali's metapackages fall into two families:

**System / scope metapackages** (`kali-linux-*`) — how big a tool set you want overall:

| Metapackage | Roughly what it gives you |
|-------------|---------------------------|
| `kali-linux-core` | The bare minimum that makes a system "Kali" (base system + a few essentials). |
| `kali-linux-headless` | Core plus tools that need no graphical desktop — ideal for servers/containers. |
| `kali-linux-default` | The standard desktop install: the tool set most users expect on Kali. |
| `kali-linux-large` | A much broader selection for people who want more out of the box. |
| `kali-linux-everything` | Essentially every packaged Kali tool (very large; rarely needed). |

**Category metapackages** (`kali-tools-*`) — tools grouped by *what they do*, so you can pull in just
one area. Examples: `kali-tools-top10` (a classic starter set), `kali-tools-web`,
`kali-tools-wireless`, `kali-tools-passwords`, `kali-tools-forensics`, `kali-tools-sdr`,
`kali-tools-information-gathering`, and many more.

```
  kali-linux-everything
     └─ kali-linux-large
           └─ kali-linux-default
                 └─ kali-linux-headless
                       └─ kali-linux-core   (smallest)

  (each larger scope roughly contains the smaller ones)

  kali-tools-web  kali-tools-wireless  kali-tools-passwords  ...  (cross-cutting, pick by task)
```

You will inspect these in the lab with `apt-cache` and `apt show`, and see which are already
installed with `dpkg`.

### Branding and default configuration

On top of the tools, Kali changes a number of Debian defaults. These live mostly in a package called
**`kali-defaults`** (plus theme/wallpaper packages such as `kali-themes`). Compared with stock
Debian, Kali typically ships:

- The Kali name and identity in `/etc/os-release` (`ID=kali`, `PRETTY_NAME="Kali GNU/Linux
  Rolling"`), the Kali dragon branding, boot splash, wallpapers and a themed desktop.
- **Zsh** as the default interactive shell (with a custom prompt), where Debian defaults to Bash.
- Security-practitioner-friendly defaults and helper configuration so tools behave sensibly
  out of the box.
- A packaging/configuration policy tuned for a single-operator security workstation rather than a
  multi-user server.

Historically Kali ran everything as **root** by default; modern Kali uses a **normal user** account
(`kali`) with `sudo` for administrative tasks, matching mainstream security practice. The point is
that "Kali" is Debian *plus a defined set of configuration changes* — and because those changes are
just packages, you can even add many of them to a plain Debian system via Kali's repos if you ever
need to.

### When to use Kali — and when not to

Kali is a **specialist tool**, not a general-purpose daily-driver operating system. Use it when you
are doing the work it is built for; reach for something else otherwise.

**Good fits:**

- Penetration testing, security assessments and red-team work.
- Security research, vulnerability analysis, exploit development.
- Digital forensics and incident response (Kali even has a forensics boot mode).
- Learning security tooling in a disposable VM or container (what you are doing now).

**Poor fits — choose another distro instead:**

- **A general desktop/laptop for everyday life** (email, browsing, office work). Use Ubuntu, Fedora,
  Debian stable or similar. Kali's rolling, root-leaning, tool-heavy nature is overkill and a
  larger attack surface for ordinary use.
- **A production server.** You want a stable point release (Debian stable, a long-term-support
  distro), not a rolling toolkit.
- **Learning general Linux administration.** A mainstream distro teaches transferable skills without
  Kali's specialisation.
- **Any situation where you lack authorisation to run security tools.** Owning Kali changes nothing
  about the law: the ethics rule from Module 01 stands — test only what you own or are explicitly
  authorised to test.

## Technique walkthroughs

"Technique" in this module means *interrogating a Kali system to confirm what it is and what it
offers*. Prompts use `$` for an ordinary user and `#` for root; in the base Docker image you are
usually root. Do not type the prompt character.

### 1. Confirm this is Kali and read its version

**What:** confirm the distribution and read the Kali version/release.
**Why it works:** every distro ships `/etc/os-release`; `lsb_release` reads standardised
distribution-identity fields.

```bash
# cat /etc/os-release
PRETTY_NAME="Kali GNU/Linux Rolling"
NAME="Kali GNU/Linux"
ID=kali
ID_LIKE=debian            # Debian lineage, straight from the system
VERSION="2026.x"          # the snapshot this install was cut from
...

# lsb_release -a           # (provided by the lsb-release package)
Distributor ID: Kali
Description:    Kali GNU/Linux Rolling
Release:        2026.x
Codename:       kali-rolling
```

### 2. List the repository sources

**What:** see exactly which repositories this system installs software from.
**Why it works:** `apt` reads `/etc/apt/sources.list` and `/etc/apt/sources.list.d/*`; those files
are plain text you can print.

```bash
# cat /etc/apt/sources.list
deb http://http.kali.org/kali kali-rolling main contrib non-free non-free-firmware

# ls /etc/apt/sources.list.d/        # any extra repo files live here (ideally none but Kali's)
```

Confirm the suite is `kali-rolling` and the components are Kali's. Verify the archive signing key is
present:

```bash
# dpkg -l kali-archive-keyring       # the package holding Kali's repo signing key
# ls /usr/share/keyrings/kali-archive-keyring.gpg
```

### 3. Refresh the package index

**What:** download the latest package lists so you can query what is available.
**Why it works:** `apt update` fetches and verifies (against the signing key) the repos' index
files; without it, `apt-cache`/`apt show` only know about packages already indexed locally.

```bash
# apt update
Hit:1 http://http.kali.org/kali kali-rolling InGetting... Reading package lists... Done
```

This step needs network access the first time. If signature verification fails here, your keyring
or sources list is wrong — stop and fix that before anything else.

### 4. Discover Kali's metapackages

**What:** list the `kali-linux-*` and `kali-tools-*` metapackages that exist.
**Why it works:** `apt-cache search` matches a pattern against package names and descriptions in the
index you just refreshed.

```bash
# apt-cache search '^kali-linux-'     # the scope metapackages
kali-linux-core - Kali Linux core system
kali-linux-headless - Kali Linux headless packages
kali-linux-default - Kali Linux default packages
kali-linux-large - Kali Linux large package set
kali-linux-everything - Everything in Kali Linux

# apt-cache search '^kali-tools-' | head   # the category metapackages
kali-tools-top10 - ...
kali-tools-web - ...
...
```

### 5. Inspect what a metapackage pulls in

**What:** see that a metapackage is (almost) empty itself and that its power is its **dependencies**.
**Why it works:** `apt show` prints a package's metadata including its `Depends:` list; `apt-cache
depends` prints just the dependency list.

```bash
# apt show kali-linux-default
Package: kali-linux-default
...
Depends: kali-linux-headless, <tool>, <tool>, <tool>, ...   # a long list
Installed-Size: <tiny>                                      # the metapackage itself is nearly empty

# apt-cache depends kali-linux-default | grep Depends | wc -l   # how many tools it chains in
```

The large `Depends:` list and tiny `Installed-Size` together are the definition of a metapackage in
action: it installs nothing of substance itself, it just *requires* everything in its set.

### 6. See which metapackages (and tools) are already installed

**What:** report which `kali-*` metapackages this particular system has installed, and check a
specific tool's version.
**Why it works:** `dpkg -l` lists installed packages (status `ii` means *installed*); `dpkg -s`
shows one package's status; a tool's own `--version` reports its upstream version.

```bash
# dpkg -l | grep -E '^ii\s+kali-(linux|tools)-'   # installed kali metapackages
ii  kali-linux-core   ...   Kali Linux core system

# dpkg -s kali-linux-core | grep -E 'Package|Version|Status'

# nmap --version        # a tool's own upstream version (after it is installed)
Nmap version 7.xx ( https://nmap.org )
```

A minimal image typically has only `kali-linux-core` installed — proof that "being Kali" starts
small and you *add* tool sets with the metapackages above.

## Tools reference

| Tool | What it does | Key flags | One-line example |
|------|--------------|-----------|------------------|
| `cat` | Print a file (os-release, sources.list) | — | `cat /etc/os-release` |
| `lsb_release` | Print standardised distro identity | `-a` all, `-d` description | `lsb_release -a` |
| `apt update` | Refresh and verify package indexes | — | `apt update` |
| `apt show` | Show a package's metadata & dependencies | — | `apt show kali-linux-default` |
| `apt-cache search` | Search package names/descriptions | — | `apt-cache search '^kali-linux-'` |
| `apt-cache depends` | List a package's dependencies | `-i` important only | `apt-cache depends kali-tools-web` |
| `apt list` | List packages (installed/available) | `--installed` | `apt list --installed 'kali-*'` |
| `dpkg -l` | List installed packages | pattern arg | `dpkg -l 'kali-linux-*'` |
| `dpkg -s` | Show one installed package's status | — | `dpkg -s kali-linux-core` |
| `apt-get install` | Install a package or metapackage | `-y` assume yes | `apt-get install kali-tools-top10` |

## Common pitfalls

- **Treating Kali as a daily-driver OS.** It is a specialist toolkit. For everyday desktop use or a
  production server, pick a mainstream/stable distro instead.
- **Editing the sources list.** Adding Ubuntu/other repos or PPAs to Kali produces a broken,
  unfixable system ("FrankenDebian"). Use **only** Kali's official repositories.
- **Confusing a package with a metapackage.** `nmap` is a package (it installs the program);
  `kali-tools-top10` is a metapackage (it installs a *set* of packages and almost nothing itself).
- **Expecting every tool preinstalled in the base image.** The `kali-rolling` Docker base is
  deliberately minimal — usually just `kali-linux-core`. The full tool sets are the metapackages you
  install yourself.
- **Running `apt-cache`/`apt show` before `apt update`.** Queries only see the local index; without
  a refresh you may miss packages or see stale data.
- **Breaking package signing.** If `apt update` complains about signatures, the fix is the correct
  `kali-archive-keyring`, never disabling verification.
- **Confusing the kernel version with the Kali version.** `uname -r` is the kernel (Module 01);
  `/etc/os-release` / `lsb_release` is the Kali release. Different things.

## Detection and mitigation

This is a conceptual, non-offensive module, but it has a clear defensive angle: **software inventory
and supply-chain integrity**. The commands here — reading `/etc/os-release`, enumerating repository
sources, listing installed packages with `dpkg -l` — are exactly how a defender audits a fleet: *what
distribution is this host, where does it get its software, and what is installed on it?* Unexpected
repositories in `/etc/apt/sources.list.d/`, a missing or altered archive keyring, or a disabled
signature check are all red flags on any managed system. The same **package signing** that stops a
tampered mirror from feeding you a backdoored `.deb` is the model behind secure software supply
chains generally. Keeping Kali to its official, signed repositories is both a stability measure and a
security one. Module 07 ("Securing and Monitoring Kali Linux") returns to hardening and monitoring in
practice.

## Key takeaways

- **Kali is a Debian-based, security-focused distribution maintained by OffSec.** Its value is
  curation and integration of security tools, not a special kernel.
- From **Debian** it inherits `.deb` packages, `apt`/`dpkg`, the filesystem layout and a mature base;
  on top it adds tools, metapackages, branding/defaults and a rolling stream.
- Kali uses a **rolling release**: a continuous update stream (suite `kali-rolling`), with periodic
  tested snapshots — right for a toolkit that must stay current.
- Software comes from **signed repositories** listed in `/etc/apt/sources.list`; use **only** Kali's
  official repos, with the `kali-archive-keyring` providing the trust.
- **Metapackages** (`kali-linux-*` for scope, `kali-tools-*` by task) install curated tool sets in
  bulk; they depend on many packages but contain almost nothing themselves.
- **Branding/defaults** (`kali-defaults`, themes, Zsh, a normal `kali` user with `sudo`) are what
  distinguish Kali from stock Debian — all delivered as packages.
- Kali is a **specialist tool**: use it for security work; use another distro for daily desktop use,
  production servers or general Linux learning. Authorisation, not ownership of Kali, is what makes
  testing legal.

## Further reading

- Kali Linux documentation, "What is Kali Linux?" — https://www.kali.org/docs/introduction/what-is-kali-linux/
- Kali Linux documentation, "Should I Use Kali Linux?" — https://www.kali.org/docs/introduction/should-i-use-kali-linux/
- Kali Linux documentation, "Kali Linux Metapackages" — https://www.kali.org/docs/general-use/metapackages/
- Kali Linux documentation, "Kali's Default Network Repositories" — https://www.kali.org/docs/general-use/kali-linux-sources-list-repositories/
- Kali Linux documentation, "Updating Kali Linux" — https://www.kali.org/docs/general-use/updating-kali/
- Debian, "About Debian" and the Debian Policy Manual — https://www.debian.org/intro/about / https://www.debian.org/doc/debian-policy/
- Debian wiki, "DebianReleases" (release models) — https://wiki.debian.org/DebianReleases
- Official Kali Docker image — https://hub.docker.com/r/kalilinux/kali-rolling
