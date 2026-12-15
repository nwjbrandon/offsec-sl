# Answers: About Kali Linux

Course: PEN-103 (Kali Linux Revealed) · Module 02 · Level 100 (KLCP)

Worked solutions to the lab in `../lab/`. Commands assume you are inside the container
(`docker exec -it pen103-m02-kali bash`) as `root`. In a Kali VM as the normal `kali` user, prefix
the `apt`/`apt-get` commands with `sudo`. Because Kali is rolling, exact version strings and package
counts **will differ** from the samples below — your values are correct if they come from the right
command on your own running system.

---

## Exercise 1 — Start Kali and confirm its version

From the host:

```bash
docker compose up -d
docker compose ps
# NAME               IMAGE                            COMMAND            STATUS
# pen103-m02-kali    kalilinux/kali-rolling:latest    "sleep infinity"   Up ...
docker exec -it pen103-m02-kali bash
```

Inside the container, two independent sources confirm identity and version:

```bash
cat /etc/os-release
# PRETTY_NAME="Kali GNU/Linux Rolling"
# NAME="Kali GNU/Linux"
# ID=kali
# ID_LIKE=debian
# VERSION="2026.x"           # the snapshot this image was cut from (yours will vary)
# VERSION_CODENAME=kali-rolling
```

`lsb_release` gives the standardised view (install it first if absent — it is tiny):

```bash
command -v lsb_release || apt-get update && apt-get install -y lsb-release
lsb_release -a
# Distributor ID: Kali
# Description:    Kali GNU/Linux Rolling
# Release:        2026.x
# Codename:       kali-rolling
```

**Deliverable:** the `ps` line, `PRETTY_NAME`/`ID` from `/etc/os-release`, and the release/codename
from either source.

**Reasoning.** `uname` (Module 01) would only tell you the *kernel*; the *distribution* identity and
the *Kali* version live in `/etc/os-release` and `lsb_release`, which is the whole point of the
distinction drawn in the content.

---

## Exercise 2 — List the repository sources

```bash
cat /etc/apt/sources.list
# deb http://http.kali.org/kali kali-rolling main contrib non-free non-free-firmware
```

Broken down:

| Part | Value (sample) | Meaning |
|------|----------------|---------|
| Mirror URL | `http://http.kali.org/kali` | the server hosting the packages (`http.kali.org` is Kali's redirector to a nearby mirror) |
| Suite | `kali-rolling` | the rolling branch — the continuous update stream |
| Components | `main contrib non-free non-free-firmware` | archive sections by licence/content |

Check for any extra repositories:

```bash
ls -la /etc/apt/sources.list.d/
# (empty, or only *.list/*.sources files that are part of Kali — there should be NO
#  Ubuntu / PPA / third-party repos here)
```

**Deliverable:** the full `deb` line split into mirror/suite/components, the file it came from
(`/etc/apt/sources.list`), and confirmation that `sources.list.d/` holds no non-Kali repos.

**Reasoning & dead ends.** Newer installs may use the "deb822" style in
`/etc/apt/sources.list.d/kali.sources` instead of the one-line format — if `/etc/apt/sources.list`
is empty or missing, look there (`cat /etc/apt/sources.list.d/*.sources`); the mirror/suite/
components are the same, just in `Key: value` form. Do **not** "fix" Kali by adding Ubuntu/Debian
repos here; that is the FrankenDebian trap from the content.

---

## Exercise 3 — Verify repository trust (signing key)

```bash
dpkg -l kali-archive-keyring
# ii  kali-archive-keyring  2024.x  all  Kali Linux archive keyring
#  ^^ "ii" = installed

ls -l /usr/share/keyrings/kali-archive-keyring.gpg
# -rw-r--r-- 1 root root ... /usr/share/keyrings/kali-archive-keyring.gpg
```

(Older layouts may instead place keys under `/etc/apt/trusted.gpg.d/`; either location satisfies the
success condition as long as the Kali key is present.)

**Deliverable:** the keyring package name + installed status/version, and the keyring file path.

**Reasoning.** `apt update` verifies each repo's index against this key. If the package were missing
or the key wrong, `apt update` would fail with a `NO_PUBKEY` / signature error — which is a security
control working as intended, not something to bypass.

---

## Exercise 4 — Refresh the index and enumerate Kali's metapackages

```bash
apt update
# Hit/Get lines, then: Reading package lists... Done
```

Scope metapackages:

```bash
apt-cache search '^kali-linux-'
# kali-linux-core        - Kali Linux core system
# kali-linux-headless    - Kali Linux headless packages
# kali-linux-default     - Kali Linux default packages
# kali-linux-large       - Kali Linux large package set
# kali-linux-everything  - Everything in Kali Linux
# kali-linux-nethunter   - ... (mobile platform; may also appear)
```

Count the category metapackages:

```bash
apt-cache search '^kali-tools-' | wc -l
# 40+     (the exact number grows over time; dozens is correct)
apt-cache search '^kali-tools-' | sort | head   # eyeball a few: web, wireless, passwords, forensics...
```

**Deliverable:** the `kali-linux-*` list with descriptions, and a count of `kali-tools-*`
metapackages, each with the command used.

**Reasoning & dead ends.** `apt-cache search` only sees what is in the local index, so this must come
*after* `apt update`. The anchored patterns (`^kali-linux-`, `^kali-tools-`) stop the search from
also matching unrelated packages that merely mention "kali" in their description.

---

## Exercise 5 — Prove a metapackage is (almost) empty

```bash
apt show kali-linux-default 2>/dev/null | grep -E 'Package|Installed-Size|^Depends'
# Package: kali-linux-default
# Installed-Size: 31.7 kB        # essentially nothing — just package metadata
# Depends: kali-linux-headless, <many tools...>
```

Count the direct dependencies:

```bash
apt-cache depends kali-linux-default | grep -c 'Depends:'
# 300+       (a large number; exact value varies)
```

**Deliverable:** the tiny `Installed-Size`, the large dependency count, the commands, and a sentence
such as: *"`kali-linux-default` installs almost nothing itself (tiny installed size) but depends on
hundreds of packages, so installing it pulls in the whole standard tool set — that combination is
exactly what a metapackage is."*

**Reasoning & dead ends.** `apt-cache depends` also lists `Recommends`/`Suggests`/`PreDepends` lines;
grepping for `Depends:` isolates the hard dependencies. Using `apt show` on a *leaf* tool like `nmap`
instead would show a large installed size and few/no kali metapackage dependencies — the opposite
shape, which is the contrast the exercise is teaching.

---

## Exercise 6 — Report which metapackages are installed

```bash
dpkg -l | grep -E '^ii\s+kali-(linux|tools)-'
# ii  kali-linux-core   2026.x  all  Kali Linux core system
#  (a minimal base image typically shows ONLY kali-linux-core)
```

Confirm one metapackage's status explicitly, and check a tool:

```bash
dpkg -s kali-linux-core | grep -E 'Package|Version|Status'
# Status: install ok installed

# Is nmap installed in this minimal image?
dpkg -s nmap >/dev/null 2>&1 && nmap --version || echo "nmap not installed yet"
# nmap not installed yet        # expected on the bare base image
```

If you want to see a tool report its version, install one on demand (optional, not required by the
success condition):

```bash
apt-get install -y nmap && nmap --version
# Nmap version 7.xx ( https://nmap.org )
```

**Deliverable:** the installed kali metapackage list (status `ii`), one tool's installed/not state
(+ version if installed), and a one-line judgement: *the base `kali-rolling` image is minimal — only
`kali-linux-core` is installed, so most tools must be added via metapackages.*

**Reasoning.** `dpkg -l` reports the *installed* set; `apt-cache search` (Exercise 4) reports the
*available* set. The gap between them is the whole lesson: "being Kali" starts small and you opt into
tool sets. `dpkg -s <pkg>` exiting non-zero is the clean way to test "is this installed?" in a script.

---

## Exercise 7 — Build a Kali distro profile (capstone)

One assembled block. Sample values; yours will differ:

```text
Kali distro profile  (host: pen103-m02-kali)
1. Distribution/version : Kali GNU/Linux Rolling 2026.x        [lsb_release -a  /  cat /etc/os-release]
2. Debian lineage       : ID_LIKE=debian                       [grep ID_LIKE /etc/os-release]
3. Repository           : http://http.kali.org/kali  suite=kali-rolling  components=main contrib non-free non-free-firmware
                                                               [cat /etc/apt/sources.list]
4. Repository trust      : kali-archive-keyring installed (ii)  [dpkg -l kali-archive-keyring]
5. Installed metapackages: kali-linux-core                      [dpkg -l | grep -E '^ii\s+kali-(linux|tools)-']
6. Category metapackage  : kali-tools-web -> ~N packages        [apt-cache depends kali-tools-web | grep -c 'Depends:']
7. Verdict               : minimal Kali - only kali-linux-core installed; full tool sets would be
                           added via kali-linux-default/large or kali-tools-* metapackages.
```

**Deliverable:** all seven lines present, correct for your container, each naming its command.

**Reasoning.** This is the distro-identification/software-inventory skill from the content's
Detection & Mitigation section, applied end to end: *what is this host, where does it get software,
is that source trusted, and what is installed?* — the first questions a defender (or an operator on a
fresh box) asks.

---

## Teardown

```bash
./teardown.sh            # docker compose down
./teardown.sh --purge    # also remove the Kali image
```

---

## Self-check quiz

Answers follow the questions.

1. In one sentence, what is the *purpose* of Kali Linux, and what mainly distinguishes it from plain
   Debian?
2. Name three things Kali inherits from Debian.
3. What is the difference between a **point release** and a **rolling release**, and which does Kali
   use?
4. Which file is the primary **sources list**, and what are the four parts of a typical Kali `deb`
   line?
5. What does the `ID_LIKE=debian` line in `/etc/os-release` tell you?
6. Define **metapackage** and explain how it differs from an ordinary package.
7. Order these from smallest to largest tool set: `kali-linux-large`, `kali-linux-core`,
   `kali-linux-default`, `kali-linux-everything`, `kali-linux-headless`.
8. Why does `apt-cache search` need you to run `apt update` first?
9. Give two situations where you should *not* use Kali, and say what you would use instead.
10. Why is adding an Ubuntu repository to Kali's sources list a bad idea?

### Quiz answers

1. Kali is a Debian-based distribution curated for **security work** (pentesting, research,
   forensics); what distinguishes it is the integrated, maintained set of security **tools**,
   **metapackages**, **branding/defaults** and a **rolling** update stream — not a different kernel.
2. Any three of: the `.deb` **package format**; the `apt`/`dpkg` **package tools**; the **filesystem
   hierarchy** (`/etc`, `/usr/bin`, …); the mature **software archive**/packaging discipline.
3. A **point release** ships numbered versions with mostly-frozen software between them (e.g. Debian
   stable); a **rolling release** delivers a continuous stream of updates with no big version jumps.
   Kali is **rolling** (suite `kali-rolling`), with periodic tested snapshots.
4. `/etc/apt/sources.list` (newer installs may use `/etc/apt/sources.list.d/kali.sources`). The four
   parts: the **type** (`deb`), the **mirror URL**, the **suite** (`kali-rolling`), and the
   **components** (`main contrib non-free non-free-firmware`).
5. That Kali is **Debian-based** — it declares Debian as the family it is compatible with. (`ID=kali`
   is the specific distro; `ID_LIKE=debian` is the lineage.)
6. A **metapackage** contains almost no files itself; its job is to **depend on** a curated set of
   other packages so installing it pulls in the whole set. An ordinary package installs one actual
   program and its files.
7. `kali-linux-core` → `kali-linux-headless` → `kali-linux-default` → `kali-linux-large` →
   `kali-linux-everything`.
8. `apt-cache` queries the **local package index** only. `apt update` downloads and verifies the
   current indexes from the repos; without it the search sees stale or missing packages.
9. Any two, e.g.: a **daily-driver desktop** (use Ubuntu/Fedora/Debian stable); a **production
   server** (use a stable point-release distro); **learning general Linux admin** (use a mainstream
   distro). Also valid: **any use without authorisation to run security tools** — the problem there
   is legal, and no distro choice fixes it.
10. Kali is not Ubuntu; its packages are built against Kali's exact library versions. Mixing another
    distro's archive produces conflicting libraries and an unbootable, unfixable system
    ("FrankenDebian"). Use **only** Kali's official, signed repositories.
