# Answers: Debian Package Management

Course: PEN-103 (Kali Linux Revealed) · Module 08 · Level 100 (KLCP)

Full worked solutions for every lab exercise, then a self-check quiz. Kali is a **rolling** release,
so the exact version strings and the "upgradable" counts you see will differ from the samples below —
only the *shape* of the output and the status codes are fixed. All commands run **inside** the
container (`docker exec -it pen103-m08-kali bash`) as root unless they start with `docker`.

---

## Exercise 1 — Read the sources and refresh the index

```bash
root@kali-pkg:~# cat /etc/apt/sources.list
# ...
deb http://http.kali.org/kali kali-rolling main contrib non-free non-free-firmware

root@kali-pkg:~# apt update
Hit:1 http://http.kali.org/kali kali-rolling InRelease
Get:2 http://http.kali.org/kali kali-rolling/main amd64 Packages [20.4 MB]
...
Reading package lists... Done
Building dependency tree... Done
All packages are up to date.          # (or: 'N packages can be upgraded. Run ...')
```

Record: the suite is **`kali-rolling`**; the components are **`main contrib non-free
non-free-firmware`**; the upgradable count is whatever the last line reports.

**Why this works:** `apt update` downloads each repository's **index** (the `InRelease`/`Packages`
files) and verifies the signature, refreshing APT's knowledge of what versions exist. It installs,
upgrades or removes **nothing** — the only thing that changed is APT's local index cache under
`/var/lib/apt/lists/`. This is why it is always the first command: every later decision depends on a
fresh index.

> Note the `InRelease` line downloaded without a warning — that is the signature verifying silently
> (revisited in Exercise 7).

---

## Exercise 2 — Inspect a package without installing it

```bash
# Repository metadata (what you COULD install):
root@kali-pkg:~# apt show tree
Package: tree
Version: 2.1.1-2            # <- candidate version (yours may differ)
Priority: optional
Section: utils
Depends: libc6 (>= 2.34)
Description: displays an indented directory tree, in color
...

# Shorter way to see just the candidate:
root@kali-pkg:~# apt-cache policy tree
tree:
  Installed: (none)         # <- proves it is NOT installed
  Candidate: 2.1.1-2
  Version table:
     2.1.1-2 500
        500 http://http.kali.org/kali kali-rolling/main amd64 Packages

# Confirm from the LOCAL database directly:
root@kali-pkg:~# dpkg -s tree
dpkg-query: package 'tree' is not installed and no information is available
```

Record the candidate version (e.g. `2.1.1-2`) and the proof it is not installed.

**Why this works:** `apt show` / `apt-cache policy` read the **repository index** fetched in
Exercise 1 — they describe what is *available*. `dpkg -s` reads the **local dpkg database** — it
describes what is *installed*. The two answer different questions; `Installed: (none)` and the
`dpkg-query: ... is not installed` message both confirm `tree` is absent.

---

## Exercise 3 — Install a package and verify its exact version

```bash
root@kali-pkg:~# apt install -y tree
Reading package lists... Done
...
Setting up tree (2.1.1-2) ...

# (a) version from the program itself:
root@kali-pkg:~# tree --version
tree v2.1.1 © 1996 - 2024 by Steve Baker ...

# (b) version from the dpkg database:
root@kali-pkg:~# dpkg -s tree | grep '^Version:'
Version: 2.1.1-2

# Full path of the installed binary, from dpkg (authoritative), not `which`:
root@kali-pkg:~# dpkg -L tree | grep bin/
/usr/bin/tree
```

Both version reports agree (the program's `2.1.1` is the upstream part of the Debian version
`2.1.1-2`). The binary is at `/usr/bin/tree`.

**Why this works:** `apt install` resolved `tree`'s dependencies (just `libc6`, already present),
downloaded the `.deb`, and called `dpkg` to unpack and **configure** it (the `Setting up tree ...`
line), which is what moves a package to the healthy `ii` state. `dpkg -L` lists the files the package
actually placed on disk, so it is the authoritative way to find a package's binary.

> Asking for a specific version is `apt install tree=2.1.1-2`; it only succeeds if that exact version
> is in the index.

---

## Exercise 4 — Inspect and install a raw `.deb`

```bash
root@kali-pkg:~# mkdir -p /tmp/debs && cd /tmp/debs
root@kali-pkg:/tmp/debs# apt download cowsay
Get:1 http://http.kali.org/kali kali-rolling/main amd64 cowsay all 3.03+dfsg2-8 [19.2 kB]
...
root@kali-pkg:/tmp/debs# ls
cowsay_3.03+dfsg2-8_all.deb

# (2) Read the control metadata WITHOUT installing (capital -I):
root@kali-pkg:/tmp/debs# dpkg -I cowsay_*.deb
 new Debian package, version 2.0.
 ...
 Package: cowsay
 Version: 3.03+dfsg2-8
 Depends: perl
 Maintainer: ...
 Description: configurable talking cow
# List the files it WOULD install:
root@kali-pkg:/tmp/debs# dpkg -c cowsay_*.deb | head
drwxr-xr-x ... ./usr/games/cowsay
...

# (3) Install from the local .deb, then repair any gaps:
root@kali-pkg:/tmp/debs# dpkg -i cowsay_*.deb
Selecting previously unselected package cowsay.
Setting up cowsay (3.03+dfsg2-8) ...
root@kali-pkg:/tmp/debs# apt --fix-broken install      # nothing to fix here; harmless
root@kali-pkg:/tmp/debs# dpkg -s cowsay | grep '^Status:'
Status: install ok installed
```

**Why this works:** `dpkg -I` (capital i) reads the package's **control archive** (metadata) and
`dpkg -c` reads its **data archive** (file list) — both are read-only, which is exactly how you vet a
`.deb` from an untrusted source before trusting it. `dpkg -i` performs the real install; because
`cowsay`'s only dependency (`perl`) was already present, no dependency repair was needed. The
`apt --fix-broken install` step is the habit you keep anyway: after any manual `dpkg -i` it pulls in
anything that was missing. (Had `perl` been absent, `dpkg -i` would have left `cowsay` broken and
`apt --fix-broken install` would have fetched and installed `perl`.)

---

## Exercise 5 — Hold and pin a package, and verify

```bash
# (a) Hold 'tree' with apt-mark:
root@kali-pkg:~# apt-mark hold tree
tree set on hold.
root@kali-pkg:~# apt-mark showhold
tree

# (b) Pin 'cowsay' with a preferences file:
root@kali-pkg:~# cat >/etc/apt/preferences.d/99-pin-cowsay <<'EOF'
Package: cowsay
Pin: version 3.03+dfsg2-8
Pin-Priority: 1001
EOF
root@kali-pkg:~# apt-cache policy cowsay
cowsay:
  Installed: 3.03+dfsg2-8
  Candidate: 3.03+dfsg2-8
  Version table:
 *** 3.03+dfsg2-8 1001                 # <- your pin priority
        100 /var/lib/dpkg/status
     3.03+dfsg2-8 500
        500 http://http.kali.org/kali kali-rolling/main amd64 Packages
```

Record `tree` in `apt-mark showhold`, and the `1001` priority line for `cowsay`.

**Why this works:** `apt-mark hold` sets a flag in the dpkg database meaning "never change this
package"; `apt upgrade` will now report `tree` as *kept back*. A **pin** is a rule in
`/etc/apt/preferences.d/` that assigns a numeric **priority** to a version; `apt-cache policy` shows
the effective policy, and the `1001` makes APT treat that version as mandatory (a priority over 1000
even permits a downgrade to reach it). A hold is the quick everyday freeze; a pin is finer-grained,
version/suite-level policy.

> Match the `Pin: version` to a version that actually exists in your index (copy the one
> `apt-cache policy cowsay` showed), or the pin matches nothing.

---

## Exercise 6 — Repair a deliberately broken package

```bash
# (1) Break it:
root@kali-pkg:~# /opt/break-package.sh
[*] Downloading 'sl' ...
[*] Unpacking 'sl' WITHOUT configuring it ...
[+] Broken state created. Look at the status code (expect 'iU'):
iU  sl  5.02-2  amd64  Correct your 'sl' (and all of us)

# (2) Find/identify the broken state:
root@kali-pkg:~# dpkg -l sl | tail -n 1
iU  sl  5.02-2  amd64  ...
#  └┴── desired=install, current=Unpacked (NOT configured)  => broken
root@kali-pkg:~# dpkg -l | awk 'NR>5 && $1 !~ /^ii/ {print}'
iU  sl  5.02-2  ...

# (3) Repair - either command works here:
root@kali-pkg:~# dpkg --configure -a
Setting up sl (5.02-2) ...
# (equivalently: apt --fix-broken install)

root@kali-pkg:~# dpkg -l sl | tail -n 1
ii  sl  5.02-2  amd64  ...
```

Record: broken code **`iU`**; repair command `dpkg --configure -a` (or `apt --fix-broken install`);
final status **`ii`**.

**Why this works:** the helper ran `dpkg --unpack`, which places a package's files but **does not run
its `postinst`**, so the package is left *unpacked* (`iU`), not *configured*. The missing step is
exactly configuration. `dpkg --configure -a` runs the pending `postinst` for every package stuck in
that state, moving `sl` to `ii`. `apt --fix-broken install` reaches the same healthy end state and is
the tool you need when the break is instead a *missing dependency* (it downloads and installs what is
absent); `dpkg --configure -a` cannot fetch anything. In practice: try `dpkg --configure -a` first,
then `apt --fix-broken install`.

---

## Exercise 7 — Confirm the chain of trust, and the error when it is missing

```bash
# (1) The key package is installed, and apt update is clean:
root@kali-pkg:~# dpkg -s kali-archive-keyring | grep -E '^(Status|Version):'
Status: install ok installed
Version: 2024.1
root@kali-pkg:~# apt update
Hit:1 http://http.kali.org/kali kali-rolling InRelease      # verified silently
...
All packages are up to date.

# (2) Add an UNSIGNED throwaway repo (an old Debian suite with no matching key):
root@kali-pkg:~# echo 'deb http://deb.debian.org/debian bookworm main' \
    > /etc/apt/sources.list.d/zz-untrusted.list
root@kali-pkg:~# apt update
...
Get:5 http://deb.debian.org/debian bookworm InRelease
Err:5 http://deb.debian.org/debian bookworm InRelease
  The following signatures couldn't be verified because the public key is not
  available: NO_PUBKEY 0E98404D386FA1D9 ...
...
W: ... NO_PUBKEY 0E98404D386FA1D9 ...
E: The repository 'http://deb.debian.org/debian bookworm InRelease' is not signed.
N: Updating from such a repository can't be done securely, and is therefore disabled by default.

# (3) Remove the line and confirm clean again:
root@kali-pkg:~# rm /etc/apt/sources.list.d/zz-untrusted.list
root@kali-pkg:~# apt update
...
All packages are up to date.                      # clean, no warnings
```

Record: the `kali-archive-keyring` `Status`/`Version`; the verbatim `NO_PUBKEY` / "is not signed"
error; and the final clean `apt update`.

**Why this works:** APT verifies every repository's **Release** file against a trusted **public key**
before trusting its package index. `kali-archive-keyring` is the package that installs Kali's key, so
the official repo verifies silently. The Debian `bookworm` suite is signed with a *different* key you
do not hold, so APT cannot verify it and **refuses** it (`NO_PUBKEY`, "is not signed", "can't be done
securely... disabled by default"). That refusal is the security model working as designed — the fix
for a real repo is to install its key from a trusted source, never to disable verification. Removing
the bogus line restores a clean state.

> We used an *existing, genuinely-signed* Debian suite as the "untrusted" repo precisely so nothing
> downloads from it — APT stops at the signature check. Never actually install from mixed repos on
> Kali.

---

## Exercise 8 — Clean up and inventory

```bash
# (1) Release the hold and remove the pin:
root@kali-pkg:~# apt-mark unhold tree
Canceled hold on tree.
root@kali-pkg:~# rm -f /etc/apt/preferences.d/99-pin-cowsay

# (2) Purge the packages we added and drop unused auto-deps:
root@kali-pkg:~# apt purge -y cowsay sl
...
Purging configuration files for cowsay ...
root@kali-pkg:~# apt autoremove --purge -y
...

# (3) Inventory / proof of a tidy system:
root@kali-pkg:~# apt-mark showhold
                                 # (empty)
root@kali-pkg:~# ls /etc/apt/preferences.d/99-pin-cowsay
ls: cannot access '...': No such file or directory
root@kali-pkg:~# dpkg -s cowsay 2>&1 | grep -E 'Status|not installed'
dpkg-query: package 'cowsay' is not installed and no information is available
root@kali-pkg:~# dpkg -s sl 2>&1 | grep -E 'Status|not installed'
dpkg-query: package 'sl' is not installed and no information is available
# No package left in a broken state (anything not 'ii'):
root@kali-pkg:~# dpkg -l | awk 'NR>5 && $1 !~ /^ii/ {print}'
                                 # (no output == nothing broken)
```

The results block should show: `apt-mark showhold` empty, the pin file gone, `cowsay` and `sl`
not installed (or `rc` if you used `remove` instead of `purge`), and the broken-state filter
producing no output.

**Why this works:** `apt-mark unhold` clears the freeze; deleting the preferences file removes the
pin policy. `apt purge` removes each package **and** its config (versus `remove`, which would leave
`rc` config behind); `autoremove --purge` then drops dependencies that were pulled in automatically
and are no longer needed by anything — the counterpart to APT recording your explicit installs as
"manual." The final `awk` filter is the quick health check: with every package at `ii`, the system
is consistent.

---

## Self-check quiz

Try to answer before reading the solutions.

1. In one sentence each, what is the division of labour between `apt` and `dpkg`?
2. You run `dpkg -i sometool.deb` and it complains about missing dependencies and leaves the package
   broken. Why did that happen, and what single command repairs it?
3. What does `apt update` actually change on your system, and why must you run it before
   `apt install`?
4. On a rolling release like Kali, why is `apt full-upgrade` usually preferred over `apt upgrade`?
5. Decode the dpkg status codes `ii`, `rc` and `iU`. Which one is broken, and what is missing?
6. Which command answers "which package owns `/usr/bin/nmap`?" and which answers "what files did the
   `nmap` package install?"
7. What is the difference between `apt remove` and `apt purge`, and what status does a package end up
   in after `remove`?
8. You want to stop `tree` from ever being upgraded. Give two different mechanisms and name the file
   or flag each uses.
9. `apt update` prints `NO_PUBKEY ...` / "repository is not signed" for a repo you added. What does
   this mean, and what is the *correct* fix (and the wrong one)?
10. In one sentence, what is the correct sources-list policy on Kali, and what is the classic mistake
    that breaks installs?

### Answers

1. **`apt`** is the high-level manager: it talks to repositories, resolves dependencies, downloads
   packages, and then calls `dpkg`. **`dpkg`** is the low-level engine: it installs/removes a single
   local `.deb` and records state, but fetches nothing and resolves no dependencies.
2. `dpkg` does **not** resolve or fetch dependencies, so if the `.deb`'s dependencies are absent it
   installs the package anyway and leaves it broken. Repair with **`apt --fix-broken install`** (it
   fetches and installs the missing dependencies).
3. It downloads and verifies each repository's **index** (`InRelease`/`Packages`) into
   `/var/lib/apt/lists/`; it installs/changes nothing else. You run it first because `apt install`
   chooses versions from that index — a stale index causes "package not found" or installs an old
   version.
4. `apt upgrade` will never **remove** a package to complete an upgrade, so it holds packages back
   when a dependency transition requires removals. `apt full-upgrade` (the old `dist-upgrade`) is
   allowed to add and remove packages, which is routinely necessary on a constantly-changing rolling
   release.
5. `ii` = installed and configured (healthy). `rc` = removed but config files remain (you did
   `remove`, not `purge`). `iU` = desired-installed but only **Unpacked, not configured** — this is
   **broken**; the missing step is configuration (the `postinst`), fixed with `dpkg --configure -a`.
6. "Which package owns the file" → **`dpkg -S /usr/bin/nmap`**. "What files did the package install"
   → **`dpkg -L nmap`**.
7. `remove` deletes the program's files but **keeps** its system config (package ends in status
   **`rc`**); `purge` deletes the config too. Use `purge` when you want it truly gone.
8. (a) **`apt-mark hold tree`** — sets a hold flag in the dpkg database. (b) An APT **pin**: a file
   under **`/etc/apt/preferences.d/`** with a `Pin`/`Pin-Priority` for `tree`. The hold is the simple
   freeze; the pin is policy-based, version/suite-level control.
9. It means APT could not verify that repository's signed Release file against any public key you
   hold, so it refuses the repo — the security model working correctly. The **correct** fix is to
   install the repository's signing key from a trusted source (on Kali, refresh
   `kali-archive-keyring`); the **wrong** fix is to disable signature verification or blindly trust
   an unknown key.
10. Use **only** the official `deb ... kali-rolling main contrib non-free non-free-firmware` line. The
    classic mistake is adding Ubuntu/other-Debian/third-party repositories, which pulls in packages
    built against incompatible libraries and breaks the system.
