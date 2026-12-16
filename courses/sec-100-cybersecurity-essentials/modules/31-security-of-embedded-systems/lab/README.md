# Lab: Security of Embedded Systems

Course: SEC-100 (Cybersecurity Essentials) · Module 31 · Level 100

## Goal

Perform a **firmware analysis** the way an embedded-security reviewer does on a device they own: take
a vendor firmware image, identify what it is, **extract the filesystem inside it**, inspect that
filesystem, and recover the security-relevant things vendors so often leave behind — **hardcoded
credentials**, a **bundled private key and API key**, and an **insecure default service**. You will
also recover a planted **marker** that proves your extraction worked.

Everything runs **locally and offline** on a **benign, synthetic firmware image you build yourself**
(`build_firmware.py`). There is no real vendor firmware, no device, and no network target — the image
is for a made-up router (the *EdgeMini EM-100*) and every "secret" in it is a labelled placeholder.
This matters: in the real world you may analyze only firmware you are **authorized** to analyze (your
own device, or one whose licence/terms allow it). Downloading and tearing apart a vendor's firmware can
carry legal weight; this lab sidesteps all of that by giving you a safe artifact to practise on.

## Requirements

- **Python 3** (3.8+) to build the firmware image. Standard library only.
- **One** of:
  - **Docker** with the Compose plugin (recommended) — gives you a pinned container with `binwalk`,
    `file`, and `strings` already installed and no network; **or**
  - a Linux box (e.g. Kali) that already has `binwalk`, `file`, `strings`, `gzip` and `tar`.
- About 500 MB of disk for the container image (first build only). No internet after the build.

You do **not** need the `answers/` directory to solve this — `content.md`, this README, and the tools
are enough.

## Files in this lab

| File                       | What it is                                                               |
|----------------------------|--------------------------------------------------------------------------|
| `build_firmware.py`        | Builds `firmware.bin`, the benign synthetic image. **Do not read it to cheat.** |
| `firmware.bin`             | The firmware image you analyze (created by the build step)               |
| `Dockerfile`               | Pinned Debian image with `binwalk` / `file` / `strings` / `gzip` / `tar` |
| `docker-compose.yml`       | Brings the analysis container up with this dir mounted, no network       |
| `submission.template.json` | Copy to `submission.json`, fill in what you recover, run the grader      |
| `check.py`                 | Offline grader — checks your recovered marker, creds, key and service    |

## Setup

From this directory, build the image and start the workstation:

```bash
python3 build_firmware.py          # creates ./firmware.bin
docker compose build               # first time only, needs internet
docker compose up -d
docker compose exec workstation bash
```

You are now at a shell in `/lab` with your tools. Confirm them:

```bash
binwalk --help >/dev/null && echo binwalk ok
file --version | head -1
ls -l firmware.bin
```

If you are on Kali or another box that already has the tools, you can skip Docker entirely and just run
the commands from this directory.

Prepare your answer sheet (on the host or in the container — the dir is shared):

```bash
cp submission.template.json submission.json
```

## Diagram

```
         host (you own it)                      pinned container  (network_mode: none)
   ┌──────────────────────────┐            ┌───────────────────────────────────────┐
   │ build_firmware.py  ──────▶│  firmware  │  /lab  (this dir, mounted)             │
   │                           │   .bin     │    binwalk / file / strings            │
   │ submission.json  ◀────────│            │    extract ─▶ ./extracted/rootfs/...   │
   │ check.py  (grader)        │            │                                        │
   └──────────────────────────┘            └───────────────────────────────────────┘
        no target but the local file;   container has NO network and NO open ports
```

## Exercises

Work in order; each builds on the last. Record what you recover in `submission.json`. Exercises 3–5 are
graded by `python3 check.py`. **No solutions here** — worked solutions are in `../answers/README.md`.

### Exercise 1 — Identify the artifact

You have been handed `firmware.bin` with no documentation. Before you can unpack anything you must know
what it *is*.

- Run `file` against it and note what it reports (and why that is unhelpful on its own).
- Look at the first bytes (`xxd firmware.bin | head`) and pull the human-readable text out of the start
  of the file (`strings`). Vendors stamp a header into firmware.

**Success condition:** you can state the **4-byte magic** at the start of the image and read off the
**product name and firmware version** from the header. (Write them in a scratch note; they are not
graded, but Exercise 2 needs you to recognise the header is *not* the filesystem.)

### Exercise 2 — Find and extract the embedded filesystem

Firmware images are usually a header followed by one or more **compressed blobs** — often a packed root
filesystem. Your job is to locate that blob and unpack it.

- Use `binwalk firmware.bin` to **map** the image: it scans for known signatures and prints what it
  finds and at what **offset**.
- Extract the filesystem. The straightforward route is `binwalk --extract firmware.bin` (a.k.a.
  `binwalk -e`), which carves out and decompresses what it recognises into a new folder. If your binwalk
  cannot auto-extract, carve the blob manually from the offset binwalk reported (`dd`), then decompress
  and untar it.
- However you do it, put the resulting tree under `./extracted/` so the grader's sanity check can see it.

**Success condition:** you have an on-disk directory tree containing a `rootfs/` with an `etc/` in it —
specifically you can `cat` the file `etc/config/device.conf`.

### Exercise 3 — Walk the filesystem and recover the marker

Now explore the extracted root filesystem the way you would any unfamiliar Linux box, except this one
fits in a folder.

- List the tree (`ls -laR`), and read the obvious orientation files first (`README.vendor`, `etc/banner`).
- Find and read the planted marker file (its name starts with a dot, like real hidden files).

**Success condition:** you recover the full `EMBEDDED_LAB_MARKER{...}` string and put it in
`submission.json` under `marker`.

### Exercise 4 — Hunt for hardcoded secrets

This is the heart of firmware review: secrets baked into the image. Rather than open every file by hand,
search the whole tree.

- `grep` the extracted tree **recursively**, case-insensitively, for words like `pass`, `key`, `secret`,
  `telnet`, `api`. Let the hits point you at the interesting files.
- Read the device **configuration** and the **CGI** script the companion app talks to. Note the bundled
  **private key** under `etc/ssl/private/` as well (what would shipping a real one let an attacker do?).

**Success condition:** you recover **two** values and record them in `submission.json`:
`admin_password` (the web-admin password) and `api_key` (the cloud/companion-app key).

### Exercise 5 — Name the insecure default service

Weak settings are as dangerous as leaked secrets. Something in this firmware exposes an unauthenticated,
cleartext remote shell on every boot.

- Read `etc/inittab` and `etc/config/device.conf`. Which remote-management service is **enabled by
  default**, on which **port**, and why is that service a bad choice on an internet-exposed device?

**Success condition:** record the service name in `submission.json` under `insecure_service`, and be able
to say in one sentence *why* it is dangerous (cleartext, no modern auth, maps to a spawned `/bin/sh`).

### Exercise 6 — Grade it, then map findings to the OWASP IoT Top 10 (capstone)

Pull it together into a mini-review.

- Run the grader and get all four checks green:

  ```bash
  python3 check.py
  ```

- Then, on paper (or in a scratch file), write a 4-line "finding → risk → fix" table that maps each thing
  you recovered to the relevant **OWASP IoT Top 10** theme (e.g. *weak/guessable/hardcoded passwords*,
  *insecure network services*, *lack of secure update mechanism*) and names one concrete mitigation from
  the module's Detection and mitigation section (e.g. *no hardcoded secrets*, *disable debug/telnet in
  production*, *signed firmware updates*).

**Success condition:** `python3 check.py` prints `4/4 graded checks passed`, and you can state, for each
finding, its OWASP IoT category and one fix.

## Teardown

```bash
# leave the container shell first (Ctrl-D), then from this directory on the host:
docker compose down                     # stop and remove the container
docker rmi sec100-m31-fwlab:1.0         # optional: remove the built image
rm -rf firmware.bin extracted _binwalk* submission.json
```

That returns the lab directory to just its checked-in source files.
