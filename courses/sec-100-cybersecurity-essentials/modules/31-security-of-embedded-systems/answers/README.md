# Answers: Security of Embedded Systems

Course: SEC-100 (Cybersecurity Essentials) · Module 31 · Level 100

Worked solutions for every lab exercise, with the reasoning and the dead ends worth knowing. All commands
assume you are in the `lab/` directory (on the host, or inside the container at `/lab` — the directory is
shared). Build the image and start the workstation first if you have not:

```bash
python3 build_firmware.py
docker compose build && docker compose up -d
docker compose exec workstation bash
```

A filled-in `submission.json` that passes all four graded checks (fill it in yourself before peeking):

```json
{
  "marker": "EMBEDDED_LAB_MARKER{b1nw4lk_extr4ct10n_0k}",
  "admin_password": "Sup3rS3cret!2021",
  "api_key": "emk_live_7f3d9c2e1a4b6d8fFAKE0000",
  "insecure_service": "telnet"
}
```

---

## Exercise 1 — Identify the artifact

```bash
file firmware.bin
# firmware.bin: data        <- expected! custom firmware matches no standard type
```

`file` reporting `data` is **not** a dead end — it is the normal result for firmware. The identity is in
the first bytes and the strings:

```bash
xxd firmware.bin | head -3
# 00000000: 454d 4657 0102 0700 7072 6f64 7563 743d  EMFW....product=
#                ^^^^^^^^^ 4-byte magic "EMFW"

strings firmware.bin | head -8
# EMFW
# product=EdgeMini EM-100 Router
# version=1.2.7
# build_date=2021-09-14
# vendor=Edgemini Networks
# fs=gzip+tar
```

**Answers:** magic = **`EMFW`**; product = **EdgeMini EM-100 Router**; firmware **version 1.2.7**. The
header even hints the filesystem is **gzip+tar**. Note the readable text stops after the header — the rest
is high-entropy compressed data, so you now know the real contents are packed further in, not here.

## Exercise 2 — Find and extract the embedded filesystem

Map the image first:

```bash
binwalk firmware.bin
# DECIMAL   HEX     DESCRIPTION
# 0         0x0     ... (ASCII header / EMFW)
# 256       0x100   gzip compressed data
```

binwalk finds a **gzip stream at offset 256 (0x100)** — right after the 256-byte header. Extract it:

```bash
binwalk -e firmware.bin
```

On a Debian/Kali binwalk this creates `_firmware.bin.extracted/` containing the decompressed stream. Move
the unpacked tree under `./extracted/` so the grader's sanity check finds it, and finish any unpacking the
extractor did not (binwalk decompresses the gzip; the result is a **tar** of the rootfs):

```bash
mkdir -p extracted && cp -r _firmware.bin.extracted/* extracted/ 2>/dev/null
cd extracted
# find the decompressed blob (name varies by binwalk version), then:
tar xf <decompressed-file>     # yields rootfs/
```

**Manual route (works everywhere, no binwalk needed)** — carve from the offset binwalk reported and unpack
by hand. This is the reliable fallback and worth knowing:

```bash
mkdir -p extracted && cd extracted
# carve from offset 256 to just before the footer:
python3 - <<'PY'
d = open('../firmware.bin','rb').read()
start = d.find(b'\x1f\x8b\x08')          # gzip magic
end   = d.rfind(b'__EMFW_END__') - 1     # strip the ASCII footer
open('fs.gz','wb').write(d[start:end])
PY
gunzip fs.gz          # -> fs  (a tar)
tar xf fs             # -> rootfs/
```

(You could also carve with `dd if=../firmware.bin of=fs.gz bs=1 skip=256`, then trim the trailing footer.)

**Success check:**

```bash
cat extracted/rootfs/etc/config/device.conf   # readable -> extraction worked
```

**Dead end worth knowing:** if you only ran `strings firmware.bin` you would see the *header* text but not
the config, because the filesystem is **compressed**. `strings` on compressed data returns noise — you
must decompress first. That is the whole reason the filesystem survives casual inspection.

## Exercise 3 — Walk the filesystem and recover the marker

```bash
cd extracted/rootfs
ls -laR | head -40
cat README.vendor        # orientation: tells you where things are
cat etc/banner           # confirms EdgeMini EM-100 v1.2.7

# the marker is a hidden (dot) file at the rootfs top:
cat .marker
# EMBEDDED_LAB_MARKER{b1nw4lk_extr4ct10n_0k}
```

Record it in `submission.json` as `marker`. (If you forgot `-a`/`-la`, you would miss the dotfile — a
classic Linux oversight, and a reminder that real firmware hides things in plain, unlisted sight.)

## Exercise 4 — Hunt for hardcoded secrets

Do not open files one by one — search the whole tree and follow the hits:

```bash
cd extracted/rootfs        # or run grep against extracted/
grep -riE 'pass|passwd|secret|api[_-]?key|token|private key|telnet' .
```

The hits lead straight to the two secrets (plus pointers to `/etc/shadow` and the bundled key):

```bash
cat etc/config/device.conf
# ...
# admin_user=admin
# admin_password=Sup3rS3cret!2021          <- hardcoded web-admin password
# ...
# cloud_api_key=emk_live_7f3d9c2e1a4b6d8fFAKE0000   <- hardcoded cloud API key

cat www/cgi-bin/status.sh
# API_KEY="emk_live_7f3d9c2e1a4b6d8fFAKE0000"       <- same key, hardcoded again in CGI

cat etc/ssl/private/device.key
# a bundled PRIVATE KEY (a labelled placeholder here). In real firmware this would
# be the device's actual key - and the SAME key across every unit of the product.

cat etc/shadow
# root/admin crypt hashes you could crack OFFLINE (e.g. with john / hashcat)
```

**Answers:** `admin_password` = **`Sup3rS3cret!2021`**, `api_key` =
**`emk_live_7f3d9c2e1a4b6d8fFAKE0000`**. Put both in `submission.json`.

**Why each matters:**
- The admin password works against the device's own web UI — instant authenticated access.
- The API key is reused in two places and authenticates to the vendor cloud; leak it once and you can
  talk to the backend as the device.
- The **bundled private key** is the worst class: one key shipped in every unit means extracting it once
  lets an attacker impersonate or decrypt traffic for the *entire product line*.
- `/etc/shadow` hashes are crackable **offline** at the attacker's leisure — no lockout, no rate limit.

## Exercise 5 — Name the insecure default service

```bash
cat etc/inittab
# ::respawn:/usr/sbin/telnetd -l /bin/sh      <- telnet daemon, respawned every boot, giving /bin/sh

cat etc/config/device.conf | grep -i telnet
# telnet_enabled=1
# telnet_port=23
```

**Answer:** **telnet** (`telnetd`), enabled by default on **port 23**. Record `telnet` as
`insecure_service`.

**Why it is dangerous (one sentence):** telnet is **cleartext** (credentials and session visible to
anyone on the path) and here it spawns `/bin/sh` directly, so an exposed EM-100 offers a remote shell with
weak or no authentication — exactly the pattern the Mirai botnet exploited at scale.

## Exercise 6 — Grade it and map to the OWASP IoT Top 10

```bash
cd /lab            # back to the lab dir
python3 check.py
```

Expected:

```
  [PASS] Exercise 3  planted marker
  [PASS] Exercise 4  hardcoded admin password
  [PASS] Exercise 4  hardcoded cloud API key
  [PASS] Exercise 5  insecure default service
  [ ok ] found an unpacked rootfs: extracted/rootfs/etc/config/device.conf

4/4 graded checks passed.
```

Your finding → OWASP IoT theme → fix table should read roughly:

| Finding (recovered)                 | OWASP IoT Top 10 theme                        | Concrete fix |
|-------------------------------------|-----------------------------------------------|--------------|
| `admin_password` in `device.conf`   | Weak/guessable/**hardcoded passwords** (#1)   | Per-device credential set at first boot; force change; no secret in image |
| `cloud_api_key` in config + CGI     | Insecure data storage / **hardcoded secrets** (#7) | Provision keys per device; store in secure element; never in rootfs |
| Bundled **private key**             | Insecure data transfer/storage (#7)           | Unique per-device key generated in manufacturing; never shared image-wide |
| **telnet** enabled on port 23       | **Insecure network services** (#2) / **insecure defaults** (#9) | Disable telnet in production; SSH with keys only; close debug services |
| Old BusyBox/kernel strings          | Insecure/outdated components (#5)             | Maintain SBOM; patch; plan EOL replacement |
| (implicit) no signed update header  | **Lack of secure update mechanism** (#4)      | Sign firmware; verify on-device; TLS + anti-rollback; secure boot |

## Teardown

```bash
exit                              # leave the container shell
docker compose down               # stop + remove the container
docker rmi sec100-m31-fwlab:1.0   # optional: remove the image
rm -rf firmware.bin extracted _firmware.bin.extracted _binwalk* submission.json
```

---

## Self-check quiz

Answers below the line.

1. What is the difference between a **microcontroller (MCU)** and a **system-on-chip (SoC)**, and which one
   typically runs embedded Linux?
2. Define **firmware**. On an embedded-Linux device, what are the three parts a firmware image usually
   contains?
3. Name the four structural reasons embedded systems are hard to secure.
4. `file firmware.bin` prints `data`. What does that tell you, and what is your next step?
5. What does **binwalk** do, and what does the `-e` flag add?
6. Why is a **hardcoded private key** shipped in firmware worse than a single leaked password?
7. Why is **telnet** a dangerous service to leave enabled on an internet-exposed device?
8. Name three of the OWASP IoT Top 10 themes that the lab firmware demonstrates.
9. What is an **insecure update mechanism**, and which two controls close it?
10. Give three mitigations you would recommend to the EdgeMini vendor, one of which is a **network**
    control rather than a device/firmware control.

---

### Quiz answers

1. An **MCU** puts CPU + small RAM + flash on one chip; it is cheap, low-power and too small for Linux (it
   runs bare-metal firmware or a small **RTOS**). A **SoC** is more capable (CPU + peripherals, with
   external RAM/flash) and is what runs **embedded Linux**.
2. **Firmware** is the software stored in and running the device — its OS, drivers, services and app shipped
   as one package. An embedded-Linux image usually contains a **header** (magic/version/checksum), a
   **bootloader and/or kernel**, and a (compressed) **root filesystem**.
3. **Long lifecycles**; **poor or absent patching** (and EOL devices left online); **default credentials**
   (often reused/hardcoded); and **exposed debug interfaces** (UART/JTAG, telnet).
4. It tells you the image matches no standard file type — **normal for firmware**, not an error. Next step:
   inspect bytes/strings with `xxd`/`strings` for a header, then run **binwalk** to find and extract the
   embedded filesystem.
5. **binwalk** scans a binary for the **signatures** of known formats and reports each with its **offset**.
   `-e` additionally **extracts** (carves and decompresses) the recognised pieces into an output folder.
6. A leaked password affects one account/one device and can be changed. A private key **baked into
   firmware is usually identical across every unit of the product**, cannot be changed in the field, and
   lets an attacker who extracts it **impersonate or decrypt traffic for the entire product line**.
7. Telnet is **cleartext** — credentials and the whole session are visible to anyone on the network path —
   and it is frequently wired to a root shell with weak/no authentication. An exposed telnet port is a
   remote shell waiting to be taken (the Mirai pattern).
8. Any three of: **hardcoded passwords** (#1, the admin password), **insecure network services** (#2,
   telnet), **insecure data storage / secrets** (#7, the bundled key and API key), **insecure default
   settings** (#9, telnet on by default), **lack of secure update** (#4), **outdated components** (#5).
9. An update process that lets a device accept firmware that is **not cryptographically signed** and/or is
   delivered over an unauthenticated channel (plain HTTP), so an attacker can push their own image. Close
   it with **signed firmware updates (verified on-device, with anti-rollback)** and **secure boot**.
10. Device/firmware controls: **no hardcoded secrets** (per-device keys), **disable telnet/debug in
    production**, **force-change default credentials**, **signed updates + secure boot**, **keep components
    patched**. The **network** control: put the device on a **segmented IoT VLAN** with least-privilege
    firewall rules so a compromise cannot reach the rest of the network (and monitor it, and plan EOL
    replacement).
