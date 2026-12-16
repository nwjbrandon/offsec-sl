# Security of Embedded Systems

Course: SEC-100 (Cybersecurity Essentials) · Module 31 · Level 100 (OSCC-SEC)
Previous: WiFi Security · Next: Industrial Control Systems and OT

The last module looked at the wireless *network* around you. This one looks at the small, special-purpose
computers hanging off it: your router, your IP camera, your smart plug, the controller in a car, the pump
in an infusion device. These are **embedded systems**, and there are tens of billions of them. They run
real software, speak real network protocols, and hold real secrets — yet they are often built to a price,
shipped once, and never updated. That combination makes them one of the softest, longest-lived attack
surfaces in modern computing.

This is a level-100 module: we build every concept from first principles and define every term. By the
end you will know what an embedded system *is*, why it is hard to secure, where an attacker looks
(hardware interfaces, firmware, network services, the cloud/app ecosystem), and how a defender hardens
one. The hands-on lab is a safe, offline **firmware analysis** on a benign image you build yourself — the
single most useful practical skill in this space.

Scope note: this module is about **embedded/IoT device security in general** — consumer and enterprise
gadgets, routers, cameras, and the devices' companion clouds. The *next* module (32) covers
**Industrial Control Systems (ICS) and Operational Technology (OT)** — the PLCs, SCADA systems and
protocols (Modbus, DNP3) that run factories and utilities. Those are embedded systems too, but with their
own safety stakes and vocabulary, so we leave them to module 32 and keep examples here to everyday
devices.

## Learning objectives

By the end of this module you should be able to:

1. **Define an embedded system** and name its building blocks — microcontroller (MCU) vs. system-on-chip
   (SoC), RTOS vs. embedded Linux, **firmware**, and the resource constraints that shape them — and give
   examples of where they live (IoT, networking gear, cameras, medical, automotive).
2. Explain **why embedded systems are hard to secure**: long lifecycles, poor or absent patching, default
   credentials, and exposed debug interfaces.
3. Describe the embedded **attack surface** across four layers — hardware interfaces (UART, JTAG/SWD,
   SPI/I²C, at an awareness level), **firmware** (extraction, analysis, hardcoded secrets, insecure
   update), network services, and the **cloud/companion-app** ecosystem.
4. Perform **basic firmware analysis**: identify an image, extract its filesystem with **binwalk**,
   inspect the filesystem, and find hardcoded secrets and insecure settings.
5. Relate findings to the **OWASP IoT Top 10** themes.
6. Recommend concrete **mitigations** — secure boot, signed updates, no hardcoded secrets, disabled debug
   interfaces, changed defaults, network segmentation, and vendor/EOL patch management.

## Background

### What is an embedded system?

A **general-purpose computer** (your laptop) is built to run *whatever* software you install. An
**embedded system** is a computer built into a larger product to do *one job*: route packets, show a
picture, regulate a motor, deliver a dose. You rarely think of it as a computer at all — but it has a
processor, memory, storage, software, and usually a network connection.

**IoT (the Internet of Things)** is the name for the huge population of embedded systems that are
*network-connected*: they report to, and take commands from, a server or phone app over the internet.
Not every embedded system is IoT (a standalone microwave timer is not), and not every IoT concern is new
— but connectivity is what turns a quiet gadget into something an attacker across the world can reach.

### The building blocks

Two hardware styles you will hear about:

- **Microcontroller (MCU).** A whole tiny computer on one chip: CPU, a little RAM (kilobytes), and flash
  storage (kilobytes to a few megabytes), all together. Cheap, low-power, used in sensors, remotes, smart
  bulbs. Too small to run Linux; it runs firmware "on the bare metal" or on a small real-time OS.
- **System-on-Chip (SoC).** A more capable chip that packs a CPU (often ARM), memory controllers, and
  peripherals together, usually with external RAM and flash. Powerful enough to run a full **embedded
  Linux**. Found in routers, cameras, smart speakers, infotainment units.

Two software styles that follow from that:

- **RTOS (Real-Time Operating System).** A small OS (e.g. FreeRTOS, Zephyr) that guarantees a task runs
  within a strict time bound — essential when a late response is a failure (airbag, motor control). Often
  the "firmware" is the RTOS and the app compiled into one image.
- **Embedded Linux.** A cut-down Linux (often built with Buildroot or OpenWrt/Yocto, using **BusyBox** to
  provide many shell commands from one small binary) with a real filesystem, network stack and services.
  This is the world firmware analysis usually lands in — and the one our lab mimics.

### Firmware

**Firmware** is the software that is stored *in* the device and runs *the* device — its operating system,
drivers, services and app, shipped as one package. On an embedded-Linux device the firmware image
typically contains:

```
 firmware image (a .bin the vendor ships)
   ├── a header           (vendor magic, product, version, checksum)
   ├── a bootloader       (e.g. U-Boot) and/or kernel
   └── a root filesystem  (often SquashFS/CramFS/JFFS2, usually COMPRESSED)
          ├── /etc   configuration, passwd/shadow, startup scripts
          ├── /bin /sbin /usr   BusyBox and the device's programs
          └── /www   the web admin UI and CGI scripts
```

Because the whole OS is one blob, if you can **extract and read that blob** you can read the device's
configuration, its startup scripts, its web code, and anything the vendor accidentally baked in — keys,
passwords, debug backdoors. That is exactly what the lab does.

### Constrained resources

Embedded designers fight for every cent and milliwatt. Small flash and RAM mean security features get cut:
no room for a full crypto library, no watchdog on memory, old kernels kept because a new one will not fit,
authentication "simplified" to a shared password. **Constraints are not an excuse an attacker respects** —
but they explain why so many devices ship weak.

### Where embedded systems live

- **Consumer IoT:** routers, Wi-Fi cameras, doorbells, smart plugs, TVs, thermostats.
- **Networking/infrastructure:** home and enterprise routers, switches, access points, printers.
- **Medical:** infusion pumps, patient monitors, imaging machines (safety- and life-critical).
- **Automotive:** dozens of ECUs per car, infotainment, telematics.
- **Industrial:** PLCs, RTUs, sensors — covered in **module 32**.

## Why embedded systems are hard to secure

Four structural problems, independent of any single bug:

1. **Long lifecycles.** A laptop is replaced in 3–5 years; a router, camera or building controller runs
   for 10–20. Code written in 2012 is still exposed in 2026, long after anyone remembers how it works.
2. **Poor or absent patching.** Many devices have **no automatic update** at all; updating means a user
   finding a `.bin` on a support page and flashing it. Vendors stop releasing fixes (**End-of-Life, EOL**)
   while millions of units stay online. Known vulnerabilities therefore persist for *years*. (The Mirai
   botnet of 2016 weaponised hundreds of thousands of such devices, mostly via default credentials.)
3. **Default credentials.** Devices ship with a known username/password (`admin/admin`, `root/root`) so
   setup is easy. Users rarely change them, and the same pair is often **hardcoded** so it *cannot* be
   changed. Credential reuse across an entire product line means one leak compromises everyone.
4. **Exposed debug interfaces.** Manufacturing and development leave serial consoles (**UART**) and
   debug ports (**JTAG/SWD**) on the board, and services like **telnet** enabled in firmware. Convenient
   in the factory; a backdoor in the field.

## Technique walkthroughs

### The embedded attack surface, by layer

```
   ┌─────────────────────────────────────────────────────────────────────┐
   │ 4. CLOUD / COMPANION APP  - vendor API, mobile app, account takeover  │
   ├─────────────────────────────────────────────────────────────────────┤
   │ 3. NETWORK SERVICES       - web admin, telnet/SSH, UPnP, RTSP, MQTT   │
   ├─────────────────────────────────────────────────────────────────────┤
   │ 2. FIRMWARE               - extract, read secrets, abuse update logic │
   ├─────────────────────────────────────────────────────────────────────┤
   │ 1. HARDWARE INTERFACES    - UART, JTAG/SWD, SPI/I2C flash (physical)  │
   └─────────────────────────────────────────────────────────────────────┘
```

We go bottom-up. Layers 1 and 4 are **awareness-level** for SEC-100; layer 2 is the hands-on focus.

### 1 — Hardware interfaces (awareness only)

With physical access, an analyst reads a device through the same ports the vendor used to build it. You do
not need to perform these for the lab — just recognise the terms:

- **UART (Universal Asynchronous Receiver/Transmitter).** A simple serial console, usually exposed as a
  few pads or pins (TX, RX, GND). Hooking a USB-to-serial adapter often drops you at a **boot log** or even
  a **root shell** — no password. The single most productive hardware find.
- **JTAG / SWD.** Chip-level debug interfaces that allow halting the CPU, reading/writing memory, and
  dumping firmware directly. Powerful, lower-level, slower to use.
- **SPI / I²C.** Buses that connect the main chip to peripherals, including the **external flash chip**
  that stores firmware. With a clip and a cheap programmer you can read the flash off the board directly
  and get the firmware image without any download — "chip-off" reading.

Takeaway: *if an attacker can hold the device, the firmware is theirs.* Design assuming that.

### 2 — Firmware analysis (the core skill)

You obtain firmware three ways: **download** it from the vendor (for a device you own/are authorized to
test), **dump** it over the hardware interfaces above, or **capture** an update in transit. Then you
analyse it. The workflow — and the lab — goes:

**a) Identify the image.** Run `file` (it will often say just `data` — firmware is custom) and look at the
first bytes with `xxd` and the printable text with `strings`. Vendors stamp a **header**: a magic value,
product name, version. This tells you what you have and hints at the filesystem format.

```bash
file firmware.bin
xxd firmware.bin | head
strings firmware.bin | head
```

**b) Find and extract the filesystem.** The workhorse is **binwalk**, which scans an image for the
*signatures* of known formats (gzip, SquashFS, JFFS2, LZMA, ELF…) and reports each with its **offset**.
`binwalk -e` then **carves and decompresses** what it recognises into an output folder.

```bash
binwalk firmware.bin           # map: what's inside and where
binwalk -e firmware.bin        # extract carved/decompressed pieces
```

Expected output is a table like:

```
DECIMAL     HEXADECIMAL   DESCRIPTION
--------------------------------------------------------------
0           0x0           EMFW firmware header, ...
256         0x100         gzip compressed data, ...
```

and an extraction directory containing the unpacked root filesystem. If auto-extraction fails you carve
the blob manually from the reported offset (`dd`) and decompress it (`gunzip`, `unsquashfs`, `tar`).

**c) Inspect the filesystem.** Treat it like any Linux box, but offline. Read startup scripts
(`/etc/inittab`, `/etc/init.d`), configuration (`/etc/config`, `/etc/passwd`, `/etc/shadow`), and the web
UI (`/www`, CGI scripts). `ls -laR` and reading orientation files first keeps you oriented.

**d) Find secrets and insecure settings.** `grep` the whole tree for the usual words and let the hits lead:

```bash
grep -riE 'pass|passwd|secret|api[_-]?key|token|private key|telnet' extracted/
```

You are hunting for: **hardcoded credentials** (admin passwords in config, `/etc/shadow` hashes to crack
offline), **cryptographic keys** (a bundled TLS/SSH **private key** means every unit shares one identity —
extract it once, impersonate or decrypt all of them), **API keys/tokens** for the vendor cloud, and
**insecure settings** (telnet enabled, debug flags on, authentication disabled).

**e) Insecure update mechanisms.** Ask how the device *accepts* new firmware. If updates are fetched over
plain HTTP, or the image is **not cryptographically signed**, an attacker who can intercept traffic (or a
malicious update server) can push **their own firmware** — total, persistent control. Signed firmware +
secure boot (below) is the defence.

### 3 — Network services

Once powered on, the device exposes services on the network — and this is what remote attackers hit first:

- **Web admin UI / CGI.** Historically riddled with command injection and auth bypass; the credentials you
  found in firmware often work here.
- **Telnet / SSH.** Telnet is **cleartext and unauthenticated-friendly**; firmware that spawns `telnetd`
  on `/bin/sh` is a remote root shell. SSH is better but only if keys are per-device and passwords strong.
- **UPnP, RTSP (cameras), MQTT (IoT messaging), SNMP.** Each adds surface; many are unauthenticated by
  default. Enumerate them exactly as you learned in module 18 (information gathering) and module 10/11
  (networking) — an embedded device is just a very small, very exposed server.

### 4 — Cloud and companion-app ecosystem

Modern IoT rarely talks only to you; it talks to the vendor's cloud, and you control it through a phone
app. That adds attack surface *off* the device: weak vendor **APIs** (the hardcoded cloud key you find in
firmware may authenticate to them), account-takeover flaws that let one user control another's device,
and privacy leaks in telemetry. For SEC-100 the point is **awareness**: the device is one node in a
system, and the companion app + cloud are in scope when you assess it.

### OWASP IoT Top 10 (the themes)

OWASP maintains a top-10 list of the most common IoT weaknesses. You do not need the list verbatim, but
recognise the recurring themes — most map directly to what you will find in the lab:

1. Weak, guessable, or **hardcoded passwords**.
2. **Insecure network services** (telnet, open debug ports).
3. Insecure ecosystem interfaces (web/API/cloud/app).
4. **Lack of a secure update mechanism** (no signing, no anti-rollback).
5. Use of insecure or outdated components (old kernels, unpatched libraries).
6. Insufficient privacy protection.
7. Insecure data transfer and storage (cleartext, keys in the image).
8. Lack of device management.
9. **Insecure default settings** (telnet on, admin/admin).
10. Lack of physical hardening (exposed UART/JTAG).

## Tools reference

| Tool        | What it does                                   | One-line example |
|-------------|------------------------------------------------|------------------|
| `file`      | Identify a file by its magic bytes             | `file firmware.bin` |
| `xxd`       | Hex + ASCII dump of raw bytes                  | `xxd firmware.bin \| head` |
| `strings`   | Print printable strings from a binary          | `strings -n 6 firmware.bin \| less` |
| `binwalk`   | Scan firmware for signatures; extract contents | `binwalk -e firmware.bin` |
| `dd`        | Copy raw bytes from an offset (manual carve)   | `dd if=firmware.bin of=fs.gz bs=1 skip=256` |
| `gunzip`    | Decompress a gzip blob                         | `gunzip fs.gz` |
| `unsquashfs`| Unpack a SquashFS root filesystem              | `unsquashfs rootfs.squashfs` |
| `tar`       | Unpack a tar archive                           | `tar xf fs` |
| `grep -riE` | Recursive, case-insensitive regex search       | `grep -riE 'pass\|key\|telnet' extracted/` |

Awareness-only hardware tools you will *hear about*: a USB-to-UART adapter and a terminal (`screen`,
`picocom`) for serial consoles; `flashrom` + an SPI clip for reading flash chips; OpenOCD for JTAG/SWD.
Safe public practice firmware if you want more after the lab: **OWASP IoTGoat** and **DVAR (Damn
Vulnerable ARM Router)** — both intentionally vulnerable and legal to analyse. Pin whatever version you
download and keep it offline.

## Common pitfalls

- **`file` says `data` — that is normal.** Firmware rarely matches a standard type. Move straight to
  `binwalk` and `strings`; do not conclude the file is empty or corrupt.
- **Confusing the header with the filesystem.** The readable product/version strings at offset 0 are the
  *header*. The filesystem is a **compressed** blob further in — you must extract it, not just `strings`
  the image.
- **Stopping at the first secret.** Devices leak in several places: config files, `/etc/shadow`, CGI
  scripts, bundled keys, and hardcoded strings inside binaries. `grep` the whole tree.
- **Analysing firmware you are not authorized to touch.** Downloading and reversing a vendor's firmware
  can breach licence terms or law. Practise on your own devices or on explicitly-vulnerable public images
  (IoTGoat, DVAR) — and on this lab's synthetic image.
- **Treating "it's just a gadget" as low risk.** A compromised camera is a foothold on the internal
  network and a node in a botnet. Embedded ≠ unimportant.
- **Assuming no network = safe.** Physical access via UART/JTAG bypasses the network entirely.

## Detection and mitigation

Securing embedded systems is mostly a **design and lifecycle** problem; by the time a device is in the
field most controls are fixed. Build them in, and verify them during procurement and assessment.

**On the device / in the firmware:**

- **Secure boot.** The bootloader verifies a cryptographic signature on each stage (bootloader → kernel →
  rootfs) before running it, anchored in a key fused into hardware. Unsigned or tampered firmware will not
  boot — this is the foundation that makes the rest meaningful.
- **Signed firmware updates (+ anti-rollback).** Updates are delivered over TLS *and* cryptographically
  **signed**; the device refuses images that are unsigned, wrongly signed, or older than the current
  version (rollback protection). This closes the "insecure update mechanism" and MITM-the-update attacks.
- **No hardcoded secrets.** Never bake passwords, API keys or private keys into the image. Generate
  **per-device** credentials and keys at first boot or in manufacturing, store them in secure elements
  where possible, and keep them out of world-readable config and CGI scripts. (Everything the lab recovers
  is an example of this rule being broken.)
- **Disable debug interfaces in production.** Turn off serial-console login, JTAG/SWD and any `telnetd`
  before shipping; remove development backdoors. Leave only what field support genuinely needs, locked
  down.
- **Change / force-change default credentials.** Ship with no usable default, or force a password change
  on first setup; never reuse one credential across a product line. Prefer key-based or
  certificate-based auth over passwords.
- **Use maintained, current components.** Keep the kernel and libraries patched; track a software bill of
  materials (SBOM) so you know which CVEs affect your image (ties back to module 26, vulnerability
  management).

**On the network / in operations:**

- **Network segmentation / IoT VLANs.** Put IoT and embedded devices on their own VLAN/subnet, isolated
  from workstations and servers, with firewall rules allowing only the flows they need (module 11/12).
  A compromised camera then cannot reach the finance server, and lateral movement is contained.
- **Minimise exposure.** Never expose device admin interfaces to the internet; disable UPnP port-opening;
  block or proxy outbound device traffic to only the vendor endpoints required.
- **Monitoring.** Watch for the telltales of compromised embedded gear: a device suddenly scanning or
  talking to new external hosts, telnet/SSH logins, unexpected firmware versions, or traffic patterns of a
  botnet (SOC/detection skills from modules 24–25). Alert on default-credential logins and on devices
  reaching the internet when they should not.
- **Vendor patching & EOL management.** Inventory every embedded device and its firmware version, apply
  vendor updates promptly, and **plan replacement before End-of-Life** — an unsupported device on the
  network is a permanent, growing risk. Prefer vendors with a clear security-update and disclosure policy.

**For the assessor:** firmware analysis (the lab) *is* a detection method — extracting an image and
finding a hardcoded key or enabled telnet lets you catch these issues before an attacker does. Pair it
with authenticated network scanning of the live device.

## Key takeaways

- An **embedded system** is a purpose-built computer inside a product; **IoT** is the networked subset.
  They use **MCUs/SoCs** running an **RTOS** or **embedded Linux**, driven by **firmware**.
- They are hard to secure because of **long lifecycles, little/no patching, default credentials, and
  exposed debug interfaces** — structural problems, not just bugs.
- The attack surface spans **hardware (UART/JTAG/SPI), firmware, network services, and the cloud/app
  ecosystem**. For a remote attacker, firmware secrets + network services are the fast path.
- **Firmware analysis** — identify, **extract the filesystem with binwalk**, inspect it, and `grep` for
  secrets and insecure settings — is the core practical skill, and it maps straight onto the **OWASP IoT
  Top 10**.
- Defence is a **lifecycle**: secure boot, **signed updates**, **no hardcoded secrets**, disabled debug
  interfaces, no default creds, **IoT segmentation**, monitoring, and **EOL planning**.
- **Legal and ethical:** analyse only devices and images you own or are authorized to test.

## Further reading

- OWASP **Internet of Things (IoT) Project** and the IoT Top 10 — https://owasp.org/www-project-internet-of-things/
- OWASP **Firmware Security Testing Methodology (FSTM)** — https://github.com/scriptingxss/owasp-fstm
- **binwalk** documentation — https://github.com/ReFirmLabs/binwalk
- **OWASP IoTGoat** (safe, intentionally vulnerable firmware) — https://github.com/OWASP/IoTGoat
- NIST **IR 8259** — Foundational Cybersecurity Activities for IoT Device Manufacturers
- NIST **SP 800-213** — IoT Device Cybersecurity Guidance for the Federal Government
- ENISA — *Baseline Security Recommendations for IoT*
- MITRE ATT&CK — Embedded/firmware-relevant techniques: **T1542** (Pre-OS Boot), **T1495** (Firmware
  Corruption), **T1078.001** (Valid Accounts: Default Accounts)
