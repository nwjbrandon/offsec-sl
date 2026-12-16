# Lab: Determining Chipsets and Drivers

Course: PEN-210 (OSWP), Module 15

## Goal

Run the full **determination procedure** — identity → driver → firmware →
capability → verdict — against four unknown adapters, decide for each whether it
is fit for an OSWP-style assessment, and map one of them to a known
chipset/firmware vulnerability class. The whole lab is **completable offline**
with no wireless hardware; an optional track repeats the procedure on your own
adapter.

## What needs hardware, and what does not

- **Offline (any Linux box, no adapter at all):** Exercises 1–7. They use the
  canned `fixtures/` harness, which replays what `lsusb`, `lspci`, `ethtool -i`,
  `dmesg`, `iw phy info`, `modinfo`, `usb-devices` and `/sys` reads *would* have
  printed for four fictional adapters (`alpha`, `bravo`, `charlie`, `delta`).
- **Optional own-hardware track:** the "On your own gear" box in Exercise 6.
  Needs a Wi-Fi adapter **you own**. Enabling monitor mode / proving injection
  is covered in Module 04; this lab only asks you to *determine*, not to attack.

If you have no adapter, do Exercises 1–7 in full. You will exercise every
reading and reasoning skill the module teaches.

## Requirements

- Any Linux host (reference: **Kali Linux 2025.3**, kernel **6.12 LTS**). A VM is
  fine — the offline track needs no device passthrough.
- `bash`, `awk`, `grep`, `sed` (present on any Linux). No root needed for the
  offline exercises.
- The fixture harness in `fixtures/` (shipped with this lab). Reference tool
  versions the fixtures were captured against: `iw` 6.9, usbutils 017, pciutils
  3.13, ethtool 6.11, kmod. You do **not** need these installed — the harness
  replays their output.
- For the optional own-hardware box: `iw`, `ethtool`, `usbutils`, `pciutils`,
  `kmod`, and your own adapter.

### Legal and safety

- **Your own equipment only.** The offline track touches no network. The
  optional track only *reads* your own adapter (no monitor mode, no injection,
  no transmit) — determination is passive. If you go on to enable monitor mode
  or test injection, that is Module 04's territory and must target **your own**
  AP only.

## Setup

```
cd courses/pen-210-wireless-network-attacks/modules/15-determining-chipsets-and-drivers/lab/fixtures
chmod +x fixtures.sh          # once
./fixtures.sh list            # alpha  bravo  charlie  delta
./fixtures.sh alpha           # whole fixture for one adapter
./fixtures.sh alpha sections  # list that adapter's sections
./fixtures.sh alpha lsusb     # one section (what `lsusb` would have printed)
```

You may also read the raw fixture files directly and `grep` them:
`fixtures/adapters/alpha.txt`, `.../bravo.txt`, `.../charlie.txt`,
`.../delta.txt`. The section markers (`=== lsusb ===`, etc.) name the command
that produced each block.

### Diagram

```
  OFFLINE track (Exercises 1-7)              OPTIONAL own-hardware (Ex 6 box)
  ---------------------------------          --------------------------------
  fixtures/fixtures.sh <adapter> <cmd>       your adapter
        |  (canned lsusb/lspci/dmesg/            |  iw dev / ethtool -i /
        |   ethtool/iw-phy/modinfo/sysfs)        |  /sys reads  (READ ONLY)
        v                                        v
  run the 5-step determination             same 5 steps, real evidence
  procedure per adapter                           |
        |                                         v
        v                                   your own go/no-go verdict
  per-adapter verdict + vuln map
```

## Exercises

Record your answers as you go; the capstone (Exercise 7) reuses them.

### Exercise 1 — Identity and driver from one adapter (offline)

Target: **`alpha`**. Using only `./fixtures.sh alpha <section>`:

1. Find the bus identity (USB `idVendor:idProduct` or PCI `vendor:device`).
2. Name the chipset.
3. Name the kernel driver that actually bound, from **two independent
   sources** in the fixture.

**Success condition:** You can state (a) the 4-hex-digit `idVendor:idProduct`,
(b) the chipset model, and (c) the exact driver string — and you can cite the
two different sections that both show that driver (they must agree).

### Exercise 2 — Driver provenance across all four (offline)

For **each** of `alpha`, `bravo`, `charlie`, `delta`, read the `modinfo`
section (and `dmesg` where relevant) and classify the driver as one of:
**in-tree mac80211/SoftMAC**, **in-tree FullMAC**, or **out-of-tree vendor
(DKMS)**.

**Success condition:** A 4-row table — adapter, driver name, provenance class —
where each classification is justified by a specific field you can quote
(`intree:` present/absent, the module `filename` path, and/or the kernel-taint
line in `dmesg`). Exactly one adapter is out-of-tree and exactly one is in-tree
FullMAC.

### Exercise 3 — Extract a specific firmware value (offline)

Two precise extractions:

1. For **`alpha`**, give the exact firmware **filename** the driver requested
   and the firmware **version** reported by `ethtool -i`.
2. For **`delta`**, give the full firmware **version string** (the long
   `x.y.z.w` number), and say which section you had to read to get it — and why
   `ethtool -i` alone was not enough.

**Success condition:** The exact `htc_9271-*.fw` filename and `alpha`'s
`firmware-version`; and `delta`'s full dotted version number with the name of
the section that contains it.

### Exercise 4 — Capability from `iw phy` (offline)

For **`bravo`** and **`delta`**, read only the `iw-phy` section:

1. Does the device list **monitor** mode? Quote the proof (or prove its
   absence).
2. From the "valid interface combinations" block, how many simultaneous
   **monitor** interfaces does each allow?
3. In one sentence per adapter, state why this output alone does **not** settle
   whether frame injection will work.

**Success condition:** Correct monitor yes/no for both (one supports it, one
does not), the monitor-vif count for each, and a correct one-line statement that
`iw phy` says nothing about transmit/injection.

### Exercise 5 — Map a device to a vulnerability class (offline)

Target: **`delta`**. You have determined its chipset family, driver and
firmware version.

1. Which **public vulnerability class** from the module applies to this
   chipset family?
2. Which single **field** in your determination decides whether this specific
   unit is exposed?
3. Name the command/section you read that field from.

**Success condition:** You name the correct chipset-family vulnerability class,
identify the **firmware version** as the deciding field, and cite the section
that reveals it. (You are not asked to confirm a CVE match — only to identify
what you would compare and where you read it.)

### Exercise 6 — Identify without `lsusb`/`lspci`, from sysfs only (offline, +optional own gear)

Some hosts have no `usbutils`/`pciutils`. Using **only** the `sysfs` section of
a fixture, determine the adapter the "hard way."

Target: **`charlie`**. From its `sysfs` section alone:

1. The bound driver (from the `device/driver` symlink).
2. The bus identity (from `modalias` / `uevent` `PRODUCT=`), converted to the
   familiar `vendor:product` hex form.
3. The `phy` name the interface belongs to.

**Success condition:** Driver name, the `vendor:product` ID reconstructed from
`PRODUCT=bda/8812/200` (or the `modalias`), and the phy name — all sourced from
the `sysfs` section, not from `lsusb`.

**On your own gear (optional):** repeat the same three sysfs reads against your
real interface:
`readlink -f /sys/class/net/<iface>/device/driver`,
`cat /sys/class/net/<iface>/device/modalias`,
`cat /sys/class/net/<iface>/phy80211/name`.
Confirm the driver matches `ethtool -i <iface>`. (Read-only; no mode change.)

### Exercise 7 — Capstone: rank all four for OSWP, with verdicts (offline)

Run the complete 5-step procedure on all four adapters and produce a **ranked
go/no-go list** for an OSWP-style assessment (best first).

**Success condition:** A ranked list of `alpha`, `bravo`, `charlie`, `delta`
where each entry carries: chipset, driver, provenance (in-tree SoftMAC /
in-tree FullMAC / out-of-tree), monitor yes/no, your injection *expectation*
(and how you'd confirm it per Module 04), and a one-line go/no-go justification.
A correct ranking puts the in-tree SoftMAC adapter first and the in-tree FullMAC
adapter last, and flags the out-of-tree adapter's maintenance fragility despite
its capability.

## Teardown / reset

Nothing to destroy: the offline track creates no interfaces, containers or VMs,
and the `fixtures/` files are read-only references — leave them in place.

If you ran the optional own-hardware box, you only performed read-only queries,
so no state changed. If you went further and enabled monitor mode (Module 04),
return the adapter to managed mode and restart networking per Module 04's
teardown:

```
sudo ip link set <iface> down
sudo iw dev <iface> set type managed
sudo ip link set <iface> up
sudo systemctl start NetworkManager
iw dev <iface> info | grep type      # -> type managed
```
