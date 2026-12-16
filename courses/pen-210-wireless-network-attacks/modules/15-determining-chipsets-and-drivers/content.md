# Determining Chipsets and Drivers

Course: PEN-210 (OSWP), Module 15 · Level 200

> Module 04 taught the Linux wireless stack and *how* to enable monitor mode and
> injection. This module turns that knowledge into a **repeatable determination
> procedure** you can run on any adapter — including one you can only see through
> `dmesg` on a remote box you cannot physically touch — and it adds the two
> things the official description names that Module 04 did not: the
> **vulnerabilities that are tied to specific chipsets, drivers and firmware**,
> and how to **choose the right adapter and tools** for an OSWP assessment.
> Where this overlaps Module 04 (the `iw`/`airmon-ng`/`aireplay-ng` mechanics),
> this module points back rather than re-teaching; read Module 04 first.

## Learning objectives

By the end of this module you will be able to:

1. Run a single, ordered **determination procedure** — identity → driver →
   firmware → capability — that produces a go/no-go verdict for any Wi-Fi
   adapter, and justify each step's evidence.
2. Identify a chipset, its bound driver and its firmware **without touching the
   hardware**, reading only `usb-devices`, `lsusb -t`, `dmesg`, `ethtool -i` and
   the `/sys` (sysfs) tree.
3. Classify a driver as **in-tree mac80211/SoftMAC**, **in-tree FullMAC**, or
   **out-of-tree vendor driver**, and explain what each classification predicts
   about monitor mode, injection and long-term maintenance.
4. Read `iw phy` capability and combine it with the chipset/driver map to decide
   whether monitor mode and injection are realistic *before* plugging anything
   in.
5. Map a known chipset/driver/firmware to a **public vulnerability class** (e.g.
   Kr00k, Broadpwn, FragAttacks, rtlwifi driver overflows) and state exactly
   which field — usually the firmware version — decides whether a device is
   exposed.

## Background

### Why "determining" is its own skill

In every other PEN-210 module the adapter is assumed to work. The OSWP exam
inverts that: **you bring your own adapter**, the exam environment does not hand
you one, and if your card cannot inject you cannot run the deauth/replay steps
the scenarios need. So "will this specific adapter do the job?" is a question you
must be able to answer with confidence — from kernel evidence, not from the
sticker on the box or a forum post about a product name.

The same skill has a defender's use, which is the half the official description
emphasises ("detecting and defending"). A chipset + driver + **firmware version**
is a fingerprint. If you can determine that a fleet of devices runs Broadcom
FullMAC firmware older than the Kr00k fix, you know which firmware-level Wi-Fi
vulnerabilities apply to them. Attacker and defender run the *same* determination
procedure; only the conclusion differs.

### The identity chain (recap from Module 04)

Every adapter comes up along one chain, and determination is just reading each
link:

```
  bus ID (USB vendor:product / PCI vendor:device)
        │        lsusb / lspci -nnk / sysfs modalias
        ▼
  kernel driver (module) binds to that ID
        │        ethtool -i / usb-devices / /sys/.../driver
        ▼
  firmware blob requested and loaded (if the chipset needs one)
        │        dmesg / /sys/class/ieee80211 / ethtool -i
        ▼
  phy (wiphy, phyN) registered with cfg80211
        │        iw phy / /sys/class/ieee80211/phyN
        ▼
  netdev interface created (wlan0 / wlp3s0 / wlxMAC)
        │        iw dev / ip link / /sys/class/net
        ▼
  capability: which interface modes, which combinations
                 iw phy phyN info  (then injection proven empirically)
```

Module 04 covered `lsusb`/`lspci`/`ethtool`/`iw`/`airmon-ng`/`aireplay-ng`.
This module adds the links Module 04 skimmed: **sysfs as the source of truth**,
`usb-devices`/`lsusb -t` for the driver-binding view, the firmware-load step in
detail, and the mapping from the chain's values to **vulnerability**.

### sysfs: the source of truth

`lsusb` and `ethtool` are convenience wrappers; the kernel's own record lives in
`/sys`. Reading it directly is how you determine an adapter on a stripped-down
box that has no `usbutils`/`pciutils` installed, and it never lies about which
driver is actually bound.

```
/sys/class/net/wlan0/                 # the netdev
   ├── device        -> ../../../0000:03:00.0   (symlink to the bus device)
   ├── phy80211       -> ../../ieee80211/phy0    (which radio it belongs to)
   └── address                                   (MAC)

/sys/class/net/wlan0/device/
   ├── driver        -> .../bus/usb/drivers/ath9k_htc   (THE bound driver)
   ├── modalias                                         (usb:v0CF3p9271d...)
   ├── idVendor  idProduct   (USB)  /  vendor device (PCI)
   └── uevent                                           (DRIVER=, PRODUCT=)

/sys/class/ieee80211/phy0/
   ├── name            (phy0)
   ├── device -> ...   (same bus device)
   └── index
```

Two facts you can extract with nothing but `cat` and `readlink`:

- **The bound driver** is the target of the `device/driver` symlink. This is
  more trustworthy than `ethtool -i` because it is the literal kernel binding.
- **The identity** is in `device/modalias` and `device/uevent`
  (`PRODUCT=cf3/9271/...`, `DRIVER=ath9k_htc`). The `modalias` string is also
  exactly what the kernel matches against each module's alias table to *pick* a
  driver — so it explains *why* a given driver bound.

### `usb-devices` and `lsusb -t`: the driver-binding view

`lsusb` alone gives you the vendor:product ID but not the bound driver.
`usb-devices` (from usbutils) prints a per-interface record including the driver:

```
T:  Bus=01 Lev=01 Prnt=01 Port=04 Cnt=01 Dev#=  6 Spd=480 ...
P:  Vendor=0cf3 ProdID=9271 Rev=01.08
S:  Manufacturer=ATHEROS
S:  Product=UB91C
I:  If#=0x0 Alt= 0 #EPs= ... Driver=ath9k_htc
```

The `Driver=ath9k_htc` line is the one you want. `lsusb -t` shows the same
binding as a tree (`Driver=ath9k_htc, 480M`), which is handy to see a hub's
devices and their drivers at once. On a box with no X, no NetworkManager and no
`iw`, `usb-devices` + `dmesg` is often all you get — and it is enough.

### The firmware-load step, in detail

Many chipsets ship no MAC/PHY logic in silicon ROM; the driver pushes a
**firmware blob** into the device at init. This step is invisible in `iw dev`
but it is where a huge fraction of "the interface never appeared" failures live,
and the firmware **version** is what decides firmware-level vulnerability.

- Where blobs live: `/lib/firmware/` (e.g. `/lib/firmware/ath9k_htc/`,
  `/lib/firmware/iwlwifi-*.ucode`, `/lib/firmware/brcm/`,
  `/lib/firmware/mediatek/`).
- Which blob a driver wants: `modinfo <driver> | grep ^firmware`.
- Whether it loaded: `dmesg` (`Direct firmware load for ... succeeded/failed`,
  or driver-specific `Transferred FW` / `loaded firmware version`), and
  `ethtool -i <iface>` → `firmware-version`.
- Failure signature: `Direct firmware load for X failed with error -2`
  (`-ENOENT`, file missing) → install the right `firmware-*` package and replug.

```
# Which firmware files does the driver declare it needs?
$ modinfo ath9k_htc | grep ^firmware
firmware:       ath9k_htc/htc_9271-1.4.0.fw
firmware:       ath9k_htc/htc_7010-1.4.0.fw

# Did one load, and which version is now running?
$ ethtool -i wlan0 | grep -E 'driver|firmware'
driver: ath9k_htc
firmware-version: 1.4
```

### Driver provenance: in-tree SoftMAC vs in-tree FullMAC vs out-of-tree

Module 04 drew the SoftMAC/FullMAC line. For *determination* you need a third
category, because it changes how you verify and maintain the adapter:

| Provenance | How you spot it | Monitor / injection outlook | Trade-off |
|------------|-----------------|-----------------------------|-----------|
| **In-tree, mac80211 / SoftMAC** (`ath9k`, `ath9k_htc`, `rt2800usb`, `mt76*`, `rtl8187`, `carl9170`) | `modinfo` shows `intree: Y`; module path under `kernel/drivers/net/wireless/`; registers with mac80211 | Best. Monitor + injection generally work | Just works; updates with the kernel |
| **In-tree, FullMAC** (`brcmfmac`, some QCA) | `intree: Y`; talks to cfg80211 directly; MLME in firmware | Monitor limited/absent, injection usually **no** without firmware patch (Nexmon) | Stable as a client, poor for attacks |
| **Out-of-tree vendor** (`8812au`, `8821au`, `88XXau`, `rtl88x2bu`, many Realtek DKMS) | `modinfo` has **no** `intree: Y`; module path under `updates/dkms/`; loading it sets the kernel `O`/`out-of-tree` taint in `dmesg` | Often monitor + injection **yes** — that's why people install them | Breaks on kernel upgrades; must rebuild via DKMS; variable quality |

Determination therefore includes one extra check Module 04 did not stress: run
`modinfo <driver>` and look for `intree: Y` and the filename path. An adapter
whose attack capability depends on an out-of-tree DKMS driver is usable but
fragile — know that *before* exam day, not during it.

### Vulnerabilities tied to chipsets and drivers

The official description is explicit about vulnerabilities, so treat the
chipset/driver/firmware you determined as a lookup key into known issues. These
fall into classes; the examples are public and illustrative, not exhaustive, and
the lesson is the method: **determine the exact driver/firmware version, then
check whether it predates the fix.**

- **Firmware (chipset) vulnerabilities** — bugs in the blob running on the
  radio, independent of the OS:
  - *Kr00k* (CVE-2019-15126) — Broadcom and Cypress FullMAC chips transmit
    buffered frames encrypted with an all-zero temporal key after disassociation,
    leaking plaintext. Affected a huge number of phones/APs/IoT devices. Exposure
    is decided entirely by the **chip + firmware version**.
  - *Broadpwn* (CVE-2017-9417) — remote code execution in Broadcom BCM43xx Wi-Fi
    firmware, reachable over the air with no user interaction.
  These are exactly why a defender fingerprints chipsets: you cannot patch what
  you have not identified.
- **Driver (host) vulnerabilities** — bugs in the Linux driver that parses
  received frames:
  - *rtlwifi P2P* (CVE-2019-17666) — a buffer overflow in the kernel `rtlwifi`
    driver triggerable by a crafted frame.
  - *cfg80211/mac80211 SSID overflow* (CVE-2019-17133) — oversized SSID handling
    in the 802.11 stack. A whole family of such "crafted frame → kernel memory"
    bugs surfaced in 2022 (the "WiFi stack" set) affecting mac80211.
- **Protocol/implementation flaws that cut across many drivers**:
  - *FragAttacks* (2021; design CVE-2020-24586/24587/24588 plus per-driver
    implementation CVEs) — aggregation/fragmentation handling flaws present, to
    varying degrees, in nearly every Wi-Fi implementation; which CVEs apply
    depends on the specific driver/firmware.
  - *KRACK* (2017) and *Dragonblood* (WPA3/SAE, 2019) are protocol-level but
    whether a device is patched is, again, a driver/firmware-version question.

The takeaway is not a CVE list to memorise; it is that **"what chipset and
firmware is this?" is the question that unlocks the vulnerability lookup**, for
offence (is the target exposed?) and defence (are my devices exposed?).

### Choosing the right adapter for OSWP

Determination also drives selection. For an OSWP-style assessment you want, in
priority order:

1. **mac80211 / SoftMAC** driver (host controls the MAC) — predictable monitor
   mode and injection.
2. **In-tree** if possible (no DKMS surprises after a kernel update); a
   well-maintained out-of-tree driver is acceptable for dual-band.
3. A chipset with a track record: Atheros **AR9271** (`ath9k_htc`, 2.4 GHz,
   in-tree, the classic reliable choice), Ralink **RT3070/RT5370**
   (`rt2800usb`), MediaTek **MT7612U/MT7921** (`mt76*`), or Realtek **RTL8812AU**
   (out-of-tree `8812au`) for dual-band 5 GHz.
4. Avoid relying on a laptop **Intel** (`iwlwifi`) card for injection (monitor
   often works, injection generally does not) or a **Broadcom FullMAC**
   (`brcmfmac`, e.g. Raspberry Pi onboard) for anything active.

## Technique walkthroughs

Reference environment (same as Module 04): **Kali Linux 2025.3**, kernel **6.12
LTS**, `iw` 6.9, aircrack-ng 1.7, iproute2 6.11, usbutils 017, pciutils 3.13,
ethtool 6.11, kmod (`modinfo`). All reads below are unprivileged.

### Technique 1 — The determination procedure (run it in order)

```
            ┌─────────────────────────────┐
            │ 1. IDENTITY                 │  lsusb / lspci -nnk
            │    vendor:product + name    │  or /sys/.../modalias
            └──────────────┬──────────────┘
                           ▼
            ┌─────────────────────────────┐
            │ 2. DRIVER                   │  ethtool -i / usb-devices
            │    which module bound?      │  or /sys/.../device/driver
            │    in-tree? SoftMAC?        │  modinfo (intree:, path)
            └──────────────┬──────────────┘
                           ▼
            ┌─────────────────────────────┐
            │ 3. FIRMWARE                 │  dmesg / ethtool -i
            │    needed? loaded? version? │  modinfo | grep firmware
            └──────────────┬──────────────┘
                           ▼
            ┌─────────────────────────────┐
            │ 4. CAPABILITY               │  iw phy phyN info
            │    monitor listed?          │  (modes + combinations)
            │    injection? -> TEST it    │  aireplay-ng --test (Mod 04)
            └──────────────┬──────────────┘
                           ▼
            ┌─────────────────────────────┐
            │ 5. VERDICT                  │  go / no-go + why
            │    + vuln lookup on fw ver  │
            └─────────────────────────────┘
```

Every later technique is one box of this flow. The discipline is to never skip a
box: an adapter that passes 1–3 can still fail 4 (Intel cards: monitor yes,
injection no), and a device can pass 4's `iw phy` yet fail the real injection
test. Determination ends at a *verdict*, not at an ID.

### Technique 2 — Identify and find the driver without touching hardware

You are on a remote host over SSH, or a VM, and cannot replug anything. Two
layers of evidence:

**Convenience layer** (if usbutils present):

```
$ lsusb -t
/:  Bus 01.Port 1: Dev 1, Class=root_hub, Driver=xhci_hcd/8p, 480M
    |__ Port 4: Dev 6, If 0, Class=Vendor Specific, Driver=ath9k_htc, 480M

$ usb-devices | grep -A1 -i 'ProdID=9271'
P:  Vendor=0cf3 ProdID=9271 Rev=01.08
...
I:  If#=0x0 Alt= 0 #EPs= 5 Cls=ff(vend.) ... Driver=ath9k_htc
```

**Truth layer** (always available, even on a minimal box):

```
# Which driver is actually bound to the netdev?
$ basename "$(readlink -f /sys/class/net/wlan0/device/driver)"
ath9k_htc

# What is the device identity, and why did that driver match?
$ cat /sys/class/net/wlan0/device/modalias
usb:v0CF3p9271d0108dcFFdscFFdpFFicFFiscFFipFFin00
$ grep -E 'DRIVER|PRODUCT' /sys/class/net/wlan0/device/uevent
DRIVER=ath9k_htc
PRODUCT=cf3/9271/108
```

`PRODUCT=cf3/9271/108` is the USB vendor/product/bcdDevice in hex — i.e. the same
`0cf3:9271` you would read from `lsusb`, obtained with nothing but `cat`. For a
PCI card the identity lives in `/sys/class/net/<if>/device/{vendor,device}` and
the driver symlink points into `.../bus/pci/drivers/iwlwifi`.

### Technique 3 — Confirm driver provenance (in-tree / SoftMAC / out-of-tree)

```
$ modinfo ath9k_htc | grep -E 'filename|intree|license'
filename:       /lib/modules/6.12.0-kali1-amd64/kernel/drivers/net/wireless/ath/ath9k/ath9k_htc.ko.xz
intree:         Y
license:        Dual BSD/GPL
```

`intree: Y` and a path under `kernel/drivers/net/wireless/` = shipped with the
kernel. Contrast an out-of-tree Realtek driver:

```
$ modinfo 8812au | grep -E 'filename|intree|version'
filename:       /lib/modules/6.12.0-kali1-amd64/updates/dkms/8812au.ko
version:        5.13.6
```

No `intree:` field and a path under `updates/dkms/` = an out-of-tree DKMS driver.
When it loads, the kernel is tainted — visible in `dmesg`:

```
$ dmesg | grep -i taint
... module verification failed: signature and/or required key missing - tainting kernel
```

To confirm a SoftMAC driver registers with mac80211, check it depends on the
`mac80211`/`cfg80211` modules:

```
$ modinfo ath9k_htc | grep ^depends
depends:        mac80211,ath9k_common,ath,cfg80211,ath9k_hw
```

`mac80211` in `depends:` is a strong SoftMAC signal. A FullMAC driver
(`brcmfmac`) depends on `cfg80211` but **not** `mac80211`.

### Technique 4 — Confirm firmware loaded and read its version

```
# Watch a USB adapter bind and load firmware (replug, or read the buffer):
$ dmesg | grep -iE 'ath9k_htc|firmware'
usb 1-6: New USB device found, idVendor=0cf3, idProduct=9271
ath9k_htc 1-6:1.0: ath9k_htc: Firmware htc_9271-1.4.0.fw requested
ath9k_htc 1-6:1.0: ath9k_htc: Transferred FW: htc_9271-1.4.0.fw, size: 51272
ieee80211 phy0: Atheros AR9271 Rev:1

# Cross-check the running version:
$ ethtool -i wlan0 | grep firmware
firmware-version: 1.4
```

For `iwlwifi` the version string is long and specific (it is the exact `.ucode`
build, which is what you would check against a Kr00k/FragAttacks fix level):

```
$ ethtool -i wlp0s20f3 | grep firmware
firmware-version: 83.e85e5cd6.0 ty-a0-gf-a0-83.ucode
```

Failure signature to recognise instantly:

```
$ dmesg | grep -i firmware
mt76x2u 1-2:1.0: Direct firmware load for mediatek/mt7662.bin failed with error -2
mt76x2u: probe of 1-2:1.0 failed with error -2
```

`-2` = file missing. The driver bound (step 2 passed) but step 3 failed, so no
phy and no interface appear. Fix: install the firmware package, replug.

### Technique 5 — Decide capability from `iw phy`, then test

Capability reading is Module 04 territory; the determination addition is to
**combine the `iw phy` result with the chipset/driver map** so you have an
expectation before you test. The section that matters:

```
$ iw phy phy0 info
Wiphy phy0
    Supported interface modes:
         * managed
         * AP
         * monitor          <-- monitor supported
         * mesh point
    valid interface combinations:
         * #{ managed } <= 2048, #{ AP } <= 8, #{ monitor } <= 1, ...
```

- `monitor` under "Supported interface modes" → a monitor interface can be
  created. Absent → this device will not do monitor mode under this driver.
- The "valid interface combinations" block tells you how many monitor vifs and
  whether you can run monitor *alongside* managed.
- **`iw phy` never proves injection.** Combine the map (e.g. "`iwlwifi` → expect
  no injection") with the empirical `aireplay-ng --test` from Module 04. The map
  sets the expectation; the test is the verdict.

### Technique 6 — Map the determined device to a vulnerability

Once you have {chipset, driver, firmware-version} the lookup is mechanical:

```
Determined: Broadcom BCM43430/1, driver brcmfmac, firmware-version 7.45.98.x
  → FullMAC Broadcom family → in scope for Kr00k (CVE-2019-15126) class.
  → Exposure decided by firmware-version: compare against vendor's fixed build.
  → Confirm, do not assume: a device can run patched firmware on a vulnerable chip.
```

As a defender you would record the chipset/firmware of each managed device and
check it against the fixed versions. As an attacker you note that the *field that
matters* is almost always the firmware version, which you read with
`ethtool -i`/`dmesg` — the very outputs this module determines.

## Tools reference

| Tool (package) | Purpose | Key flags / paths | One-line example |
|----------------|---------|-------------------|------------------|
| `lsusb` (usbutils 017) | USB identity + tree | `-t`, `-d vend:prod`, `-v` | `lsusb -t` |
| `usb-devices` (usbutils) | Per-interface **driver** binding | (no flags) | `usb-devices` |
| `lspci` (pciutils 3.13) | PCI identity + driver | `-nnk` | `lspci -nnk \| grep -iA3 net` |
| `ethtool` (ethtool 6.11) | Driver + firmware of an iface | `-i` | `ethtool -i wlan0` |
| `modinfo` (kmod) | Module metadata | `intree`, `firmware`, `depends`, `filename` | `modinfo ath9k_htc` |
| `/sys` (sysfs) | Kernel's own truth | `net/<if>/device/{driver,modalias,uevent}`, `class/ieee80211/phyN` | `readlink -f /sys/class/net/wlan0/device/driver` |
| `dmesg` (util-linux) | Bind + firmware-load log | `-w`, `-T`, grep driver name | `dmesg \| grep -i firmware` |
| `iw` (iw 6.9) | phy/capability | `phy <p> info`, `dev` | `iw phy phy0 info` |
| `aireplay-ng` (aircrack-ng 1.7) | **Prove** injection (Mod 04) | `-9`/`--test` | `aireplay-ng --test wlan0mon` |
| `rfkill` (util-linux 2.40) | Radio soft/hard block | `list` | `rfkill list` |

## Common pitfalls

- **Stopping at the ID.** Reading `0cf3:9271` is step 1 of 5. A chipset name is
  not a verdict; finish the procedure through capability.
- **Trusting `ethtool -i` over the sysfs binding.** They usually agree, but the
  `device/driver` symlink is the literal binding; prefer it when they differ or
  when `ethtool` is unavailable.
- **Forgetting the out-of-tree / DKMS fragility.** An adapter that only injects
  via an out-of-tree driver will silently stop working after a kernel upgrade
  until DKMS rebuilds. Determine `intree:` state *before* you depend on it.
- **Confusing "monitor listed" with "injection works".** `iw phy` says nothing
  about transmit. Always finish with the empirical test (Module 04).
- **Reading a stale `dmesg`.** The firmware/bind lines you want may have scrolled
  out of the ring buffer. Replug the adapter (USB) and `dmesg -w`, or use
  `journalctl -k -b` for the whole boot.
- **Assuming firmware version = chip = patched.** A chip in a vulnerable family
  may run fixed firmware, or vice versa. The version string is the deciding
  field; read it, don't infer it.
- **Product-name reasoning.** "TL-WN722N", "AWUS036..." etc. map to multiple
  different chipsets across revisions. Only the vendor:product ID (or sysfs
  modalias) is authoritative.

## Detection and mitigation

This is largely a capability/setup module — the determination reads themselves
are **local and passive** (they query the kernel; they transmit nothing over the
air and leave no wireless signature). Honest notes on what *is* observable:

- **On the host**, plugging in an adapter and loading its driver is logged:
  `dmesg`/`journalctl -k` record the USB enumeration, driver bind and firmware
  load; `udev`/auditd rules can alert on new Wi-Fi device insertion. On a managed
  endpoint, an unexpected USB Wi-Fi adapter appearing is a reasonable detection.
- **Over the air**, determination is silent, but the *next* step it enables is
  not: switching to monitor mode is passive, while the injection test and any
  active attack transmit frames a WIDS/WIPS can see (Module 04's detection
  section covers the deauth/probe-storm tells).
- **The defensive payoff of determination itself** is firmware hygiene: a
  defender who fingerprints the chipset + firmware of every wireless device can
  cross-reference it against known chipset/firmware vulnerabilities (Kr00k,
  Broadpwn, FragAttacks) and patch or retire exposed devices. You cannot defend
  a firmware bug you have not identified.
- **Mitigation for the attacks this capability unlocks** remains WPA3 with
  **802.11w / PMF** (signs management frames, defeating the forged-deauth path),
  plus keeping driver/firmware patched to the versions that fix the CVE classes
  above.

## Key takeaways

- Determination is a **5-step procedure** — identity → driver → firmware →
  capability → verdict — not a single lookup. Never stop at the chipset name.
- The **`/sys` tree is the source of truth**: `device/driver`, `device/modalias`
  and `device/uevent` identify an adapter and its bound driver with nothing but
  `cat`/`readlink`, even on a box with no `lsusb`/`iw`.
- Classify the driver as **in-tree SoftMAC** (best for attacks), **in-tree
  FullMAC** (poor), or **out-of-tree vendor/DKMS** (capable but fragile) using
  `modinfo` (`intree:`, path, `depends: mac80211`).
- The **firmware version** is the field that decides firmware-level
  vulnerability — read it with `ethtool -i`/`dmesg`; it is the lookup key for
  Kr00k/Broadpwn/FragAttacks exposure, offensively and defensively.
- `iw phy` shows whether **monitor** is supported; only `aireplay-ng --test`
  proves **injection**. Use the chipset/driver map to set your expectation, the
  test to confirm it.
- For OSWP, prefer a mac80211/SoftMAC, ideally in-tree, known-good chipset
  (AR9271/RT5370/MT7612U/MT7921, or out-of-tree RTL8812AU for dual-band); don't
  rely on Intel `iwlwifi` or Broadcom `brcmfmac` for injection.

## Further reading

- Linux Wireless wiki — drivers, supported devices, `iw` —
  https://wireless.wiki.kernel.org/
- sysfs rules / `/sys/class/net` and `ieee80211` docs (kernel ABI) —
  https://www.kernel.org/doc/html/latest/admin-guide/abi.html
- usbutils (`lsusb`, `usb-devices`) documentation —
  https://github.com/gregkh/usbutils
- Kr00k (CVE-2019-15126), ESET research write-up — https://www.eset.com/ and
  https://nvd.nist.gov/vuln/detail/CVE-2019-15126
- Broadpwn (CVE-2017-9417) — https://nvd.nist.gov/vuln/detail/CVE-2017-9417
- FragAttacks (Vanhoef, 2021) — https://www.fragattacks.com/ (CVE-2020-24586/
  24587/24588 and per-driver CVEs)
- rtlwifi P2P overflow (CVE-2019-17666) —
  https://nvd.nist.gov/vuln/detail/CVE-2019-17666
- Aircrack-ng documentation (injection test, airmon-ng) —
  https://www.aircrack-ng.org/documentation.html
- MITRE ATT&CK: T1200 (Hardware Additions), T1040 (Network Sniffing) —
  https://attack.mitre.org/
- PEN-210 Module 04 (Linux Wireless Tools, Drivers, and Stacks) — the stack and
  monitor/injection mechanics this module builds on.
