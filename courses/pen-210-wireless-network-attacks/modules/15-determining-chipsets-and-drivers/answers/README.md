# Answers: Determining Chipsets and Drivers

Course: PEN-210 (OSWP), Module 15

Worked solutions for `lab/README.md`. All values come from the offline
`fixtures/` harness; commands below assume you are in
`.../modules/15-determining-chipsets-and-drivers/lab/fixtures`. Try each
exercise before reading its solution.

---

## Exercise 1 — Identity and driver from `alpha`

```
$ ./fixtures.sh alpha lsusb
Bus 001 Device 006: ID 0cf3:9271 Qualcomm Atheros Communications, Inc. AR9271 802.11n
```

- **Identity:** `0cf3:9271` (`idVendor=0cf3` Qualcomm Atheros, `idProduct=9271`).
- **Chipset:** Atheros **AR9271** (2.4 GHz 802.11n).
- **Driver — source 1** (`usb-devices`, the per-interface binding):

  ```
  $ ./fixtures.sh alpha usb-devices | grep Driver
  I:  If#=0x0 Alt= 0 #EPs= 6 ... Driver=ath9k_htc
  ```

- **Driver — source 2** (`ethtool -i`):

  ```
  $ ./fixtures.sh alpha ethtool | head -1
  driver: ath9k_htc
  ```

  (A third source, the sysfs binding, also agrees — see Exercise 6 style:
  `readlink .../device/driver` → `ath9k_htc`.)

**Answer:** `0cf3:9271`, chipset **AR9271**, driver **`ath9k_htc`**, confirmed by
`usb-devices` and `ethtool -i` (and sysfs), all agreeing. The `lsusb-t` and
`dmesg` sections show the same.

---

## Exercise 2 — Driver provenance across all four

Read each `modinfo` section (and `charlie`'s `dmesg` for the taint line).

| Adapter | Driver | Provenance | Proof quoted |
|---------|--------|------------|--------------|
| `alpha` | `ath9k_htc` | **In-tree, mac80211 / SoftMAC** | `intree: Y`; path `kernel/drivers/net/wireless/ath/...`; `depends: mac80211,...` |
| `bravo` | `iwlwifi` | **In-tree, mac80211 / SoftMAC** | `intree: Y`; path `kernel/drivers/net/wireless/intel/iwlwifi/...` |
| `charlie` | `8812au` | **Out-of-tree vendor (DKMS)** | **no** `intree:` field; path `updates/dkms/8812au.ko`; `dmesg`: "loading out-of-tree module taints kernel" |
| `delta` | `brcmfmac` | **In-tree, FullMAC** | `intree: Y`; `depends: cfg80211,brcmutil` (**no** `mac80211`); description: "fullmac driver" |

Notes on the two subtle ones:

- **`charlie` is the out-of-tree one.** The absence of an `intree:` line, the
  `updates/dkms/` path, and the explicit kernel-taint message in `dmesg` are
  three independent tells. This is the adapter that will stop working after a
  kernel upgrade until DKMS rebuilds it.
- **`delta` is the in-tree FullMAC one.** Its `modinfo` `depends:` lists
  `cfg80211` but **not** `mac80211`, and the description literally says "fullmac
  driver" — the MAC runs in the chip's firmware, not in host mac80211.
- `bravo` (`iwlwifi`) is in-tree and SoftMAC (mac80211-based). A fair caveat:
  the base `iwlwifi.ko` lists only `cfg80211` in `depends:` because mac80211 is
  pulled in by its op-mode module (`iwlmvm`). You classify it SoftMAC from the
  chipset/driver map, not from this one `depends` line.

---

## Exercise 3 — Extract a specific firmware value

**`alpha`:**

```
$ ./fixtures.sh alpha dmesg | grep -i firmware
usb 1-4: ath9k_htc: Firmware htc_9271-1.4.0.fw requested
usb 1-4: ath9k_htc: Transferred FW: htc_9271-1.4.0.fw, size: 51272
$ ./fixtures.sh alpha ethtool | grep firmware
firmware-version: 1.4
```

- Firmware **filename requested:** `htc_9271-1.4.0.fw`.
- Firmware **version** (`ethtool -i`): **`1.4`**.

**`delta`:**

```
$ ./fixtures.sh delta ethtool | grep firmware
firmware-version: 01-abcd1234
$ ./fixtures.sh delta dmesg | grep -i 'version'
brcmfmac: brcmf_c_preinit_dcmds: Firmware: BCM43430/1 wl0: Jan 30 2023 20:10:33 version 7.45.98.120 (test) FWID 01-abcd1234
```

- Full firmware **version string:** **`7.45.98.120`**.
- You had to read the **`dmesg`** section. `ethtool -i` reported only the FWID
  (`01-abcd1234`), which is an identifier, not the dotted build number — so
  `ethtool` alone was **not** enough to pin the version that a vulnerability
  lookup needs.

---

## Exercise 4 — Capability from `iw phy`

**`bravo`:**

```
$ ./fixtures.sh bravo iw-phy
...
	Supported interface modes:
		 * managed
		 * monitor         <-- proof
...
	valid interface combinations:
		 * #{ managed } <= 1, #{ AP, P2P-client, P2P-GO } <= 1,
		   #{ monitor } <= 1, ...
```

- Monitor: **Yes** — the `* monitor` line under "Supported interface modes."
- Max simultaneous monitor interfaces: **1** (`#{ monitor } <= 1`).
- Why injection is not settled: `iw phy` lists only which interface *modes* the
  driver can create; it says nothing about whether the driver will *transmit*
  crafted frames. (And from the chipset map, Intel `iwlwifi` typically does
  monitor but **not** injection — reason to expect a negative when tested.)

**`delta`:**

```
$ ./fixtures.sh delta iw-phy
...
	Supported interface modes:
		 * managed
		 * AP
		 * P2P-client
		 * P2P-GO
		 * P2P-device
	valid interface combinations:
		 * #{ managed } <= 1, #{ AP } <= 1, #{ P2P-client, P2P-GO } <= 1, ...
```

- Monitor: **No** — there is no `* monitor` line, and `monitor` does not appear
  in any "valid interface combinations" entry.
- Max simultaneous monitor interfaces: **0** (monitor is not an allowed mode).
- Why injection is not settled: moot — without monitor mode you cannot even get
  to an injection test; and regardless, `iw phy` never reports transmit
  capability. (This FullMAC Broadcom part is a no-go for active attacks.)

---

## Exercise 5 — Map `delta` to a vulnerability class

From Exercises 2–4 you determined: Broadcom **BCM43430/1**, driver `brcmfmac`
(in-tree **FullMAC**), firmware version **7.45.98.120**.

1. **Vulnerability class:** Broadcom/Cypress **FullMAC firmware** issues — e.g.
   **Kr00k (CVE-2019-15126)** (all-zero temporal key leak) and the
   **Broadpwn (CVE-2017-9417)** firmware-RCE family. This chip family is exactly
   the kind these targeted.
2. **Deciding field:** the **firmware version** (`7.45.98.120`). Exposure is a
   version comparison against the vendor's fixed build — the chip family puts it
   *in scope*, the firmware version decides whether this unit is *actually*
   exposed.
3. **Where you read it:** the **`dmesg`** section (the
   `brcmf_c_preinit_dcmds ... version 7.45.98.120` line); `ethtool -i` gave only
   the FWID.

You are not asked to assert a definitive CVE match — only to identify the class,
the deciding field, and where it is read. (Honest caveat: a chip in a vulnerable
family may run patched firmware, so confirm against the vendor's fixed version
rather than assuming.)

---

## Exercise 6 — Identify from sysfs only (`charlie`)

```
$ ./fixtures.sh charlie sysfs
# readlink -f /sys/class/net/wlx00c0ca987654/device/driver
/sys/bus/usb/drivers/8812au
# cat /sys/class/net/wlx00c0ca987654/device/modalias
usb:v0BDAp8812d0200dc00dsc00dp00icFFiscFFipFFin00
# grep -E 'DRIVER|PRODUCT' /sys/class/net/wlx00c0ca987654/device/uevent
DRIVER=8812au
PRODUCT=bda/8812/200
# cat /sys/class/net/wlx00c0ca987654/phy80211/name
phy0
```

- **Driver:** `8812au` — the target of the `device/driver` symlink (and the
  `uevent` `DRIVER=` line).
- **Identity:** `PRODUCT=bda/8812/200` is vendor/product/bcdDevice in hex →
  vendor `0bda`, product `8812` → **`0bda:8812`** (Realtek RTL8812AU). The
  `modalias` says the same: `usb:v0BDAp8812...` → `v0BDA` = `0bda`, `p8812` =
  `8812`.
- **phy:** **`phy0`** (from `phy80211/name`).

All three came from sysfs alone — no `lsusb`/`lspci` needed, which is the point:
on a stripped-down host sysfs is always present and never lies about the binding.

**Own-gear check (if you did it):** your
`readlink -f /sys/class/net/<iface>/device/driver` basename should match the
`driver:` line of `ethtool -i <iface>`. If they differ, trust the sysfs symlink
(the literal binding).

---

## Exercise 7 — Capstone ranking for OSWP

Full procedure applied to all four, ranked best-first for an assessment that
needs monitor **and** injection:

| Rank | Adapter | Chipset | Driver | Provenance | Monitor | Injection (expectation) | Verdict |
|:----:|---------|---------|--------|------------|:-------:|-------------------------|---------|
| 1 | `alpha` | AR9271 | `ath9k_htc` | in-tree SoftMAC | Yes | **Yes** (classic AR9271) | **GO** — reliable 2.4 GHz, updates with the kernel |
| 2 | `charlie` | RTL8812AU | `8812au` | **out-of-tree DKMS** | Yes | **Yes** | **GO, with caveat** — dual-band 5 GHz, but DKMS driver breaks on kernel upgrades; rebuild/verify before exam day |
| 3 | `bravo` | AX210 | `iwlwifi` | in-tree SoftMAC | Yes | **No / limited** (Intel) | **LIMITED** — fine for capture/recon; cannot be relied on for deauth/replay |
| 4 | `delta` | BCM43430 | `brcmfmac` | in-tree **FullMAC** | **No** | No | **NO-GO** — no monitor, no injection without firmware patching (Nexmon) |

How each injection expectation would be **confirmed** (per Module 04): enable
monitor mode (`iw`/`airmon-ng`), tune to your own AP's channel, then
`sudo aireplay-ng --test <mon-iface>` and look for `Injection is working!`. The
`iw phy` map only sets the expectation; the test is the verdict.

This satisfies the success condition: the in-tree SoftMAC adapter (`alpha`) is
first, the in-tree FullMAC adapter (`delta`) is last, and the out-of-tree
adapter (`charlie`) is flagged for maintenance fragility despite being capable.

---

## Self-check quiz

1. In the determination procedure, which single step does `iw phy` *not* answer,
   and what does answer it?
2. You are on a minimal remote box with no `usbutils` or `iw`. Which two files
   under `/sys/class/net/<iface>/device/` give you the bound driver and the
   device identity?
3. `modinfo somedrv` shows no `intree:` field and a filename under
   `updates/dkms/`. What provenance is this, and what operational risk does it
   carry?
4. How do you tell an in-tree **FullMAC** driver from an in-tree **SoftMAC**
   driver using `modinfo` alone?
5. For firmware-level Wi-Fi vulnerabilities such as Kr00k, which determined
   value decides whether a specific device is exposed, and which command reveals
   it most reliably?
6. A driver binds (`dmesg` shows the module), but no `wlanX` interface ever
   appears and `dmesg` shows `failed with error -2`. What is the step-3 failure,
   and how do you fix it?
7. Your adapter's `iw phy info` lists `* monitor`. Can you conclude injection
   will work? What is the authoritative test?
8. Which chipset/driver combination from the fixtures would you put **first**
   for an OSWP assessment, and which **last**, and why in one phrase each?

### Quiz answers

1. **Injection (transmit capability).** `iw phy` only lists supported interface
   *modes* and combinations; it never reports whether crafted frames will
   transmit. Only an empirical `aireplay-ng --test` (Module 04) answers it.
2. **`device/driver`** (a symlink whose target's basename is the bound driver,
   e.g. `.../drivers/ath9k_htc`) and **`device/modalias`** (or `device/uevent`
   with `PRODUCT=`/`DRIVER=`) for the `vendor:product` identity.
3. **Out-of-tree vendor driver (installed via DKMS).** Risk: it is not shipped
   with the kernel, so a kernel upgrade breaks it until DKMS rebuilds the module;
   loading it also taints the kernel. Verify it still loads before you depend on
   it.
4. The **`depends:`** line: a SoftMAC driver depends on **`mac80211`**
   (plus `cfg80211`); an in-tree FullMAC driver depends on **`cfg80211`** but
   **not** `mac80211` (its MLME runs in firmware). The description often says
   "fullmac" too.
5. The **firmware version** (e.g. `delta`'s `7.45.98.120`). Read it from
   **`dmesg`** (the driver's firmware/version line) or `ethtool -i`; note that
   for some drivers `ethtool` shows only an FWID, so `dmesg` is the reliable
   source of the comparable build number.
6. The **firmware-load step failed** — the driver requested a firmware blob that
   is missing (`-2` = `-ENOENT`). Fix by installing the correct `firmware-*`
   package so the file exists under `/lib/firmware/`, then replug / reload.
7. **No.** `* monitor` means monitor mode is supported, nothing about transmit.
   The authoritative test is `sudo aireplay-ng --test <mon-iface>` against your
   own AP, looking for `Injection is working!`.
8. **First: `alpha`** (Atheros AR9271 / `ath9k_htc`) — in-tree SoftMAC with
   reliable monitor + injection. **Last: `delta`** (Broadcom BCM43430 /
   `brcmfmac`) — in-tree FullMAC with no monitor mode and no injection.
