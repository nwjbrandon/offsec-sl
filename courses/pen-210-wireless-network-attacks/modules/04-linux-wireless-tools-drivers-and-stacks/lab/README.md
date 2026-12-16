# Lab: Linux Wireless Tools, Drivers, and Stacks

Course: PEN-210 (OSWP), Module 04

## Goal

Identify a Wi-Fi chipset and its driver from kernel output alone, read device
capabilities to decide whether monitor mode and injection are possible, then —
on capable hardware you own — actually enable monitor mode and prove injection.
Exercises are ordered easy to hard; the last one combines the whole workflow.

## What needs hardware, and what does not

This topic is partly hardware-dependent. The lab is split so you can complete
most of it with **no special adapter**:

- **Offline (any Linux box, no capable adapter):** Exercises 1, 2, 3, 6a. These
  use the provided sample outputs in `samples/` and your machine's existing
  radio (even a non-injecting laptop card).
- **Capable-hardware only:** Exercises 4, 5, 6b. These need a Wi-Fi adapter that
  **you own** and that supports monitor mode and injection — e.g. a SoftMAC
  adapter on `ath9k_htc` (Atheros **AR9271**), `rt2800usb` (Ralink **RT3070/
  RT5370**), `mt76x2u` (MediaTek **MT7612U**), or `rtl8812au` (Realtek
  **RTL8812AU**, out-of-tree driver). A laptop Intel (`iwlwifi`) card can do
  Exercise 4 (monitor) but usually fails Exercise 5 (injection) — that failure
  is itself a valid, reportable result.

If you have no capable adapter at all, do the offline exercises and Exercise 6a;
you will still exercise every *reading and reasoning* skill the module teaches.

## Requirements

- Linux (reference: **Kali Linux 2025.3**, kernel **6.12 LTS**) — a VM is fine
  for the offline exercises; for Exercises 4–5 you need **USB passthrough to the
  VM** or a bare-metal Linux host, because monitor mode needs direct device
  access.
- Packages (pinned reference versions — any close version is fine):
  `iw` 6.9, `aircrack-ng` 1.7, `wireless-tools` 30~pre9, `iproute2` 6.11,
  `util-linux` 2.40 (`rfkill`), `ethtool` 6.11, `usbutils` 017, `pciutils` 3.13,
  `kmod` (`modinfo`/`lsmod`).
  - Install on Kali/Debian: `sudo apt install iw aircrack-ng wireless-tools iproute2 util-linux ethtool usbutils pciutils kmod`
- `sudo`/root for mode changes, injection and `dmesg`.
- Sample files provided in `samples/` (used offline).

### Legal and safety

- **Your own equipment only.** Exercises 4–6 run against **your own AP** and
  **your own adapter**, on a band/channel you control. Do not point monitor
  capture, injection tests or any active step at networks you do not own or lack
  written authorisation to test. Injection is transmit activity and is
  detectable.
- Enabling monitor mode drops your Wi-Fi connectivity. Have a wired path or a
  second adapter if you need to stay online.

## Setup

```
cd courses/pen-210-wireless-network-attacks/modules/04-linux-wireless-tools-drivers-and-stacks/lab
ls samples/            # sample_lspci.txt  sample_iw_phy_info.txt  sample_lsusb_dmesg.txt
```

For the hardware exercises, plug in **your** adapter and note its interface name:

```
iw dev
```

### Diagram

```
  OFFLINE track                         HARDWARE track (your own gear)
  -------------                         -----------------------------
  samples/*.txt  --> grep/read          your adapter --> iw/lsusb/ethtool
       |                                      |
       v                                      v
  report chipset/driver,              enable monitor (iw / airmon-ng),
  read capability                     set channel, aireplay-ng --test
                                            |
                                            v
                                     your own AP answers probes
```

## Exercises

### Exercise 1 — Map a chipset to its driver from a sample (offline)

Open `samples/sample_lspci.txt` and `samples/sample_lsusb_dmesg.txt`.

For **each** sample device, determine the vendor:product (or PCI) ID, the
chipset name, and the kernel driver that bound to it.

**Success condition:** You can state, for the PCI sample, the chipset model and
the exact `Kernel driver in use` string; and for the USB sample, the
4-hex-digit `idVendor:idProduct` and the driver name that appears in the
`renamed from wlan0` / bind line of `dmesg`.

### Exercise 2 — Read capability from `iw phy` output (offline)

Open `samples/sample_iw_phy_info.txt`.

**Success condition:** State (a) whether this device supports **monitor** mode,
quoting the exact line that proves it; (b) the maximum number of simultaneous
monitor interfaces allowed by the "valid interface combinations" block; and
(c) in one sentence, why this output alone does **not** let you conclude that
frame injection will work.

### Exercise 3 — Inventory your own machine's radio (offline)

On your own Linux host (any radio, even a non-capable laptop card), without
changing any mode:

1. Find your phy and interface name.
2. Identify your adapter's chipset, driver and firmware version from the kernel.
3. Check whether `rfkill` is blocking the radio.

**Success condition:** Produce a four-line report containing: your interface
name, your driver (as reported by `ethtool -i`), your firmware version, and the
`Soft blocked` state from `rfkill list`. All four values must come from tool
output, not guesswork.

### Exercise 4 — Enable monitor mode on your adapter (capable hardware)

Using **your own** capable adapter, bring it into monitor mode. Do it **twice**:
once with the `iw` route (down → set type monitor → up) and once with the
`airmon-ng` route. Set the interface to channel 6 each time.

**Success condition:** `iw dev <iface> info` reports `type monitor` **and** the
channel you set, for both methods. Record the interface name each method
produced (they differ: `iw` keeps `wlan0`; `airmon-ng` creates `wlan0mon`).

### Exercise 5 — Prove injection against your own AP (capable hardware)

With your adapter in monitor mode and tuned to the channel of **your own** AP,
run the aircrack-ng injection self-test.

**Success condition:** Capture the test output showing either
`Injection is working!` with a non-zero directed-probe success rate from your
own AP's BSSID, **or** a clear negative result. Either outcome passes the
exercise *as long as you correctly report which it was and why* (e.g. "iwlwifi,
monitor OK, injection not supported").

### Exercise 6 — Full triage workflow

**6a (offline, any machine):** You are handed the USB device in
`samples/sample_lsusb_dmesg.txt`. Write a 3-step go/no-go triage: (1) the single
command that identifies it, (2) the chipset+driver you'd record, and (3) your
verdict on whether it is worth using for an OSWP-style assessment, with a
one-line justification referencing SoftMAC/injection support.

**6b (capable hardware):** Starting from a freshly plugged-in adapter, perform
the complete bring-up from scratch and end in a verified attack-ready state:
identify chipset/driver → clear `rfkill` → stop interfering services → enable
monitor mode → set your AP's channel → confirm injection → then **tear down**
and restore normal managed connectivity.

**Success condition:** A single terminal transcript that shows, in order: the
chipset identification, `Soft blocked: no`, `type monitor`, the correct channel,
`Injection is working!` (or a correctly-explained negative), and finally the
interface back in `type managed` with connectivity restored.

## Teardown / reset

Return the adapter to normal and restart networking:

```
# If you used airmon-ng:
sudo airmon-ng stop wlan0mon

# If you used iw directly:
sudo ip link set wlan0 down
sudo iw dev wlan0 set type managed
sudo ip link set wlan0 up

# Restore the services airmon-ng check kill stopped:
sudo systemctl start NetworkManager
# (and wpa_supplicant if it was managing your link)

# Verify you are back to a client interface:
iw dev wlan0 info | grep type      # -> type managed
```

No containers or VMs are created by this lab, so there is nothing else to
destroy. The `samples/` files are read-only references — leave them in place.
