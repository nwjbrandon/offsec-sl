# Linux Wireless Tools, Drivers, and Stacks

Course: PEN-210 (OSWP), Module 04 · Level 200

> Everything you do in the rest of PEN-210 — capturing frames, deauthenticating
> clients, cracking handshakes, standing up a rogue AP — depends on one thing
> working first: a Linux adapter that will sit in **monitor mode** and, for the
> active attacks, **inject** frames. This module explains the Linux wireless
> stack that makes that possible, the drivers and firmware underneath it, and
> the tools you use to identify a chipset and prove it is capable before you
> waste an evening on an adapter that was never going to work.

## Learning objectives

By the end of this module you will be able to:

1. Describe the layers of the Linux wireless stack (nl80211, cfg80211,
   mac80211) and explain where a SoftMAC driver differs from a FullMAC driver.
2. Distinguish the 802.11 interface operating modes (managed, monitor, AP,
   ad-hoc/IBSS, mesh) and state what each is used for in a wireless assessment.
3. Identify the chipset, kernel driver and firmware behind any Wi-Fi adapter —
   USB or PCIe — using `lsusb`, `lspci`, `ethtool`, `modinfo` and `dmesg`, even
   when you cannot physically inspect the hardware.
4. Read `iw list` / `iw phy info` output and decide whether a device supports
   monitor mode and frame injection.
5. Enable monitor mode with both `iw` and `airmon-ng`, clear an `rfkill` block,
   and confirm injection with `aireplay-ng --test`.
6. Recognise example chipsets/drivers that do and do not support monitor mode
   and injection, and explain the defensive signals these operations leave.

## Background

### Where the wireless stack sits

A modern Linux system talks to a Wi-Fi radio through a layered stack. From the
top (your shell) down to the antenna:

```
  +-----------------------------------------------------------+
  | Userspace tools                                           |
  |   iw · wpa_supplicant · hostapd · NetworkManager          |
  |   airmon-ng / aireplay-ng · iproute2 (ip) · rfkill        |
  +----------------------------+------------------------------+
                               |  nl80211  (netlink / generic netlink)
  - - - - - - - - - - - - - - -|- - - - - - - - - - - - - - - - - -  user / kernel boundary
                               v
  +-----------------------------------------------------------+
  | cfg80211      (kernel 802.11 configuration layer)         |
  |   - single API every modern Wi-Fi driver registers with   |
  |   - enforces the regulatory domain (allowed channels/power)|
  +----------------+------------------------+-----------------+
                   |                        |
                   v                        v
  +---------------------------+   +---------------------------+
  | mac80211                  |   | (driver talks to cfg80211 |
  |  SoftMAC framework:       |   |  directly)                |
  |  MLME runs on the host    |   |  FullMAC: MLME runs in     |
  |  ath9k, rt2800usb, mt76,  |   |  the device firmware       |
  |  rtl8187, iwlwifi, ...    |   |  brcmfmac, many QCA, ...   |
  +-------------+-------------+   +-------------+-------------+
                |                               |
                v                               v
  +-----------------------------------------------------------+
  | Device driver + firmware  ->  Wi-Fi chipset  ->  antenna  |
  +-----------------------------------------------------------+
```

The pieces, precisely:

- **nl80211** is the *userspace API*. It is a Generic Netlink family: `iw`,
  `wpa_supplicant`, `hostapd` and NetworkManager send nl80211 commands to the
  kernel and receive events back. It replaced the old ioctl-based **Wireless
  Extensions (WEXT)** that `iwconfig`/`iwlist` used. `iwconfig` still works on
  many drivers through a compatibility shim, but it cannot express most modern
  features — treat it as read-only nostalgia, not your primary tool.

- **cfg80211** is the *kernel configuration layer*. Every current in-tree Wi-Fi
  driver registers a `wiphy` (a "phy", e.g. `phy0`) with cfg80211. It is also
  where the **regulatory domain** lives — the country setting that decides which
  channels, and what transmit power, are legal. If a channel looks "missing"
  from `iw list`, the regulatory domain is the first suspect.

- **mac80211** is a *framework for SoftMAC devices*. In a **SoftMAC** design the
  MAC Layer Management Entity (MLME) — association, authentication, beaconing,
  retries, rate control — runs in host software, inside mac80211. SoftMAC drivers
  (`ath9k`, `rt2800usb`, `mt76`, `rtl8187`, and largely `iwlwifi`) plug into
  mac80211, which in turn registers with cfg80211. Because the host controls the
  MAC, SoftMAC devices are the ones that generally do monitor mode and injection
  well.

- **FullMAC** devices run the MLME *inside the chip's firmware*. Their drivers
  (e.g. `brcmfmac` for many Broadcom parts, including the Raspberry Pi's onboard
  radio) talk to cfg80211 directly and bypass mac80211. The firmware, not Linux,
  decides what the radio will do — which is why FullMAC parts frequently refuse
  monitor mode or injection unless someone has patched the firmware (the Nexmon
  project being the well-known example for Broadcom).

> **Rule of thumb for an assessment:** a SoftMAC adapter on a mature mac80211
> driver is what you want. "Is it mac80211/SoftMAC?" is a better first question
> than the brand on the box.

### Firmware

Many chipsets need a binary **firmware** blob loaded at driver initialisation
(`iwlwifi`, `mt76`, `ath9k_htc`, `rtl8xxxu`-family parts, etc.). On Debian/Kali
these live under `/lib/firmware/` and ship in packages such as `firmware-iwlwifi`,
`firmware-ath9k-htc`, `firmware-misc-nonfree`, `firmware-realtek`. A missing
firmware file is a classic failure: the driver binds, the interface never
appears, and `dmesg` says something like `failed to load firmware ... -2`.

### Interface operating modes

802.11 interfaces can run in several modes; cfg80211 reports which ones a device
supports under "Supported interface modes" in `iw list`.

| Mode | Also called | What it does | Used in PEN-210 for |
|------|-------------|--------------|---------------------|
| **Managed** | station, STA, client | Associates to an AP as a normal client | Normal connectivity; manual connections (Mod 16) |
| **Monitor** | RFMON, promiscuous | Receives *all* 802.11 frames on a channel, with a radiotap header, without associating | Capturing handshakes, recon (Mod 05, 07, 14) |
| **AP** | master | Acts as an access point (with `hostapd`) | Rogue APs, evil twin (Mod 10, 12) |
| **Ad-hoc** | IBSS | Peer-to-peer, no AP | Rare |
| **Mesh** | 802.11s | Self-forming mesh | Rare |

**Managed vs monitor** is the distinction that matters most here. In managed
mode the card only hands up frames addressed to it (or broadcast), after
association, and strips the 802.11 header. In **monitor mode** the card tunes to
a channel and delivers *every* frame it hears — beacons, probes, data, control
and management frames from any BSS — each prefixed with a **radiotap** header
carrying metadata (channel, signal, rate). Monitor mode is passive *receive*.

**Injection** is a separate capability: the ability to *transmit* arbitrary,
crafted frames (deauth, fake auth, ARP replay) while in monitor mode. A device
can support monitor mode for capture yet refuse injection — and whether injection
works depends on the driver as much as the silicon. You verify injection
empirically with `aireplay-ng --test`; you never assume it.

### How adapters are named

- A radio is a **phy** (`phy0`, `phy1` …) — this is the cfg80211 wiphy.
- A phy exposes one or more **netdev interfaces** (`wlan0`, `wlp3s0`, or a
  monitor interface like `mon0` / `wlan0mon`).
- Modern Linux uses **predictable interface names** (`wlp3s0` = wlan, PCI bus 3
  slot 0; `wlx00c0ca123456` = wlan, USB, with the MAC). PEN-210 text generally
  uses the classic `wlan0`; yours may differ — read `iw dev` and use what you see.

## Technique walkthroughs

The reference environment for the pinned commands below is **Kali Linux 2025.3**
on a **6.12 LTS kernel**, with: `iw` **6.9**, aircrack-ng **1.7**,
wireless-tools (`iwconfig`) **30~pre9-16**, iproute2 (`ip`) **6.11**, `rfkill`
from util-linux **2.40**, `ethtool` **6.11**, usbutils (`lsusb`) **017**,
pciutils (`lspci`) **3.13**. Exact point versions are not critical; the
behaviour has been stable for years, but pinning keeps output reproducible.

### Technique 1 — Enumerate what the kernel already knows

Start by asking the stack what it sees. No special privileges needed for reads.

```
$ iw dev
phy#0
	Interface wlan0
		ifindex 4
		wdev 0x1
		addr 00:c0:ca:11:22:33
		type managed
		txpower 20.00 dBm
```

`type managed` is your current mode. `phy#0` is the radio. Pair this with the
link layer view from iproute2:

```
$ ip link show wlan0
4: wlan0: <BROADCAST,MULTICAST> mtu 1500 qdisc noop state DOWN mode DEFAULT ...
    link/ether 00:c0:ca:11:22:33 brd ff:ff:ff:ff:ff:ff
```

`state DOWN` / no `UP` flag means the interface is administratively down — you
bring it up with `ip link set wlan0 up`. (`iwconfig` with no arguments gives a
legacy one-screen summary of ESSID and mode, but prefer `iw`.)

### Technique 2 — Identify the chipset, driver and firmware

You can determine the chipset and driver **without opening the case** — purely
from what the kernel reports. This is a graded skill in wireless work because
you often buy or inherit an adapter whose box lies about what is inside.

**USB adapters** — read the USB vendor:product ID:

```
$ lsusb
Bus 001 Device 005: ID 0cf3:9271 Qualcomm Atheros Communications AR9271 802.11n
```

`0cf3:9271` is the identity that matters. `0cf3` is the vendor (Qualcomm
Atheros), `9271` the product (the **AR9271** chipset — the radio in the
original TP-Link TL-WN722N v1 and many "hacker" dongles). `usb-devices` or
`lsusb -t` show the driver bound to each USB interface.

**PCI/PCIe adapters** — `lspci` with `-nnk` shows the numeric IDs *and* the
kernel driver in use:

```
$ lspci -nnk | grep -A3 -i network
03:00.0 Network controller [0280]: Intel Corporation Wi-Fi 6 AX200 [8086:2723] (rev 1a)
	Subsystem: Intel Corporation Wi-Fi 6 AX200 [8086:0084]
	Kernel driver in use: iwlwifi
	Kernel modules: iwlwifi
```

`8086:2723` = Intel AX200, driver **iwlwifi**.

**Driver and firmware version** from the interface itself:

```
$ ethtool -i wlan0
driver: ath9k_htc
version: 6.12.0-kali1-amd64
firmware-version: 1.4
bus-info: 1-5:1.0
```

**Confirm the module and its options** with `modinfo`, and see it loaded with
`lsmod`:

```
$ modinfo ath9k_htc | head -n 5
filename:       /lib/firmware/.../ath9k_htc.ko.xz
firmware:       ath9k_htc/htc_9271-1.4.0.fw
license:        Dual BSD/GPL
description:    Atheros driver 802.11n HTC based wireless devices
```

**Watch the driver bind in real time** by replugging a USB adapter and reading
the kernel ring buffer:

```
$ sudo dmesg -w
usb 1-5: new high-speed USB device number 5 using xhci_hcd
usb 1-5: New USB device found, idVendor=0cf3, idProduct=9271
usb 1-5: Product: UB91C
ath9k_htc 1-5:1.0: ath9k_htc: Firmware htc_9271-1.4.0.fw requested
ath9k_htc 1-5:1.0: ath9k_htc: Transferred FW: htc_9271-1.4.0.fw, size: 51280
ath9k_htc 1-5:1.0: Mode disabled
usb 1-5: ath9k_htc: USB layer deinitialized  <-- would appear if firmware missing
ieee80211 phy0: Atheros AR9271 Rev:1
ath9k_htc 1-5:1.0 wlan0: renamed from wlan0
```

The chain **USB ID → driver → "requested firmware" → phy registered → netdev
created** is the whole story of an adapter coming up. When it fails, `dmesg`
tells you exactly which link broke (no driver bound, firmware `-2`/`-ENOENT`,
or `rfkill` blocked).

### Technique 3 — Decide if the device supports monitor mode and injection

Capability lives in `iw list` (all phys) or `iw phy phy0 info` (one phy). The
section you care about:

```
$ iw phy phy0 info
Wiphy phy0
	...
	Supported interface modes:
		 * IBSS
		 * managed
		 * AP
		 * AP/VLAN
		 * monitor         <-- monitor mode is supported
		 * mesh point
	software interface modes (can always be added):
		 * monitor
	valid interface combinations:
		 * #{ managed } <= 2048, #{ AP, mesh point } <= 8,
		   #{ monitor } <= 1, total <= 2048, #channels <= 1
```

If **`monitor`** appears under "Supported interface modes", the driver can create
a monitor interface. That is necessary but **not sufficient for injection** — the
`iw list` output does not tell you whether the driver will *transmit* crafted
frames. Nothing short of an actual injection test does. You run that test in
Technique 5.

> Reading tip: "software interface modes (can always be added)" listing
> `monitor` means you can add a monitor interface alongside your managed one
> without tearing the managed interface down — handy when you need connectivity
> and capture at once (if the combination table allows it).

### Technique 4 — Enable monitor mode

Two routes. Know both; the exam and real engagements use both.

**Clear `rfkill` first.** A soft block (software) or hard block (a physical
switch/BIOS) will keep the radio down no matter what else you do:

```
$ rfkill list
0: phy0: Wireless LAN
	Soft blocked: yes
	Hard blocked: no
$ sudo rfkill unblock wifi
```

A **hard** block you must fix physically (switch/Fn-key/BIOS); software cannot
override it.

**Route A — `iw` (precise, no helper):**

```
$ sudo ip link set wlan0 down
$ sudo iw dev wlan0 set type monitor
$ sudo ip link set wlan0 up
$ iw dev wlan0 info | grep type
	type monitor
```

Or add a *separate* monitor interface and leave `wlan0` intact:

```
$ sudo iw phy phy0 interface add mon0 type monitor
$ sudo ip link set mon0 up
```

Set the channel once you are in monitor mode:

```
$ sudo iw dev wlan0 set channel 6
```

**Route B — `airmon-ng` (aircrack-ng helper):** it does the same steps and
additionally offers to kill processes (NetworkManager, wpa_supplicant) that
fight you for the radio:

```
$ sudo airmon-ng check            # list interfering processes
$ sudo airmon-ng check kill       # stop them
$ sudo airmon-ng start wlan0
...
		(mac80211 monitor mode vif enabled for [phy0]wlan0 on [phy0]wlan0mon)
$ iw dev
		Interface wlan0mon
			type monitor
```

Note airmon-ng typically creates a new interface named **`wlan0mon`**. Use that
name in every subsequent tool. To return to normal: `sudo airmon-ng stop
wlan0mon` and restart NetworkManager (`sudo systemctl start NetworkManager`).

### Technique 5 — Confirm injection

Monitor mode captures; injection transmits. Prove injection before you rely on
it. `aireplay-ng` has a dedicated self-test (`-9` / `--test`):

```
$ sudo aireplay-ng --test wlan0mon
18:20:01  Trying broadcast probe requests...
18:20:01  Injection is working!
18:20:03  Found 3 APs
18:20:03  Trying directed probe requests...
18:20:03  00:11:22:33:44:55 - channel: 6 - 'HomeNet'
18:20:03  Ping (min/avg/max): 1.2ms/3.4ms/7.1ms Power: -42.00
18:20:03  30/30:  100%
```

**`Injection is working!`** is the line you need. The directed-probe test needs
a real AP on your channel to answer — for a bare capability check the broadcast
result is enough. `30/30: 100%` means every injected frame got a response: a
healthy link. Low percentages or `Injection is NOT working` point to the driver,
the channel (no AP to answer directed probes), distance, or an adapter that
simply does not inject.

### Offline samples (no capable adapter required)

If you do not own a monitor-capable adapter, you can still practise the *reading*
skills — chipset ID, driver mapping, capability interpretation — against the
captured samples below. The lab uses these for the hardware-independent
exercises.

**Sample A — `lspci -nnk` for an Intel card:**

```
03:00.0 Network controller [0280]: Intel Corporation Wireless 8265 / 8275 [8086:24fd] (rev 78)
	Subsystem: Intel Corporation Dual Band Wireless-AC 8265 [8086:1130]
	Kernel driver in use: iwlwifi
	Kernel modules: iwlwifi
```

**Sample B — `iw phy phy0 info` for that Intel card (abbreviated):**

```
Wiphy phy0
	Supported interface modes:
		 * managed
		 * monitor
	...
```

**Sample C — `lsusb` + `dmesg` for a Realtek USB adapter:**

```
$ lsusb
Bus 001 Device 007: ID 0bda:8812 Realtek Semiconductor Corp. RTL8812AU 802.11a/b/g/n/ac

$ dmesg | tail
usb 1-2: New USB device found, idVendor=0bda, idProduct=8812
usb 1-2: Product: 802.11n NIC
rtl8812au 1-2:1.0 wlx00c0ca987654: renamed from wlan0
```

These three samples are everything the "report the driver/chipset for a provided
sample" success conditions need.

### Example chipsets: capability at a glance

Approximate, driver-dependent, and always verify empirically — but a realistic
starting map:

| Chipset | Typical driver | Monitor | Injection | Notes |
|---------|---------------|:-------:|:---------:|-------|
| Atheros **AR9271** (2.4 GHz) | `ath9k_htc` | Yes | Yes | The classic. TL-WN722N **v1** only (v2/v3 are Realtek). |
| Atheros AR9280/9285 (PCIe) | `ath9k` | Yes | Yes | Excellent SoftMAC. |
| Ralink **RT3070 / RT5370** | `rt2800usb` | Yes | Yes | Cheap, widely supported. |
| MediaTek **MT7610U / MT7612U** | `mt76x0u`/`mt76x2u` | Yes | Yes | Dual-band, in-tree. |
| MediaTek **MT7921** | `mt7921u`/`mt7921e` | Yes | Yes | Modern Wi-Fi 6, good support. |
| Realtek **RTL8812AU** (dual-band) | out-of-tree `rtl8812au` (aircrack-ng/8812au) | Yes | Yes | Needs DKMS driver; in-tree `rtw88` support varies. |
| Realtek **RTL8187** | `rtl8187` | Yes | Yes | Old 2.4 GHz standby. |
| Intel **AX200/AX210, 8265** | `iwlwifi` | Yes | **No/limited** | Monitor often works; injection generally does not. |
| Broadcom (Pi onboard, etc.) | `brcmfmac` (FullMAC) | Limited | **No** | Needs Nexmon firmware patch to do either. |

Buy for the driver, not the sticker. A "TL-WN722N" today is usually a Realtek
v2/v3, not the Atheros v1 — the exact silicon is why you check `lsusb` first.

## Tools reference

| Tool (package) | Purpose | Key flags | One-line example |
|----------------|---------|-----------|------------------|
| `iw` (iw 6.9) | nl80211 config/query | `dev`, `list`, `phy <p> info`, `set type`, `set channel`, `interface add` | `iw dev wlan0 set type monitor` |
| `iwconfig` (wireless-tools 30~pre9) | Legacy WEXT view | (none; mostly read-only now) | `iwconfig wlan0` |
| `ip` (iproute2 6.11) | Bring interfaces up/down | `link set <if> up\|down`, `link show` | `ip link set wlan0 up` |
| `rfkill` (util-linux 2.40) | Soft/hard radio block | `list`, `unblock wifi`, `block` | `rfkill unblock wifi` |
| `airmon-ng` (aircrack-ng 1.7) | Monitor mode helper | `start`, `stop`, `check`, `check kill` | `airmon-ng start wlan0` |
| `aireplay-ng` (aircrack-ng 1.7) | Injection test / attacks | `-9`/`--test` | `aireplay-ng --test wlan0mon` |
| `lsusb` (usbutils 017) | USB device IDs | `-t`, `-v`, `-d vend:prod` | `lsusb` |
| `lspci` (pciutils 3.13) | PCI device IDs + driver | `-nnk` | `lspci -nnk` |
| `ethtool` (ethtool 6.11) | Driver/firmware of an iface | `-i` | `ethtool -i wlan0` |
| `modinfo` / `lsmod` (kmod) | Module metadata/loaded list | `modinfo <mod>` | `modinfo ath9k_htc` |
| `dmesg` (util-linux) | Kernel ring buffer | `-w`, `-T` | `dmesg -w` |

## Common pitfalls

- **`rfkill` soft block ignored.** You set monitor mode, `ip link up` seems
  fine, nothing captures. `rfkill list` → `Soft blocked: yes`. Always
  `rfkill unblock wifi` early.
- **NetworkManager/wpa_supplicant fighting you.** They re-tune your channel or
  drag the card back to managed mode mid-capture. `airmon-ng check kill` (or
  stop the services) before serious work; restart them afterward.
- **Assuming monitor implies injection.** `iw list` showing `monitor` says
  nothing about transmit. Confirm with `aireplay-ng --test`, every time.
- **Trusting the product name.** "TL-WN722N" / "AWUS036..." names are reused
  across completely different chipsets. `lsusb` vendor:product ID is the truth.
- **Missing firmware.** Driver binds, no interface appears, `dmesg` shows a
  firmware load error (`-2`). Install the right `firmware-*` package and replug.
- **Channel mismatch.** Monitor mode works but you capture nothing because the
  card is parked on a channel no one uses. Set the channel explicitly
  (`iw dev ... set channel N`) or let a scanner hop.
- **Regulatory domain hiding channels.** Channels 12–13 (and all of some 5 GHz
  bands) vanish if your reg domain forbids them. Check with `iw reg get`.
- **Using the wrong interface name.** `airmon-ng` makes `wlan0mon`; `iw`
  leaves it `wlan0`. Point your tools at the name that actually exists
  (`iw dev`).
- **FullMAC expectations.** A Raspberry Pi's onboard Broadcom or a laptop Intel
  card may simply never inject. Keep a known-good SoftMAC USB adapter.

## Detection and mitigation

Monitor-mode *capture* is passive — it transmits nothing and is effectively
undetectable over the air. **Injection and active behaviour are not**, and this
is where a defender gets signal:

- **Injected management frames** (deauth/disassoc floods, forged auth,
  broadcast probe storms from an injection test) appear in a WIDS/WIPS and in
  monitor-mode captures. Spurious deauths, impossible sequence-number jumps, or
  a flood of broadcast probe requests are classic tells.
- **Unexpected source MACs / vendor OUIs.** Many attack adapters share a small
  set of OUIs (e.g. Atheros `00:c0:ca`); a sudden appearance of such a MAC near
  sensitive APs is worth an alert.
- **Management Frame Protection (802.11w / PMF)**, mandatory under WPA3, signs
  deauth/disassoc frames so forged ones are rejected — the single most effective
  mitigation against the injection-based attacks this stack enables. Enable PMF
  (required where clients allow it).
- **Rogue-AP / WIDS monitoring** (Kismet, vendor WIPS) detects the *AP-mode* and
  evil-twin activity later modules cover — duplicate SSIDs, unexpected BSSIDs,
  beacon anomalies.
- **Host hardening on the attacker's own side is irrelevant to defenders**, but
  defenders should note that disabling unused 2.4 GHz legacy rates and auditing
  for clients that will downgrade reduces the attack surface these tools target.

As an operator, assume your *active* steps are logged. Scope and authorise every
test; capture is quiet, injection is loud.

## Key takeaways

- The Linux wireless stack is **nl80211 (userspace API) → cfg80211 (kernel
  config + regulatory) → mac80211 (SoftMAC framework) → driver + firmware**.
  FullMAC drivers skip mac80211 and run the MAC in firmware.
- **SoftMAC + mac80211** adapters are the ones that reliably do monitor mode and
  injection. "Is it SoftMAC?" beats "what brand is it?"
- Identify hardware from the kernel, never the box: `lsusb` / `lspci -nnk` for
  the chipset, `ethtool -i` for driver+firmware, `dmesg` to watch it bind.
- `iw list` tells you if **monitor** mode is *supported*; only
  `aireplay-ng --test` tells you if **injection** actually works.
- Clear `rfkill`, stop NetworkManager (`airmon-ng check kill`), set monitor mode
  with `iw` or `airmon-ng`, pick a channel, then test injection.
- Capture is passive and silent; injection is detectable. WPA3/802.11w (PMF) is
  the key mitigation against the attacks this capability unlocks.

## Further reading

- Linux kernel documentation: *mac80211* and *cfg80211* subsystem docs —
  https://www.kernel.org/doc/html/latest/networking/mac80211-injection.html
- Linux Wireless wiki (drivers, supported devices, `iw`) —
  https://wireless.wiki.kernel.org/
- `iw` manual page and the Linux Wireless `iw` reference —
  https://wireless.wiki.kernel.org/en/users/documentation/iw
- Aircrack-ng documentation: *airmon-ng*, *aireplay-ng* injection test —
  https://www.aircrack-ng.org/documentation.html
- radiotap header format — https://www.radiotap.org/
- IEEE Std 802.11-2020 (interface/operating concepts, MLME) —
  https://standards.ieee.org/
- IEEE 802.11w-2009 / 802.11-2020 §12.6 (Protected Management Frames, PMF).
- MITRE ATT&CK: T1557 (Adversary-in-the-Middle), T1040 (Network Sniffing) —
  https://attack.mitre.org/
