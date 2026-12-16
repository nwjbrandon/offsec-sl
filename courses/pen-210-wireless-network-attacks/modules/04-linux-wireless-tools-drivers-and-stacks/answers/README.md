# Answers: Linux Wireless Tools, Drivers, and Stacks

Course: PEN-210 (OSWP), Module 04

Worked solutions for every exercise, then a self-check quiz. Commands assume the
pinned reference environment (Kali 2025.3, kernel 6.12, `iw` 6.9, aircrack-ng
1.7). Interface names on your system will differ — read `iw dev` and substitute.

---

## Exercise 1 — Map a chipset to its driver from a sample

**PCI sample (`samples/sample_lspci.txt`):**

```
03:00.0 Network controller [0280]: Intel Corporation Wireless 8265 / 8275 [8086:24fd] (rev 78)
	Kernel driver in use: iwlwifi
```

- PCI ID: **`8086:24fd`** (`8086` = Intel, `24fd` = the 8265/8275 device).
- Chipset: **Intel Dual Band Wireless-AC 8265**.
- Driver: **`iwlwifi`** (the `Kernel driver in use:` line is authoritative).

**USB sample (`samples/sample_lsusb_dmesg.txt`):** two adapters are present.

- `0bda:8812` → Realtek **RTL8812AU**; the `dmesg` bind line
  `rtl8812au 1-2:1.0 wlx00c0ca987654: renamed from wlan0` shows the driver is
  **`rtl8812au`** (the out-of-tree DKMS driver).
- `0cf3:9271` → Atheros **AR9271**; the bind line
  `ath9k_htc 1-5:1.0 wlan1: renamed from wlan0` and `ieee80211 phy1: Atheros
  AR9271 Rev:1` show the driver is **`ath9k_htc`**, which also *requested
  firmware* `htc_9271-1.4.0.fw`.

Reasoning: `lspci -nnk` gives the PCI driver directly; for USB, `lsusb` gives
the ID but you confirm the bound driver from the `dmesg` lines where the module
name prefixes the interface rename / phy registration.

**Pass check:** PCI chipset = Intel 8265, driver `iwlwifi`; USB IDs `0bda:8812`
(driver `rtl8812au`) and `0cf3:9271` (driver `ath9k_htc`).

## Exercise 2 — Read capability from `iw phy` output

From `samples/sample_iw_phy_info.txt`:

**(a) Monitor supported?** Yes. Proof line, verbatim:

```
	Supported interface modes:
		 ...
		 * monitor
```

(also confirmed by `software interface modes (can always be added): * monitor`).

**(b) Max simultaneous monitor interfaces.** From the "valid interface
combinations" block:

```
		 * #{ monitor } <= 1,
		   total <= 1, #channels <= 1
```

→ **1** monitor interface at a time.

**(c) Why this does not prove injection.** The `iw phy info` output describes
*supported interface modes and receive/transmit frame classes for management of
the interface* — it says the driver will *create* a monitor interface, but it
does not report whether the driver will *transmit arbitrary crafted frames
(injection)*. Injection depends on driver/firmware transmit paths that are not
advertised here; it must be tested empirically with `aireplay-ng --test`. (This
is the Intel 8265: monitor mode is listed, yet `iwlwifi` typically does not
inject — exactly the trap this exercise highlights.)

## Exercise 3 — Inventory your own machine's radio

Example on a host with an Atheros USB adapter:

```
$ iw dev
phy#0
	Interface wlan0
		type managed
		addr 00:c0:ca:11:22:33

$ ethtool -i wlan0
driver: ath9k_htc
firmware-version: 1.4
bus-info: 1-5:1.0

$ rfkill list
0: phy0: Wireless LAN
	Soft blocked: no
	Hard blocked: no
```

Four-line report:

```
Interface : wlan0
Driver    : ath9k_htc        (from ethtool -i)
Firmware  : 1.4              (from ethtool -i)
Soft block: no               (from rfkill list)
```

If `ethtool -i` shows no firmware line (common on PCI SoftMAC like `ath9k`),
that is a valid value to report — note "none". The point is that all four come
from tool output.

## Exercise 4 — Enable monitor mode on your adapter

**Route A — `iw`:**

```
$ sudo ip link set wlan0 down
$ sudo iw dev wlan0 set type monitor
$ sudo ip link set wlan0 up
$ sudo iw dev wlan0 set channel 6
$ iw dev wlan0 info | egrep 'type|channel'
	type monitor
	channel 6 (2437 MHz), width: 20 MHz, center1: 2437 MHz
```

Interface name stays **`wlan0`**.

**Route B — `airmon-ng`:**

```
$ sudo airmon-ng check kill
$ sudo airmon-ng start wlan0 6
...
		(mac80211 monitor mode vif enabled for [phy0]wlan0 on [phy0]wlan0mon)
$ iw dev wlan0mon info | egrep 'type|channel'
	type monitor
	channel 6 (2437 MHz), ...
```

Interface name becomes **`wlan0mon`**. (Passing the channel number as the second
argument to `airmon-ng start` sets it; otherwise set it afterward with `iw`.)

**Pass check:** both methods report `type monitor` + channel 6; you recorded
that `iw` → `wlan0`, `airmon-ng` → `wlan0mon`.

Dead end worth knowing: if `iw dev wlan0 set type monitor` returns
`command failed: Device or resource busy (-16)`, NetworkManager still owns the
interface — stop it / run `airmon-ng check kill` and retry.

## Exercise 5 — Prove injection against your own AP

Tune to your AP's channel, then:

```
$ sudo aireplay-ng --test wlan0mon
18:20:01  Trying broadcast probe requests...
18:20:01  Injection is working!
18:20:03  Trying directed probe requests...
18:20:03  00:11:22:33:44:55 - channel: 6 - 'MyLabAP'
18:20:03  Ping (min/avg/max): 1.3ms/2.9ms/6.0ms Power: -39.00
18:20:03  30/30:  100%
```

`Injection is working!` plus a non-zero `nn/30` rate from **your own** AP's
BSSID = pass.

Negative example (also a valid pass if reported correctly):

```
$ sudo aireplay-ng --test wlan0mon
18:30:10  Trying broadcast probe requests...
18:30:12  No Answer...
18:30:12  Injection is NOT working!
```

Correct report for the negative: e.g. "Adapter is Intel AX200 on `iwlwifi`;
monitor mode enabled fine (Exercise 4) but injection fails — `iwlwifi` does not
support frame injection. Would swap to a SoftMAC adapter (`ath9k_htc`,
`rt2800usb`, `mt76`) for active attacks." Understanding *why* it failed is the
graded part.

## Exercise 6 — Full triage workflow

**6a (offline):** The handed device is `0cf3:9271` from the sample.

1. Identify: `lsusb` (reads `ID 0cf3:9271 ... AR9271`). Confirm driver in
   `dmesg` (`ath9k_htc`).
2. Record: chipset **Atheros AR9271**, driver **`ath9k_htc`**, firmware
   `htc_9271-1.4.0.fw` loaded.
3. Verdict: **Go.** AR9271/`ath9k_htc` is a mature SoftMAC/mac80211 device with
   well-known, reliable monitor-mode and injection support — a standard,
   OSWP-suitable adapter. (If instead handed the `0bda:8812` RTL8812AU: still a
   go, but note it needs the out-of-tree `rtl8812au` DKMS driver installed and
   gives dual-band; not an in-box default.)

**6b (capable hardware) — full transcript:**

```
$ lsusb | grep -i 'network\|wlan\|802.11'
Bus 001 Device 005: ID 0cf3:9271 Qualcomm Atheros Communications AR9271 802.11n
$ ethtool -i wlan0
driver: ath9k_htc
firmware-version: 1.4
$ rfkill list
0: phy0: Wireless LAN
	Soft blocked: no
	Hard blocked: no
$ sudo airmon-ng check kill
Killing these processes:
  PID Name
  642 NetworkManager
  701 wpa_supplicant
$ sudo airmon-ng start wlan0 6
		(mac80211 monitor mode vif enabled for [phy0]wlan0 on [phy0]wlan0mon)
$ iw dev wlan0mon info | egrep 'type|channel'
	type monitor
	channel 6 (2437 MHz), width: 20 MHz
$ sudo aireplay-ng --test wlan0mon
Injection is working!
30/30:  100%
# ---- teardown ----
$ sudo airmon-ng stop wlan0mon
$ sudo systemctl start NetworkManager
$ iw dev wlan0 info | grep type
	type managed
$ nmcli dev wifi list   # connectivity restored
```

**Pass check:** transcript shows, in order, chipset ID → `Soft blocked: no` →
`type monitor` → channel 6 → `Injection is working!` (or an explained negative)
→ back to `type managed` with connectivity.

---

## Self-check quiz

1. Name the four layers of the Linux wireless stack from userspace to driver,
   and say which one userspace tools like `iw` talk to directly.
2. What is the difference between a **SoftMAC** and a **FullMAC** device, and
   which framework do SoftMAC drivers register through?
3. Which legacy userspace API did **nl80211** replace, and which old tool used
   that legacy API?
4. You run `iw phy phy0 info` and see `* monitor` under "Supported interface
   modes". Can you conclude the adapter will inject frames? Why or why not?
5. Give the two-command sequence (using `iw` and `ip`) that switches `wlan0`
   from managed to monitor mode, plus the command to park it on channel 11.
6. `airmon-ng start wlan0` succeeds but your other tools say "no such device
   wlan0mon"... actually they find `wlan0mon` fine, but nothing captures. Name
   two common causes and the command that checks each.
7. From `lspci -nnk` output `[8086:2723] ... Kernel driver in use: iwlwifi`,
   what chipset and driver is this, and what is its usual limitation for
   wireless attacks?
8. What single command confirms injection actually works, and what exact line
   in its output tells you it does?
9. What does `rfkill list` reporting `Hard blocked: yes` mean, and can software
   clear it?
10. Which 802.11 amendment/feature protects management frames and is the primary
    mitigation against the deauth/injection attacks this capability enables?

### Quiz answers

1. **nl80211** (userspace API) → **cfg80211** (kernel config + regulatory) →
   **mac80211** (SoftMAC framework) → **driver + firmware**. Userspace tools talk
   to the kernel via **nl80211**.
2. In **SoftMAC** the MAC-layer management (MLME: assoc/auth/beacon/retries) runs
   in host software; in **FullMAC** it runs in the chip's firmware. SoftMAC
   drivers register through **mac80211** (which then registers with cfg80211);
   FullMAC drivers talk to cfg80211 directly.
3. nl80211 replaced the **Wireless Extensions (WEXT)** ioctl API; the old tool
   was **`iwconfig`** (and `iwlist`, from the wireless-tools package).
4. **No.** `iw` only reports that monitor mode is *supported* for receive; it
   says nothing about the driver's ability to *transmit* crafted frames.
   Injection must be verified empirically with `aireplay-ng --test`.
5. `sudo ip link set wlan0 down` → `sudo iw dev wlan0 set type monitor` →
   `sudo ip link set wlan0 up`; then `sudo iw dev wlan0 set channel 11`.
   (Strictly the two mode commands are the `iw`/`ip` pair; bringing the link up
   again is the third step.)
6. Common causes: (a) a **channel mismatch** — the card is on a channel with no
   traffic; check/set with `iw dev wlan0mon info` / `iw dev wlan0mon set channel
   N`. (b) an **`rfkill` soft block** or a leftover **NetworkManager/
   wpa_supplicant** process re-tuning the radio; check with `rfkill list` and
   `airmon-ng check`.
7. Intel **Wi-Fi 6 AX200**, driver **`iwlwifi`**. Usual limitation: monitor mode
   may work but **frame injection is generally not supported**, so it is a poor
   choice for active wireless attacks.
8. **`aireplay-ng --test <mon-iface>`** (equivalently `aireplay-ng -9`); the line
   **`Injection is working!`** confirms it (ideally with a non-zero `nn/30`
   success rate against a known AP).
9. A **hard block** is a physical kill — a hardware switch, an Fn-key, or a BIOS
   setting disabling the radio. **Software cannot clear it**; you must change the
   physical switch/BIOS. (Only a *soft* block clears with `rfkill unblock wifi`.)
10. **802.11w — Protected Management Frames (PMF)**, mandatory under WPA3. It
    signs/validates deauth and disassociation frames so forged (injected) ones
    are rejected.
