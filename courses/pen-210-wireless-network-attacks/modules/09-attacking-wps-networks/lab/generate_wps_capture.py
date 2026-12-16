#!/usr/bin/env python3
"""
generate_wps_capture.py - build a small, SYNTHETIC 802.11 beacon capture for
OFFLINE study of Wi-Fi Protected Setup (WPS) ENUMERATION and DEFENCE.

The capture is a passive "survey" of a fabricated air space containing four
access points you "own", each beaconing a different WPS posture:

  * PEN210-WPS-OPEN   - WPS ON, state Configured, AP Setup Locked = NO,
                        Config Methods include the PIN keypad  -> the external
                        registrar PIN method is exposed (the weak case).
  * PEN210-WPS-LOCKED - WPS ON, but AP Setup Locked = YES (the AP has tripped
                        its lockout) -> external-registrar PIN is refused.
  * PEN210-WPS-PBC    - WPS ON, Config Methods = Push-Button only (no keypad)
                        -> no external-registrar PIN offered; PBC is on-device.
  * PEN210-NO-WPS     - WPS OFF: the beacon carries NO WPS information element
                        at all -> nothing to enumerate (the secure baseline).

The WPS information element is a vendor-specific element (tag 221) with OUI
00:50:F2 and OUI-type 0x04, carrying a series of big-endian TLV attributes
(2-byte type, 2-byte length, value). This script builds those attributes by
hand so you can read every field back with tshark/Wireshark or `wash -f`.

Everything here is fabricated locally and NOTHING is ever transmitted:
  * MAC addresses are fabricated; BSSIDs use a documentation-style OUI.
  * The SSIDs are lab names (PEN210-*).
  * The script only writes a .pcap file.

This lab is DEFENSIVE. There is no attack tooling here: you enumerate WPS from a
passive survey, read the IE fields, and decide which of your own APs need WPS
turned off - exactly as a surveying analyst or a wireless IDS would.

A marker/flag is planted in a SEPARATE vendor-specific element (a custom OUI,
NOT the WPS element) on the single AP that exposes the external-registrar PIN
method, so that reading it proves you isolated the right BSSID.

Pinned dependency:
    scapy==2.6.1
    (python3 -m venv venv && . venv/bin/activate && pip install scapy==2.6.1)

Usage:
    python3 generate_wps_capture.py                 # writes wps-survey.pcap
    python3 generate_wps_capture.py out.pcap        # custom output path
"""
import struct
import sys

from scapy.all import (
    RadioTap, Dot11, Dot11Beacon, Dot11Elt, wrpcap,
)

# ---- Lab identities (all fabricated) ----------------------------------------
# Documentation-style BSSIDs; last octet distinguishes the four APs.
OPEN_BSSID   = "02:00:5e:09:a0:01"   # WPS exposed (PIN external registrar)
LOCKED_BSSID = "02:00:5e:09:a0:02"   # WPS present but locked out
PBC_BSSID    = "02:00:5e:09:a0:03"   # WPS push-button only
NOWPS_BSSID  = "02:00:5e:09:a0:04"   # WPS disabled entirely
BCAST = "ff:ff:ff:ff:ff:ff"

OPEN_SSID   = "PEN210-WPS-OPEN"
LOCKED_SSID = "PEN210-WPS-LOCKED"
PBC_SSID    = "PEN210-WPS-PBC"
NOWPS_SSID  = "PEN210-NO-WPS"

# The flag lives in a custom vendor-specific element on the OPEN AP only.
FLAG = b"OSWP210{wps_ext_reg_pin_11000_tries}"

# ---- WPS attribute type constants (WSC / WPS spec) --------------------------
WPS_VERSION          = 0x104A   # Version (1 byte, e.g. 0x10 = 1.0)
WPS_STATE            = 0x1044   # Wi-Fi Protected Setup State (1 byte)
WPS_AP_SETUP_LOCKED  = 0x1057   # AP Setup Locked (1 byte: 0x01 = locked)
WPS_SELECTED_REG     = 0x1041   # Selected Registrar (1 byte bool)
WPS_DEVICE_PWD_ID    = 0x1012   # Device Password ID (2 bytes)
WPS_RESPONSE_TYPE    = 0x103B   # Response Type (1 byte)
WPS_UUID_E           = 0x1047   # UUID-E (16 bytes)
WPS_MANUFACTURER     = 0x1021
WPS_MODEL_NAME       = 0x1023
WPS_MODEL_NUMBER     = 0x1024
WPS_SERIAL_NUMBER    = 0x1042
WPS_PRIMARY_DEV_TYPE = 0x1054   # Primary Device Type (8 bytes)
WPS_DEVICE_NAME      = 0x1011
WPS_CONFIG_METHODS   = 0x1008   # Config Methods (2-byte bitmask)
WPS_RF_BANDS         = 0x103C   # RF Bands (1 byte)

# WPS state values
STATE_NOT_CONFIGURED = 0x01
STATE_CONFIGURED     = 0x02

# Config Methods bitmask bits (WSC spec)
CM_USBA        = 0x0001
CM_ETHERNET    = 0x0002
CM_LABEL       = 0x0004   # PIN printed on a label  -> PIN method
CM_DISPLAY     = 0x0008   # PIN shown on a display  -> PIN method
CM_EXT_NFC     = 0x0010
CM_INT_NFC     = 0x0020
CM_NFC_IFACE   = 0x0040
CM_PUSHBUTTON  = 0x0080   # Push-Button Configuration (PBC)
CM_KEYPAD      = 0x0100   # PIN typed on a keypad   -> PIN method (registrar)

RATES = b"\x82\x84\x8b\x96\x0c\x12\x18\x24"


def wps_tlv(attr_type, value):
    """One WPS attribute: 2-byte big-endian type, 2-byte big-endian length, value."""
    return struct.pack(">HH", attr_type, len(value)) + value


def wps_ie(state, locked, config_methods, device_name,
           version=0x10, selected_registrar=False, device_pwd_id=0x0000):
    """
    Build the WPS vendor-specific element body (tag 221).

    Layout: OUI (00:50:F2) + OUI-type (0x04) + concatenated WPS TLV attributes.
    """
    attrs = b""
    attrs += wps_tlv(WPS_VERSION, bytes([version]))
    attrs += wps_tlv(WPS_STATE, bytes([state]))
    if locked:
        attrs += wps_tlv(WPS_AP_SETUP_LOCKED, b"\x01")
    attrs += wps_tlv(WPS_SELECTED_REG, b"\x01" if selected_registrar else b"\x00")
    attrs += wps_tlv(WPS_DEVICE_PWD_ID, struct.pack(">H", device_pwd_id))
    attrs += wps_tlv(WPS_RESPONSE_TYPE, b"\x03")             # 0x03 = AP
    attrs += wps_tlv(WPS_UUID_E, bytes(range(16)))
    attrs += wps_tlv(WPS_MANUFACTURER, b"PEN210-Labs")
    attrs += wps_tlv(WPS_MODEL_NAME, b"StudyAP")
    attrs += wps_tlv(WPS_MODEL_NUMBER, b"SA-2000")
    attrs += wps_tlv(WPS_SERIAL_NUMBER, b"0000-0000")
    # Primary Device Type: category 6 (Network Infrastructure) / OUI / subcat 1 (AP)
    attrs += wps_tlv(WPS_PRIMARY_DEV_TYPE,
                     struct.pack(">H", 6) + b"\x00\x50\xf2\x04" + struct.pack(">H", 1))
    attrs += wps_tlv(WPS_CONFIG_METHODS, struct.pack(">H", config_methods))
    attrs += wps_tlv(WPS_RF_BANDS, b"\x01")                  # 2.4 GHz
    attrs += wps_tlv(WPS_DEVICE_NAME, device_name)
    # Vendor-specific element payload: OUI 00:50:F2, type 0x04 (WPS/WSC), then attrs.
    return b"\x00\x50\xf2\x04" + attrs


def sc(seq, frag=0):
    """802.11 Sequence Control value from a sequence number."""
    return (seq << 4) | (frag & 0x0F)


# RSN (WPA2-PSK / CCMP) element shared by all APs - WPS sits alongside it.
RSN_WPA2 = bytes.fromhex(
    "0100"            # RSN version 1
    "000fac04"        # group cipher: CCMP
    "0100" "000fac04" # 1 pairwise cipher: CCMP
    "0100" "000fac02" # 1 AKM: PSK
    "0000"            # RSN capabilities
)


def beacon(bssid, ssid, channel, signal, seq, wps_body=None, extra_vendor=None):
    """One WPS-aware beacon wrapped in RadioTap."""
    rt = RadioTap(present="dBm_AntSignal", dBm_AntSignal=signal)
    d = Dot11(type=0, subtype=8, addr1=BCAST, addr2=bssid, addr3=bssid, SC=sc(seq))
    body = Dot11Beacon(timestamp=0, beacon_interval=100, cap="ESS+privacy")
    frame = (rt / d / body
             / Dot11Elt(ID="SSID", info=ssid.encode())
             / Dot11Elt(ID="Rates", info=RATES)
             / Dot11Elt(ID="DSset", info=bytes([channel]))
             / Dot11Elt(ID=48, info=RSN_WPA2))
    if wps_body is not None:
        frame = frame / Dot11Elt(ID=221, info=wps_body)
    if extra_vendor is not None:
        frame = frame / Dot11Elt(ID=221, info=extra_vendor)
    return frame


def build():
    pkts = []

    # --- AP 1: WPS ON, unlocked, PIN keypad exposed (the weak external-registrar
    #     case). Config methods advertise Label + Display + Keypad + PushButton.
    #     A custom vendor element (OUI de:ad:be) carries the planted flag.
    open_wps = wps_ie(
        state=STATE_CONFIGURED,
        locked=False,
        config_methods=CM_LABEL | CM_DISPLAY | CM_KEYPAD | CM_PUSHBUTTON,
        device_name=b"PEN210-OPEN-AP",
    )
    flag_vendor = b"\xde\xad\xbe" + FLAG

    # --- AP 2: WPS ON but AP Setup Locked = YES (lockout tripped).
    locked_wps = wps_ie(
        state=STATE_CONFIGURED,
        locked=True,
        config_methods=CM_LABEL | CM_DISPLAY | CM_KEYPAD | CM_PUSHBUTTON,
        device_name=b"PEN210-LOCKED-AP",
    )

    # --- AP 3: WPS ON, Push-Button ONLY (no keypad -> no external-registrar PIN).
    pbc_wps = wps_ie(
        state=STATE_CONFIGURED,
        locked=False,
        config_methods=CM_PUSHBUTTON,
        device_name=b"PEN210-PBC-AP",
    )

    # --- AP 4: WPS OFF (no WPS element at all).

    # Interleave a short survey so each AP beacons a few times.
    pkts.append(beacon(OPEN_BSSID,   OPEN_SSID,   6, -42, 100,
                       wps_body=open_wps, extra_vendor=flag_vendor))
    pkts.append(beacon(LOCKED_BSSID, LOCKED_SSID, 1, -55, 200, wps_body=locked_wps))
    pkts.append(beacon(PBC_BSSID,    PBC_SSID,   11, -61, 300, wps_body=pbc_wps))
    pkts.append(beacon(NOWPS_BSSID,  NOWPS_SSID,  6, -48, 400))

    pkts.append(beacon(OPEN_BSSID,   OPEN_SSID,   6, -43, 101,
                       wps_body=open_wps, extra_vendor=flag_vendor))
    pkts.append(beacon(LOCKED_BSSID, LOCKED_SSID, 1, -56, 201, wps_body=locked_wps))
    pkts.append(beacon(PBC_BSSID,    PBC_SSID,   11, -60, 301, wps_body=pbc_wps))
    pkts.append(beacon(NOWPS_BSSID,  NOWPS_SSID,  6, -47, 401))

    pkts.append(beacon(OPEN_BSSID,   OPEN_SSID,   6, -42, 102,
                       wps_body=open_wps, extra_vendor=flag_vendor))
    pkts.append(beacon(LOCKED_BSSID, LOCKED_SSID, 1, -55, 202, wps_body=locked_wps))
    return pkts


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "wps-survey.pcap"
    pkts = build()
    wrpcap(out, pkts)
    print(f"[+] wrote {len(pkts)} beacon frames to {out}")
    print(f"    {OPEN_SSID:18s} {OPEN_BSSID}  ch6   WPS on, UNLOCKED, PIN keypad exposed")
    print(f"    {LOCKED_SSID:18s} {LOCKED_BSSID}  ch1   WPS on, LOCKED")
    print(f"    {PBC_SSID:18s} {PBC_BSSID}  ch11  WPS on, push-button only")
    print(f"    {NOWPS_SSID:18s} {NOWPS_BSSID}  ch6   WPS OFF (no WPS element)")
    print("    Which of these would you disable WPS on, and why? (that's the exercise)")


if __name__ == "__main__":
    main()
