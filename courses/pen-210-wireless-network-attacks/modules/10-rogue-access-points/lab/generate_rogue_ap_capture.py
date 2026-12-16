#!/usr/bin/env python3
"""
generate_rogue_ap_capture.py - build a small, SYNTHETIC 802.11 beacon/probe
capture for OFFLINE study of ROGUE / EVIL-TWIN access point DETECTION.

The capture is a passive "survey" of a fabricated air space containing three
access points and one client:

  * PEN210-CORP  - the LEGITIMATE corporate AP   (WPA2-PSK, PMF required, ch 6)
  * PEN210-GUEST - a legitimate neighbouring AP  (WPA2-PSK, ch 1)  -- a decoy
  * PEN210-CORP  - a ROGUE EVIL TWIN of the corporate SSID         (ch 11)

The rogue mimics the corporate SSID but gives itself away in several ways that
a defender can measure from the capture alone: a different BSSID that is a
LOCALLY-ADMINISTERED MAC (U/L bit set), a different channel, a weaker/odd
signal from an unexpected location, and a SECURITY DOWNGRADE (PMF disabled).

Everything here is fabricated locally and NOTHING is ever transmitted:
  * MAC addresses are fabricated; the rogue uses the 02:.. locally-administered
    space on purpose (that is itself one of the detection signals).
  * The SSIDs are lab names (PEN210-*).
  * The script only writes a .pcap file.

This lab is DEFENSIVE. There is no attack tooling here: you detect the rogue
from a passive survey, exactly as a wireless IDS / a surveying analyst would.

Pinned dependencies:
    scapy==2.6.1
    (pip install scapy==2.6.1)

Usage:
    python3 generate_rogue_ap_capture.py             # writes rogue-ap-lab.pcap
    python3 generate_rogue_ap_capture.py out.pcap    # custom output path

Lab facts the learner is told up front:
    Known-good corporate AP : SSID "PEN210-CORP", BSSID 24:a4:3c:10:20:30, ch 6
    (You are NOT told the rogue's details - finding them is the exercise.)
The flag is hidden in a vendor-specific element broadcast ONLY by the rogue AP,
so reading it proves you isolated the right BSSID.
"""
import sys

from scapy.all import (
    RadioTap, Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp, Dot11Elt,
    wrpcap,
)

# ---- Lab identities (all fabricated) ----------------------------------------
# Legitimate corporate AP: globally-administered OUI (U/L bit of first octet=0).
CORP_BSSID = "24:a4:3c:10:20:30"
# Legitimate neighbour on another SSID (a decoy so "two beacons" != "rogue").
GUEST_BSSID = "24:a4:3c:10:20:31"
# ROGUE evil twin of PEN210-CORP: locally-administered MAC (first octet 0x02 ->
# the 0x02 "U/L" bit is set). A software AP / spoofed/randomised MAC smells like
# this. Different OUI from the real corporate kit, too.
ROGUE_BSSID = "02:aa:bb:00:13:37"

CLIENT = "02:00:5e:c1:1e:07"            # a lab client probing for PEN210-CORP
BCAST = "ff:ff:ff:ff:ff:ff"

CORP_SSID = "PEN210-CORP"
GUEST_SSID = "PEN210-GUEST"

# The flag lives only in the rogue's vendor-specific (tag 221) element.
FLAG = b"OSWP210{ev1l_tw1n_ch11_02aabb001337}"

# ---- RSN information elements -------------------------------------------------
# WPA2-PSK + CCMP with PMF REQUIRED (MFPR=1, MFPC=1 -> RSN capabilities 0x00c0).
RSN_WPA2_PMF = bytes.fromhex(
    "0100"            # RSN version 1
    "000fac04"        # group cipher: CCMP
    "0100" "000fac04" # 1 pairwise cipher: CCMP
    "0100" "000fac02" # 1 AKM: PSK
    "c000"            # RSN capabilities (little-endian 0x00c0): MFPC(bit7)=1, MFPR(bit6)=1 -> PMF required
)
# WPA2-PSK + CCMP but PMF OFF (RSN capabilities 0x0000) -> the downgrade.
RSN_WPA2_NOPMF = bytes.fromhex(
    "0100"
    "000fac04"
    "0100" "000fac04"
    "0100" "000fac02"
    "0000"            # RSN capabilities: MFPC=MFPR=0 -> PMF disabled
)

RATES = b"\x82\x84\x8b\x96\x0c\x12\x18\x24"


def sc(seq, frag=0):
    """802.11 Sequence Control value from a sequence number."""
    return (seq << 4) | (frag & 0x0F)


def beacon(bssid, ssid, channel, rsn_ie, signal, seq, privacy=True):
    """One beacon frame wrapped in RadioTap, with a fixed antenna signal."""
    cap = "ESS+privacy" if privacy else "ESS"
    rt = RadioTap(present="dBm_AntSignal", dBm_AntSignal=signal)
    d = Dot11(type=0, subtype=8, addr1=BCAST, addr2=bssid, addr3=bssid, SC=sc(seq))
    body = Dot11Beacon(timestamp=0, beacon_interval=100, cap=cap)
    frame = (rt / d / body
             / Dot11Elt(ID="SSID", info=ssid.encode())
             / Dot11Elt(ID="Rates", info=RATES)
             / Dot11Elt(ID="DSset", info=bytes([channel])))
    if rsn_ie is not None:
        frame = frame / Dot11Elt(ID=48, info=rsn_ie)
    return frame


def rogue_beacon(signal, seq):
    """The rogue beacon: carries the flag in a vendor-specific (221) element."""
    f = beacon(ROGUE_BSSID, CORP_SSID, 11, RSN_WPA2_NOPMF, signal, seq)
    # Vendor-specific element: 3-byte OUI + payload. The flag sits in the payload.
    return f / Dot11Elt(ID=221, info=b"\xde\xad\xbe" + FLAG)


def probe_req(seq, signal):
    rt = RadioTap(present="dBm_AntSignal", dBm_AntSignal=signal)
    d = Dot11(type=0, subtype=4, addr1=BCAST, addr2=CLIENT, addr3=BCAST, SC=sc(seq))
    return (rt / d / Dot11ProbeReq()
            / Dot11Elt(ID="SSID", info=CORP_SSID.encode())
            / Dot11Elt(ID="Rates", info=RATES))


def probe_resp(bssid, channel, rsn_ie, signal, seq):
    rt = RadioTap(present="dBm_AntSignal", dBm_AntSignal=signal)
    d = Dot11(type=0, subtype=5, addr1=CLIENT, addr2=bssid, addr3=bssid, SC=sc(seq))
    body = Dot11ProbeResp(timestamp=0, beacon_interval=100, cap="ESS+privacy")
    return (rt / d / body
            / Dot11Elt(ID="SSID", info=CORP_SSID.encode())
            / Dot11Elt(ID="Rates", info=RATES)
            / Dot11Elt(ID="DSset", info=bytes([channel]))
            / Dot11Elt(ID=48, info=rsn_ie))


def build():
    pkts = []
    # Steady-state survey: each AP beacons a few times. The LEGITIMATE corporate
    # AP has a strong, STEADY signal from its known location (-45..-46 dBm).
    pkts.append(beacon(CORP_BSSID, CORP_SSID, 6, RSN_WPA2_PMF, -45, 100))
    pkts.append(beacon(GUEST_BSSID, GUEST_SSID, 1, RSN_WPA2_PMF, -58, 200))
    # Rogue evil twin: same SSID, locally-administered BSSID, channel 11, PMF off,
    # and a weaker/odd signal that WANDERS (it is not at the known AP location).
    pkts.append(rogue_beacon(-71, 300))
    pkts.append(beacon(CORP_BSSID, CORP_SSID, 6, RSN_WPA2_PMF, -46, 101))
    pkts.append(rogue_beacon(-66, 301))
    pkts.append(beacon(GUEST_BSSID, GUEST_SSID, 1, RSN_WPA2_PMF, -59, 201))
    pkts.append(beacon(CORP_BSSID, CORP_SSID, 6, RSN_WPA2_PMF, -45, 102))
    pkts.append(rogue_beacon(-74, 302))

    # The client actively probes for PEN210-CORP; BOTH the real AP and the rogue
    # answer. This is the client-risk moment: the client may pick the rogue.
    pkts.append(probe_req(10, -50))
    pkts.append(probe_resp(CORP_BSSID, 6, RSN_WPA2_PMF, -45, 103))
    pkts.append(probe_resp(ROGUE_BSSID, 11, RSN_WPA2_NOPMF, -69, 303))

    # A little more steady-state beaconing to flesh out the survey.
    pkts.append(beacon(CORP_BSSID, CORP_SSID, 6, RSN_WPA2_PMF, -46, 103))
    pkts.append(rogue_beacon(-70, 304))
    pkts.append(beacon(GUEST_BSSID, GUEST_SSID, 1, RSN_WPA2_PMF, -58, 202))
    return pkts


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "rogue-ap-lab.pcap"
    pkts = build()
    wrpcap(out, pkts)
    print(f"[+] wrote {len(pkts)} frames to {out}")
    print(f"    legit corporate BSSID : {CORP_BSSID}  (PEN210-CORP, ch 6, PMF required)")
    print(f"    the rogue is in there somewhere - that's the exercise.")


if __name__ == "__main__":
    main()
