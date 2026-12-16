#!/usr/bin/env python3
"""
generate_capture.py - build a small, SYNTHETIC IEEE 802.11 capture for offline study.

This writes a .pcap containing hand-crafted 802.11 management, control and data
frames so that everyone can practise frame dissection in Wireshark/tshark WITHOUT
any wireless hardware, monitor mode, or capturing anyone's real traffic.

Everything here is fabricated locally:
  - All MAC addresses are in the locally-administered, non-routable 02:00:5e:... space.
  - All SSIDs are lab names (PEN210-*).
  - No real network is contacted; the script only writes a file.

Pinned dependency: scapy==2.6.1   (pip install scapy==2.6.1)

Usage:
    python3 generate_capture.py            # writes 80211-lab.pcap in the cwd
    python3 generate_capture.py out.pcap   # custom output path
"""
import sys
from scapy.all import (
    RadioTap, Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp,
    Dot11Auth, Dot11AssoReq, Dot11AssoResp, Dot11Deauth, Dot11Elt,
    Dot11QoS, LLC, SNAP, wrpcap,
)

# ---- Lab identities (all locally administered, fabricated) -------------------
AP1_BSSID = "02:00:5e:10:00:01"   # advertises PEN210-OPEN on channel 6
AP2_BSSID = "02:00:5e:10:00:02"   # hidden SSID AP on channel 11
STA_MAC   = "02:00:5e:aa:00:07"   # our lab client station
BCAST     = "ff:ff:ff:ff:ff:ff"

OPEN_SSID   = "PEN210-OPEN"
HIDDEN_SSID = "PEN210-HIDDEN"


def sc(seq, frag=0):
    """Build the 802.11 Sequence Control value from a sequence number."""
    return (seq << 4) | (frag & 0x0F)


def beacon(bssid, ssid, channel, seq):
    """A Beacon (management, subtype 8) advertising a BSS."""
    dot11 = Dot11(type=0, subtype=8, addr1=BCAST, addr2=bssid, addr3=bssid, SC=sc(seq))
    # cap 0x0401 -> ESS + privacy off here for the open net; keep it simple.
    body = Dot11Beacon(timestamp=0, beacon_interval=100, cap="ESS+short-slot")
    ssid_el = Dot11Elt(ID="SSID", info=ssid)
    rates   = Dot11Elt(ID="Rates", info=b"\x82\x84\x8b\x96\x0c\x12\x18\x24")
    chan    = Dot11Elt(ID="DSset", info=bytes([channel]))
    return RadioTap() / dot11 / body / ssid_el / rates / chan


def hidden_beacon(bssid, channel, seq):
    """Beacon from a 'hidden' network: SSID element present but zero length."""
    dot11 = Dot11(type=0, subtype=8, addr1=BCAST, addr2=bssid, addr3=bssid, SC=sc(seq))
    body = Dot11Beacon(timestamp=0, beacon_interval=100, cap="ESS+privacy")
    ssid_el = Dot11Elt(ID="SSID", info=b"")           # zero-length = cloaked
    rates   = Dot11Elt(ID="Rates", info=b"\x82\x84\x8b\x96")
    chan    = Dot11Elt(ID="DSset", info=bytes([channel]))
    return RadioTap() / dot11 / body / ssid_el / rates / chan


def probe_req(sta, ssid, seq):
    dot11 = Dot11(type=0, subtype=4, addr1=BCAST, addr2=sta, addr3=BCAST, SC=sc(seq))
    return RadioTap() / dot11 / Dot11ProbeReq() / Dot11Elt(ID="SSID", info=ssid) \
        / Dot11Elt(ID="Rates", info=b"\x82\x84\x8b\x96")


def probe_resp(bssid, sta, ssid, channel, seq):
    dot11 = Dot11(type=0, subtype=5, addr1=sta, addr2=bssid, addr3=bssid, SC=sc(seq))
    body = Dot11ProbeResp(timestamp=0, beacon_interval=100, cap="ESS+privacy")
    return RadioTap() / dot11 / body / Dot11Elt(ID="SSID", info=ssid) \
        / Dot11Elt(ID="Rates", info=b"\x82\x84\x8b\x96") \
        / Dot11Elt(ID="DSset", info=bytes([channel]))


def auth(src, dst, bssid, seqnum, status, sc_seq):
    """Open System authentication frame (subtype 11)."""
    dot11 = Dot11(type=0, subtype=11, addr1=dst, addr2=src, addr3=bssid, SC=sc(sc_seq))
    # algo=0 open system; seqnum = 1 (request) / 2 (response)
    return RadioTap() / dot11 / Dot11Auth(algo=0, seqnum=seqnum, status=status)


def assoc_req(sta, bssid, ssid, seq):
    dot11 = Dot11(type=0, subtype=0, addr1=bssid, addr2=sta, addr3=bssid, SC=sc(seq))
    body = Dot11AssoReq(cap="ESS+short-slot", listen_interval=10)
    return RadioTap() / dot11 / body / Dot11Elt(ID="SSID", info=ssid) \
        / Dot11Elt(ID="Rates", info=b"\x82\x84\x8b\x96")


def assoc_resp(sta, bssid, aid, status, seq):
    dot11 = Dot11(type=0, subtype=1, addr1=sta, addr2=bssid, addr3=bssid, SC=sc(seq))
    body = Dot11AssoResp(cap="ESS+short-slot", status=status, AID=aid)
    return RadioTap() / dot11 / body / Dot11Elt(ID="Rates", info=b"\x82\x84\x8b\x96")


def ack(dst, seq):
    """Control frame: Acknowledgement (type 1, subtype 13). Only addr1 is present."""
    return RadioTap() / Dot11(type=1, subtype=13, addr1=dst)


def rts(src, dst, seq):
    """Control frame: Request To Send (type 1, subtype 11)."""
    return RadioTap() / Dot11(type=1, subtype=11, addr1=dst, addr2=src)


def data_frame(sta, bssid, payload, seq, to_ds=True):
    """A QoS data frame (type 2, subtype 8) carrying an LLC/SNAP payload."""
    if to_ds:
        dot11 = Dot11(type=2, subtype=8, FCfield="to-DS",
                      addr1=bssid, addr2=sta, addr3=bssid, SC=sc(seq))
    else:
        dot11 = Dot11(type=2, subtype=8, FCfield="from-DS",
                      addr1=sta, addr2=bssid, addr3=bssid, SC=sc(seq))
    return RadioTap() / dot11 / Dot11QoS() / LLC() / SNAP() / payload


def deauth(src, dst, bssid, reason, seq):
    dot11 = Dot11(type=0, subtype=12, addr1=dst, addr2=src, addr3=bssid, SC=sc(seq))
    return RadioTap() / dot11 / Dot11Deauth(reason=reason)


def build():
    pkts = []
    # --- Discovery: beacons from two APs ------------------------------------
    pkts.append(beacon(AP1_BSSID, OPEN_SSID, channel=6, seq=100))
    pkts.append(hidden_beacon(AP2_BSSID, channel=11, seq=200))
    # --- Active probing reveals the hidden SSID -----------------------------
    pkts.append(probe_req(STA_MAC, HIDDEN_SSID, seq=10))
    pkts.append(probe_resp(AP2_BSSID, STA_MAC, HIDDEN_SSID, channel=11, seq=201))
    # --- The join: auth -> assoc with AP1 (PEN210-OPEN) ---------------------
    pkts.append(auth(STA_MAC, AP1_BSSID, AP1_BSSID, seqnum=1, status=0, sc_seq=11))
    pkts.append(ack(STA_MAC, seq=0))
    pkts.append(auth(AP1_BSSID, STA_MAC, AP1_BSSID, seqnum=2, status=0, sc_seq=101))
    pkts.append(assoc_req(STA_MAC, AP1_BSSID, OPEN_SSID, seq=12))
    # Association response carries a memorable, extractable sequence number.
    pkts.append(assoc_resp(STA_MAC, AP1_BSSID, aid=0xC001, status=0, seq=1337))
    pkts.append(ack(AP1_BSSID, seq=0))
    # --- A little data exchange --------------------------------------------
    pkts.append(rts(STA_MAC, AP1_BSSID, seq=0))
    pkts.append(data_frame(STA_MAC, AP1_BSSID, b"lab-uplink-0001", seq=13, to_ds=True))
    pkts.append(data_frame(STA_MAC, AP1_BSSID, b"lab-downlink-0001", seq=102, to_ds=False))
    # --- The eviction: a spoofed-looking deauth with a reason code ----------
    pkts.append(deauth(AP1_BSSID, STA_MAC, AP1_BSSID, reason=7, seq=103))
    return pkts


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "80211-lab.pcap"
    pkts = build()
    wrpcap(out, pkts)
    print(f"[+] wrote {len(pkts)} frames to {out}")


if __name__ == "__main__":
    main()
