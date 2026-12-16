#!/usr/bin/env python3
"""
generate_capture.py - build a small, SYNTHETIC IEEE 802.11 capture for offline
study of *wireless network architecture* (PEN-210 Module 02).

The file this writes lets anyone practise identifying networks, reading beacons
and probe frames, and following the authentication/association state machine in
Wireshark/tshark WITHOUT any wireless hardware, monitor mode, or capturing
anyone else's real traffic.

Everything here is fabricated locally:
  - Every MAC address is in the locally-administered, non-routable 02:xx space.
  - Every SSID is a lab name (PEN210-*). No real network is contacted.
  - The script only writes a file; it transmits nothing.

Scenario encoded in the capture
--------------------------------
  * ESS "PEN210-CORP"  : two APs (BSSes) sharing one SSID on channels 1 and 11,
                         so a client can roam between them  -> demonstrates ESS.
  * Open BSS "PEN210-GUEST" on channel 6 (no privacy bit).
  * A cloaked/hidden BSS on channel 6 whose SSID is revealed only by an active
    probe request/response exchange.
  * An ad-hoc IBSS "PEN210-ADHOC" on channel 1 (two peers, no AP).
  * A full join to PEN210-CORP (AP1): probe -> auth -> assoc, with an
    association response that carries a memorable AID used as a lab flag.
  * A roam: the same client auth/assoc to AP2 of the same ESS.

Pinned dependency: scapy==2.6.1   (pip install scapy==2.6.1)
Tested with Python 3.11-3.15.

Usage:
    python3 generate_capture.py                 # writes wireless-networks.pcap
    python3 generate_capture.py out.pcap        # custom output path
"""
import sys
from scapy.all import (
    RadioTap, Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp,
    Dot11Auth, Dot11AssoReq, Dot11AssoResp, Dot11Deauth, Dot11Elt,
    Dot11QoS, LLC, SNAP, wrpcap,
)

# ---- Lab identities (all locally administered, fabricated) -------------------
CORP_AP1 = "02:00:5e:c0:00:01"   # ESS PEN210-CORP, BSS #1, channel 1
CORP_AP2 = "02:00:5e:c0:00:02"   # ESS PEN210-CORP, BSS #2, channel 11
GUEST_AP = "02:00:5e:60:00:06"   # open BSS PEN210-GUEST, channel 6
HIDDEN_AP = "02:00:5e:11:dd:e0"  # cloaked BSS, channel 6
ADHOC_A = "02:00:5e:ad:00:0a"    # IBSS peer A
ADHOC_B = "02:00:5e:ad:00:0b"    # IBSS peer B

STA_LAPTOP = "02:00:5e:aa:00:07" # lab client that joins and then roams
STA_PHONE  = "02:00:5e:aa:00:42" # lab client that only probes

BCAST = "ff:ff:ff:ff:ff:ff"

CORP_SSID   = "PEN210-CORP"
GUEST_SSID  = "PEN210-GUEST"
HIDDEN_SSID = "PEN210-SECRET"
ADHOC_SSID  = "PEN210-ADHOC"

# A fabricated BSSID that belongs to the IBSS. For an ad-hoc cell the BSSID is a
# random locally-administered value, NOT a device MAC.
IBSS_BSSID = "02:ad:0c:13:37:00"

RATES = b"\x82\x84\x8b\x96\x0c\x12\x18\x24"


def sc(seq, frag=0):
    """Build the 802.11 Sequence Control value from a sequence number."""
    return (seq << 4) | (frag & 0x0F)


# ---- Management frames -------------------------------------------------------
def beacon(bssid, ssid, channel, seq, privacy=False, ibss=False):
    """A Beacon (management, subtype 8) advertising a BSS or IBSS."""
    cap = []
    cap.append("IBSS" if ibss else "ESS")
    if privacy:
        cap.append("privacy")
    cap.append("short-slot")
    dot11 = Dot11(type=0, subtype=8, addr1=BCAST, addr2=bssid, addr3=bssid, SC=sc(seq))
    body = Dot11Beacon(timestamp=0, beacon_interval=100, cap="+".join(cap))
    ssid_el = Dot11Elt(ID="SSID", info=ssid)
    rates = Dot11Elt(ID="Rates", info=RATES)
    chan = Dot11Elt(ID="DSset", info=bytes([channel]))
    return RadioTap() / dot11 / body / ssid_el / rates / chan


def hidden_beacon(bssid, channel, seq):
    """Beacon from a cloaked network: SSID element present but zero length."""
    dot11 = Dot11(type=0, subtype=8, addr1=BCAST, addr2=bssid, addr3=bssid, SC=sc(seq))
    body = Dot11Beacon(timestamp=0, beacon_interval=100, cap="ESS+privacy+short-slot")
    ssid_el = Dot11Elt(ID="SSID", info=b"")          # zero-length = cloaked
    rates = Dot11Elt(ID="Rates", info=RATES)
    chan = Dot11Elt(ID="DSset", info=bytes([channel]))
    return RadioTap() / dot11 / body / ssid_el / rates / chan


def probe_req(sta, ssid, seq):
    """Directed probe request (subtype 4). ssid=b'' is a wildcard/broadcast probe."""
    dot11 = Dot11(type=0, subtype=4, addr1=BCAST, addr2=sta, addr3=BCAST, SC=sc(seq))
    return RadioTap() / dot11 / Dot11ProbeReq() / Dot11Elt(ID="SSID", info=ssid) \
        / Dot11Elt(ID="Rates", info=RATES)


def probe_resp(bssid, sta, ssid, channel, seq, privacy=True):
    dot11 = Dot11(type=0, subtype=5, addr1=sta, addr2=bssid, addr3=bssid, SC=sc(seq))
    cap = "ESS+privacy+short-slot" if privacy else "ESS+short-slot"
    body = Dot11ProbeResp(timestamp=0, beacon_interval=100, cap=cap)
    return RadioTap() / dot11 / body / Dot11Elt(ID="SSID", info=ssid) \
        / Dot11Elt(ID="Rates", info=RATES) \
        / Dot11Elt(ID="DSset", info=bytes([channel]))


def auth(src, dst, bssid, seqnum, status, sc_seq):
    """Open System authentication frame (subtype 11)."""
    dot11 = Dot11(type=0, subtype=11, addr1=dst, addr2=src, addr3=bssid, SC=sc(sc_seq))
    return RadioTap() / dot11 / Dot11Auth(algo=0, seqnum=seqnum, status=status)


def assoc_req(sta, bssid, ssid, seq):
    dot11 = Dot11(type=0, subtype=0, addr1=bssid, addr2=sta, addr3=bssid, SC=sc(seq))
    body = Dot11AssoReq(cap="ESS+privacy+short-slot", listen_interval=10)
    return RadioTap() / dot11 / body / Dot11Elt(ID="SSID", info=ssid) \
        / Dot11Elt(ID="Rates", info=RATES)


def assoc_resp(sta, bssid, aid, status, seq):
    dot11 = Dot11(type=0, subtype=1, addr1=sta, addr2=bssid, addr3=bssid, SC=sc(seq))
    body = Dot11AssoResp(cap="ESS+privacy+short-slot", status=status, AID=aid)
    return RadioTap() / dot11 / body / Dot11Elt(ID="Rates", info=RATES)


def reassoc_req(sta, bssid, ssid, seq):
    """Reassociation request (subtype 2) used when roaming within an ESS."""
    dot11 = Dot11(type=0, subtype=2, addr1=bssid, addr2=sta, addr3=bssid, SC=sc(seq))
    # Dot11AssoReq layer is reused for the body fields; subtype marks it reassoc.
    body = Dot11AssoReq(cap="ESS+privacy+short-slot", listen_interval=10)
    return RadioTap() / dot11 / body / Dot11Elt(ID="SSID", info=ssid) \
        / Dot11Elt(ID="Rates", info=RATES)


# ---- Control frames ----------------------------------------------------------
def ack(dst):
    """Acknowledgement (type 1, subtype 13). Only addr1 is present."""
    return RadioTap() / Dot11(type=1, subtype=13, addr1=dst)


# ---- Data frames -------------------------------------------------------------
def data_frame(sta, bssid, payload, seq, to_ds=True):
    """A QoS data frame (type 2, subtype 8) carrying an LLC/SNAP payload."""
    if to_ds:
        dot11 = Dot11(type=2, subtype=8, FCfield="to-DS",
                      addr1=bssid, addr2=sta, addr3=bssid, SC=sc(seq))
    else:
        dot11 = Dot11(type=2, subtype=8, FCfield="from-DS",
                      addr1=sta, addr2=bssid, addr3=bssid, SC=sc(seq))
    return RadioTap() / dot11 / Dot11QoS() / LLC() / SNAP() / payload


def ibss_data(src, dst, bssid, payload, seq):
    """Data in an IBSS: ToDS=0, FromDS=0; addr3 holds the IBSS BSSID."""
    dot11 = Dot11(type=2, subtype=8, addr1=dst, addr2=src, addr3=bssid, SC=sc(seq))
    return RadioTap() / dot11 / Dot11QoS() / LLC() / SNAP() / payload


def build():
    pkts = []

    # --- Discovery: beacons from every network in range --------------------
    # ESS PEN210-CORP advertised by two BSSes (same SSID, different BSSID/chan).
    pkts.append(beacon(CORP_AP1, CORP_SSID, channel=1,  seq=100, privacy=True))
    pkts.append(beacon(CORP_AP2, CORP_SSID, channel=11, seq=400, privacy=True))
    # Open guest network, no privacy bit.
    pkts.append(beacon(GUEST_AP, GUEST_SSID, channel=6, seq=300, privacy=False))
    # Cloaked/hidden network: beacon carries an empty SSID.
    pkts.append(hidden_beacon(HIDDEN_AP, channel=6, seq=700))
    # Ad-hoc IBSS beacon (IBSS capability bit set; BSSID is a random LA value).
    pkts.append(beacon(IBSS_BSSID, ADHOC_SSID, channel=1, seq=900, ibss=True))

    # --- Active discovery: a phone broadcast-probes, APs answer -------------
    pkts.append(probe_req(STA_PHONE, b"", seq=20))            # wildcard probe
    pkts.append(probe_resp(CORP_AP1, STA_PHONE, CORP_SSID, channel=1, seq=101))
    pkts.append(probe_resp(GUEST_AP, STA_PHONE, GUEST_SSID, channel=6, seq=301, privacy=False))

    # --- Revealing the hidden SSID with a directed probe --------------------
    pkts.append(probe_req(STA_LAPTOP, HIDDEN_SSID, seq=10))   # directed probe
    pkts.append(probe_resp(HIDDEN_AP, STA_LAPTOP, HIDDEN_SSID, channel=6, seq=701))

    # --- The join: laptop authenticates + associates to CORP AP1 -----------
    pkts.append(probe_req(STA_LAPTOP, CORP_SSID, seq=11))
    pkts.append(probe_resp(CORP_AP1, STA_LAPTOP, CORP_SSID, channel=1, seq=102))
    pkts.append(auth(STA_LAPTOP, CORP_AP1, CORP_AP1, seqnum=1, status=0, sc_seq=12))
    pkts.append(ack(STA_LAPTOP))
    pkts.append(auth(CORP_AP1, STA_LAPTOP, CORP_AP1, seqnum=2, status=0, sc_seq=103))
    pkts.append(ack(CORP_AP1))
    pkts.append(assoc_req(STA_LAPTOP, CORP_AP1, CORP_SSID, seq=13))
    pkts.append(ack(STA_LAPTOP))
    # Association response: AID 0x002A (42) is the join flag for this exercise.
    pkts.append(assoc_resp(STA_LAPTOP, CORP_AP1, aid=0x002A, status=0, seq=104))
    pkts.append(ack(CORP_AP1))

    # --- A little data exchange through AP1 --------------------------------
    pkts.append(data_frame(STA_LAPTOP, CORP_AP1, b"corp-uplink-0001", seq=14, to_ds=True))
    pkts.append(data_frame(STA_LAPTOP, CORP_AP1, b"corp-downlink-0001", seq=105, to_ds=False))

    # --- Roam within the ESS: reassociate to AP2 ---------------------------
    pkts.append(auth(STA_LAPTOP, CORP_AP2, CORP_AP2, seqnum=1, status=0, sc_seq=15))
    pkts.append(auth(CORP_AP2, STA_LAPTOP, CORP_AP2, seqnum=2, status=0, sc_seq=401))
    pkts.append(reassoc_req(STA_LAPTOP, CORP_AP2, CORP_SSID, seq=16))
    pkts.append(assoc_resp(STA_LAPTOP, CORP_AP2, aid=0x002B, status=0, seq=402))

    # --- Ad-hoc traffic between the two IBSS peers -------------------------
    pkts.append(ibss_data(ADHOC_A, ADHOC_B, IBSS_BSSID, b"adhoc-ping-01", seq=50))
    pkts.append(ibss_data(ADHOC_B, ADHOC_A, IBSS_BSSID, b"adhoc-pong-01", seq=60))

    # --- A rejected association (wrong network / full AP) ------------------
    pkts.append(auth(STA_PHONE, GUEST_AP, GUEST_AP, seqnum=1, status=0, sc_seq=21))
    pkts.append(auth(GUEST_AP, STA_PHONE, GUEST_AP, seqnum=2, status=0, sc_seq=302))
    pkts.append(assoc_req(STA_PHONE, GUEST_AP, GUEST_SSID, seq=22))
    # status=17 -> "association denied: AP unable to handle more stations".
    pkts.append(assoc_resp(STA_PHONE, GUEST_AP, aid=0, status=17, seq=303))

    # --- Eviction: AP1 deauthenticates the laptop with a reason code -------
    pkts.append(deauth := RadioTap() / Dot11(type=0, subtype=12, addr1=STA_LAPTOP,
                addr2=CORP_AP1, addr3=CORP_AP1, SC=sc(106)) / Dot11Deauth(reason=2))

    return pkts


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "wireless-networks.pcap"
    pkts = build()
    wrpcap(out, pkts)
    print(f"[+] wrote {len(pkts)} frames to {out}")


if __name__ == "__main__":
    main()
