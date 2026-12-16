#!/usr/bin/env python3
"""
generate_wifi_capture.py - build a SYNTHETIC IEEE 802.11 capture for offline study.

This writes a small .pcap that models a quiet neighbourhood of Wi-Fi networks as
seen by a wireless adapter in monitor mode, PLUS one benign connection to a network
the learner owns. Nothing is ever transmitted; the script only writes a file.

The capture is designed so a beginner can, using Wireshark / tshark ONLY:

  1. enumerate every network: SSID, BSSID, channel;
  2. classify each network's security from its beacon (Open / WEP / WPA2-Personal /
     WPA2-Enterprise / WPA3-SAE);
  3. spot a ROGUE / EVIL-TWIN access point - a second AP beaconing the SAME SSID as
     a legitimate one but with a DIFFERENT BSSID and WEAKER security; and
  4. extract a planted marker string from an unencrypted data frame.

Everything is fabricated locally:
  - MAC/BSSID addresses are in the locally-administered 02:00:5e:... space.
  - SSIDs are lab names beginning with "SEC100-".
  - Nonces / MICs in the handshake are fixed byte patterns, NOT real crypto material.
  - No radio, no monitor mode, no capture of anyone's real traffic is involved.

Pinned dependency: scapy==2.6.1    (pip install scapy==2.6.1)
Analyse with:      Wireshark / tshark 4.x or newer.

Usage:
    python3 generate_wifi_capture.py                 # writes wifi-lab.pcap in the cwd
    python3 generate_wifi_capture.py out.pcap        # custom output path
"""
import sys

from scapy.all import (
    RadioTap, Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp,
    Dot11Auth, Dot11AssoReq, Dot11AssoResp,
    Dot11Elt, Dot11QoS, LLC, SNAP, Raw, wrpcap,
)
from scapy.layers.eap import EAPOL

BCAST = "ff:ff:ff:ff:ff:ff"

# The marker lives in a cleartext data frame on the OPEN guest network, so the
# learner sees first-hand why open Wi-Fi leaks: anyone in radio range reads it.
MARKER = b"SEC100{rf_1s_a_broadcast_med1um}"

# ---------------------------------------------------------------------------
# RSN (802.11i) information elements. The bytes an AP puts in its beacon are
# exactly what a client - and an analyst - reads to learn the network's security.
#   AKM suite 00:0f:ac:01 = 802.1X  (WPA2-Enterprise)
#   AKM suite 00:0f:ac:02 = PSK     (WPA2-Personal)
#   AKM suite 00:0f:ac:08 = SAE     (WPA3-Personal)
# The last 2 bytes are RSN Capabilities; bit 6 = MFPR (PMF required),
# bit 7 = MFPC (PMF capable). WPA3-SAE mandates PMF, so both are set (0x00c0).
# ---------------------------------------------------------------------------
RSN_WPA2_PSK = (
    b"\x01\x00"                     # RSN version 1
    b"\x00\x0f\xac\x04"             # group cipher: CCMP (AES)
    b"\x01\x00\x00\x0f\xac\x04"     # 1 pairwise cipher: CCMP
    b"\x01\x00\x00\x0f\xac\x02"     # 1 AKM: PSK
    b"\x00\x00"                     # RSN caps: no PMF
)
RSN_WPA2_ENTERPRISE = (
    b"\x01\x00"
    b"\x00\x0f\xac\x04"
    b"\x01\x00\x00\x0f\xac\x04"
    b"\x01\x00\x00\x0f\xac\x01"     # 1 AKM: 802.1X  <-- Enterprise
    b"\x00\x00"
)
RSN_WPA3_SAE = (
    b"\x01\x00"
    b"\x00\x0f\xac\x04"
    b"\x01\x00\x00\x0f\xac\x04"
    b"\x01\x00\x00\x0f\xac\x08"     # 1 AKM: SAE  <-- WPA3-Personal
    b"\xc0\x00"                     # RSN caps: MFPC + MFPR (PMF required)
)

# ---------------------------------------------------------------------------
# The lab's radio environment. Each tuple: (ssid, bssid, channel, security).
# "security" drives how the beacon is built. SEC100-HOME appears TWICE - the
# legitimate WPA2 AP and an OPEN evil twin on a different BSSID/channel.
# ---------------------------------------------------------------------------
NETWORKS = [
    # ssid,            bssid,                channel, security
    ("SEC100-HOME",   "02:00:5e:00:00:01",  6,   "wpa2-psk"),        # legit home AP
    ("SEC100-GUEST",  "02:00:5e:00:00:02",  1,   "open"),            # open guest
    ("SEC100-LEGACY", "02:00:5e:00:00:03",  1,   "wep"),             # ancient WEP AP
    ("SEC100-CORP",   "02:00:5e:00:00:04",  36,  "wpa2-enterprise"), # 802.1X
    ("SEC100-SECURE", "02:00:5e:00:00:05",  149, "wpa3-sae"),        # WPA3-SAE
    ("SEC100-HOME",   "02:00:5e:de:ad:11",  11,  "open"),            # EVIL TWIN (rogue)
]

STA_MAC = "02:00:5e:22:00:07"   # the learner's own client station


def sc(seq, frag=0):
    """802.11 Sequence-Control value from a sequence number."""
    return (seq << 4) | (frag & 0x0F)


def beacon(ssid, bssid, channel, security, seq):
    """One beacon frame advertising a network's SSID, channel and security."""
    # WEP sets the Privacy capability bit but carries NO RSN element; Open sets
    # neither; WPA2/WPA3 set Privacy AND an RSN element describing the AKM/cipher.
    cap = "ESS" if security == "open" else "ESS+privacy"
    d = Dot11(type=0, subtype=8, addr1=BCAST, addr2=bssid, addr3=bssid, SC=sc(seq))
    frame = (RadioTap() / d
             / Dot11Beacon(timestamp=0, beacon_interval=100, cap=cap)
             / Dot11Elt(ID="SSID", info=ssid)
             / Dot11Elt(ID="Rates", info=b"\x82\x84\x8b\x96\x0c\x12\x18\x24")
             / Dot11Elt(ID="DSset", info=bytes([channel])))
    rsn = {
        "wpa2-psk": RSN_WPA2_PSK,
        "wpa2-enterprise": RSN_WPA2_ENTERPRISE,
        "wpa3-sae": RSN_WPA3_SAE,
    }.get(security)
    if rsn is not None:
        frame = frame / Dot11Elt(ID=48, info=rsn)   # ID 48 = RSN element
    return frame


def probe_req(ssid, seq):
    """A client actively probing for a named network (leaks the SSID it wants)."""
    d = Dot11(type=0, subtype=4, addr1=BCAST, addr2=STA_MAC, addr3=BCAST, SC=sc(seq))
    return (RadioTap() / d / Dot11ProbeReq()
            / Dot11Elt(ID="SSID", info=ssid)
            / Dot11Elt(ID="Rates", info=b"\x82\x84\x8b\x96"))


def probe_resp(ssid, bssid, channel, security, seq):
    cap = "ESS" if security == "open" else "ESS+privacy"
    d = Dot11(type=0, subtype=5, addr1=STA_MAC, addr2=bssid, addr3=bssid, SC=sc(seq))
    frame = (RadioTap() / d
             / Dot11ProbeResp(timestamp=0, beacon_interval=100, cap=cap)
             / Dot11Elt(ID="SSID", info=ssid)
             / Dot11Elt(ID="Rates", info=b"\x82\x84\x8b\x96")
             / Dot11Elt(ID="DSset", info=bytes([channel])))
    if security == "wpa2-psk":
        frame = frame / Dot11Elt(ID=48, info=RSN_WPA2_PSK)
    return frame


def auth(src, dst, bssid, seqnum, seq):
    """Open-System authentication (subtype 11)."""
    d = Dot11(type=0, subtype=11, addr1=dst, addr2=src, addr3=bssid, SC=sc(seq))
    return RadioTap() / d / Dot11Auth(algo=0, seqnum=seqnum, status=0)


def assoc_req(bssid, ssid, seq):
    d = Dot11(type=0, subtype=0, addr1=bssid, addr2=STA_MAC, addr3=bssid, SC=sc(seq))
    return (RadioTap() / d / Dot11AssoReq(cap="ESS+privacy", listen_interval=10)
            / Dot11Elt(ID="SSID", info=ssid)
            / Dot11Elt(ID="Rates", info=b"\x82\x84\x8b\x96")
            / Dot11Elt(ID=48, info=RSN_WPA2_PSK))


def assoc_resp(bssid, aid, seq):
    d = Dot11(type=0, subtype=1, addr1=STA_MAC, addr2=bssid, addr3=bssid, SC=sc(seq))
    return (RadioTap() / d / Dot11AssoResp(cap="ESS+privacy", status=0, AID=aid)
            / Dot11Elt(ID="Rates", info=b"\x82\x84\x8b\x96"))


def ack(ra):
    """Acknowledgement (type 1, subtype 13): only the Receiver Address."""
    return RadioTap() / Dot11(type=1, subtype=13, addr1=ra)


def data_frame(bssid, payload, seq, to_ds=True):
    """Cleartext QoS data frame (type 2, subtype 8) carrying an LLC/SNAP payload."""
    if to_ds:
        d = Dot11(type=2, subtype=8, FCfield="to-DS",
                  addr1=bssid, addr2=STA_MAC, addr3=bssid, SC=sc(seq))
    else:
        d = Dot11(type=2, subtype=8, FCfield="from-DS",
                  addr1=STA_MAC, addr2=bssid, addr3=bssid, SC=sc(seq))
    return RadioTap() / d / Dot11QoS() / LLC() / SNAP() / Raw(load=payload)


def eapol_key(src, dst, bssid, key_info, replay, nonce, seq):
    """One EAPOL-Key frame of a WPA2 4-way handshake (fabricated nonce/MIC)."""
    body = (
        b"\x02"                              # Descriptor type: RSN (2)
        + key_info.to_bytes(2, "big")        # Key Information
        + (16).to_bytes(2, "big")            # Key Length: 16 (CCMP)
        + replay.to_bytes(8, "big")          # Replay Counter
        + nonce                              # Key Nonce (32 bytes)
        + b"\x00" * 16                       # Key IV
        + b"\x00" * 8                        # Key RSC
        + b"\x00" * 8                        # Key ID (reserved)
        + b"\x11" * 16                       # Key MIC (fake; non-zero)
        + (0).to_bytes(2, "big")             # Key Data Length: 0
    )
    to_ds = (src == STA_MAC)
    if to_ds:
        d = Dot11(type=2, subtype=0, FCfield="to-DS",
                  addr1=bssid, addr2=STA_MAC, addr3=bssid, SC=sc(seq))
    else:
        d = Dot11(type=2, subtype=0, FCfield="from-DS",
                  addr1=STA_MAC, addr2=bssid, addr3=bssid, SC=sc(seq))
    return RadioTap() / d / LLC() / SNAP(code=0x888e) / EAPOL(version=2, type=3) / Raw(load=body)


def four_way(bssid, base_replay, base_seq):
    """One full WPA2 4-way handshake: [M1, ack, M2, ack, M3, ack, M4, ack]."""
    anonce = b"\xa1" * 32
    snonce = b"\x51" * 32
    m1 = eapol_key(bssid, STA_MAC, bssid, 0x008a, base_replay,     anonce,         base_seq)
    m2 = eapol_key(STA_MAC, bssid, bssid, 0x010a, base_replay,     snonce,         base_seq + 1)
    m3 = eapol_key(bssid, STA_MAC, bssid, 0x13ca, base_replay + 1, anonce,         base_seq + 2)
    m4 = eapol_key(STA_MAC, bssid, bssid, 0x030a, base_replay + 1, b"\x00" * 32,   base_seq + 3)
    return [m1, ack(STA_MAC), m2, ack(bssid), m3, ack(STA_MAC), m4, ack(bssid)]


def build():
    pkts = []

    # --- 1) Beacon sweep: two beacons from every AP in range ----------------
    seq = 100
    for _round in range(2):
        for ssid, bssid, channel, security in NETWORKS:
            pkts.append(beacon(ssid, bssid, channel, security, seq))
            seq += 1

    # --- 2) The client probes for networks it has joined before -------------
    # It names SEC100-HOME - and BOTH the real AP and the evil twin answer.
    home_legit = NETWORKS[0]      # SEC100-HOME, wpa2-psk, ch 6
    evil_twin  = NETWORKS[5]      # SEC100-HOME, open, ch 11
    pkts += [probe_req("SEC100-HOME", 10), ack(STA_MAC)]
    pkts += [probe_resp(*home_legit, seq=200), ack(home_legit[1])]
    pkts += [probe_resp(*evil_twin, seq=50), ack(evil_twin[1])]

    # --- 3) A benign connection to the LEGIT home AP (WPA2-PSK) -------------
    hb = home_legit[1]            # home BSSID
    pkts += [auth(STA_MAC, hb, hb, 1, 11), ack(STA_MAC)]
    pkts += [auth(hb, STA_MAC, hb, 2, 201), ack(hb)]
    pkts += [assoc_req(hb, "SEC100-HOME", 12), ack(STA_MAC)]
    pkts += [assoc_resp(hb, aid=0x0001, seq=202), ack(hb)]
    pkts += four_way(hb, base_replay=1, base_seq=203)
    pkts += [data_frame(hb, b"lab-uplink-0001", seq=20, to_ds=True), ack(hb)]

    # --- 4) The marker: a CLEARTEXT data frame on the OPEN guest network ----
    # Open networks have no link-layer encryption, so this payload is readable
    # by anyone in range - the whole point of the exercise.
    gb = NETWORKS[1][1]           # SEC100-GUEST BSSID
    pkts += [data_frame(gb, MARKER, seq=21, to_ds=True), ack(gb)]

    return pkts


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "wifi-lab.pcap"
    pkts = build()
    # Deterministic, ordered timestamps so the capture is reproducible.
    base = 1_700_000_000.0
    for i, p in enumerate(pkts):
        p.time = base + i * 0.05
    wrpcap(out, pkts)
    print(f"[+] wrote {len(pkts)} frames to {out}")


if __name__ == "__main__":
    main()
