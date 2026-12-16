#!/usr/bin/env python3
"""
generate_capture.py - build a SYNTHETIC IEEE 802.11 capture for offline study.

It writes a .pcap that tells one complete story for an AP the learner OWNS:

    discovery  ->  open-system auth  ->  association  ->  WPA2 4-way handshake
    ->  data  ->  a spoofed DEAUTH burst  ->  the client re-connects
    ->  a SECOND 4-way handshake  ->  a data frame carrying the lab flag
    ->  a graceful disassociation.

The point of the file is to show *why* a deauthentication frame is useful to an
attacker: it evicts an associated client, the client re-joins automatically, and
that re-join replays the 4-way EAPOL handshake - exactly the frames an attacker
needs to mount an offline WPA2-PSK password attack. Nothing here cracks anything;
the capture just lets you practise classifying frames and tracing the lifecycle
WITHOUT any radio, monitor mode, or capturing of anyone's real traffic.

Everything is fabricated locally:
  - MAC addresses are in the locally-administered 02:00:5e:... space.
  - The SSID is a lab name (PEN210-LAB-WPA2).
  - Nonces / MICs are fixed byte patterns, not real cryptographic material.
  - No network is contacted; the script only writes a file.

Pinned dependency: scapy==2.6.1    (pip install scapy==2.6.1)

Usage:
    python3 generate_capture.py                 # writes frames-lab.pcap in the cwd
    python3 generate_capture.py out.pcap        # custom output path
"""
import sys

from scapy.all import (
    RadioTap, Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp,
    Dot11Auth, Dot11AssoReq, Dot11AssoResp, Dot11Deauth, Dot11Disas,
    Dot11Elt, Dot11QoS, LLC, SNAP, Raw, wrpcap,
)
from scapy.layers.eap import EAPOL

# ---- Lab identities (all locally administered, fabricated) -------------------
AP_BSSID = "02:00:5e:11:06:aa"      # the AP the learner owns: PEN210-LAB-WPA2, ch 6
STA_MAC  = "02:00:5e:22:06:07"      # the learner's own client station
BCAST    = "ff:ff:ff:ff:ff:ff"

SSID     = "PEN210-LAB-WPA2"
CHANNEL  = 6

# The flag only appears in a data frame sent AFTER the second (post-deauth)
# handshake, so you have to trace the whole lifecycle to reach it.
FLAG = b"OSWP210{d3auth_f0rces_a_fresh_4way}"

# A standard RSN (WPA2) information element: CCMP group + pairwise, PSK AKM.
# The last two bytes are RSN Capabilities. 0x0000 = Protected Management Frames
# OFF, so plain deauth frames are honoured (the vulnerable default).
RSN_IE_NO_PMF = (
    b"\x01\x00"            # RSN version 1
    b"\x00\x0f\xac\x04"    # group cipher: CCMP
    b"\x01\x00\x00\x0f\xac\x04"   # 1 pairwise cipher: CCMP
    b"\x01\x00\x00\x0f\xac\x02"   # 1 AKM: PSK
    b"\x00\x00"            # RSN capabilities: MFPC=0, MFPR=0  (no PMF)
)


def sc(seq, frag=0):
    """802.11 Sequence-Control value from a sequence number."""
    return (seq << 4) | (frag & 0x0F)


# ---- Management frames -------------------------------------------------------
def beacon(seq):
    d = Dot11(type=0, subtype=8, addr1=BCAST, addr2=AP_BSSID, addr3=AP_BSSID, SC=sc(seq))
    body = Dot11Beacon(timestamp=0, beacon_interval=100, cap="ESS+privacy")
    return (RadioTap() / d / body
            / Dot11Elt(ID="SSID", info=SSID)
            / Dot11Elt(ID="Rates", info=b"\x82\x84\x8b\x96\x0c\x12\x18\x24")
            / Dot11Elt(ID="DSset", info=bytes([CHANNEL]))
            / Dot11Elt(ID=48, info=RSN_IE_NO_PMF))        # ID 48 = RSN


def probe_req(seq):
    d = Dot11(type=0, subtype=4, addr1=BCAST, addr2=STA_MAC, addr3=BCAST, SC=sc(seq))
    return (RadioTap() / d / Dot11ProbeReq()
            / Dot11Elt(ID="SSID", info=SSID)
            / Dot11Elt(ID="Rates", info=b"\x82\x84\x8b\x96"))


def probe_resp(seq):
    d = Dot11(type=0, subtype=5, addr1=STA_MAC, addr2=AP_BSSID, addr3=AP_BSSID, SC=sc(seq))
    body = Dot11ProbeResp(timestamp=0, beacon_interval=100, cap="ESS+privacy")
    return (RadioTap() / d / body
            / Dot11Elt(ID="SSID", info=SSID)
            / Dot11Elt(ID="Rates", info=b"\x82\x84\x8b\x96")
            / Dot11Elt(ID="DSset", info=bytes([CHANNEL]))
            / Dot11Elt(ID=48, info=RSN_IE_NO_PMF))


def auth(src, dst, seqnum, seq):
    """Open-System authentication (subtype 11). seqnum 1 = request, 2 = response."""
    d = Dot11(type=0, subtype=11, addr1=dst, addr2=src, addr3=AP_BSSID, SC=sc(seq))
    return RadioTap() / d / Dot11Auth(algo=0, seqnum=seqnum, status=0)


def assoc_req(seq):
    d = Dot11(type=0, subtype=0, addr1=AP_BSSID, addr2=STA_MAC, addr3=AP_BSSID, SC=sc(seq))
    body = Dot11AssoReq(cap="ESS+privacy", listen_interval=10)
    return (RadioTap() / d / body
            / Dot11Elt(ID="SSID", info=SSID)
            / Dot11Elt(ID="Rates", info=b"\x82\x84\x8b\x96")
            / Dot11Elt(ID=48, info=RSN_IE_NO_PMF))


def assoc_resp(aid, seq):
    d = Dot11(type=0, subtype=1, addr1=STA_MAC, addr2=AP_BSSID, addr3=AP_BSSID, SC=sc(seq))
    body = Dot11AssoResp(cap="ESS+privacy", status=0, AID=aid)
    return RadioTap() / d / body / Dot11Elt(ID="Rates", info=b"\x82\x84\x8b\x96")


def deauth(src, dst, reason, seq):
    d = Dot11(type=0, subtype=12, addr1=dst, addr2=src, addr3=AP_BSSID, SC=sc(seq))
    return RadioTap() / d / Dot11Deauth(reason=reason)


def disassoc(src, dst, reason, seq):
    d = Dot11(type=0, subtype=10, addr1=dst, addr2=src, addr3=AP_BSSID, SC=sc(seq))
    return RadioTap() / d / Dot11Disas(reason=reason)


# ---- Control frames (no payload; minimal addressing) -------------------------
def ack(ra):
    """Acknowledgement (type 1, subtype 13): only the Receiver Address."""
    return RadioTap() / Dot11(type=1, subtype=13, addr1=ra)


def rts(ra, ta):
    """Request To Send (type 1, subtype 11)."""
    return RadioTap() / Dot11(type=1, subtype=11, addr1=ra, addr2=ta)


def cts(ra):
    """Clear To Send (type 1, subtype 12): only the Receiver Address."""
    return RadioTap() / Dot11(type=1, subtype=12, addr1=ra)


# ---- Data frames -------------------------------------------------------------
def data_frame(payload, seq, to_ds=True):
    """QoS data frame (type 2, subtype 8) carrying an LLC/SNAP payload."""
    if to_ds:
        d = Dot11(type=2, subtype=8, FCfield="to-DS",
                  addr1=AP_BSSID, addr2=STA_MAC, addr3=AP_BSSID, SC=sc(seq))
    else:
        d = Dot11(type=2, subtype=8, FCfield="from-DS",
                  addr1=STA_MAC, addr2=AP_BSSID, addr3=AP_BSSID, SC=sc(seq))
    return RadioTap() / d / Dot11QoS() / LLC() / SNAP() / Raw(load=payload)


# ---- WPA2 4-way handshake (EAPOL-Key, type 2 = data, carried as EAPOL) -------
def eapol_key(src, dst, key_info, replay, nonce, seq):
    """
    Build one EAPOL-Key frame. The Key Information field is what Wireshark reads
    to label the frame 'Message 1/2/3/4 of 4'. Standard RSN (AES) values:
        M1 = 0x008a   (Pairwise + Ack)
        M2 = 0x010a   (Pairwise + MIC)
        M3 = 0x13ca   (Pairwise + Install + Ack + MIC + Secure + Encrypted)
        M4 = 0x030a   (Pairwise + MIC + Secure)
    """
    body = (
        b"\x02"                                   # Descriptor type: RSN (2)
        + key_info.to_bytes(2, "big")             # Key Information
        + (16).to_bytes(2, "big")                 # Key Length: 16 (CCMP)
        + replay.to_bytes(8, "big")               # Replay Counter
        + nonce                                   # Key Nonce (32 bytes)
        + b"\x00" * 16                            # Key IV
        + b"\x00" * 8                             # Key RSC
        + b"\x00" * 8                             # Key ID (reserved)
        + b"\x11" * 16                            # Key MIC (fake; non-zero)
        + (0).to_bytes(2, "big")                  # Key Data Length: 0
    )
    to_ds = (src == STA_MAC)
    if to_ds:
        d = Dot11(type=2, subtype=0, FCfield="to-DS",
                  addr1=AP_BSSID, addr2=STA_MAC, addr3=AP_BSSID, SC=sc(seq))
    else:
        d = Dot11(type=2, subtype=0, FCfield="from-DS",
                  addr1=STA_MAC, addr2=AP_BSSID, addr3=AP_BSSID, SC=sc(seq))
    return RadioTap() / d / LLC() / SNAP(code=0x888e) / EAPOL(version=2, type=3) / Raw(load=body)


def four_way(anonce, snonce, base_replay, base_seq):
    """One full 4-way handshake: returns [M1, ack, M2, ack, M3, ack, M4, ack]."""
    m1 = eapol_key(AP_BSSID, STA_MAC, 0x008a, base_replay,     anonce, base_seq)
    m2 = eapol_key(STA_MAC, AP_BSSID, 0x010a, base_replay,     snonce, base_seq + 1)
    m3 = eapol_key(AP_BSSID, STA_MAC, 0x13ca, base_replay + 1, anonce, base_seq + 2)
    m4 = eapol_key(STA_MAC, AP_BSSID, 0x030a, base_replay + 1, b"\x00" * 32, base_seq + 3)
    return [m1, ack(STA_MAC), m2, ack(AP_BSSID), m3, ack(STA_MAC), m4, ack(AP_BSSID)]


def build():
    pkts = []

    # --- 1) Discovery -------------------------------------------------------
    pkts += [beacon(100), beacon(101)]
    pkts += [probe_req(10), ack(STA_MAC), probe_resp(102), ack(AP_BSSID)]

    # --- 2) First join: open-system auth -> association --------------------
    pkts += [auth(STA_MAC, AP_BSSID, 1, 11), ack(STA_MAC)]
    pkts += [auth(AP_BSSID, STA_MAC, 2, 103), ack(AP_BSSID)]
    pkts += [assoc_req(12), ack(STA_MAC)]
    pkts += [assoc_resp(aid=0x0001, seq=104), ack(AP_BSSID)]

    # --- 3) First WPA2 4-way handshake -------------------------------------
    anonce1 = b"\xa1" * 32
    snonce1 = b"\x51" * 32
    pkts += four_way(anonce1, snonce1, base_replay=1, base_seq=105)

    # --- 4) A little protected data ----------------------------------------
    pkts += [rts(AP_BSSID, STA_MAC), cts(STA_MAC)]
    pkts += [data_frame(b"lab-uplink-0001", seq=20, to_ds=True), ack(AP_BSSID)]
    pkts += [data_frame(b"lab-downlink-0001", seq=110, to_ds=False), ack(STA_MAC)]

    # --- 5) The eviction: a spoofed-source deauth burst --------------------
    # Source address is the AP's BSSID, but these come from an attacker, not the
    # AP. reason 7 = "Class 3 frame received from nonassociated STA".
    pkts += [deauth(AP_BSSID, STA_MAC, reason=7, seq=200)]
    pkts += [deauth(AP_BSSID, STA_MAC, reason=7, seq=201)]
    pkts += [deauth(AP_BSSID, STA_MAC, reason=7, seq=202)]

    # --- 6) The client re-joins automatically ------------------------------
    pkts += [auth(STA_MAC, AP_BSSID, 1, 13), ack(STA_MAC)]
    pkts += [auth(AP_BSSID, STA_MAC, 2, 203), ack(AP_BSSID)]
    pkts += [assoc_req(14), ack(STA_MAC)]
    pkts += [assoc_resp(aid=0x0002, seq=204), ack(AP_BSSID)]

    # --- 7) Second (fresh) 4-way handshake - the attacker's prize ----------
    anonce2 = b"\xb2" * 32
    snonce2 = b"\x62" * 32
    pkts += four_way(anonce2, snonce2, base_replay=5, base_seq=205)

    # --- 8) Post-reconnection data frame carrying the flag -----------------
    pkts += [data_frame(FLAG, seq=30, to_ds=False), ack(STA_MAC)]

    # --- 9) A graceful disassociation (contrast with the forced deauth) ----
    pkts += [disassoc(STA_MAC, AP_BSSID, reason=3, seq=31), ack(AP_BSSID)]

    return pkts


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "frames-lab.pcap"
    pkts = build()
    # Deterministic, ordered timestamps so the capture is reproducible.
    base = 1_700_000_000.0
    for i, p in enumerate(pkts):
        p.time = base + i * 0.01
    wrpcap(out, pkts)
    print(f"[+] wrote {len(pkts)} frames to {out}")


if __name__ == "__main__":
    main()
