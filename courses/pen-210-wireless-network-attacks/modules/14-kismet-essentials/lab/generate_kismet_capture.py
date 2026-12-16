#!/usr/bin/env python3
"""
generate_kismet_capture.py - build a small, SYNTHETIC 802.11 survey capture for
OFFLINE study of PASSIVE WIRELESS DISCOVERY with KISMET.

The capture is a passive "walk-through" recording of a fabricated air space that
YOU OWN: three access points, three client stations, and one burst of spoofed
deauthentication frames aimed at your own lab AP (so Kismet raises an alert you
can find in the log). You feed the file to Kismet as a `pcapfile` datasource and
practise the whole Kismet workflow - device/SSID enumeration, de-cloaking a
hidden SSID, reading a client's probed-network list, querying the kismetdb, and
reading alerts - WITHOUT any wireless hardware, monitor mode, or capturing
anyone's real traffic.

Everything here is fabricated locally and NOTHING is ever transmitted:
  * All MAC addresses are in the locally-administered 02:00:5e:... space.
  * All SSIDs are lab names (PEN210-*).
  * The deauth "attack" is a handful of crafted frames, not a real transmission;
    it exists only so the defensive Kismet alert has something to fire on.
  * The script only writes a .pcap file.

This lab is DEFENSIVE / reconnaissance: you SURVEY the air space and read the
logs, exactly as a wireless analyst or a WIDS would.

The air space (all fabricated, all yours):

  AP  PEN210-LAB-24   02:00:5e:14:00:01  ch  6  WPA2  signal ~-42 dBm (strongest)
  AP  PEN210-LAB-5G   02:00:5e:14:00:02  ch 36  WPA2  signal ~-67 dBm
  AP  <hidden>        02:00:5e:14:00:03  ch 11  WPA2  signal ~-55 dBm
                      (real SSID PEN210-LAB-IOT, revealed only in a probe response)

  STA 02:00:5e:14:0c:01  probes for "PEN210-LAB-24" and leaks "PEN210-HOME-9823"
  STA 02:00:5e:14:0c:02  associated to PEN210-LAB-24 (a little data traffic)
  STA 02:00:5e:14:0c:03  probes for the hidden AP's real name "PEN210-LAB-IOT"

The flag lives only in a VENDOR-SPECIFIC (tag 221) element broadcast by
PEN210-LAB-24, so reading it proves you isolated the right BSSID and exported
its frames from the kismetdb.

Pinned dependency:
    scapy==2.6.1
    (python3 -m venv venv && . venv/bin/activate && pip install scapy==2.6.1)

Solving toolchain (pinned):
    Kismet 2023-07-R1 (kismet, kismetdb_dump_devices, kismetdb_statistics,
                       kismetdb_to_pcap), tshark 4.x, sqlite3, jq.

Usage:
    python3 generate_kismet_capture.py                 # writes kismet-lab.pcap
    python3 generate_kismet_capture.py out.pcap      # custom output path
"""
import sys

from scapy.all import (
    RadioTap, Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp, Dot11Deauth,
    Dot11Elt, LLC, SNAP, wrpcap,
)

# ---- Lab identities (all fabricated, locally administered) ------------------
AP24_BSSID = "02:00:5e:14:00:01"   # PEN210-LAB-24  (2.4 GHz, ch 6)  - strongest
AP5G_BSSID = "02:00:5e:14:00:02"   # PEN210-LAB-5G  (5 GHz,  ch 36)
HID_BSSID  = "02:00:5e:14:00:03"   # hidden SSID    (2.4 GHz, ch 11)

STA1 = "02:00:5e:14:0c:01"         # probes for PEN210-LAB-24 and leaks home SSID
STA2 = "02:00:5e:14:0c:02"         # associated client of PEN210-LAB-24
STA3 = "02:00:5e:14:0c:03"         # probes for the hidden AP's real name
BCAST = "ff:ff:ff:ff:ff:ff"

AP24_SSID = "PEN210-LAB-24"
AP5G_SSID = "PEN210-LAB-5G"
HID_SSID  = "PEN210-LAB-IOT"       # the hidden AP's REAL name (de-cloak target)
HOME_SSID = "PEN210-HOME-9823"     # STA1's leaked preferred-network entry

# The flag lives only in PEN210-LAB-24's vendor-specific (tag 221) element.
FLAG = b"OSWP210{k1smet_v3ndor_1e_recon}"

# ---- RSN information element (WPA2-PSK / CCMP) ------------------------------
RSN_WPA2 = bytes.fromhex(
    "0100"            # RSN version 1
    "000fac04"        # group cipher: CCMP
    "0100" "000fac04" # 1 pairwise cipher: CCMP
    "0100" "000fac02" # 1 AKM: PSK
    "0000"            # RSN capabilities
)
RATES = b"\x82\x84\x8b\x96\x0c\x12\x18\x24"

# Fixed base time (epoch seconds) so the capture is reproducible for everyone.
T0 = 1_700_000_000.0


def sc(seq, frag=0):
    """802.11 Sequence Control value from a sequence number."""
    return (seq << 4) | (frag & 0x0F)


def at(pkt, t):
    """Stamp a frame with an absolute capture time, in seconds."""
    pkt.time = t
    return pkt


def beacon(bssid, ssid, channel, signal, seq, extra=None):
    """One beacon frame wrapped in RadioTap, with a fixed antenna signal.

    A zero-length SSID element (ssid == "") marks a cloaked/hidden network.
    """
    rt = RadioTap(present="dBm_AntSignal", dBm_AntSignal=signal)
    d = Dot11(type=0, subtype=8, addr1=BCAST, addr2=bssid, addr3=bssid, SC=sc(seq))
    body = Dot11Beacon(timestamp=0, beacon_interval=100, cap="ESS+privacy")
    frame = (rt / d / body
             / Dot11Elt(ID="SSID", info=ssid.encode())
             / Dot11Elt(ID="Rates", info=RATES)
             / Dot11Elt(ID="DSset", info=bytes([channel]))
             / Dot11Elt(ID=48, info=RSN_WPA2))
    if extra is not None:
        frame = frame / extra
    return frame


def lab24_beacon(signal, seq):
    """PEN210-LAB-24 beacon: carries the flag in a vendor-specific (221) IE."""
    vendor = Dot11Elt(ID=221, info=b"\xde\xad\xbe" + FLAG)
    return beacon(AP24_BSSID, AP24_SSID, 6, signal, seq, extra=vendor)


def probe_req(sta, ssid, channel, signal, seq):
    rt = RadioTap(present="dBm_AntSignal", dBm_AntSignal=signal)
    d = Dot11(type=0, subtype=4, addr1=BCAST, addr2=sta, addr3=BCAST, SC=sc(seq))
    return (rt / d / Dot11ProbeReq()
            / Dot11Elt(ID="SSID", info=ssid.encode())
            / Dot11Elt(ID="Rates", info=RATES)
            / Dot11Elt(ID="DSset", info=bytes([channel])))


def probe_resp(bssid, sta, ssid, channel, signal, seq):
    rt = RadioTap(present="dBm_AntSignal", dBm_AntSignal=signal)
    d = Dot11(type=0, subtype=5, addr1=sta, addr2=bssid, addr3=bssid, SC=sc(seq))
    body = Dot11ProbeResp(timestamp=0, beacon_interval=100, cap="ESS+privacy")
    return (rt / d / body
            / Dot11Elt(ID="SSID", info=ssid.encode())
            / Dot11Elt(ID="Rates", info=RATES)
            / Dot11Elt(ID="DSset", info=bytes([channel]))
            / Dot11Elt(ID=48, info=RSN_WPA2))


def data_frame(bssid, sta, channel, signal, seq, payload):
    """A tiny from-DS data frame so the client shows traffic/bytes in Kismet."""
    rt = RadioTap(present="dBm_AntSignal", dBm_AntSignal=signal)
    # from-DS: AP -> STA.  addr1=dst(STA), addr2=bssid, addr3=src.
    d = Dot11(type=2, subtype=0, FCfield="from-DS",
              addr1=sta, addr2=bssid, addr3=bssid, SC=sc(seq))
    return rt / d / LLC() / SNAP() / payload


def deauth(bssid, target, signal, seq):
    """A spoofed deauth frame (reason 7) 'from' the AP - fuel for the alert."""
    rt = RadioTap(present="dBm_AntSignal", dBm_AntSignal=signal)
    d = Dot11(type=0, subtype=12, addr1=target, addr2=bssid, addr3=bssid, SC=sc(seq))
    return rt / d / Dot11Deauth(reason=7)


def build():
    pkts = []

    # --- Steady-state survey: each AP beacons several times --------------------
    t = T0
    beacon_plan = [
        (lambda s, q: lab24_beacon(s, q), -42, 1000),
        (lambda s, q: beacon(AP5G_BSSID, AP5G_SSID, 36, s, q), -67, 2000),
        (lambda s, q: beacon(HID_BSSID, "", 11, s, q), -55, 3000),  # cloaked SSID
    ]
    for rnd in range(4):
        for mk, sig, base in beacon_plan:
            pkts.append(at(mk(sig + (rnd % 3), base + rnd), t))
            t += 0.102   # ~1 beacon interval apart

    # --- STA1 probes for its known networks (leaks PEN210-HOME-9823) ----------
    pkts.append(at(probe_req(STA1, AP24_SSID, 6, -48, 10), t)); t += 0.03
    pkts.append(at(probe_resp(AP24_BSSID, STA1, AP24_SSID, 6, -43, 1100), t)); t += 0.05
    pkts.append(at(probe_req(STA1, HOME_SSID, 6, -49, 11), t)); t += 0.30

    # --- STA3 probes for the hidden AP's real name; AP answers -> de-cloak -----
    pkts.append(at(probe_req(STA3, HID_SSID, 11, -58, 20), t)); t += 0.03
    pkts.append(at(probe_resp(HID_BSSID, STA3, HID_SSID, 11, -56, 3100), t)); t += 0.30

    # --- STA2 exchanges a little data with PEN210-LAB-24 -----------------------
    for i in range(3):
        pkts.append(at(data_frame(AP24_BSSID, STA2, 6, -44, 1200 + i,
                                  b"lab-traffic-%02d" % i), t))
        t += 0.12

    # --- Deauth burst aimed at YOUR lab AP's broadcast (triggers the alert) ----
    # A short, dense storm: spoofed 'from' PEN210-LAB-24 to broadcast.
    for i in range(40):
        pkts.append(at(deauth(AP24_BSSID, BCAST, -45, 4000 + i), t))
        t += 0.02    # 40 frames in ~0.8 s -> a clear flood

    # --- A few more beacons so the survey keeps running past the storm ---------
    for rnd in range(4, 6):
        for mk, sig, base in beacon_plan:
            pkts.append(at(mk(sig + (rnd % 3), base + rnd), t))
            t += 0.102
    return pkts


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "kismet-lab.pcap"
    pkts = build()
    wrpcap(out, pkts)
    print(f"[+] wrote {len(pkts)} frames to {out}")
    print(f"    APs : {AP24_SSID} ({AP24_BSSID}, ch6, strongest), "
          f"{AP5G_SSID} ({AP5G_BSSID}, ch36), <hidden> ({HID_BSSID}, ch11)")
    print(f"    The hidden AP's real name and the flag are for you to recover.")


if __name__ == "__main__":
    main()
