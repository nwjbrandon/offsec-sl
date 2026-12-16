#!/usr/bin/env python3
# TH-200 Module 04 - Hunting with Network Data
# Write a TINY, BENIGN pcap so Path B can exercise a pinned Zeek 6.0 pipeline
# end-to-end and confirm the tooling/version. Pure standard library.
#   python3 -I gen_benign_pcap.py ../pcap/benign.pcap
#
# Contents are deliberately harmless: a couple of DNS A lookups to *.example
# and one short TCP handshake, between RFC 1918 / RFC 5737 documentation hosts.
# This PCAP does NOT contain the attack shapes -- those live in logs/ (see the
# honesty note in the lab README). Nothing here was captured from a real wire.

import struct
import sys

LINKTYPE_ETHERNET = 1


def ip_checksum(data):
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def eth(dst, src, ethertype=0x0800):
    return dst + src + struct.pack("!H", ethertype)


def ipv4(src, dst, proto, payload):
    ver_ihl = 0x45
    total_len = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", ver_ihl, 0, total_len, 0x1234,
                      0x4000, 64, proto, 0,
                      bytes(int(x) for x in src.split(".")),
                      bytes(int(x) for x in dst.split(".")))
    chk = ip_checksum(hdr)
    hdr = hdr[:10] + struct.pack("!H", chk) + hdr[12:]
    return hdr + payload


def udp(sport, dport, payload):
    # IPv4 UDP checksum may legally be 0 (skip). Zeek logs it fine.
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def tcp(sport, dport, seq, ack, flags):
    # data offset 5 (20 bytes), checksum 0 (run zeek with -C to ignore).
    off_flags = (5 << 12) | flags
    return struct.pack("!HHIIHHHH", sport, dport, seq, ack, off_flags,
                       0xFFFF, 0, 0)


def dns_query(txid, qname, qtype=1):
    # standard recursion-desired A query
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    q = b""
    for label in qname.split("."):
        q += bytes([len(label)]) + label.encode()
    q += b"\x00" + struct.pack("!HH", qtype, 1)
    return header + q


def dns_response(txid, qname, ip, qtype=1):
    header = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
    q = b""
    for label in qname.split("."):
        q += bytes([len(label)]) + label.encode()
    q += b"\x00" + struct.pack("!HH", qtype, 1)
    ans = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4)
    ans += bytes(int(x) for x in ip.split("."))
    return header + q + ans


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "benign.pcap"
    mac_c = bytes.fromhex("020000000001")
    mac_s = bytes.fromhex("020000000002")
    client, resolver = "10.10.20.52", "10.10.10.5"
    web = "203.0.113.10"

    pkts = []
    ts = 1764579600
    # DNS A query + response for portal.corp.example (benign)
    q = dns_query(0x1111, "portal.corp.example")
    pkts.append((ts, eth(mac_s, mac_c) + ipv4(client, resolver, 17,
                                              udp(51000, 53, q))))
    r = dns_response(0x1111, "portal.corp.example", web)
    pkts.append((ts, eth(mac_c, mac_s) + ipv4(resolver, client, 17,
                                              udp(53, 51000, r))))
    # a short benign TCP handshake client->web:443
    pkts.append((ts + 1, eth(mac_s, mac_c) + ipv4(client, web, 6,
                 tcp(51001, 443, 1000, 0, 0x02))))             # SYN
    pkts.append((ts + 1, eth(mac_c, mac_s) + ipv4(web, client, 6,
                 tcp(443, 51001, 5000, 1001, 0x12))))          # SYN-ACK
    pkts.append((ts + 1, eth(mac_s, mac_c) + ipv4(client, web, 6,
                 tcp(51001, 443, 1001, 5001, 0x10))))          # ACK

    with open(out, "wb") as f:
        f.write(struct.pack("!IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535,
                            LINKTYPE_ETHERNET))
        for t, raw in pkts:
            f.write(struct.pack("!IIII", t, 0, len(raw), len(raw)) + raw)
    print("wrote %s (%d benign packets)" % (out, len(pkts)))


if __name__ == "__main__":
    main()
