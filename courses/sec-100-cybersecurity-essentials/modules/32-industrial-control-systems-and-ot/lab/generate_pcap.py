#!/usr/bin/env python3
"""
generate_pcap.py -- builds the sample capture modbus_capture.pcap used in the
SEC-100 Module 32 pcap-analysis exercise.

It crafts a short, SYNTHETIC conversation between an engineering workstation
(192.168.95.10) and a PLC (192.168.95.50) on the real Modbus port TCP/502, so
Wireshark/tshark auto-dissect it as Modbus. Nothing here is captured from a real
network; the packets are assembled byte-by-byte. Re-run to regenerate:

    python3 generate_pcap.py

The capture deliberately contains BOTH reads and WRITES so the learner can tell
them apart. The write-single-register command (function code 6) sets register 40
to the value 1337 -- that is the "command" the exercise asks you to identify.
"""
import struct
import time

CLIENT_IP = "192.168.95.10"
SERVER_IP = "192.168.95.50"
CLIENT_PORT = 49222
SERVER_PORT = 502


def ip_to_bytes(ip):
    return bytes(int(o) for o in ip.split("."))


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i + 1]
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def eth(src_mac, dst_mac):
    return dst_mac + src_mac + b"\x08\x00"  # IPv4


def ipv4(src, dst, payload, proto=6, ident=0):
    ver_ihl = 0x45
    tos = 0
    total_len = 20 + len(payload)
    flags_frag = 0x4000  # don't fragment
    ttl = 64
    hdr = struct.pack("!BBHHHBBH", ver_ihl, tos, total_len, ident,
                      flags_frag, ttl, proto, 0)
    hdr += ip_to_bytes(src) + ip_to_bytes(dst)
    chk = checksum(hdr)
    hdr = hdr[:10] + struct.pack("!H", chk) + hdr[12:]
    return hdr + payload


def tcp(src_ip, dst_ip, src_port, dst_port, seq, ack, flags, payload=b""):
    offset_res = (5 << 4)  # data offset 5 words, no options
    window = 64240
    hdr = struct.pack("!HHIIBBHHH", src_port, dst_port, seq, ack,
                      offset_res, flags, window, 0, 0)
    pseudo = ip_to_bytes(src_ip) + ip_to_bytes(dst_ip) + struct.pack(
        "!BBH", 0, 6, len(hdr) + len(payload))
    chk = checksum(pseudo + hdr + payload)
    hdr = hdr[:16] + struct.pack("!H", chk) + hdr[18:]
    return hdr + payload


def mbap(trans_id, pdu, unit=1):
    length = len(pdu) + 1  # unit id + pdu
    return struct.pack("!HHHB", trans_id, 0, length, unit) + pdu


# ---- Modbus PDUs -----------------------------------------------------------
def fc3_req(addr, qty):
    return struct.pack("!BHH", 0x03, addr, qty)


def fc3_resp(values):
    body = b"".join(struct.pack("!H", v) for v in values)
    return struct.pack("!BB", 0x03, len(body)) + body


def fc6_req(addr, value):
    return struct.pack("!BHH", 0x06, addr, value)


def fc5_req(addr, on):
    return struct.pack("!BHH", 0x05, addr, 0xFF00 if on else 0x0000)


# ---- pcap assembly ---------------------------------------------------------
SRC_MAC = bytes.fromhex("0a0b0c000010")
DST_MAC = bytes.fromhex("0a0b0c000050")

records = []
_t = [time.time()]


def add(from_client, seq, ack, flags, modbus_payload=b"", ip_id=0):
    if from_client:
        frame = eth(SRC_MAC, DST_MAC) + ipv4(
            CLIENT_IP, SERVER_IP,
            tcp(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, seq, ack, flags,
                modbus_payload), ident=ip_id)
    else:
        frame = eth(DST_MAC, SRC_MAC) + ipv4(
            SERVER_IP, CLIENT_IP,
            tcp(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT, seq, ack, flags,
                modbus_payload), ident=ip_id)
    _t[0] += 0.001
    ts = _t[0]
    records.append((int(ts), int((ts - int(ts)) * 1_000_000), frame))


FIN = 0x01
SYN = 0x02
PSH = 0x08
ACK = 0x10

# TCP handshake
cs, ss = 1000, 5000
add(True, cs, 0, SYN, ip_id=1)
add(False, ss, cs + 1, SYN | ACK, ip_id=1)
add(True, cs + 1, ss + 1, ACK, ip_id=2)
cs += 1
ss += 1

# Txn 1: read 10 holding registers from address 0
p = mbap(1, fc3_req(0, 10))
add(True, cs, ss, PSH | ACK, p, ip_id=3)
cs += len(p)
r = mbap(1, fc3_resp([0x0C01, 0x0203, 0, 0, 0, 0, 0, 0, 0, 0]))
add(False, ss, cs, PSH | ACK, r, ip_id=3)
ss += len(r)

# Txn 2: read 16 holding registers from address 100 (the marker area)
p = mbap(2, fc3_req(100, 16))
add(True, cs, ss, PSH | ACK, p, ip_id=4)
cs += len(p)
marker = "SEC100{m0dbus_trusts_everyone}".encode("ascii")
if len(marker) % 2:
    marker += b"\x00"
mregs = [(marker[i] << 8) | marker[i + 1] for i in range(0, len(marker), 2)]
mregs = (mregs + [0] * 16)[:16]
r = mbap(2, fc3_resp(mregs))
add(False, ss, cs, PSH | ACK, r, ip_id=4)
ss += len(r)

# Txn 3: WRITE SINGLE REGISTER (FC 6) -- set register 40 to 1337  <-- the command
p = mbap(3, fc6_req(40, 1337))
add(True, cs, ss, PSH | ACK, p, ip_id=5)
cs += len(p)
r = mbap(3, fc6_req(40, 1337))  # FC6 response echoes the request
add(False, ss, cs, PSH | ACK, r, ip_id=5)
ss += len(r)

# Txn 4: WRITE SINGLE COIL (FC 5) -- enable the pump (coil 0 = ON)
p = mbap(4, fc5_req(0, True))
add(True, cs, ss, PSH | ACK, p, ip_id=6)
cs += len(p)
r = mbap(4, fc5_req(0, True))  # FC5 response echoes the request
add(False, ss, cs, PSH | ACK, r, ip_id=6)
ss += len(r)

# Teardown
add(True, cs, ss, FIN | ACK, ip_id=7)
add(False, ss, cs + 1, FIN | ACK, ip_id=7)


def write_pcap(path):
    with open(path, "wb") as fh:
        # global header: magic, ver 2.4, no tz, snaplen 65535, linktype 1 (Ethernet)
        fh.write(struct.pack("!IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for sec, usec, frame in records:
            fh.write(struct.pack("!IIII", sec, usec, len(frame), len(frame)))
            fh.write(frame)


if __name__ == "__main__":
    out = "modbus_capture.pcap"
    write_pcap(out)
    print(f"wrote {out} with {len(records)} frames")
