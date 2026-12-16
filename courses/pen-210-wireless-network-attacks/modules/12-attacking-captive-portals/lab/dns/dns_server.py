#!/usr/bin/env python3
"""
PEN-210 Module 12 lab - the walled garden's DNS resolver.

A captive-portal gateway answers DNS pre-authentication so it can redirect
clients (DNS redirection). That open UDP/53 path is a data channel: a TXT answer
carries bytes OUT, and query labels carry bytes IN. Tools like iodine / dns2tcp
automate that into a full tunnel; this stdlib server demonstrates the concept.

Behaviour (deliberately permissive, like a misconfigured open resolver):
  * any A query  -> 10.0.0.1 (the portal), i.e. "everything resolves to us"
  * any TXT query -> a TXT record containing the module flag
Reads nothing untrusted off disk; parses only the DNS question it is sent.
"""
import os
import socketserver
import struct

FLAG_DNS = "OSWP210{dns_walks_straight_through_the_walled_garden}"
PORTAL_IP = "10.0.0.1"


def parse_question(data):
    """Return (qname_str, qtype, offset_after_question)."""
    offset = 12  # skip the 12-byte header
    labels = []
    while True:
        length = data[offset]
        offset += 1
        if length == 0:
            break
        labels.append(data[offset:offset + length].decode("latin-1"))
        offset += length
    qtype, _qclass = struct.unpack(">HH", data[offset:offset + 4])
    offset += 4
    return ".".join(labels), qtype, offset


def build_response(data, qend, qtype):
    txn_id = data[:2]
    # flags: standard query response, recursion available (0x8180); 1 question, 1 answer
    header = txn_id + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0)
    question = data[12:qend]
    name_ptr = b"\xc0\x0c"  # pointer to the question's name at offset 12

    if qtype == 16:  # TXT
        txt = FLAG_DNS.encode()
        rdata = bytes([len(txt)]) + txt
        answer = name_ptr + struct.pack(">HHIH", 16, 1, 60, len(rdata)) + rdata
    else:            # default to A
        rdata = bytes(int(o) for o in PORTAL_IP.split("."))
        answer = name_ptr + struct.pack(">HHIH", 1, 1, 60, 4) + rdata

    return header + question + answer


class DNSHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        try:
            qname, qtype, qend = parse_question(data)
            print("dns: query %-30s type=%d from %s" % (qname, qtype, self.client_address[0]))
            sock.sendto(build_response(data, qend, qtype), self.client_address)
        except Exception as exc:  # malformed packet - ignore, like a real resolver
            print("dns: dropped malformed query: %r" % exc)


def main():
    port = int(os.environ.get("DNS_PORT", "5353"))
    with socketserver.UDPServer(("0.0.0.0", port), DNSHandler) as srv:
        print("dns: walled-garden resolver listening on udp/:%d" % port)
        srv.serve_forever()


if __name__ == "__main__":
    main()
