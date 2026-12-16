#!/usr/bin/env python3
"""
Attacker / C2 stand-in for the Module 08 egress lab. Pure Python standard library, no pip installs
(the lab network is internal:true, so nothing can be fetched at runtime).

It exposes three BENIGN endpoints that stand in for attacker infrastructure "on the internet":

  * HTTP  :80   - a trivial C2 web listener. GET /task returns a fixed benign task; it logs the
                  request path AND the Host header (so the domain-fronting exercise can show that the
                  server acted on the inner Host while the proxy only saw the front).
  * HTTPS :443  - the same listener over TLS (for the HTTPS-C2 / CONNECT-tunnel exercise), using the
                  self-signed lab cert from ./certs if present. Skipped with a notice if absent.
  * DNS   :53/udp - an authoritative/tunnel endpoint for t.evil.lab. It DECODES the hex data carried
                  in the leftmost query label and logs it, proving the DNS channel carried the bytes.

Nothing here is weaponised: the "task" is the literal string PING, the DNS decode just prints the
benign payload the client sent. The point is to watch a channel work and then detect it upstream.
"""
import binascii
import datetime
import http.server
import os
import socket
import socketserver
import ssl
import struct
import sys
import threading

ATTACKER_IP = "172.29.0.20"
CERT_DIR = os.path.join(os.path.dirname(__file__), "certs")


def log(tag, msg):
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    print(f"[{ts}] [{tag}] {msg}", flush=True)


# --------------------------------------------------------------------------- HTTP / HTTPS C2
class C2Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _respond(self, body: bytes):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        host = self.headers.get("Host", "-")
        # The Host header is the "real" application name under domain fronting; the proxy only saw
        # the front. Logging it here is how the lab proves the front/real split.
        log("c2-http", f"GET {self.path} Host={host} from {self.client_address[0]}")
        self._respond(b"TASK: PING\n")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        data = self.rfile.read(length) if length else b""
        log("c2-http", f"POST {self.path} ({len(data)} bytes) body={data[:64]!r}")
        self._respond(b"OK\n")

    def log_message(self, fmt, *args):  # silence the default stderr access log
        return


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def serve_http():
    srv = ThreadingHTTPServer(("0.0.0.0", 80), C2Handler)
    log("c2-http", "listening on :80")
    srv.serve_forever()


def serve_https():
    crt, key = os.path.join(CERT_DIR, "c2.crt"), os.path.join(CERT_DIR, "c2.key")
    if not (os.path.exists(crt) and os.path.exists(key)):
        log("c2-https", f"no cert in {CERT_DIR} - run scripts/gen-lab-cert.sh; HTTPS disabled")
        return
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    srv = ThreadingHTTPServer(("0.0.0.0", 443), C2Handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    log("c2-https", "listening on :443 (TLS)")
    try:
        srv.serve_forever()
    except ssl.SSLError as exc:  # a client that aborts the handshake shouldn't kill the thread
        log("c2-https", f"ssl error: {exc}")


# --------------------------------------------------------------------------- DNS tunnel endpoint
def parse_qname(data, offset):
    labels = []
    while True:
        length = data[offset]
        offset += 1
        if length == 0:
            break
        labels.append(data[offset:offset + length])
        offset += length
    return labels, offset


def decode_tunnel(labels):
    """The client hex-encodes its exfil into the leftmost label(s) before `.t.evil.lab`."""
    if not labels:
        return None
    try:
        return binascii.unhexlify(labels[0]).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        return None


def serve_dns():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", 53))
    log("dns", "authoritative/tunnel endpoint listening on :53/udp for t.evil.lab")
    while True:
        try:
            data, addr = sock.recvfrom(4096)
        except OSError:
            continue
        if len(data) < 12:
            continue
        labels, end = parse_qname(data, 12)
        qtype, _qclass = struct.unpack(">HH", data[end:end + 4])
        qend = end + 4
        name = b".".join(labels).decode("latin1")
        exfil = decode_tunnel(labels)
        log("dns", f"query type={qtype} name={name} decoded={exfil!r} from {addr[0]}")

        # Build a minimal response: echo question, one answer record.
        header = data[:2] + b"\x81\x80" + data[4:6] + b"\x00\x01" + b"\x00\x00\x00\x00"
        answer = b"\xc0\x0c" + struct.pack(">H", qtype) + b"\x00\x01" + b"\x00\x00\x00\x00"
        if qtype == 16:  # TXT - how a real tunnel streams commands back down
            txt = b"ACK"
            rdata = bytes([len(txt)]) + txt
        else:            # A (and anything else): point at the attacker
            rdata = socket.inet_aton(ATTACKER_IP)
        answer += struct.pack(">H", len(rdata)) + rdata
        sock.sendto(header + data[12:qend] + answer, addr)


if __name__ == "__main__":
    for target in (serve_http, serve_https, serve_dns):
        threading.Thread(target=target, daemon=True).start()
    log("attacker", "all endpoints up; Ctrl-C or `docker compose down` to stop")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        sys.exit(0)
