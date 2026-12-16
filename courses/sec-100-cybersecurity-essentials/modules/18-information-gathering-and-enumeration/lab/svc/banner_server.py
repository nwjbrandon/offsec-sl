#!/usr/bin/env python3
"""Tiny banner service for the SEC-100 Module 18 lab.

Listens on TCP 2121 and, like many real services (FTP/SMTP/SSH), announces a
product name and version the instant a client connects. That banner is exactly
what `nmap -sV` and a manual `nc`/`curl` banner-grab will read back.

Standard library only; run with `python3 -I banner_server.py`.
AUTHORISED LAB USE ONLY - this is a deliberately chatty service for practice.
"""
import socket
import threading

HOST = "0.0.0.0"
PORT = 2121

# The banner carries a product+version string (for version detection) and a
# planted marker (for the banner-grab exercise).
BANNER = (
    b"220 LabFTP 3.4.1 Service ready\r\n"
    b"220-Notice: this service is for the SEC-100 recon lab.\r\n"
    b"220 FLAG3: SEC100{banner_grab_reveals_the_version}\r\n"
)


def handle(conn, addr):
    try:
        conn.sendall(BANNER)
        # Read whatever the client sends (e.g. an FTP command) and reply once,
        # so the session behaves enough like a real service for -sV probes.
        conn.settimeout(5)
        try:
            data = conn.recv(1024)
            if data:
                conn.sendall(b"500 Unknown command.\r\n")
        except socket.timeout:
            pass
        conn.sendall(b"221 Goodbye.\r\n")
    except OSError:
        pass
    finally:
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(16)
    print(f"LabFTP 3.4.1 banner service listening on {HOST}:{PORT}", flush=True)
    while True:
        conn, addr = srv.accept()
        threading.Thread(target=handle, args=(conn, addr), daemon=True).start()


if __name__ == "__main__":
    main()
