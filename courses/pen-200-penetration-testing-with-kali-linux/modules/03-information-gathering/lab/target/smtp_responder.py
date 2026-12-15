#!/usr/bin/env python3
"""Tiny, dependency-free SMTP responder for the PEN-200 M03 recon lab.

It is NOT a real mail server. It speaks just enough of RFC 5321 to be
fingerprinted and enumerated: it prints a banner, answers HELO/EHLO, and
leaks valid local usernames through VRFY/EXPN - the classic user-enumeration
misconfiguration. The SMTP flag is embedded in the greeting banner.
"""
import socketserver

BANNER = "220 appsrv01.corp.lab ESMTP CorpMail 3.2.1 (FLAG-SMTP-a90e55c2)\r\n"

# Users the "directory" knows about. VRFY confirms these and denies others,
# which is exactly how an attacker builds a validated username list.
VALID_USERS = {"pnatarajan", "mfeldt", "dobrien", "svc-backup", "postmaster"}

# EXPN of this alias expands to its members (a leaked distribution list).
LISTS = {"all-staff": ["pnatarajan", "mfeldt", "dobrien"]}


class SMTPHandler(socketserver.StreamRequestHandler):
    def send(self, line: str) -> None:
        self.wfile.write(line.encode())
        self.wfile.flush()

    def handle(self) -> None:
        self.send(BANNER)
        while True:
            raw = self.rfile.readline()
            if not raw:
                break
            line = raw.decode(errors="replace").strip()
            if not line:
                continue
            verb, _, arg = line.partition(" ")
            verb = verb.upper()
            arg = arg.strip()

            if verb in ("HELO", "EHLO"):
                if verb == "EHLO":
                    self.send("250-appsrv01.corp.lab Hello\r\n")
                    self.send("250-VRFY\r\n")
                    self.send("250-EXPN\r\n")
                    self.send("250 HELP\r\n")
                else:
                    self.send("250 appsrv01.corp.lab Hello\r\n")
            elif verb == "VRFY":
                name = arg.split("@")[0].strip("<>").lower()
                if name in VALID_USERS:
                    self.send(f"250 2.1.5 <{name}@corp.lab>\r\n")
                else:
                    self.send("550 5.1.1 User unknown\r\n")
            elif verb == "EXPN":
                members = LISTS.get(arg.lower())
                if members:
                    for m in members:
                        self.send(f"250-{m}@corp.lab\r\n")
                    self.send("250 end of list\r\n")
                else:
                    self.send("550 5.1.1 Mailing list unknown\r\n")
            elif verb == "HELP":
                self.send("214-Commands: HELO EHLO MAIL RCPT VRFY EXPN QUIT\r\n")
                self.send("214 End\r\n")
            elif verb == "NOOP":
                self.send("250 2.0.0 OK\r\n")
            elif verb == "MAIL":
                self.send("250 2.1.0 Sender OK\r\n")
            elif verb == "RCPT":
                self.send("250 2.1.5 Recipient OK\r\n")
            elif verb == "QUIT":
                self.send("221 2.0.0 Bye\r\n")
                break
            else:
                self.send("502 5.5.2 Command not recognized\r\n")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    with Server(("0.0.0.0", 25), SMTPHandler) as srv:
        srv.serve_forever()
