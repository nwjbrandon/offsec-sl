#!/usr/bin/env python3
"""check.py - grade a hardened ruleset for the SEC-100 firewalls lab.

It loads your edited ruleset and runs a battery of test packets through the
simulator (fwsim.py, which must sit in the same directory). Each test states
the SECURE verdict the firewall must produce. It does not tell you how to write
the rules - only whether your rules behave correctly.

When every test passes, a recovery marker is printed. That marker is your
proof you completed the hardening exercises.

Usage:
    python3 -I check.py                 # grades ./rules.v4
    python3 -I check.py path/to/rules   # grades another file
"""
import os
import sys

# Allow "python3 -I check.py" (isolated mode) to still find fwsim.py, which
# lives next to this script.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fwsim

# Each test: (description, packet-string, required verdict)
TESTS = [
    ("Public web (HTTP) from the internet is allowed",
     "chain=INPUT proto=tcp src=192.0.2.50 dst=10.0.0.1 dport=80 state=NEW", "ACCEPT"),
    ("Public web (HTTPS) from the internet is allowed",
     "chain=INPUT proto=tcp src=198.51.100.5 dst=10.0.0.1 dport=443 state=NEW", "ACCEPT"),
    ("Scanner network 203.0.113.0/24 is blocked from the web server",
     "chain=INPUT proto=tcp src=203.0.113.7 dst=10.0.0.1 dport=80 state=NEW", "DROP"),
    ("SSH from a random internet host is blocked",
     "chain=INPUT proto=tcp src=45.33.21.9 dst=10.0.0.1 dport=22 state=NEW", "DROP"),
    ("SSH from the admin workstation 192.0.2.10 is allowed",
     "chain=INPUT proto=tcp src=192.0.2.10 dst=10.0.0.1 dport=22 state=NEW", "ACCEPT"),
    ("MySQL (3306) from the internet is blocked",
     "chain=INPUT proto=tcp src=198.51.100.200 dst=10.0.0.1 dport=3306 state=NEW", "DROP"),
    ("MySQL (3306) from an internal host 10.0.0.25 is allowed",
     "chain=INPUT proto=tcp src=10.0.0.25 dst=10.0.0.1 dport=3306 state=NEW", "ACCEPT"),
    ("Outbound traffic to the C2 server 198.51.100.66 is blocked (egress)",
     "chain=OUTPUT proto=tcp src=10.0.0.1 dst=198.51.100.66 dport=443 state=NEW", "DROP"),
    ("Outbound traffic to the update mirror 192.0.2.200 is allowed",
     "chain=OUTPUT proto=tcp src=10.0.0.1 dst=192.0.2.200 dport=443 state=NEW", "ACCEPT"),
    ("Established return traffic is allowed",
     "chain=INPUT proto=tcp src=192.0.2.50 dst=10.0.0.1 sport=443 dport=40001 state=ESTABLISHED",
     "ACCEPT"),
]

MARKER = "SEC100-FW-DEFAULT-DENY-WINS"


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    rules_path = argv[0] if argv else "rules.v4"
    chains, policies = fwsim.parse_rules(rules_path)

    passed = 0
    for desc, pkt_str, want in TESTS:
        pkt = fwsim.parse_packet(pkt_str)
        got, _ = fwsim.evaluate(chains, policies, pkt)
        ok = got == want
        passed += ok
        print("[%s] want %-6s got %-6s  %s" %
              ("PASS" if ok else "FAIL", want, got, desc))

    print("\n%d / %d tests passed." % (passed, len(TESTS)))
    if passed == len(TESTS):
        print("\nAll checks passed. Recovery marker: %s" % MARKER)
        return 0
    print("\nKeep editing %s until every test passes, then run this again." % rules_path)
    return 1


if __name__ == "__main__":
    sys.exit(main())
