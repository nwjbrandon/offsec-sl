#!/usr/bin/env python3
"""fwsim.py - a tiny, offline firewall simulator for the SEC-100 firewalls lab.

It reads a ruleset written in a *subset* of the `iptables-save` format and
evaluates packets against it, printing an ACCEPT / DROP verdict and the rule
that decided each packet. Nothing touches the real kernel firewall, so it runs
unprivileged on any machine with Python 3 and no third-party packages.

Supported ruleset syntax (one directive per line):

    *filter                      # table header (ignored)
    :INPUT DROP [0:0]            # chain policy (default verdict) : CHAIN POLICY
    :OUTPUT ACCEPT [0:0]
    :FORWARD DROP [0:0]
    -A INPUT -i lo -j ACCEPT     # append a rule to a chain
    -A INPUT -p tcp -s 10.0.0.0/24 --dport 22 -m conntrack --ctstate NEW -j ACCEPT
    COMMIT                       # end of table (stops parsing)

Recognised rule tokens:
    -A <chain>                 chain the rule belongs to (INPUT/OUTPUT/FORWARD)
    -i <iface> / -o <iface>    in / out interface (e.g. lo, eth0)
    -p <proto>                 tcp | udp | icmp | all
    -s <cidr> / -d <cidr>      source / destination address or network
    --sport <n> / --dport <n>  source / destination port
    -m <module>                match-module name (parsed, otherwise ignored)
    --state / --ctstate <list> comma list of NEW,ESTABLISHED,RELATED,INVALID
    -j <target>                ACCEPT | DROP | REJECT | RETURN

Matching is first-match-wins within a chain (exactly like iptables). A rule with
a token omitted matches any value for that field. If no rule matches, the chain
policy applies. REJECT counts as DROP for the verdict.

Packets are described as whitespace-separated key=value tokens, one per line:

    id=1 chain=INPUT proto=tcp src=192.0.2.50 dst=10.0.0.1 sport=40001 dport=443 state=NEW

Usage:
    python3 -I fwsim.py --rules rules.v4 --packets packets.txt
    python3 -I fwsim.py --rules rules.v4 --packet "chain=INPUT proto=tcp \\
            src=203.0.113.7 dst=10.0.0.1 dport=80 state=NEW"

The -I flag (recommended) runs Python in isolated mode so nothing is imported
from the current directory.
"""
import argparse
import ipaddress
import sys


class Rule:
    def __init__(self, chain):
        self.chain = chain
        self.iface_in = None
        self.iface_out = None
        self.proto = None          # None == any
        self.src = None            # ipaddress network or None
        self.dst = None
        self.sport = None          # int or None
        self.dport = None
        self.states = None         # set of states or None
        self.target = None         # ACCEPT / DROP / REJECT / RETURN
        self.text = ""             # original line, for reporting


def parse_rules(path):
    """Return (chains, policies) where chains maps name -> [Rule, ...]."""
    chains = {"INPUT": [], "OUTPUT": [], "FORWARD": []}
    policies = {"INPUT": "DROP", "OUTPUT": "DROP", "FORWARD": "DROP"}
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.rstrip("\n")
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("*"):
                continue
            if stripped == "COMMIT":
                break
            if stripped.startswith(":"):
                parts = stripped[1:].split()
                name, policy = parts[0], parts[1]
                policies[name] = policy
                chains.setdefault(name, [])
                continue
            if stripped.startswith("-A"):
                rule = _parse_rule_line(stripped)
                chains.setdefault(rule.chain, []).append(rule)
    return chains, policies


def _parse_rule_line(line):
    toks = line.split()
    # toks[0] == '-A', toks[1] == chain
    rule = Rule(toks[1])
    rule.text = line
    i = 2
    while i < len(toks):
        t = toks[i]
        if t in ("-i",):
            rule.iface_in = toks[i + 1]; i += 2
        elif t in ("-o",):
            rule.iface_out = toks[i + 1]; i += 2
        elif t == "-p":
            p = toks[i + 1].lower()
            rule.proto = None if p == "all" else p
            i += 2
        elif t == "-s":
            rule.src = ipaddress.ip_network(toks[i + 1], strict=False); i += 2
        elif t == "-d":
            rule.dst = ipaddress.ip_network(toks[i + 1], strict=False); i += 2
        elif t == "--sport":
            rule.sport = int(toks[i + 1]); i += 2
        elif t == "--dport":
            rule.dport = int(toks[i + 1]); i += 2
        elif t == "-m":
            i += 2  # match-module name; its options are read by their own flags
        elif t in ("--state", "--ctstate"):
            rule.states = {s.strip().upper() for s in toks[i + 1].split(",")}
            i += 2
        elif t == "-j":
            rule.target = toks[i + 1].upper(); i += 2
        else:
            # unknown token: skip it so the simulator stays forgiving
            i += 1
    return rule


def parse_packet(line):
    pkt = {}
    for tok in line.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            pkt[k.strip()] = v.strip()
    return pkt


def _match(rule, pkt):
    if rule.iface_in is not None and pkt.get("iif") != rule.iface_in:
        return False
    if rule.iface_out is not None and pkt.get("oif") != rule.iface_out:
        return False
    if rule.proto is not None and pkt.get("proto", "").lower() != rule.proto:
        return False
    if rule.src is not None:
        if ipaddress.ip_address(pkt["src"]) not in rule.src:
            return False
    if rule.dst is not None:
        if ipaddress.ip_address(pkt["dst"]) not in rule.dst:
            return False
    if rule.sport is not None and int(pkt.get("sport", -1)) != rule.sport:
        return False
    if rule.dport is not None and int(pkt.get("dport", -1)) != rule.dport:
        return False
    if rule.states is not None:
        if pkt.get("state", "NEW").upper() not in rule.states:
            return False
    return True


def evaluate(chains, policies, pkt):
    """Return (verdict, reason) for one packet. verdict is ACCEPT or DROP."""
    chain = pkt.get("chain", "INPUT")
    for rule in chains.get(chain, []):
        if _match(rule, pkt):
            if rule.target in ("ACCEPT",):
                return "ACCEPT", rule.text
            if rule.target in ("DROP", "REJECT"):
                return "DROP", rule.text
            if rule.target == "RETURN":
                break  # fall through to policy
    policy = policies.get(chain, "DROP")
    verdict = "ACCEPT" if policy == "ACCEPT" else "DROP"
    return verdict, "(default policy %s on %s)" % (policy, chain)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Offline firewall simulator")
    ap.add_argument("--rules", required=True, help="ruleset file (iptables-save subset)")
    ap.add_argument("--packets", help="file of packet descriptions, one per line")
    ap.add_argument("--packet", help="a single packet description string")
    ap.add_argument("--quiet", action="store_true", help="print only 'id VERDICT'")
    args = ap.parse_args(argv)

    chains, policies = parse_rules(args.rules)

    lines = []
    if args.packets:
        with open(args.packets, "r", encoding="utf-8") as fh:
            for raw in fh:
                s = raw.strip()
                if s and not s.startswith("#"):
                    lines.append(s)
    if args.packet:
        lines.append(args.packet.strip())
    if not lines:
        ap.error("supply --packets FILE and/or --packet STRING")

    width = max((len(parse_packet(l).get("id", "?")) for l in lines), default=2)
    for s in lines:
        pkt = parse_packet(s)
        verdict, reason = evaluate(chains, policies, pkt)
        pid = pkt.get("id", "?")
        if args.quiet:
            print("%s %s" % (pid, verdict))
        else:
            print("id=%-*s  %-6s  %s" % (width, pid, verdict, reason))
    return 0


if __name__ == "__main__":
    sys.exit(main())
