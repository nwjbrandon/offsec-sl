#!/usr/bin/env python3
# hunt.py v1.0 - SOC-200 Module 12 (Active Directory Enumeration, detection)
#
# Read-only triage helper for the synthetic sample logs in ../samples/. It parses the
# Security and LDAP-client sample files and scores the three features that separate AD
# reconnaissance from benign directory traffic: RATE, BREADTH and SOURCE fan-out, plus
# the honey-object tripwire. It fires NOTHING and touches NO directory - it only reads text.
#
# Usage:
#   python3 -I hunt.py --samples ../samples
#   python3 -I hunt.py --samples ../samples --window 120
#
# No third-party packages. Pin: Python 3.8+ (developed on 3.12).

import argparse
import os
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta

# The decoy account; ANY read of it is reconnaissance by construction.
HONEY = "svc_backup_decoy"
# Sources that legitimately make broad directory reads / session enumeration.
ALLOWLIST_ACCOUNTS = {"svc_adsync", "svc_sccm"}
ALLOWLIST_SOURCES = {"10.10.10.15", "10.10.10.60"}  # sync server, SCCM server
SENSITIVE_PIPES = {"samr", "lsarpc"}  # account/group enumeration pipes


def parse_ts(line):
    m = re.search(r"UTC=(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})Z", line)
    return datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S") if m else None


def field(text, key):
    m = re.search(rf"{key}=([^\s]+)", text)
    return m.group(1) if m else None


def read_records(path):
    """Yield (timestamp, blocktext) for each event. A new record starts at every
    non-indented line beginning with EID= or UTC= (so stacked events without a blank
    line between them are split correctly); indented lines are continuations; comment
    (#) and blank lines are ignored."""
    if not os.path.isfile(path):
        return
    block, ts = [], None
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            if raw.lstrip().startswith("#") or raw.strip() == "":
                continue
            starts_record = (not raw[:1].isspace()) and \
                (raw.startswith("EID=") or raw.startswith("UTC="))
            if starts_record and block:
                yield ts, "".join(block)
                block, ts = [], None
            if ts is None:
                ts = parse_ts(raw)
            block.append(raw)
        if block:
            yield ts, "".join(block)


def main():
    ap = argparse.ArgumentParser(description="SOC-200 M12 AD-enumeration triage helper")
    ap.add_argument("--samples", default="../samples", help="path to the samples/ dir")
    ap.add_argument("--window", type=int, default=120, help="burst window in seconds")
    ap.add_argument("--ldap-threshold", type=int, default=3,
                    help="DS reads from one source in the window that count as a burst")
    args = ap.parse_args()

    sec = os.path.join(args.samples, "security-ad-enum.log")
    ldap = os.path.join(args.samples, "ldap-client.log")

    ds_reads = defaultdict(list)       # source_ip -> [ts]   (4662 ObjectServer=DS)
    pipe_hits = defaultdict(lambda: defaultdict(set))  # source_ip -> pipe -> {target_host}
    honey_hits = []                    # (ts, source_ip, account)
    spn_scans = []                     # (ts, source, filter)

    # ---- Security log: 4662 (DC) and 5145 (member hosts) ----
    for ts, blk in read_records(sec):
        if "EID=4662" in blk and "ObjectServer=DS" in blk:
            src = field(blk, "ClientIP")
            acct = field(blk, "SubjectUserName")
            ds_reads[src].append((ts, acct))
            if HONEY in blk:
                honey_hits.append((ts, src, acct))
        if "EID=5145" in blk:
            pipe = field(blk, "RelativeTargetName")
            src = field(blk, "IpAddress")
            host = field(blk, "Host")
            if pipe:
                pipe_hits[src][pipe].add(host)

    # ---- LDAP-client / 1644: SPN scans and honey-SPN reads ----
    for ts, blk in read_records(ldap):
        if "servicePrincipalName=*" in blk:
            src = field(blk, "Client") or field(blk, "Host")
            spn_scans.append((ts, src, blk.strip().splitlines()[0]))
        if HONEY in blk:
            honey_hits.append((ts, field(blk, "Host") or "?", "(LDAP honey-SPN read)"))

    print("=" * 72)
    print("SOC-200 M12 - AD enumeration triage  (read-only; synthetic data)")
    print("=" * 72)

    # R1 - LDAP burst by source (rate + breadth), allowlist-aware
    print("\n[R1] LDAP / DS read burst by source  (window=%ds, threshold=%d)"
          % (args.window, args.ldap_threshold))
    for src, events in sorted(ds_reads.items(), key=lambda kv: -len(kv[1])):
        events.sort()
        acct = events[0][1]
        allow = acct in ALLOWLIST_ACCOUNTS or src in ALLOWLIST_SOURCES
        # densest window
        best = 0
        for i, (t0, _) in enumerate(events):
            if t0 is None:
                continue
            n = sum(1 for t, _ in events if t and t0 <= t <= t0 + timedelta(seconds=args.window))
            best = max(best, n)
        flag = "ALLOWLISTED (benign sync/mgmt)" if allow else \
               ("** RECON BURST **" if best >= args.ldap_threshold else "below threshold")
        print(f"  src={src:14} acct={acct:12} max_reads/{args.window}s={best:3}  -> {flag}")

    # R3/R4 - SAMR / session fan-out
    print("\n[R3/R4] Named-pipe fan-out by source  (\\samr,\\lsarpc = account enum; \\srvsvc = sessions)")
    for src, pipes in sorted(pipe_hits.items()):
        allow = src in ALLOWLIST_SOURCES
        for pipe, hosts in sorted(pipes.items()):
            tag = ""
            if not allow:
                if pipe in SENSITIVE_PIPES:
                    tag = "  ** account/group enumeration **"
                elif pipe == "srvsvc" and len(hosts) >= 2:
                    tag = "  ** session sweep (many hosts) **"
            else:
                tag = "  (allowlisted source)"
            print(f"  src={src:14} pipe=\\{pipe:7} targets={sorted(hosts)}{tag}")

    # R5 - SPN scanning
    print("\n[R5] SPN scanning (servicePrincipalName=*)")
    for ts, src, line in spn_scans:
        print(f"  {ts}  src={src}  {line}")
    if not spn_scans:
        print("  (none)")

    # R2 - honey object tripwire
    print("\n[R2] HONEY-OBJECT tripwire  (%s) - highest fidelity" % HONEY)
    if honey_hits:
        for ts, src, acct in sorted(honey_hits, key=lambda x: (x[0] or datetime.min)):
            print(f"  !! {ts}  source={src}  subject={acct}  -> ESCALATE: decoy read == recon")
    else:
        print("  (no honey-object reads)")

    print("\nVerdict hint: a SINGLE source showing R1 (burst) + R3/R4 (fan-out) + R2 (honey)")
    print("within ~2 minutes is SharpHound-shaped collection. Pivot the source account/host")
    print("to its process (4688 / Sysmon 1) and up the tree to the Module-04/06 foothold.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
