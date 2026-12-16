#!/usr/bin/env python3
# correlate.py - read-only: reconstruct source->destination lateral-movement hops from the Module 13
# synthetic sample logs. A tiny, offline stand-in for the correlation query you would write in a SIEM.
#
# It joins a SOURCE outbound connection (Sysmon ID 3) to a DESTINATION inbound logon (Security 4624) on
# the seam  source.DestinationIp == dest.IpAddress , same account, within a short time window; then it
# attaches the destination's remote-execution evidence (service 7045/4697, task 4698, Sysmon ID 1 whose
# parent is a remote-exec host process) by matching host + TargetLogonId / time. It does NOT decide
# malicious vs benign or map ATT&CK - that is your job.
#
# Pinned to the Python 3.12 standard library (no third-party deps).
#
# Usage (from the lab/ directory):
#   python3 -I scripts/correlate.py samples/                 # all hops, UTC-ordered
#   python3 -I scripts/correlate.py samples/ --host SRV-DB01 # only hops into one destination

import datetime as dt
import json
import os
import sys

EXEC_PARENTS = {
    "services.exe": "SMB/service exec (T1021.002/T1543.003)",
    "wmiprvse.exe": "WMI exec (T1047)",
    "wsmprovhost.exe": "WinRM/PSRemoting (T1021.006)",
}


def load(outdir, name):
    path = os.path.join(outdir, name)
    rows = []
    if not os.path.exists(path):
        return rows
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def parse(ts):
    return dt.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.UTC)


def basename(path):
    return (path or "").replace("/", "\\").split("\\")[-1].lower()


def main(argv):
    args = argv[1:]
    outdir, host_filter = None, None
    it = iter(args)
    for a in it:
        if a == "--host":
            host_filter = next(it, None)
        else:
            outdir = a
    if not outdir:
        print("usage: correlate.py <samples_dir> [--host <dest>]", file=sys.stderr)
        return 2

    security = load(outdir, "security.jsonl")
    system = load(outdir, "system.jsonl")
    sysmon = load(outdir, "sysmon.jsonl")

    conns = [e for e in sysmon if e.get("EventID") == 3 and e.get("Initiated")]
    logons = [e for e in security if e.get("EventID") == 4624
              and e.get("LogonType") in (3, 9, 10)]
    procs = [e for e in sysmon if e.get("EventID") == 1]
    svc_sys = [e for e in system if e.get("EventID") == 7045]
    svc_sec = [e for e in security if e.get("EventID") == 4697]
    tasks = [e for e in security if e.get("EventID") == 4698]
    priv = {(e["Host"], e.get("TargetLogonId")) for e in security if e.get("EventID") == 4672}

    hops = []
    for lg in logons:
        if lg.get("LogonType") == 9:      # NewCredentials is a SOURCE priming event, not a dest hop
            continue
        if host_filter and lg["Host"] != host_filter:
            continue
        dest, acct = lg["Host"], lg.get("TargetUserName")
        lt = parse(lg["UtcTime"])
        # The logon's IpAddress is the SOURCE. Join to the source Sysmon ID 3 whose DestinationIp is
        # this destination's own IP, by the same account, within +/- 5s.
        src = None
        dest_own_ip = DEST_IPS.get(dest)
        for c in conns:
            same_acct = basename_user(c.get("User")) == acct
            if (c.get("DestinationIp") == dest_own_ip and same_acct
                    and abs((parse(c["UtcTime"]) - lt).total_seconds()) <= 5):
                src = c
                break
        # execution evidence on the destination (service / task / exec-parent child), within 10s after
        evidence = []
        for s in svc_sys:
            if s["Host"] == dest and 0 <= (parse(s["UtcTime"]) - lt).total_seconds() <= 10:
                evidence.append(f"7045 service '{s.get('ServiceName')}'")
        for s in svc_sec:
            if s["Host"] == dest and s.get("SubjectLogonId") == lg.get("TargetLogonId"):
                evidence.append(f"4697 service '{s.get('ServiceName')}'")
        for tk in tasks:
            if tk["Host"] == dest and tk.get("SubjectLogonId") == lg.get("TargetLogonId"):
                evidence.append(f"4698 task '{tk.get('TaskName')}'")
        for p in procs:
            if p["Host"] == dest and 0 <= (parse(p["UtcTime"]) - lt).total_seconds() <= 120:
                bp = basename(p.get("ParentImage"))
                if bp in EXEC_PARENTS:
                    evidence.append(f"Sysmon1 {bp}->{basename(p.get('Image'))} [{EXEC_PARENTS[bp]}]")
        hops.append((lt, lg, src, evidence))

    hops.sort(key=lambda h: h[0])
    print("== source -> destination lateral-movement hops (UTC) ==\n")
    for lt, lg, src, evidence in hops:
        src_host = src["Host"] if src else "?"
        src_img = basename(src.get("Image")) if src else "?"
        dport = src.get("DestinationPort") if src else "?"
        flag = ""
        if lg.get("AuthenticationPackage") == "NTLM":
            flag = "  <NTLM: pass-the-hash candidate (T1550.002)>"
        print(f"{lg['UtcTime']}  {src_host}({src['SourceIp'] if src else '?'}) "
              f"-> {lg['Host']}  LogonType={lg.get('LogonType')} "
              f"acct={lg.get('TargetDomainName')}\\{lg.get('TargetUserName')} "
              f"pkg={lg.get('AuthenticationPackage')} dport={dport} via={src_img}"
              f"{'  [PRIV 4672]' if (lg['Host'], lg.get('TargetLogonId')) in priv else ''}{flag}")
        for ev in evidence:
            print(f"        exec: {ev}")
        print()
    return 0


# destination host -> its own IP (so a source connection's DestinationIp maps to the right dest host)
DEST_IPS = {
    "SRV-FILE01": "10.10.10.60", "SRV-APP01": "10.10.10.70", "SRV-DB01": "10.10.10.80",
    "DC01": "10.10.10.10", "WS-FIN02": "10.10.10.52", "JUMP01": "10.10.10.40",
}


def basename_user(u):
    # "CORP\\svc-backup" -> "svc-backup"
    return (u or "").replace("/", "\\").split("\\")[-1]


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
