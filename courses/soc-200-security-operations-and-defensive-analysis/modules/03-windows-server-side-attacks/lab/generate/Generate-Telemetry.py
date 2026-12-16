#!/usr/bin/env python3
"""
Generate-Telemetry.py  --  SOC-200 Module 03 (Windows Server-Side Attacks, DEFENSIVE)

Emits small, DETERMINISTIC, synthetic Windows telemetry representing four server-side
attack scenarios against hosts you own, mixed with benign noise. The learner then writes
detections against the output.

This is a TELEMETRY GENERATOR, not an exploit. It writes log records that *look like* the
artefacts a real attack would leave; it never touches a network, a service, or another host.
Every value is fabricated (RFC 5737 documentation IPs, fictional host/service names). Nothing
here is weaponized attack tooling.

Usage:
    python3 Generate-Telemetry.py            # writes ../samples/*
    python3 Generate-Telemetry.py --out DIR  # choose output dir

Determinism: fixed base date (2026-11-03) and fixed event ordering, so the answer key's
timestamps, counts and IPs are exact. Edit the CONSTANTS block to build your own variants.
Tested with Python 3.11.
"""
import argparse, csv, json, os
from datetime import datetime, timedelta

# ---------------------------------------------------------------- CONSTANTS
DATE        = "2026-11-03"
ATTACKER    = "203.0.113.66"      # external attacker (RFC 5737 TEST-NET-3, not routable)
ADMIN_WKS   = "198.51.100.25"     # legitimate admin workstation (jsmith)
SRV01       = "WIN-SRV01"         # 192.0.2.10  file/app server, CORP domain
WEB01       = "WIN-WEB01"         # 192.0.2.20  public-facing IIS server
DOMAIN      = "CORP"
SPRAY_USERS = ["alice", "bob", "carol", "dave", "eve", "svc_sql", "svc_backup", "Administrator"]

def t(hms, add_sec=0):
    base = datetime.fromisoformat(f"{DATE}T{hms}")
    return (base + timedelta(seconds=add_sec)).isoformat()

# ---------------------------------------------------------------- SECURITY LOG
SEC_COLS = ["TimeCreated","EventID","Channel","Computer","TargetUserName","LogonType",
            "IpAddress","IpPort","Status","SubStatus","AuthenticationPackageName",
            "WorkstationName","LogonId","ProcessName","PrivilegeList"]

def sec(**k):
    row = {c: "" for c in SEC_COLS}
    row.update({"Channel": "Security"})
    row.update(k)
    return row

def build_security():
    r = []
    # --- benign: jsmith logs in to WIN-SRV01 via RDP (2 typos then success) ---
    for i in range(2):
        r.append(sec(TimeCreated=t("08:40:11", i*7), EventID=4625, Computer=SRV01,
                     TargetUserName="jsmith", LogonType=10, IpAddress=ADMIN_WKS, IpPort=50114,
                     Status="0xC000006D", SubStatus="0xC000006A",
                     AuthenticationPackageName="Negotiate", WorkstationName="FIN-WKS07"))
    r.append(sec(TimeCreated=t("08:40:40"), EventID=4624, Computer=SRV01,
                 TargetUserName="jsmith", LogonType=10, IpAddress=ADMIN_WKS, IpPort=50114,
                 AuthenticationPackageName="Negotiate", WorkstationName="FIN-WKS07",
                 LogonId="0x3F1A22", ProcessName="C:\\Windows\\System32\\winlogon.exe"))

    # --- Scenario B: SMB/NTLM password SPRAY (one try per account, type 3) 09:05 ---
    for i, u in enumerate(SPRAY_USERS):
        r.append(sec(TimeCreated=t("09:05:03", i*4), EventID=4625, Computer=SRV01,
                     TargetUserName=u, LogonType=3, IpAddress=ATTACKER, IpPort=0,
                     Status="0xC000006D", SubStatus="0xC000006A",
                     AuthenticationPackageName="NTLM", WorkstationName="KALI"))
        # matching NTLM validation event on the authenticating host
        r.append(sec(TimeCreated=t("09:05:03", i*4), EventID=4776, Computer=SRV01,
                     TargetUserName=u, Status="0xC000006A", WorkstationName="KALI"))

    # --- Scenario A: RDP brute force on Administrator, then SUCCESS (type 10) ---
    start = datetime.fromisoformat(f"{DATE}T09:15:02")
    n_fail = 38
    for i in range(n_fail):
        ts = (start + timedelta(seconds=i*7)).isoformat()
        r.append(sec(TimeCreated=ts, EventID=4625, Computer=SRV01,
                     TargetUserName="Administrator", LogonType=10, IpAddress=ATTACKER, IpPort=0,
                     Status="0xC000006D", SubStatus="0xC000006A",
                     AuthenticationPackageName="Negotiate", WorkstationName="KALI"))
    r.append(sec(TimeCreated=t("09:19:52"), EventID=4624, Computer=SRV01,
                 TargetUserName="Administrator", LogonType=10, IpAddress=ATTACKER, IpPort=0,
                 AuthenticationPackageName="Negotiate", WorkstationName="KALI",
                 LogonId="0x5C8E41", ProcessName="C:\\Windows\\System32\\winlogon.exe"))
    r.append(sec(TimeCreated=t("09:19:52", 1), EventID=4672, Computer=SRV01,
                 TargetUserName="Administrator", LogonId="0x5C8E41",
                 PrivilegeList="SeDebugPrivilege,SeTcbPrivilege,SeBackupPrivilege,SeTakeOwnershipPrivilege"))

    # --- benign: nightly service account network logons (type 3, Kerberos, success) ---
    for i in range(3):
        r.append(sec(TimeCreated=t("09:30:00", i*600), EventID=4624, Computer=SRV01,
                     TargetUserName="svc_sql", LogonType=3, IpAddress="192.0.2.30", IpPort=49500+i,
                     AuthenticationPackageName="Kerberos", WorkstationName="APP-WKS01",
                     LogonId=f"0x61A{i}0", ProcessName="-"))
    return r

# ---------------------------------------------------------------- SYSTEM LOG
SYS_COLS = ["TimeCreated","EventID","Channel","Computer","Provider","ServiceName","Message"]

def sysrow(**k):
    row = {c: "" for c in SYS_COLS}
    row.update({"Channel": "System"})
    row.update(k)
    return row

def build_system():
    r = []
    # benign service state churn
    r.append(sysrow(TimeCreated=t("08:05:00"), EventID=7036, Computer=SRV01,
                    Provider="Service Control Manager", ServiceName="Windows Update",
                    Message="The Windows Update service entered the running state."))
    # --- Scenario D: vulnerable service crash + restart + rogue child + new service ---
    r.append(sysrow(TimeCreated=t("10:30:01"), EventID=7031, Computer=SRV01,
                    Provider="Service Control Manager", ServiceName="AcmeSyncSvc",
                    Message="The AcmeSyncSvc service terminated unexpectedly. It has done this 1 time(s). "
                            "The following corrective action will be taken in 5000 milliseconds: Restart the service."))
    r.append(sysrow(TimeCreated=t("10:30:01", 1), EventID=1000, Computer=SRV01,
                    Provider="Application Error", ServiceName="acmesyncsvc.exe",
                    Message="Faulting application name: acmesyncsvc.exe, faulting module name: ntdll.dll, "
                            "exception code: 0xc0000005 (access violation)."))
    r.append(sysrow(TimeCreated=t("10:30:06"), EventID=7036, Computer=SRV01,
                    Provider="Service Control Manager", ServiceName="AcmeSyncSvc",
                    Message="The AcmeSyncSvc service entered the running state."))
    r.append(sysrow(TimeCreated=t("10:31:15"), EventID=7045, Computer=SRV01,
                    Provider="Service Control Manager", ServiceName="SysUpdate",
                    Message="A new service was installed. Service Name: SysUpdate  "
                            "Image Path: C:\\Windows\\Temp\\su.exe  Service Type: user mode service  "
                            "Start Type: auto start  Account: LocalSystem"))
    return r

# ---------------------------------------------------------------- SYSMON (JSONL)
def sm(**k):
    base = {"Computer": "", "User": "", "CommandLine": "", "ParentImage": "",
            "ParentCommandLine": "", "TargetFilename": "", "DestinationIp": "",
            "DestinationPort": "", "ProcessId": "", "ParentProcessId": ""}
    base.update(k)
    return base

def build_sysmon():
    r = []
    # benign w3wp serving static content (no child process) - represented only by IIS log
    # --- Scenario C: IIS webshell execution chain on WIN-WEB01 ---
    r.append(sm(UtcTime=t("10:02:55"), EventID=11, Computer=WEB01,
                Image="C:\\Windows\\System32\\inetsrv\\w3wp.exe",
                TargetFilename="C:\\inetpub\\wwwroot\\app\\uploads\\t3mp.aspx",
                User="IIS APPPOOL\\app", ProcessId="4120"))
    r.append(sm(UtcTime=t("10:03:10"), EventID=1, Computer=WEB01,
                Image="C:\\Windows\\System32\\cmd.exe",
                CommandLine="cmd.exe /c whoami",
                ParentImage="C:\\Windows\\System32\\inetsrv\\w3wp.exe",
                ParentCommandLine="c:\\windows\\system32\\inetsrv\\w3wp.exe -ap \"app\"",
                User="IIS APPPOOL\\app", ProcessId="5330", ParentProcessId="4120"))
    r.append(sm(UtcTime=t("10:03:11"), EventID=1, Computer=WEB01,
                Image="C:\\Windows\\System32\\whoami.exe", CommandLine="whoami",
                ParentImage="C:\\Windows\\System32\\cmd.exe", ParentCommandLine="cmd.exe /c whoami",
                User="IIS APPPOOL\\app", ProcessId="5331", ParentProcessId="5330"))
    r.append(sm(UtcTime=t("10:04:02"), EventID=1, Computer=WEB01,
                Image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                CommandLine="powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoA",
                ParentImage="C:\\Windows\\System32\\inetsrv\\w3wp.exe",
                ParentCommandLine="c:\\windows\\system32\\inetsrv\\w3wp.exe -ap \"app\"",
                User="IIS APPPOOL\\app", ProcessId="5402", ParentProcessId="4120"))
    r.append(sm(UtcTime=t("10:04:20"), EventID=3, Computer=WEB01,
                Image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                DestinationIp=ATTACKER, DestinationPort="443",
                User="IIS APPPOOL\\app", ProcessId="5402"))
    # --- Scenario D companion: rogue child of the crashing service ---
    r.append(sm(UtcTime=t("10:30:05"), EventID=1, Computer=SRV01,
                Image="C:\\Windows\\System32\\cmd.exe",
                CommandLine="cmd.exe /c \"sc create SysUpdate binPath= C:\\Windows\\Temp\\su.exe start= auto\"",
                ParentImage="C:\\Program Files\\Acme\\acmesyncsvc.exe",
                ParentCommandLine="\"C:\\Program Files\\Acme\\acmesyncsvc.exe\"",
                User="NT AUTHORITY\\SYSTEM", ProcessId="6110", ParentProcessId="2044"))
    # benign Sysmon 1 noise: scheduled gpupdate
    r.append(sm(UtcTime=t("09:00:00"), EventID=1, Computer=SRV01,
                Image="C:\\Windows\\System32\\gpupdate.exe", CommandLine="gpupdate /force",
                ParentImage="C:\\Windows\\System32\\svchost.exe",
                ParentCommandLine="C:\\Windows\\system32\\svchost.exe -k netsvcs -p",
                User="NT AUTHORITY\\SYSTEM", ProcessId="3001", ParentProcessId="880"))
    r.sort(key=lambda e: e["UtcTime"])
    return r

# ---------------------------------------------------------------- IIS W3C LOG
def build_iis():
    hdr = ["#Software: Microsoft Internet Information Services 10.0",
           f"#Version: 1.0", f"#Date: {DATE} 09:58:00",
           "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username "
           "c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken"]
    rows = []
    def line(time, method, stem, query, cip, ua, status, taken):
        return (f"{DATE} {time} 192.0.2.20 {method} {stem} {query} 443 - {cip} "
                f"{ua} {status} 0 0 {taken}")
    # benign traffic
    rows.append(line("09:58:10","GET","/app/default.aspx","-","198.51.100.40",
                     "Mozilla/5.0+(Windows+NT+10.0)+Chrome/129.0","200","62"))
    rows.append(line("09:59:02","GET","/app/style.css","-","198.51.100.41",
                     "Mozilla/5.0+(Windows+NT+10.0)+Chrome/129.0","200","12"))
    # attack: upload then invoke webshell
    rows.append(line("10:02:54","POST","/app/upload.aspx","-",ATTACKER,
                     "python-requests/2.32","200","410"))
    rows.append(line("10:03:08","GET","/app/uploads/t3mp.aspx","c=whoami",ATTACKER,
                     "python-requests/2.32","200","301"))
    rows.append(line("10:03:40","GET","/app/uploads/t3mp.aspx","c=net+user",ATTACKER,
                     "python-requests/2.32","200","288"))
    rows.append(line("10:04:01","GET","/app/uploads/t3mp.aspx",
                     "c=powershell+-enc+SQBFAFgA",ATTACKER,"python-requests/2.32","200","512"))
    # more benign
    rows.append(line("10:05:00","GET","/app/default.aspx","-","198.51.100.42",
                     "Mozilla/5.0+(Windows+NT+10.0)+Chrome/129.0","200","58"))
    return hdr + rows

# ---------------------------------------------------------------- MAIN
def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(here, "..", "samples"))
    args = ap.parse_args()
    out = os.path.abspath(args.out)
    os.makedirs(out, exist_ok=True)

    with open(os.path.join(out, "security.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=SEC_COLS); w.writeheader()
        for row in build_security(): w.writerow(row)

    with open(os.path.join(out, "system.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=SYS_COLS); w.writeheader()
        for row in build_system(): w.writerow(row)

    with open(os.path.join(out, "sysmon.jsonl"), "w") as f:
        for e in build_sysmon(): f.write(json.dumps(e) + "\n")

    with open(os.path.join(out, "iis-w3svc1.log"), "w") as f:
        f.write("\n".join(build_iis()) + "\n")

    print(f"[+] wrote samples to {out}")

if __name__ == "__main__":
    main()
