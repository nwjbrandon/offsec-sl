#!/usr/bin/env python3
# gen_samples.py - generate the SOC-200 Module 13 synthetic lateral-movement sample logs.
#
# SYNTHETIC. Nothing here was captured from a real system. This script WRITES four newline-delimited
# JSON files (the shape a SIEM ingests after normalising Windows Event Log / Sysmon) describing one
# benign-but-representative lateral-movement chain across five hosts. The "attacker" actions are the
# ordinary dual-use admin tools (PsExec/WMI/WinRM/schtasks/RDP); you are practising DETECTION, not
# intrusion. Re-run it to rebuild the samples; output is deterministic (no randomness, fixed times).
#
# Pinned to the Python 3.12 standard library (no third-party deps).
#
# Usage (from the lab/ directory):
#   python3 -I scripts/gen_samples.py samples/
#
# Writes:  security.jsonl  system.jsonl  sysmon.jsonl  winrm_wmi.jsonl
#
# Scenario (all UTC, 2026-12-15). Domain corp.local.
#   Source of movement:  WS-FIN02  10.10.10.52   operator uses stolen CORP\svc-backup (over-privileged)
#   Baseline admin:      CORP\tadmin  administers from JUMP01 10.10.10.40 with Kerberos (NOT the intrusion)
#   Hops:
#     1) WS-FIN02 -> SRV-FILE01 10.10.10.60  SMB/admin-share + service (PsExec-style)   T1021.002/T1543.003
#     2) WS-FIN02 -> SRV-APP01  10.10.10.70  WMI Win32_Process.Create                   T1047
#     3) WS-FIN02 -> SRV-DB01   10.10.10.80  WinRM / PowerShell Remoting                T1021.006
#     4) WS-FIN02 -> SRV-DB01   10.10.10.80  remote scheduled task                      T1053.005
#     5) WS-FIN02 -> DC01       10.10.10.10  RDP                                        T1021.001
#   Credential tradecraft: NTLM used across all hops (pass-the-hash tell, T1550.002); a Type 9
#   NewCredentials/seclogo logon on the source is the runas-/netonly launch.

import json
import os
import sys

DATE = "2026-12-15"


def t(hms):
    return f"{DATE}T{hms}Z"


# ---- host / account constants -------------------------------------------------------------------
WSFIN = ("WS-FIN02", "10.10.10.52")
FILE = ("SRV-FILE01", "10.10.10.60")
APP = ("SRV-APP01", "10.10.10.70")
DB = ("SRV-DB01", "10.10.10.80")
DC = ("DC01", "10.10.10.10")
JUMP = ("JUMP01", "10.10.10.40")

SVC = "svc-backup"   # stolen, over-privileged service account
ADM = "tadmin"       # legitimate admin (baseline)
DOM = "CORP"


def sec(eid, host, hms, **kw):
    d = {"Channel": "Security", "EventID": eid, "Host": host, "UtcTime": t(hms)}
    d.update(kw)
    return d


def sysmon(eid, host, hms, **kw):
    d = {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": eid, "Host": host,
         "UtcTime": t(hms)}
    d.update(kw)
    return d


def opr(channel, eid, host, hms, **kw):
    d = {"Channel": channel, "EventID": eid, "Host": host, "UtcTime": t(hms)}
    d.update(kw)
    return d


def build():
    security, system, smon, winrmwmi = [], [], [], []

    # =============================== BASELINE (benign, legitimate admin) =========================
    # tadmin administers SRV-FILE01 over WinRM from the jump host, with Kerberos. This is NORMAL.
    security.append(sec(4624, FILE[0], "09:30:11", LogonType=3, TargetUserName=ADM,
                        TargetDomainName=DOM, IpAddress=JUMP[1], WorkstationName=JUMP[0],
                        AuthenticationPackage="Kerberos", LogonProcess="Kerberos",
                        TargetLogonId="0x4a1001"))
    security.append(sec(4672, FILE[0], "09:30:11", TargetUserName=ADM, TargetDomainName=DOM,
                        TargetLogonId="0x4a1001"))
    smon.append(sysmon(3, WSFIN[0] if False else JUMP[0], "09:30:10", Image=r"C:\Windows\System32\wsmprovhost.exe",
                       User=f"{DOM}\\{ADM}", SourceIp=JUMP[1], DestinationIp=FILE[1],
                       DestinationPort=5985, Protocol="tcp", Initiated=True))
    winrmwmi.append(opr("Microsoft-Windows-WinRM/Operational", 91, FILE[0], "09:30:11",
                        Message="WSMan session created", User=f"{DOM}\\{ADM}", SourceIp=JUMP[1]))
    # baseline RDP by tadmin to DC01 from the jump host (also normal)
    security.append(sec(4624, DC[0], "09:42:03", LogonType=10, TargetUserName=ADM,
                        TargetDomainName=DOM, IpAddress=JUMP[1], WorkstationName=JUMP[0],
                        AuthenticationPackage="Kerberos", LogonProcess="Kerberos",
                        TargetLogonId="0x4b2200"))
    security.append(sec(4672, DC[0], "09:42:03", TargetUserName=ADM, TargetDomainName=DOM,
                        TargetLogonId="0x4b2200"))

    # =============================== SOURCE priming (overpass-/pass-the-hash launch) =============
    # Type 9 NewCredentials with seclogo on the SOURCE: the runas /netonly that primes the stolen cred.
    security.append(sec(4624, WSFIN[0], "10:12:40", LogonType=9, TargetUserName=SVC,
                        TargetDomainName=DOM, IpAddress="127.0.0.1", WorkstationName=WSFIN[0],
                        AuthenticationPackage="Negotiate", LogonProcess="seclogo",
                        TargetLogonId="0x7a0001",
                        ProcessName=r"C:\Windows\System32\svchost.exe"))
    security.append(sec(4648, WSFIN[0], "10:12:40", SubjectUserName="jsmith", SubjectDomainName=DOM,
                        TargetUserName=SVC, TargetServerName="localhost",
                        ProcessName=r"C:\Windows\System32\runas.exe"))

    # =============================== HOP 1: SMB / admin-share + service (PsExec) =================
    smon.append(sysmon(3, WSFIN[0], "10:14:02", Image=r"C:\Tools\ps\PsExec.exe", User=f"{DOM}\\{SVC}",
                       SourceIp=WSFIN[1], DestinationIp=FILE[1], DestinationPort=445, Protocol="tcp",
                       Initiated=True))
    security.append(sec(4624, FILE[0], "10:14:03", LogonType=3, TargetUserName=SVC,
                        TargetDomainName=DOM, IpAddress=WSFIN[1], WorkstationName=WSFIN[0],
                        AuthenticationPackage="NTLM", LogonProcess="NtLmSsp",
                        TargetLogonId="0x5f3a21"))
    security.append(sec(4672, FILE[0], "10:14:03", TargetUserName=SVC, TargetDomainName=DOM,
                        TargetLogonId="0x5f3a21"))
    # lateral tool transfer: service binary written to ADMIN$ (Sysmon 11), then service install
    smon.append(sysmon(11, FILE[0], "10:14:03", Image="System", User=f"{DOM}\\{SVC}",
                       TargetFilename=r"C:\Windows\PSEXESVC.exe"))
    system.append({"Channel": "System", "EventID": 7045, "Host": FILE[0], "UtcTime": t("10:14:04"),
                   "ServiceName": "PSEXESVC", "ImagePath": r"%SystemRoot%\PSEXESVC.exe",
                   "ServiceType": "user mode service", "StartType": "demand start",
                   "AccountName": "LocalSystem"})
    security.append(sec(4697, FILE[0], "10:14:04", SubjectUserName=SVC, SubjectDomainName=DOM,
                        SubjectLogonId="0x5f3a21", ServiceName="PSEXESVC",
                        ServiceFileName=r"%SystemRoot%\PSEXESVC.exe", ServiceType="0x10",
                        ServiceStartType="3", ServiceAccount="LocalSystem"))
    smon.append(sysmon(1, FILE[0], "10:14:04", Image=r"C:\Windows\PSEXESVC.exe",
                       ParentImage=r"C:\Windows\System32\services.exe",
                       CommandLine=r"C:\Windows\PSEXESVC.exe", User="NT AUTHORITY\\SYSTEM",
                       ProcessId=4120, ParentProcessId=712))
    smon.append(sysmon(1, FILE[0], "10:14:05", Image=r"C:\Windows\System32\cmd.exe",
                       ParentImage=r"C:\Windows\PSEXESVC.exe",
                       CommandLine=r"cmd.exe /c whoami & hostname", User="NT AUTHORITY\\SYSTEM",
                       ProcessId=4180, ParentProcessId=4120))

    # =============================== HOP 2: WMI (Win32_Process.Create) ===========================
    smon.append(sysmon(3, WSFIN[0], "10:16:20", Image=r"C:\Windows\System32\wbem\wmic.exe",
                       User=f"{DOM}\\{SVC}", SourceIp=WSFIN[1], DestinationIp=APP[1],
                       DestinationPort=135, Protocol="tcp", Initiated=True))
    smon.append(sysmon(3, WSFIN[0], "10:16:20", Image=r"C:\Windows\System32\wbem\wmic.exe",
                       User=f"{DOM}\\{SVC}", SourceIp=WSFIN[1], DestinationIp=APP[1],
                       DestinationPort=49664, Protocol="tcp", Initiated=True))
    security.append(sec(4624, APP[0], "10:16:21", LogonType=3, TargetUserName=SVC,
                        TargetDomainName=DOM, IpAddress=WSFIN[1], WorkstationName=WSFIN[0],
                        AuthenticationPackage="NTLM", LogonProcess="NtLmSsp",
                        TargetLogonId="0x6611aa"))
    security.append(sec(4672, APP[0], "10:16:21", TargetUserName=SVC, TargetDomainName=DOM,
                        TargetLogonId="0x6611aa"))
    winrmwmi.append(opr("Microsoft-Windows-WMI-Activity/Operational", 5857, APP[0], "10:16:21",
                        ProviderName="CIMWin32", HostProcess="wmiprvse.exe",
                        ClientMachine=WSFIN[0], User=f"{DOM}\\{SVC}",
                        Operation="Provider::CreateInstanceEnum Win32_Process"))
    smon.append(sysmon(1, APP[0], "10:16:22", Image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                       ParentImage=r"C:\Windows\System32\wbem\WmiPrvSE.exe",
                       CommandLine=r"powershell.exe -nop -w hidden -enc aQBlAHgA...",
                       User="NT AUTHORITY\\SYSTEM", ProcessId=5220, ParentProcessId=980))

    # =============================== HOP 3: WinRM / PowerShell Remoting ==========================
    smon.append(sysmon(3, WSFIN[0], "10:18:45", Image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                       User=f"{DOM}\\{SVC}", SourceIp=WSFIN[1], DestinationIp=DB[1],
                       DestinationPort=5985, Protocol="tcp", Initiated=True))
    security.append(sec(4624, DB[0], "10:18:46", LogonType=3, TargetUserName=SVC,
                        TargetDomainName=DOM, IpAddress=WSFIN[1], WorkstationName=WSFIN[0],
                        AuthenticationPackage="NTLM", LogonProcess="NtLmSsp",
                        TargetLogonId="0x71aa33"))
    security.append(sec(4672, DB[0], "10:18:46", TargetUserName=SVC, TargetDomainName=DOM,
                        TargetLogonId="0x71aa33"))
    winrmwmi.append(opr("Microsoft-Windows-WinRM/Operational", 91, DB[0], "10:18:46",
                        Message="WSMan session created", User=f"{DOM}\\{SVC}", SourceIp=WSFIN[1]))
    winrmwmi.append(opr("Microsoft-Windows-WinRM/Operational", 168, DB[0], "10:18:47",
                        Message="Received remoting command", User=f"{DOM}\\{SVC}", SourceIp=WSFIN[1]))
    smon.append(sysmon(1, DB[0], "10:18:47", Image=r"C:\Windows\System32\cmd.exe",
                       ParentImage=r"C:\Windows\System32\wsmprovhost.exe",
                       CommandLine=r"cmd.exe /c net group ""Domain Admins"" /domain",
                       User=f"{DOM}\\{SVC}", ProcessId=6310, ParentProcessId=6208))
    winrmwmi.append(opr("Microsoft-Windows-PowerShell/Operational", 4104, DB[0], "10:18:47",
                        ScriptBlockText=r'net group "Domain Admins" /domain', User=f"{DOM}\\{SVC}"))

    # =============================== HOP 4: remote scheduled task on SRV-DB01 ====================
    security.append(sec(4698, DB[0], "10:19:30", SubjectUserName=SVC, SubjectDomainName=DOM,
                        SubjectLogonId="0x71aa33", TaskName=r"\Microsoft\Windows\UpdateSync",
                        TaskContent=('<Actions><Exec><Command>powershell.exe</Command>'
                                     '<Arguments>-nop -w hidden -enc aQBlAHgA...</Arguments>'
                                     '</Exec></Actions>')))
    smon.append(sysmon(1, DB[0], "10:20:00", Image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                       ParentImage=r"C:\Windows\System32\svchost.exe",
                       CommandLine=r"powershell.exe -nop -w hidden -enc aQBlAHgA...",
                       User="NT AUTHORITY\\SYSTEM", ProcessId=6720, ParentProcessId=1044))

    # =============================== HOP 5: RDP to the domain controller =========================
    smon.append(sysmon(3, WSFIN[0], "10:22:10", Image=r"C:\Windows\System32\mstsc.exe",
                       User=f"{DOM}\\{SVC}", SourceIp=WSFIN[1], DestinationIp=DC[1],
                       DestinationPort=3389, Protocol="tcp", Initiated=True))
    security.append(sec(4624, DC[0], "10:22:12", LogonType=10, TargetUserName=SVC,
                        TargetDomainName=DOM, IpAddress=WSFIN[1], WorkstationName=WSFIN[0],
                        AuthenticationPackage="NTLM", LogonProcess="NtLmSsp",
                        TargetLogonId="0x8c44dd"))
    security.append(sec(4672, DC[0], "10:22:12", TargetUserName=SVC, TargetDomainName=DOM,
                        TargetLogonId="0x8c44dd"))
    winrmwmi.append(opr("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", 21,
                        DC[0], "10:22:12", Message="Session logon succeeded", User=f"{DOM}\\{SVC}",
                        SourceNetworkAddress=WSFIN[1]))

    return security, system, smon, winrmwmi


def write_jsonl(path, rows):
    with open(path, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, separators=(",", ":")) + "\n")


def main(argv):
    outdir = argv[1] if len(argv) > 1 else "samples"
    os.makedirs(outdir, exist_ok=True)
    security, system, smon, winrmwmi = build()
    # keep each file time-ordered for readability
    for rows in (security, system, smon, winrmwmi):
        rows.sort(key=lambda r: (r["UtcTime"], r["EventID"]))
    write_jsonl(os.path.join(outdir, "security.jsonl"), security)
    write_jsonl(os.path.join(outdir, "system.jsonl"), system)
    write_jsonl(os.path.join(outdir, "sysmon.jsonl"), smon)
    write_jsonl(os.path.join(outdir, "winrm_wmi.jsonl"), winrmwmi)
    print(f"wrote {len(security)} security, {len(system)} system, {len(smon)} sysmon, "
          f"{len(winrmwmi)} winrm/wmi events to {outdir}/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
