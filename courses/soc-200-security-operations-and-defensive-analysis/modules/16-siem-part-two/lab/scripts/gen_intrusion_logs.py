#!/usr/bin/env python3
"""
gen_intrusion_logs.py - SOC-200 Module 16 (SIEM Part Two, capstone).

Deterministic generator for the SYNTHETIC, multi-source intrusion dataset used by
this module's end-to-end detection lab. It emits ECS-normalised JSON documents
(one per line, NDJSON) describing a single multi-stage intrusion against a small
CORP.LOCAL estate, mixed into benign baseline noise from several log sources:

  - windows.sysmon    endpoint process/registry/network telemetry (Sysmon)
  - windows.security   Windows Security channel (4624/4688/4720/4728/4769/4662/7045)
  - zeek.conn/zeek.dns network sensor at the egress (flow + DNS metadata)
  - linux.auth         Linux auth/syslog from a pivoted server

EVERYTHING IS FABRICATED. No event describes a real host, user, capture or payload.
All internal addresses are RFC1918; every "external" address is RFC5737 TEST-NET
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and resolves to nothing. The data
reproduces the *shape* of a kill chain so you can detect and reconstruct it in a
SIEM; it generates NO real attack and contacts nothing.

The dataset deliberately contains NO stage/technique labels - reconstructing the
chain is the exercise. Ground truth lives only in ../../answers/.

Run:  python3 -I gen_intrusion_logs.py        # writes ../data/events.ndjson
The committed ../data/events.ndjson is a snapshot produced by this script (seed=216).
Change SEED or the knobs below for fresh variants.
"""
import json
import os
import random
import string

SEED = 216
rng = random.Random(SEED)

HERE = os.path.dirname(os.path.abspath(__file__))
OUT_DIR = os.path.normpath(os.path.join(HERE, "..", "data"))
OUT = os.path.join(OUT_DIR, "events.ndjson")

# ---- estate ----------------------------------------------------------------
DOMAIN = "CORP.LOCAL"
DC = {"name": "DC01", "ip": "10.10.10.10"}        # domain controller
WS = {"name": "WS01", "ip": "10.10.10.21"}        # CORP\jsmith - patient zero
WS2 = {"name": "WS02", "ip": "10.10.10.22"}       # benign workstation
FS = {"name": "FS01", "ip": "10.10.10.30"}        # file server (lateral target)
SQL = {"name": "SQL01", "ip": "10.10.10.40"}      # SQL server (kerberoast target)
WEB = {"name": "WEB01", "ip": "10.10.10.50"}      # Linux web/jump box (pivot)
RESOLVER = "10.10.10.10"                          # DC is the DNS resolver
C2 = "203.0.113.50"                               # pretend C2 (TEST-NET-3)
PROXY_WEB = "198.51.100.10"                       # a normal web endpoint
NTP = "198.51.100.123"

JA3_COMMON = ["a0e9f5d64349fb13191bc781f81f42e1", "cd08e31494f9531f560d64c695473da9"]
JA3_RARE = "e7d705a3286e19ea42f587b344ee6865"      # only on the C2 channel

# Time base: scenario day 2025-03-11, 13:00:00 UTC. All ts are epoch seconds.
T0 = 1741698000

docs = []


def iso(ts):
    # minimal UTC ISO8601 (no external deps)
    import time
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(int(ts)))


def rid(n=12):
    return "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(n))


def emit(ts, dataset, action, **fields):
    d = {"@timestamp": iso(ts), "event": {"dataset": dataset, "action": action}}
    for k, v in fields.items():
        # dotted keys -> nested dicts, so Elasticsearch/KQL see ECS objects
        cur = d
        parts = k.split("__")
        for p in parts[:-1]:
            cur = cur.setdefault(p, {})
        cur[parts[-1]] = v
    docs.append((ts, d))


def winsec(ts, host, code, action, **f):
    emit(ts, "windows.security", action,
         winlog__channel="Security", winlog__event_id=code,
         event__code=str(code), host__name=host["name"], host__ip=host["ip"], **f)


def sysmon(ts, host, code, action, **f):
    emit(ts, "windows.sysmon", action,
         winlog__channel="Microsoft-Windows-Sysmon/Operational",
         winlog__event_id=code, event__code=str(code),
         host__name=host["name"], host__ip=host["ip"], **f)


def zeek_conn(ts, orig, resp, rp, proto, service, ob, rb, dur, state="SF", ja3=None, uid=None):
    f = dict(source__ip=orig, destination__ip=resp, destination__port=rp,
             network__transport=proto, network__protocol=service,
             source__bytes=ob, destination__bytes=rb,
             network__bytes=ob + rb, event__duration=dur,
             zeek__conn__state=state, zeek__uid=uid or ("C" + rid()))
    if ja3:
        f["tls__client__ja3"] = ja3
    emit(ts, "zeek.conn", "network_flow", **f)


def zeek_dns(ts, orig, query, qtype, rcode="NOERROR", answers=None):
    emit(ts, "zeek.dns", "dns_query", source__ip=orig,
         dns__question__name=query, dns__question__type=qtype,
         dns__response_code=rcode, dns__answers=answers or [])


def linux_auth(ts, host, action, user, srcip, result, msg):
    emit(ts, "linux.auth", action, host__name=host["name"], host__ip=host["ip"],
         user__name=user, source__ip=srcip, event__outcome=result, message=msg)


def shannon(s):
    import math
    if not s:
        return 0.0
    c = {}
    for ch in s:
        c[ch] = c.get(ch, 0) + 1
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


# ============================================================================
# BENIGN BASELINE NOISE  (the haystack)
# ============================================================================
BENIGN_PROCS = [
    ("explorer.exe", "svchost.exe"), ("chrome.exe", "explorer.exe"),
    ("OUTLOOK.EXE", "explorer.exe"), ("Teams.exe", "explorer.exe"),
    ("notepad.exe", "explorer.exe"), ("cmd.exe", "explorer.exe"),
    ("WINWORD.EXE", "explorer.exe"), ("EXCEL.EXE", "explorer.exe"),
    ("MsMpEng.exe", "services.exe"), ("taskhostw.exe", "svchost.exe"),
]
USERS = ["jsmith", "bwong", "achen", "dmiller", "svc_sql", "svc_backup"]
WORKSTATIONS = [WS, WS2, FS, SQL]

# Benign process creations across the estate for ~2 hours, both Sysmon(1) and 4688.
for i in range(260):
    ts = T0 + rng.randint(-1800, 5400)
    host = rng.choice(WORKSTATIONS)
    proc, parent = rng.choice(BENIGN_PROCS)
    user = rng.choice(USERS)
    pid = rng.randint(1000, 9000)
    sysmon(ts, host, 1, "process_create",
           process__name=proc, process__pid=pid,
           process__parent__name=parent,
           process__command_line=f"C:\\Windows\\System32\\{proc}",
           user__name=user, user__domain="CORP")
    if rng.random() < 0.5:
        winsec(ts + rng.randint(0, 2), host, 4688, "process_create",
               process__name=proc, process__pid=pid,
               process__parent__name=parent, user__name=user, user__domain="CORP")

# Benign interactive/network logons (4624) across the estate.
for i in range(140):
    ts = T0 + rng.randint(-1800, 5400)
    host = rng.choice(WORKSTATIONS + [DC])
    user = rng.choice(USERS)
    ltype = rng.choice([2, 3, 3, 3, 10])
    winsec(ts, host, 4624, "logon", user__name=user, user__domain="CORP",
           winlog__logon__type=ltype,
           source__ip=rng.choice([WS["ip"], WS2["ip"], FS["ip"], "10.10.10.99"]),
           authentication__package="Kerberos")

# Benign Zeek browsing + NTP + DNS.
for i in range(120):
    ts = T0 + rng.randint(-1800, 5400)
    src = rng.choice([WS["ip"], WS2["ip"], FS["ip"]])
    zeek_conn(ts, src, PROXY_WEB, 443, "tcp", "ssl",
              rng.randint(400, 1500), rng.randint(20000, 400000),
              round(rng.uniform(0.2, 8.0), 2), ja3=rng.choice(JA3_COMMON))
for i in range(32):  # NTP: very regular but benign/known
    ts = T0 + i * 64
    zeek_conn(ts, WS["ip"], NTP, 123, "udp", "ntp", 90, 90, 0.01)
for i in range(90):
    ts = T0 + rng.randint(-1800, 5400)
    src = rng.choice([WS["ip"], WS2["ip"], FS["ip"]])
    name = rng.choice(["www.example.com", "update.example.com", "portal.corp.local",
                       "cdn.example.net", "ntp.example.org"])
    zeek_dns(ts, src, name, "A", answers=["198.51.100." + str(rng.randint(2, 254))])

# Benign Linux auth on WEB01 (cron, normal sshd).
for i in range(40):
    ts = T0 + rng.randint(-1800, 5400)
    if rng.random() < 0.5:
        linux_auth(ts, WEB, "session_opened", "root", "-", "success",
                   "pam_unix(cron:session): session opened for user root")
    else:
        u = rng.choice(["bwong", "achen"])
        linux_auth(ts, WEB, "ssh_login", u, WS2["ip"], "success",
                   f"Accepted publickey for {u} from {WS2['ip']} port {rng.randint(40000,60000)} ssh2")
# A little benign SSH brute noise (fails) - realistic, not the intrusion.
for i in range(12):
    ts = T0 + rng.randint(-1800, 5400)
    linux_auth(ts, WEB, "ssh_login", rng.choice(["admin", "test", "oracle"]),
               "198.51.100." + str(rng.randint(2, 254)), "failure",
               "Failed password for invalid user from internet scan")

# ============================================================================
# THE INTRUSION  (one coherent kill chain, all originating with WS01/jsmith)
# Times are offsets in seconds from T0 (13:00:00 UTC). Document the chain by
# reconstructing it - the data carries no stage labels.
# ============================================================================

# --- Stage 1: Initial access - phishing doc downloaded, macro-enabled ---
t = T0 + 120  # 13:02
zeek_conn(t, WS["ip"], PROXY_WEB, 443, "tcp", "ssl", 620, 95000, 1.1,
          ja3=JA3_COMMON[0])
emit(t, "zeek.http" if False else "zeek.conn", "file_download",
     source__ip=WS["ip"], destination__ip=PROXY_WEB, destination__port=443,
     network__protocol="http", http__uri="/invoices/Invoice_Q1_Mar.doc",
     http__host="files.partner-portal.example", network__bytes=98000,
     file__name="Invoice_Q1_Mar.doc", file__mime_type="application/msword")

# --- Stage 2: Execution - WINWORD spawns encoded PowerShell ---
t = T0 + 300  # 13:05
ps_pid = 7044
enc = "JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAEkATwAuAE0AZQ"  # looks base64, benign text
sysmon(t, WS, 1, "process_create",
       process__name="powershell.exe", process__pid=ps_pid,
       process__parent__name="WINWORD.EXE",
       process__command_line=f"powershell.exe -nop -w hidden -enc {enc}",
       user__name="jsmith", user__domain="CORP",
       process__integrity_level="Medium")
winsec(t + 1, WS, 4688, "process_create",
       process__name="powershell.exe", process__pid=ps_pid,
       process__parent__name="WINWORD.EXE", user__name="jsmith", user__domain="CORP")

# --- Stage 3: C2 beacon - regular HTTPS check-ins to 203.0.113.50 (rare JA3) ---
beacon_uid_first = None
for i in range(38):
    bt = t + 30 + i * 60 + rng.randint(-3, 3)   # ~60s beacon, +/-5% jitter
    u = "C" + rid()
    if beacon_uid_first is None:
        beacon_uid_first = u
    zeek_conn(bt, WS["ip"], C2, 443, "tcp", "ssl",
              rng.randint(180, 260), rng.randint(300, 520),
              round(rng.uniform(0.05, 0.3), 2), ja3=JA3_RARE, uid=u)

# --- Stage 4: Persistence - Run key + scheduled task on WS01 ---
t = T0 + 600  # 13:10
sysmon(t, WS, 13, "registry_set",
       registry__path=r"HKU\S-1-5-21-1004\Software\Microsoft\Windows\CurrentVersion\Run\OneDriveSync",
       registry__value=r"C:\Users\jsmith\AppData\Roaming\odsync.exe",
       process__name="powershell.exe", process__pid=ps_pid,
       user__name="jsmith", user__domain="CORP")
t = T0 + 640
sysmon(t, WS, 1, "process_create",
       process__name="schtasks.exe", process__pid=7120,
       process__parent__name="powershell.exe",
       process__command_line=r'schtasks /create /sc minute /mo 30 /tn "OneDrive Sync" '
                             r'/tr C:\Users\jsmith\AppData\Roaming\odsync.exe /f',
       user__name="jsmith", user__domain="CORP")
winsec(t + 1, WS, 4698, "scheduled_task_create",
       task__name="OneDrive Sync", user__name="jsmith", user__domain="CORP")

# --- Stage 5: Credential access - LSASS read (mimikatz-like) ---
t = T0 + 900  # 13:15
sysmon(t, WS, 10, "process_access",
       process__name="rundll32.exe", process__pid=7260,
       process__target__name="lsass.exe", process__target__pid=688,
       process__granted_access="0x1010",
       process__call_trace="UNKNOWN(ntdll.dll)|UNKNOWN(C:\\Users\\jsmith\\AppData\\Roaming\\odsync.exe)",
       user__name="jsmith", user__domain="CORP")

# --- Stage 6: Discovery / AD enumeration from WS01 (ties to Module 12) ---
t = T0 + 1080  # 13:18
for cmd, pname in [
    ("whoami /groups", "whoami.exe"),
    ('net group "Domain Admins" /domain', "net.exe"),
    ("net user /domain", "net.exe"),
    ("nltest /dclist:corp.local", "nltest.exe"),
]:
    t += 20
    sysmon(t, WS, 1, "process_create",
           process__name=pname, process__pid=rng.randint(7300, 7600),
           process__parent__name="powershell.exe",
           process__command_line=cmd, user__name="jsmith", user__domain="CORP")
# Burst of LDAP directory reads landing on DC01 (BloodHound-style)
for i in range(28):
    winsec(t + 10 + i, DC, 4662, "directory_access",
           user__name="jsmith", user__domain="CORP",
           object__type="domainDNS", source__ip=WS["ip"],
           accesses="Read Property", properties="ms-DS-MachineAccountQuota")

# --- Stage 7: Lateral movement - PtH/NTLM to FS01 + service install (Module 13) ---
t = T0 + 1500  # 13:25
winsec(t, FS, 4624, "logon", user__name="jsmith", user__domain="CORP",
       winlog__logon__type=3, authentication__package="NTLM",
       source__ip=WS["ip"], winlog__logon__process="NtLmSsp")
t += 4
winsec(t, FS, 7045, "service_install",
       service__name="PSEXESVC", service__image_path=r"%SystemRoot%\PSEXESVC.exe",
       user__name="jsmith", user__domain="CORP", source__ip=WS["ip"])
t += 2
sysmon(t, FS, 1, "process_create",
       process__name="cmd.exe", process__pid=5120,
       process__parent__name="PSEXESVC.exe",
       process__command_line=r"cmd.exe /c whoami", user__name="jsmith",
       user__domain="CORP")

# Pivot to the Linux jump box WEB01 over SSH with harvested creds (Module 08)
t = T0 + 1620  # 13:27
linux_auth(t, WEB, "ssh_login", "jsmith", WS["ip"], "success",
           f"Accepted password for jsmith from {WS['ip']} port 51044 ssh2")
linux_auth(t + 8, WEB, "sudo", "jsmith", WS["ip"], "success",
           "jsmith : TTY=pts/0 ; PWD=/home/jsmith ; USER=root ; COMMAND=/bin/cat /etc/shadow")

# --- Stage 8: AD attack - Kerberoasting (4769 RC4) + DCSync (4662 repl GUID) ---
t = T0 + 1800  # 13:30 Kerberoast: TGS for SPNs with weak RC4 enc
for spn in ["MSSQLSvc/sql01.corp.local:1433", "HTTP/web01.corp.local",
            "CIFS/fs01.corp.local"]:
    t += 3
    winsec(t, DC, 4769, "kerberos_tgs_request", user__name="jsmith",
           user__domain="CORP", service__name=spn,
           kerberos__ticket_encryption="0x17",   # RC4-HMAC - the roastable tell
           source__ip=WS["ip"], event__outcome="success")
# DCSync: replication directory access from a non-DC principal
t = T0 + 1920  # 13:32
for guid, prop in [("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "DS-Replication-Get-Changes"),
                   ("1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "DS-Replication-Get-Changes-All")]:
    t += 2
    winsec(t, DC, 4662, "directory_access", user__name="jsmith", user__domain="CORP",
           object__type="domainDNS", source__ip=WS["ip"],
           accesses="Control Access", properties=prop, object__guid=guid)

# --- Stage 9: AD persistence - create account + add to Domain Admins (Module 14) ---
t = T0 + 2040  # 13:34
winsec(t, DC, 4720, "user_account_create", user__name="svc_helpdesk",
       user__domain="CORP", subject__user="jsmith", source__ip=WS["ip"])
winsec(t + 3, DC, 4728, "group_member_add", user__name="svc_helpdesk",
       group__name="Domain Admins", subject__user="jsmith", source__ip=WS["ip"])

# --- Stage 10: Exfil - large outbound transfer + a little DNS exfil to C2 ---
t = T0 + 2220  # 13:37 big HTTPS PUT to the C2 host
zeek_conn(t, WS["ip"], C2, 443, "tcp", "ssl",
          48_500_000, 42000, 71.0, ja3=JA3_RARE)
# DNS exfil: high-entropy TXT labels to a single parent the attacker controls
for i in range(44):
    label = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(30))
    zeek_dns(t + i, WS["ip"], f"{label}.exfil.partner-portal.example", "TXT",
             answers=["v=1;ack"])

# ============================================================================
# WRITE
# ============================================================================
os.makedirs(OUT_DIR, exist_ok=True)
docs.sort(key=lambda x: x[0])
with open(OUT, "w") as fh:
    for _, d in docs:
        fh.write(json.dumps(d, separators=(",", ":")) + "\n")

print(f"wrote {len(docs)} events -> {OUT}")
# quick breakdown
by = {}
for _, d in docs:
    ds = d["event"]["dataset"]
    by[ds] = by.get(ds, 0) + 1
for k in sorted(by):
    print(f"  {k:20s} {by[k]}")
