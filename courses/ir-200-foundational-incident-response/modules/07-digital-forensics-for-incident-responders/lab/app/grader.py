#!/usr/bin/env python3
"""
IR-200 Module 07 - Digital Forensics for Incident Responders
Deterministic grader for the Northwind Trading WS-FIN04 forensic case (NW-IR-2026-1118).

IR-200 is a defensive course. The "attack" here is evidence you analyze: a raw disk
image of a USB drive, Windows triage artifacts (prefetch/registry/event-log/browser),
and Volatility 3 memory-plugin outputs. You acquire integrity, carve a deleted file,
build a filesystem timeline, parse the triage artifacts, read the memory, and assemble
the forensic timeline.

Checks:
  1 volatility        order of volatility (RFC 3227)
  2 integrity         verify the working copy hash against chain of custody
  3 disk_recovery     recover the deleted file from evidence.img and read its IOC
  4 timeline          first-write time of the dropper from the filesystem timeline
  5 triage            persistence + dropper facts from prefetch/registry/browser
  6 memory            malicious process + pid + parent + C2 from Volatility output
  7 capstone          order the forensic timeline + classify the campaign (locked)

Serves the text artifacts and a /grade endpoint that validates a submission
against the answer key and returns one flag per passed check. Flask only, offline.
"""
import json
import os
import re
from flask import Flask, request, jsonify, Response

DATA_DIR = os.environ.get("DATA_DIR", "/data")
app = Flask(__name__)

# ---------------------------------------------------------------------------
# Answer key  (hashes are the real md5/sha256 of the committed evidence.img)
# ---------------------------------------------------------------------------
KEY_VOLATILITY = ["cpu_cache_registers", "ram_and_process_table",
                  "temporary_files", "disk", "archival_backups"]

KEY_SHA256 = "0b2c31e9555692e616ca6b6d66c2eb1db83ed57ecbbd999bcffbddf55654c1b6"
KEY_MD5 = "18c8274901ee2a5f62999a3c80c0f39c"

KEY_RECOVERED_KEY = "nw4417q4"                 # 'NW-4417-Q4', dashes/underscores ignored
KEY_EXFIL_DEST = "sync.filevault.example"

KEY_DROPPER_TS_DIGITS = "202611180942"         # 2026-11-18 09:42[:16] UTC (any separators)
KEY_DROPPER_FILE = {"update.hta", "/update.hta"}

KEY_PERSIST_VALUE = "windowstelemetrysvc"
KEY_TRIAGE_DROPPER = {"update.hta"}
KEY_DOWNLOAD_DOMAIN = "files.nw-invoices.example"

KEY_MAL_PROC = {"powershell.exe", "powershell"}
KEY_MAL_PID = 5008
KEY_PARENT = {"mshta.exe", "mshta"}
KEY_C2 = "203.0.113.47:443"

KEY_TIMELINE = ["browser_download", "dropper_written", "hta_executed",
                "lsass_dumped", "archive_staged", "exfil_note_deleted"]
KEY_CAMPAIGN = "targeted"

FLAGS = {
    "volatility": "FLAG{order_of_volatility}",
    "integrity": "FLAG{image_hash_verified}",
    "disk_recovery": "FLAG{deleted_file_recovered}",
    "timeline": "FLAG{filesystem_timeline_built}",
    "triage": "FLAG{triage_artifacts_parsed}",
    "memory": "FLAG{malware_found_in_memory}",
    "capstone": "FLAG{forensic_timeline_assembled}",
}


def norm(v):
    return str(v).strip().lower().replace(" ", "_") if v is not None else ""


def normset(seq):
    return [norm(x) for x in (seq or [])]


def alnum(v):
    return re.sub(r"[^a-z0-9.-]", "", str(v).strip().lower()) if v is not None else ""


def digits(v):
    return re.sub(r"\D", "", str(v)) if v is not None else ""


# ---------------------------------------------------------------------------
# Checks -> (passed, detail)
# ---------------------------------------------------------------------------
def check_volatility(sub):
    order = normset((sub.get("order_of_volatility") or {}).get("order")
                    if isinstance(sub.get("order_of_volatility"), dict)
                    else sub.get("order_of_volatility"))
    if sorted(order) != sorted(KEY_VOLATILITY):
        return False, "list all five candidates from /reference exactly once each"
    if order != KEY_VOLATILITY:
        return False, "order wrong - rank MOST volatile first (RFC 3227)"
    return True, "order of volatility correct: cache/registers > RAM > temp files > disk > backups"


def check_integrity(sub):
    it = sub.get("integrity") or {}
    if alnum(it.get("sha256")) != KEY_SHA256:
        return False, "sha256 wrong - compute it over the whole working copy and compare to the CoC"
    md5v = it.get("md5")
    if md5v is not None and alnum(md5v) != KEY_MD5:
        return False, "md5 wrong - recompute; it must match the chain-of-custody record"
    if str(it.get("verified")).strip().lower() not in ("true", "1", "yes"):
        return False, "set verified=true only once the hash matches the chain of custody"
    return True, "working copy hash matches the acquisition record - evidence is admissible"


def check_disk_recovery(sub):
    dr = sub.get("disk_recovery") or {}
    rk = re.sub(r"[-_]", "", norm(dr.get("recovered_key")))
    if rk != KEY_RECOVERED_KEY:
        return False, "recovered_key wrong - carve the deleted file with icat and read the key= line"
    if alnum(dr.get("exfil_destination")) != KEY_EXFIL_DEST:
        return False, "exfil_destination wrong - the drop= host in the recovered note"
    return True, "deleted EXFILNOTE.TXT carved; key NW-4417-Q4 and cloud drop recovered"


def check_timeline(sub):
    tl = sub.get("timeline") or {}
    if KEY_DROPPER_TS_DIGITS not in digits(tl.get("dropper_written_utc")):
        return False, "dropper_written_utc wrong - the modified time of the dropper (UTC, mactime -z UTC)"
    if norm(tl.get("dropper_filename")) not in KEY_DROPPER_FILE:
        return False, "dropper_filename wrong - which file carries that write time?"
    return True, "dropper UPDATE.HTA written 2026-11-18 09:42Z, read from the fls/mactime timeline"


def check_triage(sub):
    tr = sub.get("triage") or {}
    if norm(tr.get("persistence_value_name")) != KEY_PERSIST_VALUE:
        return False, "persistence_value_name wrong - the unexpected Run-key value on WS-FIN04"
    if norm(tr.get("dropper_filename")) not in KEY_TRIAGE_DROPPER:
        return False, "dropper_filename wrong - the file the Run key and the download both point at"
    if alnum(tr.get("download_domain")) != KEY_DOWNLOAD_DOMAIN:
        return False, "download_domain wrong - where did Chrome fetch the dropper from?"
    return True, "persistence (WindowsTelemetrySvc -> update.hta) + download source identified"


def check_memory(sub):
    m = sub.get("memory") or {}
    if norm(m.get("malicious_process")) not in KEY_MAL_PROC:
        return False, "malicious_process wrong - which process holds the C2 socket and injected code?"
    try:
        pid = int(m.get("pid"))
    except (TypeError, ValueError):
        return False, "pid must be the integer PID from pslist"
    if pid != KEY_MAL_PID:
        return False, "pid wrong - read it from windows.pslist"
    if norm(m.get("parent_process")) not in KEY_PARENT:
        return False, "parent_process wrong - trace PPID in pslist back to its image name"
    if alnum(m.get("c2_endpoint")) != alnum(KEY_C2):
        return False, "c2_endpoint wrong - the external ip:port that process is connected to (netscan)"
    return True, "powershell.exe PID 5008 (child of mshta.exe) beaconing to 203.0.113.47:443"


def check_capstone(sub, results):
    prereqs = ["volatility", "integrity", "disk_recovery", "timeline", "triage", "memory"]
    if not all(results[p][0] for p in prereqs):
        return False, "capstone locked: pass checks 1-6 first"
    cap = sub.get("capstone") or {}
    order = normset(cap.get("timeline_order"))
    if sorted(order) != sorted(KEY_TIMELINE):
        return False, "list all six timeline events from /reference exactly once each"
    if order != KEY_TIMELINE:
        return False, "timeline_order wrong - sort the six events by timestamp, earliest first"
    if norm(cap.get("campaign_classification")) != KEY_CAMPAIGN:
        return False, "campaign_classification wrong - named victim + custom lure/infra = ?"
    return True, "forensic timeline assembled and campaign classified as targeted"


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.get("/")
def index():
    return Response(
        "IR-200 M07 digital-forensics grader\n"
        "  GET  /coc            chain-of-custody record (expected hashes)\n"
        "  GET  /reference      accepted tokens + ordering candidates + MITRE map\n"
        "  GET  /artifacts/<f>  text artifacts (prefetch.csv, registry_run_keys.txt,\n"
        "                       security_events.jsonl, browser_history.csv, vol3_*.txt)\n"
        "  evidence.img is in ./data - analyze it with The Sleuth Kit inside this container\n"
        "  POST /grade          validate submission.json -> flags (max 7)\n",
        mimetype="text/plain",
    )


def _serve(name, mime):
    with open(os.path.join(DATA_DIR, name)) as f:
        return Response(f.read(), mimetype=mime)


@app.get("/coc")
def coc():
    return _serve("chain_of_custody.json", "application/json")


@app.get("/reference")
def reference():
    return _serve("reference.json", "application/json")


ALLOWED = {
    "prefetch.csv", "registry_run_keys.txt", "security_events.jsonl",
    "browser_history.csv", "vol3_pslist.txt", "vol3_netscan.txt",
    "vol3_cmdline.txt", "vol3_malfind.txt", "reference.json",
    "chain_of_custody.json",
}


@app.get("/artifacts/<name>")
def artifacts(name):
    safe = os.path.basename(name)
    if safe not in ALLOWED:
        return Response("not found\n", status=404, mimetype="text/plain")
    with open(os.path.join(DATA_DIR, safe)) as f:
        return Response(f.read(), mimetype="text/plain")


@app.post("/grade")
def grade():
    try:
        sub = request.get_json(force=True) or {}
    except Exception:
        return jsonify({"error": "body must be valid JSON"}), 400

    results = {
        "volatility": check_volatility(sub),
        "integrity": check_integrity(sub),
        "disk_recovery": check_disk_recovery(sub),
        "timeline": check_timeline(sub),
        "triage": check_triage(sub),
        "memory": check_memory(sub),
    }
    results["capstone"] = check_capstone(sub, results)

    order = ["volatility", "integrity", "disk_recovery", "timeline",
             "triage", "memory", "capstone"]
    checks, score = [], 0
    for name in order:
        passed, detail = results[name]
        if passed:
            score += 1
        checks.append({
            "check": name,
            "pass": passed,
            "detail": detail,
            "flag": FLAGS[name] if passed else None,
        })
    return jsonify({"score": score, "max_score": len(order), "checks": checks})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
