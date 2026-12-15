# Incident brief — IR-2026-0455 (Calder Shipping Co.)

**Classification:** malware / unauthorized access (web server compromise)
**Host:** `WEB01` · Ubuntu 22.04.4 LTS · public-facing (DMZ) · runs the **ParcelTrack** customer
portal (PHP app behind Apache 2.4).
**Current state:** **CONTAINED, NOT ERADICATED.**

## What has already happened (Modules 06-09)

- **Detected** 2026-12-14T08:40Z: the SOC correlated repeated outbound connections from WEB01 to
  `203.0.113.66` on a 10-minute cadence with an unexpected PHP file in the upload directory.
- **Scoped & evidenced** (Modules 07-08): disk and memory images of WEB01 were acquired and are in the
  evidence vault (E-001 disk, E-002 memory) with verified hashes and intact chain of custody. The
  intrusion timeline is reconstructed; first activity is **2026-12-11T03:14Z**.
- **Contained** 2026-12-14T09:05Z (Module 09): WEB01 was moved to an **isolated quarantine VLAN** — no
  inbound from the internet, no egress except to the IR jump host. The C2 beacon can no longer reach
  `203.0.113.66`. **The attacker's tools, accounts and persistence are all still on the box** — that is
  the point of containment; eradication is your job now.

## The telemetry you have

Because WEB01 is isolated, the IR team captured its host state and exported it as the flat files in
this `intake/` directory (also served by the grader). Treat these as the authoritative current state of
the contained host. The disk image also exists in the vault if you need to validate from outside the
suspect OS.

| File | Host-state source |
|------|-------------------|
| `10_process_list.txt` | `ps auxww` on the contained host |
| `11_listening_sockets.txt` | `ss -tlnp` |
| `12_cron_sources.txt` | every cron source: `/etc/crontab`, `/etc/cron.d/`, `/etc/cron.daily/`, user crontabs |
| `13_systemd_units.txt` | `systemctl list-unit-files --state=enabled`, `list-timers`, and unit-file contents |
| `14_accounts.txt` | `/etc/passwd` tail, UID-0 scan, `sudoers`, group membership |
| `15_ssh_authorized_keys.txt` | `authorized_keys` for every user |
| `16_suid_and_loader.txt` | SUID-root sweep, `/etc/ld.so.preload`, recently-modified system files |
| `17_webroot.txt` | web-root / upload-dir listing and a web-shell signature grep |
| `18_app_and_patch_state.txt` | ParcelTrack version, Apache version, the CVE advisory, config secrets |
| `19_artifact_hashes.csv` | sha256 of the malicious artifacts (for IOCs and post-rebuild baselining) |
| `20_remediation_catalog.md` | controlled vocabulary: foothold types, eradication actions, recovery phases, exit fields |

## Your job

1. **Enumerate every foothold and persistence mechanism** on WEB01 (and *only* the malicious ones — the
   host also has legitimate jobs, units, accounts, keys and SUID binaries you must not flag).
2. Identify the **root cause** (initial-access vector + the specific vulnerability).
3. Decide **rebuild vs. clean** and map each foothold to its **eradication action**.
4. **Sequence** the recovery plan so containment is never lifted on a dirty/unpatched/untrusted host.
5. Define **validation** for each mechanism, plus **exit criteria** and **recurrence monitoring**.

Record it all in `remediation_plan.json` and submit it to the grader. Do not lift containment, patch, or
delete anything on a real host before the plan is reviewed — here, the grader is that review gate.

> Fictional scenario. All addresses are documentation-range: C2 `203.0.113.66` (TEST-NET-3),
> internal `10.0.0.0/8`. Everything is local and owned by you. Never point any part of this at a
> third-party or public system.
