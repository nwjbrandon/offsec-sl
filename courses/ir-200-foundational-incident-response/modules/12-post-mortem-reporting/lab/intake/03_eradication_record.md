# Eradication & recovery record — IR-2026-0455 (from M10 remediation_plan.json)

The actions actually taken, for reference in the post-mortem's timeline, "what worked" and remediation
sections.

## The eight footholds removed (all subsumed by the rebuild)

| id | type | locator | eradication |
|----|------|---------|-------------|
| F1 | web shell | `/var/www/html/uploads/thumb.php` | removed in rebuild |
| F2 | cron | `/etc/cron.d/certbot-renew` (beacon every 10 min) | removed in rebuild |
| F3 | systemd service | `/etc/systemd/system/netcheck.service` | removed in rebuild |
| F4 | systemd timer | `/etc/systemd/system/netcheck.timer` | removed in rebuild |
| F5 | account | `ftpadmin` (second UID-0 account) | removed in rebuild |
| F6 | ssh key | `/root/.ssh/authorized_keys` (attacker `m@kali` key) | removed in rebuild |
| F7 | SUID backdoor | `/usr/local/sbin/.sysd` (bind shell 48213/tcp) | removed in rebuild |
| F8 | loader rootkit | `/etc/ld.so.preload` -> `libncurse.so` | removed in rebuild |

## Rebuild decision

**Rebuild, not clean.** The compromise was root-level (UID-0 `ftpadmin`, SUID-root `.sysd`) and included
an `/etc/ld.so.preload` userland rootkit, so in-place cleaning could not be proven complete. WEB01 was
rebuilt from a known-good golden image; only **pre-intrusion** data (dated before 2026-12-11) was
restored.

## Root-cause remediation

ParcelTrack upgraded **2.3.1 -> 2.3.4** (the release that fixes CVE-2026-48155) **before** WEB01 rejoined
the network.

## Credentials rotated (all treated as burned — attacker had root)

- ParcelTrack DB password (`pt_app`, was in `app/config.php`).
- `deploy` SSH key pair.
- `root` password.

## Validation

Each mechanism was proven absent against the **E-001 disk image mounted read-only off-host** and against
the freshly rebuilt golden image (a rootkitted host cannot be trusted to report its own state). The full
M10 enumeration was re-run and came up empty.

## Recovery

Containment lifted in phases on 2026-12-16; WEB01 stable, no beacon to `203.0.113.66`. Recurrence
detections (see `09_artifact_iocs.csv`) were deployed and confirmed firing **before** restore.

## Still open at report time

- 14-day recurrence watch window (opened 2026-12-16).
- Fleet-wide check for other hosts running vulnerable ParcelTrack — **not yet done** (candidate
  remediation item).
