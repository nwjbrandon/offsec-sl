# Completed-hunt scenario pack — HUNT-2026-018

> SYNTHETIC. Everything here was generated for TH-200 Module 03. No real hosts,
> users, domains, IPs, or captures. Public IP/domain examples use the
> documentation ranges (`198.51.100.0/24`, `203.0.113.0/24`) reserved by RFC 5737.

You did not run this hunt — you are the analyst who inherited the raw work and
must now **write it up**. The queries have been run; the evidence is in
`telemetry/`. Your job (in `lab/README.md`) is to produce the report and the
coverage layer from that evidence.

## The intelligence tip you were working from

```
TLP:AMBER
CTI-2026-204  (2026-11-15)  Source: sector ISAC feed
Subject: Ransomware affiliate cluster "CRIMSON TARPON" targeting finance orgs

Summary: Affiliate establishes persistence with a scheduled task masquerading
as a browser/updater task. The task launches a signed Windows binary
(regsvr32) to load a remote scriptlet over HTTP/HTTPS, then beacons to C2 using
DNS lookups to a look-alike CDN domain before deploying ransomware 2-5 days
later. Observed look-alike domain pattern: *-msedge-update[.]* and similar.
Handling: TLP:AMBER — share within org/clients, need-to-know. Do not post
publicly or forward to the ISAC list.
```

## The environment

- **In scope:** finance workstation subnet `10.20.5.0/24` and file server
  `FIN-FS-01` (`10.20.5.10`), window **2026-11-11 to 2026-11-18**.
- **Out of scope:** server subnet `10.20.6.0/24`, user web-browsing content.
- Hosts that appear in the data:

| Host | IP | Notes |
|------|-----|------|
| FIN-WS-04 | 10.20.5.44 | Finance analyst workstation. Service acct `svc_backup` present. |
| FIN-WS-07 | 10.20.5.47 | Finance workstation. |
| FIN-WS-02 | 10.20.5.42 | Finance workstation. |
| FIN-FS-01 | 10.20.5.10 | Finance file server. |

## Telemetry you have (and its limits)

| Source | File | Coverage | Known gap |
|--------|------|----------|-----------|
| Sysmon (EID 1 process, 3 network, 10 process-access, 22 DNS) | `telemetry/sysmon.log` | Whole subnet, 90-day retention | — |
| Windows Security 4688 (process + command line) | `telemetry/win-security.log` | Enabled fleet-wide only **after 2026-11-10** | No command-line auditing on any host before 10 Nov |
| Zeek `dns.log` | `telemetry/zeek-dns.log` | Subnet egress, 30-day retention | — |

The `svc_backup` account's intended use (per IT): the nightly backup agent on
file servers. It has **no** documented reason to create scheduled tasks or run
on a workstation interactively.

Reference material you may use for ATT&CK mapping: `../content.md` and
<https://attack.mitre.org/>.
