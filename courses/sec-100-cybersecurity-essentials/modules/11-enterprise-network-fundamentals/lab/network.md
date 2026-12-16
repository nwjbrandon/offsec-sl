# Reference topology — Meridian Freight Co.

This is the fictional enterprise network you will analyse in the lab. It is **made up** for teaching;
the public IP block uses the `198.51.100.0/24` documentation range (RFC 5737) and all internal
addresses are RFC 1918. Nothing here is a real company or a real system.

Read this file alongside `README.md`. The exercises refer to these tables by name.

---

## Zones and subnets

| Zone key   | Zone / purpose                    | VLAN   | Subnet            | Gateway        |
|------------|-----------------------------------|--------|-------------------|----------------|
| `edge`     | Internet edge (public)            | —      | 198.51.100.0/29   | 198.51.100.1   |
| `dmz`      | DMZ (internet-facing services)    | VLAN20 | 172.16.20.0/24    | 172.16.20.1    |
| `server`   | Internal server tier              | VLAN30 | 172.16.30.0/24    | 172.16.30.1    |
| `data`     | Data tier (databases, secrets)    | VLAN40 | 172.16.40.0/24    | 172.16.40.1    |
| `workstation` | User workstations — building A | VLAN50 | 172.16.50.0/24    | 172.16.50.1    |
| `workstation` | User workstations — building B | VLAN51 | 172.16.51.0/24    | 172.16.51.1    |
| `vpn`      | Remote-access VPN client pool     | —      | 172.16.60.0/24    | 172.16.60.1    |
| `management` | Infrastructure management plane | VLAN99 | 172.16.99.0/24    | 172.16.99.1    |
| `guest`    | Guest Wi-Fi (internet-only)       | VLAN70 | 192.168.70.0/24   | 192.168.70.1   |

Trust order, least to most trusted: `guest` ≈ `edge` (untrusted) → `dmz` (semi-trusted) →
`workstation` / `vpn` → `server` → `data`. The `management` zone is handled separately and is the most
sensitive of all.

---

## Host inventory

| Host      | IP address(es)                         | Zone        | Role / services                                   |
|-----------|----------------------------------------|-------------|---------------------------------------------------|
| FW01      | 198.51.100.2 (out) / zone gateways (in)| edge        | Perimeter firewall / router                       |
| WEB01     | 172.16.20.10 **and** 172.16.30.10      | dmz (+ !)   | Public web server / reverse proxy (80, 443)       |
| MX01      | 172.16.20.20                           | dmz         | Inbound mail relay (SMTP 25)                      |
| EXTDNS01  | 172.16.20.30                           | dmz         | External authoritative DNS (53)                   |
| DC01      | 172.16.30.5                            | server      | Active Directory DC, internal DNS, LDAP, Kerberos |
| DC02      | 172.16.30.6                            | server      | Second Active Directory domain controller         |
| DHCP01    | 172.16.30.15                           | server      | DHCP server (67/68)                               |
| FILE01    | 172.16.30.20                           | server      | File server (SMB 445)                             |
| APP01     | 172.16.30.30                           | server      | Internal application server (8080)                |
| PROXY01   | 172.16.30.40                           | server      | Outbound forward web proxy (3128)                 |
| DB01      | 172.16.40.10                           | data        | Primary database (MySQL 3306)                     |
| DB02      | 172.16.40.11                           | data        | Database replica                                  |
| WKS-A-101 | 172.16.50.101 (DHCP)                   | workstation | Employee workstation (building A)                 |
| WKS-B-050 | 172.16.51.50 (DHCP)                    | workstation | Employee workstation (building B)                 |
| VPN-USER  | 172.16.60.x (DHCP pool)                | vpn         | Remote employee laptop over client VPN            |
| SWCORE01  | 172.16.99.2                            | management  | Core layer-3 switch admin interface               |
| HV01-MGMT | 172.16.99.10                           | management  | Hypervisor management interface                   |
| IDRAC01   | 172.16.99.20                           | management  | Server lights-out controller (IPMI/iDRAC)         |
| JUMP01    | 172.16.99.5 / 172.16.50.9              | management  | Hardened jump host / bastion into management      |

> **Note the `!` next to WEB01.** It is listed with **two** IP addresses in **two** different zones.
> That is not a typo in the lab — it is there on purpose for Exercise 4.

---

## Current firewall / inter-zone rules (as deployed)

Rules are evaluated top to bottom; the last rule is an implicit **default deny**. "Any" means any host
in that zone.

| # | Source zone  | Destination        | Port(s)      | Action |
|---|--------------|--------------------|--------------|--------|
| 1 | edge (internet) | WEB01 (DMZ)     | 80, 443      | ALLOW  |
| 2 | edge (internet) | MX01 (DMZ)      | 25           | ALLOW  |
| 3 | edge (internet) | EXTDNS01 (DMZ)  | 53           | ALLOW  |
| 4 | workstation  | PROXY01 (server)   | 3128         | ALLOW  |
| 5 | workstation  | FILE01 (server)    | 445          | ALLOW  |
| 6 | workstation  | APP01 (server)     | 8080         | ALLOW  |
| 7 | workstation  | DC01, DC02 (server)| 53, 88, 389  | ALLOW  |
| 8 | APP01 (server) | DB01, DB02 (data)| 3306         | ALLOW  |
| 9 | vpn          | PROXY01, FILE01, APP01 (server) | 3128,445,8080 | ALLOW |
| 10| guest        | edge (internet)    | 80, 443      | ALLOW  |
| 11| management (JUMP01 only) | SWCORE01, HV01-MGMT, IDRAC01 | 22,443 | ALLOW |
| * | any          | any                | any          | DENY (default) |

Observations you may need:

- The internet can reach **only** the three DMZ hosts, on their published ports (rules 1–3).
- Workstations reach internal **services**, never the data tier directly (rules 4–7). The data tier is
  reachable only from APP01 (rule 8).
- Guest Wi-Fi gets the internet and nothing internal (rule 10).
- The management plane is reachable only from JUMP01 (rule 11).
- There is **no firewall rule** permitting the DMZ to reach the internal server tier — which raises the
  question of how WEB01 could ever reach an internal host. (Exercise 4.)
