# Answers: Enterprise Network Fundamentals

Course: SEC-100 (Cybersecurity Essentials) · Module 11 · Level 100

Worked solutions for every lab exercise, with the reasoning behind each answer. All of this references
`lab/network.md` (the "Meridian Freight Co." topology) and `lab/content.md`. The exact values here are
what `lab/check.py` grades; a full sheet scores `23/23`.

A copy-paste-able solved `answers.txt` is at the end of this file.

---

## Exercise 1 — Size the subnets

Pure CIDR math. The quickest route is Python's `ipaddress` module:

```console
$ python3 -c "import ipaddress as i; n=i.ip_network('172.16.50.0/24'); print(n.network_address)"
172.16.50.0
$ python3 -c "import ipaddress as i; n=i.ip_network('172.16.20.0/24'); print(n.broadcast_address)"
172.16.20.255
$ python3 -c "import ipaddress as i; print(i.ip_network('172.16.30.0/24').num_addresses - 2)"
254
$ python3 -c "import ipaddress as i; print(i.ip_network('198.51.100.0/29').num_addresses - 2)"
6
$ python3 -c "import ipaddress as i; print(i.ip_network('172.16.40.11/24', strict=False))"
172.16.40.0/24
```

| Key | Answer | Why |
|-----|--------|-----|
| `q1_net_vlan50` | `172.16.50.0` | first address of the `/24` is the network address |
| `q2_broadcast_dmz` | `172.16.20.255` | last address of the `/24` is the broadcast |
| `q3_usable_slash24` | `254` | 256 total − network − broadcast |
| `q4_usable_edge` | `6` | a `/29` is 8 addresses − network − broadcast |
| `q5_subnet_of_db02` | `172.16.40.0/24` | `172.16.40.11` falls inside the data-tier `/24` |

**Why it matters:** the `/29` edge block holds only 6 usable addresses — exactly enough for the ISP
handoff and a couple of public services, and a signal that this is a tiny public footprint. The `/24`s
hold 254 each, room for a tier of servers or a floor of workstations. Reading sizes tells you what a
subnet is *for*.

---

## Exercise 2 — Place each host in its zone

Match each host's IP (from the "Host inventory") to a subnet (from "Zones and subnets"):

| Host | IP | Falls inside | Zone key |
|------|----|--------------|----------|
| MX01 | 172.16.20.20 | 172.16.20.0/24 (DMZ) | `dmz` |
| DHCP01 | 172.16.30.15 | 172.16.30.0/24 (servers) | `server` |
| DB02 | 172.16.40.11 | 172.16.40.0/24 (data) | `data` |
| IDRAC01 | 172.16.99.20 | 172.16.99.0/24 (management) | `management` |
| VPN-USER | 172.16.60.x | 172.16.60.0/24 (VPN pool) | `vpn` |
| guest host | 192.168.70.x | 192.168.70.0/24 (guest) | `guest` |

```
z_mx01 = dmz
z_dhcp01 = server
z_db02 = data
z_idrac01 = management
z_vpn_user = vpn
z_guest = guest
```

**Reasoning:** in this design (as in most real ones) subnet = VLAN = zone, so the address alone settles
the trust level. A mail relay reachable from the internet belongs in the DMZ; a lights-out controller
(IDRAC) belongs on the locked-down management plane, never anywhere a user could reach it.

---

## Exercise 3 — Which flows should cross the boundary?

Apply the trust ordering and "default deny":

| Flow | Verdict | Reasoning |
|------|---------|-----------|
| Internet → WEB01:443 | `allow` | published north-south service; the web server is *meant* to be public (rule 1) |
| Internet → DB01:3306 | `deny` | the internet must never reach the data tier — databases are never internet-facing |
| Workstation → PROXY01:3128 | `allow` | users browse the web *through* the forward proxy (rule 4) |
| Workstation → DB01:3306 | `deny` | users never hit the database directly; only the app tier does |
| Guest → FILE01:445 | `deny` | guest Wi-Fi gets internet only, never internal resources |
| APP01 → DB01:3306 | `allow` | the application server legitimately owns the data tier (rule 8) |

```
f_internet_web443 = allow
f_internet_db3306 = deny
f_wks_proxy = allow
f_wks_db_direct = deny
f_guest_file = deny
f_app_db = allow
```

**The pattern:** data-tier access is the sharpest line. Only the specific application server that
*needs* the database may reach it; everyone else — users, guests, the internet — is denied. This is
least privilege applied to the network, and it is what keeps a compromised workstation from reading the
database directly.

**A worthwhile dead end:** you might argue "Workstation → DB01 should be allow, users need their data."
They do — but through the *application* (APP01:8080), which enforces authentication and logging, not by
speaking SQL straight to the database. Letting users reach 3306 directly is one of the most common and
most damaging segmentation mistakes.

---

## Exercise 4 — Find the segmentation weakness

Look at the host inventory. One line stands out:

```
WEB01   172.16.20.10 and 172.16.30.10   dmz (+ !)   Public web server / reverse proxy
```

WEB01 has **two** interfaces: `172.16.20.10` in the **DMZ** and `172.16.30.10` in the **internal
server tier**. It is **dual-homed** — it has a foot in two trust zones at once.

Now cross-check the firewall rules: there is **no** rule permitting `dmz → server`. In theory the DMZ
cannot reach the internal tier. But a dual-homed host does not need a firewall rule — its second NIC
puts it directly on the internal VLAN at layer 2, **bypassing FW01 entirely.** So if an attacker
compromises WEB01 from the internet (it is the one host the internet can reach, on 443), they are
instantly layer-2 adjacent to DC01, DC02, FILE01, and the rest of the server tier — the exact lateral
movement the zoning was meant to prevent.

```
weakness_host = WEB01
weakness_bypass_ip = 172.16.30.10
```

The offending address is `172.16.30.10` — the interface that lands WEB01 inside `172.16.30.0/24`. Its
DMZ address (`172.16.20.10`) is legitimate; the internal one is the problem.

**Why `check.py` accepts `web01` or `WEB01`:** the grader upper-cases host answers. The IP must be
exact.

**Dead ends worth knowing:** you might flag rule 9 (the VPN pool reaching three internal servers) as
too broad, or wish the two workstation VLANs were more separated. Those are reasonable design critiques,
but neither creates a *firewall-bypassing* path the way the dual-homed host does — that is the one that
lets an internet-facing compromise reach the crown-jewel tier with no rule in the way.

---

## Exercise 5 — See segmentation work

Bring the demo up and query the vault from both clients:

```console
$ docker compose up -d
[+] Running 5/5  ✔ Network ...internal  ✔ Network ...dmz  ✔ vault  ✔ trusted  ✔ dmzhost

$ docker compose exec trusted sh -c "wget -qO- http://vault:8080/flag"
FLAG{internal_segment_reachable}

$ docker compose exec dmzhost sh -c "wget -qO- http://vault:8080/flag"
wget: bad address 'vault:8080'
```

```
docker_flag = FLAG{internal_segment_reachable}
```

**What just happened:** `vault` and `trusted` share the `internal` network, so Docker's embedded DNS
resolves the name `vault` for `trusted` and a route exists — the flag comes back. `dmzhost` is only on
the `dmz` network, which shares nothing with `internal`; it cannot even resolve the name, let alone
route to it. That "bad address" error is segmentation doing its job: a host in one zone has no path to a
service in another. Swap this mental model onto the real topology and you see why putting WEB01 only in
the DMZ (Exercise 6) matters — and why the dual-homed NIC (Exercise 4) breaks it, because it is the
equivalent of attaching `dmzhost` to the `internal` network as well.

**If `trusted` fails too:** the vault takes a moment to start its HTTP server. Wait a few seconds, or
run `docker compose logs vault`. A stale earlier run can also interfere — `docker compose down` and
`up -d` again.

---

## Exercise 6 — Capstone: design the fix

**The remediation, in words:**

1. **Remove WEB01's internal interface** (`172.16.30.10`). WEB01 must live only in the DMZ
   (`172.16.20.10`). No internet-facing host should bridge into the internal tier.
2. WEB01 is a **reverse proxy**, so it does need to forward requests to the internal application it
   fronts. That application is **APP01** (the "internal application server", `172.16.30.30`, listening
   on **8080**).
3. Replace the dual-homing with **one tightly-scoped firewall rule**, enforced by FW01 (or the L3
   switch), not by a second NIC:

   ```
   ALLOW  src WEB01 (172.16.20.10)  ->  dst APP01 (172.16.30.30)  port 8080
   ```

   Nothing else: not WEB01 → the whole server VLAN, not WEB01 → the DCs, not WEB01 → the data tier.

```
capstone_allowed_src = WEB01
capstone_allowed_dst = APP01
capstone_allowed_port = 8080
```

**The write-up a real report would add:**

- *Why dual-homing is dangerous:* it silently defeats the firewall between two zones. All the careful
  north-south rules are irrelevant if a single compromised host provides a layer-2 bridge around them.
  An internet-facing server is the most likely host to be compromised, which makes this the
  worst-possible place to put such a bridge.
- *How to monitor the new flow:* log the single WEB01 → APP01:8080 rule at the firewall, and feed
  internal NetFlow into the SIEM so that any *other* traffic from WEB01 toward the server tier (to a DC,
  to FILE01, to the data tier) raises an immediate alert — because after this fix, there should be
  none. That turns the old silent bypass into a loud, detectable anomaly.
- *Defence in depth:* even with the NIC removed, apply host-based firewalling on APP01 to accept 8080
  only from WEB01, and keep the data tier reachable only from APP01. Segmentation layered at the
  network *and* the host is what actually limits lateral movement.

---

## Full solved answer sheet

```
q1_net_vlan50 = 172.16.50.0
q2_broadcast_dmz = 172.16.20.255
q3_usable_slash24 = 254
q4_usable_edge = 6
q5_subnet_of_db02 = 172.16.40.0/24
z_mx01 = dmz
z_dhcp01 = server
z_db02 = data
z_idrac01 = management
z_vpn_user = vpn
z_guest = guest
f_internet_web443 = allow
f_internet_db3306 = deny
f_wks_proxy = allow
f_wks_db_direct = deny
f_guest_file = deny
f_app_db = allow
weakness_host = WEB01
weakness_bypass_ip = 172.16.30.10
docker_flag = FLAG{internal_segment_reachable}
capstone_allowed_src = WEB01
capstone_allowed_dst = APP01
capstone_allowed_port = 8080
```

---

## Self-check quiz

Test yourself; answers follow.

1. What is the difference between **north-south** and **east-west** traffic, and why do defenders care
   so much about east-west?
2. A host sits in a subnet labelled "data tier". A workstation is trying to connect to it on port 3306.
   Should the firewall allow it? Why or why not?
3. What does a **VLAN** give you that a single flat LAN does not, and what still has to be configured to
   make it a *security* boundary?
4. Why is a **dual-homed** host in a DMZ considered a serious segmentation weakness?
5. In Active Directory, what is a **domain controller**, and why is compromising one so damaging?
6. Name two core enterprise services that live in the DMZ and two that must stay in the internal tier.
7. What is the core idea of **zero trust**, and how does it relate to the traditional perimeter?
8. You deploy a single network tap on the internet uplink and feed it to your SIEM. What class of
   attacker activity will this tap *not* see?
9. How many usable host addresses are in a `/29`, and why not 8?
10. What is the purpose of a **jump host** (bastion) in front of the management zone?

### Quiz answers

1. **North-south** crosses the perimeter (internet ↔ inside); **east-west** moves laterally between
   internal hosts. Defenders care about east-west because that is where an attacker does the real work
   after the initial foothold — credential theft, reaching databases, finding the DC — and it is
   historically the least-monitored, least-filtered traffic.
2. **Deny.** Workstations (users) should never reach the data tier directly; only the specific
   application server that needs the database may. Direct user-to-database access is a classic
   over-broad rule that lets a compromised workstation read the database outright.
3. A VLAN gives you a separate broadcast domain (and usually a separate subnet) on shared physical
   switches, so devices in different VLANs cannot talk at layer 2. It becomes a *security* boundary only
   when the routing/firewall policy between the VLANs enforces least privilege — a VLAN with "permit
   any" to everything else is not meaningfully segmented.
4. A dual-homed host has interfaces in two trust zones at once, so it bridges them at layer 2 and
   **bypasses the firewall** between them. If that host is internet-facing (as in a DMZ), compromising
   it hands the attacker direct access to the other zone with no rule permitting it.
5. A domain controller holds the AD database and answers authentication requests — it decides who
   everyone *is*. Compromising a DC (or a sufficiently privileged domain account) typically means the
   attacker can authenticate as anyone, anywhere: effectively total control of the environment.
6. DMZ: the public web server, the inbound mail relay, and the external authoritative DNS (any two).
   Internal: Active Directory/domain controllers, internal DNS, DHCP, file server, internal app server,
   forward proxy, databases (any two — databases belong specifically in the data tier).
7. Zero trust replaces "trust by network location" with "never trust, always verify": every request is
   authenticated, authorised, and encrypted based on identity and device posture, regardless of where it
   originates. It is a response to the dissolving perimeter (cloud, remote work, mobile) — identity, not
   the network edge, becomes the trust boundary. It complements segmentation rather than replacing it.
8. It will not see **east-west / lateral** traffic that stays inside the network and never crosses the
   internet uplink — e.g. a workstation attacking a file server, or a popped DMZ host reaching a DC.
   Internal flow collection (NetFlow) and internal taps are needed for that.
9. **6.** A `/29` is 2³ = 8 addresses, but the first (network address) and last (broadcast address) are
   reserved and cannot be assigned to hosts, leaving 6 usable.
10. A jump host is the single hardened, heavily monitored entry point into the management zone.
    Administrators connect to it first and only from it reach switch/firewall/hypervisor admin
    interfaces, so the most sensitive plane is never directly reachable from the user VLAN or the
    internet, and all administrative access funnels through one auditable choke point.
