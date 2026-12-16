# Introduction to Network Firewalls

Course: SEC-100 (Cybersecurity Essentials) · Module 12 · Level 100 (OSCC-SEC)
Previous: Enterprise Network Fundamentals · Next: Cloud Computing Fundamentals

A firewall is the single most recognisable piece of network defence. Almost every network on the
internet has one, from the plastic box your home router hides inside to the clustered appliances
guarding a bank. A firewall's job is simple to state and surprisingly deep in practice: decide which
packets are allowed to pass and which are not. This module explains what a firewall does, the
different kinds you will meet, how their rules are written and ordered, and the limits of what a
firewall can protect. Everything is tied to things you can run yourself, with a simulator that lets
you reason about real rule syntax without needing root.

> Scope note: Module 10 covered how packets, ports, IP addresses and TCP/UDP work, and Module 11
> covered how those pieces are assembled into an enterprise network (subnets, DMZs, VLANs, routers
> and switches). This module assumes that vocabulary and focuses only on the device that filters the
> traffic. Cloud networking and identity are developed further in Module 13; we touch cloud security
> groups here only to compare the model.

## Learning objectives

By the end of this module you should be able to:

1. Explain what a firewall does, where it sits in a network, and the difference between a host-based
   and a network firewall.
2. Distinguish the main firewall types and generations — packet-filtering (stateless), stateful
   inspection, application-layer/proxy, next-generation (NGFW), and the web application firewall
   (WAF) — and say what each can and cannot see.
3. Read and write firewall rules: match on the 5-tuple, apply allow/deny actions, understand rule
   ordering, implicit deny, and why a default-deny posture matters.
4. Explain ingress vs egress filtering and justify why egress filtering is central to stopping data
   exfiltration and command-and-control (C2) traffic.
5. Describe how NAT and port forwarding interact with firewall policy.
6. Identify common firewall limitations and misconfigurations, and state the best-practice controls
   (default-deny, least privilege, egress filtering, logging, change control) that address them.

## Background

### What a firewall is and where it sits

A firewall is a policy enforcement point for network traffic. It inspects packets or connections
against a set of rules and takes an action — usually **allow** (let it through), **deny/drop**
(silently discard), or **reject** (discard and tell the sender). It is placed at a boundary, so that
all traffic crossing that boundary has to pass through it. If traffic can go around the firewall, the
firewall is not protecting that path.

The classic placement is at the perimeter, between an untrusted network (the internet) and a trusted
one (the corporate LAN), often with a DMZ for public-facing servers:

```
                            ┌───────────────┐
      Internet  ───────────►│    FIREWALL   │
    (untrusted)             └──────┬────────┘
                                   │
                 ┌─────────────────┼───────────────────┐
                 │                 │                    │
            ┌────▼────┐      ┌─────▼──────┐       ┌──────▼──────┐
            │   DMZ   │      │  Internal  │       │  Management  │
            │ web/mail│      │   LAN      │       │   network    │
            └─────────┘      └────────────┘       └─────────────┘
```

Modern networks have firewalls at many boundaries, not just the perimeter: between internal segments
(to slow an attacker moving sideways), on each server and laptop (host-based firewalls), and at the
edge of every cloud subnet (security groups). The principle is identical everywhere — a chokepoint
that enforces a policy.

A firewall is a *filter*, not a *gate with a guard who knows everyone*. It decides based on the
properties of the traffic (addresses, ports, protocol, connection state, sometimes application
content), not on who you are as a person. That distinction explains most of its limitations later.

### The 5-tuple: what a rule matches on

Most firewall decisions start from five fields that together identify a network conversation — the
**5-tuple**:

| Field | Example | From the module-10 vocabulary |
|-------|---------|-------------------------------|
| Protocol | TCP, UDP, ICMP | the transport protocol |
| Source IP | 203.0.113.7 | who sent it |
| Source port | 51515 | the sender's port (usually random/high) |
| Destination IP | 10.0.0.1 | who it is going to |
| Destination port | 443 | the service being reached (443 = HTTPS) |

A rule says, in effect, "for packets matching *these* fields, do *this*". For example: "TCP to any
address, destination port 443 → allow" opens HTTPS to the world. The more fields you pin down, the
tighter the rule.

### Firewall types and generations

Firewalls evolved as attackers and applications did. The generations are cumulative — a modern
appliance does all of the earlier jobs and adds new ones.

**1. Packet-filtering (stateless).** The oldest type. It looks at each packet in isolation and
matches the 5-tuple (plus TCP flags). It has no memory: it does not know whether a packet is part of
a connection the inside started or an unsolicited probe from outside. To allow a reply you must write
an explicit rule for the return traffic, which forces you to open wide port ranges and is easy to get
wrong. Cheap and fast, but blunt.

**2. Stateful inspection.** The workhorse of the last three decades. It keeps a **connection (state)
table** of active conversations. When an inside host opens a connection out, the firewall records it;
the matching replies are allowed automatically because they belong to a known connection, while
unsolicited inbound packets are dropped. This is why you can browse the web without poking a return
hole for every site. In rule terms you match on connection state — `NEW`, `ESTABLISHED`, `RELATED` —
as well as the 5-tuple.

**3. Application-layer firewall / proxy.** Operates higher up the stack (OSI layer 7). Instead of
just forwarding packets, a proxy terminates the connection, understands the application protocol
(HTTP, FTP, DNS), and can enforce rules on its *content* — block a specific URL, strip a dangerous
HTTP method, or allow only well-formed requests. It sees more but costs more performance, and it must
understand each protocol it proxies.

**4. Next-generation firewall (NGFW).** A stateful firewall that also does deep packet inspection and
layers on **application awareness** (recognising that traffic on port 443 is really Dropbox, not just
"HTTPS"), an integrated **intrusion prevention system (IPS)** that matches traffic against attack
signatures, user-identity integration, and often TLS inspection. NGFWs make policy in terms of apps
and users ("Sales may use Salesforce; nobody may use BitTorrent") rather than only ports.

**5. Web application firewall (WAF) — a distinct thing.** A WAF is *not* a general network firewall;
it is a specialised layer-7 filter that sits in front of web applications and inspects HTTP(S)
requests for application attacks — SQL injection, cross-site scripting, path traversal. A network
firewall asks "should this packet reach port 443?"; a WAF asks "is this *HTTP request* to the app
malicious?". They solve different problems and are usually deployed together. (You will meet the web
attacks a WAF defends against in Module 19.)

```
 Stateless  ──►  Stateful  ──►  Application/Proxy  ──►  NGFW (IPS + app-aware)
   L3/L4          L3/L4            L7, per-protocol        L3-L7 + signatures

 WAF: a separate L7 filter dedicated to HTTP, in front of web apps.
```

### Host-based vs network firewalls

- A **network firewall** protects a whole segment at a boundary; everything behind it benefits, but
  it sees nothing of traffic that never crosses it (for example, two laptops talking on the same
  LAN).
- A **host-based firewall** runs on an individual machine — Windows Defender Firewall, Linux
  `iptables`/`nftables`, macOS `pf`. It protects just that host, including against threats already
  inside the network, and it knows which local process owns a connection.

They are complementary, and using both is an example of **defence in depth**: the network firewall
handles the perimeter, the host firewall catches what gets past it or originates inside.

### Rules, policies, ordering and default-deny

A firewall **policy** is an ordered list of rules. Two ideas govern how it behaves:

- **First-match-wins (rule order matters).** The firewall tests a packet against the rules top to
  bottom and acts on the *first* rule that matches; later rules are never consulted for that packet.
  A broad `allow` placed above a specific `deny` makes the deny dead — the single most common
  firewall mistake. (You will fix exactly this bug in the lab.)
- **Default-deny and implicit deny.** A secure policy ends with "deny everything not explicitly
  allowed." Many firewalls apply this **implicit deny** automatically as the default policy of a
  chain, so if no rule matches, the packet is dropped. The opposite — default-allow with a list of
  things to block — is a losing game: you can never enumerate everything bad. **Default-deny plus a
  short list of explicit allows** is the posture to aim for, and it is the meaning of the lab's
  marker, `SEC100-FW-DEFAULT-DENY-WINS`.

A good rule follows **least privilege**: allow the *specific* source to the *specific* service on the
*specific* port, and nothing more. "Allow SSH from the admin workstation `192.0.2.10` to port 22" is
least privilege; "allow port 22 from anywhere" is not.

### Ingress vs egress filtering

- **Ingress filtering** controls traffic coming *in* to a network or host. This is what people
  picture: stop the internet from reaching things it shouldn't.
- **Egress filtering** controls traffic going *out*. It is routinely neglected because "our users
  need the internet," so many networks allow all outbound traffic.

Egress filtering matters enormously for security. Almost every serious intrusion eventually needs to
send traffic *out*: malware beacons to a **command-and-control (C2)** server for instructions, and an
attacker **exfiltrates** stolen data over the same channel. If outbound traffic is unrestricted, that
traffic blends in. If egress is default-deny with only approved destinations and protocols allowed,
the malware's call home is blocked or at least forced onto a monitored path, and the firewall log
becomes an alarm. A classic pattern: allow outbound DNS and HTTPS only to approved resolvers/proxies,
and deny the rest — so a beacon to an arbitrary IP on port 443 simply fails. You will add exactly
such a rule in the lab to cut off a simulated C2 destination.

### NAT and port forwarding

**Network Address Translation (NAT)** lets many hosts on a private network (using RFC 1918 addresses
like `10.0.0.0/24`) share one or a few public IP addresses. The NAT device rewrites the source
address (and port) of outbound packets to its own public address and remembers the mapping so it can
rewrite the replies back. NAT is not a security control by design — it is an address-conservation
trick — but it has a useful side effect: because inbound connections have no existing mapping, hosts
behind NAT are not directly reachable from the internet unless you create one. People often conflate
this with a firewall; it is not one, but it overlaps with stateful filtering.

**Port forwarding (destination NAT / DNAT)** is how you deliberately expose an internal service:
"connections to my public IP on port 443 → forward to `10.0.0.10:443`." You open a specific hole in
the NAT/firewall for one service. Each port forward is an attack-surface decision and should be
paired with a matching, least-privilege firewall rule. On Linux both live in the same tool: filtering
in the `filter` table, NAT and forwarding in the `nat` table.

### Linux firewalls: iptables and nftables

Linux enforces firewall policy in the kernel's **netfilter** framework. You configure it with:

- **iptables** — the long-standing tool. Rules live in **tables** (`filter`, `nat`, `mangle`) and
  **chains**. In the `filter` table the built-in chains are `INPUT` (packets to this host), `OUTPUT`
  (packets from this host) and `FORWARD` (packets routed *through* this host — the network-firewall
  case). Each chain has a **default policy** (its implicit action when no rule matches). The saved
  format, `iptables-save`, is what the lab simulator reads.
- **nftables** — the modern replacement, one tool (`nft`) with a cleaner syntax, gradually superseding
  iptables. The concepts are identical; only the spelling differs.

A host often has a friendlier front-end on top — `ufw` on Ubuntu, `firewalld` on RHEL/Fedora,
Windows Defender Firewall on Windows — but all of them ultimately program the same kernel engine (or
the Windows Filtering Platform on Windows).

### Cloud security groups (conceptual)

In the cloud there is usually no appliance you log into; filtering is a property of the virtual
network. A **security group** is a stateful, instance-level firewall attached to a VM or service.
Compared with iptables it has three notable traits for a beginner to remember:

1. It is **stateful** and typically has an **implicit deny**: you write only `allow` rules; anything
   not allowed is denied, and return traffic is automatic.
2. Rules can reference **other security groups or tags**, not just IP ranges — "allow the web tier to
   reach the database tier," expressed by identity rather than address.
3. Many clouds also offer a stateless, subnet-level filter (AWS *network ACLs*, Azure *NSG* rules)
   layered with the security group — again, defence in depth.

Azure calls its construct a Network Security Group (NSG); GCP calls them VPC firewall rules. The model
is the same: default-deny, least-privilege allow rules, attached close to the workload. Cloud
networking is developed further in Module 13.

## Technique walkthroughs

All commands below use the lab's offline simulator, `fwsim.py`, which reads real `iptables-save`
syntax so the skills transfer. Run Python in isolated mode (`-I`) so nothing is imported from the
working directory.

### 1. Reading a ruleset and the 5-tuple

A line in `iptables-save` format reads left to right as a set of match conditions ending in a target:

```
-A INPUT -p tcp -s 192.0.2.10/32 --dport 22 -j ACCEPT
   │       │     │                │          └─ target/action: ACCEPT
   │       │     │                └─ destination port 22 (SSH)
   │       │     └─ source address (/32 = exactly one host)
   │       └─ protocol TCP
   └─ append to the INPUT chain (traffic arriving at this host)
```

Read it as: "TCP from host `192.0.2.10` to port 22 → allow." Anything not matching this (and no other
rule) falls through to the chain's default policy.

### 2. Predicting a verdict, then verifying

Given a packet, walk the chain top to bottom and stop at the first match. Describe the packet to the
simulator as `key=value` tokens and let it confirm your reasoning:

```
$ python3 -I fwsim.py --rules rules.v4 \
      --packet "chain=INPUT proto=tcp src=203.0.113.7 dst=10.0.0.1 dport=80 state=NEW"
id=?   ACCEPT  -A INPUT -p tcp --dport 80 -j ACCEPT
```

The output names the exact rule that decided the verdict — invaluable for spotting *why* something
was allowed when you expected a block.

### 3. Fixing an ordering bug (first-match-wins)

Suppose you meant to block a scanner network but the policy still lets it in:

```
-A INPUT -p tcp --dport 80 -j ACCEPT        # allows ALL web traffic...
-A INPUT -s 203.0.113.0/24 -j DROP          # ...so this DROP is never reached
```

The fix is not to add a rule but to **move the specific `DROP` above the broad `ACCEPT`** so it
matches first:

```
-A INPUT -s 203.0.113.0/24 -j DROP          # evaluated first → scanner blocked
-A INPUT -p tcp --dport 80 -j ACCEPT        # everyone else still gets web
```

Re-run the simulator and confirm the scanner packet now shows `DROP` while a normal client still
shows `ACCEPT`. Order, not rule count, fixed it.

### 4. Adding an egress rule to cut off C2

With a permissive `OUTPUT` policy, a beacon to a C2 server leaves freely. Two ways to stop it:

```
# Targeted (quick, brittle): deny the known bad destination.
-A OUTPUT -d 198.51.100.66/32 -j DROP

# Structural (best practice): default-deny egress, allow only approved destinations.
:OUTPUT DROP [0:0]
-A OUTPUT -p tcp -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A OUTPUT -p udp --dport 53 -j ACCEPT                    # DNS
-A OUTPUT -d 192.0.2.200/32 -p tcp --dport 443 -j ACCEPT # approved mirror
```

Under the structural version the C2 host is blocked without naming it, because it is simply not on
the allow-list — the point of default-deny.

### 5. Spotting an overly-permissive rule

Scan every `ACCEPT` and ask: *what is the smallest set of traffic this must allow, and does the rule
allow more?* Red flags:

- a service rule with **no source restriction** (`--dport 22 -j ACCEPT` opens SSH to the entire
  internet);
- an administrative or database port reachable from outside its intended zone (`--dport 3306` to the
  world);
- a default **`ACCEPT`** policy on a chain (especially `OUTPUT`), which is default-allow in disguise;
- `0.0.0.0/0` sources on anything that is not a genuinely public service.

Tighten by adding the narrowest `-s` source and the specific port the service actually needs.

## Tools reference

| Tool | What it is | Key flags / example |
|------|------------|---------------------|
| `fwsim.py` (this lab) | Offline simulator reading an `iptables-save` subset | `python3 -I fwsim.py --rules rules.v4 --packets packets.txt` |
| `check.py` (this lab) | Grades a hardened ruleset, reveals the marker | `python3 -I check.py rules.v4` |
| `iptables` | Classic Linux netfilter CLI | `iptables -L -n -v` (list); `iptables -A INPUT -p tcp --dport 22 -s 192.0.2.10 -j ACCEPT` |
| `iptables-save` / `-restore` | Dump / load the ruleset in text form | `iptables-save > rules.v4`; `iptables-restore < rules.v4` |
| `nft` (nftables) | Modern netfilter CLI | `nft list ruleset`; `nft add rule inet filter input tcp dport 22 accept` |
| `ufw` | Ubuntu front-end over iptables | `ufw default deny incoming`; `ufw allow 443/tcp` |
| `firewalld` | RHEL/Fedora front-end (zones) | `firewall-cmd --add-service=https --permanent` |
| Windows Defender Firewall | Host firewall on Windows | `netsh advfirewall` / `New-NetFirewallRule` (PowerShell, Module 09) |

One-line iptables mental model: `-A <CHAIN>` append a rule; match with `-p`/`-s`/`-d`/`--sport`/
`--dport`/`-m conntrack --ctstate`; act with `-j ACCEPT|DROP|REJECT`; set the fallback with the chain
policy (`-P INPUT DROP`).

## Common pitfalls

- **Rule order ignored.** Putting a broad allow above a specific deny silently disables the deny.
  Always read a chain top-to-bottom as the firewall does.
- **Forgetting the default policy.** A chain whose policy is `ACCEPT` is default-allow; your careful
  rules only *add* exceptions to "everything is permitted." Set policies to `DROP` and allow
  explicitly.
- **DROP vs REJECT confusion.** `DROP` discards silently (the sender waits and times out — good for
  hiding from scanners); `REJECT` sends an error back (faster failures, but confirms the host exists).
  Choose deliberately.
- **Locking yourself out.** Applying a default-deny `INPUT` policy on a *remote* machine before
  adding the SSH allow rule cuts your own session. Add the management-access rule first; keep console
  access.
- **No egress filtering.** Allowing all outbound traffic is the default almost everywhere and the gap
  attackers rely on for C2 and exfiltration.
- **Confusing NAT with a firewall.** Being behind NAT is not a security policy; it just happens to
  hide inbound reachability. Write real rules.
- **Treating a WAF as a network firewall (or vice versa).** They inspect different layers; you need
  both for a web app.
- **Over-trusting the firewall.** It cannot see inside encrypted traffic it does not terminate, and
  it does nothing about threats that never cross it (insider, lateral movement on the same segment).

## Detection and mitigation

A firewall is both a control and a sensor. Beyond writing good rules, treat it as a defensive data
source and operate it with discipline.

- **Default-deny everywhere.** Inbound *and* outbound. Start from "deny all," add the minimum.
- **Least privilege per rule.** Pin source, destination and port as narrowly as the service allows.
  Segment internal networks so a compromise of one zone cannot freely reach another (limits lateral
  movement).
- **Egress filtering.** Allow outbound only to approved destinations/protocols; this is your main
  structural defence against C2 and data exfiltration, and a dropped-egress log line is an alert.
- **Logging and monitoring.** Log denied traffic (and sampled allowed traffic). Feed firewall logs to
  the SOC (Module 24): bursts of denies, new outbound destinations, and traffic to odd ports are
  investigable signals.
- **Change control.** Firewall rules drift. Review them on a schedule, remove stale `allow` rules and
  temporary "just for testing" holes, document why each rule exists, and require review before
  changes. Most breaches that "got past the firewall" got past a misconfigured or forgotten rule.
- **Defence in depth.** Combine network firewalls, host firewalls, a WAF for web apps, and an
  IPS/NGFW. No single device is sufficient; encrypted traffic, insiders and application-layer attacks
  each slip past some of them.
- **Know the limits.** A firewall cannot inspect what it cannot decrypt, cannot stop an authorised
  user misusing an allowed channel, and cannot protect a path that bypasses it. Pair it with
  endpoint, identity and monitoring controls.

## Key takeaways

- A firewall is a **policy enforcement point** at a boundary that allows or denies traffic; it must
  sit where all the traffic it protects actually passes.
- Rules match on the **5-tuple** (protocol, source IP/port, destination IP/port), sometimes plus
  connection **state** and, in higher-layer firewalls, application content.
- Generations build up: **stateless** → **stateful** → **application/proxy** → **NGFW** (IPS +
  app-aware). A **WAF** is a separate HTTP-focused filter for web apps, not a general network firewall.
- **Order matters (first-match-wins)** and the secure posture is **default-deny + least-privilege
  allows**, with an **implicit deny** at the end.
- **Egress filtering** is as important as ingress: it is how you stop malware C2 and data
  exfiltration.
- **NAT** hides inbound reachability as a side effect but is not a firewall; **port forwarding** is a
  deliberate, least-privilege hole you must pair with a rule.
- Use **host-based and network firewalls together**, log denies, review rules, and remember what a
  firewall *cannot* see: encrypted content, insiders, and traffic that never crosses it.

## Further reading

- NIST SP 800-41 Rev. 1 — *Guidelines on Firewalls and Firewall Policy*:
  https://csrc.nist.gov/pubs/sp/800/41/r1/final
- netfilter/iptables project documentation: https://www.netfilter.org/documentation/
- nftables wiki (quick reference and migration from iptables):
  https://wiki.nftables.org/wiki-nftables/index.php/Main_Page
- Arch Linux Wiki — *iptables* and *nftables* (clear, example-driven):
  https://wiki.archlinux.org/title/Iptables and https://wiki.archlinux.org/title/Nftables
- Ubuntu `ufw` guide: https://help.ubuntu.com/community/UFW
- Microsoft Learn — *Windows Defender Firewall with Advanced Security*:
  https://learn.microsoft.com/windows/security/operating-system-security/network-security/windows-firewall/
- AWS — *Security groups* and *Network ACLs*:
  https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html
- RFC 1918 — *Address Allocation for Private Internets* (the NAT ranges):
  https://www.rfc-editor.org/rfc/rfc1918
- OWASP — *Web Application Firewall* overview: https://owasp.org/www-community/Web_Application_Firewall
- MITRE ATT&CK — techniques a firewall policy helps limit: T1071 (Application Layer Protocol / C2),
  T1041 (Exfiltration Over C2 Channel), T1021 (Remote Services / lateral movement), T1190 (Exploit
  Public-Facing Application): https://attack.mitre.org/
