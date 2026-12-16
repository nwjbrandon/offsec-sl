# Answers: Introduction to Network Firewalls

Course: SEC-100 (Cybersecurity Essentials) · Module 12
Worked solutions for `../lab/README.md`. Try every exercise before reading this.

A complete, correct ruleset is provided as [`rules.v4.solution`](rules.v4.solution). It is *one*
valid answer — any ruleset that makes `check.py` print all-pass is acceptable. You can confirm it:

```
cd ../lab
python3 -I check.py ../answers/rules.v4.solution
```

## Exercise 1 — Predict the verdicts

Running `python3 -I fwsim.py --rules rules.v4 --packets packets.txt` on the **starting** ruleset
gives:

| id | packet | verdict | decided by |
|----|--------|---------|-----------|
| 1 | internet client → 443 | ACCEPT | `--dport 443 ACCEPT` (public web — correct) |
| 2 | **scanner 203.0.113.7 → 80** | **ACCEPT** | `--dport 80 ACCEPT` — should have been dropped! |
| 3 | **random internet → 22** | **ACCEPT** | `--dport 22 ACCEPT` — SSH open to the world! |
| 4 | admin 192.0.2.10 → 22 | ACCEPT | `--dport 22 ACCEPT` (intended, but only by luck) |
| 5 | **internet → 3306** | **ACCEPT** | `--dport 3306 ACCEPT` — MySQL open to the world! |
| 6 | internet → 8080 | DROP | default policy `DROP` (no rule matches — correct) |
| 7 | established return | ACCEPT | `conntrack ESTABLISHED,RELATED ACCEPT` (correct) |
| 8 | **host → C2 198.51.100.66:443** | **ACCEPT** | default policy `ACCEPT` on OUTPUT — beacon leaves freely! |
| 9 | host → update mirror:443 | ACCEPT | default policy `ACCEPT` on OUTPUT |
| 10 | internal 10.0.0.25 → 3306 | ACCEPT | `--dport 3306 ACCEPT` (intended) |

The four bold rows are the planted problems: the scanner is not actually blocked (id 2), SSH and
MySQL are exposed to the internet (ids 3, 5), and all egress is permitted so a C2 beacon succeeds
(id 8). Reasoning point: packets 4 and 10 are *allowed for the wrong reason* — the rules are too
broad, and the legitimate traffic just happens to fall inside them.

## Exercise 2 — Fix the ordering bug

Why the DROP never fired: iptables is **first-match-wins**. In the starting file the broad web
accepts come before the scanner deny:

```
-A INPUT -p tcp --dport 80 -j ACCEPT        # scanner's port-80 packet matches HERE and stops
-A INPUT -p tcp --dport 443 -j ACCEPT
-A INPUT -s 203.0.113.0/24 -j DROP          # never reached for port 80/443 traffic
```

Fix: move the scanner `DROP` **above** any rule that could accept its traffic. Put it right after the
loopback rule so it is evaluated first:

```
-A INPUT -i lo -j ACCEPT
-A INPUT -s 203.0.113.0/24 -j DROP          # now evaluated before the accepts
-A INPUT -p tcp -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
...
```

Verify:

```
python3 -I fwsim.py --rules rules.v4 \
    --packet "chain=INPUT proto=tcp src=203.0.113.7 dst=10.0.0.1 dport=80 state=NEW"   # DROP
python3 -I fwsim.py --rules rules.v4 \
    --packet "chain=INPUT proto=tcp src=192.0.2.50 dst=10.0.0.1 dport=80 state=NEW"    # ACCEPT
```

No rule was added or removed — only the order changed. That is the whole lesson.

## Exercise 3 — Block the C2 beacon (egress filtering)

The quickest targeted fix is an explicit deny for the C2 host in the `OUTPUT` chain. Because the C2
and the update mirror both use port 443, you **cannot** distinguish them by port — you must match the
destination address:

```
-A OUTPUT -d 198.51.100.66/32 -j DROP
```

Place it before any rule that would accept outbound 443. Verify:

```
python3 -I fwsim.py --rules rules.v4 \
    --packet "chain=OUTPUT proto=tcp src=10.0.0.1 dst=198.51.100.66 dport=443 state=NEW"   # DROP
python3 -I fwsim.py --rules rules.v4 \
    --packet "chain=OUTPUT proto=tcp src=10.0.0.1 dst=192.0.2.200  dport=443 state=NEW"    # ACCEPT
```

This works but is brittle: it only stops the *one* address you know about. Exercise 5 replaces it
with a structural fix.

## Exercise 4 — Find and tighten the overly-permissive rules

The two offenders:

```
-A INPUT -p tcp --dport 22   -j ACCEPT    # SSH from ANY source — admin service exposed to the internet
-A INPUT -p tcp --dport 3306 -j ACCEPT    # MySQL from ANY source — internal DB exposed to the internet
```

Both are missing a source restriction, so they allow the entire internet. Administrative access (SSH)
and data stores (MySQL) should never be world-reachable. Tighten with `-s`:

```
-A INPUT -s 192.0.2.10/32 -p tcp --dport 22   -j ACCEPT   # admin workstation only
-A INPUT -s 10.0.0.0/24   -p tcp --dport 3306 -j ACCEPT   # internal network only
```

Verify against the packet set:

```
python3 -I fwsim.py --rules rules.v4 --packets packets.txt
```

Now id 3 (random internet → 22) and id 5 (internet → 3306) show `DROP`, while id 4 (admin → 22) and
id 10 (internal → 3306) still show `ACCEPT`.

## Exercise 5 — Adopt a default-deny egress posture

Change the chain policy and add a minimal allow-list instead of relying on a blocklist:

```
:OUTPUT DROP [0:0]
-A OUTPUT -o lo -j ACCEPT
-A OUTPUT -p tcp -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A OUTPUT -p udp -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A OUTPUT -p udp --dport 53 -j ACCEPT                       # DNS
-A OUTPUT -p tcp --dport 53 -j ACCEPT
-A OUTPUT -d 192.0.2.200/32 -p tcp --dport 443 -j ACCEPT    # approved mirror only
```

With this in place the C2 host at `198.51.100.66` is blocked **even if you delete the explicit C2
DROP from Exercise 3**, because it is not on the allow-list and the default policy is now `DROP`. Try
it: remove that line and re-run the two OUTPUT checks — the C2 packet is still `DROP`. Keeping the
explicit C2 DROP as well is reasonable defence-in-depth and gives a clearer log entry, which is why
`rules.v4.solution` keeps both.

This is the difference between blocklisting (name the bad things, and miss the ones you don't know)
and default-deny (allow the few good things, deny everything else).

## Exercise 6 — Capstone: prove the hardened ruleset and recover the marker

With Exercises 2–5 applied, grade the ruleset:

```
cd ../lab
python3 -I check.py
```

Expected output when everything is correct:

```
[PASS] want ACCEPT got ACCEPT  Public web (HTTP) from the internet is allowed
[PASS] want ACCEPT got ACCEPT  Public web (HTTPS) from the internet is allowed
[PASS] want DROP   got DROP    Scanner network 203.0.113.0/24 is blocked from the web server
[PASS] want DROP   got DROP    SSH from a random internet host is blocked
[PASS] want ACCEPT got ACCEPT  SSH from the admin workstation 192.0.2.10 is allowed
[PASS] want DROP   got DROP    MySQL (3306) from the internet is blocked
[PASS] want ACCEPT got ACCEPT  MySQL (3306) from an internal host 10.0.0.25 is allowed
[PASS] want DROP   got DROP    Outbound traffic to the C2 server 198.51.100.66 is blocked (egress)
[PASS] want ACCEPT got ACCEPT  Outbound traffic to the update mirror 192.0.2.200 is allowed
[PASS] want ACCEPT got ACCEPT  Established return traffic is allowed

10 / 10 tests passed.

All checks passed. Recovery marker: SEC100-FW-DEFAULT-DENY-WINS
```

**Recovery marker:** `SEC100-FW-DEFAULT-DENY-WINS` — the whole point of the lab in one line. If any
test fails, the grader names the behaviour that is still wrong (but not the rule), so iterate on
`rules.v4` and re-run. The finished ruleset should look like [`rules.v4.solution`](rules.v4.solution).

## Self-check quiz

1. What five fields make up the "5-tuple" a firewall rule matches on?
2. A rule to allow all web traffic is listed *above* a rule to block a known scanner network, yet the
   scanner still gets through. Why, and what is the one-word fix?
3. What is the difference between a stateless packet filter and a stateful firewall, and why does the
   stateful one let you browse the web without opening inbound return ports?
4. Define "default-deny" and explain why it is more secure than "default-allow with a blocklist."
5. What is the difference between ingress and egress filtering, and why does egress filtering help
   stop C2 and data exfiltration?
6. Your firewall drops a packet versus rejects it. What does each do, and when might you prefer DROP?
7. How does a WAF differ from a network firewall? Name one attack a WAF handles that a packet filter
   cannot.
8. Is being behind NAT the same as being protected by a firewall? Explain.
9. Name two things a firewall *cannot* protect against, no matter how well its rules are written.
10. Give three firewall best practices for operating a policy over time (not just writing one rule).

### Quiz answers

1. Protocol, source IP, source port, destination IP, destination port.
2. Firewalls are **first-match-wins**: the broad allow matches the scanner's packet first, so the
   later deny is never evaluated. Fix: **reorder** (move the specific deny above the broad allow).
3. A stateless filter judges each packet alone with no memory of connections; a stateful firewall
   keeps a connection table. When an inside host opens a connection, the firewall remembers it and
   automatically allows the matching replies (`ESTABLISHED`/`RELATED`), so you need no inbound rule
   for return traffic.
4. Default-deny drops anything not explicitly allowed (implicit deny at the end). It is safer because
   you only have to enumerate the *small* set of things you want to permit; a blocklist requires you
   to foresee every bad thing, which is impossible.
5. Ingress filters traffic coming in; egress filters traffic going out. Egress filtering matters
   because malware must send data *out* — beaconing to C2 and exfiltrating data — so restricting
   outbound to approved destinations blocks or exposes that traffic.
6. DROP discards silently (sender times out — hides the host from scanners). REJECT discards and
   sends an error back (faster failures but confirms the host exists). Prefer DROP on internet-facing
   interfaces to avoid advertising yourself to scanners.
7. A WAF inspects the *content* of HTTP(S) requests at layer 7; a network packet filter only sees
   addresses/ports at layers 3–4. A WAF can block, e.g., SQL injection or cross-site scripting in a
   request body — invisible to a packet filter, which only sees "TCP to port 443."
8. No. NAT conserves addresses and, as a side effect, hides inbound reachability (no mapping exists
   for unsolicited inbound connections). It enforces no policy, can be bypassed by outbound-initiated
   connections, and is not a substitute for real firewall rules.
9. Any two of: traffic encrypted end-to-end that the firewall cannot decrypt/inspect; insider misuse
   of an allowed channel; lateral movement between hosts on the same segment that never crosses the
   firewall; application-layer attacks over an allowed port (needs a WAF/IPS); a path that bypasses
   the firewall entirely.
10. Any three of: default-deny on all chains; least privilege per rule (narrow source/dest/port); log
    denied traffic and monitor it; review and prune rules on a schedule (remove stale/temporary
    allows); require change control/documentation for rule changes; segment the network; use host +
    network firewalls together (defence in depth).
