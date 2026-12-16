# Lab: Introduction to Network Firewalls

Course: SEC-100 (Cybersecurity Essentials) · Module 12
Companion to `../content.md`. Do not open `../answers/` until you have tried every exercise.

## Goal

You are the new security engineer for **Northwind**, a small company. Their internet-facing host
(`10.0.0.1`) runs the public website, an SSH service for the admin team, and an internal database.
The existing firewall ruleset *works* but is not secure: three problems are hidden in it. You will
read the ruleset, predict how it treats example traffic, find and fix the problems, add egress
filtering to stop a malware beacon, and prove your hardened ruleset is correct — recovering a marker
when every security check passes.

You will do all of this with an **offline simulator** that reads real `iptables-save` syntax, so you
practise genuine firewall rules without needing root or touching your kernel.

## Requirements

- Python 3.8+ (standard library only — nothing to install). Check with `python3 --version`.
- A text editor.
- Optional (only for the live path at the end): Docker with `docker compose`.
- Host resources: negligible. Everything runs locally; nothing listens on the network.

All files are in this `lab/` directory:

| File | Purpose |
|------|---------|
| `fwsim.py` | The firewall simulator: applies a ruleset to packets and prints verdicts |
| `rules.v4` | The starting Northwind ruleset (with the planted problems) — **you edit this** |
| `packets.txt` | Example packets for Exercise 1 |
| `check.py` | Grades your hardened ruleset and reveals the recovery marker |
| `answers-template.txt` | Where you record predictions, findings, and the marker |
| `docker-compose.yml` | Optional live path (real iptables in a throwaway container) |

> Tip: run Python in isolated mode (`python3 -I ...`) as shown, so nothing is accidentally imported
> from this directory.

## Setup

No build step. From this directory, confirm the simulator runs:

```
python3 -I fwsim.py --rules rules.v4 \
    --packet "chain=INPUT proto=tcp src=192.0.2.50 dst=10.0.0.1 dport=443 state=NEW"
```

You should see a single line ending in `ACCEPT`. If so, you are ready.

Make a backup of the starting ruleset before you edit it, so you can compare or start over:

```
cp rules.v4 rules.v4.orig
```

## Network diagram

```
                                     ┌───────────────────────────────────────┐
   Admin workstation                 │  Northwind edge host  10.0.0.1          │
   192.0.2.10  ──── SSH (22) ───────►│    INPUT  : web 80/443, ssh 22, db 3306 │
                                     │    OUTPUT : egress to the internet      │
   Internet clients ── web 80/443 ──►│    policy : INPUT/FORWARD DROP          │
                                     └──────────────┬────────────────────────┘
   Scanner net 203.0.113.0/24  ──X (should be blocked)
                                                    │  internal LAN 10.0.0.0/24
                                                    ▼
                                            DB clients 10.0.0.0/24  ── MySQL (3306)

   Known malware C2 ...... 198.51.100.66   (host must NOT be able to reach this)
   Approved update mirror  192.0.2.200     (outbound 443 allowed)
```

## Exercises

Record your work in `answers-template.txt`. Each exercise has a measurable success condition.

### Exercise 1 — Predict the verdicts

Read `rules.v4` carefully, then read `packets.txt`. For **each** of the 10 packets, write down in
`answers-template.txt` whether you believe the *starting* ruleset will `ACCEPT` or `DROP` it, and
which rule (or default policy) you think decides it. Only after predicting, run:

```
python3 -I fwsim.py --rules rules.v4 --packets packets.txt
```

**Success:** your prediction matches the simulator for at least 8 of 10 packets, and you can explain
every mismatch. Several verdicts will surprise you — those surprises are the planted problems.

### Exercise 2 — Fix the ordering bug

One packet from a host on the scanner network `203.0.113.0/24` reaches a service it should never
reach, even though there *is* a rule meant to block that network. Explain in your notes why the DROP
rule never fires, then edit `rules.v4` to fix it **without deleting the web-service rules**.

**Success:** after your edit,
```
python3 -I fwsim.py --rules rules.v4 \
    --packet "chain=INPUT proto=tcp src=203.0.113.7 dst=10.0.0.1 dport=80 state=NEW"
```
shows `DROP`, while a normal client (`src=192.0.2.50 ... dport=80`) still shows `ACCEPT`.

### Exercise 3 — Block the C2 beacon (egress filtering)

Northwind's incident team has confirmed that compromised hosts beacon to a command-and-control server
at `198.51.100.66` on port 443. Right now the host can reach it freely. Add egress filtering to
`rules.v4` so traffic to the C2 server is blocked, **without** breaking the host's ability to reach
the approved update mirror `192.0.2.200` on 443.

**Success:**
```
python3 -I fwsim.py --rules rules.v4 \
    --packet "chain=OUTPUT proto=tcp src=10.0.0.1 dst=198.51.100.66 dport=443 state=NEW"   # DROP
python3 -I fwsim.py --rules rules.v4 \
    --packet "chain=OUTPUT proto=tcp src=10.0.0.1 dst=192.0.2.200  dport=443 state=NEW"   # ACCEPT
```

### Exercise 4 — Find and tighten the overly-permissive rules

Two INPUT rules allow far more than the scenario requires — one administrative service and one
database service are exposed to the whole internet. Identify both in your notes (quote the exact
rule lines and say why each is too broad), then tighten them to least privilege:

- SSH (22) should be reachable **only** from the admin workstation `192.0.2.10`.
- MySQL (3306) should be reachable **only** from the internal network `10.0.0.0/24`.

**Success:** after your edits,
```
python3 -I fwsim.py --rules rules.v4 --packets packets.txt
```
shows `DROP` for the internet-sourced SSH and MySQL packets, and `ACCEPT` for the admin SSH packet
and the internal MySQL packet.

### Exercise 5 — Adopt a default-deny egress posture

A targeted block (Exercise 3) stops one known-bad destination, but a secure firewall denies outbound
by default and allows only what is needed. Change the `OUTPUT` chain's default policy to `DROP` and
add the minimum allow rules so the host can still: keep established connections, make DNS lookups,
and reach the approved mirror on 443. Confirm the C2 destination is now blocked **even if you remove
the explicit C2 DROP rule** — because it is simply not on the allow-list.

**Success:** with `OUTPUT` policy `DROP`, the C2 packet is `DROP` and the update-mirror packet is
`ACCEPT` (verify with the two commands from Exercise 3).

### Exercise 6 — Capstone: prove the hardened ruleset and recover the marker

With all fixes applied to `rules.v4`, run the grader:

```
python3 -I check.py
```

It runs a battery of security tests against your ruleset. Iterate on `rules.v4` until **all tests
pass**; the grader tells you which behaviour is still wrong without telling you the rule to write.

**Success:** `check.py` prints `10 / 10 tests passed` and a recovery marker of the form
`SEC100-FW-...`. Record the marker in `answers-template.txt`. That marker is your proof of completion.

## Teardown / reset

Nothing persistent was created on your system — the lab is just Python files. To reset the ruleset to
its original state:

```
cp rules.v4.orig rules.v4        # if you made the backup in Setup
rm -f rules.v4.orig              # optional: remove the backup
rm -rf __pycache__               # optional: remove Python's bytecode cache
```

If you ran the optional live path, remove the container:

```
docker compose down
```

## Optional live path (needs Docker and NET_ADMIN)

The simulator is the primary, reproducible path. If you want to apply the *same* rules to a real
Linux kernel firewall, use the throwaway container. Editing kernel firewall rules requires the
`NET_ADMIN` capability, which `docker-compose.yml` grants only to this disposable container — your
host firewall is never touched, and `docker compose down` removes everything.

```
docker compose run --rm fwlab
# inside the container:
iptables -L -n -v                                  # list the (empty) ruleset
iptables -P INPUT DROP                             # default-deny inbound
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -p tcp -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -s 192.0.2.10/32 -p tcp --dport 22 -j ACCEPT   # admin SSH only
iptables -A INPUT -p tcp --dport 80 -j ACCEPT
iptables -L INPUT -n -v --line-numbers             # see rule order and hit counts
```

Compare the live output with what the simulator predicted for the same rules. The syntax is
identical; only the enforcement engine differs. Type `exit` to leave, then `docker compose down`.

> Safety: never apply a default-deny `INPUT` policy on a machine you depend on reaching over the
> network before you have added the rule that allows your own management connection. In a disposable
> container it does not matter; on a real server it will lock you out.
