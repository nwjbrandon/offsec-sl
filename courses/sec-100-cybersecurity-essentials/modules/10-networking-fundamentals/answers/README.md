# Answers: Networking Fundamentals

Course: SEC-100, Module 10 · Level 100 (Foundational)

Work the lab yourself first. These are worked solutions with the reasoning at each step and the dead
ends worth knowing. Your captured MAC addresses and ephemeral source ports will differ from the
examples; the flags and the subnetting results will not.

All commands are run from inside the `client` container (`docker compose exec client bash`) unless the
step says to use the `web` container.

---

## Exercise 1 — Know where you are

```bash
ip -4 addr show eth0
#   inet 172.28.10.20/24 brd 172.28.10.255 scope global eth0
ip route
#   default via 172.28.10.1 dev eth0
#   172.28.10.0/24 dev eth0 proto kernel scope link src 172.28.10.20
```

Reading it off:

- **(a) Address / CIDR:** `172.28.10.20/24`.
- **(b) Subnet mask:** a `/24` is 24 network bits = `255.255.255.0`.
- **(c) Network / broadcast:** host bits are the last octet. All-zeros host → network `172.28.10.0`;
  all-ones host → broadcast `172.28.10.255`.
- **(d) Default gateway:** the `default via` line → `172.28.10.1`.

`brd 172.28.10.255` on the `ip addr` line even hands you the broadcast directly. The gateway address
(`.1`) matches the `gateway:` set in `docker-compose.yml`.

## Exercise 2 — Reach the neighbours and read the ARP table

```bash
ping -c1 172.28.10.10 >/dev/null
ping -c1 172.28.10.53 >/dev/null
ip neigh
#   172.28.10.10 dev eth0 lladdr 1a:5f:29:1a:65:bd REACHABLE
#   172.28.10.53 dev eth0 lladdr b6:81:7b:7c:d5:71 REACHABLE
```

The two `lladdr` values are the MAC addresses your host learned via ARP. `arp -n` (from `net-tools`)
shows the same mapping in the older format. These MACs are assigned when the containers start, so every
run yields different values — that is correct, and it is why Exercise 2's success condition is "you can
list them", not a fixed string.

Reasoning: the ping forced your host to deliver a frame to each neighbour, which first required an ARP
"who-has" broadcast and a reply. The reply is what populated the cache. Before the ping the entries
would have been absent or `STALE`.

## Exercise 3 — Retrieve a flag over HTTP

```bash
curl http://172.28.10.10/flag.txt
#   FLAG{http_plaintext_retrieval}
curl http://web/flag.txt
#   FLAG{http_plaintext_retrieval}
```

Both work. By IP, `curl` connects straight to `172.28.10.10:80`. By name, `web` is resolved first by
Docker's built-in resolver (`127.0.0.11`) to `172.28.10.10`, then the same HTTP request is made.
Browsing the index is a good habit:

```bash
curl http://web/
#   ... links to /flag.txt and /secret.txt ...
```

**Flag:** `FLAG{http_plaintext_retrieval}`.

## Exercise 4 — Resolve a name with the DNS server

```bash
dig +short @172.28.10.53 intranet.lab
#   172.28.10.10
dig +short @172.28.10.53 flag.intranet.lab TXT
#   "FLAG{dns_txt_record_leak}"
```

`@172.28.10.53` directs the query at the lab DNS server specifically, rather than the client's default
resolver. That matters here: `intranet.lab` is a made-up zone that only the `dns` container knows about
— Docker's built-in DNS has never heard of it, so a plain `dig intranet.lab` would fail. (Confirm that
if you like: `dig +short intranet.lab` returns nothing.)

Confirm the A record really points at the web server:

```bash
curl --resolve intranet.lab:80:172.28.10.10 http://intranet.lab/
#   ... the intranet home page ...
```

`--resolve` tells curl to use that IP for the name without changing system DNS — a clean way to verify
the mapping. (`nslookup intranet.lab 172.28.10.53` is the simpler-tool equivalent of the `dig` query.)

**Flag:** `FLAG{dns_txt_record_leak}` · **A record:** `172.28.10.10`.

## Exercise 5 — Find the service nobody mentioned

In a second terminal, open a shell on the web server and list its listeners:

```bash
docker compose exec web sh
# inside the web container:
ss -tlnp
#   LISTEN 0 511   0.0.0.0:80    users:(("nginx",pid=1,fd=6))
#   LISTEN 0 511   0.0.0.0:8080  users:(("nginx",pid=1,fd=7))
#   LISTEN 0 4096  127.0.0.11:...                              (Docker's internal resolver)
```

The service nobody mentioned is on **port 8080**. (Ignore the `127.0.0.11` entry — that is Docker's
own embedded DNS, bound to the loopback-style internal address, not a service you reach from the
client.) `netstat -tln` shows the same thing if you prefer the legacy tool.

Back on the client, retrieve its flag:

```bash
curl http://172.28.10.10:8080/
#   ... <p>FLAG{hidden_listener_on_8080}</p> ...
```

**Flag:** `FLAG{hidden_listener_on_8080}`.

The lesson: listing listeners (`ss -tlnp`) is how you inventory the attack surface of a host. A service
you forgot you were running is a service nobody is guarding.

## Exercise 6 — Subnet the lab network by hand

**Task A — `172.28.10.0/24`:**

- Mask: `/24` → `255.255.255.0`.
- Host bits: 32 − 24 = 8 → usable hosts = 2^8 − 2 = **254**.
- Network address: `172.28.10.0`; broadcast: `172.28.10.255`.

**Task B — split into four equal subnets:**

Four subnets need 2 borrowed bits (2^2 = 4), so the new prefix is 24 + 2 = **/26**.
Host bits left = 32 − 26 = 6 → usable hosts per subnet = 2^6 − 2 = **62**.
The `/26` mask's interesting octet is 192, so the block size is 256 − 192 = **64**; boundaries step by
64:

| Subnet | Network | Usable range | Broadcast |
|--------|---------|--------------|-----------|
| 1 | `172.28.10.0/26`   | `.1`  – `.62`  | `.63`  |
| 2 | `172.28.10.64/26`  | `.65` – `.126` | `.127` |
| 3 | `172.28.10.128/26` | `.129`– `.190` | `.191` |
| 4 | `172.28.10.192/26` | `.193`– `.254` | `.255` |

**Task C — placement of `.20` and `.130`:**

Round each host octet down to a multiple of the block size (64):

- `20` → floor to `0` → subnet **1**, `172.28.10.0/26`.
- `130` → floor to `128` → subnet **3**, `172.28.10.128/26`.

They are in **different** subnets. With no router forwarding between those `/26` networks, they could
not communicate — which is exactly how segmentation isolates hosts.

You can sanity-check the arithmetic with a tool (`ipcalc 172.28.10.0/26`, if installed), but the point
of the exercise is to do it by hand.

## Exercise 7 — Capstone: prove HTTP is cleartext with a packet capture

Use two shells on the client. **Shell A** captures; **shell B** generates the traffic.

Shell A — start the capture to a file:

```bash
tcpdump -i eth0 -w /tmp/cap.pcap 'tcp port 80'
#   tcpdump: listening on eth0, ...
```

Shell B — make the request:

```bash
curl http://172.28.10.10/secret.txt
#   FLAG{cleartext_capture_wins}
```

Back in Shell A, stop the capture with **Ctrl-C**, then read it. Following the TCP stream reassembles
the whole conversation into readable text:

```bash
tshark -r /tmp/cap.pcap -q -z follow,tcp,ascii,0
#   ===================================================================
#   GET /secret.txt HTTP/1.1
#   Host: 172.28.10.10
#   User-Agent: curl/...
#   ...
#   HTTP/1.1 200 OK
#   Server: nginx
#   ...
#   FLAG{cleartext_capture_wins}
#   ===================================================================
```

The flag sits there in plain ASCII inside the response body — you read it out of the *packets*, never
having to look at curl's own output. A display-filter view shows the same request:

```bash
tshark -r /tmp/cap.pcap -Y http -T fields -e http.request.method -e http.request.uri
#   GET    /secret.txt
```

Or do it live in one command (capture + decode, no file):

```bash
# in shell A:
tshark -i eth0 -f "tcp port 80" -Y http
# then run the curl in shell B; the GET and response are decoded as they arrive.
```

**Flag:** `FLAG{cleartext_capture_wins}`.

**Why HTTPS would have stopped this:** over HTTPS the request and response are carried inside TLS
records, so the capture would show the TCP handshake and encrypted application-data blobs but **not**
the URL, headers or body. An eavesdropper on the link would see *that* you talked to the server and
roughly how much, but not the contents — the flag would never appear in cleartext. That is "encryption
in transit", and it is the single most important reason to prefer HTTPS/SSH/TLS over their plaintext
predecessors.

**Dead end worth knowing:** `strings /tmp/cap.pcap | grep FLAG` also surfaces the flag, but that only
works *because* the payload is cleartext — it is really the same observation. Do not mistake it for a
general technique; against an encrypted capture it finds nothing.

---

## Self-check quiz

Test yourself before moving on. Answers follow.

1. A host has address `10.4.12.37/20`. What are its subnet mask, network address, and number of usable
   hosts?
2. At which OSI layer do each of these operate: a switch, a router, TCP, and HTTP?
3. Your machine wants to send a packet to `8.8.8.8`, which is not on its subnet. What does it do with
   the packet, and which protocol does it use first to find the next hop's MAC address?
4. Describe the TCP three-way handshake. In a SYN scan, what response indicates an **open** port, and
   what indicates a **closed** one?
5. Give one application protocol that uses **UDP** and one that uses **TCP**, and say why each choice
   suits the protocol.
6. What is the difference between the `172.16.0.0/12` range and a public IP range, and what mechanism
   lets many hosts in the private range share one public address?
7. In `ss -tlnp`, what do the `t`, `l`, `n`, and `p` flags each mean, and why is this command useful to
   a defender?
8. You capture traffic and see a cleartext HTTP `POST` containing a username and password. Name the
   class of attack this enables and the single most effective mitigation.
9. Two hosts are `192.168.1.65/26` and `192.168.1.130/26`. Can they communicate without a router? Show
   your reasoning.
10. What does ARP spoofing achieve for an attacker, and why does the protocol allow it?

### Quiz answers

1. `/20` = 20 network bits → mask `255.255.240.0`. Host bits = 32 − 20 = 12 → usable hosts =
   2^12 − 2 = **4094**. The third octet's block size is 256 − 240 = 16, so the network boundaries are
   multiples of 16 in the third octet; `12` rounds down to `0`, giving network **`10.4.0.0`** (range
   `10.4.0.1`–`10.4.15.254`, broadcast `10.4.15.255`).
2. Switch = **Layer 2** (data link, MAC); router = **Layer 3** (network, IP); TCP = **Layer 4**
   (transport); HTTP = **Layer 7** (application).
3. It compares the destination against its own subnet, sees it is off-subnet, and sends the packet to
   its **default gateway**. To get the gateway's MAC it uses **ARP** (an ARP request for the gateway's
   IP). The destination IP stays `8.8.8.8`; only the Layer-2 destination is the gateway's MAC.
4. **SYN → SYN-ACK → ACK**: the client sends SYN, the server replies SYN-ACK, the client finishes with
   ACK; then data flows. In a SYN scan, a **SYN-ACK** reply means the port is **open**; a **RST**
   (reset) means **closed**; no reply often means **filtered**.
5. UDP: **DNS** (or DHCP, VoIP) — queries are small and a lost one is simply retried, so TCP's overhead
   is not worth it. TCP: **HTTP/HTTPS** (or SSH, email) — the data must arrive complete and in order, so
   reliability and ordering matter.
6. `172.16.0.0/12` is an **RFC 1918 private range**: not routable on the public internet and reusable
   inside any private network. A public range is globally unique and routable. **NAT** (Network Address
   Translation) lets many private hosts share one public IP by rewriting source addresses/ports and
   tracking the mappings.
7. `-t` = TCP sockets, `-l` = listening only, `-n` = numeric (don't resolve names/ports), `-p` = show
   the owning process. It is useful because it inventories exactly what services a host exposes — the
   host's attack surface — so a defender can close or firewall anything that should not be listening.
8. It enables **network sniffing / eavesdropping** (and credential theft / adversary-in-the-middle).
   The most effective mitigation is **encryption in transit** — serve the site over **HTTPS (TLS)** so
   the credentials are never on the wire in cleartext.
9. `/26` block size = 64. `65` rounds down to `64` → subnet `192.168.1.64/26` (hosts `.65`–`.126`).
   `130` rounds down to `128` → subnet `192.168.1.128/26` (hosts `.129`–`.190`). Different subnets, so
   **no** — they need a router (Layer-3 forwarding) between the two subnets to communicate.
10. ARP spoofing lets the attacker associate **their own MAC** with another host's IP (typically the
    gateway's), so victim traffic is delivered to the attacker first — an **adversary-in-the-middle**
    position for sniffing or tampering. It works because ARP is **unauthenticated**: a host accepts any
    ARP reply and caches it, with no check that the sender really owns that IP.
