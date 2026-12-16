# Networking Fundamentals

Course: SEC-100 (Cybersecurity Essentials) · Module 10 · Level 100 (OSCC-SEC)

**Official description:** *Understand the basics of networking, including protocols, topologies, and
how data flows across networks, crucial for understanding how attacks propagate.*

Almost every attack you will ever study crosses a network. A phishing link resolves a name, opens a
TCP connection, and pulls down a payload. A port scan is thousands of tiny probes asking "is anything
listening here?". A man-in-the-middle attack works because somebody trusted a forged ARP reply. You
cannot reason about any of it without a working mental model of how a packet gets from one machine to
another and what it looks like along the way.

This module builds that model from first principles. We start with the two layered models everyone
uses to talk about networks (OSI and TCP/IP), then work bottom-up: how machines are addressed (MAC and
IP), how addresses are grouped into networks (subnetting and CIDR), how the core protocols move bytes
(Ethernet, IP, TCP, UDP), and how the application protocols you use every day (DNS, HTTP/HTTPS, DHCP,
ICMP) ride on top. We finish with how data actually flows across switches, routers, gateways and NAT,
how to read a packet, and why all of this matters for security. Everything is introductory, but you
will type real commands in a small local network built from Docker containers — no scanning anything
you do not own.

This is *core* networking. Module 11 (Enterprise Network Fundamentals) scales these ideas up to real
corporate networks and their weaknesses; Module 12 (Introduction to Network Firewalls) covers the
devices that filter this traffic. Here we just make sure you understand the plumbing.

---

## Learning objectives

By the end of this module you will be able to:

1. **Explain the OSI and TCP/IP layering models** and describe encapsulation — how a message is
   wrapped in headers as it moves down the stack and unwrapped on the way back up.
2. **Read and calculate IPv4 addressing**: convert between CIDR notation and subnet masks, find the
   network address, broadcast address, usable host range and host count for a given subnet, and tell
   private from public addresses. Recognise the shape of an IPv6 address.
3. **Describe the core transport mechanics**: MAC addresses and ARP, the difference between TCP and
   UDP, the TCP three-way handshake, and how ports and sockets identify a conversation.
4. **Explain the essential application protocols** — DNS, HTTP/HTTPS, DHCP and ICMP — and how data
   flows across a network through switching, routing, default gateways and NAT.
5. **Use the standard diagnostic tools** — `ping`, `traceroute`, `nslookup`/`dig`, `ss`/`netstat`,
   `curl`, and `tcpdump`/`tshark` — to inspect a live network and read traffic conceptually.
6. **Connect networking to security**: identify attack surface, explain sniffing and spoofing, and
   justify why plaintext protocols are risky, why encryption in transit matters, and why segmentation
   limits how far an attacker can move.

---

## Background

### Why layered models

A network does a lot of different jobs at once: putting electrical signals (or radio, or light) on a
wire, deciding which physical machine gets the next frame, finding a route across the globe, making
sure nothing was lost, and finally presenting a web page. Trying to think about all of that at the
same time is hopeless. So we split the problem into **layers**, where each layer does one job and talks
only to the layer directly above and below it. A web browser does not care about voltages; a network
cable does not care about HTTP. That separation is why you can swap Wi-Fi for Ethernet without
rewriting your browser.

Two layering models dominate. The **OSI model** has seven layers and is the vocabulary everyone uses
("that's a Layer 2 switch", "the bug is at Layer 7"). The **TCP/IP model** has four layers and is how
the internet is actually built. They line up like this:

```
 OSI (7 layers)              TCP/IP (4 layers)        Example at this layer
 ─────────────────────────   ───────────────────      ─────────────────────────
 7  Application         ┐
 6  Presentation        ├──▶  Application              HTTP, DNS, DHCP, TLS
 5  Session             ┘
 4  Transport           ───▶  Transport                TCP, UDP  (ports)
 3  Network             ───▶  Internet                 IP, ICMP  (IP addresses)
 2  Data Link           ┐
 1  Physical            ┴──▶  Link / Network Access    Ethernet, Wi-Fi, ARP, MAC
```

You do not need to memorise all seven OSI layers, but four numbers come up constantly: **Layer 2**
(the local link — MAC addresses, switches, ARP), **Layer 3** (IP addresses and routing), **Layer 4**
(TCP/UDP and ports), and **Layer 7** (the application — HTTP, DNS). When a colleague says "block it at
Layer 3", they mean filter by IP address; "a Layer 7 firewall" inspects the actual HTTP request.

### Encapsulation: how a message is wrapped

When you load a web page, the data is **encapsulated** — each layer adds its own header (and sometimes
a trailer) around whatever the layer above handed it, like nesting envelopes:

```
Application:              [ HTTP: "GET /index.html" ]
Transport  (TCP):       [ TCP hdr | ........ data ........ ]        ← adds ports, seq numbers
Internet   (IP):      [ IP hdr | TCP hdr | ..... data ..... ]       ← adds source/dest IP
Link       (Ethernet):[ Eth hdr | IP hdr | TCP hdr | data | Eth trailer ]  ← adds source/dest MAC
                      └───────────── this is what goes on the wire ──────────────┘
```

The whole thing on the wire is a **frame**. Strip the Ethernet header and you have a **packet**. Strip
the IP header and you have a **segment** (TCP) or **datagram** (UDP). At the far end the process runs in
reverse: the receiving machine peels off each header in turn (decapsulation) until the application gets
its clean "GET /index.html". Every security tool you will meet — Wireshark, a firewall, an IDS — is
really just reading or filtering on the fields in these headers.

### Addressing 1: MAC addresses (Layer 2)

Every network interface has a **MAC address** (Media Access Control) burned in (or assigned): a 48-bit
value written as six hex bytes, e.g. `02:42:ac:1c:0a:0a`. It identifies a *physical* interface on the
*local* link. The first half can identify the vendor (the OUI); the rest is unique to the card.
MAC addresses do not route across the internet — they only matter on the local segment, between your
machine and the next hop. A switch forwards frames by MAC address.

### Addressing 2: IP addresses and subnetting (Layer 3)

A **MAC address is local; an IP address is global.** An IPv4 address is 32 bits, written as four
decimal **octets** 0–255, e.g. `172.28.10.20`. It has two parts: a **network portion** (which network
you are on) and a **host portion** (which machine on that network). A **subnet mask** says where the
split is. In **CIDR** notation we just write the number of network bits after a slash:

```
172.28.10.20 / 24
└─────┬─────┘  └┬┘
  address      24 network bits  →  mask 255.255.255.0
                                   8 host bits remain
```

`/24` means the first 24 bits (the first three octets, `172.28.10`) identify the network, and the last
8 bits identify the host. From the number of host bits everything else follows:

- **Host bits** `h` = 32 − prefix. For `/24`: 32 − 24 = **8** host bits.
- **Addresses in the block** = 2^h = 2^8 = **256**.
- **Usable hosts** = 2^h − 2 = **254** (you lose two: see below).
- **Network address** = all host bits 0 → `172.28.10.0`. This names the network itself; you do not
  assign it to a machine.
- **Broadcast address** = all host bits 1 → `172.28.10.255`. A packet here goes to every host on the
  subnet; you do not assign it either.
- **Usable range** = everything between → `172.28.10.1` to `172.28.10.254`.

That "minus 2" is why a `/31` or `/32` are special cases. The pattern generalises. A few prefixes worth
knowing cold:

| CIDR | Mask            | Host bits | Addresses | Usable hosts |
|------|-----------------|-----------|-----------|--------------|
| /24  | 255.255.255.0   | 8         | 256       | 254          |
| /25  | 255.255.255.128 | 7         | 128       | 126          |
| /26  | 255.255.255.192 | 6         | 64        | 62           |
| /27  | 255.255.255.224 | 5         | 32        | 30           |
| /28  | 255.255.255.240 | 4         | 16        | 14           |
| /30  | 255.255.255.252 | 2         | 4         | 2            |

**Subnetting** means borrowing host bits to split one network into several smaller ones. Each bit you
borrow doubles the number of subnets and halves their size. Splitting `172.28.10.0/24` into `/26`
networks borrows 2 bits (2^2 = 4 subnets), each with 2^6 − 2 = 62 hosts:

```
172.28.10.0  /26   hosts  .1  – .62    broadcast .63
172.28.10.64 /26   hosts  .65 – .126   broadcast .127
172.28.10.128/26   hosts  .129– .190   broadcast .191
172.28.10.192/26   hosts  .193– .254   broadcast .255
```

The "block size" trick makes this fast: for a `/26` the interesting octet (here the 4th) increments in
steps of 256 − 192 = **64**, so the network boundaries are 0, 64, 128, 192. To find which subnet an
address lives in, round its host octet *down* to the nearest multiple of the block size: `172.28.10.130`
rounds down to 128, so it is in `172.28.10.128/26`.

**Private vs public addresses.** Some ranges are reserved by RFC 1918 for use inside private networks;
they are not routable on the public internet and must be translated (NAT, below) to reach it:

```
10.0.0.0    – 10.255.255.255     (10.0.0.0/8)
172.16.0.0  – 172.31.255.255     (172.16.0.0/12)   ← our lab's 172.28.x is in here
192.168.0.0 – 192.168.255.255    (192.168.0.0/16)
```

You will also meet `127.0.0.0/8` (**loopback** — `127.0.0.1` is "this machine itself") and
`169.254.0.0/16` (**link-local**, auto-assigned when DHCP fails). Everything else is, broadly, public
and belongs to someone.

**A note on IPv6.** The world is slowly running out of 32-bit IPv4 addresses (~4.3 billion), so **IPv6**
uses 128 bits, written as eight groups of four hex digits, e.g.
`2001:0db8:85a3:0000:0000:8a2e:0370:7334`. Long runs of zeros collapse to `::` once per address, and
leading zeros in a group drop, so that becomes `2001:db8:85a3::8a2e:370:7334`. `::1` is the IPv6
loopback (the equivalent of `127.0.0.1`). The address space is so large that classic NAT is usually
unnecessary. The concepts in this module — layering, routing, ports, DNS — are identical in IPv6; only
the address format and a few protocols (ARP is replaced by NDP) change. We stay in IPv4 for the lab.

### Addressing 3: ARP — gluing Layer 3 to Layer 2

Here is the problem ARP solves. Your machine wants to send a packet to `172.28.10.10`. It knows that IP
is on its local subnet, but to actually put a frame on the wire it needs the *MAC address* of that
host. **ARP** (Address Resolution Protocol) does the lookup: your machine broadcasts "who has
`172.28.10.10`? tell `172.28.10.20`", and the owner replies "that's me, my MAC is `02:42:ac:1c:0a:0a`".
The answer is cached in the **ARP table** (view it with `ip neigh` or `arp -n`).

ARP is completely unauthenticated — a host believes any reply it gets. That is the basis of **ARP
spoofing / poisoning**: an attacker on the same segment answers ARP requests with *their own* MAC,
so traffic meant for the gateway flows through the attacker first (a man-in-the-middle). This is the
single most important reason Layer-2 segmentation matters, and we will come back to it.

### The transport layer: TCP vs UDP, ports and sockets

Layer 3 gets a packet to the right *machine*. Layer 4 gets it to the right *program* on that machine,
using **port numbers** (0–65535). A web server listens on port 80 (HTTP) or 443 (HTTPS); DNS uses 53;
SSH uses 22. Ports 0–1023 are the **well-known** ports.

A conversation is uniquely identified by a **socket pair** — the combination of
`source IP : source port  ↔  destination IP : destination port`. That four-tuple (plus the protocol) is
how your machine keeps dozens of browser tabs straight: they all talk to port 443 on different servers,
but each uses a different *source* port, so the replies never get mixed up.

Two transport protocols dominate:

- **TCP** (Transmission Control Protocol) is **connection-oriented and reliable**. It numbers every
  byte, acknowledges what it receives, retransmits what is lost, and delivers everything in order. Used
  where correctness matters: web, email, SSH, file transfer.
- **UDP** (User Datagram Protocol) is **connectionless and best-effort**. It just fires datagrams and
  hopes they arrive — no handshake, no ordering, no retransmission. Used where speed beats perfection
  and a lost packet does not matter much: DNS queries, DHCP, video/voice streaming, game traffic.

**The TCP three-way handshake** sets up every TCP connection before any data flows:

```
  Client                         Server
    │                               │
    │ ──── SYN (seq=x) ──────────▶  │   "let's talk; my sequence starts at x"
    │                               │
    │ ◀── SYN-ACK (seq=y, ack=x+1)─ │   "ok; mine starts at y, I got your x"
    │                               │
    │ ──── ACK (ack=y+1) ────────▶  │   "got it — connection established"
    │                               │
    │ ========= data flows ======== │
```

Closing is a similar FIN/ACK exchange. This handshake is why port scanners behave the way they do: send
a lone SYN and a **SYN-ACK** means the port is *open*, a **RST** (reset) means *closed*, and silence
often means *filtered* by a firewall. Understanding the handshake is understanding half of network
reconnaissance.

### Essential application protocols

- **DNS (Domain Name System)** — the internet's phone book. It turns names humans remember
  (`example.com`, or `intranet.lab` in our lab) into IP addresses machines route to. Your resolver
  sends a UDP query to a DNS server on port 53; the server returns records: **A** (IPv4 address),
  **AAAA** (IPv6), **CNAME** (alias), **MX** (mail), **TXT** (free-form text, often used for domain
  verification — and sometimes abused to leak data). DNS is mostly plaintext, so anyone on the path
  can see every name you look up.
- **HTTP / HTTPS** — the web. **HTTP** (port 80) carries requests (`GET /index.html`) and responses
  in **cleartext** — anyone sniffing the link reads the whole thing. **HTTPS** (port 443) is HTTP
  wrapped in **TLS**, which encrypts the exchange and authenticates the server with a certificate. The
  difference matters enormously for security; it is the gap between "the attacker reads your password"
  and "the attacker sees only encrypted noise".
- **DHCP (Dynamic Host Configuration Protocol)** — how a machine gets its network settings
  automatically when it joins a network. Over a short UDP broadcast exchange (**DORA**: Discover,
  Offer, Request, Acknowledge) the DHCP server hands out an IP address, subnet mask, **default
  gateway**, and DNS server addresses. A rogue DHCP server is an easy way to point victims at an
  attacker-controlled gateway or DNS.
- **ICMP (Internet Control Message Protocol)** — the network's diagnostics and error channel. It is
  not for carrying user data; it reports problems ("destination unreachable", "time exceeded") and
  powers `ping` (echo request/reply) and `traceroute`. Handy for you, and handy for an attacker mapping
  what is alive — which is why some networks filter it.

### How data flows across a network

Put the layers together and follow a packet from a client to a server on *another* network:

```
 [ client ] ── switch ──▶ [ default gateway / router ] ──▶ ... internet ... ──▶ [ server ]
   Layer 2 inside the LAN          Layer 3 between networks
```

- A **switch** operates at **Layer 2**. It learns which MAC address lives on which physical port and
  forwards frames only to the port that needs them. All the devices on one switch (or set of switches)
  are in the same **broadcast domain** / subnet — they can reach each other directly by MAC.
- A **router** operates at **Layer 3**. It connects *different* networks and forwards packets between
  them based on destination IP, consulting its **routing table**. The internet is millions of routers
  passing packets hop by hop toward the destination network.
- The **default gateway** is the router your machine sends packets to whenever the destination is *not*
  on its own subnet. "Is `93.184.x.x` on my `172.28.10.0/24`? No → send it to the gateway." You can see
  your routing decisions with `ip route`.
- **NAT (Network Address Translation)** lets many private hosts share one public IP. Your home router
  rewrites the *source* address of outbound packets from your private `192.168.1.x` to its single
  public IP, remembers the mapping, and rewrites the replies back. This is why your laptop's private
  address never appears on the public internet, and why inbound connections need explicit port
  forwarding. NAT is a big part of why IPv4 has lasted so long.

### Reading packets conceptually

When you "read a packet" (in Wireshark, `tcpdump`, or `tshark`) you are looking at those nested headers
peeled apart. A single captured HTTP frame, described layer by layer, looks like:

```
Frame 42: 215 bytes
  Ethernet II   src 02:42:ac:1c:0a:14  dst 02:42:ac:1c:0a:0a        ← Layer 2: MACs
  Internet Protocol  src 172.28.10.20  dst 172.28.10.10   TTL 64    ← Layer 3: IPs
  Transmission Control Protocol  src port 51234  dst port 80  [PSH, ACK]  ← Layer 4: ports
  Hypertext Transfer Protocol
      GET /secret HTTP/1.1
      Host: 172.28.10.10                                            ← Layer 7: the payload
```

Because this request is plain HTTP, the path and everything else sit there in **cleartext** for anyone
capturing on the link to read. Over HTTPS the first three layers look the same, but the HTTP block is
replaced by encrypted TLS records — the fields that matter to an eavesdropper are gone. Seeing that
difference with your own eyes is one of the lab exercises, and it is the most memorable argument for
encryption in transit you will ever get.

### Why all this matters for security

Networking is not a side topic for a security practitioner — it *is* much of the attack surface:

- **Attack surface** = every listening port on every reachable host. The first thing an attacker (and
  a defender) does is enumerate what is listening (`ss -tlnp` locally, a port scan remotely). A service
  you did not know was exposed is a service nobody is protecting.
- **Sniffing** = passively reading traffic on a link you share. On plaintext protocols (HTTP, FTP,
  Telnet, plain DNS) this hands the attacker credentials and data for free. The defence is encryption
  in transit.
- **Spoofing** = forging the source of traffic. ARP spoofing (forged MACs) and DHCP/DNS spoofing redirect
  victims through an attacker; IP spoofing forges source addresses. These work because the underlying
  protocols trust what they are told.
- **Segmentation** = deliberately splitting a network into subnets/VLANs with filtering between them, so
  that a foothold in one segment does not grant reach to everything. Flat networks let an attacker who
  lands anywhere reach everywhere; this is why "why segmentation matters" is a recurring theme and the
  subject of Modules 11 and 12.

Keep this frame in mind for the rest of the course: reconnaissance, lateral movement, exfiltration and
detection are all just things happening to the packets you are about to learn to read.

---

## Technique walkthroughs

All commands below are run inside the lab (Linux containers). Addresses match the lab topology
(`172.28.10.0/24`, web server `.10`, DNS server `.53`, client `.20`). Your captured MAC addresses and
ephemeral ports will differ; the *shapes* of the output will not.

### 1. Find your own addressing — `ip`

**What/why:** before anything else, know who and where you are: your IP, your mask/CIDR, your MAC, and
your default gateway.

```bash
ip -4 addr show eth0        # show the IPv4 address and prefix on eth0
ip link show eth0           # show the MAC (link/ether) address
ip route                    # show the routing table, including the default gateway
```

Expected (abridged):

```
inet 172.28.10.20/24 brd 172.28.10.255 scope global eth0
link/ether 02:42:ac:1c:0a:14 brd ff:ff:ff:ff:ff:ff
default via 172.28.10.1 dev eth0        ← anything off-subnet goes to .1
172.28.10.0/24 dev eth0 proto kernel scope link src 172.28.10.20
```

From `172.28.10.20/24` you can immediately state: network `172.28.10.0`, broadcast `172.28.10.255`,
mask `255.255.255.0`, 254 usable hosts.

### 2. Test reachability — `ping` (ICMP)

**What/why:** `ping` sends ICMP echo requests and times the replies. It answers "is this host up and
reachable, and how fast?".

```bash
ping -c 4 172.28.10.10      # send 4 echo requests, then stop
```

```
64 bytes from 172.28.10.10: icmp_seq=1 ttl=64 time=0.089 ms
...
4 packets transmitted, 4 received, 0% packet loss
```

0% loss means the host is up and the path works. Note the **TTL** (time to live): it starts at a known
value (often 64 on Linux) and each router decrements it by 1, so a lower TTL hints at more hops. A host
that does not reply may be down *or* may simply be filtering ICMP — absence of a reply is not proof of
absence.

### 3. Inspect the neighbour (ARP) table — `ip neigh`

**What/why:** after you talk to a host on your subnet, its IP↔MAC mapping is cached. This is the
Layer-3-to-Layer-2 glue in action.

```bash
ping -c1 172.28.10.10 >/dev/null ; ip neigh      # populate, then read the table
```

```
172.28.10.10 dev eth0 lladdr 02:42:ac:1c:0a:0a REACHABLE
172.28.10.53 dev eth0 lladdr 02:42:ac:1c:0a:35 REACHABLE
```

`lladdr` is the link-layer (MAC) address. On a hostile network, an entry whose MAC suddenly matches the
*gateway's* MAC for the wrong IP is a classic sign of ARP spoofing.

### 4. Resolve names — `nslookup` / `dig`

**What/why:** turn a name into an address (and read other record types). `dig` is the more detailed
tool; `nslookup` is simpler and present on more systems.

```bash
nslookup web                        # uses the default resolver
dig +short @172.28.10.53 intranet.lab      # ask a specific DNS server for the A record
dig +short @172.28.10.53 intranet.lab TXT  # ask for the TXT record
```

```
# dig +short ... intranet.lab
172.28.10.10
# dig +short ... TXT
"FLAG{...}"
```

`@172.28.10.53` forces the query to that server rather than the system default — essential when you
want to test one specific DNS server. The TXT lookup shows how a free-form record can carry arbitrary
strings.

### 5. Retrieve content over HTTP — `curl`

**What/why:** `curl` speaks HTTP (and many other protocols) from the command line, so you can fetch a
page or hit an API without a browser.

```bash
curl http://172.28.10.10/            # fetch the index page by IP
curl http://web/flag.txt             # fetch a specific file, resolving the name via DNS
curl -I http://172.28.10.10/         # headers only (HEAD): status line and server header
curl -v http://172.28.10.10/         # verbose: shows the request/response headers it exchanged
```

```
HTTP/1.1 200 OK
Server: nginx
...
```

A `200 OK` means success; `404` means not found; `301/302` is a redirect. `-v` is the quickest way to
see the raw HTTP conversation your encapsulation diagram described.

### 6. See what is listening and connected — `ss` (and `netstat`)

**What/why:** `ss` (socket statistics) shows sockets on the local machine — what services are
*listening* (your attack surface) and what connections are *established*. It is the modern replacement
for `netstat`.

```bash
ss -tlnp        # TCP, Listening, Numeric ports, Process (if permitted)
ss -tnp         # TCP, established connections, Numeric, Process
netstat -tlnp   # the older equivalent, if ss is unavailable
```

```
# ss -tlnp  (on the web server)
State   Local Address:Port    Process
LISTEN  0.0.0.0:80            nginx
LISTEN  0.0.0.0:8080          nginx        ← a second service you might not have expected
```

`0.0.0.0:80` means "listening on port 80 on all interfaces". The flags map directly: `-t` TCP (`-u`
for UDP), `-l` listening only, `-n` don't resolve names/ports (faster, clearer), `-p` show the owning
process. Finding an unexpected listener is exactly how you discover forgotten, unprotected services.

### 7. Trace the path — `traceroute`

**What/why:** `traceroute` reveals the routers (hops) between you and a destination by sending packets
with deliberately small, increasing TTLs and reading the "time exceeded" ICMP each router returns.

```bash
traceroute 172.28.10.10     # on a single flat subnet this is one hop
```

On the lab's single subnet the destination is directly reachable (one hop, no intervening router), which
is itself the lesson: same-subnet traffic does not touch the gateway. On a real internet path you would
see each router in turn, and a sudden string of `* * *` marks a hop that drops the probes.

### 8. Read traffic on the wire — `tcpdump` / `tshark` (Wireshark on the CLI)

**What/why:** these capture frames off an interface and decode the headers — the practical form of
"reading a packet". `tshark` is Wireshark's command-line version; **Wireshark** itself is the GUI you
would use to click through a capture visually.

```bash
# Capture 20 packets of web traffic to/from the server, decoding HTTP:
tshark -i eth0 -c 20 -f "host 172.28.10.10 and tcp port 80"

# Or capture to a file now and read it back later (offline analysis):
tcpdump -i eth0 -w /tmp/cap.pcap 'tcp port 80'      # Ctrl-C to stop
tshark -r /tmp/cap.pcap -Y http                      # read the file, display HTTP only
```

- `-i eth0` chooses the interface; `-c 20` stops after 20 packets.
- `-f "..."` is a **capture filter** (BPF syntax — what to record); `-Y "..."` is a **display filter**
  (what to show from what you recorded).
- With plain HTTP you will see the `GET` line and any response **in cleartext**. Repeat the same capture
  while fetching over HTTPS and the payload is unreadable TLS — the whole point of encryption in
  transit, demonstrated in one command.

Capturing requires elevated privileges (you are reading everyone's traffic on the link); in the lab the
client container is given the capability to do it. Never run a capture on a network you are not
authorised to monitor.

### 9. Subnetting, worked by hand

**What/why:** you will size and split networks constantly, and you cannot always reach for a calculator.

Given `172.28.10.0/24`, split into four equal subnets.

1. Four subnets need 2 borrowed bits (2^2 = 4), so the new prefix is /24 + 2 = **/26**.
2. Host bits left = 32 − 26 = 6 → **2^6 − 2 = 62 usable hosts** each.
3. Block size in the 4th octet = 256 − 192 (the /26 mask octet) = **64**. So boundaries step 0, 64,
   128, 192:

```
172.28.10.0  /26   usable .1  – .62    broadcast .63
172.28.10.64 /26   usable .65 – .126   broadcast .127
172.28.10.128/26   usable .129– .190   broadcast .191
172.28.10.192/26   usable .193– .254   broadcast .255
```

To place an address, round its host octet down to a multiple of the block size: `.20` → subnet `.0/26`;
`.130` → subnet `.128/26`. They are in **different** subnets, so without a router between those subnets
they could not talk — which is the whole idea behind segmentation.

---

## Tools reference

| Tool | Layer / job | Key flags | One-line example |
|------|-------------|-----------|------------------|
| `ip addr` / `ip route` / `ip neigh` | L2/L3 config, routing, ARP | `-4`, `-br` (brief) | `ip -br addr` |
| `ping` | L3 reachability (ICMP) | `-c` count, `-W` timeout | `ping -c4 172.28.10.10` |
| `traceroute` | L3 path discovery | `-n` no DNS, `-I` use ICMP | `traceroute -n 172.28.10.10` |
| `nslookup` | DNS resolution (simple) | `server` arg | `nslookup web` (or `nslookup intranet.lab 172.28.10.53`) |
| `dig` | DNS resolution (detailed) | `+short`, `@server`, record type | `dig +short @172.28.10.53 intranet.lab` |
| `curl` | L7 HTTP(S) client | `-I` head, `-v` verbose, `-s` silent | `curl -I http://172.28.10.10/` |
| `wget` | L7 download | `-O-` to stdout, `-q` quiet | `wget -qO- http://web/flag.txt` |
| `ss` | local sockets | `-t`/`-u`, `-l`, `-n`, `-p` | `ss -tlnp` |
| `netstat` | local sockets (legacy) | `-t`, `-l`, `-n`, `-p` | `netstat -tlnp` |
| `tcpdump` | capture/record frames | `-i`, `-w` file, BPF filter | `tcpdump -i eth0 'tcp port 80'` |
| `tshark` | capture + decode (Wireshark CLI) | `-i`, `-r` file, `-c`, `-Y` display filter | `tshark -i eth0 -Y http` |

---

## Common pitfalls

- **Confusing the network and broadcast addresses with usable hosts.** `.0` and `.255` in a `/24` are
  not assignable; usable hosts are `.1`–`.254`. Forgetting the "minus 2" is the classic subnetting
  mistake.
- **Treating no `ping` reply as "host is down".** Many hosts and firewalls drop ICMP. Absence of a reply
  means "no reply", not "no host".
- **Thinking MAC addresses route across the internet.** They are local to one link; routers rewrite the
  Layer-2 header at every hop. Only the IP addresses (and ports) persist end to end.
- **Mixing up capture filters and display filters** in tcpdump/tshark. `-f`/BPF decides what is
  *recorded*; `-Y` decides what is *shown*. A display filter cannot show what you never captured.
- **Assuming HTTPS alone makes everything safe.** TLS protects data *in transit* on that link; it does
  not vouch for the site's intentions, protect data at rest, or help if you ignore a certificate
  warning.
- **Scanning or capturing beyond your own lab.** Port scanning, sniffing and traceroute against systems
  you do not own can be illegal. Everything in this module is confined to local containers for that
  reason.

---

## Detection and mitigation

Networking is where most defensive controls live. The themes you met above have concrete defences:

- **Encrypt in transit.** Prefer HTTPS, SSH, DoT/DoH and other TLS-protected protocols over their
  plaintext ancestors (HTTP, Telnet, FTP, plain DNS). This neutralises passive **sniffing**: a captured
  frame yields encrypted noise, not credentials. The lab's HTTP-vs-HTTPS capture is the demonstration.
- **Segment the network.** Split it into subnets/VLANs by trust level and filter between them (the job
  of the firewalls in Module 12). A flat network lets an attacker who compromises one host reach every
  host; segmentation contains the blast radius and gives you chokepoints to monitor.
- **Shrink the attack surface.** Audit listeners (`ss -tlnp`) and close or firewall services that do
  not need to be exposed. Every open port is something to defend; the ones nobody remembers are the
  ones that get exploited.
- **Harden Layer 2.** ARP spoofing and rogue DHCP work because those protocols are unauthenticated.
  Switch features such as Dynamic ARP Inspection and DHCP Snooping, plus port security, blunt them on
  managed switches.
- **Monitor the traffic.** Network sensors (IDS/IPS like Suricata or Zeek), NetFlow, and DNS logging
  turn the packets you learned to read into detections — unusual beaconing, DNS to rare domains,
  connections to unexpected ports. You cannot detect what you do not observe.
- **Baseline normal.** Knowing what *should* be talking to what — which hosts, which ports, which names
  — is what lets a change stand out. The diagnostic commands here are also your baselining tools.

The attacker's reconnaissance (enumerate hosts, map open ports, read plaintext, forge replies) and the
defender's hygiene (inventory listeners, encrypt, segment, monitor) are the same knowledge pointed in
opposite directions.

---

## Key takeaways

- Networks are built in **layers**; OSI gives the vocabulary (L2/L3/L4/L7) and TCP/IP gives the actual
  four-layer stack. **Encapsulation** wraps each layer's data in the next layer's header.
- A **MAC address** is local (Layer 2); an **IP address** is global (Layer 3). **ARP** maps one to the
  other on the local link and is unauthenticated — the root of spoofing.
- **Subnetting** is bit arithmetic: host bits → address count, usable hosts (minus 2), network and
  broadcast addresses. Know the `/24`–`/30` masks and the block-size trick cold. Private ranges
  (RFC 1918) are not internet-routable and rely on **NAT**.
- **TCP** is reliable and connection-oriented (three-way handshake: SYN, SYN-ACK, ACK); **UDP** is fast
  and best-effort. **Ports** and the **socket four-tuple** identify each conversation.
- **DNS, HTTP/HTTPS, DHCP and ICMP** are the application-layer protocols you will meet daily; **switches
  (L2), routers (L3), default gateways and NAT** move data between hosts and networks.
- The core tools — `ip`, `ping`, `traceroute`, `dig`/`nslookup`, `curl`, `ss`, `tcpdump`/`tshark` —
  let you observe every one of these layers directly.
- Security follows from the plumbing: **attack surface** is listening ports, **sniffing** beats
  plaintext, **spoofing** beats unauthenticated protocols, and **segmentation + encryption + monitoring**
  are the defences.

---

## Further reading

Public references only:

- RFC 791 (IPv4), RFC 793 (TCP), RFC 768 (UDP), RFC 826 (ARP), RFC 792 (ICMP): <https://www.rfc-editor.org/>
- RFC 1918 — Address Allocation for Private Internets: <https://www.rfc-editor.org/rfc/rfc1918>
- RFC 4632 — Classless Inter-Domain Routing (CIDR): <https://www.rfc-editor.org/rfc/rfc4632>
- RFC 1034 / 1035 (DNS), RFC 2131 (DHCP), RFC 9110 (HTTP semantics): <https://www.rfc-editor.org/>
- RFC 4291 — IPv6 Addressing Architecture: <https://www.rfc-editor.org/rfc/rfc4291>
- The TCP/IP Guide (free online book) — <http://www.tcpipguide.com/>
- Wireshark User's Guide and sample captures: <https://www.wireshark.org/docs/> and
  <https://wiki.wireshark.org/SampleCaptures>
- `tcpdump` manual and filter syntax (`man pcap-filter`): <https://www.tcpdump.org/manpages/>
- iproute2 (`man ip`, `man ss`), and `man dig` for the DNS tooling.
- Cloudflare Learning Center — accessible explainers on DNS, TCP/IP, NAT: <https://www.cloudflare.com/learning/>
- MITRE ATT&CK — networking-relevant techniques: *Network Sniffing* (T1040), *Adversary-in-the-Middle:
  ARP Cache Poisoning* (T1557.002), *Network Service Discovery* (T1046), *Remote System Discovery*
  (T1018): <https://attack.mitre.org/>
