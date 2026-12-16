# Lab: Networking Fundamentals

Course: SEC-100 (Cybersecurity Essentials) · Module 10 · Level 100

## Goal

Explore a small local network with the standard diagnostic tools. You will map your own addressing,
reach other hosts and read the ARP table, resolve a name through a DNS server, retrieve planted flags
over HTTP, discover an unexpected service by listing sockets, do a subnetting calculation by hand, and
finally capture live traffic to see — with your own eyes — that plain HTTP crosses the wire in
cleartext.

The whole lab is three Docker containers on one private bridge network. **Nothing is published to your
host and nothing outside Docker is ever contacted.** You do all the work from inside the `client`
container. Do not point any of these tools at a host you do not own.

There are **five flags** to collect, plus two exercises whose success is a correct calculation /
observation rather than a flag string.

## Requirements

- Docker with the Compose plugin (`docker compose version`).
- ~1 GB free disk and ~500 MB RAM for the three small containers.
- A terminal. After the images build, the lab needs no internet access.

Everything you need to solve these exercises is in `content.md` plus the hints below. You do **not**
need the answers file.

## Topology

```
                      Docker bridge  m10-labnet  =  172.28.10.0/24   (gateway .1)
   ┌──────────────────────────────────────────────────────────────────────────┐
   │                                                                            │
   │   ┌───────────────┐      ┌───────────────┐      ┌───────────────────────┐ │
   │   │  client        │      │  dns           │      │  web                   │ │
   │   │  172.28.10.20  │      │  172.28.10.53  │      │  172.28.10.10          │ │
   │   │  toolbox:      │      │  dnsmasq       │      │  nginx :80  (flags)    │ │
   │   │  ip ping dig   │      │  intranet.lab  │      │  nginx :8080 (hidden)  │ │
   │   │  curl ss tshark│      │  A + TXT       │      │                        │ │
   │   └───────┬───────┘      └───────────────┘      └───────────────────────┘ │
   │           │  you exec in here                                              │
   └───────────┼────────────────────────────────────────────────────────────┘
       docker compose exec client bash
```

## Setup

From this `lab/` directory:

```bash
docker compose up -d --build        # build the three images and start the network
docker compose exec client bash     # drop into the client toolbox
```

You should land at a `root@client:/#` prompt. Confirm the lab is alive:

```bash
ping -c1 172.28.10.10 && echo "web reachable"
```

A couple of exercises ask you to look at the **web** container directly. Open a second terminal for
that when needed:

```bash
docker compose exec web sh          # a shell on the web server
```

To reset the lab to a pristine state at any time:

```bash
docker compose down && docker compose up -d --build
```

---

## Exercises

Work in order; the last one combines several skills. Record each flag as you go.

### Exercise 1 — Know where you are (easy)

Before touching anything else, establish your own position on the network.

- **Task:** from the `client`, determine (a) your own IPv4 address and CIDR prefix, (b) your subnet
  mask in dotted-decimal, (c) the network address and broadcast address of your subnet, and (d) the
  IP address of your default gateway.
- **Hint:** `ip -4 addr show eth0` and `ip route`. The prefix after the `/` tells you the mask; the
  content section "Find your own addressing" walks through converting it.
- **Success:** you can state all four values. (You should find you are on a `/24`; the gateway is the
  `.1` of your subnet.)

### Exercise 2 — Reach the neighbours and read the ARP table (easy)

Confirm the other two hosts are alive and capture their link-layer identities.

- **Task:** ping both the web server and the DNS server, then display your neighbour (ARP) table and
  record the **MAC address** your host has learned for each of them.
- **Hint:** `ping -c1 <ip>` populates the cache; `ip neigh` (or `arp -n`) reads it. The MAC is the
  `lladdr` value.
- **Success:** your neighbour table shows `REACHABLE` entries with MAC addresses for both
  `172.28.10.10` and `172.28.10.53`. (The MACs are assigned at container start, so yours will differ
  from anyone else's — that is expected.)

### Exercise 3 — Retrieve a flag over HTTP (easy)

The web server hosts files over plain HTTP on port 80.

- **Task:** retrieve the file `flag.txt` from the web server, first by its **IP address** and then by
  its **name** `web` (resolved automatically by Docker's built-in DNS). Report the flag.
- **Hint:** `curl http://172.28.10.10/flag.txt` and `curl http://web/flag.txt`. Browse the index with
  `curl http://web/` to see what else is there.
- **Success:** you retrieve `FLAG{http_plaintext_retrieval}` both ways.

### Exercise 4 — Resolve a name with the DNS server (medium)

The `dns` container is authoritative for the made-up zone `intranet.lab`.

- **Task A:** query the DNS server at `172.28.10.53` for the **A record** of `intranet.lab` and report
  the IP address it returns. Confirm it points at the web server by fetching the site through that name
  (`curl http://intranet.lab/` — note you must tell your resolver about this server, or query it
  directly, since `intranet.lab` is not in Docker's built-in DNS).
- **Task B:** the zone also contains a **TXT record** at `flag.intranet.lab`. Retrieve it.
- **Hint:** `dig @172.28.10.53 intranet.lab` and `dig @172.28.10.53 flag.intranet.lab TXT`. The
  `+short` flag trims the output. `@server` forces the query to that specific DNS server.
- **Success:** the A record is `172.28.10.10`, and the TXT record is `FLAG{dns_txt_record_leak}`.

### Exercise 5 — Find the service nobody mentioned (medium)

The web server runs more than one listener.

- **Task:** on the **web** container, list the TCP sockets that are in the `LISTEN` state. You will
  find a second service on a port other than 80. Then, from the `client`, retrieve the flag that second
  service is hosting.
- **Hint:** on the web container (`docker compose exec web sh`) run `ss -tlnp`. Note the extra port.
  Back on the client, `curl http://172.28.10.10:<port>/`.
- **Success:** you identify the extra listening port and retrieve `FLAG{hidden_listener_on_8080}`.

### Exercise 6 — Subnet the lab network by hand (medium)

No tools for this one — just arithmetic. You are working with the network `172.28.10.0/24`.

- **Task A:** for `172.28.10.0/24`, state the subnet mask in dotted-decimal, the number of usable host
  addresses, the network address, and the broadcast address.
- **Task B:** split `172.28.10.0/24` into **four** equal subnets. Give the new CIDR prefix, the number
  of usable hosts per subnet, and the network address of each of the four subnets.
- **Task C:** the `client` (`.20`) and a hypothetical host at `172.28.10.130` — are they in the **same**
  one of your four subnets, or different ones? Name the subnet each belongs to.
- **Hint:** borrowed bits double the subnet count; the "block size" trick (256 − mask octet) gives the
  boundaries. The content section "Subnetting, worked by hand" is the model.
- **Success:** your four values in Task A and the four subnet addresses in Task B match the answer key,
  and you correctly place both hosts in Task C.

### Exercise 7 — Capstone: prove HTTP is cleartext with a packet capture (hard)

Combine DNS, HTTP and packet capture to demonstrate *why* plaintext protocols are dangerous.

- **Task:** start a packet capture on the `client`'s `eth0` interface, then (from a second shell on the
  client, or by backgrounding the capture) retrieve `http://172.28.10.10/secret.txt` over HTTP. In the
  captured traffic, locate the HTTP request and response and read the flag **out of the cleartext
  payload** — not by running `curl` and reading its output, but by reading the packets.
- **Hint:** two shells is easiest. In shell A: `tcpdump -i eth0 -w /tmp/cap.pcap 'tcp port 80'`. In
  shell B: `curl http://172.28.10.10/secret.txt`. Back in shell A, stop the capture (Ctrl-C) and read
  it: `tshark -r /tmp/cap.pcap -q -z follow,tcp,ascii,0`, or `tshark -r /tmp/cap.pcap -Y http`. You can
  also capture-and-decode live with `tshark -i eth0 -f "tcp port 80" -Y http`.
- **Think about:** what would this capture show if the server had used HTTPS (port 443) instead?
- **Success:** you read `FLAG{cleartext_capture_wins}` directly from the captured packet bytes, and can
  explain in one sentence why HTTPS would have prevented it.

---

## Flag checklist

| # | Exercise | Flag / deliverable |
|---|----------|--------------------|
| 1 | Know where you are | *(calculation: IP/CIDR, mask, network, broadcast, gateway)* |
| 2 | Neighbours & ARP | *(the two learned MAC addresses)* |
| 3 | Retrieve over HTTP | `FLAG{http_plaintext_retrieval}` |
| 4 | Resolve with DNS | `FLAG{dns_txt_record_leak}` (+ A record `172.28.10.10`) |
| 5 | Find the hidden service | `FLAG{hidden_listener_on_8080}` |
| 6 | Subnet by hand | *(calculation: mask, hosts, 4 subnet addresses, placement)* |
| 7 | Capstone capture | `FLAG{cleartext_capture_wins}` |

## Teardown

When you are done:

```bash
exit                         # leave the client shell (and any web shell)
docker compose down          # stop and remove all three containers and the network
# optional: reclaim disk
docker image rm sec100-m10-web:latest sec100-m10-dns:latest sec100-m10-client:latest
```

`docker compose down` leaves no state on your host — there are no volumes or bind mounts. Rebuilding
with `up -d --build` gives you a pristine lab, including freshly assigned MAC addresses.
