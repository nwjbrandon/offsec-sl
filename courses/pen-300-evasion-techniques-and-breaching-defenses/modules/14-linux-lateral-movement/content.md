# Linux Lateral Movement

Course: PEN-300, Module 14 · Level 300 · Follows Module 13 (Windows lateral movement) and precedes
Module 15 (Microsoft SQL attacks). Assumes you have landed and worked a Linux foothold already —
Module 09 (Linux post-exploitation) taught you situational awareness, credential/secret harvesting and
persistence *on* a single host. This module is the next move: using what you harvested there to reach
the *next* host, and the host after that, across a segmented Linux estate — and then building the
telemetry that catches the whole chain.

Where Module 13 moved laterally through Windows trust (SMB, PsExec, Kerberos, pass-the-hash), Linux
lateral movement is overwhelmingly a story about **SSH**: reused private keys, forwarded agents,
jump-host chaining, and one SSH session tunnelling many others. The protocol is encrypted,
expected, and usually allowed through the very segmentation that is supposed to contain you — which is
exactly why it is the attacker's favourite highway and the defender's hardest lane to police. This
module teaches the offence and the defence as one loop. PEN-300 is a detection-aware course, so the
back half is **build-then-detect**: you build a three-host pivot chain on a private network you own,
then build the auth-log review, live SSH-session monitoring and flow/conntrack analysis that would have
exposed every hop.

**Everything here runs on a private Docker network of two or three containers you build and own, from a
pinned `debian:12.8-slim` base running real `sshd`.** Nothing is attacked: you are `root` in your own
throwaway hosts, the keys are generated fresh into your own image, the "crown-jewel" loot is obviously
fake, and both Docker networks are marked `internal` so the lab cannot reach the internet. The honest
non-reproducible piece is kernel-level **conntrack/netflow** visibility, which is network-namespace- and
capability-dependent inside containers; we lead the detection half with the userspace `ss` view that
always works and give the conntrack path as the privileged/VM option, flagged at the exact exercise.

## Learning objectives

By the end of this module you should be able to:

1. **Harvest SSH trust** from a compromised Linux host — private keys, `~/.ssh/config`, `known_hosts`,
   `authorized_keys`, agent sockets and shell history — and read it as a *map* of which accounts reach
   which hosts.
2. Move laterally by **SSH key reuse** and explain why one key authorised across many hosts collapses a
   segmented estate into a flat one.
3. Chain through jump hosts with **`ProxyJump`/`ProxyCommand`**, reach otherwise-unreachable internal
   hosts, and reason about when to use **agent forwarding** versus copying a key — including the risk
   each carries.
4. **Tunnel between hosts** with local (`-L`), remote (`-R`) and dynamic/SOCKS (`-D`) forwarding, and
   use a single SSH session as a multi-service pivot (the MITRE T1572 signature).
5. Understand **SSH multiplexing** (`ControlMaster`) both as an operator convenience and as the
   mechanism behind SSH session hijacking (T1563.001).
6. For every technique above, **build the detection**: verbose-auth-log review of accepted-publickey
   events and key fingerprints, live session/relay detection with `ss`/`conntrack`, and the
   segmentation and key-hygiene mitigations — each mapped to its MITRE ATT&CK ID (T1021.004, T1572,
   T1563.001, T1552.004, T1550.003/.001).

## Background

### Lateral movement is a graph problem

Post-exploitation on one host (Module 09) asks *where am I and what can I take*. Lateral movement asks
*where can what I took take me next*. The useful mental model is a directed graph: nodes are
`user@host`, and an edge `A → B` exists whenever the credential material you hold for `A` also
authenticates to `B`. Your job is to discover and walk edges from your foothold to the objective;
the defender's job is to make sure the graph is sparse, and to see you when you traverse an edge.

```
        ops-foothold (you)                  web-dmz                     db-internal
        172.28.0.10                         172.28.0.20 / 172.29.0.20   172.29.0.30
   ┌──────────────────┐   key reuse    ┌──────────────────┐  key reuse ┌──────────────────┐
   │ harvested key +   │  (T1021.004)  │ dual-homed relay  │ (T1021.004)│  crown jewels     │
   │ ~/.ssh/config     │──────────────▶│ edge + internal   │───────────▶│  only reachable   │
   │ maps the network  │               │ AllowTcpForwarding│            │  via web-dmz      │
   └──────────────────┘               └──────────────────┘            └──────────────────┘
        edge net (172.28.0.0/24)  ────────────┘  └──────── internal net (172.29.0.0/24)
                                        (you cannot reach db-internal directly)
```

The segmentation is the whole point: `ops-foothold` sits only on the edge network and **cannot route to
`db-internal` at all**. The only way to the objective is *through* `web-dmz`, which is dual-homed. Every
technique in this module is a different way to turn that one reachable hop into a path to the
unreachable one — and every one of them rides SSH.

### Why SSH is the Linux lateral-movement highway

- **It is already there and already allowed.** `sshd` is the standard Linux remote-management service;
  firewalls and segmentation are built to permit it between management zones. You rarely have to open a
  port — you borrow one that is open and trusted.
- **It authenticates with material you harvest, not a password you crack.** Public-key auth means a
  stolen private key (or a forwarded agent) is a *complete* credential. No cracking, no brute force, no
  password-spray noise.
- **It encrypts everything, including what you tunnel through it.** A defender watching the wire sees
  one TLS-like SSH flow; whether that flow carries an interactive shell or a SOCKS proxy relaying scans
  to a dozen internal hosts is invisible without endpoint telemetry. This is exactly what MITRE calls
  Protocol Tunnelling (T1572), and SSH is its most convenient vehicle on Linux.
- **It composes.** `ProxyJump`, agent forwarding and port forwarding are *designed* to chain through
  bastions. The same features that let a legitimate engineer reach a database behind a jump box let you
  reach it too — with a harvested key.

### Trust artefacts are a network map

Before you can walk an edge you have to know it exists. The highest-value reads on a fresh Linux
foothold are not the secrets themselves but the files that *describe the trust*:

```
~/.ssh/id_*            private keys  -> an edge to every host that authorises the matching pubkey
~/.ssh/authorized_keys which keys can log in AS this user here (who can reach you)
~/.ssh/config          Host aliases, HostName, User, ProxyJump  -> a labelled diagram of the estate
~/.ssh/known_hosts     every host this account has SSHed to (T1018 remote-system discovery)
~/.bash_history        `ssh user@host`, `scp ... host:` -> edges actually used, with usernames
agent socket + ssh-add -l  keys loaded in a running agent -> usable edges with no key file to steal
```

`known_hosts` alone is a reconnaissance goldmine: it enumerates hosts the account has reached (even when
hashed, it confirms *that* edges exist). `~/.ssh/config` is better still — it often spells out the jump
topology (`ProxyJump bastion`) and the exact `user@host` to use. In the lab, the foothold's
`~/.ssh/config` literally documents that `db-internal` sits behind `web-dmz`; harvesting it *is* the
recon.

### Key reuse collapses segmentation

The single most common Linux lateral-movement enabler is one private key authorised on many hosts —
a deploy key, a backup key, an "ansible" key pushed to a fleet. Segmentation assumes an attacker who
reaches `web-dmz` still cannot authenticate to `db-internal`; key reuse breaks that assumption, because
the key you lifted from the foothold is in `db-internal`'s `authorized_keys` too. The network is still
segmented at layer 3 (you cannot route to it directly) but *flat* at the trust layer (your one key opens
it) — so you only need a forwarding path, not a second credential.

### The one honest non-reproducible piece: kernel flow visibility

The detection half uses three lenses. Two are pure userspace and run in the ordinary container:
**verbose SSH auth logs** and **`ss` socket state**. The third, **conntrack / netflow**, is the honest
caveat. The kernel connection-tracking table is per-network-namespace and reading or manipulating it
needs the `conntrack` tool plus `CAP_NET_ADMIN` and the host's `nf_conntrack` module loaded — none of
which a default, unprivileged container has. Docker's own NAT conntrack lives in the *host* namespace,
not yours. So the lab leads with `ss` (always works, shows every established hop and every forwarded
listener) and treats conntrack/netflow as the privileged path you run on a disposable VM you own, or
approximate from the host side. This mirrors the auditd caveat from Module 09: the userspace detections
are faithful and reproducible; the kernel-level one is real but environment-dependent, and we say so at
the exercise rather than pretending a container is a production sensor.

A second small caveat: a bare container has no `rsyslog`/`journald` wired to `sshd`, so the lab runs
`sshd` with `-E /var/log/auth.log` to produce a real, parseable auth log. On a production host those
identical lines land in `/var/log/auth.log` (Debian/Ubuntu) or `/var/log/secure` (RHEL) via syslog, or
in the journal (`journalctl -u ssh`). The content you parse is the same; only the plumbing differs.

## Technique walkthroughs

Each technique states **what** it does, **why it works**, the commands, the **expected artefact** on the
defender's side, and the 300-level honesty about its limits. Commands run as the operator from
`ops-foothold` unless noted; the harvested account is `deploy`.

### 1. Harvesting SSH trust (building the edge list)

**What.** Collect, from a foothold, every artefact that describes which accounts reach which hosts, and
turn it into an edge list before you move.

**Why it works.** None of it needs exploitation: `~/.ssh` is user-readable to its owner, and you are (or
can become) that user. The files exist precisely so that automation and engineers can move between
hosts without re-authenticating — which is the capability you are inheriting.

```bash
# the account's own trust material
ls -la ~/.ssh
cat ~/.ssh/config                       # Host/HostName/User/ProxyJump -> the labelled map
cat ~/.ssh/known_hosts                   # hosts this account has reached (T1018)
cat ~/.ssh/authorized_keys               # who can log in AS this user, here
find / -name 'id_*' ! -name '*.pub' 2>/dev/null   # private keys anywhere on the box (T1552.004)

# a live agent is better than a key file: no file to copy, use is transparent
echo "$SSH_AUTH_SOCK"; ssh-add -l 2>/dev/null     # keys loaded in a reachable agent

# what edges were actually used, with usernames
grep -E '\bssh\b|\bscp\b|\bsftp\b' ~/.bash_history /home/*/.bash_history 2>/dev/null
```

**Expected artefact.** Reads only — no file changes. On the foothold this is nearly invisible to FIM;
the giveaway appears later, when you *use* the harvested key and `sshd` on the next host logs an
accepted publickey from an unexpected source.

**Limit / honesty.** Harvesting tells you an edge probably exists; it does not prove the key is still
authorised or the host still reachable. A passphrase-protected key you cannot unlock is a dead edge
unless its agent is already loaded.

### 2. SSH key reuse across hosts

**What.** Authenticate to the next host with a private key you harvested from the current one.

**Why it works.** `sshd` authorises any key whose public half is in the target user's
`authorized_keys`. A reused deploy/backup/ansible key is in many hosts' `authorized_keys`, so one stolen
key is many edges. This is MITRE T1021.004 (Remote Services: SSH), enabled by T1552.004 (unsecured
private key).

```bash
# use the harvested key explicitly; -i selects it, IdentitiesOnly stops the agent guessing
ssh -i ~/.ssh/id_ed25519 -o IdentitiesOnly=yes deploy@172.28.0.20      # -> web-dmz
# on web-dmz, prove the SAME key is authorised onward
cat ~/.ssh/authorized_keys        # contains the same pubkey -> db-internal will accept it too
```

**Expected artefact.** `sshd` on the destination logs `Accepted publickey for deploy from <src> ... ED25519 SHA256:<fp>`
(with `LogLevel VERBOSE`). The **key fingerprint** and **source IP** are the detection handles:
the same fingerprint authenticating a human engineer *and* a lateral hop, or a login whose source is
another server rather than a workstation.

**Limit / honesty.** You only inherit the access the key was granted. A key authorised with
`command="..."`/`restrict` options in `authorized_keys` may give you a single forced command, not a
shell. Key reuse is powerful only to the extent the admins were sloppy.

### 3. Jump-host chaining with ProxyJump / ProxyCommand

**What.** Reach a host you cannot route to by transparently tunnelling the SSH connection through a host
you can — a jump/bastion hop.

**Why it works.** `-J`/`ProxyJump` opens a connection to the jump host and then, *over that connection*,
opens a second SSH connection to the final target, forwarding the inner session through the outer one.
Layer-3 segmentation is irrelevant because the inner connection originates *from the jump host*, which
can route to the target.

```bash
# one-shot, explicit chain: foothold -> web-dmz -> db-internal
ssh -J deploy@172.28.0.20 deploy@172.29.0.30 'id; hostname; cat ~/loot/*.csv'

# the pre-planted ~/.ssh/config makes it a one-liner (ProxyJump baked in):
ssh db-internal 'hostname'          # resolves Host db-internal -> ProxyJump web-dmz automatically

# the older, equivalent ProxyCommand form (works on ancient clients / with netcat):
ssh -o ProxyCommand='ssh -W %h:%p deploy@172.28.0.20' deploy@172.29.0.30
```

**Expected artefact.** *Two* correlated auth events: an `Accepted publickey` on `web-dmz` sourced from
the foothold, immediately followed by one on `db-internal` **sourced from `web-dmz`'s internal IP**
(172.29.0.20), not from any workstation. That "login to the crown-jewel host came from the DMZ relay"
pattern is the clearest lateral-movement signature in the module.

**Limit / honesty.** The jump host needs `AllowTcpForwarding` (default `yes`). If a hardened bastion
sets `AllowTcpForwarding no` and permits only an interactive shell, `-J`/`-W` fails and you fall back to
hopping manually (`ssh` *from* the jump host's own shell), which is louder and leaves a shell session on
the relay.

### 4. Agent forwarding (and why it is dangerous)

**What.** Forward your local SSH agent through a connection so the *next* hop can authenticate with your
keys without the private key ever being written to the intermediate host.

**Why it works.** With `-A`, `sshd` on the jump host exposes a forwarded agent socket; onward `ssh`
commands run there use *your* agent to sign challenges. You keep the key off the relay (good opsec
against a relay you distrust) — but anyone who is root on that relay can **use your forwarded agent for
as long as your session is open** (a key-abuse edge, T1550.001-adjacent).

```bash
# load the key into an agent locally, then forward it as you jump
eval "$(ssh-agent -s)"; ssh-add ~/.ssh/id_ed25519
ssh -A deploy@172.28.0.20              # on web-dmz:
#   echo $SSH_AUTH_SOCK                 -> /tmp/ssh-XXXX/agent.NNN  (your forwarded agent)
#   ssh deploy@172.29.0.30 hostname     -> authenticates with YOUR key, no key file on web-dmz
```

**Expected artefact.** A forwarded-agent socket under `/tmp/ssh-*/agent.*` owned by your session user on
the relay, and onward logins whose timing nests inside your relay session. `ss`/process inspection on
the relay shows the child `ssh` to the internal host parented by your login shell.

**Limit / honesty.** Forwarding the agent *to a host you do not trust* hands that host's root a window to
impersonate you everywhere your key is authorised. The operator-safe default is **not** to forward the
agent to a relay you just compromised — use `-J` (which forwards the *connection*, not the agent) or
copy a scoped key instead. Teach yourself the risk in both directions.

### 5. Port forwarding: local (-L), remote (-R), dynamic (-D)

**What.** Carry arbitrary TCP connections between hosts inside the SSH session: a local forward exposes
a *remote* service on your loopback, a remote forward exposes a *local* service on the remote loopback,
and a dynamic forward turns the session into a SOCKS proxy for *any* destination the far end can reach.

**Why it works.** Once authenticated, SSH will relay TCP channels in either direction. The tunnel is
inside the encrypted session, so one SSH flow can carry many logical connections — MITRE Protocol
Tunnelling (T1572) and internal proxy (T1090.001).

```bash
# -L local forward: reach db-internal's web service via the relay, bound to your loopback
ssh -fN -L 8000:172.29.0.30:8000 deploy@172.28.0.20
curl http://127.0.0.1:8000/                    # you just read a service you cannot route to

# -D dynamic SOCKS proxy: one tunnel, ANY internal destination
ssh -fN -D 1080 deploy@172.28.0.20
curl --socks5-hostname 127.0.0.1:1080 http://db-internal:8000/     # DNS + routing happen on the relay
# proxychains/nmap can ride the same :1080 to sweep the whole internal net through one SSH flow

# -R remote forward: expose something on YOUR side back to the remote host (e.g. a handler)
ssh -fN -R 9001:127.0.0.1:9001 deploy@172.28.0.20
```

**Expected artefact.** On the relay, `ss -tnp` shows the inbound SSH plus outbound connections to the
internal service it is relaying; a `-D` pivot shows one SSH session fanning out to *many* internal
destinations — a one-to-many pattern no interactive session produces. Locally, a forwarded listener
appears on `127.0.0.1:8000`/`:1080` owned by `ssh`.

**Limit / honesty.** Forwarding needs `AllowTcpForwarding yes` on the relay. A `-D` sweep through one
tunnel is efficient but bursty and distinctive on flow data; "one source talking to twenty internal
hosts over one SSH session" is a textbook pivot signature if anyone is looking at netflow.

### 6. SSH multiplexing and session hijacking (ControlMaster)

**What.** `ControlMaster` lets multiple SSH sessions share one authenticated TCP connection via a
control socket. As an operator it is a speed/opsec win (one auth event, many sessions); as an attacker
on a shared host it is a hijack primitive — if an engineer's control socket is readable, you can open
new sessions *as them* with no credential at all (MITRE T1563.001, SSH hijacking).

**Why it works.** The control socket is a live, already-authenticated channel. `ssh -S <socket>` or any
`ssh` that matches the `ControlPath` reuses it, inheriting the authentication without re-signing.

```bash
# operator convenience: one master, reused by subsequent sessions (one auth event in the log)
ssh -M -S /tmp/cm-%r@%h:%p -o ControlPersist=600 deploy@172.28.0.20 true
ssh -S /tmp/cm-%r@%h:%p deploy@172.28.0.20 'hostname'      # reuses the master, no new auth

# hijack shape: an existing, world-/group-readable control socket left by another user
ls -la /tmp/ssh-* /home/*/.ssh/cm-* 2>/dev/null            # find a control socket you can reach
ssh -S <their-control-socket> any 'id'                     # ride their authenticated session
```

**Expected artefact.** *Fewer* auth events than sessions (multiplexing hides reuse from the auth log —
itself a detection gap worth noting), a `ControlPath` socket under `/tmp` or `~/.ssh/`, and onward
activity with no matching `Accepted publickey`. Detection leans on socket ownership/permissions and on
process-tree anomalies rather than the auth log.

**Limit / honesty.** Hijacking needs the victim's control socket to be *reachable and permissioned* for
you (same host, readable path) and the master still alive (`ControlPersist`). It is situational, not
universal — but it is the reason `ControlPath` belongs under a `0700`, per-user directory, never a
world-readable `/tmp` path.

### 7. Living-off-the-land alternatives

**What.** When `ssh` is unavailable or you want a non-SSH tunnel, relay TCP with binaries already
present.

**Why it works.** General-purpose networking tools can forward ports as well as `ssh` can, and blend
into admin activity (ties to the LOTL theme from Module 09).

```bash
socat TCP-LISTEN:8000,fork,reuseaddr TCP:172.29.0.30:8000   # socat port relay on the pivot
# pure-bash TCP to a reachable internal port (no tooling dropped):
exec 3<>/dev/tcp/172.29.0.30/8000; printf 'GET / HTTP/1.0\r\n\r\n' >&3; cat <&3
```

**Expected artefact.** `socat`/`bash` holding both an inbound and an outbound TCP socket on the relay
(the same relay fingerprint `ss` shows for SSH forwards), and an anomalous parent/child (a service
account running `socat` or a bash with `/dev/tcp`).

**Limit / honesty.** These are unencrypted and lose SSH's authentication and confidentiality; they are
fallbacks, not the primary path, and are at least as detectable at the socket level.

## Tools reference

Everything is a stock Debian 12 / OpenSSH binary except `conntrack` (installed in the image; needs
privilege to be useful). Pin and record the OpenSSH version you test with.

| Tool | Purpose | One-line example |
|------|---------|------------------|
| `ssh` | The whole toolkit: auth, `-J`, `-L`/`-R`/`-D`, `-A`, `-M` | `ssh -J deploy@relay deploy@target id` |
| `scp` / `sftp` | Move harvested keys/loot over the same trust | `scp -i key loot deploy@relay:/tmp/` |
| `ssh-agent` / `ssh-add` | Hold keys; `-l` lists loaded keys (usable edges) | `ssh-add -l` |
| `ssh-keygen` | Inspect/manage keys; `-lf` prints a fingerprint | `ssh-keygen -lf key.pub` |
| `~/.ssh/config` | ProxyJump topology, per-host user/key | `Host db\n ProxyJump web-dmz` |
| `curl --socks5-hostname` | Drive traffic through a `-D` SOCKS tunnel (no proxychains needed) | `curl --socks5-hostname 127.0.0.1:1080 http://db:8000/` |
| `proxychains4` | Force arbitrary tools through a SOCKS pivot | `proxychains4 nmap -sT db-internal` |
| `socat` | Non-SSH TCP relay (LOTL fallback) | `socat TCP-LISTEN:8000,fork TCP:db:8000` |
| `ss` | Socket state — the always-works pivot/forward detector | `ss -tnp state established` |
| `conntrack` | Kernel flow table (privileged/VM only) | `conntrack -L -p tcp --dport 22` |
| `grep`/`awk` on `auth.log` | Accepted-publickey + fingerprint + source review | `grep 'Accepted publickey' /var/log/auth.log` |
| `last` / `lastlog` | Session history per account | `last -a` |

## Common pitfalls

- **Moving before you map.** Firing `ssh` at every host you can think of generates failed-auth noise and
  tips your hand. Harvest `~/.ssh/config`, `known_hosts` and history first, build the edge list, then
  make the minimum number of authenticated hops.
- **Forwarding your agent to a box you just popped.** `-A` to an untrusted relay lets its root reuse
  your key everywhere it is authorised, for the life of the session. Prefer `-J` (forwards the
  connection, not the agent) or a scoped key.
- **Assuming you can route to the internal host.** From the foothold you *cannot* reach `db-internal`
  directly — it is on a network you are not attached to. `ping`/direct `ssh` will just hang. The whole
  module is about going *through* `web-dmz`.
- **Host-key prompts breaking scripts.** First contact prompts for the unknown host key. The lab's
  planted `~/.ssh/config` sets `StrictHostKeyChecking accept-new`; on a real engagement decide
  consciously (accept-new is convenient but means you are not verifying the host).
- **Leaving tunnels and masters running.** `-fN` forwards and `ControlPersist` masters linger in the
  background and keep a detectable socket open. Track them (`ss -tnp`, `ssh -O exit`) and tear them down.
- **Treating multiplexing as free stealth.** Reusing a master hides *auth* events, but the control
  socket, the sockets, and the process tree are all still visible — you traded one artefact for others.
- **Expecting conntrack to work in the container.** It needs `CAP_NET_ADMIN` and host modules; in the
  default container use `ss`. Do the conntrack exercise on a VM you own.

## Key takeaways

- Linux lateral movement is a **graph walk over SSH trust**: nodes are `user@host`, edges are reusable
  credentials, and your harvested `~/.ssh` material *is* the map (keys, `config`, `known_hosts`,
  history, agent).
- **Key reuse** flattens a segmented estate at the trust layer even when layer-3 segmentation holds — so
  you still need a *path*, which is what forwarding gives you.
- **`ProxyJump`** reaches unroutable hosts by originating the inner connection from the relay; it is the
  clean default. **Agent forwarding** keeps keys off the relay but exposes them to its root — use it
  deliberately, not reflexively.
- **Port forwarding** (`-L`/`-R`/`-D`) turns one SSH session into a multi-service tunnel; a `-D` SOCKS
  pivot relaying one source to many internal hosts is the archetypal T1572 signature.
- **Multiplexing** is an operator convenience and a hijack primitive; the control socket's location and
  permissions decide which.
- The defender's three lenses are **verbose auth logs** (accepted-publickey, fingerprint, source),
  **live socket state** (`ss` relay/forward fingerprint), and **flow/conntrack** (one-to-many pivot) —
  the first two reproducible in a container, the third a VM/privileged add-on.

## Further reading

- MITRE ATT&CK — T1021.004 (Remote Services: SSH), T1572 (Protocol Tunnelling), T1090/T1090.001
  (Proxy / Internal Proxy), T1563.001 (Remote Service Session Hijacking: SSH Hijacking), T1552.004
  (Unsecured Credentials: Private Keys), T1550.001/.003 (Use Alternate Authentication Material):
  https://attack.mitre.org/techniques/T1021/004/ and the linked pages.
- OpenSSH manuals: `ssh(1)` (especially `-J`, `-L`, `-R`, `-D`, `-A`, `-M`/`-S`), `ssh_config(5)`
  (`ProxyJump`, `ProxyCommand`, `ControlMaster`, `ControlPath`, `ForwardAgent`), `sshd_config(5)`
  (`AllowTcpForwarding`, `AllowAgentForwarding`, `AuthorizedKeysFile`, `Match`), `authorized_keys` format
  in `sshd(8)`. https://man.openbsd.org/ssh
- OpenSSH agent-forwarding and multiplexing security notes; the general guidance to prefer `ProxyJump`
  over agent forwarding to untrusted hosts.
- `ss(8)` and the iproute2 documentation; the Linux `conntrack-tools` documentation
  (`conntrack(8)`) for the kernel flow table: https://conntrack-tools.netfilter.org/
- NIST SP 800-204 / common guidance on SSH key management (centralised CA, short-lived certificates,
  `AuthorizedKeysCommand`) and on network segmentation and egress/east-west controls.

## Detection and mitigation

The build-then-detect half, written as the deliverable you hand a blue team: for each hop you built,
the telemetry that catches it, the specific review/command that surfaces it, and the MITRE ATT&CK ID.
Lead with the detections that work *inside the ordinary container* (auth-log review, `ss` socket state);
conntrack/netflow is last because of the capability/namespace caveat.

### Verbose SSH auth-log review (works in-container, no privilege)

With `LogLevel VERBOSE`, every `sshd` login records the authenticating **key fingerprint** and the
**source IP**. That turns the attacker's edges into named events. `lab/scripts/detect-ssh.sh` parses the
log on each host and flags the lateral-movement tells:

```bash
# accepted key logins, with source and fingerprint
grep 'Accepted publickey' /var/log/auth.log
# -> Accepted publickey for deploy from 172.29.0.20 port 51022 ssh2: ED25519 SHA256:<fp>
#    (a login to db-internal SOURCED FROM the web-dmz relay IP = a pivot, not a workstation)

# the same fingerprint authenticating many accounts/hosts = a reused key (collapse the estate)
grep -oE 'SHA256:[A-Za-z0-9+/=]+' /var/log/auth.log | sort | uniq -c
```

Detection logic, mapped:

| Signal | What it catches | ATT&CK |
|--------|-----------------|--------|
| `Accepted publickey ... from <server-IP>` | a login whose **source is another server** (relay), not a user net | T1021.004 |
| one key **fingerprint** accepted across many hosts/users | **key reuse** | T1021.004 + T1552.004 |
| two accepted logins seconds apart, second sourced from the first host | a **ProxyJump chain** | T1021.004 |
| sessions with **no** matching `Accepted publickey` | **multiplexing reuse / hijack** (auth-log gap) | T1563.001 |

Forward these logs off-host immediately; a reused-key fingerprint seen across the fleet is only obvious
when all hosts' logs are in one place.

### Live session & relay detection with `ss` (works in-container, no privilege)

A pivot host is, by definition, holding an **inbound** SSH session and an **outbound** connection it is
relaying — the dual-socket fingerprint. `lab/scripts/detect-pivot.sh` reads it from `ss`:

```bash
ss -tnp state established                      # established TCP with owning process
# on web-dmz during a pivot you see BOTH:
#   inbound   172.28.0.10:* -> 172.28.0.20:22      (foothold -> relay, sshd child)
#   outbound  172.29.0.20:* -> 172.29.0.30:22/8000 (relay -> internal target)
ss -ltnp | grep -E '127.0.0.1:(1080|8000)'     # local forwards/SOCKS listeners owned by ssh
```

The decisive patterns: a single host with **both** an inbound and an outbound SSH leg (a relay); one SSH
session fanning out to **many** internal destinations (`-D` SOCKS pivot, T1572/T1090.001); and
loopback-bound forwarded listeners (`:1080`, `:8000`) owned by `ssh`. None of this needs privilege —
`ss -tnp` reads `/proc`.

### Flow / conntrack review (requires CAP_NET_ADMIN or a VM — the honest caveat)

Conntrack/netflow sees the pivot from the *network's* side: one source opening SSH to a relay, the relay
opening sessions deeper in, and a fan-out pattern on a `-D` sweep. But per Background the conntrack table
is per-netns and needs `CAP_NET_ADMIN` plus host `nf_conntrack` — not present in the default container.
Run this on a disposable VM you own (or from the Docker host), e.g.:

```bash
# (VM / privileged) watch SSH flows and the relay fan-out
conntrack -L -p tcp --dport 22
conntrack -E -p tcp                 # live events: foothold->relay then relay->internal, correlated
```

In the lab the reproducible stand-in is `ss` above; conntrack is the "what a real east-west sensor would
show" extension, flagged as VM-only so you are honest in the report about where the telemetry actually
comes from.

### Mitigations

- **Manage SSH keys centrally; kill reuse.** Move to an SSH certificate authority with short-lived,
  scoped certificates, or `AuthorizedKeysCommand` backed by a central store, so a harvested static key
  (T1552.004) is not a durable fleet-wide credential (T1021.004). Audit `authorized_keys` across hosts
  for the same pubkey appearing everywhere.
- **Constrain forwarding on relays.** Set `AllowTcpForwarding no` and `AllowAgentForwarding no` on hosts
  that have no business being pivots; use `Match` blocks to allow forwarding only where a bastion
  genuinely needs it. This directly blunts `-L/-R/-D` (T1572) and agent abuse (T1550.001).
- **Harden the bastion pattern.** A real jump host forces commands or a restricted shell, disables
  forwarding except what it must proxy, and logs centrally — so `ProxyJump` through it is *recorded*,
  and a free interactive relay is not available to an attacker who lands on it.
- **Fix multiplexing hygiene.** Keep `ControlPath` under a per-user `0700` directory, never a
  world-readable `/tmp` path, to remove the SSH-hijack primitive (T1563.001); prefer bounded
  `ControlPersist`.
- **Log verbosely and forward.** `LogLevel VERBOSE` on every `sshd` (captures key fingerprints), shipped
  to a SIEM, so reused-key fingerprints and relay-sourced logins are visible estate-wide and local
  tampering cannot erase them.
- **Alert on the behaviour, not just the auth.** Hunt for a host holding both inbound and outbound SSH
  (a relay), for one source talking to many internal hosts over one session (SOCKS pivot), and for
  server-to-server SSH where only user-to-server was expected. Enforce east-west segmentation and egress
  control so a compromised DMZ host simply cannot route to the crown-jewel network in the first place —
  the control that makes the whole chain impossible rather than merely visible.

The through-line for the report: Linux lateral movement is SSH trust-graph traversal, so the defender
who **centralises key management, constrains forwarding, and correlates relay-sourced/reused-key logins
across forwarded logs** catches every hop in this module — while the operator's durable advantage is
that a single reused key plus one permitted SSH flow turns a segmented network into a flat one.
