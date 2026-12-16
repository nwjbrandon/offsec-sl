# Lab: Active Directory enumeration from a low-priv foothold (local & legal only)

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 17 · Level 200 (OSCP)

## Goal

You have been handed one low-privileged domain account — **`stephanie` / `Summer2024!`** — on the
`corp.local` domain, the kind of foothold Modules 12–14 give you. Nothing else. Your job is to
**enumerate the entire domain from that single account** and prove you have mapped it:

- list the domain's **users and groups** and name the direct members of **Domain Admins**;
- recover two secrets that enumeration exposes — a **flag hidden in a user `description` attribute**
  and a **flag on an authenticated-readable SMB share**;
- enumerate the domain's **SPNs / service accounts**;
- load the domain into **BloodHound** and identify a concrete **privilege-escalation path from
  `stephanie` to Domain Admins**.

You do *not* attack anything here (no cracking, no ticket abuse — that is Modules 18–19). This lab is
about reading the directory correctly and completely.

Everything runs on **infrastructure you own**: a Domain Controller you stand up locally, enumerated
from your own Kali. No third-party systems, ever.

## Choosing a lab platform (be honest about resources)

Pick the lightest option that matches your hardware. All three teach the same enumeration; the flags
and the group-nesting attack path below are provisioned by **Option A**, which the worked answers use.

| Option | What it is | RAM / disk | Fidelity |
|--------|-----------|-----------|----------|
| **A. Samba-AD in Docker** (this lab's default) | One Linux container acting as a real AD DC (LDAP + Kerberos + SMB) | ~0.5 GB RAM, ~1 GB disk | High for LDAP/SMB/RPC/Kerberos/SPN enum and BloodHound node+`MemberOf` edges. **Gaps:** no GPO semantics, no Windows sessions, and SharpHound-only edges (`HasSession`, LAPS, local-admin) won't exist. |
| **B. Vagrant Windows DC + workstation** | A real Windows Server DC and a domain-joined Win10/11 client | ~8–12 GB RAM, ~60 GB disk | Faithful — this is what the exam and real engagements look like. Use it if you can spare the RAM. |
| **C. GOAD (Game of Active Directory)** | A full multi-domain vulnerable AD lab | ~24+ GB RAM, ~120 GB disk | Very high and very large. Overkill for *introductory* enumeration; excellent for Modules 18–19. |

### Option A — Samba-AD in Docker (default, lightest working substitute)

Create the three files below in this `lab/` directory, then `docker compose up -d --build`. Requires
Docker Engine (tested with **26.x**) and Docker Compose v2.

**`Dockerfile`**

```dockerfile
# Pinned base for reproducibility
FROM debian:12.8-slim

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      samba smbclient krb5-user winbind ldap-utils procps \
    && rm -rf /var/lib/apt/lists/*

COPY provision.sh /provision.sh
RUN chmod +x /provision.sh

EXPOSE 53/udp 53/tcp 88/udp 88/tcp 135 139 389 445 464 636
ENTRYPOINT ["/provision.sh"]
```

**`provision.sh`** (provisions the domain once, then runs Samba in the foreground)

```bash
#!/bin/bash
set -euo pipefail

REALM="CORP.LOCAL"
DOMAIN="CORP"
ADMINPASS="LabAdminP@ss2024!"
MARK="/var/lib/samba/.provisioned"

if [ ! -f "$MARK" ]; then
  echo "[*] Provisioning domain $REALM ..."
  rm -f /etc/samba/smb.conf
  samba-tool domain provision \
    --use-rfc2307 --realm="$REALM" --domain="$DOMAIN" \
    --server-role=dc --dns-backend=SAMBA_INTERNAL \
    --adminpass="$ADMINPASS"
  cp /var/lib/samba/private/krb5.conf /etc/krb5.conf

  # ---- users ---------------------------------------------------------------
  samba-tool user create stephanie  'Summer2024!'
  samba-tool user create dave        'Autumn2024!'
  samba-tool user create maria       'Winter2024!'
  samba-tool user create backup_svc  'Password123!'
  samba-tool user create svc-web     'WebP@ss2024!' \
      --description='PEN200-M17-DESC{d3scr1pt10n_f13lds_l34k_s3cr3ts}'
  for u in stephanie dave maria backup_svc svc-web; do
      samba-tool user setexpiry "$u" --noexpiry
  done

  # ---- groups + (deliberately excessive) nesting ---------------------------
  samba-tool group add 'IT Support'
  samba-tool group add 'Tier1 Admins'
  samba-tool group addmembers 'IT Support'   stephanie
  samba-tool group addmembers 'Tier1 Admins' 'IT Support'      # nested group
  samba-tool group addmembers 'Domain Admins' 'Tier1 Admins'   # the misconfig

  # ---- service principal names (Kerberoast candidates) ---------------------
  samba-tool spn add MSSQLSvc/dc01.corp.local:1433 backup_svc
  samba-tool spn add HTTP/web01.corp.local         svc-web

  # ---- an authenticated-readable share with loot ---------------------------
  mkdir -p /srv/corp-data
  cat > /srv/corp-data/flag.txt <<'EOF'
PEN200-M17-SHARE{ld4p_t0_smb_l00t_2024}
EOF
  cat > /srv/corp-data/IT-handover.txt <<'EOF'
IT handover notes
- Decommission the old MSSQL service account (backup_svc) after migration.
- svc-web temp password is recorded in the account description until rotation.
- Remember to flatten the "Tier1 Admins" nesting before the audit!
EOF
  chmod -R a+rX /srv/corp-data
  cat >> /etc/samba/smb.conf <<'EOF'

[corp-data]
   path = /srv/corp-data
   read only = yes
   valid users = @"Domain Users"
EOF

  touch "$MARK"
  echo "[*] Provisioning complete."
fi

echo "[*] Starting Samba AD DC in foreground ..."
exec samba --foreground --no-process-group
```

**`docker-compose.yml`**

```yaml
services:
  dc01:
    build: .
    container_name: corp-dc01
    hostname: dc01
    privileged: true          # Samba AD DC needs broad caps for provisioning
    ports:
      - "127.0.0.1:389:389"   # LDAP
      - "127.0.0.1:636:636"   # LDAPS
      - "127.0.0.1:445:445"   # SMB
      - "127.0.0.1:139:139"
      - "127.0.0.1:135:135"
      - "127.0.0.1:88:88"     # Kerberos
      - "127.0.0.1:88:88/udp"
      - "127.0.0.1:464:464"   # kpasswd
    restart: unless-stopped
```

Then map the DC's names to the exposed address on your **Kali/attacker host** (not inside the
container):

```bash
echo "127.0.0.1 dc01.corp.local corp.local CORP" | sudo tee -a /etc/hosts
```

### Option B — Vagrant Windows DC + workstation (faithful, heavier)

If you have the RAM, build real Windows. Use Microsoft's free **Windows Server 2022 Evaluation**
(180-day) for the DC and **Windows 10/11 Enterprise Evaluation** (90-day) for the workstation. A
reproducible skeleton `Vagrantfile` (pin the box versions you download):

```ruby
Vagrant.configure("2") do |config|
  config.vm.define "dc01" do |dc|
    dc.vm.box = "gusztavvargadr/windows-server"   # pin e.g. version "2202.0.2404"
    dc.vm.hostname = "dc01"
    dc.vm.network "private_network", ip: "192.168.56.10"
    dc.vm.provider("virtualbox") { |v| v.memory = 4096; v.cpus = 2 }
    # provision: Install-ADDSForest -DomainName corp.local, then create the same
    # users/groups/SPNs/share as provision.sh above (New-ADUser, New-ADGroup,
    # Add-ADGroupMember, setspn, New-SmbShare). Keep the DESC and SHARE flags identical.
  end
  config.vm.define "ws01" do |ws|
    ws.vm.box = "gusztavvargadr/windows-10"        # pin the version you download
    ws.vm.hostname = "ws01"
    ws.vm.network "private_network", ip: "192.168.56.20"
    ws.vm.provider("virtualbox") { |v| v.memory = 4096; v.cpus = 2 }
    # provision: join corp.local; this is where you run net.exe / [adsisearcher] /
    # PowerView / SharpHound from inside Windows as `stephanie`.
  end
end
```

This path lets you practise the **Windows-native** techniques in `content.md` (§1–3, §6 with
SharpHound) that Option A cannot: `net /domain`, `setspn`, PowerView, and real BloodHound session/ACL
edges. The flags and the nested-group path are the same; replicate `provision.sh`'s objects with the
`ActiveDirectory` PowerShell module.

### Option C — GOAD

[GOAD](https://github.com/Orange-Cyberdefense/GOAD) is a free, vulnerable-by-design multi-domain AD
lab. It is **large** (pin a release tag, budget 24+ GB RAM). It is superb for Modules 18–19, but it is
heavier than you need for first-time enumeration and does not contain this lab's specific flags.

## Network diagram (Option A)

```
   Your host
   +-----------------------------------------------------------+
   |  loopback 127.0.0.1  (NO route off-host)                  |
   |                                                           |
   |   Kali / attacker shell            Docker                 |
   |   +----------------------+        +---------------------+ |
   |   | ldapsearch, rpcclient| LDAP   | corp-dc01           | |
   |   | enum4linux-ng,       |------->| Samba AD DC         | |
   |   | netexec, smbclient,  | SMB/   | realm CORP.LOCAL    | |
   |   | bloodhound-python,   | RPC/   | DC01 / corp.local   | |
   |   | BloodHound + Neo4j   | Krb    | share: corp-data    | |
   |   | creds: stephanie     |<-------| users/groups/SPNs   | |
   |   +----------------------+        +---------------------+ |
   |   In scope: this container ONLY.                          |
   +-----------------------------------------------------------+
```

## Requirements (attacker tools on Kali)

Install/confirm, and pin what you can:

```bash
sudo apt-get install -y ldap-utils smbclient samba-common-bin enum4linux-ng \
     python3-impacket neo4j
pipx install netexec                 # NetExec (nxc), the maintained CME successor
pipx install bloodhound              # provides bloodhound-python collector
# BloodHound GUI + Neo4j: use the pinned BloodHound Community Edition release you download.
```

You also need the DC up (`docker compose ps` shows `corp-dc01` running) and `/etc/hosts` pointing
`dc01.corp.local`/`corp.local` at `127.0.0.1`.

## Exercises

Record everything in a file `enum-report.md` on your host as you go — the final exercise is to turn it
into a findings summary, and it is also your proof of work.

### Exercise 1 — Stand up the lab and confirm the foothold

Bring up Option A (or B). Confirm you can authenticate to the DC as `stephanie` and that name
resolution works.

- **Success condition:** `netexec smb dc01.corp.local -u stephanie -p 'Summer2024!'` reports a
  successful (`[+]`) login, and `smbclient -L //dc01.corp.local/ -U 'CORP\stephanie%Summer2024!'`
  lists shares including a non-default **`corp-data`**. Your `enum-report.md` records the domain name,
  DC hostname, and the shares visible to `stephanie`.

### Exercise 2 — Enumerate domain users and groups

Using at least **two different methods** (e.g. `ldapsearch` *and* `rpcclient`, or `net`/`[adsisearcher]`
on Windows), produce the full user and group lists, then determine who is in Domain Admins.

- **Success condition:** `enum-report.md` contains the complete list of domain user accounts
  (including `stephanie`, `dave`, `maria`, `backup_svc`, `svc-web`) and the domain groups (including
  `IT Support` and `Tier1 Admins`), **and** records the *direct* members of `Domain Admins`. Note the
  account-lockout threshold from the password policy.

### Exercise 3 — Harvest secrets from attributes and shares

Enumeration leaks secrets in two classic places. Find both flags.

- **Success condition:** you retrieve
  - the **description flag** `PEN200-M17-DESC{...}` from a user object's `description` attribute, and
  - the **share flag** `PEN200-M17-SHARE{...}` from a file on the `corp-data` share.

  Both flag strings are pasted into `enum-report.md`, each with the exact command and source (which
  user / which share path) you got it from.

### Exercise 4 — Enumerate SPNs and service accounts

Identify every account that carries a Service Principal Name, and explain in one line why each is
interesting.

- **Success condition:** `enum-report.md` lists the SPN-bearing accounts (`backup_svc` with its
  `MSSQLSvc/...` SPN and `svc-web` with its `HTTP/...` SPN) and the SPN strings. As evidence, produce
  the Kerberoast hash output (e.g. `netexec ldap ... --kerberoasting kroast.out` or Impacket
  `GetUserSPNs.py ... -request`) showing at least one `$krb5tgs$` hash. **Do not crack it** — that is
  Module 18.

### Exercise 5 — Build the graph and find the path to Domain Admins

Collect the domain with `bloodhound-python` (Option A) or SharpHound (Option B), import it into
BloodHound, mark `stephanie` as *Owned*, and find her path to Domain Admins.

- **Success condition:** you can state the **shortest path** from `stephanie` to the `Domain Admins`
  group, naming every node and edge in order. A screenshot or an exported path (nodes + edge types)
  goes into `enum-report.md`. (Expected shape: `stephanie →MemberOf→ IT Support →MemberOf→ Tier1
  Admins →MemberOf→ Domain Admins` — i.e. `stephanie` is *effectively* Domain Admin via nesting.)

### Exercise 6 — Write the enumeration findings summary (capstone)

Combine everything into a one-page findings summary at the top of `enum-report.md`, as you would hand
to a teammate who is about to run Module 18's attacks.

- **Success condition:** the summary contains, with evidence for each:
  1. domain/forest name, DC, and the account-lockout policy;
  2. user count and the *effective* (recursive) members of Domain Admins;
  3. the SPN/service accounts and why they matter (Kerberoast targets);
  4. both flags (`PEN200-M17-DESC{...}` and `PEN200-M17-SHARE{...}`);
  5. the BloodHound path from `stephanie` to Domain Admins;
  6. a one-sentence conclusion naming the single most impactful finding and the enumeration step that
     revealed it.

## Teardown

```bash
# Option A
docker compose down            # stop and remove the DC container + network
docker compose down --rmi all  # also delete the built image to reclaim disk
sudo sed -i '/dc01.corp.local/d' /etc/hosts   # remove the host entry you added

# Option B
vagrant destroy -f

# Clean BloodHound/Neo4j data if you are done
# (stop neo4j; remove the imported dataset from the BloodHound GUI)
```

Your `enum-report.md` lives on your host, so teardown does not touch it — keep it as proof of work.
