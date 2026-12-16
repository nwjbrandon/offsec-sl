# Lab: Microsoft SQL Attacks

Course: PEN-300, Module 15

## Goal

Walk the full MSSQL attack chain against two instances **you own**, then **build the detections that
catch you**. Starting from a low-privilege application login — the kind you recover from SQL injection or
a leaked config file — you will discover and fingerprint the instance, escalate to `sysadmin` two
different ways (login **impersonation** and a **trustworthy database**), traverse a **linked server** to a
second instance you cannot reach directly, obtain **OS command execution** with `xp_cmdshell`, and then
switch to the blue team: configure **SQL Server Audit**, **failed-login auditing** and **`xp_cmdshell`
logging**, re-run the attacks, and read the telemetry back. The deliverable is a **build-then-detect
matrix** mapping each action to the audit record and the MITRE ATT&CK ID that would have caught it.

Everything runs locally in Docker on the pinned official image
`mcr.microsoft.com/mssql/server:2022-CU13-ubuntu-22.04`. You own all three containers; nothing is
attacked outside them and nothing phones home. The "secrets" (payroll rows, a flag) are obviously-fake
lab strings.

## Requirements

- Docker Engine 24+ and the Compose v2 plugin (`docker compose version`), on a host/VM you own.
- **Memory:** SQL Server's documented minimum is **2 GB per instance** — budget **~4-6 GB free** for the
  two instances plus the client. On a laptop, raise Docker Desktop's memory limit if the instances crash
  on start.
- **EULA:** the image requires accepting Microsoft's licence. `docker-compose.yml` sets `ACCEPT_EULA=Y`
  for you — that is you accepting it. There is no way around this; it is called out honestly.
- **Internet, once:** the first `docker compose build` pulls the MSSQL images and installs
  `mssql-tools18` + Impacket (pinned `0.12.0`) into the client. After that the lab runs locally.
- Disk: ~4 GB for the images.

> Honesty, repeated from content.md: this is SQL Server **on Linux**. Two things differ from Windows and
> are noted at the relevant exercise — `xp_cmdshell` runs as the unprivileged **`mssql`** user (not
> `NT AUTHORITY\SYSTEM`), and because there is no Active Directory we use **SQL logins**, so the Kerberos
> linked-server "double-hop" is described, not exercised. Linked SQL-to-SQL servers on Linux use the
> `MSOLEDBSQL` provider (shipped in the image); the linked-server hop is the one piece most likely to need
> the troubleshooting note below.

## Lab files

```
lab/
├── README.md              (this file)
├── docker-compose.yml     two pinned MSSQL instances + a client; private 172.31.0.0/24 network
├── Dockerfile             client box: sqlcmd (mssql-tools18) + Impacket 0.12.0 + nmap
├── scripts/
│   ├── setup.sh           applies the vulnerable config (run automatically by the client on up)
│   ├── connect.sh         open sqlcmd as app_user / svc_reports / sa-primary / sa-secondary
│   └── reset.sh           undo the ATTACK artefacts (keep the planted misconfigs) for a re-run
└── sql/
    ├── init-primary.sql   foothold instance: app_user, svc_reports, TRUSTWORTHY SalesDB, linked server
    ├── init-secondary.sql linked target: FinanceDB with the pivot flag
    └── detections.sql     BLUE TEAM: SQL Server Audit + xp_cmdshell/failed-login logging + readers
```

### Architecture

```
   ┌───────────────────────────── Docker host / VM you own ─────────────────────────────┐
   │  private network  sqlnet  172.31.0.0/24                                             │
   │                                                                                     │
   │   ┌────────────────┐     linked server LINK_SECONDARY        ┌──────────────────┐   │
   │   │  m15-sql-primary│    (MSOLEDBSQL, rpc out, maps to sa)   │ m15-sql-secondary │   │
   │   │  172.31.0.10    │ ─────────────────────────────────────▶│ 172.31.0.11       │   │
   │   │  app_user(low)  │                                        │ FinanceDB + FLAG  │   │
   │   │  svc_reports(low)│                                       │  (arrive as sa)   │   │
   │   │  SalesDB TRUSTWORTHY                                     └──────────────────┘   │
   │   └────────────────┘                                                                │
   │            ▲                                                                         │
   │            │ sqlcmd / mssqlclient.py                                                 │
   │   ┌────────┴────────┐                                                                │
   │   │  m15-client      │  172.31.0.20  (sqlcmd, Impacket, nmap; runs setup.sh)         │
   │   └─────────────────┘                                                                │
   └─────────────────────────────────────────────────────────────────────────────────────┘
```

## Setup

```bash
cd lab
docker compose build                 # one-time, needs internet (pulls MSSQL + installs tools)
docker compose up -d                  # starts both instances; client waits for health, applies setup.sh
docker compose logs -f client         # watch for "[+] Lab ready." and the recovered credentials
docker compose exec client bash       # your attacker shell (sqlcmd + mssqlclient.py on PATH)
```

Your **starting foothold** (printed by `setup.sh`): on `sql-primary`, `app_user:AppUserP@ss!` and
`svc_reports:R3ports!Pass`, both low-privilege. The `sa` passwords exist because you own the boxes; they
are for setup and for applying the detections, **not** part of the attack path.

Reset at any time with `docker compose down -v && docker compose up -d`, or `scripts/reset.sh` to undo
just the attack artefacts and keep the planted misconfigurations for another run.

## Exercises

Work in order. For every result record: what you did, the **artefact** it left (audit group / errorlog /
server state), the detection that surfaced it, and the **MITRE ATT&CK ID**. Exercise 8 assembles these.
Run attacks from the client box; connect with `scripts/connect.sh <principal>` or `mssqlclient.py`.

### Exercise 1 — Discovery and authentication

1. From the client, fingerprint the instance: `nmap -Pn -p1433 --script ms-sql-info sql-primary`.
2. Authenticate as `app_user` and establish your position: your login name, whether you are `sysadmin`,
   which databases are `TRUSTWORTHY` and who owns them, and which linked servers exist.

**Success condition:** you can state (a) the engine version/edition, (b) that `app_user` is **not**
sysadmin, (c) at least one `TRUSTWORTHY` database and its sysadmin owner, and (d) the name of the linked
server. (ATT&CK T1190, T1046.)

### Exercise 2 — Escalate via impersonation

1. Connect as `svc_reports`. Confirm it is not sysadmin.
2. Find the `IMPERSONATE` grant it holds (query `sys.server_permissions`), then use it.
3. Prove you reached sysadmin, then `REVERT`.

**Success condition:** `SELECT SYSTEM_USER, IS_SRVROLEMEMBER('sysadmin')` returns the impersonated
principal with `1` after `EXECUTE AS`, and you can name the single grant that made it possible. (ATT&CK
T1134.)

### Exercise 3 — Escalate via a trustworthy database

1. Connect as `app_user`. Confirm it is `db_owner` of `SalesDB` but not sysadmin.
2. Using only `app_user`'s `db_owner` rights in the `TRUSTWORTHY`, sa-owned `SalesDB`, make `app_user` a
   member of the `sysadmin` server role.
3. Verify, in a fresh `app_user` connection, that `app_user` is now sysadmin instance-wide.

**Success condition:** `IS_SRVROLEMEMBER('sysadmin')` returns `1` for `app_user`, achieved without the
`sa` password and without the impersonation grant from Exercise 2. You can name the three conditions that
made it work. (ATT&CK T1098.)

### Exercise 4 — Traverse the linked server

1. As a sysadmin (from Ex. 2 or 3) — or even as `app_user`, since the link mapping is fixed — enumerate
   linked servers and prove the identity you land as on the remote.
2. Read the planted flag out of `sql-secondary`'s `FinanceDB` through the link using `OPENQUERY`.
3. Execute a statement on the remote instance using `EXEC (...) AT LINK_SECONDARY` (the link has
   `rpc out` enabled).

**Success condition:** `OPENQUERY` against the link returns `sa` / sysadmin for the remote identity, you
retrieve `FLAG{linked-server-pivot-NOTREAL}` from `sql-secondary` **without** connecting to it directly,
and one `EXEC ... AT` statement runs remotely. (ATT&CK T1210.)

### Exercise 5 — OS command execution with xp_cmdshell

1. As sysadmin on `sql-primary`, enable `xp_cmdshell` via `sp_configure` and run `whoami` and `id`.
2. Note the OS identity you get and explain why it is **not** `NT AUTHORITY\SYSTEM` here.
3. Repeat the command execution **on `sql-secondary`** through the linked server (enable and run
   `xp_cmdshell` via `EXEC (...) AT LINK_SECONDARY`).
4. Turn `xp_cmdshell` back off.

**Success condition:** `xp_cmdshell 'whoami'` returns `mssql` on the local instance, and you achieve the
same remotely through the link. You can state one quieter alternative to `xp_cmdshell` and its
requirement. (ATT&CK T1059.)

### Exercise 6 — Build the detections (blue-team half)

1. Apply `sql/detections.sql` as `sa` on `sql-primary` (`connect.sh sa-primary`, then `:r` the file, or
   `sqlcmd ... -i /opt/lab/sql/detections.sql`). This turns on SQL Server Audit, the failed-login group
   and `xp_cmdshell` execution auditing. Apply it on `sql-secondary` too if you want the remote side.
2. Re-run a representative slice of Exercises 1-5: a bad-password login, `EXECUTE AS LOGIN='sa'`, the
   `sysadmin` role add, a linked-server query, and `xp_cmdshell`.
3. Read the telemetry back: the `sys.fn_get_audit_file(...)` query in `detections.sql`, plus
   `xp_readerrorlog 0,1,N'xp_cmdshell'` and `xp_readerrorlog 0,1,N'Login failed'`.

**Success condition:** the audit file shows, at minimum, a `FAILED_LOGIN`, a
`SERVER_PRINCIPAL_IMPERSONATION`, a `SERVER_ROLE_MEMBER_CHANGE`, a `SERVER_OBJECT_CHANGE` (linked server),
and an `xp_cmdshell` EXECUTE record; and the errorlog shows the `xp_cmdshell` config change. You can map
each audit group to the exercise that produced it. (ATT&CK T1562.001 for the audit itself.)

### Exercise 7 — Credential-spray detection

1. From the client, attempt several logins with wrong passwords against `sql-primary` (e.g. a short
   `for` loop over `sqlcmd -U sa -P wrong$i`).
2. Observe how the attempts appear in `FAILED_LOGIN_GROUP` and in `xp_readerrorlog 0,1,N'Login failed'`.

**Success condition:** a burst of failed-login records attributable to one source, and a one-sentence
description of the spray signature a SIEM rule would alert on. (ATT&CK T1110.)

### Exercise 8 — Build-then-detect matrix (capstone)

Assemble the engagement deliverable. Chain the whole attack from the `app_user` foothold to a flag on
`sql-secondary` and OS execution, with auditing on, then fill the matrix.

| Action | Artefact / server state | ATT&CK | SQL Server Audit group | Errorlog? |
|--------|-------------------------|--------|------------------------|-----------|
| failed logins (spray) | … | T1110 | FAILED_LOGIN_GROUP | yes |
| auth as app_user | … | T1078 | SUCCESSFUL_LOGIN_GROUP | … |
| `EXECUTE AS LOGIN='sa'` | … | T1134 | … | … |
| trustworthy-DB → sysadmin | … | T1098 | … | … |
| linked-server query/exec | … | T1210 | … | … |
| enable + run `xp_cmdshell` | … | T1059 | … | … |

**Success condition:** a completed matrix plus a one-paragraph "detection guidance" naming the smallest
set of controls that would have prevented *and* observed most of the chain (hint: remove the three
misconfigurations — impersonation grant, `TRUSTWORTHY`, privileged linked-server mapping — keep
`xp_cmdshell` off, and turn on the audit groups), and an honest note on which action is quietest and why.

## Teardown / reset

```bash
# undo just the attack artefacts (keep the planted misconfigs for a re-run), from the client box:
docker compose exec client /opt/lab/scripts/reset.sh

# destroy the whole lab:
docker compose down -v
```

Rebuilding (`docker compose up -d`) always re-applies the clean planted baseline — the reliable reset.

## Troubleshooting

- **Instances restart / exit 1 on start:** almost always not enough RAM. Give Docker ≥ 6 GB.
- **`sqlcmd` refuses to connect (SSL/cert error):** the dev image uses a self-signed cert; always pass
  `-C` (trust) and `-N` (encrypt). `connect.sh` already does.
- **Linked-server query errors (provider / login):** confirm `init-primary.sql` ran after
  `sql-secondary` was healthy (re-run `scripts/setup.sh`), and that the `MSOLEDBSQL` provider resolved
  the hostname `sql-secondary` on the `sqlnet` network. This hop is the most fragile piece on Linux; the
  escalation/audit lessons still hold even if you read rather than execute it.
