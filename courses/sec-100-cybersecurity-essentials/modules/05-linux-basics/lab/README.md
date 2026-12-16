# Lab: Linux Basics

Course: SEC-100 (Cybersecurity Essentials) · Module 05 · Level 100

## Goal

Get comfortable driving a Linux shell by hand. You will navigate the filesystem, fix a broken
permission, mine a log with pipes, enumerate a SUID binary, inspect a live process, slice a CSV with
text tools, audit accounts, and finally chain several of these skills together. Each exercise ends with
a measurable success condition: retrieving a specific `FLAG{...}` string. There are **eight flags** in
total.

Everything runs inside one local Docker container. Nothing listens on the network and no host
directories are mounted.

## Requirements

- Docker with the Compose plugin (`docker compose version`).
- ~1 GB free disk and 512 MB RAM for the container.
- A terminal. No internet access is needed by the lab itself after the image builds.

You do **not** need to read the answers to solve these; everything is covered in `content.md` plus the
hints below.

## Topology

```
     your host                      Docker
  ┌───────────────┐        ┌──────────────────────────────┐
  │ terminal      │ exec   │ container: m05-sandbox         │
  │  docker       │───────▶│  Debian 12                     │
  │  compose exec │        │  user: analyst (unprivileged)  │
  └───────────────┘        │  + background svc-backup proc  │
                           │  no published ports            │
                           └──────────────────────────────┘
```

## Setup

From this `lab/` directory:

```bash
docker compose up -d --build        # build the image and start the container
docker compose exec --user analyst sandbox bash
```

You should land at a prompt like `analyst@sandbox:~$`. Run `cat notes.txt` to confirm you are the
`analyst` user. You have **no `sudo`** — that is intentional.

If you ever need to peek as root (for checking your own work, not for solving), you can open a second
shell with `docker compose exec --user root sandbox bash`, but the exercises are designed to be solved
entirely as `analyst`.

To reset the whole lab to its original state at any time:

```bash
docker compose down && docker compose up -d --build
```

---

## Exercises

Work in order; the last one builds on the earlier skills. Record each flag as you find it.

### Exercise 1 — Orient and search (easy)

You are dropped into an unfamiliar system. Somewhere on disk, under the shared documentation tree
(`/usr/share`), an orientation note was hidden inside a dot-directory.

- **Task:** locate the hidden orientation file and read it.
- **Hint:** the file name contains the word `orientation`; dot-directories are hidden from a plain
  `ls`. Think `find`, and remember `2>/dev/null` to silence permission noise.
- **Success:** you retrieve `FLAG{fhs_nav_explorer}`.

### Exercise 2 — Fix a permission you own (easy)

In `~/reports/` there is a file `quarterly.txt` that you own but that nobody can currently read — its
permission bits were set to `000`.

- **Task:** restore read access and read the file. Do it as `analyst` (you own the file, so you can).
- **Hint:** `ls -l` shows the current mode; `chmod` changes it. Grant the least you need.
- **Success:** you retrieve `FLAG{permission_restored}`.

### Exercise 3 — Mine the access log (medium)

The web access log lives at `/var/log/acme/access.log`. Two things to pull out of it:

- **Task A:** identify the single source IP responsible for the burst of failed logins (HTTP status
  `401`). Report the IP address.
- **Task B:** one request in the log leaked a session token in its URL (`token=...`). Extract the
  token value.
- **Hint:** `grep` to filter, `cut`/`awk` to pick a field, `sort | uniq -c | sort -rn` to rank. For the
  token, `grep token=` then trim everything before `token=`.
- **Success:** the token is `FLAG{log_token_hunter}`, and you can state the offending IP (Task A).

### Exercise 4 — Hunt the SUID binary (medium)

A non-standard SUID-root binary was installed under `/usr/local/bin`. There is also a root-only file at
`/root/suid_flag.txt` that you, as `analyst`, cannot normally read.

- **Task:** enumerate the SUID binaries on the system, identify the one that does not belong, and use
  it to read `/root/suid_flag.txt`.
- **Hint:** `find / -perm -4000 -type f 2>/dev/null`. One entry is clearly not a standard system tool.
  Ask yourself what that binary *does* when it runs as root.
- **Success:** you retrieve `FLAG{suid_bit_is_powerful}`.

### Exercise 5 — Inspect a running process (medium)

A background service is running under a service account. It was started carelessly, with a secret token
passed on its command line.

- **Task:** find the running service process and read the token from its command line.
- **Hint:** `ps aux` and `grep`; the service name contains `health`. `/proc/<pid>/cmdline` is another
  route (words are null-separated — pipe through `tr '\0' ' '`).
- **Success:** you retrieve `FLAG{process_snooping_via_ps}`.

### Exercise 6 — Slice a CSV with text tools (medium)

`/opt/acme/data/employees.csv` is a comma-separated table with a header row. One employee — the person
whose `role` is `ciso` — has a non-trivial value in the `note` column.

- **Task:** without opening an editor, extract just the `note` field for the `ciso` row.
- **Hint:** `awk -F,` lets you match on a column and print another; `grep` + `cut -d,` also works. The
  `note` is the sixth field.
- **Success:** you retrieve `FLAG{csv_filtered_by_awk}`.

### Exercise 7 — Audit the accounts (medium)

During setup, a dormant "legacy" service account was left on the system. Its description field (GECOS)
in the account database hides a flag.

- **Task:** read the account database and find the suspicious account and its comment.
- **Hint:** regular accounts and service accounts all live in `/etc/passwd` (one line each, colon-
  separated). `grep` for anything that looks out of place, like `legacy`.
- **Success:** you retrieve `FLAG{account_audit_is_a_habit}`.

### Exercise 8 — Capstone: chain it together (hard)

Put the pieces together. The application config `/opt/acme/app.conf` describes where the app keeps its
data, including a secrets **vault** that only root can read.

- **Task:** read the config to learn the path of the vault file, then read that vault file even though
  you are an unprivileged user. Use what you learned in Exercise 4.
- **Hint:** the config is world-readable. The `vault_file =` line gives you the path. You already have
  a tool that reads root-only files.
- **Success:** you retrieve `FLAG{linux_fundamentals_complete}`.

---

## Flag checklist

| # | Exercise | Flag |
|---|----------|------|
| 1 | Orient and search | `FLAG{fhs_nav_explorer}` |
| 2 | Fix a permission | `FLAG{permission_restored}` |
| 3 | Mine the access log | `FLAG{log_token_hunter}` (+ the 401 source IP) |
| 4 | Hunt the SUID binary | `FLAG{suid_bit_is_powerful}` |
| 5 | Inspect a process | `FLAG{process_snooping_via_ps}` |
| 6 | Slice a CSV | `FLAG{csv_filtered_by_awk}` |
| 7 | Audit the accounts | `FLAG{account_audit_is_a_habit}` |
| 8 | Capstone chain | `FLAG{linux_fundamentals_complete}` |

## Teardown

When you are done:

```bash
exit                         # leave the container shell
docker compose down          # stop and remove the container
docker image rm sec100-m05-linux-sandbox:latest   # optional: reclaim disk
```

`docker compose down` leaves no state on your host (there are no volumes or mounts). Rebuilding with
`up -d --build` gives you a pristine lab.
