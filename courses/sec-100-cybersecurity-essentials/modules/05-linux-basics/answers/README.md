# Answers: Linux Basics

Course: SEC-100 (Cybersecurity Essentials) · Module 05 · Level 100

Worked solutions for every lab exercise, with the reasoning and the dead ends worth knowing. Commands
are run as the `analyst` user inside the container (`docker compose exec --user analyst sandbox bash`)
unless noted. Output is trimmed for readability; your timestamps and PIDs will differ.

---

## Exercise 1 — Orient and search

First, confirm who and where you are:

```console
analyst@sandbox:~$ whoami; id; pwd
analyst
uid=1001(analyst) gid=1001(analyst) groups=1001(analyst),1003(staff2)
/home/analyst
```

Search the documentation tree for the orientation file. We do not know the directory, so let `find`
walk it, and discard permission errors:

```console
analyst@sandbox:~$ find /usr/share -name "*orientation*" 2>/dev/null
/usr/share/misc/.cache/orientation.txt
analyst@sandbox:~$ cat /usr/share/misc/.cache/orientation.txt
If you can read this, you can navigate the filesystem.
FLAG{fhs_nav_explorer}
```

**Flag:** `FLAG{fhs_nav_explorer}`

Why it was hidden: `.cache` is a dot-directory, skipped by a plain `ls`. `ls -la /usr/share/misc`
reveals it; a bare `ls` does not. The `2>/dev/null` matters — without it, `find` floods the screen with
`Permission denied` lines (stderr) that bury the one match.

**Dead end:** `find / -name orientation.txt` works too but scans the entire filesystem and is slower;
scoping to `/usr/share` (where the hint pointed) is the tidier habit.

---

## Exercise 2 — Fix a permission you own

Inspect the broken file:

```console
analyst@sandbox:~$ ls -l ~/reports/quarterly.txt
---------- 1 analyst analyst 48 Dec 16 09:00 /home/analyst/reports/quarterly.txt
```

Mode `000` means no read, write, or execute for anyone. But you **own** the file (`analyst analyst`),
and an owner may always change a file's permissions, so no `sudo` is needed:

```console
analyst@sandbox:~$ chmod u+r ~/reports/quarterly.txt      # add read for the owner
analyst@sandbox:~$ cat ~/reports/quarterly.txt
Q4 security review -- restricted.
FLAG{permission_restored}
```

`chmod 600 ~/reports/quarterly.txt` (owner read+write) is an equally good answer. Granting `644` or
`777` would also work but hands read access to the group and the world — more than the task needs, and
exactly the over-permissioning the module warns against.

**Flag:** `FLAG{permission_restored}`

**Dead end:** trying to `cat` before fixing the mode gives `Permission denied`. Note that *ownership*
and *permission bits* are different things: you owned the file the whole time; only the bits were wrong.

---

## Exercise 3 — Mine the access log

**Task A — the noisy 401 source.** Keep only the failed-login lines, pull the first field (the IP),
then rank:

```console
analyst@sandbox:~$ grep " 401 " /var/log/acme/access.log | awk '{print $1}' | sort | uniq -c | sort -rn
      7 203.0.113.77
```

The offending IP is **`203.0.113.77`** — seven `401`s, far more than anyone else. (`cut -d' ' -f1`
works in place of `awk '{print $1}'`.) The pipeline is the classic one: `sort` groups identical lines
so `uniq -c` can count them, and `sort -rn` puts the biggest count on top.

**Task B — the leaked token.** Find the line that carries a token, then strip everything up to and
including `token=`:

```console
analyst@sandbox:~$ grep "token=" /var/log/acme/access.log
10.0.0.5 - - [16/Dec/2026:09:00:36 +0000] "GET /account?token=FLAG{log_token_hunter} HTTP/1.1" 200 500
analyst@sandbox:~$ grep -o "token=[^ ]*" /var/log/acme/access.log | sed 's/^token=//'
FLAG{log_token_hunter}
```

`grep -o` prints only the matching part; `sed 's/^token=//'` trims the prefix. An `awk -F'token='
'{print $2}'` then a cut at the space would also do it.

**Flag:** `FLAG{log_token_hunter}` (and the 401 source is `203.0.113.77`).

**Dead end:** `uniq -c` *without* a preceding `sort` only collapses adjacent duplicate lines, so the
counts come out wrong. Always `sort` first.

---

## Exercise 4 — Hunt the SUID binary

List every SUID-root binary:

```console
analyst@sandbox:~$ find / -perm -4000 -type f 2>/dev/null
/usr/bin/chfn
/usr/bin/chsh
/usr/bin/gpasswd
/usr/bin/newgrp
/usr/bin/passwd
/usr/bin/su
/usr/local/bin/pcat
```

Everything except the last line is a standard Debian SUID binary. `/usr/local/bin/pcat` is the
odd one out — software in `/usr/local` was added by hand, and the name hints it is a `cat` clone:

```console
analyst@sandbox:~$ ls -l /usr/local/bin/pcat
-rwsr-xr-x 1 root root 35280 Dec 16 09:00 /usr/local/bin/pcat
```

The `s` in the owner's execute slot (`rws`) is the SUID bit: whoever runs `pcat`, it runs **as root**.
A root-privileged `cat` can read any file on the system, including ones you normally cannot:

```console
analyst@sandbox:~$ cat /root/suid_flag.txt
cat: /root/suid_flag.txt: Permission denied
analyst@sandbox:~$ pcat /root/suid_flag.txt
Reached through a SUID-root binary -- this is how privilege escalation feels.
FLAG{suid_bit_is_powerful}
```

**Flag:** `FLAG{suid_bit_is_powerful}`

This is a miniature of real privilege escalation: an over-privileged SUID binary turns "read a file you
own" into "read any file on the host." The GTFOBins project catalogs how dozens of common binaries can
be abused exactly this way.

---

## Exercise 5 — Inspect a running process

Find the service process:

```console
analyst@sandbox:~$ ps aux | grep health | grep -v grep
svc-bac+   1  0.0  0.0   2480  1540 ?  S  09:00  0:00 healthcheck --interval 30 --token FLAG{process_snooping_via_ps}
```

The token is right there in the command line. `grep -v grep` removes the `grep` process itself from the
results. You can also read it straight from `/proc`, which is where `ps` gets it:

```console
analyst@sandbox:~$ pid=$(pgrep -f healthcheck)
analyst@sandbox:~$ tr '\0' ' ' < /proc/$pid/cmdline; echo
healthcheck --interval 30 --token FLAG{process_snooping_via_ps}
```

(`/proc/<pid>/cmdline` separates arguments with null bytes, so `tr '\0' ' '` makes it readable.)

**Flag:** `FLAG{process_snooping_via_ps}`

The lesson: command-line arguments are visible to every user on the box through `ps` and `/proc`.
Secrets belong in files with tight permissions or in environment files, never as plain arguments.
(Note that `/proc/<pid>/environ`, by contrast, is readable only by the process's owner — which is why
this lab leaks the token via *argv*, not the environment.)

---

## Exercise 6 — Slice a CSV with text tools

Look at the shape of the data first:

```console
analyst@sandbox:~$ head -1 /opt/acme/data/employees.csv
id,name,department,role,email,note
```

`role` is field 4 and `note` is field 6. Match the `ciso` row and print its note with `awk`:

```console
analyst@sandbox:~$ awk -F, '$4 == "ciso" {print $6}' /opt/acme/data/employees.csv
FLAG{csv_filtered_by_awk}
```

`-F,` sets the field separator to a comma; `$4 == "ciso"` is the condition; `{print $6}` is the action.
A `grep`/`cut` combo reaches the same answer:

```console
analyst@sandbox:~$ grep ",ciso," /opt/acme/data/employees.csv | cut -d, -f6
FLAG{csv_filtered_by_awk}
```

**Flag:** `FLAG{csv_filtered_by_awk}`

**Dead end:** `cut -f6` without `-d,` fails, because `cut` defaults to a **tab** delimiter and this file
is comma-separated. Always set the delimiter for CSVs.

---

## Exercise 7 — Audit the accounts

Account records live in `/etc/passwd`, one colon-separated line per account. The fifth field is the
GECOS/comment. Grep for anything that stands out:

```console
analyst@sandbox:~$ grep -i legacy /etc/passwd
svc-legacy:x:1501:1501:legacy sync account FLAG{account_audit_is_a_habit}:/home/svc-legacy:/usr/sbin/nologin
```

The flag is sitting in the comment field. To isolate just that field:

```console
analyst@sandbox:~$ grep -i legacy /etc/passwd | cut -d: -f5
legacy sync account FLAG{account_audit_is_a_habit}
```

**Flag:** `FLAG{account_audit_is_a_habit}`

Note the shell for `svc-legacy` is `/usr/sbin/nologin` — a dormant service account that cannot log in.
Reviewing `/etc/passwd` for unexpected or stale accounts (especially ones with login shells) is a real
hardening task. `/etc/passwd` is world-readable by design; the *hashes* are in `/etc/shadow`, which is
not.

---

## Exercise 8 — Capstone: chain it together

Read the application config to find where the vault lives:

```console
analyst@sandbox:~$ cat /opt/acme/app.conf
# ACME application configuration
app_name   = acme-portal
listen_port = 8080
audit_log   = /var/log/acme/access.log
# The secrets vault is only readable by root. Find a way to read it.
vault_file  = /root/vault/final.txt
analyst@sandbox:~$ grep vault_file /opt/acme/app.conf | awk '{print $3}'
/root/vault/final.txt
```

The vault is under `/root`, which you cannot even enter as `analyst`:

```console
analyst@sandbox:~$ cat /root/vault/final.txt
cat: /root/vault/final.txt: Permission denied
```

But you already have a SUID-root reader from Exercise 4. It runs as root, so it traverses `/root` and
reads the file:

```console
analyst@sandbox:~$ pcat /root/vault/final.txt
You navigated, fixed permissions, parsed logs, inspected a process,
and chained a SUID read. That is day-one Linux competence.
FLAG{linux_fundamentals_complete}
```

**Flag:** `FLAG{linux_fundamentals_complete}`

The chain is the point: *read a config (file I/O) → extract a path (text tools) → recognise a
permission barrier (the permission model) → reuse a privilege-escalation primitive (the SUID binary).*
That is exactly how early-stage host enumeration flows in the real world.

---

## Self-check quiz

Try to answer before looking. Answers follow.

1. What is the difference between `/etc/passwd` and `/etc/shadow`, and which can a normal user read?
2. In the permission string `-rwxr-x---`, what is the octal mode, and who can do what?
3. Why must `uniq -c` almost always be preceded by `sort`?
4. What does the SUID bit do, and how do you find all SUID binaries on a system?
5. On a *directory*, what is the practical difference between the `r` bit and the `x` bit?
6. A colleague runs a service with `myservice --password hunter2`. Name two ways another user on the
   box could read that password, and the safer alternative.
7. You open a file in `vi` by accident and cannot type normally. How do you quit without saving?
8. What does `2>/dev/null` do at the end of a command, and why is it useful with `find`?
9. Why is `chmod 777 secret.key` a bad idea, and what mode would you use for a private key instead?
10. What command shows which TCP ports are listening and which process owns each?

### Answers

1. `/etc/passwd` holds account metadata (name, UID, GID, home, shell) and is **world-readable**.
   `/etc/shadow` holds the password **hashes** and is readable only by root. Splitting them keeps the
   hashes out of reach of normal users.
2. `-rwxr-x---` = **750**. Owner: read+write+execute (7). Group: read+execute (5). Other: nothing (0).
3. `uniq` only collapses/counts **adjacent** identical lines, so the input must be sorted first for the
   counts to be correct.
4. SUID makes an executable run with the **file owner's** identity instead of the caller's; a SUID-root
   binary runs as root. Find them with `find / -perm -4000 -type f 2>/dev/null`.
5. On a directory, `r` lets you **list the names** inside it; `x` lets you **enter/traverse** it to
   access the files. You can have one without the other (e.g. `--x` lets you access a known filename
   but not list the directory).
6. The password is visible via `ps aux` (or `ps -ef`) and via `/proc/<pid>/cmdline` to any user. Safer:
   pass it through an environment file with `600` permissions, read it from a protected config file, or
   use a secrets manager — never as a command-line argument.
7. Press `Esc` (to leave insert mode), then type `:q!` and press Enter.
8. It redirects **stderr** (file descriptor 2) to the null device, discarding error messages. With
   `find`, it hides the `Permission denied` noise so the real matches are visible.
9. `777` grants read/write/execute to **everyone**, so any user could read or overwrite the key. A
   private key should be `600` (owner read/write only), owned by the single account that uses it.
10. `ss -tlnp` (TCP, listening, numeric, with the owning process). The older equivalent is
    `netstat -tlnp`.
