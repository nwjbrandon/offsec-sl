# Answers: Getting Started — command-line drills in Kali

Course: PEN-103 (Kali Linux Revealed) · Module 03 · Level 100 (KLCP)

Full worked solutions for every lab exercise, then a self-check quiz. The practice tree built by
`seed.sh` is deterministic, so the values below are exactly what you should see (only timestamps,
hostnames and the rolling image's version strings vary). All commands run **inside** the container
(`docker exec -it pen103-m03-kali bash`) unless they start with `docker`.

---

## Exercise 1 — Orient yourself and map the tree

```bash
root@kali:~# whoami
root
root@kali:~# cd /root/pen103
root@kali:/root/pen103# pwd
/root/pen103

# count regular files anywhere under the tree
root@kali:/root/pen103# find /root/pen103 -type f | wc -l
12
```

Record: user `root`; the prompt ends in `#`, which means root (an ordinary user would see `$`);
`pwd` prints `/root/pen103`; the tree holds **12 regular files**. They are, by directory:
`notes/` → `day1.txt`, `day2.txt`, `.scratch.txt` (3); `logs/` → `auth.log`, `system.log` (2);
`configs/` → `app.conf`, `secret.key`, `shared.tmp` (3); `data/` → `hosts.csv`, `ports.txt`,
`bigfile.dat` (3); `scripts/` → `hello.sh` (1). Note `find -type f` counts the hidden
`.scratch.txt` too — that is why the total is 12 and not 11.

> The success condition is the output of `find /root/pen103 -type f | wc -l` on your own
> freshly-seeded tree, which is `12`. Before Exercise 7 (which adds `secure/secret.key`) the count
> is 12; afterwards it is 13.

**Why this works:** `whoami` prints your username; the final prompt character encodes privilege
(`#` root, `$` normal). `find <dir> -type f` walks the whole subtree and lists only regular files,
and piping to `wc -l` ("word count, lines") turns that list into a single number. `ls -R`
(recursive) would also show the tree but is harder to count.

---

## Exercise 2 — Navigation and hidden files

```bash
root@kali:~# cd pen103/notes        # relative path: we are in /root, so this is /root/pen103/notes
root@kali:~/pen103/notes# ls -a
.  ..  .scratch.txt  day1.txt  day2.txt
root@kali:~/pen103/notes# cd        # no argument -> straight back to home
root@kali:~# pwd
/root
```

Record: relative command `cd pen103/notes`; the `ls -a` listing including the hidden
**`.scratch.txt`**; landed back in `/root`.

**Why this works:** a **relative path** is resolved from your current directory, so from `/root`,
`pen103/notes` means `/root/pen103/notes` — no leading `/`. A **hidden file** is just one whose name
starts with `.`; plain `ls` omits those, and `-a` ("all") includes them (along with `.` = this
directory and `..` = the parent). `cd` with no argument always returns to your home directory
(`/root` for root), which is why it needs no path.

**Dead end worth knowing:** `ls -A` is like `-a` but drops the `.` and `..` entries — handy when you
only care about real hidden files.

---

## Exercise 3 — Read the manual to find a flag

```bash
root@kali:~# ls --help | grep -iE 'time|human'
  -h, --human-readable   with -l and -s, print sizes like 1K 234M 2G etc.
  -t                     sort by time, newest first
...
# put them to work:
root@kali:~# ls -lt --human-readable /root/pen103/data     # or: ls -lth /root/pen103/data
total 1.5M
-rw-r--r-- 1 root root 1.5M Dec 16 09:00 bigfile.dat
-rw-r--r-- 1 root root   57 Dec 16 09:00 hosts.csv
-rw-r--r-- 1 root root   20 Dec 16 09:00 ports.txt
```

Record: the sort-by-time flag is **`-t`** (newest first); the human-readable size flag is **`-h`**
(long form `--human-readable`); example `ls -lth /root/pen103/data`; source read: `ls --help`
(or `man ls` if you installed `man-db`).

**Why this works:** rather than memorising flags, you *looked them up*. `ls --help` prints a usage
summary to the terminal; piping it through `grep -iE 'time|human'` jumps to the relevant lines
(`-i` case-insensitive, `-E` extended regex so `|` means "or"). `-h` only changes sizes in `-l`/`-s`
output, which is why it is shown together with `-l`.

---

## Exercise 4 — Search inside files with `grep`

```bash
root@kali:~# grep -rn "KLCP-" /root/pen103/logs
/root/pen103/logs/auth.log:8:Dec 16 09:03:06 kali sshd[1007]: session TOKEN=KLCP-7Q2F-ALPHA issued for kali

# if you only want the token itself, print just the match:
root@kali:~# grep -roE "KLCP-[A-Z0-9]+-[A-Z0-9]+" /root/pen103/logs
/root/pen103/logs/auth.log:KLCP-7Q2F-ALPHA
```

Record: token **`KLCP-7Q2F-ALPHA`**, in file `logs/auth.log`, on **line 8**.

**Why this works:** `grep -rn` searches **r**ecursively through a directory and prefixes each hit
with the filename and line **n**umber (`file:line:text`). The pattern `KLCP-` is plain text, which
is enough to land on the line. To extract just the token, `-o` prints only the matched substring and
`-E` lets you write a regular expression (`[A-Z0-9]+` = one or more capital letters or digits).

**Dead end worth knowing:** `cat logs/auth.log | grep KLCP` works but is a "useless use of `cat`" —
`grep` can open the file itself (`grep KLCP logs/auth.log`), and only with `-r` or a filename does
it tell you *which* file matched.

---

## Exercise 5 — Find files by property

```bash
# 1) larger than 1 MB
root@kali:~# find /root/pen103 -type f -size +1M
/root/pen103/data/bigfile.dat

# 2) world-writable (writable by "others")
root@kali:~# find /root/pen103 -type f -perm -o+w
/root/pen103/configs/shared.tmp
```

Record: the >1 MB file is **`/root/pen103/data/bigfile.dat`** (found with `-size +1M`); the
world-writable file is **`/root/pen103/configs/shared.tmp`** (found with `-perm -o+w`).

**Why this works:** `find` keeps entries that pass every test. `-type f` limits to regular files;
`-size +1M` means "strictly larger than 1 mebibyte" (the `+` means "greater than"; `-1M` would mean
"smaller than"). `-perm -o+w` matches any file whose "others" set includes the write bit — the
leading `-` means "at least these bits are set" (an exact match would be `-perm 666`). The
world-writable search is exactly the kind of audit you run on a real host: anyone can tamper with
such a file.

**Dead end worth knowing:** `ls -lR | grep rw-` is a fragile way to hunt permissions; `find -perm`
is precise and recurses for you.

---

## Exercise 6 — Build a report with a pipeline

```bash
root@kali:~# grep "Failed password" /root/pen103/logs/auth.log \
  | awk '{print $11}' | sort | uniq -c | sort -rn > /root/pen103/report.txt

root@kali:~# cat /root/pen103/report.txt
      3 10.0.0.5
      2 10.0.0.12
      1 10.0.0.9
```

Record: top source IP **`10.0.0.5`** with **3** failed attempts; the pipeline is the one above.

**Why this works, stage by stage:**

1. `grep "Failed password" .../auth.log` keeps only the failed-login lines (drops the listening,
   accepted-login and token lines).
2. `awk '{print $11}'` prints the 11th whitespace-separated field. In
   `... Failed password for root from 10.0.0.5 port 50122`, field 11 is the IP. (A format-agnostic
   alternative: `grep -oE '[0-9]+(\.[0-9]+){3}' ` after a second grep, or
   `awk '{print $(NF-2)}'` since the IP is two fields before the end.)
3. `sort` groups identical IPs together (required before `uniq`).
4. `uniq -c` collapses adjacent duplicate lines into one, prefixed with the count.
5. `sort -rn` sorts that **n**umerically (`-n`) in **r**everse (`-r`), so the busiest IP is first.
6. `> /root/pen103/report.txt` redirects the final output into the file, creating it.

The **`>`** writes (and would overwrite) the report; use `>>` if you wanted to append to an existing
one. This five-stage pattern — `grep | field | sort | uniq -c | sort -rn` — is the canonical way to
rank "who/what appears most" in any log and you will reuse it constantly.

---

## Exercise 7 — Copy, protect a secret, and make a script runnable

```bash
# 1) new directory + COPY (not move) the key
root@kali:~# mkdir /root/pen103/secure
root@kali:~# cp /root/pen103/configs/secret.key /root/pen103/secure/
root@kali:~# ls -l /root/pen103/configs/secret.key    # original still there -> it was a copy
-rw-r--r-- 1 root root 34 Dec 16 09:00 /root/pen103/configs/secret.key

# 2) lock the COPY to owner-only (read+write), nothing for group/others
root@kali:~# chmod 600 /root/pen103/secure/secret.key
root@kali:~# ls -l /root/pen103/secure/secret.key
-rw------- 1 root root 34 Dec 16 09:00 /root/pen103/secure/secret.key

# 3) make the script executable for the OWNER only, then run it
root@kali:~# chmod u+x /root/pen103/scripts/hello.sh
root@kali:~# ls -l /root/pen103/scripts/hello.sh
-rwxr--r-- 1 root root 48 Dec 16 09:00 /root/pen103/scripts/hello.sh
root@kali:~# /root/pen103/scripts/hello.sh
hello from the pen103 lab
```

A correct `findings.txt` deliverable block:

```
secret.key copy perms:  -rw-------        # ls -l /root/pen103/secure/secret.key
octal equivalent:       600               # rw-=6, ---=0, ---=0
made script runnable:    chmod u+x /root/pen103/scripts/hello.sh
script output:           hello from the pen103 lab
```

**Why this works:**

- `cp src dst` **copies** (the original remains), where `mv` would have moved/renamed it. You proved
  it was a copy by confirming the source `secret.key` still exists.
- `chmod 600` sets the mode in **octal**: owner `rw-` = 4+2 = 6, group `---` = 0, others `---` = 0.
  That is the standard mode for a private key or secret — only the owner can read or write it. (The
  equivalent symbolic form is `chmod u=rw,go= secret.key`.)
- `chmod u+x` adds **only** the execute bit for the **u**ser/owner (`+x` adds, leaving read for
  everyone untouched); the script now shows `-rwxr--r--`. A file needs the execute bit before the
  kernel will run it — without it you would get "Permission denied".
- Running it by its path (`/root/pen103/scripts/hello.sh`) executes it and prints its one line. The
  `#!/usr/bin/env bash` first line (the **shebang**) tells the kernel which interpreter to use.

**Dead end worth knowing:** `chmod 777` would also make the script runnable, but it grants write and
execute to *everyone* — the over-permissive habit the module warns against. Grant the least that
works: `u+x` (or `700`) here.

---

## Self-check quiz

Try to answer before reading the solutions.

1. What is the difference between a **terminal**, a **shell**, and a **command**?
2. In the prompt `root@kali:~#`, what does each of `root`, `kali`, `~` and `#` tell you?
3. Give the **absolute** path of the module's logs directory, and a **relative** path to it from
   `/root/pen103/notes`.
4. In one sentence each, when do you reach for `grep` versus `find`?
5. What is the difference between `>` and `>>`, and why is `>` dangerous?
6. Read this mode string: `-rwxr-x---`. Who can do what, and what is the octal equivalent?
7. You have an SSH private key with mode `644` and `ssh` refuses to use it. What command fixes it,
   and to what mode?
8. What does each stage of `grep X f | sort | uniq -c | sort -rn` contribute?
9. Why does `cp` on a directory fail without `-r`, and what is the matching flag/concern for `rm`?
10. On the Kali Docker image you are `root` (`uid=0`). Name two ways that changes how this lab
    behaves compared with working as an ordinary user.

### Answers

1. A **terminal** is the window (screen + keyboard). A **shell** (Zsh/Bash) is the program inside it
   that reads and runs what you type. A **command** is one instruction: a program name plus optional
   options (flags) and arguments.
2. `root` = your username; `kali` = the hostname; `~` = your current directory is your home
   directory; `#` = you are root (an ordinary user would see `$`).
3. Absolute: `/root/pen103/logs`. Relative from `/root/pen103/notes`: `../logs` (up one level with
   `..`, then into `logs`).
4. Use **`grep`** to search for text **inside** files (which lines match a pattern). Use **`find`**
   to search **for** files by their properties (name, type, size, permissions, time).
5. `>` redirects output to a file, **overwriting** (emptying) it first; `>>` **appends** to it.
   `>` is dangerous because it silently destroys the previous contents of an existing file.
6. `-rwxr-x---`: it is a regular file (`-`); the **owner** has read+write+execute (`rwx`), the
   **group** has read+execute (`r-x`), **others** have nothing (`---`). Octal = 7 (4+2+1), 5 (4+1),
   0 → **750**.
7. `chmod 600 <keyfile>` (owner read/write only). `ssh` refuses keys that are readable by group or
   others; `600` is the expected mode (`400` also works for read-only use).
8. `grep X f` keeps matching lines; `sort` groups identical lines together; `uniq -c` collapses
   adjacent duplicates into one line with a count; `sort -rn` sorts those counts numerically,
   highest first — giving a "most frequent" ranking.
9. A directory contains other entries, so copying or deleting it is a recursive operation the tools
   refuse to do implicitly as a safety measure: `cp` needs `-r` (recursive) to copy a tree, and `rm`
   needs `-r` to delete one — with `rm -r` being permanent and un-undoable, so double-check the path.
10. Any two of: as `uid=0` you **bypass permission checks**, so permission experiments behave
    differently (you can read/write files regardless of their mode); there is **no safety net** for
    mistakes like `rm -rf` (root can delete system files); the prompt shows `#` not `$`; and
    `chown`, which needs root, "just works" where a normal user would be refused.
