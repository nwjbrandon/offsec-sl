# Lab: Command Injection — breaking out of a shell call

Course: WEB-200 (Web Attacks with Kali Linux) · Module 11 · Level 200 (OSWA)

## Goal

Work the full OS command-injection methodology against one intentionally vulnerable "NetDiag" web
app you run locally: **detect** the injection, achieve **in-band** execution, confirm a **blind**
injection by **time delay**, **exfiltrate** a value over an **out-of-band** channel, **bypass a naive
character filter**, and finally land an **interactive reverse-shell foothold**. You finish holding
four markers plus two technique proofs, each a measurable success condition:

```
TASK A  detection     -> you make an injected command's output appear in the HTTP response (e.g. `id`)
FLAG 1  in-band exec  -> read the planted file: CMDI-LAB{in_band_c0mmand_exec}
TASK B  blind (time)  -> an injected `sleep N` delays the /resolve response by ~N seconds
FLAG 2  OOB exfil     -> exfiltrate CMDI-LAB{blind_00b_exf1l} to YOUR listener from the blind endpoint
FLAG 3  filter bypass -> through /trace (blocks ; & | ` $( space) read: CMDI-LAB{filter_byp4ss_ifs}
FLAG 4  foothold      -> catch a reverse shell and read: CMDI-LAB{interactive_f00thold}
```

Everything is **localhost / your own containers** only. The listener is a container on a private
Docker network — never an external host. **Never** point any payload, fuzzer, or scanner at a system
you do not own. This app is deliberately insecure; do not expose it beyond `127.0.0.1`.

## Requirements

- **Docker** with the Compose plugin (`docker compose version` >= v2). The lab builds two images from
  pinned bases (`python:3.12.7-alpine3.20` for the app, `alpine:3.20` for the listener, plus pinned
  `flask==3.0.3`/`werkzeug==3.0.4`). Internet is needed once to pull bases and packages; after that it
  runs offline.
- `curl` on your host (and a browser if you like). Optional, recommended: **Burp Suite** or **ZAP**
  (to see and edit exact request bytes), and `ffuf`/Intruder + a command-injection payload list for
  the detection exercise.
- ~250 MB disk. No other containers required.
- Files shipped beside this README:
  - `docker-compose.yml` — the `web` (vulnerable) and `listener` (your catcher) services on a private
    network.
  - `Dockerfile` — builds the app and **plants the four markers** under `/opt/netdiag` (outside the
    web root; the app never links to them).
  - `app/app.py` — the vulnerable application source (read it only after you have tried the exercises).
  - `listener/Dockerfile` — your netcat/Python callback container.

## Setup

```bash
cd lab/
docker compose up -d --build
docker compose ps                         # cmdi-lab-web and cmdi-lab-listener should be "Up"
curl -s http://127.0.0.1:8000/            # the NetDiag Console home page
```

Browse to <http://127.0.0.1:8000/>. You will see three endpoints: `/ping` (shows output), `/resolve`
(queues a lookup, shows nothing), and `/trace` (hardened ping). Those drive the exercises.

### Driving your listener

The `listener` container is yours to control. You exec into it to run a catcher; the `web` container
reaches it at the hostname **`listener`** on the private network.

```bash
# An HTTP catcher for out-of-band callbacks / exfil (Exercise 4), on listener:9000:
docker compose exec listener python3 -m http.server 9000

# A TCP catcher for a reverse shell (Exercise 6), on listener:4444:
docker compose exec listener nc -lvnp 4444
```

Run these in a separate terminal (they stay in the foreground so you can watch the callbacks arrive).

## Network diagram

```
   You (Kali / host)                    Docker: private network "cmdi" (localhost only)
  ┌─────────────────┐                  ┌───────────────────────────────────────────────┐
  │ curl / browser  │   HTTP :8000     │  cmdi-lab-web  (Flask, user "web")             │
  │ Burp · ffuf     │ ───────────────► │   GET /ping?host=     in-band  (returns output)│
  │                 │  127.0.0.1       │   GET /resolve?host=  BLIND    (output dropped) │
  └─────────────────┘                  │   GET /trace?host=    in-band behind blocklist  │
        │                              │        │  shells out: /bin/sh -c "ping ... <host>"│
        │ docker compose exec          │        ▼                                        │
        │                              │   markers in /opt/netdiag/ (never web-exposed): │
        ▼                              │     flag.txt  blind_secret.txt                  │
  ┌─────────────────┐   callbacks      │     filtered.txt  shell_flag.txt                │
  │ cmdi-lab-listener│ ◄────────────── │  web reaches you as host "listener"             │
  │  nc -lvnp 4444   │  :4444 / :9000   │  (shell / HTTP callbacks)                       │
  │  http.server 9000│                 └───────────────────────────────────────────────┘
  └─────────────────┘
        all traffic stays on this machine — nothing is published off 127.0.0.1
```

## Exercises

Do them in order; each builds on the last. Record the exact request you sent for every success
condition. No solutions here — see `../answers/` only after you have tried.

> **Encoding reminder:** shell metacharacters must be URL-encoded in a query string. The easiest way
> is `curl --get --data-urlencode 'host=<raw payload>' http://127.0.0.1:8000/<endpoint>`, which
> encodes for you, or edit the raw request in Burp Repeater.

### Exercise 1 — Detect the injection (TASK A)

Start with `/ping`. Send a legitimate value and note the normal response, then try to make a *second*
command run by appending a shell metacharacter. Rotate through separators until one makes the output
of your own command appear alongside (or instead of) the ping output.

**Success condition:** the HTTP response from `/ping` contains the output of a command you injected —
for example a line beginning `uid=` from `id`. Write down which separator(s) worked.

### Exercise 2 — In-band execution: read the planted flag (FLAG 1)

Using the injection you confirmed, run real commands. Enumerate what the `web` user can see, then read
the file the application never exposes.

**Success condition:** your response body contains `CMDI-LAB{in_band_c0mmand_exec}` (the file lives at
`/opt/netdiag/flag.txt`).

### Exercise 3 — Confirm a blind injection by time delay (TASK B)

Switch to `/resolve`. It always answers with the same "queued" message no matter what you send —
output is discarded. Prove your command still executes by making it take a measurable amount of time,
and compare against a baseline request.

**Success condition:** a `/resolve` request carrying your injected delay takes approximately the delay
longer than a baseline `/resolve` request (demonstrate it tracking at two different delay values, e.g.
3 s and 8 s). Capture the timings (`curl -w "%{time_total}"`).

### Exercise 4 — Exfiltrate a value over an out-of-band channel (FLAG 2)

`/resolve` returns no data, so reading a secret there requires a side channel. Start your HTTP catcher
on `listener:9000` (see "Driving your listener"), then inject a command that reads
`/opt/netdiag/blind_secret.txt` and sends it to your listener. Encode the data so it survives the URL.

**Success condition:** your listener logs a request whose path, once decoded, is
`CMDI-LAB{blind_00b_exf1l}`. Record both the captured request line and your decode step.

### Exercise 5 — Bypass the naive character filter (FLAG 3)

`/trace` rejects the request if the input contains any of `;  &  |  `` ` ``  $(  ` (space) or (tab).
A plain `127.0.0.1;cat ...` is blocked. Defeat the blocklist using only allowed bytes — think about
how to express a **command separator** and **whitespace** without the forbidden characters — and read
`/opt/netdiag/filtered.txt`.

**Success condition:** your response body contains `CMDI-LAB{filter_byp4ss_ifs}`. In your notes, state
exactly which allowed constructs you used in place of the blocked ones.

### Exercise 6 — Catch a reverse shell: interactive foothold (FLAG 4)

Combine everything. Start a TCP catcher on `listener:4444`, then use the in-band `/ping` injection to
launch a **reverse shell** that connects back to `listener:4444` and attaches a shell. Background the
connect-back so the HTTP request can return. When the shell lands, read the final marker.

**Success condition:** you have an interactive prompt from inside `cmdi-lab-web` on your listener, and
you can `cat /opt/netdiag/shell_flag.txt` to retrieve `CMDI-LAB{interactive_f00thold}`.

## Teardown / reset

```bash
cd lab/
docker compose down                              # stop and remove both containers + the network
docker image rm cmdi-lab-web:1.0 cmdi-lab-listener:1.0   # optional: remove the built images
```

Nothing is written to your host; removing the containers destroys the planted markers with them. To
reset to a clean state, run `docker compose up -d --build` again.
