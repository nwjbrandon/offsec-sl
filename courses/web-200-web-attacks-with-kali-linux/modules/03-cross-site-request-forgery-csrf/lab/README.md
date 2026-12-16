# Lab: Cross-Site Request Forgery (CSRF)

Course: WEB-200 (Web Attacks with Kali Linux) · Module 03 · Level 200 (OSWA)

## Goal

Against a local, intentionally-vulnerable bank app, **find a CSRF-vulnerable action, forge it from a
second origin to change a value while authenticated, and then watch the token and `SameSite` defenses
block the same attack at higher security levels.** Everything runs on your own machine: the target is a
loopback-bound Docker container, and the "attacker" site is a Python `http.server` you run yourself.
No third-party system is ever touched.

The target is **ACME Bank**, with a DVWA-style security level (`low | medium | high`) you set in the
app. Two forged state changes each reveal a flag:

- change the profile e-mail to `attacker@evil.local` → `WEB200-CSRF{...email...}`
- transfer `>=500` to payee `mallory` → `WEB200-CSRF{...transfer...}`

Recovering a flag proves the corresponding forged request actually took effect.

## Requirements

- **Docker** with the Compose plugin (`docker compose version`).
- A web browser (Firefox or any Chromium-based browser) with DevTools.
- **Python 3** on the host (for the attacker site and small helpers) — `python3 --version`.
- `curl` for the deterministic server-side proof.
- Optional: **Burp Suite** Community (proxy + "Generate CSRF PoC").
- The ability to add one line to your hosts file (needs `sudo`).

## Setup

### 1. Start the target

```bash
cd <this lab directory>
docker compose up -d --build
```

The bank is now at **http://127.0.0.1:8080** (bound to loopback only). Log in with **victim /
hunter2**. You can change the security level at `/security` and reset all state at `/reset`.

### 2. Add a second *site* for the attacker page

CSRF is a *cross-site* attack, and the browser's `SameSite` logic keys on the registrable **site**,
not the origin — so `127.0.0.1:8080` and `127.0.0.1:9000` are the **same** site and would not exercise
`SameSite` at all. Give the attacker a genuinely different site that still resolves to your machine:

```bash
echo "127.0.0.1 evil.local" | sudo tee -a /etc/hosts
```

(Windows: add `127.0.0.1 evil.local` to `C:\Windows\System32\drivers\etc\hosts`.)

### 3. Host the attacker page

Put the PoC HTML files you craft during the exercises into the `attacker/` directory beside this
README, then serve them:

```bash
cd attacker
python3 -m http.server 9000 --bind 127.0.0.1
```

Your malicious page is now at **http://evil.local:9000/<file>.html** — a different site from the bank.

### Why this works over plain HTTP

The bank sets its session cookie `Secure; SameSite=...`. Browsers honour `Secure` and `SameSite=None`
over **http** when the host is a loopback address (`127.0.0.1`), because loopback is treated as a
trustworthy context. That lets the lab demonstrate real `SameSite` behaviour with no TLS and no
certificates to trust.

## Topology

```
   YOU (browser + curl + http.server), all on one host, all loopback

   http://evil.local:9000   ──forged request──▶   http://127.0.0.1:8080
   (attacker site, your               (cross-site:            (ACME Bank, Docker,
    python http.server,                evil.local  vs          victim session cookie
    serves PoC HTML)                   127.0.0.1)              Secure; SameSite=<level>)

   /etc/hosts:  127.0.0.1  evil.local
```

## Exercises

Work in order; each builds on the last. Record method, URL, parameters and results as you go — the
self-check quiz in `answers/` refers back to them. **Do not read `answers/` until you are done.** Set
the bank's security level to **low** to begin, and hit `/reset` whenever you want a clean account.

### Exercise 1 — Inventory the state-changing actions

With the security level on **low**, log in and exercise the app (change the e-mail, make a transfer),
proxying through Burp or watching DevTools → Network.

**Success condition:** you produce a list of every **state-changing** request with its method, URL and
exact parameters, and you can name which action is driven over **GET** (a design smell) versus POST.

### Exercise 2 — Judge each action's CSRF exposure

For each action from Exercise 1, determine (a) whether the request contains an **unpredictable
anti-CSRF token**, and (b) the session cookie's **`SameSite`** value (read the `Set-Cookie` from
`/login`).

**Success condition:** a per-endpoint verdict stating, for each action, "forgeable cross-site:
yes/no" with the reason (token present/absent; `SameSite` value). At level low you should conclude both
actions are forgeable.

### Exercise 3 — Prove the server-side flaw with `curl`

Before writing any HTML, demonstrate at the server layer that the e-mail change is accepted with no
proof of intent. Log in with `curl` to a cookie jar, then replay the e-mail-change request supplying
**no token**, and confirm the change.

**Success condition:** `GET /account` (via the same cookie jar) shows the e-mail is now
`attacker@evil.local`. State the exact `curl` commands that achieved it.

### Exercise 4 — Forge a POST with an auto-submitting form

Still at **low**, craft an HTML page in `attacker/` that auto-submits a hidden form POSTing
`email=attacker@evil.local` to the bank. Serve it from `http://evil.local:9000`, and load it in the
browser **while logged in** to the bank in another tab.

**Success condition:** after the page loads, the bank's `/account` page shows the e-mail changed and
reveals the **e-mail-CSRF flag** `WEB200-CSRF{...}`. Capture the flag. (Confirm in DevTools that the
cross-site POST carried the `sid` cookie.)

### Exercise 5 — Forge a GET with an `<img>` tag

Reset the account. Craft a second PoC page that forges the **GET** money transfer (`to=mallory`,
`amount=500`) using nothing but an auto-loading `<img>` tag. Load it from `evil.local` while
authenticated.

**Success condition:** the bank shows the balance reduced by 500, `mallory` added as a payee, and the
**transfer-CSRF flag**. Capture it.

### Exercise 6 — Defeat a weak token (medium level)

Set the security level to **medium** and reset. The e-mail form now carries a `user_token`. Investigate
the token: is it random? does it change between sessions? is it tied to your session, or derivable from
something the attacker knows? Then (a) bypass it to change the e-mail again, **and** (b) show that the
GET transfer endpoint is still forgeable at medium.

**Success condition:** you recover **both** flags again at the **medium** level, and you can state in
one sentence *why* the medium token is not a real defense.

### Exercise 7 — Confirm the defenses hold (high level) and write the fix

Set the security level to **high** and reset. Re-run your Exercise 4/5/6 PoCs unchanged.

**Success condition:** every forged request is now **rejected** (no flags appear), and you can name
**which** control blocked each one — the `SameSite=Strict` cookie, the session-bound token, and/or the
Origin/Referer check. As the deliverable, write a short remediation note (2–4 bullet points) that would
fix the low/medium app, mapping each bullet to the specific flaw it closes.

## Teardown / reset

```bash
# reset app state without restarting (or browse http://127.0.0.1:8080/reset):
curl -s http://127.0.0.1:8080/reset -o /dev/null

# stop and remove the target:
docker compose down

# stop the attacker site: Ctrl-C in its terminal.

# remove the hosts entry you added (edit the file and delete the evil.local line), e.g. on Linux:
sudo sed -i '/127\.0\.0\.1 evil\.local/d' /etc/hosts
```

The container keeps no volumes, so `docker compose down` discards all state. Re-running
`docker compose up -d --build` gives you an identical, clean target every time.
