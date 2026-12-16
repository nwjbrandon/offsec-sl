# Lab: Understanding Web Attacks

Course: SEC-100 · Module 19 · Level 100

A gentle, fully-local, hands-on tour of the most common web-attack classes. You will run a
deliberately vulnerable web app on your own machine, watch a real request go by, and trigger a handful
of classic flaws yourself so the concepts in `content.md` stop being abstract. Everything is
observe-and-understand, beginner level. The exercises build on each other and the last one ties them
together with a defender's write-up.

> **Authorized target only.** The app in this lab runs on *your* computer, bound to `127.0.0.1`
> (localhost) so nothing outside your machine can reach it. These techniques are a crime against any
> system you do not own or are not explicitly authorized to test. Practise them here, never on a live
> website.

## Goal

- See the HTTP request/response cycle in your browser's developer tools and in `curl`.
- Trigger, at a proof-of-concept level, reflected/DOM XSS, a SQL-injection login bypass, an IDOR, a
  broken-access-control find, and a security-misconfiguration disclosure.
- For each finding, name its OWASP 2021 category and its primary defence.

## Requirements

- Docker and the Docker Compose plugin (`docker compose version` should work).
- A modern browser with developer tools (Chrome, Firefox or Edge). **Use a throwaway/private window** so
  the lab's cookies and tokens stay separate from your real browsing.
- `curl` on the command line (preinstalled on macOS/Linux; on Windows use WSL, Git Bash or PowerShell).
- `python3` to run the optional progress checker.
- ~1.5 GB free disk for the image, a couple of minutes for first start.

## Files in this lab

| File | Purpose |
|------|---------|
| `docker-compose.yml` | Starts OWASP Juice Shop (pinned `v17.3.0`), bound to localhost only |
| `hints.md` | Graded nudges if you get stuck - **not** full solutions |
| `check.py` | Asks the app which exercises you have solved and prints a scoreboard |

## Setup

```bash
# From this lab directory:
docker compose up -d          # pulls the image on first run, then starts it

# Give it ~30-60 seconds to boot, then confirm it is up:
curl -I http://127.0.0.1:3000/        # expect: HTTP/1.1 200 OK
```

Open <http://127.0.0.1:3000> in a private browser window. You should see the Juice Shop store front.
Dismiss the welcome/cookie banners. You now have a self-contained target with its own fake products and
users. Because its database lives in memory, you can reset everything at any time with
`docker compose restart`.

## "Network" diagram

```
   Your machine (localhost only -- nothing exposed to the network)
   ---------------------------------------------------------------
     Browser / curl  --->  127.0.0.1:3000  --->  [ Juice Shop container ]
                                                   Angular front end
                                                   Node/Express API
                                                   in-memory SQLite DB
```

## How success is measured

Juice Shop has a built-in **Score Board** that marks a challenge *solved* the moment the server detects
you pulled it off. That is your measurable success condition. You can:

- watch for the green **"Challenge solved"** toast in the app, and/or
- open the **Score Board** (you will find it in Exercise 5) to see solved challenges, and/or
- run `python3 -I check.py` from this directory for a text scoreboard of the tracked exercises.

## Exercises

Do them in order. Read only `content.md` and, if stuck, one hint at a time from `hints.md`. No
solutions here.

### Exercise 1 - Read and tamper with a request (easy)

Open DevTools (F12) -> **Network** tab. In the app, go to **Account -> Login** and submit a deliberately
wrong email/password. Find the request that was sent.

**Record (success = you can answer all four):**
1. The HTTP **method** and **path** of the login request.
2. The **status code** returned for the failed login.
3. The `Content-Type` of the request body and what format the credentials are sent in.
4. After a *successful* login later, where the app stores the token it receives (hint: it is not a
   cookie - check browser storage).

No flag here - this exercise is about being able to *see* the conversation. Try "Copy as cURL" on the
request and re-run it in your terminal.

### Exercise 2 - Reflected / DOM XSS (easy-medium)

Use the store's **search** box. Your search term is reflected back into the results page. Craft a search
term that makes the browser execute script instead of displaying text.

**Success condition:** an `alert` pop-up appears in the page, and the **"DOM XSS"** challenge shows as
solved (toast / Score Board / `check.py`). A harmless `alert` is the proof; in `content.md` note what a
real attacker would do instead.

### Exercise 3 - SQL-injection login bypass (medium)

Return to **Account -> Login**. Without knowing any valid password, log in as the application's
administrator by injecting into the login form.

**Success condition:** you are logged in to an account you never had credentials for (an account email
appears under the account menu), and the **"Login Admin"** challenge shows as solved. Record the email
of the account you landed in - that is your "flag" for this exercise.

### Exercise 4 - IDOR: read another user's basket (medium)

While logged in (use your Exercise 3 session), add an item to your basket and watch the
`GET /rest/basket/<id>` request in the Network tab. Your basket has a numeric id. Retrieve a basket that
is **not** yours by changing that id, reusing your own `Authorization` token.

**Success condition:** you receive basket data for a different id than your own (a different user's
basket), and the **"View Basket"** challenge shows as solved. Record the id you accessed and note why
the server let you.

### Exercise 5 - Broken access control: find the hidden Score Board (medium)

The Score Board page is deliberately not linked in the menu, yet the server still serves it to anyone
who asks. Reach it without being given the URL.

**Success condition:** the Score Board loads in your browser, and the **"Score Board"** challenge is
marked solved. Note in your write-up why "unlinked" is not the same as "access-controlled."

### Exercise 6 - Security misconfiguration: headers and errors (medium)

Two parts:
1. Run `curl -I http://127.0.0.1:3000/` and compare the response headers against the OWASP secure-headers
   list. List at least two security headers that are **missing**.
2. Provoke the application into returning a verbose server error (a `500`) by sending input of the wrong
   shape to an API endpoint, and read what the error body discloses.

**Success condition:** you can name the missing headers, AND the **"Error Handling"** challenge shows as
solved (or you can quote a stack-trace/internal detail leaked by the error). Note what an attacker learns
from each.

### Exercise 7 - Capstone: chain and write it up (harder)

No new technique - put the pieces together and think like a defender.

1. Log in via the SQLi bypass (Ex 3), then from that session read another user's basket (Ex 4) in one
   continuous flow, using `curl` with the token you obtained. Show the two requests.
2. Produce a short **findings table** covering Exercises 2-6: for each, write the four-part shape from
   `content.md` (**what it is / your example / impact / basic fix**) and tag it with its **OWASP 2021
   category**.

**Success condition:** a one-page write-up that (a) shows the chained SQLi -> IDOR requests and (b)
correctly maps all five findings to their OWASP category and primary defence. This is checked by you
against the `content.md` mitigation table, not by the server.

## Scoreboard

| # | Exercise | Measurable success | Tracked by `check.py`? |
|---|----------|--------------------|------------------------|
| 1 | Observe/tamper a request | Answer the four recorded facts | No (self-checked) |
| 2 | Reflected/DOM XSS | `alert` fires; "DOM XSS" solved | Yes |
| 3 | SQLi login bypass | Logged in as admin; "Login Admin" solved | Yes |
| 4 | IDOR basket | Read another basket; "View Basket" solved | Yes |
| 5 | Broken access control | Score Board reached; "Score Board" solved | Yes |
| 6 | Security misconfiguration | Missing headers named; "Error Handling" solved | Yes |
| 7 | Capstone chain + write-up | Chained requests + OWASP mapping | No (self-checked) |

Run `python3 -I check.py` any time to see which tracked challenges the server agrees you solved.

## Teardown / reset

```bash
# Full reset without removing anything (fresh in-memory DB):
docker compose restart

# Stop and remove the container entirely:
docker compose down

# Optional: reclaim the ~1.5 GB image when you are completely done:
docker image rm bkimminich/juice-shop:v17.3.0
```

Because Juice Shop stores everything in memory, `docker compose down` returns your host to exactly its
prior state - no volumes, no leftover files, nothing bound beyond localhost.
