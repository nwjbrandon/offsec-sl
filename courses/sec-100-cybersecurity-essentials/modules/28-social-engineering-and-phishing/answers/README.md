# Answers: Social Engineering and Phishing

Course: SEC-100 (Cybersecurity Essentials) · Module 28 · Level 100

Worked solutions to the lab in `../lab/`. Try each exercise first - the value is in the reasoning, not the
final string. All commands run from the `lab/` directory. Nothing here touches the network.

## Sample key (what each message actually is)

| id | File | Verdict | In one line |
|----|------|---------|-------------|
| s1 | `s1_newsletter.eml` | **legit** | Internal IT newsletter; aligned domain, full auth pass, no action asked. |
| s2 | `s2_mailbox_full.eml` | **phish** | Credential harvest; look-alike domain, mismatched link, auth fail, urgency. |
| s3 | `s3_ceo_wire.eml` | **phish** | BEC / CEO fraud; `Reply-To` off-domain, urgent secret wire, DMARC fail. |
| s4 | `s4_password_reset.eml` | **legit** | A reset from the real auth domain, full auth pass, safe wording. |
| s5 | `s5_invoice_attachment.eml` | **phish** | Typosquat domain + HTML "invoice" credential page; **auth passes anyway**. |
| s6 | `s6_mfa_verify.eml` | **phish** | Brand-impersonation AiTM lure; subdomain-deception link, auth fail. |

Four phishing, two legitimate. The two traps: **s5 passes SPF/DKIM/DMARC but is still phishing** (the
attacker owns the look-alike domain), and **s4 looks scary (a reset link) but is legitimate**.

---

## Exercise 1 - Read the authentication results

Run `eml_tool.py auth` on each file and read the SPF/DKIM/DMARC line out of `Authentication-Results`.

```bash
for s in samples/s*.eml; do echo "== $s =="; python3 eml_tool.py auth "$s"; done
```

Results and the grader calls that pass:

| id | SPF | DKIM | DMARC | grader |
|----|-----|------|-------|--------|
| s1 | pass | pass | pass | `python3 check.py auth s1 spf=pass dkim=pass dmarc=pass` |
| s2 | fail | none | fail | `python3 check.py auth s2 spf=fail dkim=none dmarc=fail` |
| s3 | softfail | none | fail | `python3 check.py auth s3 spf=softfail dkim=none dmarc=fail` |
| s4 | pass | pass | pass | `python3 check.py auth s4 spf=pass dkim=pass dmarc=pass` |
| s5 | pass | pass | pass | `python3 check.py auth s5 spf=pass dkim=pass dmarc=pass` |
| s6 | fail | none | fail | `python3 check.py auth s6 spf=fail dkim=none dmarc=fail` |

**The odd one out is s5:** it authenticates cleanly, yet it is phishing. SPF/DKIM/DMARC answer "did this
really come from the From domain?" - and here that domain is `nothwind-trading.example`, a typosquat the
attacker legitimately controls and can therefore sign and align. Auth `pass` is about **origin**, not
**trust**. (s3 is `softfail`, not a hard `fail`: the sender's infrastructure is not listed, a weaker signal
than s2/s6's outright spoof, but combined with the DMARC `fail` against `northwind-trading.example` it is
still damning.)

## Exercise 2 - Classify each message

```bash
python3 check.py classify s1 legit
python3 check.py classify s2 phish
python3 check.py classify s3 phish
python3 check.py classify s4 legit
python3 check.py classify s5 phish
python3 check.py classify s6 phish
```

Reasoning per sample:

- **s1 legit.** From `news@mail.northwind-trading.example` (your own domain), DMARC pass, the only link
  goes to the real intranet, and it asks for **no action** - it even says IT will never ask for your
  password. Nothing to do.
- **s2 phish.** `account-northwind-trading.example` is a combosquat, not your domain; SPF/DMARC **fail**;
  the visible link text (`mail.northwind-trading.example`) does not match the real `href`
  (`account-northwind-trading.example/owa/...`); "reactivate within 24 hours or it's deleted" is textbook
  urgency; "Dear User" is a generic greeting.
- **s3 phish (BEC).** The `From` reads as the CEO on your domain, but **`Reply-To` is
  `secure-mail-inbox.example`** - replies leave the company; DMARC **fails** against your domain. No link,
  no attachment - just an **urgent, secret request to move money** ("keep this between us", "before 2pm").
  That shape is business email compromise.
- **s4 legit.** From the real `auth.northwind-trading.example`, DMARC pass, the link is to that same real
  domain, and the wording is responsible ("if you did NOT request this, ignore it; your password has not
  changed"). A reset message is not phishing just because it contains a link - judge the domain and auth.
- **s5 phish.** Despite the auth pass, `nothwind-trading.example` is a **typosquat** (missing `r`), and the
  "invoice" is an **HTML attachment** that renders a sign-in form - a credential page shipped as a file.
  Overdue-invoice urgency completes the picture.
- **s6 phish.** `microsoft-365-alerts.example` is not Microsoft; SPF/DMARC **fail**; the link
  `login.microsoftonline.com.secure-verify.example/...` uses **subdomain deception** (real domain
  `secure-verify.example`); "verify within 2 hours or locked" plus "approve a sign-in prompt" is a classic
  **AiTM / MFA** lure.

## Exercise 3 - Identify the indicators

Vocabulary: `python3 check.py vocab`. Core indicator lists that pass the grader:

```bash
python3 check.py indicators s1 none
python3 check.py indicators s2 lookalike-domain,mismatched-link,urgency,spf-fail,dmarc-fail,credential-harvest
python3 check.py indicators s3 reply-to-mismatch,urgency,unusual-request,dmarc-fail
python3 check.py indicators s4 none
python3 check.py indicators s5 lookalike-domain,suspicious-attachment,urgency
python3 check.py indicators s6 lookalike-domain,brand-impersonation,urgency,spf-fail,dmarc-fail
```

Notes:

- The grader requires all **core** indicators and rejects ones that do **not** apply. Extra *valid*
  observations are tolerated - e.g. for s2 you may also legitimately add `generic-greeting` or
  `display-name-spoof`; for s3 you may add `secrecy`. They will not fail you.
- **s5 deliberately has no `spf-fail`/`dmarc-fail`** - it authenticated. If you reflexively added those,
  the grader rejects them. The point of s5 is that the red flags are the **domain** and the **attachment**,
  not the authentication.
- Legitimate messages (s1, s4) take exactly `none`. Flagging indicators on them fails - that models the
  cost of over-reporting.

## Exercise 4 - Extract and defang the malicious URL

List the links and read the **real href**, not the displayed text:

```bash
python3 eml_tool.py links samples/s2_mailbox_full.eml
```

```
[1] href   : http://account-northwind-trading.example/owa/session/renew?u=jdoe
    shown  : https://mail.northwind-trading.example/reactivate
    WARNING: the displayed URL does not match the real href
```

The malicious target is the **href**. Defang it (http -> hxxp, each `.` -> `[.]`) and submit:

```bash
python3 check.py url s2 "hxxp://account-northwind-trading[.]example/owa/session/renew?u=jdoe"
```

```
[PASS] s2: correct malicious URL, properly defanged.
       marker recovered -> FLAG-SEC100-M28-PHISH-URL-7D21A4
```

**Marker:** `FLAG-SEC100-M28-PHISH-URL-7D21A4`. The grader re-"fangs" your input and compares, so other
defang styles also work, e.g. `hxxp://account-northwind-trading(.)example/owa/session/renew?u=jdoe`. It
**rejects a non-defanged URL** - that is the skill being checked.

Bonus (s6) - note the registrable domain is `secure-verify.example`, not Microsoft:

```bash
python3 check.py url s6 "hxxps://login[.]microsoftonline[.]com[.]secure-verify[.]example/validate?session=7f3a"
```

## Exercise 5 - Inspect the attachment safely

```bash
python3 eml_tool.py attachments samples/s5_invoice_attachment.eml
```

```
Invoice_4471.html  [text/html, 609 bytes]
```

A genuine invoice is almost always a **PDF**. An **HTML** file named `Invoice_*.html` that, when opened,
shows a "sign in to pay" form is a **credential-harvesting page delivered as a file** - a trick to bypass
URL filtering (the phishing page travels *inside* the email instead of as a link). You identify this from
the **MIME type and filename alone** and never open it. Model `answers_notes.md` entry:

```
s5 attachment: Invoice_4471.html, MIME type text/html, 609 bytes.
Red flag: an invoice should be a PDF; an HTML "invoice" that asks you to sign in is a
credential page shipped as a file to dodge link filters. Do not open it.
```

Classification/indicators from Exercises 2-3 still hold:
`python3 check.py classify s5 phish` and
`python3 check.py indicators s5 lookalike-domain,suspicious-attachment,urgency` both `[PASS]`.

## Exercise 6 - Write the reporting action (capstone)

Any one phishing sample is acceptable; here is a model for **s2** that satisfies all five required items.

```
PHISHING REPORT - s2 "Your mailbox is full" to jdoe@northwind-trading.example

1. Verdict: PHISHING. Top indicators: look-alike domain
   (account-northwind-trading.example, not our domain), mismatched link (shown
   text vs real href), hard SPF/DMARC fail, 24-hour urgency. Credential harvest.
2. Malicious URL (defanged):
   hxxp://account-northwind-trading[.]example/owa/session/renew?u=jdoe
3. User action: do NOT click, reply, or forward casually. Use the Report Phishing
   button (or forward as an attachment to abuse@ so headers survive), then delete.
4. If already acted: if the user clicked and entered credentials, report immediately
   (speed matters) - IT will reset the password, revoke active sessions/tokens, and
   check the mailbox for attacker-created forwarding/inbox rules.
5. Control that would have helped: enforcing DMARC (p=reject) blocks exact-domain
   spoofs; a secure email gateway with look-alike-domain detection and time-of-click
   URL rewriting would also catch this; phishing-resistant (FIDO2) MFA would stop the
   stolen password from being usable.
```

For **s3 (BEC)** the structure is the same but there is **no URL** - item 2 describes the fraudulent
request instead ("urgent secret $48,500 vendor wire, reply-to off-domain"), and the key control is
**out-of-band verification and dual authorisation for payments / bank-detail changes**: call Amelia Stone
on a known number before doing anything. Grader support: `python3 check.py classify s3 phish` and
`python3 check.py indicators s3 reply-to-mismatch,urgency,unusual-request,dmarc-fail` both `[PASS]`.

---

## Self-check quiz

Answers follow the questions.

1. What is the difference between **phishing**, **spear phishing**, and **whaling**?
2. A message's inbox display name reads `"Northwind IT"`. Why is that, on its own, worthless as evidence?
3. SPF, DKIM, and DMARC all return `pass` on an email. Can it still be phishing? Explain.
4. In the URL `login.microsoftonline.com.secure-verify.example/validate`, what is the real registrable
   domain, and why?
5. Name the Cialdini-style psychological principle most strongly at work in a "your account closes in 24
   hours" message, and one in a "quick favour from the CEO, keep it between us" message.
6. What is **Business Email Compromise (BEC)**, and why can it succeed with no link or attachment at all?
7. What does it mean to **defang** a URL, and why do it? Defang `http://evil.example/login`.
8. Why is **FIDO2/WebAuthn** (passkeys) called "phishing-resistant" when an SMS one-time code is not,
   given an adversary-in-the-middle (AiTM) attack?
9. Give two reasons a security team runs **authorised simulated-phishing** campaigns, and one risk of
   running them punitively.
10. You receive a password-reset email you did **not** request, from your real provider's domain, passing
    DMARC. Is it phishing? What should you do?

### Quiz answers

1. All three are fraudulent email. **Phishing** is bulk/untargeted; **spear phishing** is tailored to a
   specific person or small group using researched detail; **whaling** is spear phishing aimed at senior
   "big fish" (executives, finance leaders).
2. The display name is **free text set by the sender** and is trivially spoofed; it is not authenticated.
   Judge the actual address, its **domain**, `Reply-To`/`Return-Path`, and the auth results instead.
3. **Yes.** SPF/DKIM/DMARC only prove the message genuinely came from **the domain in the From**. If that
   domain is a look-alike the attacker registered (e.g. `nothwind-trading.example`), it passes auth *for
   itself* and is still phishing. Auth proves **origin, not trustworthiness** - judge the domain and the
   content too. (This is sample s5.)
4. **`secure-verify.example`.** You read a domain from the **right**: the registrable domain is the label
   just to the left of the TLD. `login.microsoftonline.com` here are merely subdomain labels placed on the
   left to look like the brand (subdomain deception).
5. The 24-hour deadline leans on **urgency/scarcity** (with a dose of **fear** of losing access). The CEO
   favour leans on **authority** (plus **liking/trust** and secrecy to suppress verification).
6. BEC is fraud that **impersonates or hijacks a trusted identity** (an executive, colleague, or vendor)
   to redirect **money or data**. It needs no malware because the "payload" is **social** - a believable,
   urgent, often secret request - exploiting authority and process gaps rather than a software flaw.
7. Defanging rewrites a URL so it **cannot be clicked or auto-linked** when shared in tickets/reports,
   while preserving it as evidence: `hxxp://evil[.]example/login`.
8. FIDO2/WebAuthn credentials are **cryptographically bound to the real site's origin**, so they will not
   authenticate to an attacker's look-alike page - even a reverse-proxy AiTM cannot relay them. An SMS OTP
   is just a string the victim will type into whatever page they are on, so an AiTM page captures it (and
   the resulting session cookie) and replays it.
9. Reasons (any two): **measure** real click/report rates, **target** follow-up training, **build and test
   the reporting habit/button**, and **raise awareness**. Running them **punitively** backfires - people
   hide mistakes and stop reporting, which is worse than clicking; simulations should be framed as coaching.
10. **Not necessarily - likely legitimate if** it comes from the provider's real domain, passes DMARC, and
    links only to that real domain (this is sample s4). The safe action: **do nothing / ignore it** (your
    password is unchanged and cannot be reset without the link), and if unsure, go to the service
    **independently** (type the address yourself) or report it to IT - never click the message's link "to
    check".
