# Lab: Social Engineering and Phishing

Course: SEC-100 (Cybersecurity Essentials) · Module 28 · Level 100

## Goal

You are the duty analyst at a fictional company, **Northwind Trading**. Six messages have landed in two
staff mailboxes (`jdoe` and `mchen`) and been pulled for review. Your job is the everyday work of phishing
triage: **analyse each message's headers and authentication, find the indicators, classify it as phishing
or legitimate with justification, safely extract and defang any malicious URL, and write a short reporting
action**.

Everything is **offline and inert**. The `.eml` files are static samples we wrote; every domain uses the
reserved `.example` space (RFC 2606) and every IP is in a reserved documentation range (RFC 5737), so
nothing resolves or routes anywhere. **Nothing is sent, nothing is clicked, nothing is opened.** The lab
runs on **Python 3 standard library only** - no Docker, no installs, no network.

> This lab teaches you to *recognise and report* phishing. It does not teach you to send any, and the
> tools here cannot: `eml_tool.py` only reads the sample files and prints facts about them.

## Requirements

- Python 3 (`python3 --version`, any 3.8+). Standard library only.
- A terminal. No network access, no elevated privileges, nothing to install.

You do **not** need the `answers/` directory to solve this - everything you need is in `content.md` plus
the hints below. Try each exercise before peeking.

## Files in this lab

| File | What it is |
|------|------------|
| `eml_tool.py` | Offline `.eml` inspector: headers, auth results, links, attachments. Never visits anything. |
| `check.py` | Self-grader for your verdicts, auth reading, indicator lists, and extracted URLs. |
| `samples/s1_newsletter.eml` | Internal IT newsletter to `jdoe`. |
| `samples/s2_mailbox_full.eml` | "Mailbox full - reactivate in 24 hours" to `jdoe`. |
| `samples/s3_ceo_wire.eml` | "Quick favour" urgent-payment note to `mchen`, apparently from the CEO. |
| `samples/s4_password_reset.eml` | A password-reset message to `jdoe`. |
| `samples/s5_invoice_attachment.eml` | "Overdue invoice" with an attached file, to `mchen`. |
| `samples/s6_mfa_verify.eml` | "Unusual sign-in - verify now" to `jdoe`. |

Samples are referred to by short id (`s1`..`s6`). The mix of phishing and legitimate messages is **not**
disclosed - deciding is Exercise 2.

## Setup

From this directory:

```bash
python3 check.py status                                   # confirm all six samples are present
python3 eml_tool.py summary samples/s2_mailbox_full.eml   # try the inspector on one message
python3 check.py vocab                                    # see the indicator codes you will use
```

The samples ship ready to use; there is nothing to generate.

## How you will be graded

`check.py` stores expected answers only as **salted hashes**, so reading it does not reveal the solutions.
Subcommands:

```bash
python3 check.py classify   <id> <phish|legit>
python3 check.py auth       <id> spf=<r> dkim=<r> dmarc=<r>
python3 check.py indicators <id> <comma,separated,codes>     # 'none' for a legitimate message
python3 check.py url        <id> "<defanged-url>"            # s2 and s6
```

The indicator codes come from a fixed vocabulary (`python3 check.py vocab`). For a legitimate message the
indicator answer is exactly `none`. Defanged URLs must really be defanged (e.g. `hxxp://host[.]example/...`).

## Exercises

Ordered easy to hard. Each has a measurable success condition (a `check.py` `[PASS]`, or a written
artifact). **No solutions here** - those live in `answers/`.

### Exercise 1 - Read the authentication results (warm-up)

For **each** sample, use `eml_tool.py auth` to read the SPF, DKIM, and DMARC verdicts recorded by the
receiving server, then record them with the grader.

```bash
python3 eml_tool.py auth samples/s2_mailbox_full.eml
python3 check.py auth s2 spf=fail dkim=none dmarc=fail
```

**Success:** `check.py auth` prints `[PASS]` for all six samples. As you go, note the odd one out - a
message whose authentication *passes* yet should still worry you (hint: look at the sender's domain, not
just the verdict).

### Exercise 2 - Classify each message: phishing or legitimate

Using the full picture (sender domain, auth results, links, attachments, tone, and the action requested),
decide each sample's verdict.

```bash
python3 check.py classify s1 <phish|legit>
# ... through s6
```

**Success:** `check.py classify` prints `[PASS]` for all six. Beware two traps: a message can **pass
authentication and still be phishing** (look-alike domain), and a message that *looks* alarming (a reset
link) can be perfectly **legitimate**. Judge on evidence.

### Exercise 3 - Identify the indicators

For each sample, build the list of phishing indicators using the controlled vocabulary
(`python3 check.py vocab`). For legitimate messages, submit exactly `none`.

```bash
python3 check.py indicators s3 <code1,code2,...>
```

**Success:** `check.py indicators` prints `[PASS]` for all six. You must name all the *core* indicators
for a sample and include none that do not actually apply (e.g. do not claim an attachment where there is
none, or an SPF failure where SPF passed). For the two legitimate messages the answer is `none`.

### Exercise 4 - Extract and defang the malicious URL (recover the marker)

Find the real malicious link in **s2** (remember: the displayed text and the real `href` differ - read the
`href`), then write it **defanged** so it cannot be clicked, and submit it.

```bash
python3 eml_tool.py links samples/s2_mailbox_full.eml
python3 check.py url s2 "hxxp://<the-real-host>[.]example/<path>?<query>"
```

**Success:** `check.py url s2` prints `[PASS]` and **recovers a planted marker** of the form
`FLAG-SEC100-M28-...`. Record the marker as proof of completion. (Bonus: do the same for the subdomain-
deception link in **s6** - note how the real registrable domain is *not* the brand on the left.)

### Exercise 5 - Inspect the attachment safely

Without opening it, identify the attachment on **s5**: its filename, type, and why its type is suspicious
for what it claims to be.

```bash
python3 eml_tool.py attachments samples/s5_invoice_attachment.eml
```

**Success (written):** in a file `answers_notes.md` *you* create in this directory, record the attachment
filename and MIME type, and one sentence explaining why an "invoice" delivered this way is a red flag.
Then confirm your s5 classification and indicators from Exercises 2-3 still hold
(`python3 check.py classify s5 phish` and the matching `indicators` call should both `[PASS]`).

### Exercise 6 - Write the reporting action (capstone)

Pick **one** phishing sample and, in your `answers_notes.md`, write a short **reporting and response
action** (4-8 lines) as if briefing the SOC. It must cover:

1. **Verdict and top 3 indicators** (from your earlier work).
2. The **defanged** malicious URL or the fraudulent request (whichever applies).
3. The **immediate user action** (do not click/reply/forward casually; use Report Phishing; delete).
4. What the **user should do if they already acted** (clicked / entered credentials / started a payment).
5. One **organisational control** from `content.md` that would have blocked or caught this message
   (e.g. DMARC enforcement, phishing-resistant MFA, out-of-band payment verification, attachment
   sandboxing).

**Success (written + measurable):** your note names a correct verdict and indicators that `check.py`
accepts for that sample, includes a URL that `check.py url` accepts as properly defanged (for s2/s6) or a
clear description of the fraudulent request (s3), and lists all five items above. Compare against the model
report in `answers/`.

## Teardown / reset

There are no services, containers, or network listeners to stop - nothing was started. To reset the lab to
a clean state, delete anything you created:

```bash
# from this lab directory
rm -f answers_notes.md
find . -name '__pycache__' -type d -prune -exec rm -rf {} +
```

The `samples/`, `eml_tool.py`, and `check.py` files are static and can be re-run any time. Nothing in this
lab wrote outside this directory or touched the network.
