# Social Engineering and Phishing

Course: SEC-100 (Cybersecurity Essentials) · Module 28 · Level 100 (OSCC-SEC)
Previous: Malware Analysis · Next: Ransomware, DDoS, and Availability

Module 27 looked at malware once it is already on a machine. But how does it get there, and how do
attackers get passwords, wire transfers, and building access without exploiting a single software bug?
Usually by **asking** - convincingly, and at the right moment, of the right person. This module is about
**social engineering**: manipulating people into doing something that is against their own or their
organisation's interest. Its most common form online is **phishing**.

This is a level-100 overview written from the **defender's chair**. The goal is that you can name the
main attack types, explain *why* they work on human psychology, pull apart a suspicious email and point
to the exact features that give it away, and describe the controls an organisation uses to blunt the
whole category. You will *recognise and report*, not *send*.

> **Scope and ethics.** Everything here is defensive and awareness-focused. We study attacker techniques
> only closely enough to recognise and stop them. Nothing in this module teaches you to run a phishing
> campaign against real people, and the lab never sends a single message - you analyse messages we wrote
> for you, entirely offline. Running a phishing simulation against real staff is a legitimate security
> activity, but it requires written authorisation, scoping, and care that are out of scope here. Topics
> that have their own homes elsewhere in SEC-100 - malware payloads (Module 27), ransomware delivered by
> phishing (Module 29), the SOC that triages reports (Module 24), and incident response (Module 25) -
> are only touched where they meet the human layer.

## Learning objectives

By the end of this module you should be able to:

1. Define **social engineering** and explain the **psychological principles** (authority, urgency,
   scarcity, reciprocity, liking/trust, fear, social proof, commitment) that attackers exploit.
2. Distinguish the main **social-engineering vectors**: phishing, spear phishing, whaling, business email
   compromise (BEC), vishing, smishing, pretexting, baiting, quid pro quo, and tailgating.
3. Dissect the **anatomy of a phishing email and credential-harvesting site**, and list the concrete
   **indicators** a defender uses to recognise them.
4. Read an email's **authentication results** (SPF, DKIM, DMARC) and explain what a `pass` or `fail`
   does and does *not* prove.
5. Safely **extract and defang** malicious URLs and spot **look-alike domains**.
6. Describe the **organisational defences**: awareness training, reporting workflows, email
   authentication and filtering, phishing-resistant MFA, and BEC-specific controls.

## Background

### What social engineering is

**Social engineering** is any attack that targets *people* rather than (or in addition to) technology -
tricking a human into revealing information, running a program, approving a payment, or granting access.
It is attractive to attackers because people are often the easiest part of a system to influence, it needs
no software vulnerability, and it scales: one template emailed to ten thousand people will fool some of
them. Verizon's annual breach reports have for years put the "human element" behind a large share of
breaches, and phishing/pretexting near the top of the list of initial-access methods.

Social engineering generally runs through a loose cycle:

```
  RESEARCH            HOOK                 PLAY                 EXIT
  (OSINT: who,        (a believable        (the manipulation:   (get the goods,
   their role, who    pretext + a          authority, urgency,   leave quietly,
   they trust, how    trigger that gets    fear - push the       maybe cover
   the org works)     attention)           target to act)        tracks)
```

The research step is why your public footprint matters: an org chart on LinkedIn, an out-of-office auto
reply, or a conference bio all feed a more convincing **pretext** (the false story the attacker hides
behind).

### Why it works: the psychology

Attackers lean on mental shortcuts that normally serve us well. Robert Cialdini's **principles of
influence** map almost one-for-one onto social-engineering tactics:

| Principle | How it feels to the target | How an attacker abuses it |
|-----------|----------------------------|---------------------------|
| **Authority** | "This is from someone in charge; I should comply." | Spoof the CEO, IT, a bank, the tax office, the police. |
| **Urgency / scarcity** | "I must act *now* or miss out / lose access." | "Your account closes in 24 hours", "only 2 slots left". |
| **Fear / intimidation** | "Something bad will happen to me." | "Unusual sign-in detected", "invoice overdue, service will be cut". |
| **Reciprocity** | "They did me a favour; I should return it." | A small gift or help, then a request (quid pro quo). |
| **Liking / trust** | "I know and like this person/brand." | Impersonate a colleague, friend, or trusted brand. |
| **Social proof** | "Everyone else is doing it." | "All staff must re-validate", fake reviews, CC'd colleagues. |
| **Commitment / consistency** | "I already started, I should finish." | A multi-step flow; once you click, you keep going. |

Two more factors amplify all of these: **emotion** (fear, excitement, or curiosity narrows our judgement)
and **timing** (a request that lands when you are busy, distracted, or at the end of the day gets less
scrutiny). Recognising the *feeling* a message is trying to create - "why am I suddenly anxious and in a
hurry?" - is itself a detection skill.

### The vectors

Social engineering takes many channels. The vocabulary matters because incident reports and training use
these exact terms.

- **Phishing** - fraudulent **email** sent in bulk to many recipients, usually to steal credentials, plant
  malware, or trigger a payment. The umbrella term.
- **Spear phishing** - phishing **tailored to a specific person or small group**, using researched details
  (name, role, a real project) to be far more convincing.
- **Whaling** - spear phishing aimed at a **"big fish"**: executives, finance leaders, board members.
- **Business Email Compromise (BEC)** - fraud that impersonates (or hijacks) a trusted internal or vendor
  identity to redirect **money or data**, often with *no link or attachment at all* - just text. Includes
  CEO fraud, fake invoices, and payroll-diversion. Among the costliest categories of cybercrime by dollar
  loss, per the FBI's IC3 reports.
- **Vishing** - **voice** phishing over a phone call (often with a spoofed caller ID), e.g. a fake help
  desk or bank.
- **Smishing** - phishing by **SMS/text** message, e.g. a fake parcel-delivery or toll notice with a link.
- **Pretexting** - inventing a **believable scenario** ("I'm from IT doing an audit") to extract
  information or access. The pretext underlies most of the other vectors.
- **Baiting** - leaving or offering something **tempting** that carries the attack, e.g. a "Payroll 2025"
  USB drive in a car park, or a free-download lure.
- **Quid pro quo** - offering a **service or help** in exchange for information or an action ("I'll fix
  your slow PC, just give me your login").
- **Tailgating / piggybacking** - a **physical** technique: following an authorised person through a
  secure door, often while carrying boxes or posing as a delivery/contractor.

```
                    SOCIAL ENGINEERING
       |-------------------|--------------------|
    DIGITAL             VOICE/TEXT           PHYSICAL
   phishing              vishing            tailgating
   spear phishing        smishing           baiting (USB drop)
   whaling / BEC                            impersonation on site
```

### Anatomy of a phishing email

Think of an email in three layers; attackers leave fingerprints in each.

**1. The envelope and headers (the metadata).** Delivered with the message but normally hidden from view:

- **From / display name** - the friendly name shown in your inbox (`"Northwind Mail Admin"`) is set freely
  by the sender and is trivially spoofed. The actual address and its **domain** matter far more than the
  display name.
- **Reply-To** - where a reply really goes. A mismatch between `From` and `Reply-To` is a classic BEC tell.
- **Return-Path / envelope sender** - the address used for bounces; often differs from the visible `From`.
- **Received** - the chain of mail servers that handled the message, read bottom-to-top.
- **Authentication-Results** - the receiving server's verdict on SPF, DKIM, and DMARC (see below).

**2. The content (what you see).** The social-engineering payload: a **pretext**, an emotional trigger
(urgency/fear), and a **call to action**. Watch for a generic greeting ("Dear User"), spelling/grammar
oddities, brand logos that do not quite match, and a mismatch between the tone and how that sender normally
writes.

**3. The action it wants.** Almost always one of: **click a link** to a credential-harvesting page,
**open an attachment** (malware or an HTML login page), or **reply/do something** (wire money, buy gift
cards, send data). This is the part to slow down on.

### Look-alike domains and malicious links

The single most useful skill is reading a domain correctly - from the **right** (the registrable part)
inward. Common tricks:

- **Typosquatting** - a small misspelling: `nothwind-trading.example` (missing an `r`), `paypa1.example`.
- **Combosquatting** - append a plausible word: `account-northwind-trading.example`,
  `northwind-trading-support.example`.
- **Subdomain deception** - put the real brand on the *left* so it reads convincingly, while the true
  registrable domain is on the right: `login.microsoftonline.com.secure-verify.example`. The real domain
  here is **`secure-verify.example`**, not Microsoft.
- **Homoglyphs** - letters that look alike, including non-Latin Unicode characters (an `rn` that reads as
  `m`, a Cyrillic `а` for a Latin `a`).
- **Mismatched link** - the displayed text shows one URL while the underlying `href` points somewhere else
  entirely. Hovering (not clicking) reveals the real target.
- **URL obfuscation** - `@` tricks (`https://trusted.example@evil.example`), padding with subdomains,
  shorteners, and look-alike TLDs.

```
  https://login.microsoftonline.com.secure-verify.example/validate
          |__________________________|  |______________|
             looks like the brand        the REAL domain
             (just a subdomain label)     (what you must judge)
```

When you need to *write down* a malicious URL - in a ticket, email, or report - **defang** it so no one
clicks it by accident: turn `http` into `hxxp` and each `.` into `[.]`, e.g.
`hxxp://account-northwind-trading[.]example/owa/session/renew`.

### Email authentication: SPF, DKIM, DMARC

Because the visible `From` is so easy to forge, three DNS-based standards let a receiving server check
whether a message really comes from the domain it claims. A level-100 understanding:

- **SPF** (Sender Policy Framework, RFC 7208) - the domain owner publishes, in DNS, the list of mail
  servers allowed to send for that domain. The receiver checks the sending server's IP against that list.
  SPF validates the **envelope sender**, not the visible `From`.
- **DKIM** (DomainKeys Identified Mail, RFC 6376) - the sending server adds a **cryptographic signature**
  over selected headers and the body; the receiver verifies it with a public key in the domain's DNS. A
  `pass` means the message was not tampered with in transit and really came from a server holding that
  domain's key.
- **DMARC** (RFC 7489) - ties the two together. It requires that SPF and/or DKIM **pass *and* align** with
  the visible `From` domain, and it publishes a **policy** (`p=none` monitor only, `p=quarantine` send to
  junk, `p=reject` block) plus reporting. DMARC is what actually protects the address the user sees.

The receiver records its verdict in an `Authentication-Results` header, e.g.
`spf=pass; dkim=pass; dmarc=pass`. Reading it is a core triage step.

> **Crucial nuance.** `dmarc=pass` only proves the message genuinely came from **the domain in the From**.
> If that domain is itself a look-alike the attacker registered (`nothwind-trading.example`), it can pass
> SPF, DKIM, and DMARC *for itself* with flying colours - and still be phishing. Authentication answers
> "did it really come from this domain?", **not** "is this domain trustworthy?". Always judge the domain
> *and* the content, never auth results alone.

### Modern credential phishing and MFA

Attackers have adapted to multi-factor authentication. Awareness-level points:

- **Credential-harvesting pages** mimic a real login screen. The giveaway is the **URL**, not the look -
  pixel-perfect clones are cheap.
- **Adversary-in-the-Middle (AiTM)** phishing uses a **reverse-proxy** kit (e.g. tooling like Evilginx)
  that sits between the victim and the real site. The victim logs in and even approves the MFA prompt on
  the attacker's page; the kit relays everything and **steals the resulting session cookie**, bypassing
  password-plus-OTP MFA. This is why *phishing-resistant* MFA matters (below).
- **MFA-fatigue / prompt-bombing** spams push notifications hoping the user taps "Approve" to make it stop.
- **Callback / "quishing"** variants put a phone number or a **QR code** in the message to move the victim
  off email (and off your filters) onto a channel that is harder to inspect.

The defender takeaway is not to memorise kits but to internalise: *approving a login I did not start is
itself the attack*, and *a session can be stolen even after correct MFA* - so detection and response, not
just prevention, are part of the picture.

## Technique walkthroughs

These are **recognition and triage** procedures - the moves a defender makes on a suspicious message. The
lab's `eml_tool.py` performs each of them on the sample files offline.

### Walkthrough 1 - Triage the headers

**What:** read the sender identity from the headers, not the inbox display.
**Why it works:** the display name is free text; the registrable domain and the `Reply-To`/`Return-Path`
are harder to fake convincingly and often betray the fraud.
**How:**

```bash
python3 eml_tool.py headers samples/s3_ceo_wire.eml
```

Expected (abridged): a `From` of `"Amelia Stone" <a.stone@northwind-trading.example>` but a **`Reply-To`**
pointing at `amelia.stone.ceo@secure-mail-inbox.example` - replies leave the company. That split is the
tell, regardless of how the name reads.

### Walkthrough 2 - Read the authentication results

**What:** find SPF, DKIM, and DMARC verdicts and interpret them.
**Why it works:** a hard SPF/DMARC `fail` on a message claiming to be from your own domain is strong
evidence of spoofing; conversely, a `pass` on a *look-alike* domain tells you the fraud used its own
infrastructure.
**How:**

```bash
python3 eml_tool.py auth samples/s2_mailbox_full.eml   # spf=fail, dkim=none, dmarc=fail  -> spoofing
python3 eml_tool.py auth samples/s5_invoice_attachment.eml  # all pass -> but the DOMAIN is a typosquat
```

Interpretation: s2 fails authentication for a domain pretending to be yours - spoofed. s5 *passes* - but
for `nothwind-trading.example`, a typosquat the attacker legitimately controls. Passing auth did not make
s5 safe.

### Walkthrough 3 - Inspect links without clicking

**What:** list every URL, compare the **displayed** text to the real **href**, and find the registrable
domain.
**Why it works:** mismatched links and look-alike domains are the mechanical core of credential phishing.
**How:**

```bash
python3 eml_tool.py links samples/s2_mailbox_full.eml
```

Expected: the anchor text reads `https://mail.northwind-trading.example/reactivate`, but the real `href`
is `http://account-northwind-trading.example/owa/session/renew?u=jdoe` - the tool flags the mismatch.
Read the href from the right: the registrable domain is `account-northwind-trading.example`, **not**
`northwind-trading.example`.

### Walkthrough 4 - Extract and defang a URL

**What:** copy the malicious URL into a report in a form that cannot be clicked.
**Why it works:** sharing live links in tickets gets them clicked; defanging preserves evidence safely.
**How:** take the href from Walkthrough 3 and rewrite it:

```
http://account-northwind-trading.example/owa/session/renew?u=jdoe
hxxp://account-northwind-trading[.]example/owa/session/renew?u=jdoe   <- defanged
```

### Walkthrough 5 - Examine attachments safely

**What:** identify attachment type and name **without opening it**.
**Why it works:** the file type and name expose the trick - an "invoice" that is really an `.html` login
page, or a document that is really a script/archive.
**How:**

```bash
python3 eml_tool.py attachments samples/s5_invoice_attachment.eml
```

Expected: `Invoice_4471.html [text/html]`. An invoice would normally be a PDF; an **HTML** "invoice" that
asks you to "sign in to pay" is a credential-harvesting page shipped as a file to dodge URL filters.

### Walkthrough 6 - Decide and report

**What:** combine the signals into a verdict (phish/legit) and take the reporting action.
**Why it works:** a documented report feeds the SOC, warms up the filters, and protects colleagues; a
single report often reveals a campaign hitting many mailboxes.
**How (no tool - a decision):** weigh sender domain, auth results, links/attachments, tone/urgency, and
the requested action together. If phishing: **do not click, do not reply, do not forward casually** - use
the organisation's **Report Phishing** button (or forward to the abuse mailbox as an attachment so headers
survive), then delete. If you already clicked or entered credentials, report it *faster*, not slower.

## Tools reference

All offline and standard-library only; there is nothing to install.

| Tool | Purpose | Example |
|------|---------|---------|
| `eml_tool.py headers <f>` | Show From / Reply-To / Return-Path / Subject and parsed domains | `python3 eml_tool.py headers samples/s3_ceo_wire.eml` |
| `eml_tool.py auth <f>` | Extract SPF / DKIM / DMARC from `Authentication-Results` | `python3 eml_tool.py auth samples/s2_mailbox_full.eml` |
| `eml_tool.py links <f>` | List URLs; flag displayed-vs-real mismatches | `python3 eml_tool.py links samples/s6_mfa_verify.eml` |
| `eml_tool.py attachments <f>` | List attachment names, types, sizes (never opened) | `python3 eml_tool.py attachments samples/s5_invoice_attachment.eml` |
| `eml_tool.py summary <f>` | All of the above for one message | `python3 eml_tool.py summary samples/s2_mailbox_full.eml` |
| `check.py classify/auth/indicators/url` | Self-grade your analysis | `python3 check.py classify s2 phish` |

Real-world analogues you will meet later (do **not** paste other people's live data into public services):
mail clients' "view source/original", MXToolbox header analysers, VirusTotal/urlscan.io for detonating
links in a sandbox, and your mail platform's admin quarantine. In this module everything stays local.

## Common pitfalls

- **Trusting the display name.** `"PayPal Support"` can sit in front of any address. Judge the domain.
- **Treating `dmarc=pass` as "safe".** It only proves the From domain is genuine - which is bad news if
  that domain is a look-alike the attacker owns. Always check the domain *and* the content.
- **Reading a domain left-to-right.** `login.microsoftonline.com.secure-verify.example` is
  `secure-verify.example`. Find the registrable domain (the part just left of the TLD) first.
- **Assuming phishing is full of typos.** Modern, especially AI-assisted, lures are clean and well
  branded. Absence of typos is not evidence of legitimacy.
- **Assuming "no link, no attachment, no danger".** BEC is pure text asking for money or data - and it is
  one of the costliest frauds there is.
- **Over-reporting legitimate mail.** A password-reset *you just requested*, from your real auth domain,
  passing DMARC, is not phishing. Crying wolf trains people (and filters) to ignore reports. Judge on
  evidence, not vibes.
- **Clicking "to check".** You verify by inspecting headers/links offline or by navigating to the service
  **independently** (type the known address yourself), never by clicking the message's link.
- **Clicking an attachment to "see what it is".** Identify it from metadata; detonate only in a sandbox.

## Detection and mitigation

Defence against social engineering is layered, because no single control stops a motivated attacker and a
distracted human. The strongest programmes combine **people**, **email/identity technology**, and
**process**.

**People - awareness and culture**
- Regular, role-relevant **security-awareness training** that teaches the *why* (the psychology) and the
  *how* (concrete indicators), not just "don't click bad links".
- **Simulated phishing** campaigns (authorised, with leadership sign-off) to measure click/report rates
  and target follow-up training - framed as *coaching*, never *punishment*, or people stop reporting.
- A **no-blame reporting culture** and a dead-simple **Report Phishing** button; speed of reporting is a
  key metric. Make it safe to say "I think I clicked something."
- **Verification habits** for anything involving money, credentials, or access: confirm unusual requests
  through a **known second channel** (call the person on a number you already have), especially for
  payment or bank-detail changes.

**Email and identity technology**
- **Email authentication:** publish **SPF**, sign with **DKIM**, and enforce **DMARC** - move from
  `p=none` to `p=quarantine`/`p=reject` so attackers cannot spoof your exact domain. Monitor DMARC
  aggregate reports. Consider **BIMI** once DMARC is enforced.
- **Secure email gateway / filtering** with reputation, content, and **attachment sandboxing** (detonate
  attachments and follow links in isolation before delivery).
- **URL rewriting / time-of-click protection**, so links are re-checked when clicked, plus **look-alike /
  newly-registered-domain** detection and **external-sender banners**.
- **Attachment controls:** block or sandbox risky types (executables, macros-enabled Office files,
  disallow or warn on HTML attachments), and disable Office macros from the internet by default.
- **Phishing-resistant MFA:** prefer **FIDO2/WebAuthn passkeys** or **smart cards (PIV/CAC)**, which are
  **origin-bound** and therefore defeat AiTM/reverse-proxy phishing and prompt-bombing. Where push MFA is
  used, enable **number matching** and **context** to blunt MFA fatigue. Treat SMS OTP as the weakest
  factor.
- **Session and device controls:** short session lifetimes, **conditional/continuous access**, revoke and
  re-authenticate on risk, and watch for **impossible-travel** and **token-replay** signals (the AiTM
  tell-tale after a cookie is stolen).

**Process and BEC-specific controls**
- **Payment and vendor-change controls:** mandatory **out-of-band verification** and **dual authorisation**
  for wire transfers, new payees, and bank-detail changes; be sceptical of secrecy and urgency ("don't
  tell anyone, do it now").
- **Playbooks** for a reported phish and for a confirmed credential/token compromise: reset credentials,
  **revoke sessions/tokens**, hunt for inbox rules the attacker may have added, pull the message from other
  mailboxes (claw-back), and update filters/blocklists with the extracted indicators.
- **Threat intelligence feedback loop:** feed defanged URLs, sender domains, and hashes from reports into
  blocklists and detections (this is where this module hands off to Modules 24-25).
- **Least privilege and segmentation** so that one compromised account does the least possible damage,
  and **physical controls** (badge-in anti-tailgating, visitor escorting, USB-port policy) for the
  in-person vectors.

**Metrics that matter:** report rate (higher is better), time-to-report, click rate on simulations,
DMARC enforcement coverage, and percentage of accounts on phishing-resistant MFA.

## Key takeaways

- Social engineering attacks the **person**, not the software; phishing is its most common online form.
- The attacks run on **predictable psychology** - authority, urgency, fear, trust, scarcity, reciprocity.
  Noticing the *feeling* a message induces is a detection skill.
- Know the vocabulary: phishing, spear phishing, whaling, **BEC**, vishing, smishing, pretexting, baiting,
  quid pro quo, tailgating.
- To triage an email, read the **headers and domain**, check **SPF/DKIM/DMARC**, inspect **links and
  attachments** without clicking, weigh the **tone and requested action**, then **report**.
- **Authentication `pass` proves origin, not trustworthiness** - a look-alike domain passes for itself.
- **Defang** malicious URLs before sharing them.
- Organisational defence is layered: **training + reporting**, **DMARC + filtering + sandboxing + URL
  rewriting**, **phishing-resistant (FIDO2) MFA**, and **out-of-band verification** for money and access.

## Further reading

Public references only:

- NIST SP 800-61r2, *Computer Security Incident Handling Guide* (reporting and response context).
- NIST Phish Scale (NIST IR 8371) - a method for rating phishing-email difficulty.
- RFC 7208 (SPF), RFC 6376 (DKIM), RFC 7489 (DMARC), RFC 8617 (ARC); RFC 2606 (reserved example domains).
- CISA, *Phishing Guidance: Stopping the Attack Cycle at Phase One*, and CISA/NSA MFA guidance on
  phishing-resistant authentication (FIDO2/WebAuthn, PIV).
- FBI IC3 annual *Internet Crime Report* and Public Service Announcements on Business Email Compromise.
- Verizon *Data Breach Investigations Report* (DBIR) - the "human element" and social-engineering patterns.
- MITRE ATT&CK: Phishing **T1566** (and sub-techniques `.001` attachment, `.002` link, `.003` via service),
  Spearphishing for information **T1598**; MITRE ATT&CK for Enterprise, *Initial Access* tactic (TA0001).
- Anti-Phishing Working Group (APWG) *Phishing Activity Trends Report*.
- OWASP guidance on credential stuffing and phishing-resistant authentication.
