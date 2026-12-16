# Answers: Anatomy of Cybersecurity

Course: SEC-100, Module 01

Work the lab yourself first. These are model answers and reasoning, not the only correct
responses — for the judgement-based exercises (1, 2, 5, 6) your wording will differ, and
that is fine. Compare your *logic* to the explanations here.

To auto-grade the two objective exercises (3 and 4):

```bash
cd courses/sec-100-cybersecurity-essentials/modules/01-anatomy-of-cybersecurity/answers
python3 grade.py ../lab/my-answers.json
```

`grade.py` holds the key for Exercises 3 and 4 and confirms the others are present.

---

## Exercise 1 — Asset inventory (model answer)

There is no single "right" list, but a good inventory names value in several forms. A
strong answer for Meadowlark includes at least:

1. **Member database** — 40,000 members' names, addresses, emails, borrowing history,
   hashed passwords. The crown jewels: it is personal data the library is trusted to hold.
2. **Public website / catalogue service** — the service members rely on to browse and
   reserve. Its *availability* is itself valuable.
3. **Payment page** — handles card payments; a compromise here is both a financial and a
   reputational problem even though the processor is external.
4. **Catalogue/lending server** — without it, staff cannot check books in or out at all,
   so its availability is business-critical.
5. **Staff workstations** — twelve PCs that, via the shared account, are a foothold into
   everything.
6. **Public-access PCs** — lower value, but they live on the same flat network as the
   servers, which makes them a stepping stone.
7. **The Wi-Fi / internal network** itself — a shared resource an attacker can abuse.
8. **The library's reputation and members' trust** — intangible, but real. A privacy
   breach of a *library's* records (what people read) is especially damaging.

**Why this matters:** notice that the most valuable assets (the member data, the lending
service, reputation) are not the most obvious boxes. Beginners list servers; professionals
list *value*.

## Exercise 2 — Threat / vulnerability / control map (model answer)

Your rows will vary. Each should cleanly separate the four concepts. Model rows:

| Asset | Threat (actor) | Vulnerability | Control |
|-------|----------------|---------------|---------|
| Public website | Opportunistic web attacker | Web server software unpatched for a year | Patch management; keep software current *(preventive, technical)* |
| Member database | Outsider stealing bulk data | Flat network + no monitoring means the DB is reachable and theft unnoticed | Network segmentation + logging/alerting *(preventive + detective, technical)* |
| Staff workstations | Phishing by any outsider | No training; staff click unknown links; shared never-logged-out account | Security-awareness training + per-user accounts + MFA *(preventive, administrative + technical)* |
| Member database | Ransomware / accidental loss | Backups failing silently for weeks | Fix and test backups *(corrective, technical)* |
| Catalogue/lending server | Denial of service / outage | Single server, on a flat network, no monitoring | Monitoring + resilience/redundancy planning *(detective + corrective, technical)* |
| Server room contents | Walk-in theft or tampering | Door propped open | Keep the door locked; badge access *(preventive, physical)* |

**Common mistake:** writing the *threat* and *vulnerability* as the same thing. "Ransomware"
is the threat; "backups are broken" is the vulnerability that makes the ransomware
catastrophic rather than merely annoying.

## Exercise 3 — CIA classification (answer key)

Reasoning uses Technique 1 from the content (did someone *see* data? was data *changed*?
was access *denied*?). Secondary properties that are also defensible are noted.

| ID | Incident (short) | Primary property | Why |
|----|------------------|------------------|-----|
| I1 | URL tweak reveals another member's data | **Confidentiality** | Unauthorised *disclosure* — someone sees data they shouldn't. Nothing changed, nothing went down. |
| I2 | Lending server crash, no check-in/out for 3h | **Availability** | A needed service is unreachable for legitimate users. Data is intact and unread. |
| I3 | Flood makes the website unreachable | **Availability** | Classic denial of service: access denied, data untouched. |
| I4 | 40,000 records posted publicly | **Confidentiality** | Mass unauthorised disclosure of personal data. |
| I5 | Phished login used to erase fines | **Integrity** (also *authenticity*) | Data was *changed* without authorisation. The forged/approved login also attacks authenticity. |
| I6 | Ransomware encrypts a workstation's files | **Availability** + **Integrity** | Files are unopenable (availability) and no longer in their correct form (integrity). Backups being broken makes the availability loss worse. |
| I7 | Homepage defaced, data untouched | **Integrity** | Content was altered/forged. The site is still up and nothing was disclosed, so not primarily availability or confidentiality. |
| I8 | No logs, cannot prove who altered a record | **Non-repudiation** (also *integrity* concern) | Without trustworthy evidence, an actor could deny their action — the definition of a non-repudiation failure. |
| I9 | Forged email impersonating the director | **Authenticity** | The message is not what it claims to be / not from who it names. |
| I10 | Power cut takes the library offline | **Availability** | Service unavailable; nothing seen, nothing changed. A reminder that availability threats include non-malicious causes. |

**Teaching points:**
- I7 vs I3 vs I4 is the clean three-way CIA contrast: *change* (integrity) vs *deny*
  (availability) vs *disclose* (confidentiality).
- I5, I6 and I8 show that real incidents often break two properties — say both.
- I9 and I8 are exactly why the two *extensions* (authenticity, non-repudiation) exist;
  plain CIA struggles to name an impersonation or a "you can't prove it was me."

## Exercise 4 — Control classification (answer key)

| ID | Control | Type | Category | Why |
|----|---------|------|----------|-----|
| C1 | MFA for staff logins | **Preventive** | **Technical** | Stops unauthorised login before it happens; implemented in software. |
| C2 | Fix/automate/test backups | **Corrective** | **Technical** | Backups don't stop or detect an incident; they *restore* after one. |
| C3 | Annual security-awareness training | **Preventive** | **Administrative** | Reduces the chance of a successful phish; it is a people/process measure. |
| C4 | Logging and alerting | **Detective** | **Technical** | Its whole job is to *notice* activity; it prevents nothing by itself. |
| C5 | Working lock on the server-room door | **Preventive** | **Physical** | Stops physical access before it happens; a real-world barrier. |
| C6 | Patch the web server | **Preventive** | **Technical** | Removes the vulnerability before it can be exploited. |
| C7 | Written incident-response plan | **Corrective** | **Administrative** | Guides containment and recovery *after* an incident; it is a procedure. |
| C8 | CCTV on the server room | **Detective** | **Physical** | Records/notices who enters; does not itself stop entry. |

**Coverage check (the real point of the exercise):**

```
                 Administrative   Technical        Physical
  Preventive     C3               C1, C6           C5
  Detective      -                C4               C8
  Corrective     C7               C2               -
```

Every *type* and every *category* is covered — a healthy spread. The two empty cells
(detective-administrative, e.g. an audit; corrective-physical, e.g. a backup site) are
reasonable future additions. Beginners who only propose preventive-technical controls would
leave the bottom two rows empty and have no way to *notice* or *recover from* a breach.

## Exercise 5 — Defense-in-depth stack (model answer)

Chosen asset: **the member database** (the highest-value asset). A model stack, outermost
to innermost:

1. **Perimeter / network edge** — a firewall and, ideally, DDoS protection in front of the
   public website that fronts the database. *(preventive)*
2. **Network segmentation** — put the database on its own segment so a compromised public
   PC or staff PC on the flat network cannot reach it directly. *(preventive)*
3. **Authentication + MFA + least privilege** — only specific accounts can query the
   database, and only with MFA. *(preventive)*
4. **Encryption + strong password hashing at rest** — even if the data is stolen, it is not
   immediately usable. *(preventive)*
5. **Logging, alerting and monitoring** — if someone does reach the database, the access is
   noticed quickly. *(detective)*
6. **Tested backups + an incident-response plan** — if data is lost or encrypted, it can be
   restored and the response is rehearsed. *(corrective)*

**Why this is a good stack:** the layers are *independent* — defeating the firewall does not
defeat segmentation, which does not defeat authentication, and so on — and the stack is not
all preventive. Layer 5 is detective and layer 6 is corrective, so the library can *notice*
and *recover*, not just try (and inevitably sometimes fail) to *prevent*.

## Exercise 6 — Prioritised threat model (model answer)

Rows sorted highest → lowest risk. Your likelihood/impact judgements may differ slightly;
what matters is that the top rows are high-likelihood **and** high-impact problems the
scenario clearly supports.

| Asset | Threat | Vulnerability | Likelihood | Impact | Risk | Control | Type | Category |
|-------|--------|---------------|-----------|--------|------|---------|------|----------|
| Member database | Data loss / ransomware with no recovery | Backups failing silently for 3 weeks | High | High | **High** | Fix, automate and *test* backups | Corrective | Technical |
| Member database | Bulk data theft going unnoticed | Flat network + zero logging/monitoring | High | High | **High** | Segment the network; add logging/alerting | Preventive + detective | Technical |
| Staff workstations | Phishing leading to account takeover | No training; shared, never-logged-out account; sticky-note password | High | High | **High** | Training + per-user accounts + MFA | Preventive | Administrative + technical |
| Public website | Exploit of a known software bug | Web server unpatched for a year | Medium | High | **High** | Patch management | Preventive | Technical |
| Server room contents | Physical tampering/theft | Door propped open | Medium | Medium | **Medium** | Keep the door locked; add CCTV | Preventive + detective | Physical |
| Public-access PCs | Used as a stepping stone to servers | On the same flat network as servers | Medium | Medium | **Medium** | Network segmentation / guest isolation | Preventive | Technical |

**How to read this:** the top four rows are all *high* risk and are what you would put in
front of the director first. Notice the single cheapest, highest-value fix is probably
"make the backups actually work and test a restore" — a *corrective, technical* control
that turns a potential catastrophe (I6) into an inconvenience. That is the kind of insight a
one-page threat model is meant to surface.

---

## Self-check quiz

Answers are at the bottom. Try them before looking.

1. A web defacement that changes the homepage text but leaves the database untouched
   primarily violates which CIA property?
2. Name the two common *extensions* to the CIA triad, and give a one-line example of an
   incident that each is needed to describe.
3. What is the difference between a *vulnerability* and a *threat*? Give an example of each
   for a library web server.
4. A control is classified two ways. Name the three *types* and the three *categories*.
5. Tested nightly backups are which *type* of control, and why are they not "preventive"?
6. Fill in the risk formula: Risk ≈ ____ × ____.
7. In the red/blue/purple model, what does a *purple* team actually do?
8. Put these activities in the right lifecycle phase (prevent / detect / respond / recover):
   (a) isolating an infected host, (b) applying security patches, (c) restoring from backup,
   (d) reviewing alerts in a SOC.
9. Why is it a problem for an organisation to own only *preventive* controls?
10. Why does ransomware often break more than one CIA property at once?

### Quiz answers

1. **Integrity** — the content was altered/forged; nothing was disclosed (confidentiality)
   or taken offline (availability).
2. **Authenticity** (e.g. a forged email impersonating the director — I9) and
   **non-repudiation** (e.g. no logs, so no one can prove who changed a record — I8).
3. A **vulnerability** is a weakness (e.g. the unpatched web server software); a **threat**
   is a potential source of harm that could use it (e.g. an attacker running an exploit, or
   the broader danger of "web exploitation"). The threat is the danger; the vulnerability is
   the hole.
4. Types: **preventive, detective, corrective**. Categories: **administrative, technical,
   physical**.
5. **Corrective** — they do not stop or notice an incident; they restore normal operation
   *after* data is lost or encrypted. (They are *technical* by category.)
6. Risk ≈ **likelihood** × **impact**.
7. Purple is red and blue working as one feedback loop: every attack the red team lands is
   immediately turned into a new detection or defence by the blue team. It is a *way of
   working*, not a separate standing team.
8. (a) **respond**, (b) **prevent**, (c) **recover**, (d) **detect**.
9. With only preventive controls you have no way to *notice* a breach that gets through
   (no detective controls) and no plan to *recover* from one (no corrective controls) — and
   some attacks always get through, because no single control is perfect.
10. It typically **encrypts** files (breaking **availability** — you can't use them — and
    **integrity** — they are no longer in correct form) and often **copies** the data first
    to extort you (breaking **confidentiality**).
