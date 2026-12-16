# CVSS severity reference (lab aid)

A simplified reference for assigning severities in this lab. It is enough to triage the raw findings;
the full CVSS specification and an interactive calculator live at <https://www.first.org/cvss/>.

## Qualitative severity bands (CVSS v3.1 base score → label)

| Band | Score range | Plain meaning |
|------|-------------|---------------|
| **Critical** | 9.0 – 10.0 | Trivial to exploit remotely with no auth, and catastrophic impact (e.g. full data loss or remote code execution reachable from the internet). Fix now. |
| **High** | 7.0 – 8.9 | Serious impact, or easy exploitation, but with some precondition (needs a position, some privilege, or a narrower impact). Fix soon. |
| **Medium** | 4.0 – 6.9 | Real but limited: needs user interaction, is conditional, or has partial impact. Fix in the normal cycle. |
| **Low** | 0.1 – 3.9 | Minor: hardening gaps, defence-in-depth, or issues that barely help an attacker alone. |
| **Informational / None** | 0.0 | No direct security impact. Noted for awareness or good practice (e.g. a version banner). |

## How to decide — two questions

Severity is roughly **impact × ease of exploitation**. Ask:

1. **How bad is it if abused?** — the impact to **C**onfidentiality, **I**ntegrity, **A**vailability.
   Reading the whole customer database is high confidentiality impact; a cosmetic info leak is none.
2. **How easy is it to abuse?** — walk the base metrics:
   - **Attack Vector** — Network (reachable over the internet) is worse than Local/Physical.
   - **Attack Complexity** — Low (just send a request) is worse than High (needs rare conditions).
   - **Privileges Required** — None (unauthenticated) is worst; High (admin already) is least.
   - **User Interaction** — None is worse than Required (needs a victim to click something).

Both high → Critical/High. One of them low → the severity drops a band or two. An issue that needs no
auth, is network-reachable, is trivial, and dumps sensitive data is the textbook Critical. An issue that
is "information only" with no path to harm is Informational.

## Worked anchor example

> *Unauthenticated SQL injection, reachable from the internet, that returns arbitrary database rows.*
> Attack Vector = Network, Complexity = Low, Privileges = None, User Interaction = None, Confidentiality
> impact = High → **CVSS ≈ 9.8, Critical.**

## Note on judgement

Reasonable testers can differ by a band — that is fine. What is *not* fine is a severity with no
justification. In a report, always state the reasoning (impact + ease), not just the number.
