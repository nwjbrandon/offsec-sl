# Web Application Assessment Report -- Meridian Outfitters (lab)

> Fill this in as you work. This is the graded deliverable for Exercise 6.
> Keep it factual: every finding needs reproduction steps and evidence.

## 1. Executive summary
_2-4 short paragraphs, non-technical. What was assessed, the overall risk
posture, and the single most important thing leadership should know (here:
an unauthenticated internet user can chain low-severity issues into full
server command execution)._

## 2. Scope and methodology
- Target: `http://localhost:8080` (single host, local lab).
- Dates / duration:
- Approach: manual testing with Burp Suite / curl, following the phased
  methodology (recon -> enumeration -> testing -> chaining -> reporting).
- Limitations: _e.g. source code was available; no production data._

## 3. Findings summary

| # | Finding | Severity | CVSS | Status |
|---|---------|----------|------|--------|
| 1 | Information disclosure (dev notes / robots.txt) | | | |
| 2 | IDOR on orders API | | | |
| 3 | SQL injection in catalogue search | | | |
| 4 | OS command injection in admin diagnostics | | | |
| 5 | Stored XSS + missing CSRF protection (account takeover) | | | |

## 4. Attack chain narrative
_Tell the story end to end: how finding 1 fed 2 fed 3 fed 4, and separately
how finding 5 works. Include a diagram if helpful._

## 5. Detailed findings
_Repeat this block per finding._

### Finding N -- <title>
- **Severity:** <Critical/High/Medium/Low/Info>  (CVSS 3.1: `<vector>` = `<score>`)
- **Affected:** <URL / parameter / endpoint>
- **Description:** <what the flaw is and why it exists>
- **Reproduction:**
  1. ...
- **Evidence:** <request/response excerpt, flag value, screenshot ref>
- **Impact:** <what an attacker gains>
- **Remediation:** <specific, actionable fix>

## 6. Recommendations (prioritised)
1. ...

## 7. Appendix
- Flags captured (chain of custody):
  - Recon:
  - IDOR:
  - SQLi:
  - RCE (final objective):
  - XSS/CSRF:
- Tooling and versions used:
