# Penetration test report — template

Copy the relevant block when you write your answers. The lab uses two pieces of this template:
the **executive summary** (Exercise 5) and a single **technical finding** (Exercise 4).

---

## Executive summary (for leadership — plain language, no jargon)

> One or two short paragraphs. Cover: what was tested and when (scope + dates), the overall risk rating,
> how many findings by severity, and the two or three issues that matter most — framed as *business
> risk*, not technique. A manager should be able to read only this and decide what to fund.

_(write your summary here)_

---

## Technical finding (one per issue — for the engineers who will fix it)

**Finding ID:** _(e.g. NW-01)_

**Title:** _(short and specific — name the flaw and where it is)_

**Severity:** _(Critical / High / Medium / Low / Informational — with CVSS score if known)_

**Affected asset(s):** _(exact host / URL / parameter / component)_

**Description:**
_(what the weakness is and why it exists, at a level an engineer can act on)_

**Impact:**
_(what an attacker could do with it, in business terms — this justifies the severity)_

**Reproduction steps:**
1. _(exact, numbered steps / requests / payloads so the engineer can see it and later confirm the fix)_
2. …
3. …

_(attach evidence: screenshots, request/response, command output)_

**Remediation:**
_(concrete, actionable fix — not "sanitise input" but the specific change. Add references: CWE, OWASP WSTG, vendor advisory.)_
