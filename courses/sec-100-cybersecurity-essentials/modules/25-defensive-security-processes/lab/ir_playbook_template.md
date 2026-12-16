# Incident Response Playbook (template)

Fill this in for the incident you reconstructed from `telemetry/`. It follows the
NIST SP 800-61 lifecycle (Preparation is done before the incident, so you record
it, not perform it here). Keep entries short and factual - a playbook is a record,
not an essay. Copy this file to `my_playbook.md` and edit the copy.

---

## 0. Incident summary

- **Incident ID:**
- **Date/time opened (UTC):**
- **Reported by / detected by:**
- **Affected host(s):**
- **Affected account(s):**
- **One-line description:**
- **Current severity (low / medium / high / critical):**

## 1. Preparation (what was already in place)

> Note the controls and data sources that *let* you investigate this at all.

- Logging in place:
- Gaps you noticed (what you wished you had):

## 2. Detection & Analysis

- **Initial indicator (what first looked wrong):**
- **Confirmed timeline** (event -> timestamp -> evidence file):

  | Event | Time (UTC) | Evidence (file:line) | ATT&CK technique |
  |-------|-----------|----------------------|------------------|
  |       |           |                      |                  |

- **Scope** - which systems/accounts/data are involved, and what is the impact?
- **Entry point (root cause, as far as known):**

## 3. Containment

> Stop the bleeding without destroying evidence. Short-term first, then durable.

- Immediate (short-term) actions:
- Evidence preserved before changing anything (what, where, who holds it):
- Longer-term containment:

## 4. Eradication

> Remove the attacker's footholds and artifacts.

- Malicious files / processes to remove:
- Persistence to remove:
- Accounts / credentials to reset or disable:

## 5. Recovery

- How the host/account is returned to service:
- Validation that it is clean before reconnecting:
- Heightened monitoring to apply afterwards:

## 6. Post-Incident (Lessons Learned)

- What went well:
- What was slow or missing:
- Concrete follow-ups (owner + due date):
- **New or tuned detection(s) this incident should produce:**
