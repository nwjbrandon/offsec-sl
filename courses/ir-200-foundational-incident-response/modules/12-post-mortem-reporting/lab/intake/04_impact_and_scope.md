# Impact & scope — IR-2026-0455 (from M11 initial impact assessment)

Scope and business-impact findings, for the post-mortem's impact and metrics sections.

## Scope

- **Hosts affected:** one — `WEB01` (DMZ web server). No evidence of lateral movement to internal
  systems; the quarantine VLAN and netflow review found no successful pivots. The internal database
  reached by WEB01 (`parceltrack` on a separate DB host) was accessible using the burned `pt_app`
  credential but shows **no evidence of bulk export** beyond what the C2 channel could carry.
- **Accounts affected:** `www-data` (initial RCE), `root` (privilege escalation), rogue `ftpadmin`
  (attacker-created). The `deploy` admin credential and the `root` password are considered burned.
- **Data at risk:** the `parceltrack` application database — approximately **48,000 customer records**
  (names, delivery addresses, parcel tracking numbers; **no payment-card data** is stored by ParcelTrack).
  Exposure is **"at risk / cannot be excluded"**, not "confirmed exfiltrated": the attacker had the DB
  credential and root on WEB01, but the only observed outbound channel was the low-bandwidth 10-minute
  C2 beacon, and netflow volume is inconsistent with a full 48k-record dump.

## Impact by dimension

- **Confidentiality:** customer PII in the ParcelTrack DB was reachable with burned credentials; on-host
  secrets (DB password in `config.php`, deploy SSH key) were readable by the root-level attacker — all
  treated as compromised. No confirmed mass exfiltration.
- **Integrity:** WEB01's operating-system integrity was **destroyed** by the userland rootkit and
  root-level persistence; the host could no longer be trusted and required a full rebuild. Web content
  integrity was suspect until rebuild.
- **Availability:** the ParcelTrack portal served customers normally *during* the intrusion (the attacker
  stayed quiet), but WEB01 was **deliberately taken offline for containment and rebuild** from
  2026-12-14T09:05Z to 2026-12-16T09:00Z — roughly **48 hours of planned portal downtime**. A documented
  maintenance page was served to customers during the window.

## Business / regulatory

- Potential **breach-notification obligation** if PII exposure is later confirmed; legal was engaged and
  evidence preserved under legal hold for a possible referral.
- Reputational exposure (customer-facing portal) managed via the comms plan (M04); no public disclosure
  was required because exfiltration could not be confirmed.
- No direct financial loss recorded; costs were IR labour, the ~48h downtime, and the rebuild.
