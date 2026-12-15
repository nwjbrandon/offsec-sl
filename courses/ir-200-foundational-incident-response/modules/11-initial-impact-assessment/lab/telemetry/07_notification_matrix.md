# Notification / obligation matrix (Legal & Privacy reference)

Decide, for each row, whether this incident **triggers** the obligation. Base each decision on the
**confirmed** data exposure in your scope — not on which databases merely exist, and not on access
that exposed no regulated data. Set the matching boolean in `notification_triggers`.

| Trigger key | Obligation | Fires when … |
|-------------|------------|--------------|
| `hipaa_breach_notification` | HIPAA Breach Notification Rule (45 CFR 164.400-414): notify affected individuals + HHS OCR | Unsecured **PHI** of identifiable individuals is acquired/accessed without authorisation |
| `hipaa_media_notice` | HIPAA media notice to prominent outlets | A single breach affects **500+ residents of a state or jurisdiction** |
| `gdpr_art33_authority` | GDPR Art. 33: notify the supervisory authority within **72 hours** of awareness | A personal-data breach of **EU data subjects** likely to risk their rights/freedoms |
| `gdpr_art34_data_subjects` | GDPR Art. 34: communicate the breach to the affected data subjects | The breach is likely to result in a **high risk** (e.g. special-category/health data) |
| `us_state_breach_law` | US state data-breach notification laws (e.g. California) | **Personal information of US residents** is breached (name + a protected element) |
| `pci_card_brand` | PCI-DSS / card-brand (and acquirer) notification | **Cardholder data (PAN/CHD)** is reasonably believed compromised |
| `contractual_customer_notice` | Contractual notice to enterprise customers under BAAs/DPAs | Lumina (as **processor / business associate**) suffers a confirmed breach of a customer's data |

## Guidance

- **Count for the "500" threshold.** The HIPAA media notice depends on 500+ residents in one
  jurisdiction. With 42,000 affected patients across 11 states, at least one state is well over 500
  — the media-notice obligation fires.
- **De-identified data is out of scope.** Access to properly de-identified data (DB-ANALYTICS-01)
  is neither PHI (HIPAA) nor personal data (GDPR); it does not trigger a notification on its own.
- **Blocked / probed is not "compromised."** A store the attacker could not reach (segmentation
  blocked the billing DB; the PAN vault was never contacted) has not had its data compromised. If
  no cardholder data store was accessed, the PCI/card-brand trigger does **not** fire. Beware of
  triggering an obligation out of caution when the evidence shows the data was never exposed — a
  false breach declaration to a card brand has real cost.
- **The 72-hour clock.** GDPR Art. 33 runs from the moment the organisation becomes **aware** of
  the breach (the awareness time in the intake brief), not from when the intrusion began. Starting
  the clock is part of your escalation.
- **Err conservative on timing, precise on scope.** Where the record is uncertain (the missing-log
  window), keep the confirmed scope to what the evidence supports, but do not let uncertainty delay
  a notification clock that has already started on confirmed exposure.
