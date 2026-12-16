# Scenario: NimbusClinic

> Fictional organization. Any resemblance to a real company is coincidental.

**NimbusClinic, Inc.** is a small (about 40-person) software company that sells a cloud-hosted
**telehealth scheduling platform**. Clinics use NimbusClinic to book video appointments, and
patients use it to manage their own visits.

Key facts about the business:

- NimbusClinic is **headquartered in the United States**.
- Its platform **stores patients' medical history and diagnoses** (health information).
- It has **patients living in Germany and France** whose personal data it processes.
- Patients pay appointment copays by **credit card through NimbusClinic's own checkout page**.
- Several **large U.S. hospital groups** want to buy the platform, but first they ask NimbusClinic
  for an **independent audit report proving its controls actually worked over the past year**.
- NimbusClinic also wants an **internationally recognized certification** of its security program
  to reassure its European clinic customers.
- Leadership wants a **free, high-level way to organize the whole security program and report its
  status to the board**.

## Known security gaps

A consultant reviewed NimbusClinic and wrote down eight gaps:

- **G1** — No one maintains a list of the servers, laptops, and cloud instances the company owns;
  nobody is sure how many there are.
- **G2** — Remote engineers log into the production systems with only a username and password;
  there is no second authentication factor.
- **G3** — Servers and applications generate logs, but no one ever reviews them and there is no
  alerting on suspicious events.
- **G4** — There is no written plan for who to call or what to do if NimbusClinic discovers a
  breach.
- **G5** — Backups of the patient database are configured but have never been tested, and there is
  no documented procedure for restoring from them.
- **G6** — Leadership has never defined who is accountable for security, and there is no security
  policy or risk-management process.
- **G7** — Employees have never received any security awareness or phishing training.
- **G8** — Company laptops have no disk encryption, so a stolen laptop would expose patient data.

## Business situations (for Exercise 4)

- **S1** — NimbusClinic stores U.S. patients' medical history and diagnoses.
- **S2** — NimbusClinic processes the personal data of patients living in Germany and France.
- **S3** — NimbusClinic takes copays by credit card through its own checkout page.
- **S4** — A U.S. hospital group will only buy if NimbusClinic provides an independent audit report
  proving its controls operated effectively over the past year.
- **S5** — NimbusClinic wants an internationally recognized certification of its information
  security management system to show European clinics.
- **S6** — NimbusClinic wants a free, high-level way to organize its whole program and report
  status to its board.

## Compliance-vs-security situations (for Exercise 5)

- **Sc1** — A company passed its PCI audit last month. Its antivirus is installed but three years
  out of date and misconfigured, and attackers recently used an unpatched server to steal card
  data.
- **Sc2** — A two-person startup writes clean, well-secured code and uses MFA everywhere, but has
  no written policies and no audit report, so a prospective customer's assessment fails it.
- **Sc3** — A clinic has a tested incident-response plan, reviews its logs daily, encrypts all
  patient data, and holds a current assessment against the health-data regulation that applies
  to it.
