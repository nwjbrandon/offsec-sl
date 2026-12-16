# Attacker actions to classify (Exercise 3)

Below is a sequence of actions taken during a *hypothetical* intrusion, described in plain language.
Your job (Exercise 3) is to label each one with the **MITRE ATT&CK tactic / kill-chain phase** it best
matches. Use exactly one of these tactic keys for each step:

```
reconnaissance        initial-access        execution           persistence
privilege-escalation  lateral-movement      command-and-control  exfiltration
```

(These are the eight phases the content.md kill-chain diagram walks through. Match each action to the
*goal* it serves, not the specific tool used.)

| Step | Action |
|------|--------|
| 1 | The attacker scrapes employee names and email addresses from the company website and public social media, and enumerates the company's subdomains and exposed services. |
| 2 | The attacker emails a booby-trapped invoice document to a staff member; when opened, it gives the attacker their first interactive foothold on that user's workstation. |
| 3 | On that workstation, the foothold launches a PowerShell script in memory to run the attacker's commands. |
| 4 | The attacker creates a scheduled task so their access automatically returns even after the workstation is rebooted. |
| 5 | The attacker exploits an unpatched local service on the workstation to go from a normal user account to full SYSTEM privileges. |
| 6 | Using an administrator credential stolen from the workstation, the attacker logs into a separate file server elsewhere on the internal network. |
| 7 | The attacker routes all of their ongoing beacon traffic through an external web server they control, disguised as normal HTTPS, to keep managing the compromised hosts. |
| 8 | The attacker compresses a folder of sensitive customer records and transfers it out to that same external server. |
