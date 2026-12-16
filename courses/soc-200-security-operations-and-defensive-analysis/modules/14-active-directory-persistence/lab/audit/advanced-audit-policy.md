# Advanced audit policy + SACLs for AD-persistence detection

Reference for SOC-200 Module 14, Track A. Apply on a **Domain Controller you own**. Without these, the
events the lab hunts for **do not exist** — a DC with default auditing is silent on this whole module.
Set via `auditpol.exe` (per-DC) or, preferably, the **Default Domain Controllers Policy** GPO under
*Computer Configuration → Policies → Windows Settings → Security Settings → Advanced Audit Policy
Configuration*. Pin: tested on Windows Server 2019/2022.

## 1. Audit subcategories

| Subcategory | Events it enables | Module use |
|-------------|-------------------|------------|
| **DS Access → Directory Service Access** | **4662** | DCSync (replication GUIDs) |
| **DS Access → Directory Service Changes** | **5136 / 5137 / 5138 / 5139 / 5141** | ACL/AdminSDHolder/GPO/DCShadow object changes |
| **Account Logon → Kerberos Authentication Service** | **4768 / 4771 / 4772** | golden-ticket "missing AS-REQ", RC4 |
| **Account Logon → Kerberos Service Ticket Operations** | **4769 / 4770 / 4773** | golden/silver TGS anomalies |
| **Logon/Logoff → Logon** | **4624 / 4625** | silver-ticket service logons, DCSync source host |
| **Privilege Use → Sensitive Privilege Use** | **4673 / 4674** | Skeleton Key (debug-privilege on DC) |
| **Account Management → Security Group Management** | **4728 / 4732 / 4756** | privileged-group adds (reconcile vs. diamond tickets) |
| **Policy Change → Authentication Policy Change** | **4739** | domain-policy / GPO change |

Example commands (elevated, on the DC):

```
auditpol /set /subcategory:"Directory Service Access"        /success:enable /failure:enable
auditpol /set /subcategory:"Directory Service Changes"       /success:enable /failure:enable
auditpol /set /subcategory:"Kerberos Authentication Service" /success:enable /failure:enable
auditpol /set /subcategory:"Kerberos Service Ticket Operations" /success:enable /failure:enable
auditpol /set /subcategory:"Sensitive Privilege Use"         /success:enable /failure:enable
auditpol /get /category:*          # verify
```

## 2. SACLs (required for 4662 / 5136 / 5137)

`Directory Service Access/Changes` only emit events for objects that have a **System ACL (SACL)** telling
AD to audit them. Audit **Everyone → Success** for the relevant access on:

- **The domain head** `DC=corp,DC=local` — audit *Write Property* / *All Extended Rights* and *Modify
  Permissions*, applied to this object (catches the DCSync-rights grant, R5).
- **`CN=AdminSDHolder,CN=System,DC=corp,DC=local`** — audit *Write Property* / *Modify Permissions*
  (catches the SDProp backdoor, R6).
- **`CN=Configuration,DC=corp,DC=local`** (and the Sites subtree) — audit *Create/Delete Child* and *Write
  Property*, applied to this object and all descendants (catches the rogue `nTDSDSA`, R7).
- The **Policies** container `CN=Policies,CN=System,DC=corp,DC=local` — audit *Write Property* (catches GPO
  object edits, R8). Pair with **SYSVOL file auditing** for the on-disk half.

Set SACLs with **ADSIEdit** / **dsacls**, e.g.:

```
dsacls "CN=AdminSDHolder,CN=System,DC=corp,DC=local" /G "Everyone:WP;;" /I:T    # illustrative: use the Auditing tab in ADSIEdit for SACLs
```

> SACLs are the audit (System ACL) half, not the permission (Discretionary ACL) half — set them on the
> **Auditing** tab in ADSIEdit's Security dialog, or with a tool that writes SACLs. Keep them tight
> (specific objects, specific access) so 4662/5136 stay readable.

## 3. Log forwarding

Enable **Windows Event Forwarding** (or your agent) to ship DC **Security** and
**Directory Service** channels to the SIEM. If DC logs stay on the DC, the SOC never sees any of R1–R9.

## 4. Optional: Sysmon on the DC (Skeleton Key)

Install Sysmon v15.15 with a config that logs **EID 10 (ProcessAccess)** targeting `lsass.exe`, so any
non-system process opening LSASS on the DC (R9) is captured. Keep DCs otherwise minimal.
