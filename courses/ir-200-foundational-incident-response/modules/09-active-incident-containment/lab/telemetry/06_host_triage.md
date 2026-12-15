# Host Triage Notes (live, read-only forensic triage)

Collected by the on-call responder over the EDR live-response channel at ~2026-12-15T09:35:00Z.
No changes were made to the hosts. These notes describe current state; they do **not** authorise
any cleanup.

## WKSTN-14 (10.10.14.14) — patient zero

- Running: `rundll32.exe` hosting `C:\Users\j.tan\AppData\Local\svchosts.dll`, beaconing to
  `203.0.113.45:443`.
- Malicious binary: `svchosts.dll`, **sha256
  `03336a52ed1007b28e4fd8823cc03b66e4f61643c8235d734aa06aca95066aa9`** (same hash seen on
  SRV-FILE-02).
- Persistence: scheduled task `\Microsoft\Windows\Servicing\UpdateSync` →
  `rundll32.exe svchosts.dll,Start`. (Removal is a Recovery-phase task, not yours.)
- Credentials exposed here (LSASS read): interactive user **j.tan**, and **svc_backup** (this host
  runs the nightly backup task under that account). Treat both as compromised.
- RAM contents include the live C2 socket, the injected module, and likely the decrypted key
  material — volatile and valuable for forensics.

## SRV-FILE-02 (10.10.20.12) — file server, business-critical

- Arrived via SMB from WKSTN-14 using **svc_backup**; `svchosts.dll` (same sha256) running.
- Attacker-created local admin **helpdesk_adm** (not in any approved account request).
- Staged data: `C:\Windows\Temp\bk.7z`, ~2.3 GB, built from the Finance share; active upload to
  `203.0.113.45:443` in progress.
- Persistence: same scheduled-task name as WKSTN-14.

## SRV-DC-01 (10.10.20.10) — domain controller, business-critical

- `svc_backup` **attempted** a network logon at 09:19:30Z and was **denied** by the "deny service
  logon" GPO (event 4625, 0xC000006E). No successful adversary logon or process execution observed
  on the DC. Keep under heightened monitoring; not confirmed compromised.

## WKSTN-09 (10.10.14.9)

- The 07:30Z PowerShell detection was the approved asset-inventory script under change CHG-2211.
  No C2, no suspicious auth. Clean.

## svc_backup (service account)

- Domain service account for backups. Confirmed used by the adversary for lateral movement after
  its cached credentials were dumped from WKSTN-14. It has sessions/tickets that must be revoked.
