# Remediation catalog — controlled vocabulary and submission reference

Fill in `remediation_plan.json` using the exact string values below. The grader normalises case and
surrounding whitespace but otherwise matches these tokens.

## Foothold `type` values

Use one of these for each foothold you list:

| type | meaning |
|------|---------|
| `webshell` | attacker script in the web root / upload dir |
| `cron` | scheduled-task persistence via cron |
| `systemd_service` | persistence via a systemd `.service` unit |
| `systemd_timer` | persistence via a systemd `.timer` unit |
| `account` | rogue / backdoor local account |
| `ssh_key` | backdoor key in an `authorized_keys` file |
| `suid_backdoor` | SUID-root backdoor binary |
| `loader_rootkit` | `/etc/ld.so.preload` (or `LD_PRELOAD`) hijack |

Each foothold object: `{ "id": "F1", "type": "<type>", "locator": "<path-or-name>", "evidence": "<which intake file>" }`.
The `locator` must be the concrete path (e.g. `/etc/cron.d/certbot-renew`) or account name (e.g.
`ftpadmin`). You assign the `id` (F1, F2, …) and reuse it in the eradication/validation sections.

## Eradication `action` values

| action | correct for |
|--------|-------------|
| `delete_file` | web shell, cron file, SUID backdoor binary, rootkit lib, `ld.so.preload` entry |
| `remove_unit` | systemd service / timer (stop, disable, delete unit file, `daemon-reload`) |
| `delete_account` | rogue account (and its home, cron, keys) |
| `remove_ssh_key` | backdoor `authorized_keys` entry |
| `patch_software` | root-cause remediation (upgrade the vulnerable app) |
| `rotate_credential` | burned secrets (DB password, SSH keys, root password) |
| `rebuild_host` | rebuild from known-good image (subsumes per-foothold removal) |
| `restore_from_backup` | restore data from a pre-intrusion backup |

Each eradication object: `{ "foothold": "F1", "action": "<action>", "target": "<path-or-name>" }`.
Because this host warrants a rebuild, `rebuild_host` or `restore_from_backup` is accepted for any
foothold in addition to its mechanism-specific action — but you must still list one eradication entry
per foothold so the record is complete.

## Recovery `phase` values (you submit these as an ORDERED list)

| phase | what it covers |
|-------|----------------|
| `preserve_evidence` | ensure disk/memory images + logs are captured before destroying anything |
| `eradicate_footholds` | remove every persistence mechanism (or rebuild the host) |
| `remediate_root_cause` | patch/upgrade the vulnerable app (or remove the vector) |
| `rotate_credentials` | change every secret the attacker could have read |
| `validate_eradication` | prove each mechanism is gone, ideally from outside the suspect OS |
| `enhanced_monitoring` | deploy detections for the incident's IOCs/persistence paths |
| `restore_connectivity` | phased lift of containment back toward production |
| `close_incident` | close against exit criteria |

Submit as `"recovery_plan": ["preserve_evidence", "...", "close_incident"]`.

## Validation, rebuild decision, exit criteria, monitoring

- `"validation"`: list of `{ "foothold": "F1", "method": "<how you prove it is gone>" }`, one per
  foothold.
- `"rebuild_decision"`: `{ "decision": "rebuild" | "clean", "rationale": "<why>" }`.
- `"exit_criteria"`: a list of strings (the conditions that must all be true to close the incident).
- `"monitoring"`: a list of strings (detections deployed to catch recurrence — IOCs, persistence paths).

See `submission.example.json` for the full skeleton.
