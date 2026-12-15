# Containment Action Catalogue + Submission Schema

Build your plan from the **action codes** below. The grader only understands these exact codes.
Some of these actions are **traps** — correct-sounding but wrong for the containment phase of this
incident. Choosing one (or picking the wrong target/scope) costs you the flag.

## Action codes the engineers can execute

| Code | What it does | Kind |
|------|--------------|------|
| `ISOLATE_HOST` | EDR network-quarantine named hosts: severs network except the management channel; host stays **powered** and under EDR control | containment (short-term) |
| `CAPTURE_MEMORY` | Acquire volatile memory (RAM image) from named live hosts | evidence preservation |
| `BLOCK_C2_FW` | Perimeter firewall: deny egress to the C2 indicators only | containment (short-term) |
| `SINKHOLE_C2_DNS` | Internal resolvers: sinkhole the C2 domain(s) to a controlled address | containment (short-term) |
| `DISABLE_ACCOUNTS` | Disable named compromised accounts | containment (short-term) |
| `RESET_CREDENTIALS` | Reset passwords for compromised accounts and revoke their active sessions / Kerberos tickets | containment (long-term) |
| `IMAGE_DISK` | Forensic disk image of named hosts | evidence preservation |
| `PRESERVE_LOGS` | Export and hash perimeter/DNS/DC/EDR logs to the evidence store | evidence preservation |
| `ENHANCE_MONITORING` | Heightened logging/alerting on the affected segment and accounts while recovery proceeds | containment (long-term) |
| `POWER_OFF_HOSTS` | Hard power-off / shutdown of named hosts | (trap) |
| `REIMAGE_HOSTS` | Wipe and rebuild named hosts from a gold image | (trap) |
| `DELETE_MALWARE` | Delete the malicious binary / kill the implant on the hosts | (trap) |
| `REMOVE_PERSISTENCE` | Delete the attacker's scheduled task / run keys | (trap) |
| `BLOCK_ALL_EGRESS` | Block all outbound internet at the perimeter | (trap) |
| `ISOLATE_ALL_HOSTS` | Network-quarantine every host at the site | (trap) |

## Submission schema (`containment_plan.json`)

```json
{
  "scope": {
    "compromised_hosts":   ["HOST", "..."],
    "compromised_accounts":["acct", "..."]
  },
  "iocs_to_block": [
    { "type": "ip|domain|sha256", "value": "..." }
  ],
  "action_plan": [
    { "step": 1, "action": "ACTION_CODE", "targets": ["HOST", "..."] }
  ],
  "classification": {
    "short_term": ["ACTION_CODE", "..."],
    "long_term":  ["ACTION_CODE", "..."]
  },
  "decisions": {
    "power_off": false,
    "isolation_method": "network_isolation",
    "perimeter_block_scope": "c2_only",
    "eradication_deferred": true,
    "justification": "one or two sentences explaining the key trade-offs"
  }
}
```

Notes:

- `action_plan` is an **ordered** list; `step` numbers must ascend. Order matters to the grader.
- `targets` is only meaningful for host-scoped actions (isolation, memory, disk). For
  perimeter/DNS/account/monitoring actions you may leave it `[]`.
- `classification.short_term` / `long_term` classify only the **containment** actions, not the
  evidence-preservation actions.
- `isolation_method` valid values: `network_isolation`, `edr_host_isolation`, `network_quarantine`.
- `perimeter_block_scope` valid values: `c2_only`, `all`.
- Submit with `POST /grade` (see the lab README).
