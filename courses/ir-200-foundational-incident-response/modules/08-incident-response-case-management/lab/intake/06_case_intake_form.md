# Case intake form — field reference (Meridian Logistics IR)

Fill the case record using these controlled values. The grader normalises case and whitespace, and
parses timestamps, so `14:02Z` and `14:02:00+00:00` compare equal — but the *instant* must be right.

## metadata

| Field | Allowed values / format |
|-------|-------------------------|
| `case_id` | Your scheme `IR-<year>-<seq>` (it was assigned in the ops channel) |
| `title` | Free text, >= 5 chars |
| `severity` | `low` \| `medium` \| `high` \| `critical` |
| `category` | `malware` \| `unauthorized_access` \| `data_breach` \| `dos` \| `policy_violation` |
| `handler` | The named IR lead |
| `status` | `open` \| `investigating` \| `contained` \| `eradicated` \| `closed` |
| `first_activity_at` | UTC ISO-8601 (trailing `Z`) — earliest *evidenced* attacker action |
| `detected_at` | UTC ISO-8601 — when the incident was confirmed |
| `contained_at` | UTC ISO-8601 — when the bleeding stopped |
| `resolved_at` | UTC ISO-8601 — when the incident was resolved/closed |

## evidence[] (one object per item)

`evidence_id` (`E-00N`), `description`, `source_host`, `acquired_by`, `acquired_at` (UTC),
`method`, `sha256` (64 hex), `storage_location`, and `custody` (a list).

Each custody entry: `at` (UTC), `action`, `from`, `to`. A valid chain **starts** with an
acquisition action (`acquired`/`collected`), has strictly increasing times, every entry's `from`
equals the previous entry's `to`, and **ends** with the item back at `evidence-vault`.

## timeline[] (one object per event)

`at` (UTC), `event` (what happened), `evidence` (the `E-00N` or record id that proves it),
`actor` (who/what). Entries must be listed in ascending time order.

## iocs[] (one object per indicator)

`type`, `value`. Catalogue the attacker's indicators only. Do **not** list your own hosts, the
victim server, or the authorised scanner.

## tasks[] (one object per task)

`id` (`TSK-0N`), `description`, `owner`, `status` (`open` \| `in_progress` \| `blocked` \| `done`).

## metrics

`mttd_minutes`, `time_to_contain_minutes`, `mttr_minutes` — integers, computed from the four
metadata timestamps. (MTTD = detected − first_activity; time-to-contain = contained − detected;
MTTR = resolved − detected.)

## handoff

`receiving_team`, `current_status`, `summary` (>= 80 chars), `outstanding_tasks` (list), `next_steps`.
