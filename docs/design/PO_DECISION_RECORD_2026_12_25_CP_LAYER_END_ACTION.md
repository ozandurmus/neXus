# PO Decision Record 2026-12-25 — Check Point access layer end action is read

Status: **RATIFIED** (Product Owner, chat, 2026-12-25 18:00).

## Decision

The Product Owner answered "Evet, ikisi de" to the question whether `show-access-layers` may run regularly on the Check
Point management, together with the policy collection, at most once per management domain per 6 hours, read-only. This is
request C-A of `POLICY_RULE_COUNT_COMPLETENESS_FINDINGS_2026_12_09.md` section 7.

Exactly one command template is approved:

```
mgmt_cli -r true -d '<DOMAIN>' -f json show-access-layers limit 50 offset '<N>' details-level full
```

No other command, no other limit, no per-layer variant.

## Gate

| Field | Value |
| --- | --- |
| Gate id | `cp_policy_access_layers` (migration V449) |
| Vendor, scope, shell | Check Point, multi-domain management server, expert |
| Class | read (CLASS_0) |
| Timeout, retry | 300 s, none |
| Frequency | manual policy request; automatic at most once per domain per 6 hours |
| Session | existing policy SSH sessions; bounded adaptive concurrency |
| Unsupported behaviour | UNKNOWN; gap LAYER_SETTINGS_NOT_READ; the policy collection is unchanged |
| Secret output risk | sensitive policy data; parse in memory; only accept or drop per layer uid is stored; no raw retention |
| Telemetry | counts of layers read, accept, drop and unknown; no names |

## Use

Only `implicit-cleanup-action` is read. The exact words `accept` and `drop` are known; anything else, or an absent field,
is UNKNOWN. The value is stored with the policy snapshot per access layer (ordered and inline) and used by Trace, the Zone
matrix, Source reach and the layer header of the policy page. A snapshot without it means "not read", never a drop.
