# Rule object usage: Check Point log export read through Splunk, column measurement, 2026-11-30

## Status

MEASUREMENT RECORD (evidence, not a contract) - 2026-11-30. Cited by `RULE_OBJECT_USAGE_CONTRACT.md` (FROZEN) section 3
("vendor presets ... each only after a measurement record") and `ROU-9` ("Each vendor preset cites its measurement
record; no preset exists without one"). It is the measurement-record step (L2) of
`RULE_OBJECT_USAGE_LEDGER_AMENDMENT_DRAFT_2026_11_30.md`. The preset it backs is `CHECK_POINT_SPLUNK_PRESET` in
`ui2/frontend/src/screens/offlineCsv.ts`.

Evidence grade: counts taken on a sanitized local copy of one real export. **Not** real-environment validation of the
product. No value of the sample is reproduced here: no address, no name, no identifier. Only header names and counts.

## What was measured

One Splunk search (`sourcetype=cp_log`) exported as CSV: 135 columns, 33 623 rows, one row per log entry (so every row is
a count of 1; the export has no count column). "Equal" means equal in every row where both columns are non-empty.

## Mapping chosen

A preset is a mapping plus value normalizers, never a guess from general knowledge. The normalizers this preset needs
already exist (the analyzer reads protocol number 6 and 17 as tcp and udp).

| Analyzer field | Column chosen | Why | Alternatives rejected |
|---|---|---|---|
| source | `src_ip` | Equal to `src` on all 33 623 rows. | `src`: same values, but a header set that carries it next to `src_ip` and `source` is the ambiguity that maps nothing today. `source`: a constant event-source label on every row, never an address. |
| destination | `dest_ip` | `dst`, `dest` and `dest_ip` are equal on all 33 623 rows. | `dst`, `dest`: same values; three matching headers is the ambiguity today. |
| port | `dest_port` | Numeric; equal to `service` on all 33 623 rows. | `service`: same values under a name that is not a port alias. |
| protocol | `proto` | The IANA number: 6 on 33 603 rows, 17 on 20 rows. | `transport`: holds tcp / udp on the same rows, but the number is what the analyzer normalizes. `protocol`: the constant `ip` on every row, never usable. |
| time | `_time` | ISO-8601 with milliseconds and a numeric zone offset. | `time` and `date`: epoch seconds written twice on two lines; both normalize to the alias `time`, which is why nothing mapped. The server reads `_time` after lane `rule_object_usage__log_time_zone_offsets`; until that ships the operator may leave time unmapped. |
| rule | `rule_uid` | Equal to `rule_id`; non-empty on 33 175 rows. The other 448 rows have no rule and no layer: drops no rule claimed. | `rule`: exists but is empty on every row. `rule_id`: same values. |
| layer (binding) | `layer_uuid` (found by the existing binding aliases, not by the preset) | Non-empty on exactly the same 33 175 rows as `rule_uid`. | `layer_name`: a name, an organisation identity, never mapped. |
| sourceZone | `src_zone` | Equal to `inzone`; 27 990 rows non-empty, 5 633 empty. | `inzone`: same values. |
| destinationZone | `dest_zone` | Equal to `outzone`; same 27 990 / 5 633 split. `dest_zone` has no alias today, so this field was never suggested. | `outzone`: same values. |
| action | not set by the preset | Today's alias rule stays: it finds `action`. | See "Not measured" for the action words. |
| application | not mapped | `app` is non-empty on 33 283 rows. Application matching is contract delivery step 4. | n/a |

## When the preset applies

Only when the header contains all seven of `rule_uid`, `layer_uuid`, `src_ip`, `dest_ip`, `dest_port`, `_time` and
`proto`, each exactly once. `_time` is matched by its raw spelling, because the existing comparison drops the underscore
and would otherwise take a plain `time` column for it. A header set that lacks any one of the seven keeps today's
behaviour exactly. The suggestion stays a suggestion: the operator confirms or edits it as before.

## Not measured

- The product and version of the Check Point management that produced the logs.
- Other Splunk views, saved searches or field extractions of the same logs: another extraction names columns differently
  and gets no preset (it falls back to today's behaviour).
- Time zones other than the one in the sample.
- The semantics of the application field (`app`, `service_id`).
- The action words. `action` holds `allowed` (29 541 rows) and `blocked` (4 082); `rule_action` holds `Accept`, `Drop` and
  blank (448); `event_action` holds `Accept` / `Drop`. **Follow-up for the Cutover owner:** the Cutover assessment reads
  `block` as a drop today but not `blocked`; this lane changes nothing in Cutover.
