# PO decision record 2026-12-23 -- unused rules follow the management server's last hit

## Status

RATIFIED (PO 2026-12-23, chat). Amends `PO_DECISION_RECORD_2026_12_18_POLICY_INSIGHTS_CLEANUP_WORKFLOWS.md` (question
Q19). Rows 3 and 4 of the table below are the orchestrator's reading of the PO's words and stay open to the PO's
correction.

## PO words (translated from Turkish)

"Many policies must reach 180 days. You already read the last-hit values from the firewalls' management; that the policy
has been in Overwatch for 180 days is not very important. Before I send you firewall logs and you watch them, this has no
meaning."

## Evidence (counts only, live, 2026-12-23, enabled security rules)

| Management server's last hit | Check Point rules | Palo Alto rules (distinct) |
|---|---|---|
| older than 180 days | 450 | 5,216 |
| older than 90 days | 2,536 | 6,175 |

The gate offered none of them, because Overwatch started collecting on 2026-10-02.

## What changes in Q19

Q19 keeps the **90-day minimum** of the unused window (`X >= 90`). The requirement that **Overwatch observed** the
package or the rule for `X` days no longer applies wherever the vendor's own dates prove the age.

| Row | Case | Rule | Source |
|---|---|---|---|
| 2 | The management server returned a last-hit date | Offered when that date is at least `X` days older than the counter's collection time. No observation-day condition. The evidence shown is the vendor's last-hit date. | PO words |
| 3 | Zero hits and no last-hit date | A separate sub-list, never pre-selected. Offered when a vendor date proves the rule is at least `X` days old: Palo Alto, the newest `rule-creation-timestamp` over the firewalls (every firewall must report one); Check Point, the rule's last modification date. The row says "No hit recorded by the management server" and names what is not proven: a counter reset, and for Check Point the hit-count retention period. | Orchestrator's reading |
| 4 | Zero hits, no last-hit date and no vendor date that proves the age | The observation gate of Q19 stays (`UNDER_OBSERVATION` or `OBSERVATION_UNKNOWN`), with its counts. | Orchestrator's reading |
| 5 | A rule installed on several targets | Unused only when the newest hit over all targets is at least `X` days old. A missing counter of one target is never read as unused. | Existing handling, kept |
| 6 | Everywhere the gate feeds | The Unused queue, insight counts, `UNUSED` cleanup runs, `POL-01` and the CLI use this one rule. The insight count definition version becomes 2, so a trend does not mix the two definitions. | -- |

"At least `X` days" is inclusive: a date exactly `X` days before the collection time counts, as it did for the last-hit
verdict before this record.

## Check Point hit-count retention

The product stores no retention period for any management domain (the read is proposed, not live:
`CP_HITCOUNT_RETENTION_READ_COMMAND_GATE_PROPOSAL_2026_12_16.md`; default 3 months,
`POLICY_INSIGHTS_S7_CP_HITCOUNT_VENDOR_RESEARCH_2026_12_16.md` finding 3.1). The task brief for this change states that
six months was measured on one domain of five; the other domains stay `UNKNOWN`, and the measured value is not in the
product's data. Therefore no Check Point zero-hit row claims a number of days without a hit: it states that no hit is
recorded and that the retention period is not known.

## What this record does not authorize

No new device command, collection, capability-gate row, frequency, command context or device write. No change to the
AIView masking of identities.
