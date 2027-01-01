# Rule activity checker: the accesses that passed on one rule since its last install

## Status

DRAFT - 2026-12-30. Not implementation authority beyond the lane that built it; the record
`PO_DECISION_RECORD_2026_12_27_SPLUNK_RULE_LOG_QUERY.md` stays binding.

## The flow

The person finds rules by comment or UID and clicks one. A used rule, or one whose use is unknown, is asked at the click:
one question, for the traffic from the last install until the click. A rule with no hit seen is asked only on "Ask Splunk
anyway". A held finished answer of the same period is shown without a new question.

When the answer has traffic and the rule may be narrowed (enabled, allowing, Check Point or Palo Alto, outside the Palo
Alto NAT and default sections), the drawer fetches the day rows of that answer, maps their known columns and runs the
narrowing analysis once. The four proposals (Exact, Exact without noise, Practical, Fewest rules) stand above the table of
accesses. Nothing is uploaded, mapped or confirmed. The table does not wait for the analysis; "Try again" after a failed
analysis does not ask Splunk. The limit of entries in one list is offered only where a result says it can be raised. Where
there are no proposals, one sentence says why. Where Splunk is not set up, the upload panel "Narrow this rule from a log"
stays. The rule detail in Policy is unchanged and keeps its own period of 31, 62 or 93 days.

## What the search asks

One fixed, read-only search per click or press on a rule (Rule activity screen). The same settings, token, pinned
certificates, search guard and run places as "Ask Splunk for this rule". Rows are not stored, nothing is scheduled, the
replay viewer may not ask, and who may ask is who may upload a log for the policy.
The rule list can be narrowed by state (enabled, disabled) and, independently, by use since the install (no hit seen,
used, unknown; an unknown use never counts as no hit).

Check Point, by the stored UID (Palo Alto: its fixed index, `rule="<name>"`, `transport` instead of `proto` and `rule`
instead of `rule_uid`):

    search index=<index> sourcetype=<source type> rule_uid="<uid>" action=allowed
    | fillnull value="-" src dest dest_port proto
    | bin span=1d _time as day
    | stats count min(_time) as first max(_time) as last by day src dest dest_port proto rule_uid action
    | eval day=floor(day)
    | table day src dest dest_port proto rule_uid action count first last

`-` stands for a value the log does not have, so that `stats` counts the event and does not drop it. A port or protocol
(ICMP) is turned back into an empty value; a source or destination is shown as `-`.

The accesses are the day rows added together per source, destination, port and protocol. The day rows are also written in
the file form of the 2026-12-27 search (the same columns): tcp and udp only, no row without a source, destination or port,
and a row of the install day stamped with the start of the period, not with the start of the day. They are read with
`GET .../rule-activity.csv?runId=...&kind=log`, under the permission of the file of the accesses.

When the per-day answer of a part is larger than one answer holds, that part and the later ones are asked without days,
as before 2026-12-30's per-day form. The accesses then come whole and there are no day rows, with the reason. The same when
the day rows pass 500,000 rows or 100 MB.

## How it differs from the 2026-12-27 record

| | 2026-12-27 | Here |
| --- | --- | --- |
| Period | 31, 62 or 93 days, ending at the collection day | From the package's last install until the press |
| Unknown install time | not used | The person enters the start |
| Protocols | tcp and udp | All |
| Rows | per day | A table of one row per source, destination, port and protocol, and day rows (tcp and udp) for the analysis |
| Answer | a file, dropped once fetched | A view of the 1,000 rows with the highest count, a CSV of all and the day rows, held ten minutes |

The record's "one search per press of a button" is read here as: the click on the rule is that press. A rule with no hit
seen is not asked by the click.

## Limits

- At most 93 days; a longer time since the install is cut to the last 93 days and the answer says so.
- Parts of at most 31 days, one after another; all are whole or there is no answer.
- At most 500,000 merged rows and 100 MB of CSV. All held answers together, day rows included, at most 200 MB; the oldest goes first.
- One question per person: a new one here replaces their own earlier one from this screen. An "Ask Splunk for this rule"
  question that still runs is not replaced. Two questions run in all.
- No traffic found does not prove a rule is unused: logging can be off and logs can arrive late.
- A Palo Alto rule is asked by its name; a rule of the same name on another firewall is in the answer too.

## Open

A virtual system's own install time comes from the GI-1 read in its member's inventory run
(`PO_DECISION_RECORD_2026_12_30_CP_VIRTUAL_SYSTEM_POLICY_INSTALL_TIME.md`); no real device has proven it yet. Where
there is no value (not tied, not read yet, members differ, read failed) the person enters the start.
