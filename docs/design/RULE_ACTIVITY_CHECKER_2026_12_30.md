# Rule activity checker: the accesses that passed on one rule since its last install

## Status

DRAFT - 2026-12-30. Not implementation authority beyond the lane that built it; the record
`PO_DECISION_RECORD_2026_12_27_SPLUNK_RULE_LOG_QUERY.md` stays binding.

## What the search asks

One fixed, read-only search per press of the button on a rule (Rule activity screen). The same settings, token, pinned
certificates, search guard and run places as "Ask Splunk for this rule". Rows are not stored, nothing is scheduled, the
replay viewer may not ask, and who may ask is who may upload a log for the policy.
The rule list can be narrowed by state (enabled, disabled) and, independently, by use since the install (no hit seen,
used, unknown; an unknown use never counts as no hit).

Check Point, by the stored UID (Palo Alto: its fixed index, `rule="<name>"` and `transport` instead of `proto`):

    search index=<index> sourcetype=<source type> rule_uid="<uid>" action=allowed
    | fillnull value="-" src dest dest_port proto
    | stats count min(_time) as first max(_time) as last by src dest dest_port proto
    | table src dest dest_port proto count first last

`-` stands for a value the log does not have, so that `stats` counts the event and does not drop it. A port or protocol
(ICMP) is turned back into an empty value; a source or destination is shown as `-`.

For a rule with traffic the same view also holds the panel "Narrow this rule from a log" of the rule detail; who may use
it is unchanged. Here its Splunk question runs from the last install until now, with the same start and 93-day limit as
above (an unknown install uses the start the person entered for the accesses), because only traffic since that install
says whether the narrowed rule passes and can be narrowed again. The search, its columns and the day rows stay those of
the 2026-12-27 record; a row of the install day is stamped with the start of the period, not with the start of the day.
The analysis still says when the log is short. Closing the view cancels the panel's running question. In the rule detail
the panel keeps 31, 62 or 93 days.

## How it differs from the 2026-12-27 record

| | 2026-12-27 | Here |
| --- | --- | --- |
| Period | 31, 62 or 93 days, ending at the collection day | From the package's last install until the press |
| Unknown install time | not used | The person enters the start |
| Protocols | tcp and udp | All |
| Rows | per day | One per source, destination, port and protocol, with count, first and last |
| Answer | a file, dropped once fetched | A view of the 1,000 rows with the highest count and a CSV of all, held ten minutes |

"Click on a rule" means the press of the button that sends the question.

## Limits

- At most 93 days; a longer time since the install is cut to the last 93 days and the answer says so.
- Parts of at most 31 days, one after another; all are whole or there is no answer.
- At most 500,000 merged rows and 100 MB of CSV. All held answers together at most 200 MB; the oldest goes first.
- One question per person: a new one here replaces their own earlier one from this screen. An "Ask Splunk for this rule"
  question that still runs is not replaced. Two questions run in all.
- No traffic found does not prove a rule is unused: logging can be off and logs can arrive late.
- A Palo Alto rule is asked by its name; a rule of the same name on another firewall is in the answer too.

## Open

A virtual system's own install time comes from the GI-1 read in its member's inventory run
(`PO_DECISION_RECORD_2026_12_30_CP_VIRTUAL_SYSTEM_POLICY_INSTALL_TIME.md`); no real device has proven it yet. Where
there is no value (not tied, not read yet, members differ, read failed) the person enters the start.
