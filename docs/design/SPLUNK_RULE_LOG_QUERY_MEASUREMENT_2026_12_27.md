# Ask Splunk for one rule: what is still to be measured, 2026-12-27

## Status

MEASUREMENT RECORD (open items, not a contract). Authority: `PO_DECISION_RECORD_2026_12_27_SPLUNK_RULE_LOG_QUERY.md`.
No question has been sent to the real Splunk server; everything below is UNKNOWN until the first one.

## What is sent

Per part of at most 31 days, with `earliest_time` and `latest_time` in epoch seconds:

`search index=<INDEX> sourcetype=<TYPE> rule_uid="<UID>" action=allowed (proto=6 OR proto=17) | bin _time span=1d | stats count by _time src dest dest_port proto rule_uid action | eval time=floor(_time) | table time src dest dest_port proto rule_uid action count`

The UID is the stored rule's; index and source type are the stored settings. The period ends at 00:00 UTC of the day on
which the stored policy was collected.

## No search by rule name

In the measured export (`ROU_CHECK_POINT_SPLUNK_EXPORT_MEASUREMENT_2026_11_30.md`) the field with the rule's name is
empty, so a search by name would answer nothing and there is no tick box for it.

## To read from the first real question

- Whether `rule_uid`, `action=allowed`, `proto=6`/`17`, `src`, `dest`, `dest_port` are the field names and values at search
  time. The measured export has `src_ip` and `dest_ip` beside them; whether `src` and `dest` are filled on the server is not
  measured. A row without one of them is left out by `stats`.
- That a rule with traffic answers at all: an empty answer does not prove the rule is unused.
- The job requests, their status fields, `resultCount`, `max_count` and the CSV shape (see the decision record).
- The server's own limits on `stats` (memory, groups) and whether it says so in the job's messages when it cuts.
- That `latest_time` is exclusive, so two parts share no second.
- `bin span=1d` cuts days in the time zone of the token's user, so a day at a part's edge may come as two rows.
- How long one part of 31 days takes; the bound is 15 minutes per part.
