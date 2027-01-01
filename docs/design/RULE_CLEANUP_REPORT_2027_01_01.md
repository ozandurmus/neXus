# Rule cleanup report: disabled and deleted rules of a period

## Status

DRAFT - 2027-01-01. Not implementation authority beyond the lane that built it.

## Wish

Reports has a tab "Rule cleanup". A person chooses a period (a day, the last 1 or 7 days, the last month, or two dates)
and one, several or all policies, and sees how many rules were disabled and deleted, which rules, and their share of the
rules of the policy.

## Source

`policy_rule_history`, one row per change of a rule found between two reads. Read-only; no migration, no new command, no
device contact. Initial captures are not changes. The time of a change is
`COALESCE(fn_policy_change_time(changed_on), collected_at)`. Check Point rows carry the time of the change. Palo Alto
rows and removed rows carry only the time of the read that found it: the true time lies after the read before, which is
taken from `policy_capture_ledger` when it is recorded.

## Meaning

- The net state counts. Enabled at the start and disabled at the end: `DISABLED`. Existed and no longer exists: `DELETED`,
  counted once, with whether it was already disabled and since when if the history says.
- Disabled and enabled again in the period, or disabled before it and enabled in it: `ENABLED_AGAIN`, a separate number.
- Created and deleted in the period: listed as `DELETED` with a note, not in the share.
- Created disabled, or created and then disabled in the period: not `DISABLED` (it did not exist at the start).
- Security rules only; NAT, default, implicit and not evaluated sections are left out.
- Rules at the start = today's number of stored security rules, minus rules added since the start, plus rules removed since.
- Share = (disabled + deleted that existed at the start) / rules at the start, one decimal. Total 0 or not known: no share.
  The total share uses only the policies with a known total. A rule inherited by several policies counts in each; the
  total also gives the number of different rule keys.
- Periods are calendar days in GMT+3, "from" included and "to" excluded, at most 366 days.

## Notes on a policy (`reason`, one per policy, in this order)

| reason | when | total and share |
| --- | --- | --- |
| `HISTORY_STARTS_LATER` | the oldest stored read is after the start of the period | not known |
| `INCOMPLETE_READ` | the stored policy or its newest capture misses rules | not known |
| `NOT_READ_SINCE` | the last compared read is before the end of the period; a period that ends within the last 24 hours counts as ending 24 hours ago | known |
| `COUNT_NOT_KNOWN` | no stored count, or the arithmetic gives a negative number | not known |

## API

All `policy_read`, `no-store`; the replay viewer gets pseudonyms and no comments. Bad period 400, unknown policy 404.

- `GET /api/v2/policy/rule-cleanup?from&to&policyId` (repeated, up to 200, none = all): totals and one row per policy.
- `GET /api/v2/policy/rule-cleanup/rules?from&to&policyId&kind&page`: 100 rows, ordered by policy, newest first, number.
  A cell lists at most 10 names and counts the rest.
- `GET /api/v2/policy/rule-cleanup.xlsx`: sheets "Policies" (with the total) and "Rules" (full name lists), at most 50,000
  rules; the file says when the limit is reached.
- CLI: `policy-rule-cleanup`, `policy-rule-cleanup-rules`, `policy-rule-cleanup-xlsx`.

## Cost

One statement reads the history rows since the start of the period for all chosen policies; a page of rules adds a fixed
number of statements. The names and objects of a disabled rule are cut from the stored snapshot inside the database, for
the rules of the page only. Measured on HOST-A with about 40,000 disabled rules in 120 policies: see "Measured".

## Measured

One run on 2027-01-01, 40,080 disabled rules in 120 policies (400 rules each), PostgreSQL 16 in the test pod:

| call | time |
| --- | --- |
| summary | 0.55 s |
| rules, page 1 | 0.43 s |
| rules, page 301 | 0.50 s |
| Excel file with all 40,080 rules | 5.3 s |

## Open points

- Number, name and cells of a disabled or enabled-again rule are the ones of today's snapshot, not of the end of the period.
- A rule with a repeated identity (same name twice, no UID) is not in the history, so it is not in this report.
- Every call reads and judges the period again; nothing is kept between pages.
- "Today's number" of rules comes from the stored rule counts, which are counted again after a service start.
