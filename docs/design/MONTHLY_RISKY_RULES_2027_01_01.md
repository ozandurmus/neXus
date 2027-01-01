# Monthly risky rules

Status: DRAFT (2027-01-01). Server side of the Reports tab "Monthly risky rules".

## Purpose

Per calendar month and policy: which rules are risky, how that compares with the month before, which rules came in, which went out and
why. The person's condition: the report is built only if it is cheap for the server.

## Definition

A rule is risky when it is an enabled accept rule of a security rulebase with at least one of five marks: ANY_SOURCE, ANY_DESTINATION,
ANY_SERVICE, ANY_ALL, BROAD_ACCESS. The marks are those of the "Risky rules" lists of one policy (`PolicyRiskyRules`); there is no second
definition. A rule with several marks counts once. HIGH_RISK_SERVICE is stored with a rule and is not counted, answered, exported or a
reason to list a rule. The ranking points of the lists are not computed. The definition version is 1; two months of different versions
are not compared.

A month is a calendar month in GMT+3. Its row holds the last complete collection read in it. A policy not read in a month has no row,
which is "not read", never zero. Policies that exist only as a local view (Cisco ASA and FortiGate read from a configuration backup, not
stored in `policy_snapshot`) are not covered.

## Storage

Migration V507 (`ui2/service/src/main/resources/db/migration/V507__policy_risky_month.sql`; the number was reserved for this report).
It adds `policy_risky_month` (one row per policy and month: collection time, basis, definition version and the counts) and
`policy_risky_month_rule` (the listed rules of that month with their marks and names). Both rows go with the policy. The header table is
audited by statement-level, count-only triggers; the rule rows are written in the same transaction. Rule keys and rule, section and
object names are redaction tier 2. The service role may read and write both tables, by the migration and by
`ui2_apply_module_role_grants()`, which V507 replaces with the same grants plus these two.

`policy_risky_month_rule.match_key` is tier 2 and part of the primary key. This is accepted by the same rule as the V406 counter
samples: the table has no audit trigger and the header's audit row carries only the policy id.

## Writer

`PolicyRiskyMonthWriter`: every 30 seconds, under `PolicyBackgroundLock`, at most one policy, only when `policy_snapshot.collected_at`
is newer than the row of that collection's month. The row and its rules are written in one audited transaction; an older collection never
overwrites a newer one. An incomplete or pending collection writes nothing. A policy that fails three times is passed over until its
collection changes. Rows older than 24 months are deleted by the writer; rows go with the policy.

The insight count writer's report is not shared: it covers Check Point and Palo Alto only, is due under its own thresholds and runs the
whole insight analysis, while this pass needs only each rule's permissiveness verdict and Any tests.

## Reads

All three under `policy_read`, `no-store`, masked for the replay viewer (`PolicyRiskyMonthPrivacy`). They read the two tables, the
policy names, and for the rules of one policy `policy_rule_history` and `policy_capture_ledger` by their policy and time indexes.

| Route | Answer |
|---|---|
| `GET /api/v2/policy/risky-months?month=` | every stored policy with the month and the month before, totals over comparable policies; with no month stored: `month` null, `months` [] |
| `GET /api/v2/policy/risky-months/rules?month=&policyId=` | the rules ADDED, REMOVED and STAYED of one policy |
| `GET /api/v2/policy/risky-months.xlsx?month=&policyId=...` | sheet "Policies", sheet "Rules" (no id: every policy, ADDED and REMOVED only; 1 to 200 ids: those policies, every rule; at most 100,000 rule rows, stated in the file) |

CLI: `policy-risky-months`, `policy-risky-months-rules`, `policy-risky-months-xlsx`.

`evaluableChanged` counts rules that could be judged in only one of the two months (NOW_EVALUABLE and NOT_EVALUABLE); they are not part
of added or removed. OBJECT_CHANGED is answered only when the history shows that the rule itself did not change: both collections were
compared by the history capture and no capture between them restarted the history or left the rule's key out as ambiguous; otherwise
UNKNOWN. When two months are not comparable (NO_PREVIOUS, DEFINITION_CHANGED) the month's risky rules are listed as STAYED with no
reason; when the policy was not read this month no rule is listed.

The request line of an export grows by 46 bytes per policy id. The service's header limit is the server default, 8 KB for the whole
request head: 120 ids are about 5.6 KB and fit; 200 ids are about 9.3 KB and do **not** fit when sent as repeated parameters. No server
setting is changed here. The screen sends no id for "all policies".

## Cost

Measured 2027-01-01 by `PolicyRiskyMonthScalePostgresTest` on HOST-A (PostgreSQL 16, synthetic data):

| What | Time | Allocated | Heap before / peak |
|---|---|---|---|
| one write, policy of 20,000 rules, first | 1.56 s | 2,981 MB | 24 / 153 MB |
| one write, same, again | 0.77 s | 2,716 MB | 78 / 129 MB |
| overview, 120 policies x 24 months stored | 0.26 s | 1 MB | 78 / 79 MB |
| rules of one policy | 0.04 s | 2 MB | 79 / 81 MB |
| export of all 120 policies (156 KB file) | 5.3 s | 499 MB | 79 / 136 MB |

"Allocated" is memory passed through during the call, mostly freed again at once; the peak is what has to fit.

Storage: the 20,000-rule policy stored 2,870 rule rows (2,153 counted as risky) in 1.8 MB, 630 bytes a row. 120 policies x 24 months with
401,760 rule rows took 217 MB.

Expected growth for 120 policies and 130,000 rules: about 10 MB a month and 250 MB at the 24-month limit, when about one rule in seven is
listed as in the synthetic data. The share of the real estate is not measured. If every rule were listed it would be about 80 MB a month
(2 GB at the limit). A newer collection of a policy replaces the rows of its month, so the database also carries the dead rows until
autovacuum removes them.

## Open

- HIGH_RISK_SERVICE: the team decides whether it counts.
- Rebuilding November and December 2026 was tried (branch `peer/fg609/risky-months-rebuild`) and is left out: past object contents are
  not known, and December would be a misleading lower bound. The first month is the first one really read.
