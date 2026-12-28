# Audit log growth: where it comes from and what can stop

## Status

DRAFT — analysis only, 2026-12-28. It authorizes no code, migration, deletion or
contract change. Every option below needs a Product Owner decision first.

## 1. Summary

- `audit_log` is 18 GB (15 GB rows, 3 GB indexes) and grows about 1.5 GB a week.
- There is **no retention** for `audit_log`: no job, no setting, no SQL function.
- About 60 % of the listed row bytes are collected data or runtime bookkeeping
  written by `system:worker`: route, interface and address inserts (35 %), module
  runtime control updates (23 %), system log cursor updates (2 %).
- Recommendation: **option A**, stop writing those rows. Estimated gain 0.55 to
  0.9 GB a week of row bytes (indexes add about 20 %). It removes nothing that is
  already stored and touches no row about a person, a device action, a
  credential, a setting or a rule change.

Figures: a 0.1 % sample scaled up, all time since 2026-09-14 (given with the
task, not re-measured here). Section 6 has the read-only SQL that confirms them.

## 2. The pairs: still written, by what, and what they record

All nine tables are still audited. Paths are under `ui2/`; migrations under
`ui2/service/src/main/resources/db/migration/`.

| Pair | All time | Still written | Trigger (migration:line) | Writer and `action_id` | Records |
| --- | --- | --- | --- | --- | --- |
| `device_route` INSERT | 7.1 M, 4,457 MB | yes | `trg_audit_device_route` (V13:110) | inventory jobs: `inventory_completed`, `nxos_switch_read`, `cisco_router_read` | collected data only |
| `module_runtime_control` UPDATE | 2.4 M, 3,490 MB | yes, except heartbeat and pool metrics since V262 | `module_runtime_control_audit_governance` (V262:38) | `endpoint_admission` counters (`EndpointAdmissionRepository`), ownership take-over and release, drain | mostly counters; a few ownership and drain changes of a release |
| `job_step_attempt` UPDATE | 2.0 M, 2,350 MB | yes | `trg_audit_job_step_attempt` (V4:213) | `job_step_attempt_boundary_crossed`, `_outcome`, failover writers | **device action** (command sent, its outcome) |
| `jobs` UPDATE | 0.9 M, 1,781 MB | yes, except lease-only heartbeat since V262 | `trg_audit_jobs_update` (V262:54) | claim, state transitions, deferral, cancel, diagnostic view | **person** and **device action** records |
| `job_step_attempt` INSERT | 1.5 M, 955 MB | yes | `trg_audit_job_step_attempt` (V4:213) | `job_step_attempt_pre_contact`, failover writers | **device action** |
| `device_interface` INSERT | 1.1 M, 673 MB | yes | `trg_audit_device_interface` (V13:102) | as `device_route` | collected data only |
| `failover_run` UPDATE | 0.36 M, 498 MB | yes | `trg_audit_failover_run` (V101:53) | readiness and execution steps | **device action** and approval state |
| `system_log_cursor` UPDATE | 0.24 M, 329 MB | yes | `trg_audit_system_log_cursor` (V160:415) | `system_log_collect_record` | read position of a log collection |
| `device_interface_address` INSERT | 0.7 M, 272 MB | yes | `trg_audit_device_interface_address` (V13:106) | as `device_route` | collected data only |
| `jobs` INSERT | 0.14 M, 207 MB | yes | `trg_audit_jobs_insert_delete` (V262:52) | job submission | **person** or scheduler request |
| `failover_check_result` INSERT | 0.35 M, 190 MB | yes | `trg_audit_failover_check_result` (V101:55) | readiness and execution checks | collected data, but the evidence behind a failover decision |

What was taken out, and when:

- **V262** (PO approval and commit 2026-11-23) disabled `trg_audit_jobs`
  (V262:60) and `module_runtime_control_audit` (V262:46) and replaced them with
  triggers that skip only: `jobs` lease-only `job_heartbeat` updates, and
  `module_runtime_control` `module_heartbeat` / `module_pool_metrics` updates
  that change telemetry columns only. It kept `admission_grants` /
  `admission_wait_ms` audited on purpose (V262:35-37, "the only audit trace").
- **No later migration** disables or narrows an audit trigger on these nine
  tables. The only `DISABLE TRIGGER` statements in the migrations are the two
  in V262. Later collected tables were created without per-row audit (for
  example V461 `job_live_event`); nothing was removed there.

So the all-time numbers for `module_runtime_control` and `jobs` UPDATE include
heartbeats written before 2026-11-23. Their share of today's growth is UNKNOWN
until query 6.3 runs.

The route, interface and address audit rows are copies of rows that stay in
their own tables (deleted only with the device,
`JooqDeviceRepository.deleteDevice`). Their sensitive columns are stored in the
audit log as digests, so the copy does not show the route or address itself.

## 3. Contracts, tests and retention

### 3.1 Frozen contracts

- `docs/design/UI2_0_C1_PLATFORM_SCHEMA_CONTRACT.md:336-339` (FROZEN): every
  mutation-bearing table, "and every later projection or policy table", carries
  an `AFTER INSERT OR UPDATE OR DELETE` audit trigger.
- Same file, line 458: the Audit class is "indefinite; no deletion path in this
  contract".
- `docs/design/UI2_0_B1_08_AUDIT_LOGS_SCREEN_CONTRACT.md:445-453` (FROZEN):
  retention is `UNKNOWN-1`; "No retention, purge, archive or TTL behaviour may be
  implemented under this contract."
- `docs/design/UI2_0_B1_02A_AUDIT_REDACTION_CONTRACT.md:159-162` (FROZEN):
  retention of `audit_log` is left to the screen contract and the evidence-egress
  policy.
- `docs/design/OVERWATCH_MODULE_STRUCTURE_CONTRACT.md:353` (FROZEN): one central
  `audit_log`; per-module audit tables are prohibited.

**Contradiction, reported and not reconciled:** C1:336-339 asks for a trigger on
every later projection table, but the repository lists many collected tables with
no trigger, each with a reason
(`AuditCoverageCompletenessTest.java:144` onwards, for example `policy_snapshot`,
`switch_route_detail`, `grid_member`: "collected ...; the jobs row is audited").
Option A would add to that practice, so it should come with an explicit C1
amendment.

### 3.2 Tests

All under `integration-tests/src/test/java/.../integration/schema/`.

- `AuditCoverageCompletenessTest.java:29-34`: every mutation-bearing table needs
  `trg_audit_<table>` unless listed. Lines 65-71 list the V262 replacements by
  name; line 144 starts the "not mutation bearing" list; line 383 is the test.
  Changing a trigger on any of these tables needs an entry here.
- `AuditRedactionPolicyTest.java:55-58` and `:1241`: every column of an audited
  table is redacted or listed as audited in full. Audited tables are found by
  trigger name `trg_audit_%` (`:1345-1355`), so a replacement trigger must keep
  that prefix or the classification silently stops covering the table.
- `EstatePrincipalColumnSchemaTest.java:22-29`: says nothing about audit rows. It
  checks that principal-shaped text columns are known to aiview masking.

### 3.3 Retention

None exists. The only deletion ever made is the one-off purge of rows written
before redaction (`V5__audit_redaction_policy.sql:120-126`). `ui2_app` cannot
delete (V1: `REVOKE INSERT, UPDATE, DELETE ON audit_log`), and no SQL function,
job or setting prunes the table.

## 4. Who reads these rows

| Reader | What it reads | Lost if telemetry rows stop |
| --- | --- | --- |
| Administration > Audit log, `GET /audit-logs`, CLI `audit-logs` (`AuditLogQueryService.java:47-50`) | newest 100 rows, any table | telemetry lines in that list. A gain: an inventory run no longer pushes a person's action out of the newest 100 |
| Syslog forwarder (`NotificationForwarder.forwardAudit`), only when audit forwarding is on | every row, in `audit_id` order | the receiver gets no telemetry lines. Whether anything there uses them is UNKNOWN |
| Mail routes `admin_event`, `login_security` (`NotificationMailRouter.collect`) | rows of named actions | nothing; none of these pairs match (`device_delete` is limited to the `devices` table) |
| "Send test" mail (`NotificationForwarder.recentEventsMail`) | last 20,000 audit ids | nothing; the window covers a longer time |
| SSH host key notice, Splunk and Tufin connection logs, script output download count | their own `table_name` | nothing |
| Preview e2e copy (`tools/e2e/hosta_preview_e2e.py:61`) | last 7 days | nothing; the copy gets smaller |
| `WorkerLossAcceptanceScenarioTest` | `job_step_attempt` rows | nothing; those are kept |

No report, support bundle or Estate "as of" view reads `audit_log`. One future
idea depends on it: `ESTATE_REWIND_AS_OF_DRAFT_2026_11_20.md` (DRAFT) notes that
earlier values of overwrite-in-place rows (here `system_log_cursor`,
`module_runtime_control`) exist only in `audit_log`.

Side finding: `audit_log` has no index on `occurred_at` alone, so the unfiltered
screen query sorts the whole table. Not part of this analysis; query 6.6 confirms
it.

## 5. Options

No option touches a row about a person, an approval, a device action, a
credential, a setting or a rule change. In all of them `jobs`,
`job_step_attempt`, `failover_run` and `failover_check_result` stay as they are
(about 6 GB of the 15 GB, roughly 0.6 GB a week).

Weekly figures are the all-time share of each pair applied to 1.5 GB a week; they
are estimates, not measurements.

### A. Stop writing pure telemetry rows (recommended)

One migration that replaces triggers, in the V262 pattern (skip only named system
actions; anything else, including a write without audit context, behaves as
today):

1. `device_route`, `device_interface`, `device_interface_address`: no row for an
   INSERT by `inventory_completed`, `nxos_switch_read` or `cisco_router_read`.
   UPDATE and DELETE stay audited, so a device deletion by a person still is.
2. `module_runtime_control`: add to the skip an `endpoint_admission` update that
   changes only `admission_grants` / `admission_wait_ms`.
3. `system_log_cursor`: no row for an UPDATE by `system_log_collect_record`.

- **Gain per week:** 1 about 0.53 GB; 2 between 0 and 0.34 GB (UNKNOWN, query
  6.3); 3 about 0.03 GB. Total 0.55 to 0.9 GB, so growth falls to about
  0.6-0.95 GB a week. The stored 18 GB does not shrink.
- **Lost:** the second copy of collected routes, interfaces and addresses; the
  per-grant admission trace; the history of log read positions. The collection
  itself stays recorded in `jobs`, `job_step_attempt` and
  `device_inventory_run`.
- **Risk:** low. The risk is a skip condition that is too wide; tests must show
  that another action, and a person's delete, still write a row.
- Needs: PO decision that amends C1:336-339 for these pairs and reverses the V262
  note on admission counters; a reserved migration number; test entries from 3.2
  (trigger names keep the `trg_audit_` prefix).

| For | Against |
| --- | --- |
| Removes the largest part of the growth at its source | The 18 GB already stored stays |
| Deletes nothing; no conflict with "no deletion path" | A frozen contract must be amended |
| Also less write I/O, syslog noise and screen noise | What is not written cannot be rebuilt later (admission and cursor history) |

Rollback: enable the old triggers again.

### B. Retention for telemetry rows only

A nightly, bounded `SECURITY DEFINER` function deletes rows of exactly the pairs
and actions in option A that are older than a window, and records each pass.

- **Gain per week:** none until the window is exceeded. With 30 days the first
  passes free most of about 9 GB (reused by new rows, so the files stop growing
  for some weeks); afterwards growth is the same 0.55 to 0.9 GB less per week as
  in A, with about 4 GB of telemetry kept. With 90 days it would keep about
  12 GB, more than exists today, so nothing is freed for some weeks.
- **Lost:** telemetry rows older than the window, for good.
- **Risk:** high. A wrong predicate deletes audit evidence that cannot be
  restored except from a database backup.

| For | Against |
| --- | --- |
| Also deals with the rows already stored | Contradicts C1:458 and B1-08 `UNKNOWN-1`; needs a new decision on audit deletion |
| Keeps a recent trace for troubleshooting | Writes the rows and then deletes them: more WAL, vacuum and index bloat |
| Window can be changed later | Space is reused, not returned to the volume, without a table rewrite (long lock) |

### C. Partition by month

Turn `audit_log` into a table partitioned by `occurred_at`.

- **Gain per week:** none by itself. It saves space only if old partitions are
  detached or dropped, and every month holds person and device-action rows, so a
  month cannot be dropped. That would need a second partition level splitting
  telemetry from the rest.
- **Lost:** nothing without dropping partitions.
- **Risk:** high. Converting an 18 GB table changes the primary key (it must
  include the partition key), indexes, grants and the insert trigger that every
  audited write depends on, and can block those writes during the migration.

| For | Against |
| --- | --- |
| Time-range reads scan one month | No size gain alone |
| Later archiving or moving old months becomes cheap | The largest and riskiest migration of the three |
| Vacuum and index upkeep work on smaller pieces | Does not reduce what is written |

### Recommendation

Choose **A**. It is the only option that lowers the weekly growth without
deleting evidence. Run queries 6.3 and 6.4 first: they fix the size of item 2 and
show whether any person ever wrote one of the skipped pairs. If the stored 9 GB
of telemetry must also go, that is option B as a later, separate decision.

## 6. Read-only SQL to confirm the numbers

Output holds only table names, action ids, actor classes, counts and sizes; no
row value and no key. Run each block in
`BEGIN TRANSACTION READ ONLY; SET LOCAL statement_timeout = '10min'; ... ROLLBACK;`.

6.1 Size of table, indexes and TOAST:

```sql
SELECT pg_size_pretty(pg_total_relation_size('audit_log')) AS total,
       pg_size_pretty(pg_table_size('audit_log'))          AS table_with_toast,
       pg_size_pretty(pg_indexes_size('audit_log'))        AS indexes;
SELECT indexrelname, pg_size_pretty(pg_relation_size(indexrelid)), idx_scan
  FROM pg_stat_user_indexes WHERE relname = 'audit_log' ORDER BY 1;
```

6.2 All time by table and operation (0.1 % sample):

```sql
SELECT table_name, operation, count(*) * 1000 AS rows_estimate,
       pg_size_pretty(sum(pg_column_size(a.*))::bigint * 1000) AS bytes_estimate
  FROM audit_log a TABLESAMPLE SYSTEM (0.1)
 GROUP BY 1, 2 ORDER BY sum(pg_column_size(a.*)) DESC;
```

6.3 Last 7 days, exact, by table, operation, action and actor class (walks the
primary key; no scan of the whole table):

```sql
WITH floor AS (
  SELECT audit_id FROM audit_log
   WHERE occurred_at < now() - interval '7 days'
   ORDER BY audit_id DESC LIMIT 1)
SELECT table_name, operation, action_id,
       CASE WHEN actor_fingerprint LIKE 'system:%' THEN 'system' ELSE 'not_system' END AS actor_class,
       count(*) AS rows, pg_size_pretty(sum(pg_column_size(a.*))::bigint) AS bytes
  FROM audit_log a
 WHERE a.audit_id > (SELECT audit_id FROM floor)
 GROUP BY 1, 2, 3, 4 ORDER BY sum(pg_column_size(a.*)) DESC;
```

6.4 `module_runtime_control`, last 7 days: how much is counters only:

```sql
WITH floor AS (
  SELECT audit_id FROM audit_log
   WHERE occurred_at < now() - interval '7 days'
   ORDER BY audit_id DESC LIMIT 1),
k AS (SELECT ARRAY['owner_heartbeat_at','drain_ack_at','pool_active','pool_idle','pool_pending',
                   'pool_timeouts','pool_wait_nanos','admission_grants','admission_wait_ms'] AS cols)
SELECT action_id, (before_state - k.cols) = (after_state - k.cols) AS counters_only,
       count(*) AS rows, pg_size_pretty(sum(pg_column_size(a.*))::bigint) AS bytes
  FROM audit_log a, k
 WHERE a.audit_id > (SELECT audit_id FROM floor)
   AND a.table_name = 'module_runtime_control'
 GROUP BY 1, 2 ORDER BY 3 DESC;
```

6.5 All time: who ever wrote something other than an insert on the collected
tables, and whether audit forwarding is on:

```sql
SELECT table_name, operation, action_id,
       CASE WHEN actor_fingerprint LIKE 'system:%' THEN 'system' ELSE 'not_system' END AS actor_class,
       count(*)
  FROM audit_log
 WHERE table_name IN ('device_route', 'device_interface', 'device_interface_address')
   AND operation <> 'INSERT'
 GROUP BY 1, 2, 3, 4 ORDER BY 1, 2;
SELECT forward_audit_to_syslog FROM notification_settings;
```

6.6 Age of the oldest row, and the plan of the screen query (no `ANALYZE`):

```sql
SELECT occurred_at FROM audit_log ORDER BY audit_id LIMIT 1;
EXPLAIN SELECT audit_id FROM audit_log ORDER BY occurred_at DESC LIMIT 100;
```
