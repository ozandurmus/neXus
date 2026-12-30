# Root cause: no automatic Check Point policy refresh since 2026-12-25

**Status:** `DRAFT — ROOT CAUSE ANALYSIS AND FIX OPTIONS FOR PO DECISION` (2026-12-30). Movement type: `ROOT_CAUSE`.

**Evidence grade:** source and tests only. No live database, device or log was read by this analysis. The defect in
section 2 is proven in code; that it is what happened on the live system is **not proven** until query Q1 is run.

## 1. How an automatic Check Point policy read is born

There is one chain, and every link must hold:

1. `DiscoveryRefreshScheduler.nightly` (00/06/12/18, `ui2/service/.../management/DiscoveryRefreshScheduler.java:53`)
   runs only when the `discovery_refresh` family switch is on.
2. `refreshAll` (same file, line 92) picks a manager only when it is `ENROLLED`, not disabled, has an earlier
   `FINISHED` run, **has no unfinished run**, its reads are not paused, and its latest run did not fail with
   `manager command timed out; stopped` today or yesterday.
3. `DiscoveryRunService.start` creates the run and admits the discovery job.
4. Only a discovery job that completes calls `PolicyCollectionJobExecutor.afterDiscovery`
   (`ui2/worker-devices/.../DiscoveryJobExecutor.java:168`), which queues the automatic policy job.

The policy scheduler reads no "last collected" time. Nothing about a policy snapshot decides whether a job is queued.

## 2. Cause found in code: a discovery run without a job blocks its manager for good

- `DiscoveryRunService.startInTransaction` calls `createRun`, then admits the job
  (`ui2/service/.../discovery/DiscoveryRunService.java`). Each repository call opens its **own** transaction:
  `JooqTransactionBoundary` over `DSL.using(dataSource)` does not nest
  (`ui2/service/.../boot/LocalAuthenticationConfiguration.java:79`). The run row is committed before admission.
- When admission was refused (for example `MANAGER_READS_PAUSED`: a start requested while the manager stop was on) or
  threw, or the service stopped in between, the run stayed `REQUESTED`, `job_id` null, `finished_at` null.
- `closeRunsWithEndedJobs` joins `jobs` on `r.job_id`, so it never closed such a run. The expiry sweep deletes only
  finished runs.
- The `not exists (... finished_at is null)` guard then skips that manager in every window, **with no log line**.

This matches the observed shape: per manager (Panorama keeps running), survives lifting the manager stop and switching
the refresh on again (the switch-off sweep closes only runs of jobs it cancels), and manual one-policy reads still work
(they use the newest `FINISHED` run and never look for an unfinished one).

### Fixed in this change (a plain defect inside existing behaviour)

- A refused or failed admission now closes the run as `FAILED` (`no job was created for the run`).
- The scheduled refresh also closes a run without a job that is older than 15 minutes, when no job targeting it is
  open or ended within 15 minutes. A run left on the live system is closed at the first window after the deploy, and
  discovery and the policy reads of that manager resume on the normal schedule. No live write by hand is needed.

## 3. Read-only queries to confirm it on the live database

**Q1 (the cause).** A `check_point` row with an empty `job_id` or `job_state` confirms section 2. Run it before the
deploy; after the first window the row reads `FAILED` instead.

```sql
select r.vendor, r.run_id, r.state as run_state, r.created_at, r.job_id, j.state as job_state from discovery_run r left join jobs j on j.job_id = r.job_id where r.finished_at is null order by r.created_at;
```

An unfinished run **with** a job in `REQUESTED`, `CLAIMED`, `EXECUTING` or `OUTCOME_UNKNOWN` blocks the manager the same
way. That is not changed here: the job's state is the thing to look into.

**Q2 (every other condition of the refresh, one row per Check Point manager).**

```sql
select d.device_id, d.enrollment_state, d.disabled, ui2_manager_reads_paused(d.device_id, null) as reads_paused, l.state as latest_state, l.finished_at, l.outcome_summary from devices d join endpoints e on e.device_id = d.device_id left join lateral (select x.state, x.finished_at, x.outcome_summary from discovery_run x where x.vendor = d.vendor_hint and x.management_address = e.address_ref and x.finished_at is not null order by x.finished_at desc limit 1) l on true where d.role = 'management_server' and d.vendor_hint = 'check_point';
```

`select enabled, changed_at from scheduled_job_family where family_key = 'discovery_refresh';`

**Q3 (discovery jobs since the stop).**

```sql
select state, terminal_reason, submitted_at, finished_at from jobs where capability_id = 'cp_discovery_enumerate' and submitted_at >= '2026-12-25' order by submitted_at;
```

If discovery jobs completed after the stop was lifted and no `cp_policy_collect` job followed, the break is in step 4:
look for `POLICY_AUTOMATIC_ADMISSION_FAILED` or `POLICY_AUTOMATIC_SKIPPED` in the discovery worker log.

## 4. What was ruled out

| Candidate | Why it is not the cause |
| --- | --- |
| Failed FULL of 12-25 | A policy job's result is read by nothing in steps 1-4. An active policy job would also refuse the manual one-policy reads, which complete. |
| Held run / deferral | `policy_scheduled_run_hold` is empty, and a hold is only written for a job that reached `enqueue`. |
| Job window | The deployments set `UI2_JOB_WINDOW_MINUTES=360`, so the window is always open. |
| Six-hour allowance, backoff | Applies to non-scheduled changed-only reads of a domain, after a job exists. |
| One-policy reads | They stamp no domain, write no run row and are not read by the scheduler. |
| Business hours | Checked for manual window-bypass jobs only. |

## 5. A one-policy read and G3052 staleness

A one-policy read needs no "confirmed" mark, and **no change is made**:

- A read that succeeds stores the snapshot with `collected_at` = now (`PolicySnapshotRepository.save` replaces on a
  strictly newer time), so the policy is fresh by its own time.
- `collected_at` stays old after a `COMPLETED` one-policy read when the read **missed rules**: `save` never replaces a
  rule-complete snapshot with a gapped one (rule of 2026-11-13), and the job ends `COMPLETED` with a
  `PARTIAL_SNAPSHOT ...` reason. Such a read proves nothing unchanged and must not count as a confirmation.

Which of the two happened on the live system:

```sql
select j.state, j.terminal_reason, j.finished_at, p.mode, s.collected_at from policy_collection_request p join jobs j on j.job_id = p.job_id left join policy_snapshot s on s.policy_id = p.policy_id where p.policy_id <> '' and j.submitted_at >= '2026-12-28' order by j.submitted_at;
```

A `PARTIAL_SNAPSHOT` reason beside an old `collected_at` confirms the rule. A clean `COMPLETED` job beside a
`collected_at` older than its `finished_at` would contradict the code and needs its own analysis.

**Open:** domain run rows dated 2026-12-28 cannot come from a one-policy read. Their jobs:

```sql
select d.job_id, j.submitted_at, j.state, p.automatic, p.mode, p.policy_id = '' as whole_read from cp_policy_domain_run d join jobs j on j.job_id = d.job_id join policy_collection_request p on p.job_id = d.job_id where d.attempted_at >= '2026-12-28' group by 1, 2, 3, 4, 5, 6 order by 2;
```

## 6. Options for the Product Owner

| Option | What changes | Risk | Effort |
| --- | --- | --- | --- |
| A (in this change) | Close runs without a job; close them at refusal. | Low. The skipped manager's scheduled reads start again at the next window. | Done |
| B | Say why the refresh skips a manager (open run, not enrolled; today only pause and timeout are logged), and show it on the screen that now says the scheduled refresh keeps the policy current. | Low; new text on a screen. | Small to medium |
| C | Let the refresh take a `DEGRADED` manager, as manual policy reads do. | Changes a scheduling rule; reads a manager that is not fully healthy. | Small |
| D | Make run and job creation one real transaction. | Touches the shared transaction boundary; wide blast radius. A already covers the effect. | Large |

Recommendation: keep A, decide B. C and D only if Q2 or a repeat shows the need.
