# Root cause: cp_gateway_backup jobs that stay REQUESTED forever

Status: DRAFT (analysis); F1-F3 of section 6 implemented and automated-validated 2026-12-23 (PO approved; not yet
validated in the real environment). F4: only the longer start window is built (section 10, 2026-12-24); slots and claim
loops are unchanged.

Evidence: repository source, plus the counts measured on the live database on 2026-12-22 21:55 Europe/Istanbul that
the analysis brief supplies. This lane had no database access. Every statement that needs another live count is marked
NOT PROVEN, and section 7 gives the query for it.

## 1. Summary

- A scheduled backup job is claimable only inside the 02:00-02:59 window in which it was submitted. If no claim loop
  reaches it before 03:00 it can never be claimed again, and nothing ever ends it. (Proven from code.)
- Nothing retries it: the scheduler fences the whole day. The device has no scheduled backup that night.
- The most probable reason for missing the window is queue capacity plus a fixed submission order, so the same
  devices are always last. (Consistent with code and facts; NOT PROVEN by measurement.)
- **More urgent than the gateway rows:** a management server with any non-terminal job is excluded from the nightly
  MDS export. The two `cp_mds_export` rows REQUESTED since 2026-12-06 therefore block the scheduled export of their
  servers permanently. (Proven from code; that they target Check Point management servers follows from the job type.)

## 2. Why a job is never claimed

Claim statement: `JooqJobLeaseDao.CLAIM_SQL` (same text as `ClaimStatementText.SQL`). For a job submitted by
`system:backup-scheduler` with a fleet backup type, or by the MDS export scheduler, the claim requires both:

- the database clock is inside today's `[02:00, 03:00)`, and
- `submitted_at` is inside that same interval (`ScheduledBackupWindowPolicy`).

At 03:00 the first condition fails; on any later night the second one does. The resume grace (V263) does not apply:
`resume_eligible_until` is set only when a claimed job is deferred, and these jobs have `admission_deferrals = 0`.

The other claim conditions cannot explain a job staying unclaimed for days: capability list and module owner are
satisfied (the same devices complete backups), `admission_not_before` is NULL, the per-device exclusion and the slot
cap are temporary. Endpoint admission is not involved: it runs after a claim, and `lease_epoch = 0`.

**That the 48 rows are scheduler rows** is inferred, not read. The deployed workers set `UI2_JOB_WINDOW_MINUTES=360`
(four 6-hour windows, so effectively always open). A manual job without a bypass would therefore be claimed by the
first idle loop at any hour. NOT PROVEN until `submitted_by_actor_fingerprint` is counted (query Q1).

### Why the window is missed

- `BackupScheduler.tick` submits the whole fleet at once; `requestCollectAll` walks `deviceRepository.listAll()`,
  ordered `created_at desc, device_id`.
- Claim order is priority class, then `submitted_at`. All backups share the lowest class (4). The oldest enrolled
  devices are therefore claimed last, every night. Inventory, configuration, discovery and diagnostic jobs queued at
  the same time go ahead of all of them.
- Concurrency is bounded: ten claim loops in the backup pod, and a global cap of nine non-failover active jobs across
  all modules. A backup holds its slot until it finishes (create, poll every 30 s, transfer).
- One hour is therefore a fixed throughput budget. Whatever does not fit is lost, not postponed.

`docs/design/ARGON_MDS_FORK_STORM_REVIEW_2026_11_11.md` already described this failure ("Window-expiry starvation").

Possible contributors, NOT PROVEN: a deploy draining the backup pod between 02:00 and 03:00 (`drain_requested` stops
claims); long-running jobs holding slots; another job active on the same device for the whole hour.

## 3. Why only these 5 devices, and why from 2026-12-05

**Devices.** The stable order in section 2 predicts that the starved set is the tail of `created_at desc`, i.e. the
oldest rows among the backup targets. That the five devices are that tail is NOT PROVEN (query Q2). If Q2 refutes it,
the next candidate is a per-device exclusion (query Q4).

**Date.** NOT PROVEN. The window rule and the claim order are older than 2026-12-05, so the code does not show a
regression on that date; the defect is latent and appears when the night's work stops fitting into one hour. Changes
near the date, none shown to be the cause:

- the split of the Gradle worker into modules (`2593890608`, 2026-12-04);
- V306 Check Point shell normalization, approved 2026-12-05 (its merge time is after the 02:00 run of that day, so it
  cannot explain the first stuck job if that job is from 02:00 on 12-05);
- data changes: more backup targets, or longer backup durations (query Q3).

The first date may also be an artefact: whether older REQUESTED rows were cancelled before is unknown.

## 4. Is that night's backup missed?

Yes for the scheduled run. `claimScheduledRun` marks the day as taken, so there is no second submission, and the
idempotency key `<device>:<capability>:scheduled:<date>` allows one scheduled job per device and day. Only a manual
backup can cover the night.

So, if the rows are scheduled (Q1), each stuck row is one night without a scheduled backup. Window 2026-12-05 to
2026-12-21 is 17 nights:

| Device (id prefix) | Nights whose scheduled job never ran | of 17 |
|---|---|---|
| 3a2028a2 | 16 | 94 % |
| 74df5033 | 14 | 82 % |
| 0b150e5f | 9 | 53 % |
| 49d4338b | 6 | 35 % |
| 6648fa6e | 3 | 18 % |

The nights **without any COMPLETED backup** (the question that matters for recovery) are NOT MEASURED here: a manual
run could have covered some. Query Q5 counts them. What is known: each device has a COMPLETED backup on or after
2026-12-20.

For the two MDS servers, no scheduled export can have been submitted since the night of their stuck row. Whether a
manual export succeeded since then is unknown (Q6).

## 5. Why nothing expires or reports the rows; can they run later

- `JobReconciler` handles only expired **leases**. A REQUESTED row has none.
- No other code ends a REQUESTED job by age. The only automatic cancel found for scheduled backups is the credential
  failure alert.
- No failure is recorded, so failure counts and alerts see nothing. Activity counters that treat REQUESTED as running
  (overview, job log) keep counting the rows.
- **They cannot all run at once later:** a scheduler row needs `submitted_at` inside the current day's window. This
  holds only for scheduler and MDS-scheduler rows; a manual row that was still REQUESTED would be claimable in any
  open window (none is expected, Q1).
- **Side effect:** `MdsExportEligibility.dueTargets` excludes a server with any job not in a terminal state, of any
  type and any age. A stale row disables that server's scheduled MDS export until someone ends it.

## 6. Proposed fix (not implemented)

| # | Change | Size | Risk |
|---|---|---|---|
| F1 | A periodic sweep ends a scheduler-submitted REQUESTED backup whose window has closed: `REQUESTED -> CANCELLED` (an existing legal edge), `terminal_reason = BACKUP_WINDOW_MISSED`, audited; counted and shown as a missed backup, never as success. | S, no migration | Low. Must match actor, job type, state and a closed window exactly. |
| F2 | `MdsExportEligibility` ignores a REQUESTED job whose window can no longer open (F1 makes this mostly redundant; it removes the single point of failure). | XS | Low. The serialisation with a really active job must stay. |
| F3 | Submit the fleet in order of oldest last successful backup first. | S | Low. Rotates starvation instead of fixing capacity. Claim text unchanged. |
| F4 | Capacity: measure first (Q3), then PO chooses: longer backup window, a bounded grace for never-claimed backups, or more slots. | M | Medium to high: window is a PO decision; more concurrency needs the vendor interaction-safety gate. |

Recommendation: F1 and F2 first, F3 in the same lane, F4 only after Q3. An MDS export submitted at 02:30 also sorts
behind every backup submitted at 02:00; measure that with Q3 before changing the claim order.

### The 48 gateway rows and 2 MDS rows (proposal; no row was changed)

1. End the 2 `cp_mds_export` rows first, with the product's own job cancel (audited, `REQUESTED -> CANCELLED`), after
   PO approval. This restores the scheduled export.
2. End the 48 gateway rows the same way, or leave them for F1's first sweep. They are inert, so there is no urgency.
   Do not delete rows: they are the record of the missed nights.
3. Until F3/F4 ship, a PO may want a manual backup for the two worst devices if Q5 shows old last-good copies.

## 7. Queries that close the open points (read-only; counts and opaque ids)

```sql
-- Q1: who submitted the stuck rows
select job_type, submitted_by_actor_fingerprint in ('system:backup-scheduler','system:mds-export-scheduler') as scheduled,
       count(*) from jobs where state='REQUESTED' and job_type in ('cp_gateway_backup','cp_mds_export') group by 1,2;

-- Q2: claim-order rank of the five devices among enrolled backup targets (1 = claimed first)
select left(device_id::text,8), rnk, total from (
  select device_id, row_number() over (order by created_at desc, device_id) rnk, count(*) over () total
  from devices where backup_target and enrollment_state='ENROLLED') t
where left(device_id::text,8) in ('3a2028a2','74df5033','0b150e5f','49d4338b','6648fa6e');

-- Q3: per night, scheduled jobs: submitted, finished, never claimed, and minutes from window start to last finish
select submitted_at::date d, count(*), count(*) filter (where state='COMPLETED') done,
       count(*) filter (where lease_epoch=0 and state='REQUESTED') unclaimed, max(finished_at) - min(submitted_at) span
from jobs where submitted_by_actor_fingerprint='system:backup-scheduler' and submitted_at >= '2026-11-28' group by 1 order by 1;

-- Q4: jobs on the five devices overlapping 02:00-03:00 Europe/Istanbul
select left(target_device_id::text,8), job_type, state, count(*) from jobs
where left(target_device_id::text,8) in ('3a2028a2','74df5033','0b150e5f','49d4338b','6648fa6e')
  and job_type <> 'cp_gateway_backup' and extract(hour from submitted_at at time zone 'Europe/Istanbul') between 0 and 2
  and submitted_at >= '2026-12-05' group by 1,2,3;

-- Q5: nights 12-05..12-21 without a COMPLETED backup, per device
select p, count(*) filter (where not exists (select 1 from jobs j where left(j.target_device_id::text,8)=p
    and j.job_type='cp_gateway_backup' and j.state='COMPLETED'
    and (j.finished_at at time zone 'Europe/Istanbul')::date = n)) nights_without
from unnest(array['3a2028a2','74df5033','0b150e5f','49d4338b','6648fa6e']) p,
     (select g::date n from generate_series('2026-12-05'::date,'2026-12-21'::date,'1 day') g) nights group by p;

-- Q6: completed MDS exports since 2026-12-06, per server
select left(target_device_id::text,8), count(*), max(finished_at) from jobs
where job_type='cp_mds_export' and state='COMPLETED' and submitted_at >= '2026-12-06' group by 1;
```

## 8. Implementation notes (2026-12-23)

- F1: `ScheduledBackupQueueRepository.endMissedWindows`, run every five minutes by the backup schedule trigger. Scope is
  never-claimed rows (`lease_epoch = 0`) only, so a job that was claimed, deferred and then outlived its resume grace
  still stays `REQUESTED`; F2 already ignores it for the MDS export.
- F2: `MdsExportEligibility` ignores a scheduler row from an earlier day with no running resume grace.
- F3: only the scheduled run is reordered. Every fleet backup has claim priority class 4 and each submission writes a
  later `submitted_at`, so the claim follows the submission order and the claim statement is unchanged. An endpoint
  deferral keeps `submitted_at`. A device that never succeeds stays first every night.
- Refused connection (Palo Alto, seen 2026-12-23): the source holds no long wait for it. The keygen is tried three times
  with 2 s and 4 s between, then the job ends `FAILED` and the slot and endpoint permit are released (tests added). What
  held the two slots for over 30 minutes is NOT PROVEN from source; it needs those jobs' timestamps and transcripts.

## 9. Note 2026-12-24: the scheduled MDS export starved behind the gateway backups

**What happened** (HOST-A, night of 2026-12-24, counts only). Two `cp_mds_export` jobs were submitted at 02:30 by the MDS
export scheduler. 51 `cp_gateway_backup` jobs submitted at 02:00 were still open and finished between 02:31 and 03:00.
The claim order was priority class, then `submitted_at`, so the exports were never claimed and the F1 sweep ended them as
`BACKUP_WINDOW_MISSED`. The last completed MDS export is from 2026-12-02. Section 6 had predicted this.

**What changed.** The claim statement gives a scheduled `cp_mds_export` its own step: after failover, diagnostic,
inventory, configuration and discovery, before every remaining job, the waiting backups included (those are now class 5,
their order among themselves is unchanged). A manual export is not moved. Window, submission time, slots and the
per-device and per-server serialisation are unchanged.

**Cost, not removed by this change.** The backup module runs **two** claim loops (`Ui2WorkerMain.startBackup`, one
replica), not ten as section 2 says. Two exports claimed at 02:30 can hold both loops; no gateway backup is claimed until
one finishes. Measured exports took 7-9 minutes, 28 at most (`INCIDENT_2026_11_11_MDS_FORK_STORM.md`). On a night as full
as 2026-12-24 the tail of the gateway queue is therefore expected to miss the window (not measured). F3 puts a device
that missed first on the next night. The capacity question is F4, a PO decision.

**Still open.** Real-environment proof: no export has completed at night since this change.


## 10. Note 2026-12-24: a scheduled backup may START until 04:00 (F4, the window part)

**Facts** (HOST-A, counts only): on nine of the ten nights 2026-12-15..24, 1 to 5 of about 131 scheduled backups were not
started before 03:00.

**Change** (PO task of 2026-12-24). The start (claim) window is `[02:00, 04:00)` Europe/Istanbul. Its length has one
owner, `ScheduledBackupWindowPolicy.LENGTH`. Submission times (02 hour, MDS export from 02:30, canary 00:45), claim loops,
slots, claim order, per-device exclusion, timeouts, retries, device commands and manual jobs are unchanged. No migration.

**What is tied to the end of the window.**

| Item | After the change |
|---|---|
| Missed-window sweep | Ends a never-claimed scheduled job from 04:00 (five-minute ticks). The missed-backup mail (`backup_failure`) follows the sweep, so it moves from about 03:00 to about 04:00. No fixed-time morning summary exists in the product. |
| Event-trigger hold | 01:45 to 04:00, in the claim statement and in the submit decision. A stored timing row with 03:00 is read as 04:00 (the V367 column default and lower bound stay 180). Event-triggered collections wait up to one hour longer. |
| Resume grace (V263) | Rule unchanged, anchor moves: a scheduled backup deferred by a drain or admission contention is normally claimable until 04:30 (was 03:30), never after 06:00 (was 05:00). |
| MDS export | Requested only by the 02-hour trigger, so a server still busy at 02:59 gets no export that night (as before). A submitted export may now be claimed until 04:00. |
| Credential canary and alert hold | Canary unchanged. The hold cancels the day's still-waiting scheduled jobs, now possibly after 03:00 too. |
| Radware Cyber Controller backup | No separate 03:00 job exists any more; it is part of the 02:00 fleet run. |
| Deploy and drain | **Gets worse.** The ship runner holds rollouts only at 02:00-02:10 (slot) and 01:55-02:20 (nightly e2e). A backup-pod rollout between 03:00 and 04:00 now meets scheduled backups that are still waiting: claims stop while it drains, so they can miss the window, and the drain can wait longer for running backups. Not changed here (`tools/delivery`). |
| Device load | A gateway backup may now start around 03:00, when many gateways run their own HCP (effect NOT MEASURED). |

**The HOST-A platform backup** (timer 01:30 UTC plus up to 15 minutes, so 04:30-04:45 local). A backup started at 03:59
may still run then. The platform backup script stops no pod and takes a `pg_dump` snapshot, which does not block job
updates, so the device backup continues; the dump holds that job as in flight. The artefact store is not part of the
platform archive. Shared disk and CPU load is NOT MEASURED.

**Still open.** Real-environment proof: no night has run with the 04:00 window.
