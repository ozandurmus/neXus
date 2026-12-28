# Root Cause Analysis: recurring `rule_change_pan` STOPPED (signature `4c102c597ebe`)

**Status:** `DRAFT — ROOT CAUSE ANALYSIS AND FIX OPTIONS FOR PO DECISION` (2026-12-28). Movement type: `ROOT_CAUSE`.
**Signature:** `job:rule_change_pan|STOPPED`
**Occurrences:** 3 (jobs, last 7 days), detected 2026-12-28 15:51.
**Debt item:** `tdb_recurring_4c102c597ebe`, **P1**, `technical_debt` / `java_debt`.
**No fix is implemented** (PO 2026-12-18). No code, command or gate row changed.

## 1. Result

**Most likely cause, not yet confirmed for these 3 jobs:** every Palo Alto rule change job asks Panorama for the
"change summary" before it takes the configuration lock. The parser of that answer was written against an assumed
shape. A real manager's answer does not match it, so the run treats the answer as unclear and stops.

No live data was read by this lane (its only HOST-A access is the test tool), so the stored stop reason of the 3 jobs
is **UNKNOWN**. Section 4 gives the read that settles it.

## 2. The signature does not name a cause

`STOPPED` is not a reason. `RuleChangeRun.finish` ends the engine job with the rule change job's state name as its
reason, and the watcher groups on that. The real reason is in `rule_change_job.state_reason` and in the job's live
lines. So the 3 occurrences could in principle have different causes (lock held by someone else, pending changes,
refused request, and so on).

## 3. Evidence

| Fact | Source |
|---|---|
| `PanRunDriver.checkBeforeLock` asks for pending changes, then always for the change summary, also when nothing is pending. | source |
| `PanAnswers.changeSummary` throws on any shape it does not know; the client turns that into an unclear answer (`UNREADABLE_ANSWER`). | `PanAnswers`, `PanRuleChangeClient.read` |
| An unclear read before the lock ends the run as `STOPPED`, reason `NO_CLEAR_ANSWER_TO_A_READ`. Nothing was locked or written. | `PanRunDriver.need`, `RuleChangeRun.stopped` |
| The parser's own note: the change summary and lock lists are not confirmed by a recorded answer of a real Panorama. | `PanAnswers` class comment |
| The tests use a simulator with two assumed summary shapes, so they cannot catch this. | `PanRuleChangeClientTest`, `PanBehaviour.ChangeSummary` |
| A measurement against the real manager during the 2026-12-27/28 trial found the change summary answer is not in the expected shape. The real shape was not recorded. | orchestrator session notes (local, not in the repository) |

Failing closed here is correct behaviour. The defect is that the expected shape is wrong.

## 4. UNKNOWN, and how to settle it

- **Stop reason of the 3 jobs.** One read, counts only:

```sql
select r.state_reason, count(*) as engine_jobs, count(distinct r.job_id) as rule_jobs,
       count(*) filter (where exists (select 1 from rule_change_request q where q.job_id = r.job_id)) as with_change_request
  from jobs j join rule_change_job r on r.job_id = j.target_ref
 where j.job_type = 'rule_change_pan' and j.terminal_reason = 'STOPPED'
   and j.finished_at > now() - interval '7 days'
 group by 1;
```

  `state_reason` is the job's latest one. The cause is confirmed if all rows say `NO_CLEAR_ANSWER_TO_A_READ` with no
  change request, and the job's `job_live_event` lines show the unclear answer on "ask which device groups have
  pending changes".
- **The real answer shape.** The existing read-only shape script (`panorama_yanit_kontrol.py`, run by the PO, prints
  field names and value kinds only) has not produced its output file yet.
- **The shape with changes pending.** A run while nothing is pending shows only the empty form. The form that lists
  device groups and administrators needs a run while some change is pending.
- Whether the lock list answers (also unconfirmed) match. They are read right after the summary.

## 5. Fix options (effort is rough)

| Option | What | Effort | Note |
|---|---|---|---|
| A. Record the shape, fix the parser | PO runs the shape script; adapt `PanAnswers.changeSummary` (and the lock parser if it differs), the simulator and tests. | about 0.5 day after the output exists | Recommended. No new command; the guard stays as strict. |
| B. Skip the summary when nothing is pending | Ask for the change summary only when `check pending-changes` says yes. | about 2 hours | Changes a guard of the run, needs a PO decision and a contract note. Still stops whenever anything is pending. Not recommended. |
| C. Name the reason | End the engine job with the stop reason instead of the state name. | about 2 hours | Does not fix the stop. Makes future signatures point at one cause. Worth adding to A. |

## 6. Priority

**P1.** If section 1 holds, no Palo Alto rule change job (disable, enable, delete, create again) can get past its
first checks: the function is blind for that vendor. No data is wrong and nothing is changed on the manager.

## 7. Question for the PO

Should this interrupt current work? Recommended: yes for the small first step only (run the shape script, ideally
once with a change pending, and run the read of section 4), then A together with C.
