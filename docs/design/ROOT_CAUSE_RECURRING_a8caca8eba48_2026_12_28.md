# Root Cause Analysis — Recurring `STOPPED` end of Check Point rule change jobs (signature `a8caca8eba48`)

**Status:** `DRAFT — ROOT CAUSE ANALYSIS AND FIX OPTIONS FOR PO DECISION` (2026-12-28). Movement type: `ROOT_CAUSE`.
**Signature:** `job:rule_change_cp|STOPPED`
**Occurrences:** 3 (jobs, last 7 days), detected 2026-12-28 22:51.
**Debt item:** `tdb_recurring_a8caca8eba48`, **P2**, `technical_debt` / `java_debt`.
**Option A implemented** (PO 2026-12-29: "Evet, yap"); old rows are not rewritten. No command, timeout, gate row or migration changed.

## 1. Cause

`STOPPED` is not a failure cause. It is the name of the rule change job's end state, copied into the engine job's
`terminal_reason`. The watcher groups on that column, so **every** stopped Check Point rule change job gets the same
signature, whatever stopped it. The three occurrences are therefore **not shown to share one cause**.

- `RuleChangeRun.finish` ends the engine job with `status.name()` as the reason; `STOPPED` maps to engine state
  `FAILED` (`run/RuleChangeRun.java`, `finish`). `settleLeftExecuting` writes the same value.
- The real code word (`RunStop.reason()`) goes only to `rule_change_job.state_reason` and the live lines.
- `STOPPED` is reached when the run ends without an unclear write and without a held lock: a guard stopped it
  (`RuleChangeRun.stopped`), for example a locked rulebase, a changed plan, a package or layer not found, a refused
  request or a warned manager answer.
- It is also reached by a **successful** take back a person asked for (`end(job, STOPPED, "TAKEN_BACK")`). That run is
  booked as a `FAILED` engine job with reason `STOPPED`.

So the recurring signature is a reporting defect. Whether any of the three underlying stops is a product defect is
UNKNOWN.

## 2. Evidence

| Fact | Source |
|---|---|
| Engine `terminal_reason` = end state name, not the stop code. | `RuleChangeRun.finish`, `settleLeftExecuting` |
| Stop code is stored as `state_reason` of the rule change job. | `RuleChangeRun.stopped` / `end`, `RunStates.moveJob` |
| A successful take back ends `STOPPED` / `TAKEN_BACK`. | `RuleChangeRun.decided`, `TAKE_BACK` |
| The watcher takes `coalesce(terminal_reason, outcome)` of failed jobs, grouped with `job_type`. | orchestrator script `recurring-failures.sh` |
| Rule writing was in first live use on 2026-12-27/28, with many guard stops built in on purpose. | git history, handover of 2026-12-28 |
| On 2026-12-28 some rules of one job were refused as inline-layer rules; that was changed the same day. It is a refusal at the check, **not** shown to be one of these three ends. | proof list note 2026-12-28, commit `3f797df5c` |

### UNKNOWN

No HOST-A database or log read was made. The brief asks for live evidence, while the lane rules allow HOST-A only
through the test tool; the stricter rule was followed.

- The `state_reason` of the three jobs, and whether they share one.
- Whether any of them is a take back, a settled job, or a live acceptance run of the new feature.

This read closes them (codes and counts only):

```sql
SELECT r.state, r.state_reason, r.action, count(*) AS engine_jobs, count(DISTINCT r.job_id) AS change_jobs
  FROM jobs j
  JOIN LATERAL (SELECT job_id FROM rule_change_approval WHERE engine_job_id = j.job_id
                UNION SELECT job_id FROM rule_change_decision WHERE engine_job_id = j.job_id) e ON true
  JOIN rule_change_job r ON r.job_id = e.job_id
 WHERE j.job_type = 'rule_change_cp' AND j.terminal_reason = 'STOPPED'
   AND j.finished_at > now() - interval '7 days'
 GROUP BY 1, 2, 3;
```

The join tables are those of migration V466; the query was not run.
`state_reason` is the job's latest one, so a job settled afterwards shows `SETTLED`.

## 3. Impact

- The watcher and any job list grouped on the engine reason cannot tell a guard stop, a take back and a defect apart.
- A successful take back counts as a failed job.
- No wrong data, and no blind module, is shown by the source. The rule change job itself keeps the correct code.

## 4. Fix options

| Option | What | Effort and impact |
|---|---|---|
| **A (recommended)** | End the engine job with the stop code (`STOPPED:<code>`), and end a `TAKEN_BACK` run as `COMPLETED`. Check readers of `terminal_reason` first; add tests in `:worker-change`. | Small, about half a day. No command, gate row or migration. |
| B | Change only the watcher: for rule change jobs group on `state_reason`, and leave out person-requested ends. | Very small, orchestrator script only. The take back stays booked as failed. |
| C | Leave as is and clear each occurrence by hand. | No effort; the same signature comes back and hides a later real defect (the watcher opens one lane per signature). |

Note for C and B: this signature is now in the watcher's state file, so further `STOPPED` ends open no new lane until
the reason carries the code.

## 5. Priority

**P2.** Repeated noise. Raise to **P1** if the read in section 2 shows a stop code that blocks correct rules.

## 6. PO questions

1. May the orchestrator run the read in section 2? It contacts no device.
2. Does this debt interrupt current work, or wait in the queue? Recommended: wait in the queue, then do A.
