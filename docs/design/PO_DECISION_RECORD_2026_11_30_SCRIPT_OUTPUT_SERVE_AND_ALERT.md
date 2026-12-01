# PO decision record -- 2026-11-30: script run output past 30 days, and a delete that keeps failing

## Status

**RATIFIED -- PO answer 2026-11-30 15:10, acceptance of refill recommendation B2 (clauses 2 and 3).** No device, host or command is involved;
no migration.

## 1. The question

`OBSERVED_PINS_PO_READING_SHEET_2026_11_29.md` and the pins in `ScriptOutputRetentionDownloadSequenceOracleTest`: `SCRIPT_EXECUTION_CONTRACT.md`
(decision 3, "30 days default") says how long output is kept but not (a) whether it may still be served after 30 days while the hourly pruner has
not run yet, nor (b) what the operator hears when the delete of one run's output artefact keeps failing.

## 2. The decision

- **Clause 2.** Output of a run that finished **more than 30 days** before the service clock (`ScriptExecutionService.OUTPUT_RETENTION`, measured
  against the clock, not against the pruner) is never served, whether or not the pruner has cleared it. A run without a finish time has an unknown
  age and is served as before; no time is invented.
- **Clause 3.** When the delete of one run's output artefact fails on three consecutive pruner passes, the operator is told, not only through the
  WARNING line each pass writes.

## 3. The 410 answer

- `GET /api/v2/scripts/runs/{runId}/output` answers **410** `SCRIPT_OUTPUT_EXPIRED` (the output existed and is permanently not served) before the
  audit row and before any store read. No audit row is written. The message says the output is kept 30 days and has expired; it does not echo
  the run id. An earlier build answered 404 for the same case; 404 stays for an unknown run and for a run that never had stored output.
- `GET /api/v2/scripts/runs/{runId}` answers the run without `output_tail` and with `output_expired: true` (a boolean on every run read; false for a
  run inside the retention and for a run whose finish time is unknown), and writes no tail audit row. The service-level `auditOutputRead` writes no
  row for an expired run either (the former pin that it did is now a contract test). The field is snake_case like every other key of the body.
- The boundary is strict, like the pruner's: at exactly 30 days the output is still served; one second later it is refused.
- The run detail shows "Output expired (kept 30 days)" instead of the tail, the stored size and checksum, or a download button.

## 4. The alert

`pruneExpiredOutputs` counts, per run id and in memory, the consecutive passes in which its artefact delete failed. On the **third** consecutive
failing pass it logs ERROR `script_output_retention_delete_stuck: job_id=... passes=N` and steps the counter `nexus_script_output_delete_stuck_total`
(no labels); the ERROR and the counter step repeat on **every 24th pass** after that (about daily at the hourly default). The count resets when the
delete succeeds or the run leaves the expired set; a service restart resets it. No e-mail, syslog path, table or migration. The repository has no
metrics-to-alert rule file (`docs/operations/METRICS.md` leaves alert rules out of scope), so the counter is the alert hook and is listed there.

## 5. Not decided here

`SCRIPT_EXECUTION_CONTRACT.md` section 4.3 is amended to say this in the next contract amendment; this record does not edit it. Whether a stuck
file should ever be given up on, or an operator told by mail, stays open.
