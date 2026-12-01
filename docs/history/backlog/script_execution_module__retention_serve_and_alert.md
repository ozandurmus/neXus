# Script Execution: no run output served past 30 days (410), alert after three failed delete passes

status: done (automated validation only) · target: PO 2026-11-30 15:10 (refill recommendation B2, clauses 2 and 3); record `docs/design/PO_DECISION_RECORD_2026_11_30_SCRIPT_OUTPUT_SERVE_AND_ALERT.md`

2026-11-30: output of a run that finished more than 30 days before the service clock is never served. The full download answers 410 `SCRIPT_OUTPUT_EXPIRED` (before the audit row and any store read; the earlier 404 for this case is replaced), the run read answers without `output_tail` and with `output_expired: true`, and no audit row is written for either; `auditOutputRead` writes none for an expired run. A run without a finish time is served as before. The run detail says "Output expired (kept 30 days)".

`pruneExpiredOutputs` counts consecutive failing delete passes per run id in memory (a restart resets it): on the third it logs ERROR `script_output_retention_delete_stuck` and steps `nexus_script_output_delete_stuck_total`, and repeats on every 24th pass after that. No alert rule file exists in the repository; the counter is the alert hook (`docs/operations/METRICS.md`).

The pins `OBSERVED_` for "served past 30 days until pruned" and "tail audit writes a row for a pruned run" are now contract tests in `ScriptOutputRetentionDownloadSequenceOracleTest`. Automated validation only; no real-environment step applies (no device command). `SCRIPT_EXECUTION_CONTRACT.md` section 4.3 is amended in the next contract amendment.
