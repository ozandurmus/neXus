# Script Execution: Run now of a disabled script is refused with SCRIPT_DISABLED (409) and the button says why

status: done (automated validation only) · target: PO 2026-11-30 15:10 (refill recommendation B2, first clause); OBSERVED_PINS_PO_READING_SHEET_2026_11_29 item S-01; record `docs/design/PO_DECISION_RECORD_2026_11_30_SCRIPT_RUN_NOW_OF_A_DISABLED_SCRIPT.md`

2026-11-30: `ScriptExecutionService.runNow` refuses a script whose `enabled` is false with 409 `SCRIPT_DISABLED` before the run-as and version checks; nothing is admitted, no job, no audit row. The scheduled path is unchanged (a disabled script fires nothing). The Run now button in `ScriptRunsSection` is off for a disabled script and the helper sentence says why (after the role and runner reasons); a server 409 `SCRIPT_DISABLED` shows the same sentence, matched on the error code.

The pin `OBSERVED_aDisabledScriptStillRunsOnRunNow` is now the test `aDisabledScriptIsRefusedOnRunNow`, and the seeded oracle's step model expects a disabled script to be refused. Automated validation only; no real-environment step applies (no device command).

Not decided here: serve nothing past 30 days; alert on a delete failing three passes (the other two B2 clauses). `SCRIPT_EXECUTION_CONTRACT.md` section 3.4 is amended in the next contract amendment.
