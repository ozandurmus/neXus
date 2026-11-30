# PO decision record -- 2026-11-30: "Run now" of a disabled script

## Status

**RATIFIED -- PO answer 2026-11-30 15:10, acceptance of refill recommendation B2 (first clause).** No device, host or command is involved;
no migration.

## 1. The question

`OBSERVED_PINS_PO_READING_SHEET_2026_11_29.md` item S-01: `SCRIPT_EXECUTION_CONTRACT.md` section 3.4 says `enabled=false` fires nothing and
that "Run now" submits the same job, but not whether "Run now" of a disabled script is allowed. The code admitted it and recorded a MANUAL
run (pinned as `OBSERVED_aDisabledScriptStillRunsOnRunNow`).

## 2. The decision

"Run now" of a script whose `enabled` is false is **refused with a named reason**. It is a state conflict that the operator fixes by enabling
the script, not a policy refusal of operator input; the 2026-11-18 rule "warn, do not refuse operator input on policy grounds" is not
engaged. The scheduled path is unchanged: a disabled script already fires nothing.

## 3. The code

- `ScriptExecutionService.runNow` returns 409 `SCRIPT_DISABLED` after the script is found and before the run-as and version checks. Nothing is
  admitted, no job is created, no audit row is written. The controller maps the refusal unchanged.
- The Run now button is off for a disabled script and says why; a server answer 409 `SCRIPT_DISABLED` shows the same sentence.
- The pin is a test: `aDisabledScriptIsRefusedOnRunNow`.

## 4. Not decided here

The other two B2 clauses stay with their own lane: serve nothing past 30 days; alert on a delete failing three passes.

## 5. Contract amendment

`SCRIPT_EXECUTION_CONTRACT.md` section 3.4 is amended to say this in the next contract amendment.
