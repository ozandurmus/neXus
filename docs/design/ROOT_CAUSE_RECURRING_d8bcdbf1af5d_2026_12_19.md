# Root Cause Analysis — Recurring Panorama backup stored without the CLI running config (signature `d8bcdbf1af5d`)

**Status:** `DRAFT — ROOT CAUSE ANALYSIS AND FIX OPTIONS FOR PO DECISION` (2026-12-19). Movement type: `ROOT_CAUSE`.
**Signature:** `job:pan_device_state_backup|partial: stored without running-config.set (show config running: TimedOut (streaming, timeout=<N>s))`
**Occurrences:** 3 (jobs, last 7 days), detected 2026-12-19 03:04.
**Debt item:** `tdb_recurring_d8bcdbf1af5d`, **P2**, `technical_debt` / `java_debt`.
**No fix is implemented** (PO 2026-12-18). No command, timeout, gate row or code changed.

## 1. Cause

On a Panorama, `show config running` over SSH is still sending output when the fixed read deadline
(300 s by default) expires. The reader then drops everything received, and the backup is stored without
the CLI text member. The job ends `FAILED` with `partial: ...`.

This confirms the Rank 1 hypothesis of
`ROOT_CAUSE_ROOTCAUSE_PAN_BACKUP_RUNNINGCONFIG_TIMEOUT_2026_12_16.md`. That lane added the
`streaming` / `idle` token to the reason precisely to tell the causes apart. I found no recorded PO
answer to its gate questions, and the gate fixture and timeout code are unchanged.

## 2. Evidence

| Fact | Source |
|---|---|
| Only a Panorama (`role = management_server`) can produce `partial: stored without ...`; a firewall fails with `pan_set_config_unavailable` and stores nothing. | `PaloAltoBackupExecutor.executeRecorded`, `BackupJobExecutor` partial branch |
| The reason is written only when step 4, `show config running`, returns `TimedOut`; connect and setup failures have other texts. | `PanSetConfigReader.read` |
| `streaming` means bytes arrived within the last 1 s before the deadline (no extension is requested by this command). | `InteractiveShellSession.runForResult` |
| The deadline is 300 s unless `UI2_PAN_BACKUP_RUNNING_CONFIG_TIMEOUT_SECONDS` is set; nothing under `deploy/` or `ui2/` sets it elsewhere. | `PanSetConfigReader` constructor, repository search |
| `ExecSpec("show config running")` has `streamingExtensionMs = 0`; the output is buffered whole in memory. | same |
| The gate row still says 180 s, `pan_firewall` only, retry none. Panorama has no SSH gate row. | `V43`, `gate_registry_fixture.yaml`, 2026-12-16 analysis section 3 |

Ruled out by the `streaming` token, for these occurrences: an unmatched doubled prompt, a pager wait, and
a silent device or dropped connection. Each of those leaves the shell idle at the deadline and would read `idle`.

Tests covering the path: `PanSetConfigReaderFormatTest` (streaming and idle tokens),
`PaloAltoBackupExecutorTest` (Panorama partial, firewall fail closed), `InteractiveShellSessionReadTest`.

### UNKNOWN

No HOST-A database or log read was made: this lane may reach HOST-A only through the test tool.

- Whether the output is very large, or produced slowly. `streaming` does not say which, so no new timeout value can be justified yet.
- Bytes received and time to first byte.
- How many distinct Panorama targets the 3 jobs cover.
- The effective environment value on the running backup pod (inferred 300 s).
- Whether the stored bundle of each failed job holds `running-config.xml`. The XML read is tolerated if it
  fails: the bundle then has `device-state.tgz` only.

Read-only checks that close these are in section 6 of the 2026-12-16 analysis (opaque ids, counts, byte
sizes; the `[SHELL] timed out raw:` log line carries the byte count).

## 3. Fix options

| Option | What | Effort and impact |
|---|---|---|
| **C (recommended)** | Panorama backup keeps `device-state.tgz` and `running-config.xml` and no longer runs the SSH read. A missing XML member must fail the job. Firewalls unchanged. | Small: executor branch, tests, amendment to `VENDOR_BACKUP_CONTRACTS_2026_09_22.md` section 3. No new command; less device load. Loses the text copy on Panorama. |
| A | Raise the Panorama timeout (600 s or 900 s). | Small: migration, gate fixture, gate doc; adds the missing Panorama rows. Value is a guess until bytes are measured; more worker memory and a longer run. |
| B | One streaming extension of 120 s (the `ExecSpec` maximum), 420 s in total. | Very small, plus the gate amendment. May still be too short. |
| D | Stream the output to the bundle instead of memory, with a longer deadline. | Medium to large: transport and bundle writer change. Keeps the text copy and bounds memory. |

A retry is not recommended: it repeats a heavy read that fails for the same reason.

Independent of the choice: the firewall gate row (180 s) and the code (300 s) disagree and need one decision.

## 4. Priority

**P2.** Retries do not succeed, so the alert repeats every run, but the Panorama configuration is expected
to be in the stored bundle as XML, so the module is not blind. If the check in section 2 shows the XML
member is missing from these bundles, raise it to **P1**.

## 5. PO question

1. Should Panorama backups become XML-only (option C), or must they keep the text running config (then A, B or D, after one byte and duration measurement)?
2. May the 180 s versus 300 s gate drift be reconciled in the same change?
3. Does this debt interrupt current work, or wait in the queue?
