# Root Cause Analysis — Recurring Panorama backup stored without the CLI running config (signature `a546a0df1878`)

**Status:** `DRAFT — ROOT CAUSE ANALYSIS AND FIX OPTIONS FOR PO DECISION` (2026-12-25). Movement type: `ROOT_CAUSE`.
**Signature:** `job:pan_device_state_backup|partial: stored without running-config.set (show config running: TimedOut (streaming, timeout=<N>s, bytes=<N>, first_byte_ms=<N>, echo=true, cipher=aes<N>-gcm, mac=implicit))`
**Occurrences:** 4 (jobs, last 7 days), detected 2026-12-25 02:34.
**Debt item:** `tdb_recurring_a546a0df1878`, **P2**, `technical_debt` / `java_debt`.
**No fix is implemented** (PO 2026-12-18). No code, command, timeout, gate row or migration changed.

## 1. Cause

This is **the same failure as `d8bcdbf1af5d`**, not a new one. On a Panorama, `show config running` over SSH is
still sending output when the fixed 300 s read deadline expires. The reader drops what it received and the backup
is stored without the CLI text copy.

It has a new signature because commit `20c7731257` (2026-12-22) added counters to the reason text. The
2026-12-22 addendum of `ROOT_CAUSE_RECURRING_d8bcdbf1af5d_2026_12_19.md` predicted this second item.

Why the transfer does not finish in 300 s (slow device CLI, size, network or cipher cost) is still **UNKNOWN**.

## 2. Evidence

| Fact | Source |
|---|---|
| `partial: stored without ...` is produced only for a Panorama; a firewall fails with `pan_set_config_unavailable`. | `PaloAltoBackupExecutor` (`!panorama` branch) |
| The text is written only when `show config running` returns `TimedOut`, so SSH sign-in and the three CLI settings worked. | `PanSetConfigReader.read` |
| `streaming`: bytes arrived in the last second before the deadline. This rules out, for these jobs, an idle shell (pager wait, unmatched prompt, dropped connection). | `InteractiveShellSession.runForResult` |
| `echo=true`: the device echoed the command, so it was received. | same, signature |
| `cipher=aes<N>-gcm, mac=implicit` is the same token shape in all 4 jobs. The key size is masked by the signature. | signature |
| The deadline is 300 s: no file under `deploy/` or `ui2/` sets the override. No streaming extension is requested, and the answer is held whole in memory. | `PanSetConfigReader`, repository search |
| The gate row still says 180 s for the firewall only; Panorama has no SSH gate row. | 2026-12-16 analysis, section 3 (gate fixture unchanged since) |
| Earlier live counters: one of two Panoramas failed almost every night from 2026-11-15, the other occasionally. The text copy is about 4 MB, so 300 s needs about 14 KB/s. | 2026-12-22 addendum (not re-read today) |

Existing tests cover the path: `PanSetConfigReaderFormatTest` (timeout text and counters),
`PaloAltoBackupExecutorTest` (Panorama partial, firewall fail closed), `InteractiveShellSessionReadTest` and
`InteractiveShellLargeReadTest`.

### UNKNOWN

No HOST-A database or log read was made. The brief asks for live evidence, while the lane rules allow HOST-A only
through the test tool; the stricter rule was followed.

- The actual `bytes` and `first_byte_ms` values (masked in the signature).
- How many Panorama targets the 4 jobs cover.
- Whether each partial bundle holds `running-config.xml`. The XML read may fail without failing the job.

One read closes the first two. The reason text holds only counters, no identities:

```sql
SELECT target_device_id, finished_at, terminal_reason
  FROM jobs
 WHERE job_type = 'pan_device_state_backup'
   AND terminal_reason LIKE 'partial: stored without running-config%bytes=%'
   AND submitted_at >= now() - interval '7 days'
 ORDER BY target_device_id, finished_at;
```

How to read it:

- `bytes` near the text size (about 4 MB): the read almost finishes, so a longer deadline is enough.
- `bytes` far below it: the rate is the problem. `bytes / 300` gives the deadline that would be needed.
- Large `first_byte_ms`: the device is slow to start answering.

## 3. Fix options

The PO decided on 2026-12-22 that Panorama keeps **both** the XML and the text copy, so XML-only is not offered.

| Option | What | Effort and impact |
|---|---|---|
| **M (recommended first)** | Run the read above and size the deadline from it. | Minutes. No change. |
| **A** | Longer deadline for Panorama only, value taken from M (for example 600 or 900 s). Adds the Panorama gate rows and settles the 180 s versus 300 s drift. | Small, about half a day: migration, gate fixture, gate doc, reader, tests. Longer backup run. |
| B | One streaming extension of 120 s, 420 s in total. | Very small plus the gate amendment. Enough only if M shows the read is nearly complete. |
| D | Stream the answer into the bundle instead of memory, with a longer deadline. | Medium, 2 to 4 days: transport and bundle writer. Bounds memory. |
| F | Housekeeping: close this item as a duplicate of `d8bcdbf1af5d`, and have the signature ignore the counter tail. | Minutes for the queue. The signature change is under `tools/delivery/` and needs its own task. |

A retry is not recommended: it repeats a heavy read that fails for the same reason.

## 4. Priority

**P2.** Retries do not succeed, so the alert repeats, but the Panorama configuration is expected in the bundle as
XML. If any partial bundle lacks the XML member, raise it to **P1**.

## 5. PO questions

1. May the orchestrator run the read in section 2, then do option A with the measured value? Option A changes a
   command timeout, so it needs your approval.
2. Should `tdb_recurring_a546a0df1878` be merged into `tdb_recurring_d8bcdbf1af5d`?
3. Does this debt interrupt current work, or wait in the queue? Recommended: wait in the queue.
