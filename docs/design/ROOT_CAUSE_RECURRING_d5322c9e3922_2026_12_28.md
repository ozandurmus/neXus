# Root Cause Analysis — Recurring Check Point log collection failure `READ_SHORT_READ` (signature `d5322c9e3922`)

**Status:** `DRAFT — ROOT CAUSE ANALYSIS AND FIX OPTIONS FOR PO DECISION` (2026-12-28). Movement type: `ROOT_CAUSE`.
**Signature:** `job:cp_system_log_collect|partial:READ_SHORT_READ`
**Occurrences:** 3 (jobs, last 7 days), detected 2026-12-28 00:50.
**Debt item:** `tdb_recurring_d5322c9e3922`, **P2**, `technical_debt` / `java_debt`.
**No fix is implemented** (PO 2026-12-18). No code, command, timeout, gate row or migration changed.

## 1. Cause

An incremental log read (C2, SFTP ranged read) reached end of file **before** the size the server had reported for
that path. The collector treats this as a failed source, and one failed source marks the whole job `FAILED` with
`partial:READ_SHORT_READ`.

The product weakness is proven from source. The size is taken by a path `stat` **before** the file is opened (the
SFTP library offers no handle `stat`). A file that is truncated or replaced after that `stat` therefore ends as
`SHORT_READ`. The same event seen one step earlier (`SIZE_BELOW_OFFSET`, or a short anchor region) is already
defined by the frozen contract (§4.4) as expected: `BACKLOG` with `FILE_CHANGED_DURING_READ`, no gap, job
`COMPLETED`. The later form was left out of that rule.

That these three jobs hit a live log being rotated or truncated is the **likely** explanation, **not proven**
(see UNKNOWN).

## 2. Evidence

| Fact | Source |
|---|---|
| `SHORT_READ` means: end of file, and fewer bytes received than `min(requested, size − start)`. | `SshExecTransport.fetchRangeRaw` |
| The size comes from the progress monitor's `init`, filled by a path `stat` sent before the open. | `SshExecTransport.SizeAtOpenMonitor` |
| `SHORT_READ` bytes are not usable, so the executor sets `READ_SHORT_READ`, source outcome `UNKNOWN`. | `CpSystemLogCollectJobExecutor.collectSource`, `RangedFetchStatus` |
| It also records a `COLLECTION_FAILED` gap (every unusable status except `REFUSED`). | same |
| Any `UNKNOWN` source ends the job `FAILED` with `partial:<first reason>`; the other sources still run and store. | `Run.outcome`, end of `execute` |
| The text `READ_SHORT_READ` is produced only by C2. Whole-file fetches (C8) would say `FETCH_SHORT_READ`. So the source is one of the incremental text logs, not sar, HCP or spike data. | `CpSystemLogCollectJobExecutor` |
| The shrink handling requires `bytesUsable()` or `SIZE_BELOW_OFFSET`, so it never matches `SHORT_READ`. | `fileSmallerThanOffset` |
| The transport has a test for the status. The executor has none: its fake device reports a shrink only as `SIZE_BELOW_OFFSET` or a complete smaller file. | `SshRangedFetchTest.fileThatShrinksDuringTheReadIsAShortRead`, `CpSystemLogCollectJobExecutorTest` |
| The cursor is not moved and the prefix is discarded, so the next run plans the same bytes again from a fresh `stat`. | `collectSource` |

### UNKNOWN

No HOST-A database, log or transcript read was made. The brief asks for live evidence, while the lane rules allow
HOST-A only through the test tool; the stricter rule was followed.

- Which log source failed, and on how many gateways.
- Whether the next run of the same gateway and source succeeded.
- Whether the file was rotated or truncated, or the SFTP server or library ended the read early on an unchanged file.

Reads that close them (counts, enums and opaque ids only):

```sql
SELECT r.source_key,
       count(*) AS failed_runs,
       count(DISTINCT r.device_id) AS gateways,
       count(*) FILTER (WHERE n.outcome IN ('COLLECTED', 'NO_NEW_DATA', 'BACKLOG', 'GAP')) AS next_run_ok,
       count(*) FILTER (WHERE n.outcome IS NULL) AS no_next_run
  FROM system_log_run r
  LEFT JOIN LATERAL (SELECT outcome FROM system_log_run x
                      WHERE x.device_id = r.device_id AND x.source_key = r.source_key
                        AND x.created_at > r.created_at
                      ORDER BY x.created_at LIMIT 1) n ON true
 WHERE r.detail->>'reason' = 'READ_SHORT_READ' AND r.created_at >= now() - interval '7 days'
 GROUP BY r.source_key;
```

The job transcript of each of the three jobs has one `range read` line with `start`, `requested`, `received` and
`sizeAtOpen`. Report only those numbers (the line also carries a file name):

| Numbers | Reading |
|---|---|
| `received = 0` or `start + received` far below `sizeAtOpen` | the file was truncated or replaced after the `stat` |
| Same gateway and source short again on the next run | not a rotation race; the source may be stuck (raise to P1) |

## 3. Impact

- The job shows as failed although the other sources were stored.
- A `COLLECTION_FAILED` gap is recorded for the source although the cursor did not move.
- Bytes are expected to arrive in the next run (same cursor; rename rotation is followed by §4.4). Data removed by
  a truncation is gone on the device and would be booked as `TRUNCATED` by the next run. Neither is confirmed live.

## 4. Fix options

| Option | What | Effort and impact |
|---|---|---|
| **A (recommended)** | Treat `SHORT_READ` in the executor as the existing §4.4 case: `BACKLOG`, `FILE_CHANGED_DURING_READ`, cursor unchanged, no `COLLECTION_FAILED` gap, job `COMPLETED`. Keep it `UNKNOWN` when the previous run of the same source was also short, so a stuck source stays visible. Needs a §4.4 amendment of the frozen Phase B contract and executor tests. | Small, about half a day. No command, timeout, retry or frequency change. |
| B | Also write `start`, `received` and `sizeAtOpen` (numbers only) into the run detail, so the next case is readable without a transcript. | Very small; add to A. |
| C | Store the received prefix up to the last full line. | Changes the "discard" rule; old and new file content could be mixed after a truncation. Not recommended. |
| D | Stat and read again inside the same run. | Adds device reads, so a command-gate and contract change. Not recommended. |

## 5. Priority

**P2.** Repeated noise; by design the next run resumes from the same position. Raise to **P1** if the read in
section 2 shows the same gateway and source failing run after run (that source would be blind).

## 6. PO questions

1. May the orchestrator run the read in section 2 (and read the numbers of the three transcript lines)? It contacts
   no device.
2. Does this debt interrupt current work, or wait in the queue? Recommended: wait in the queue, then do A with B.
   A includes the §4.4 contract amendment; do you approve it in that lane?
