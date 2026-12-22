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

## Addendum 2026-12-22 — PO decision, the 2026-11-15 regression check, counters

Status stays `DRAFT`. This addendum answers section 5, question 1, and corrects section 3.

### PO decision

PO, 2026-12-22 (verbatim): "ikisi birlikte eskiden nasıl alınıyosa öyle". The Panorama backup keeps **both**
files, `running-config.xml` and the text `show config running` copy, collected the way it used to work.
**Option C (XML only) is rejected.** The command, timeout, retry, frequency, gate rows, SSH algorithm lists and
library version were not changed.

### Measured facts given to this analysis (live database and log counters, opaque ids)

- Two Panoramas with the same configuration size: the stored bundle is about 8.9 MB with both files and about
  4.87 MB with XML only, so the text is about 4 MB. Finishing inside 300 s needs roughly 14 KB/s.
- `a7dc1fa9`: every nightly backup from 2026-11-10 to 2026-11-14 completed (whole job 127 to 194 s). From
  2026-11-15 23:00 it fails (367 to 385 s, `show config running: TimedOut`), with 5 later completions
  (11-28, 12-03, 12-09, 12-10, 12-13; 644 to 814 s including queue wait).
- `9694df29`: still completes most nights (132 to 232 s), with occasional timeouts since about 2026-12-01.
- At the deadline: `streaming=true`, so bytes were still arriving.
- Same software version on both, with no upgrade that explains the date. HTTPS API reads of `a7dc1fa9` did not
  slow down (inventory job average 4 to 6 s daily, 2026-11-11 to 2026-11-19).

### What changed on 2026-11-15, compared in source

| Change | Effect on this read |
|---|---|
| `26a1916b1f` pager handling in the read loop | Per piece, one more `endsWith` on the 8 KiB tail. The erase handling runs only after an ASA pager prompt. |
| `4b381d1b15`, `c027366194` JSch 0.1.55 to mwiede 0.2.26 | Sources compared: channel window (1 MiB), packet size (16 KiB), input pipe (32 KiB), window adjust and compression (`none`) are the same. PTY (`vt100`, 4096 x 10000) unchanged. **The negotiated algorithms can differ:** before, the application set none and the library preferred `aes128-ctr` with `hmac-md5`; now `aes128-gcm` is preferred. What each Panorama actually agreed to is `UNKNOWN`. |
| `44472ddee6` separate backup pod | Its manifest records the cut-over on 2026-11-23, after the first failure. The live replica state on 11-15 was not checked. |
| `PanSetConfigReader` since then | Environment lookup, setup failure handling and labels. The read itself is unchanged. |

What can differ per device does not grow with the answer: the echo is searched only in the first 64 KiB, the
prompt is checked on the last line of the last 8 KiB, and the pager marker only at the end of that tail. Without
an observed echo the prompt counts after a 1.5 s grace.

### Measurement (synthetic text, HOST-A test namespace, 2026-12-22)

A 5 MB answer in 1.3 KB pieces, one piece per poll, best of three runs after one warm-up. "Before" is a
temporary test-only copy of the read loop at `26a1916b1f^`; it was not committed to the branch.

| Read loop | Echo observed | No echo (includes the 1.5 s grace) |
|---|---|---|
| Before 2026-11-15 | 221 ms, 178 MB allocated | 1544 ms, 188 MB allocated |
| Now | 194 ms, 176 MB allocated | 1568 ms, 183 MB allocated |

Cipher work alone, 4000 packets of 1328 bytes in the JDK (not through JSch): AES-GCM 9 ms, AES-CTR with
HMAC-MD5 4 ms.

### Conclusion: not proven in our code

**Proven:** the read loop's own work did not get slower and cannot account for a 300 s deadline; the library's
buffer and window settings did not change.

**Not proven:** whether the Panorama sends the text more slowly (device side), or whether something between the
device and the reader does (negotiated cipher or MAC and its cost on the device, network path, the pod). The
JSch pipe feeding the reader was compared in source only, not measured. The unchanged HTTPS times do not rule
out a slower CLI on the device. The date match is a correlation, not a cause.

No read behaviour was changed, and the backup is **not** claimed fixed.

### Counters added

A timed-out read now ends its reason text and the `[PAN] running-config read` log line with:
`bytes=<N>, first_byte_ms=<N>, echo=<true|false>, cipher=<name>, mac=<name>` (server to client; `implicit` for
AES-GCM; the `@openssh.com` suffix is left off). `bytes` counts everything received after the command was sent,
including the echo. Reading the next failed night:

- `bytes` close to the text size: the read is nearly fast enough; the rate is the question.
- `bytes` far below it: compare `bytes` / 300 s with the other Panorama and check `cipher` and `mac` on both.
- Large `first_byte_ms`: the device is slow to start answering.

The older `[SHELL] timed out raw:` log line (since 2026-11-07) already prints the character count, `echoSeen`,
`firstByteMs` and `idleMs`. If the logs of earlier failed nights are still kept, they answer part of this
without waiting; this lane did not read them.

The recurring-failure signature is built from the reason text, so the longer text will not match
`d8bcdbf1af5d` exactly and may open a second debt item for the same failure.
