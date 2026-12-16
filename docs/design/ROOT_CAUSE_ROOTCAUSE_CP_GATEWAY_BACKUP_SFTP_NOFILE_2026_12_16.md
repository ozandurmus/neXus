# Root cause: Check Point gateway backup -- SFTP fetch "No such file" (2026-12-16)

Status: DRAFT (analysis; no implementation authority). Movement type: ROOT_CAUSE.

## Symptom

8 `cp_gateway_backup` jobs in 7 days ended `artefact_store_failed: sftp fetch failed: SftpException ... No such file
(remote stat failed)`; 2 in the last 2 days. The trailing "remote stat failed" is the transport's own post-failure probe
(`SshExecTransport.describeRemote`, lstat on a fresh SFTP channel): the path the product asked for does not exist on the
device when the fetch is attempted. The device did not refuse access; the product named a path that is not there.

## Code path

- `ui2/worker-backup/.../BackupCapabilityExecutor.runAgainstSession`: submit (`add backup local`), poll
  (`show backup status`), take the archive name, `transport.fetchStreaming(new FetchSpec(name, ...))`.
- Name source, in order: (1) the first `*.tgz` token of the submit output (`parseArchiveName`, may be a bare name),
  (2) `Backup file location: <path>` from the status output (`parseBackupLocation`, full path).
- `SshExecTransport.fetchStreamingRaw` passes `spec.remotePath()` verbatim to `ChannelSftp.get`; failure text is built there.
- Tests: `BackupJobExecutorEndToEndTest` (status-path case, happy path), `BackupEmptyStatusTest`.

## Candidate causes found in source (none is excluded by a test today)

1. **Stale status (most likely, time/name mismatch).** `classifyStatus` accepts the first output containing
   "succeed/success/completed/done" as terminal, and the location is read from that same output. There is no baseline:
   nothing proves the status text belongs to the backup this run just submitted. `show backup status` reports the *last*
   backup; if a poll runs before the device has replaced it, the previous run's "succeeded" and its archive path are
   taken. That previous archive was deleted by the product after its own verified fetch (or by the stale-archive cleanup),
   so the fetch hits a missing file. Fits the pattern: intermittent, only on devices with an earlier successful run,
   "No such file" rather than a permission or size error.
2. **Bare name resolved against the SFTP home directory.** When the submit output names a `*.tgz` (path stripped by the
   regex), the fetch uses the bare name; SFTP resolves it against the login home, not `/var/log/CPbackup/backups`.
   The happy-path test uses exactly this shape and passes only because the fake transport ignores directories.
   Measured behaviour (2026-09-22) is that a real submit only says "Creating backup package", so this is secondary.
3. **Archive removed between status and fetch** (administrator or another backup client). Not provable from source.
4. VSX context and per-version directory: no code path selects a directory by version or VSID; the path comes from the
   device's own status text. No evidence for these.

## Evidence limits

This lane has no HOST-A database/log access (its only HOST-A path is the test tool). The 8 failed jobs' status
transcripts (poll count at SUCCEEDED, "Backup Date" vs submit time, whether the named archive's name matches the
previous successful run for that device) were NOT read. Cause 1 is therefore a source-derived hypothesis, not a measured
fact.

## Options (no code changed in this lane)

A. **Prove first (no code, no device command):** per failed job read, as booleans/counts only: poll iteration at which
   SUCCEEDED was seen (iteration 1 = stale-status signature), and whether the fetched basename equals the basename the
   same device's previous completed job fetched (ledger/manifest). If both hold for most of the 8, cause 1 is confirmed.
B. **Reject a first-poll SUCCEEDED whose basename equals the device's last deleted ledger entry** and keep polling.
   Uses only commands already issued, same frequency; changes classification logic only. Needs a ledger read
   (`markDeleted` history) and a reproducing test (stale status naming a deleted archive).
C. **Baseline status before submit** (read `show backup status` once before `add backup local`, require a changed
   location/date). One extra execution of an already-gated command: a frequency change, needs a gate-row note.
D. **On FILE_MISSING after SUCCEEDED, re-poll/re-read the status once** before failing. Adds one retry: a retry change,
   needs PO approval.
E. For cause 2: make the fetch path absolute (join the known backups directory when the name has no `/`). No device
   command change; only if A shows bare names reach the fetch.

Recommendation: A, then B (+E if bare names are seen). C/D only if B proves insufficient.

## PO question

Approve A (read-only evidence pass by a lane with HOST-A DB access) and, if it confirms stale status, B as an in-contract fix?
