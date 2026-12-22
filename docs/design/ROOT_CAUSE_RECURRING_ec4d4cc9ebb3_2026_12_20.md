# Root Cause Analysis — Recurring Palo Alto firewall backup refused at the SSH sign-in (signature `ec4d4cc9ebb3`)

**Status:** `DRAFT — ROOT CAUSE ANALYSIS AND FIX OPTIONS FOR PO DECISION` (signature detected 2026-12-20). Movement type: `ROOT_CAUSE`.
**Signature:** `job:pan_device_state_backup|connect_failed: pan_set_config_unavailable: ssh connect: AuthenticationFailed`
**Occurrences:** 4 (jobs, last 7 days), detected 2026-12-20 03:06.
**Debt item:** `tdb_recurring_ec4d4cc9ebb3`, **P1**, `technical_debt` / `java_debt`.
**No fix is implemented** (PO 2026-12-18). No command, gate row or code changed.

## 1. Cause

What is established: on a Palo Alto **firewall**, the XML API part of the backup succeeds, the SSH
connection for the CLI running config then ends as `AuthenticationFailed`, and the executor discards
everything. No artefact is stored, although a valid device-state export is already in memory.

What is **not** established: why the SSH connection was refused. `AuthenticationFailed` is the transport's
catch-all and does not prove a wrong password, and the executor keeps only the class name, not the reason.

## 2. Evidence

| Fact | Source |
|---|---|
| This text is produced only for a firewall (`role` other than `management_server`). A Panorama would end `partial: stored without ...`. | `PaloAltoBackupExecutor.executeRecorded` (`!panorama` branch), `BackupJobExecutor` PAN branch |
| Before SSH is tried, `keygen` returned a key with the same credential reference and the device-state export returned a valid gzip archive. So the credential resolves and the XML API accepts it. | same method, steps 1 to 4 |
| The SSH step uses the API host, port 22, the same credential reference. | `PaloAltoBackupExecutor`, `PanSetConfigReader.read` |
| A host-key refusal would read `HostKeyRejected` and a network failure `TimedOut`, so the failure is neither of those as classified. | `SshExecTransport.connectRaw` |
| `AuthenticationFailed` also covers every other SSH library error that is not recognised as host key or network, for example a failed algorithm negotiation. With a recorded host key it can be `AUTH_FAILED` or `NOT_EVALUABLE`. | `SshExecTransport.connectRaw`, `discoveryFailure` |
| The reason string is dropped: only `connectResult.getClass().getSimpleName()` reaches the job. | `PanSetConfigReader.read` |
| The job result is built with the one-argument `ConnectFailed`, so `authentication()` is false and the credential-failure alert is not raised for this case. | `BackupJobExecutor` |
| The SSH transport's `UserInfo` does not implement `UIKeyboardInteractive`. | `SshExecTransport.silentUserInfo` |

Tests on the path: `PaloAltoBackupExecutorTest` covers the firewall fail-closed result (with a scripted
`AuthenticationFailed`). No test covers keeping the reason or keyboard-interactive sign-in.

### Candidate reasons (hypotheses, none proven)

1. The account is allowed on the XML API but not on the CLI/SSH (PAN-OS admin role), or the device uses a
   different sign-in policy for SSH (for example an external authentication profile).
2. The device offers only `keyboard-interactive`. As the library's published source behaves (not
   re-checked in this run), a `UserInfo` without `UIKeyboardInteractive` then cannot answer and ends in `Auth fail`.
3. SSH algorithm negotiation or another protocol error, mislabelled as authentication.

### UNKNOWN

No HOST-A database or log read was made: this lane may reach HOST-A only through the test tool.

- The SSH library message for the 4 jobs.
- How many distinct firewalls the 4 jobs cover, and whether any of them ever had a successful backup.
- The age of the newest stored backup for those firewalls.

Read-only checks that close these (counts and classes only):

- Job table: count of distinct target ids for this terminal reason; newest successful backup time per opaque id.
- Backup worker log or job transcript: the class of the `[SSH_CONNECT] FAILED` message (`Auth fail`,
  `Auth cancel`, `Algorithm negotiation fail`, other) and its elapsed milliseconds. Do not copy the line:
  it carries the address.

## 3. Fix options

| Option | What | Effort and impact |
|---|---|---|
| **A (recommended first)** | Carry a safe reason class (`AUTH_FAILED`, `NOT_EVALUABLE`, `NEGOTIATION`) into the job reason, and mark real authentication failures so the existing alert fires. | Small: reader, executor, job executor, tests. No new command. Does not restore backups; it makes the next run name the cause. |
| **B (recommended with A)** | A firewall keeps `device-state.tgz` when only the CLI read fails, and ends `partial: ...` as a Panorama does. | Small: executor branch, tests, amendment to `PAN_BACKUP_COMMAND_GATE_ENTRIES.md` (it says to store nothing). Restores the restorable part of the backup. Reverses a recorded "half a backup is not a backup" choice, so the PO decides. |
| C | Grant CLI/SSH access to the backup account on the affected firewalls. | No code. Operator work on the device; useful only if the check shows candidate 1. |
| D | Implement `UIKeyboardInteractive` in the SSH transport, answering only a single password prompt. | Small to medium, shared by every SSH vendor path, so a security review is needed. Only if candidate 2 is shown. Risk of extra failed attempts and account lockout. |

A retry is not recommended: it repeats a sign-in that fails for the same reason and can lock the account.

## 4. Priority

**P1.** The affected firewalls get no stored backup from this job at all, and no credential alert is raised.
Lower it to P2 only if the checks show that another recent backup exists for each of them.

## 5. PO question

1. Should a firewall backup keep `device-state.tgz` when the CLI read fails (option B)?
2. May option A be done now, so the next run names the cause before C or D is chosen?
3. Does this debt interrupt current work, or wait in the queue?
