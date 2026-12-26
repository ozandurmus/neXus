# Root cause: recurring failure 6eae5236ed6e (F5 BIG-IP enrolment confirm, `AUTH_FAILED`)

Status: finding, no fix implemented (PO 2026-12-18: recurring failures become technical debt; the PO decides
whether they interrupt current work). Technical debt item: `tdb_recurring_6eae5236ed6e`, **TDB-P2**.

Signature: `job:device_confirm_f<N>_bigip|AUTH_FAILED`, 7 occurrences (jobs of the last 7 days), detected
2026-12-26 02:41.

## Cause

The F5 units concerned end the SSH login of the confirm job without a session. The job records this as
`AUTH_FAILED`, stays failed, and the unit stays `DRAFT`: no confirm, so no regular read and no data for it.

Why the device ends the login is **UNKNOWN**. The deployed code cannot tell these two cases apart:

1. the password was sent (as the answer to the `keyboard-interactive` question) and the unit refused it;
2. the unit asked something the login does not answer, and the password was never sent.

## Code path

- `F5SourceJobExecutor.confirm` -> `readVersion` -> `login` (`ui2/worker-operations/.../worker/diagnostic/`):
  one ledgered login as step 0, no retry; `terminalReason` turns any refusal detail starting with `AUTH_FAILED`
  into the job reason `AUTH_FAILED` and opens the credential failure alert of the shared reference.
- `SshExecTransport.connectRaw` (`ui2/worker-core/.../transport/ssh/`): with the password question answer on, a
  `PasswordQuestionLogin.Refused` (two or more prompts, echo on, password change wording, a second question) and a
  library `Auth fail` / `Auth cancel` after a trusted host key both return `PasswordQuestionLogin.refusalClass()`,
  which is `AUTH_FAILED` plus the offered method names.
- Tests: `F5SourceJobExecutorTest`, `PasswordQuestionLoginTest`, `SshPasswordQuestionAnswerTest`.
- Migrations: V453 (confirm job, ten gate rows), V455 (regular read, alert vendor check). Nothing in either
  explains the refusal.

## Evidence

| Claim | Basis |
|---|---|
| A login refusal, not a network, host key, algorithm or command failure | Source: only a refused login gives `AUTH_FAILED` here (`TCP_CONNECT_FAILED`, `HOST_KEY_MISMATCH`, `SSH_NEGOTIATION_FAILED`, `TMSH_NOT_AVAILABLE` are separate codes) |
| Seven F5 units (DNS role) end this way, offering `publickey, keyboard-interactive, hostbased`; 143 other F5 units accept the same account over the same transport | Live measurement of 2026-12-26 as written in the brief of lane `G2869-D144` (orchestrator). **Not re-measured by this lane** |
| The plain `password` method is not offered by these units | Same offered list; the password can only travel as a `keyboard-interactive` answer |
| Deployed code cannot say whether the password was sent | Source on `origin/main` (26c905b07): no such distinction exists |

Inference, not proof: the 7 occurrences of the signature are the 7 units of that measurement. The counts match.

UNKNOWN: the job rows and step ledger were not read (a lane's only HOST-A access is the test tool), so the
opaque job and device ids behind the 7 occurrences, their spread over units, and the role of those units are not
verified here. Also UNKNOWN: how those units authenticate the account (local or remote server), and the account's
role, partition and terminal access on them.

To close the inference, read only: for `job_type = device_confirm_f5_bigip` with terminal reason `AUTH_FAILED` in
the last 7 days, the count of jobs, the count of distinct target device ids, and the step 0 result word per job.

## Related state

- `G2869-D144` (commit `e8acba019`) adds the missing distinction: `LOGIN_QUESTION_NOT_ANSWERED_<why>` with no
  credential alert, against `AUTH_FAILED` when the password was sent. It is **not on `origin/main`**: it
  conflicted with main at ship time and the port lane `G2793-D03` was queued at 03:29 on 2026-12-26. It changes
  `SshExecTransport.java`, a guarded path, so it can be expected to wait for a PO release, as `G2874-D149` does.
- Each `AUTH_FAILED` opens the credential failure alert of the account all F5 units share. While it is open, draft
  confirms run one at a time, the masked persona starts no read of an enrolled unit, and a person starts one at a
  time. A successful login closes it. Repeating the confirm on these seven also adds failed logins to the shared
  account on the devices; whether their account policy locks it is UNKNOWN.

## Fix options

| # | Option | Effort | Effect |
|---|---|---|---|
| A | Release and deploy the D144 port, then the PO retries the confirm on **one** of the units | Built; one port lane plus one guarded-path release. No new command | Says which of the two cases it is. Does not by itself enrol the unit |
| B | If the retry says `AUTH_FAILED` (password sent): the network team checks on that unit how the account authenticates, its role, partition access and terminal access, against one of the 143 that work | No code; device-side work | Fixes the cause on the device side |
| C | If the retry says `LOGIN_QUESTION_NOT_ANSWERED_<why>`: password change wording -> renew or unexpire the account on the unit (no code); several prompts or visible answer -> a new PO decision on what may be answered, then a small lane in `PasswordQuestionLogin` | None, or a small lane plus a decision | Fixes the cause |
| D | Leave the seven units unconfirmed | None | They stay `DRAFT`, shown as not confirmed; do not retry them |

Recommendation: A, then B or C by what it shows.

## Priority

**P2.** 143 of the 150 measured units work and the other seven are shown as failed, not as healthy, so no data is
wrong. A retry does not succeed, so for those seven units the module is blind: if the PO needs their data now,
raise to P1.

## PO question

Should the D144 port be released and deployed, with one confirm retry on one of the seven units afterwards
(option A), or should these units stay unconfirmed for now (option D)?
