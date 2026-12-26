# Root Cause Analysis — Router command trial ends `AUTH_FAILED` without a refused login (signature `20aba4cb9a2d`)

**Status:** `DRAFT — ROOT CAUSE ANALYSIS AND FIX OPTIONS FOR PO DECISION` (2026-12-26). Movement type: `ROOT_CAUSE`.
**Signature:** `job:router_command_trial|AUTH_FAILED`
**Occurrences:** 3 (jobs, last 7 days), detected 2026-12-26 15:48.
**Debt item:** `tdb_recurring_20aba4cb9a2d`, **P1**, `technical_debt` / `java_debt`.
**No fix is implemented by this lane** (PO 2026-12-18). A fix lane (G2889 / D164) was already open when this
signature was detected; see section 5.

## 1. Result

`AUTH_FAILED` is a wrong label here. On one IOS XR router the connection ends before the login is made, so no
password is refused. Two steps produce this:

1. The SSH transport opens a TCP socket only to test the port, closes it, and lets the SSH library open a second
   connection at once. This router closes a connection that comes directly after another one, before its banner.
2. The transport's catch block has no class for "the other side closed the connection". Everything it does not
   recognise becomes `AUTH_FAILED` (`SshExecTransport.java`, the last `return` of the `JSchException` branch).

The job then stores `AUTH_FAILED`, and admission treats it as a refused login: only a `security_admin` can start the
next trial of that router kind (`RouterTrialService.submit`). The hold covers every router of the kind, not only the
affected one.

## 2. Code path

| Step | Source |
|---|---|
| Port test socket, then a second connection by the library | `SshExecTransport.connect` (main) |
| Unrecognised failure becomes `AUTH_FAILED` | `SshExecTransport.connect`, `JSchException` branch |
| `AuthenticationFailed` becomes the job's terminal reason | `RouterCommandTrialJobExecutor.login`; `NexusCommandMeasurementJobExecutor.connectReason` |
| Hold after `AUTH_FAILED` | `RouterTrialService.submit`, `RouterTrialJobs.newestReason` |
| Transport wiring: single credential submission, changed host key refused, password question answered | `Ui2WorkerMain` (router trial executor) |

Tests on main (`RouterCommandTrialJobExecutorTest`) assert `AUTH_FAILED` for a scripted `AuthenticationFailed`
result. They do not drive the real transport against a server that closes the connection, so none could catch this.

## 3. Evidence

**This lane read no database or log.** Its only HOST-A access is the test tool. The live measurements below are the
orchestrator's, taken 2026-12-26 14:58-15:10 and written into the D164 lane brief. They were not repeated here.

| Measured (D164 brief) | What it shows |
|---|---|
| Trials at 03:30 and 14:58 ended `AUTH_FAILED` | two of the three occurrences |
| Worker log: TCP pre-connect succeeded in 2 ms, failure after 46 ms (`JSchException`) | the session ended at once |
| No host key stored for the router, although first contact records it before the password | the login never reached the key exchange, so no password left |
| Banner read without login: alone 224 ms; directly after an open and close, closed after 38 ms; alone again 274 ms | the router rejects back-to-back connections |
| Two other IOS XR routers answered in all three cases | specific to this router's behaviour |

**Proven from source:** a connection closed before the banner yields `AUTH_FAILED` on a `derivedOnly` transport.

### Contradiction report

`PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md` section 4 and the D149 brief attribute the first failure
(ended after 0.08 s, nothing sent) to the `keyboard-interactive` password question. The later measurement shows the
connection closing before the login, and the 14:58 trial failed again after the password-question login had shipped
(on main since 11:44). That explanation is therefore at least incomplete. The PO's approval of the login
method is not affected. Whether this router asks a `keyboard-interactive` question at all is UNKNOWN.

## 4. UNKNOWN

- The time, target and cause of the third occurrence. The brief names two; the detector counted three at 15:48.
- The step ledger texts of the three jobs.
- Whether the router's behaviour is a rate limit, a session limit or something else. No vendor document was consulted.
- Whether the trial succeeds once one connection is used. Only a real trial after the deploy shows it.
- Whether the F5 `AUTH_FAILED` signature `6eae5236ed6e` has the same cause. Not measured.

## 5. Fix options

| Option | Content | Effort | Notes |
|---|---|---|---|
| **A (recommended)** | Let lane D164 ship: one TCP connection per login; new classes `CONNECTION_CLOSED_BEFORE_LOGIN` / `_BEFORE_PASSWORD`; no hold or alert for them; screen words; local-server tests | Already written (commits `e3a6aeff2`, `25e931846`); **held for a PO session** since 15:52 | Not reviewed or tested by this lane |
| B | Only relabel the failure | Small | The router stays unreadable |
| C | Wait between the port test and the login | Small | Timing guess; the needed gap is not measured |

**D164 is not live and will not ship by itself.** Its harness gate ended `HELD_FOR_PO` at 15:52: it changes guarded
paths, among them SSH and credential code that is never auto-released. A PO session has to review and release it.

**Left after A.** D164 ignores the new closed-connection reasons when it looks for the newest trial. It does not
rewrite jobs already stored as `AUTH_FAILED`. If the newest one is such a row, the hold stays until a
`security_admin` starts one trial (no code needed; that is the existing route).

## 6. Debt item and PO question

`tdb_recurring_20aba4cb9a2d`, **P1**: the router read is blind on the affected router, the stored reason is wrong,
and a retry over the same path is not expected to succeed. Close it when D164 is live and one hand-started trial on
that router ends without `AUTH_FAILED`.

**PO question:** Do you want D164, held for your session because it changes SSH login code, released now as the fix
(or left as debt), and after its deploy will you (or may a `security_admin` session) start one trial on the affected
router to lift the hold and confirm it?
