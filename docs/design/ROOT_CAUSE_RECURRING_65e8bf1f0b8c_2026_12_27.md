# Root cause: recurring failure 65e8bf1f0b8c (Palo Alto log collection, no API key, connect timeout)

**Status:** `DRAFT`: finding and fix options for the PO; no fix implemented (PO 2026-12-18). Movement type: `ROOT_CAUSE`.
**Signature:** `job:pan_system_log_collect|KEYGEN_TIMEOUT_CONNECT_TIMEOUT`, 4 occurrences (jobs, last 7 days), detected
2026-12-27 18:50.
**Debt item:** `tdb_recurring_65e8bf1f0b8c`, **TDB-P1**.

## 1. Cause

The worker asks the firewall for an API key (`type=keygen`) before any log read. All three attempts, 30 s each, ended
without a connected HTTPS exchange. The job therefore reads nothing and records both sources (`pan_system`,
`pan_config`) as `UNKNOWN`.

This is a reachability failure between the worker and the management address, not a login failure: there was no
connection to carry the password, and a refused login is stored as `KEYGEN_LOGIN_REFUSED`.

**Why the connection does not come up is `UNKNOWN`** (dropped TCP, offline or stale address, stalled name lookup or
stalled TLS/HTTP-2 setup).

**The failure is older than the signature.** Commit `a533ab3fd` (2026-12-27 07:41) replaced the single
`AUTH_UNAVAILABLE` / `partial:AUTH_UNAVAILABLE` text with `KEYGEN_<class>` codes. It changed no request, retry, timeout
or schedule. The same network cause is already recorded for configuration collection
(`tdb_recurring_d55ac86ead71`, P1) and was analysed for inventory
(`ROOT_CAUSE_RECURRING_383d47de39bb_2026_12_17.md`).

## 2. Code path

| Step | Source | Behaviour |
|---|---|---|
| Schedule | `SystemLogCollectionScheduler`, `SystemLogCollectionService.admitDue` | Each enrolled Palo Alto firewall at 00/06/12/18, staggered up to 40 min. No hold for a target that did not answer last time |
| Key | `PanSystemLogCollectJobExecutor.apiKey` | One `keygen` with a 30 s timeout |
| Retry | `PanKeygenRetry.run` | 3 attempts, 2 s and 4 s backoff, about 96 s per job |
| Connect | `PanXmlApiTransport.buildClient` | New client per attempt, no `connectTimeout`, JDK default HTTP version |
| Code | `PanKeygenRetry.ioCauseTokenOf`, `failureCode` | `HttpConnectTimeoutException` becomes `KEYGEN_TIMEOUT_CONNECT_TIMEOUT` |
| Job | `PanSystemLogCollectJobExecutor.execute` | `FAILED` with that code |

Tests: `PanSystemLogCollectJobExecutorTest.theStoredReasonSaysWhetherTheFirewallWasUnreachableRefusedTheLoginOrAnsweredUnreadably`,
`PanKeygenRetryTest`. Migrations and gate rows: `keygen` has no gate row; the `pan_syslog_collect_*` rows (V160) are not
reached. Nothing in them explains the failure.

## 3. Evidence

| Claim | Basis |
|---|---|
| No connected exchange within 30 s, three times | Source (code above). The JDK rule that raises `HttpConnectTimeoutException` is taken from the 2026-12-19 analysis, not re-checked here |
| Not a refused login, refused port, certificate or name-resolution error | Each has its own code in `PanKeygenRetry` |
| The code text is new as of 2026-12-27 | `git blame` / commit `a533ab3fd` |
| The same cause hits other Palo Alto job types | Signatures `d55ac86ead71`, `383d47de39bb` |

**Inference, not proof:** after that commit reached main, only the 12:00 and 18:00 scheduled slots fell before
detection, so 4 occurrences fits **2 firewalls x 2 slots**, which matches the "about 2 firewalls" estimate of
2026-12-16 and 2026-12-19. The deploy time on HOST-A was not checked, and manual starts would change the arithmetic.

**UNKNOWN:** the job count per target, the opaque job and device ids, whether these targets ever succeed, whether they
are the targets of the other signatures, the address shape, and where the connection stops. A lane's only HOST-A access
is the test tool, so no live row or log was read and nothing was probed.

Read-only check that closes this (opaque ids, counts and times only):

```sql
select target_device_id,
       count(*) filter (where terminal_reason = 'KEYGEN_TIMEOUT_CONNECT_TIMEOUT') as syslog_timeouts,
       count(*) filter (where state = 'COMPLETED') as ok,
       max(finished_at) filter (where state = 'COMPLETED') as last_ok
from jobs
where job_type in ('pan_system_log_collect', 'pan_inventory_collect', 'pan_configuration_collect', 'pan_device_state_backup')
  and finished_at >= now() - interval '7 days'
group by target_device_id
having count(*) filter (where terminal_reason like '%CONNECT_TIMEOUT%') > 0;
```

## 4. Fix options

| # | Option | Effort | Effect and limit |
|---|---|---|---|
| A | Restore reachability for the targets: permitted-IP list on the firewall, path ACL or route, stale address; or disable a retired unit | Ops only | Fixes the cause for all Palo Alto job types. Needs the check above first |
| B | 15 s `connectTimeout` in `PanXmlApiTransport`, no retry on `CONNECT_TIMEOUT` | One small lane; PO approval (retry and timeout); keep the `security/baseline.yaml` line pin | Cuts about 96 s per failing job to about 15 s. Does **not** make the data arrive, and loses the retry for a briefly busy unit |
| C | Show the target as unreachable and hold its scheduled reads after repeated timeouts | Design plus lane; PO decision | Stops the repeats; data still missing |
| D | Leave as is | None | Affected firewalls have no new system or configuration log lines; the job shows "Not reachable: the connection timed out" |

Recommendation: **A**, together with `tdb_recurring_d55ac86ead71`; take B only if unreachable targets have to stay
enrolled.

## 5. Priority

**P1:** for an affected firewall, log collection is blind and three attempts per job do not recover it. If the check
shows that the same targets succeed in other slots, it drops to P2.

## 6. PO question

Should this wait in the queue with `tdb_recurring_d55ac86ead71`, or interrupt current work now: first the read-only
check in section 3 and the reachability fix (A) for the firewalls it names?
