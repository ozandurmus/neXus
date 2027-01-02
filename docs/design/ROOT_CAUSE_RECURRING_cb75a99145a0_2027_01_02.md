# Root cause: recurring failure cb75a99145a0 (Palo Alto log collection, login refused at key request)

**Status:** `DRAFT`: finding and fix options for the PO; no fix implemented (PO 2026-12-18). Movement type: `ROOT_CAUSE`.
**Signature:** `job:pan_system_log_collect|KEYGEN_LOGIN_REFUSED`, 4 occurrences (jobs, last 7 days), detected
2027-01-02 12:40.
**Debt item:** `tdb_recurring_cb75a99145a0`, **TDB-P1**, `technical_debt` / `java_debt`.

## 1. Cause

The worker asks the firewall for an API key (`type=keygen`, account and password of the device's credential
reference) before any log read. The firewall answered, and the answer was classified as a refused login. The job
reads nothing, records both sources (`pan_system`, `pan_config`) as `UNKNOWN` and ends `FAILED`.

This is not the connect timeout of `tdb_recurring_65e8bf1f0b8c`: an HTTPS answer arrived.

**Why the firewall refused is `UNKNOWN`** (wrong or changed password, account missing, locked or expired on that
firewall, wrong credential reference on the device record, or a refused request that is not about the account, see
section 2).

The product part, proven from source, is that nothing reacts to the refusal: the next scheduled slot (00/06/12/18)
sends the same account and password again. The credential failure alert is fed by backup and credential canary jobs
only, not by log collection.

## 2. Code path and evidence

| Fact | Source |
|---|---|
| One key request per job, both sources share its result; the job's reason is the key failure code | `PanSystemLogCollectJobExecutor.apiKey`, `execute` |
| `KEYGEN_LOGIN_REFUSED` means HTTP 401 or 403, or HTTP 200 with PAN error code 403, or HTTP 200 with `status="error"` and **no** code | `PanKeygenRetry.failureCode` |
| A refusal is not retried inside the job (1 request, not 3) | `PanKeygenRetry.classify` |
| The scheduler admits every enrolled Palo Alto firewall each slot; no hold after a refused login | `SystemLogCollectionService.admitDue`, `targets` |
| Only `BackupJobExecutor` and `CredentialCanaryJobExecutor` call `CredentialFailureReporter` | source search |
| Holding an account or unit after a refused login already exists for F5 and Cisco routers | `GenericDeviceReadController` |
| The code text exists since 2026-12-27 (`a533ab3fd`); before that these failures were stored as `AUTH_UNAVAILABLE` | commit history, analysis of 65e8bf1f0b8c |

The third form of the classification (error answer without a code) is broad: any such answer is shown to the operator
as "the firewall did not accept the account". Which of the forms occurred is not stored.

Tests: `PanSystemLogCollectJobExecutorTest.withoutAnApiKeyNothingIsReadAndBothSourcesAreUnknown` and
`theStoredReasonSaysWhetherTheFirewallWasUnreachableRefusedTheLoginOrAnsweredUnreadably`, `PanKeygenRetryTest`.
Migrations and gate rows: `keygen` has no gate row and the log collection gate rows are not reached.

**Inference, not proof:** one firewall refusing in every slot would reach the threshold of 3 within about 18 hours.
Detection came on 2027-01-02, days after the code text appeared, so the refusals are probably recent (for example one
firewall in four slots, or a few firewalls in one or two). This assumes the watcher ran without a break.

### UNKNOWN

No HOST-A database or log was read and no device was contacted: a lane's only HOST-A access is the test tool. The
number of firewalls, their opaque ids, the times, whether the same firewalls or the same credential succeed elsewhere,
and whether any account lockout is in effect are all unknown.

Read-only query that closes most of this (opaque ids, codes, counts and times only):

```sql
select target_device_id, job_type,
       count(*) filter (where terminal_reason like '%LOGIN_REFUSED%') as refused,
       count(*) filter (where state = 'COMPLETED') as completed,
       max(finished_at) filter (where state = 'COMPLETED') as last_completed,
       min(finished_at) filter (where terminal_reason like '%LOGIN_REFUSED%') as first_refused
from jobs
where finished_at >= now() - interval '7 days'
  and target_device_id in (select target_device_id from jobs
                           where job_type = 'pan_system_log_collect' and terminal_reason = 'KEYGEN_LOGIN_REFUSED'
                             and finished_at >= now() - interval '7 days')
group by target_device_id, job_type
order by target_device_id, job_type;
```

| Result | Reading |
|---|---|
| Same firewall refused in every job type | account or credential on that firewall |
| Same firewall completes other key-using jobs in the same period | not a plain wrong password; check the classification (option C) |
| Many firewalls at the same time | the shared account or credential (changed password, directory problem): act quickly |

## 3. Impact

- An affected firewall gets no new system or configuration log lines.
- Each scheduled slot is one more failed login (4 a day per firewall from this job type, other job types add theirs).
  Whether that locks the account depends on the firewall and directory settings (`UNKNOWN`). A lockout of a shared
  account would reach other firewalls.

## 4. Fix options

| # | Option | Effort | Effect and limit |
|---|---|---|---|
| A (first) | Run the query, then correct the account, password or credential reference for the named firewalls | Operations only, no code | Fixes the cause when it is the account. Does not stop a repeat |
| B | After a refused login, hold the **scheduled** log collection of that firewall until one read with the account succeeds; feed the existing credential failure alert. Manual start stays allowed (warn, not refuse) | One lane, about half a day; PO approval (changes scheduled frequency) | Stops repeated failed logins. Data stays missing until A. The hold must be per firewall, because a success elsewhere closes the per-credential alert |
| C | Give the error-without-code answer its own code and keep the HTTP status and numeric PAN code in the run detail | Very small, under an hour of code; add to B | Makes the next case readable; no device text stored |
| D | Leave as is | None | Stays blind for those firewalls and keeps sending the login |

Recommendation: **A now, then B with C**.

## 5. Priority

**P1:** log collection is blind for an affected firewall and a refused login does not recover by itself. If the query
shows that the same firewalls succeed in later slots, it drops to P2.

## 6. PO question

Should the orchestrator interrupt current work now to run the read-only query in section 2 and have the named
account or credential corrected (recommended, because of the lockout risk), or does this wait in the queue? And do you
approve option B (hold the scheduled read after a refused login) for a later lane?
