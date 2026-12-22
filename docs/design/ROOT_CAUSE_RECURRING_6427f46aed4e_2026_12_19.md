# Root Cause — Recurring `pan_device_state_backup` keygen `TRANSPORT_ERROR [CONNECT_REFUSED]` (`6427f46aed4e`)

**Status:** `DRAFT — ROOT CAUSE ANALYSIS AND FIX OPTIONS FOR PO DECISION`. Movement type: `ROOT_CAUSE`. No fix implemented (PO 2026-12-18).
**Signature:** `job:pan_device_state_backup|connect_failed: palo alto key generation failed: pan keygen TRANSPORT_ERROR [CONNECT_REFUSED]: no usable key after <N> attempt(s)`
**Occurrences:** 4 (7 days), detected 2026-12-19 03:04, one hour after the 02:00 backup slot.
**Debt item:** `tdb_recurring_6427f46aed4e`, **P1**.

## 1. Finding

The backup path is the only PAN XML API caller that discards the configured endpoint port.

- `WorkerClaimLoop` (backup branch) builds `ConnectionTarget(host, port)` from `address_ref`.
- `BackupJobExecutor.java:368` then builds `ApiTarget(targetDeviceId, request.connectionTarget().host())`: host only. The port is lost.
- `PanXmlApiTransport.resolveUri` prefixes `https://`, so backup always connects to **443**.
- Inventory, configuration, confirm, system log, support bundle, failover, config sync, static route preview and path validation build `ApiTarget(..., endpoint.addressRef())` with the full address, port included.
- The same stripping breaks a bracketed IPv6 address (`EndpointAddress.host` removes the brackets). That would give a different error text, so it is not this signature.
- The line dates from the introduction of PAN backup (commit `0b15a941f9`, 2026-09-20) or later edits of it.

**What this proves:** for any device whose `address_ref` names a port other than 443, backup connects to the wrong port.
**What it does not prove:** that the devices behind these 4 failures have such a port. That is `UNKNOWN` (section 3).

## 2. Evidence

| Evidence | Source | Reading |
| --- | --- | --- |
| Port is dropped only on the backup path | source, all `new ApiTarget(` call sites | PROVEN |
| `CONNECT_REFUSED` = `java.net.ConnectException` in the cause chain, 3 attempts | `PanKeygenRetry.ioCauseTokenOf`, `run` | PROVEN |
| Not TLS, not a credential rejection, not a slow keygen | a rejection returns on attempt 1 with its code; TLS and timeouts have their own tokens | PROVEN |
| No `pan_inventory_collect` or `pan_configuration_collect` `CONNECT_REFUSED` signature has been raised; both raised `TIMEOUT [CONNECT_TIMEOUT]` | the detector's local state file (signatures and counts only) | OBSERVED; means those paths had fewer than 3 such failures per 7 days at each detector run |
| Before cause tokens shipped, backup showed 14 `TRANSPORT_ERROR` per 7 days, configuration 14 and inventory 56 keygen failures | same state file, seeded 2026-12-16 | consistent with about 2 firewalls failing every scheduled run (2 x 7, 2 x 7, 2 x 28); an inference from counts, not from ids |

**Leading hypothesis (not proven):** about 2 firewalls have an explicit non-443 port in `address_ref`. Backup tries 443 and is refused; the other paths try the configured port and time out (`d55ac86ead71`, `383d47de39bb`). If so, two faults overlap: the port drop here, and unreachability of the configured port there. Fixing the port alone would turn this signature into `CONNECT_TIMEOUT`.

**Alternative:** `address_ref` has no explicit port and 443 really refuses at 02:00 (management service restart or a permit rule that rejects). Then the port drop is a latent defect and not this cause.

**Secondary observation (from JDK behaviour, not verified in this lane):** the JDK HTTP client can report an unresolved host name as `ConnectException`, which the classifier labels `CONNECT_REFUSED` (it tests `ConnectException` before `UnknownHostException` and does not test `UnresolvedAddressException`). The token is therefore not proof of a TCP reset.

## 3. UNKNOWN

This lane may not ssh or read the live database; the only HOST-A access is the test runner. Not evaluated:
the failing device ids and their count; whether they are the same devices as `d55ac86ead71`; whether `address_ref` has an explicit non-443 port; whether backup ever succeeded for them.

One read settles the cause (opaque ids and booleans only):

```sql
SELECT j.target_device_id AS device_uuid,
       (e.address_ref ~ ':[0-9]+/?$' AND e.address_ref !~ ':443/?$') AS has_non_443_port,
       count(*) FILTER (WHERE j.job_type = 'pan_device_state_backup' AND j.terminal_reason LIKE '%[CONNECT_REFUSED]%') AS backup_refused_7d,
       count(*) FILTER (WHERE j.job_type = 'pan_device_state_backup' AND j.state = 'COMPLETED') AS backup_ok_7d,
       count(*) FILTER (WHERE j.job_type <> 'pan_device_state_backup' AND j.terminal_reason LIKE '%[CONNECT_TIMEOUT]%') AS other_timeout_7d,
       count(*) FILTER (WHERE j.job_type <> 'pan_device_state_backup' AND j.state = 'COMPLETED') AS other_ok_7d
FROM jobs j JOIN management_endpoints e ON e.device_id = j.target_device_id
WHERE j.job_type IN ('pan_device_state_backup', 'pan_inventory_collect', 'pan_configuration_collect')
  AND j.finished_at >= now() - interval '7 days'
  AND j.target_device_id IN (SELECT target_device_id FROM jobs
      WHERE job_type = 'pan_device_state_backup' AND terminal_reason LIKE '%[CONNECT_REFUSED]%'
        AND finished_at >= now() - interval '7 days')
GROUP BY 1, 2;
```

## 4. Code and test map

- `ui2/app/.../worker/confirm/WorkerClaimLoop.java` (backup branch, `hostOf`/`portOf`)
- `ui2/worker-backup/.../BackupJobExecutor.java:364-378`
- `ui2/worker-backup/.../backup/pan/PaloAltoBackupExecutor.java:110-129` (keygen, message prefix)
- `ui2/worker/.../transport/xmlapi/PanXmlApiTransport.java` (`resolveUri`, `buildClient`)
- `ui2/worker-core/.../transport/xmlapi/PanKeygenRetry.java`
- Tests: `PaloAltoBackupExecutorTest` passes its own `ApiTarget`; `PanKeygenRetryTest` covers the token. **No test asserts the target that `BackupJobExecutor` builds**, so the port drop is uncovered.
- Migrations and gate rows: `type=keygen` has no gate row; the backup read gates (`V40`) are never reached when keygen fails. No migration is involved.

## 5. Fix options

| Option | Effort | What | Impact |
| --- | --- | --- | --- |
| A (recommended) | S, one lane | Pass the configured port to `ApiTarget` in the PAN backup branch (host plus explicit port, IPv6 bracketed), with a reproducing test on the built target | No command, gate, retry or frequency change. Closes the refusal if the hypothesis holds; correct in any case |
| B | S | Classify `UnresolvedAddressException` as `DNS_UNRESOLVED`, checked before `ConnectException` | Diagnostic text only; can ride with A |
| C | ops only | Fix reachability or `address_ref` of the affected firewalls, or disable retired ones | No code. Also needed for `d55ac86ead71` and `383d47de39bb` if the configured port times out |
| D | none | Read section 3 first, then choose | One masked read by an authorized seat |

## 6. Debt record and PO question

`tdb_recurring_6427f46aed4e`, **P1**: the backup module has no new backup for the affected firewalls and retries do not succeed.

**PO question:** run the section 3 read and open the Option A (plus B) lane now, or leave it queued as P1 debt? Recommendation: run the read, then do A with B; it is small and fixes a real defect either way.
