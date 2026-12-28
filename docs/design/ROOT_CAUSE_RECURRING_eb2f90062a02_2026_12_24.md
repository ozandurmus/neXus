# Root Cause Analysis — Recurring Java heap exhaustion in the service (signature `eb2f90062a02`)

**Status:** `DRAFT — ROOT CAUSE ANALYSIS AND FIX OPTIONS FOR PO DECISION` (2026-12-24). Movement type: `ROOT_CAUSE`.
**Signature:** `log:apps/ui<N>-service|exception [Handler dispatch failed: java.lang.OutOfMemoryError: Java heap space`
**Occurrences:** 3 (service log lines, last 24 h), detected 2026-12-24 01:32.
**Debt item:** `tdb_recurring_eb2f90062a02`, **P1**, `technical_debt` / `java_debt`.
**No fix is implemented** (PO 2026-12-18). No code, manifest, command or gate row changed.

**Status note (2026-12-28), superseding the line above.** Done in code: callers that miss on the same device and version
now share one parse of a stored ASA, FortiGate or Palo Alto configuration (the single-flight part of option B);
`GET /api/v2/policy/devices` reads the local snapshots once instead of twice; and a request that ends with
`OutOfMemoryError` writes one `[HEAP]` WARNING line with the route template and the used and maximum heap (the code part
of option A), leaving the client answer and the existing error log as they were. Still open: the 60-second entry lifetime
and keeping metadata and rule counts without the full parsed policy (rest of option B), H2 (caches bounded by entry
count, not bytes), H3 (concurrent heavy policy requests), and attribution, which waits for the next `[HEAP]` line. The
root cause is still not proven and `tdb_recurring_eb2f90062a02` stays open.

## 1. Result

The root cause is **not proven**. An HTTP request handler of `ui2-service` hit `OutOfMemoryError` with a large
heap. Which request, and what filled the heap, is **UNKNOWN**: the signature is cut before any stack frame, and
this lane had no log or database access (no live evidence was read). Source reading gives one leading candidate.

## 2. What is established (source)

| Fact | Source |
|---|---|
| "Handler dispatch failed" is Spring's wrapper for an `Error` thrown while a request is handled. It is not a scheduled task or a worker job. | signature, Spring MVC |
| The service has one replica, an 8 GiB memory limit and `MaxRAMPercentage=75`, so about 6 GiB of heap. | `deploy/ui2/50-service-deployment.yaml`, `ui2/Containerfile` |
| No `ExitOnOutOfMemoryError`: the JVM keeps running after the error. Other threads may have failed too. | `ui2/Containerfile` |
| The thread that fails is not necessarily the one that holds the memory. | JVM behaviour |

The source search found no handling of this error in the general request path. The handlers that do catch
`OutOfMemoryError` (zone matrix run, sanitizer, packet analysis) turn it into a run state, so they are unlikely
origins of this log line.

## 3. Candidates (hypotheses, none proven)

**H1 (leading): unguarded policy catalog reads parse stored firewall configurations.**

- `PolicyQueryService.catalog()`, `catalogViews()`, `find()` and `exists()` (for ids not in the database) and
  `domainIndex()` (no stored rows) call `LocalFirewallPolicyService.snapshots()`.
- That builds every local snapshot (Palo Alto firewall without Panorama, Cisco ASA, FortiGate). On a cache miss it
  decrypts the whole artefact, reads it into memory and parses it.
- The cache entries live 60 seconds. There is no single flight, so concurrent requests after expiry each parse
  everything again.
- The catalog endpoints are treated as cheap metadata and bypass `PolicyBulkhead`.
  `GET /api/v2/policy/devices` (the policy screen's list) does this pass twice per request.
- Against H1: this code has not changed since 2026-12-09. It explains a new failure only if the data or the
  traffic grew. Number and size of those artefacts are UNKNOWN.

**H2: policy caches are bounded by entry count, not bytes.** `domainCache` (32), device-group reference cache
(400), source-named views (64), and several 4-entry analysis caches sit beside the weighted snapshot caches. Their
combined retained size is not measured.

**H3: concurrent heavy policy requests.** The bulkhead allows 4 at once and has no memory budget. Several
policy features shipped on 2026-12-23 (risky rules, action filter in the broad scope queue). A link between them
and this error is not shown.

Existing tests (`LocalFirewallPolicyCacheTest`, `VersionedWeightedCacheTest`, `PolicyBulkheadTest`) cover cache
validity and permits. None covers memory use or concurrent catalog misses.

## 4. UNKNOWN, and how to resolve it

UNKNOWN: the failing request, the allocating code, whether the 3 lines are one incident or three, whether
retries succeeded, whether the pod stayed healthy.

One read of the service log on HOST-A answers the first two. It prints class and line names only. It should run
soon, because a redeploy discards the old pod's log:

```
kubectl -n ui2 logs deploy/ui2-service --since=48h \
  | grep -A80 'OutOfMemoryError' \
  | grep -oE 'at com\.securityexpert[A-Za-z0-9_.$]+\([A-Za-z0-9]+\.java:[0-9]+\)' \
  | sort | uniq -c | sort -rn | head -30
```

## 5. Fix options (effort is rough)

| Option | What | Effort | Note |
|---|---|---|---|
| A. Attribute first | Run the read above. If frames are missing, log the route template and heap figures on this error (no values). | read: minutes; code: ~0.5 day | Recommended first step. |
| B. Cheap catalog | Single flight for local parsing, keep metadata and rule counts without the full parsed policy, key on artefact version instead of 60 s. | 1 to 2 days | Fixes H1. Worth doing even if H1 is not the trigger. |
| C. Byte-aware bounds | Weigh the remaining policy caches and size the bulkhead by memory. | 2 to 4 days | Only if A points to H2 or H3. |
| D. Restart on OOM | `-XX:+ExitOnOutOfMemoryError` in the image. | ~1 hour | Containment, not a fix: a restart interrupts all users but leaves no half-working process. |
| E. More memory | Raise the pod limit. | minutes | Not recommended: the heap is already about 6 GiB. |

A heap dump on error is not proposed: it would write raw configuration and identity data to disk.

## 6. Priority

**P1.** One replica serves the whole console and the JVM continues after the error, so modules can be affected
beyond the failed request. That impact has not been observed here. If the log read shows one isolated request
with successful retries, P2 is the honest level.

## 7. Question for the PO

Should this interrupt current work? Recommended: approve option A now (a read only), then decide B, C or D on
its result.
