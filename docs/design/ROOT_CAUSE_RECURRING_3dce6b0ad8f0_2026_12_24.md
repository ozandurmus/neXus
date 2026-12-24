# Root Cause Analysis — Recurring IP search SQL failure (signature `3dce6b0ad8f0`)

**Status:** `DRAFT — ROOT CAUSE ANALYSIS AND FIX OPTIONS FOR PO DECISION` (2026-12-24). Movement type: `ROOT_CAUSE`.
**Signature:** `log:apps/ui<N>-service|exception [Request processing failed: org.jooq.exception.DataAccessException: SQL [with contexts as (`
**Occurrences:** 17 (service log lines, last 24 h), detected 2026-12-24 10:33.
**Debt item:** `tdb_recurring_3dce6b0ad8f0`, **P1**, `technical_debt` / `java_debt`.
**No fix is implemented** (PO 2026-12-18). No code, migration, command or gate row changed.

## 1. Result

The failing statement is the IP address search (`GET /api/v2/search` with an IP or prefix term;
`IpInventorySearch`, routes and interfaces). The leading cause is a **reproduced defect**: `search_inet`
(`V127__global_ip_search.sql`) is declared `PARALLEL SAFE` but has a plpgsql `EXCEPTION` block. That block starts a
subtransaction, which PostgreSQL 16 refuses while a parallel plan is running:
`cannot start subtransactions during a parallel operation`.

That this is the error behind the 17 log lines is **not confirmed**: the signature is cut before the database
message and this lane had no log access. Section 3 gives the one read that confirms it.

## 2. Evidence

| Fact | Source |
|---|---|
| `with contexts as (` is used only by `IpInventorySearch` (`LATEST`, shared by `ROUTES` and `INTERFACES`). | source search |
| The only caller is `GlobalSearchService.search` when the term parses as an IP or CIDR. | source |
| `search_inet`: `PARALLEL SAFE` with `EXCEPTION WHEN invalid_text_representation`. | `V127` |
| Database is PostgreSQL 16. | `deploy/ui2/40-database-statefulset.yaml` |
| The existing test uses temporary tables, which PostgreSQL never scans in parallel, so it cannot see this. | `GlobalIpSearchTest` |

Temporary probe on the HOST-A test namespace (`postgres:16`, synthetic data, not kept on the branch):

| Probe | Outcome |
|---|---|
| `ROUTES`, 20,000 rows, parallel costs set to zero | fails with that exact message |
| same, `search_inet` altered to `PARALLEL UNSAFE` | succeeds |
| `search_policy_address` (calls `search_inet`), parallel plan forced | fails with that exact message |
| `INTERFACES`, 20,000 rows, parallel costs zero | the message did **not** appear (statement result not captured) |
| `ROUTES` and `INTERFACES`, 300,000 rows, default parallel settings | the message did not appear; host-term searches and the wide routes search succeeded |

So the mechanism is proven for the routes query. Whether the live data volume and statistics make the planner choose
a parallel plan is **not** proven here: the synthetic volume did not trigger it with default settings. The policy
address search passes its objects as a parameter, so it is not expected to run in parallel today (latent).

## 3. UNKNOWN, and how to confirm

UNKNOWN: the database message of the 17 live lines, which search terms or users caused them, whether routes or
interfaces fails, and whether any retry succeeded.

One read on HOST-A (prints a count only):

```
kubectl -n ui2 logs deploy/ui2-service --since=48h \
  | grep -c 'cannot start subtransactions during a parallel operation'
```

A count of zero means this cause is wrong; then list the `ERROR: ...` message classes of the same exception.
Other causes not excluded until then: a statement cancel or timeout, or a resource error (temporary space, memory).

## 4. Fix options (effort is rough)

| Option | What | Effort | Note |
|---|---|---|---|
| A. No exception block | New migration: `CREATE OR REPLACE FUNCTION search_inet` using `pg_input_is_valid(value, 'inet')` (PostgreSQL 16) instead of `EXCEPTION`; stays plpgsql and `PARALLEL SAFE`. | 2 to 3 hours with test | **Recommended.** Keeps parallelism and the indexes; fixes both callers. Not tested yet. |
| B. Mark unsafe | New migration: `ALTER FUNCTION search_inet(text) PARALLEL UNSAFE` (and the same for `search_policy_address`). | 1 to 2 hours with test | Tested above for routes. Those searches lose parallel plans. `PARALLEL RESTRICTED` is not enough. |
| C. Disable per query | `set local max_parallel_workers_per_gather = 0` in the two search transactions. | ~1 hour | No migration, but leaves the defect in the database function. |

Any fix needs a test on ordinary (not temporary) tables with parallel costs set to zero. The migration number comes
from `reserve-migration.sh`.

## 5. Priority

**P1.** For an affected term the whole IP search request fails, including its device and policy groups, and a repeat
of the same search over the same data is not expected to succeed.

## 6. Question for the PO

Should this interrupt current work? Recommended: run the confirming read, and if it matches, start a short lane for
option A now.
