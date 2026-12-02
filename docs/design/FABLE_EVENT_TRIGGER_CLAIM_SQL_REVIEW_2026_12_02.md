<!-- Fable consultation 2026-12-01T21:32:22Z, model claude-fable-5-1; unaltered output -->

**Review: event-trigger branch in the job claim statement (lanes G1457 → G1477 → G1529)**

Status: independent read-only review, 2026-12-02. Reviewed against the files on this checkout; no tests were executed here, so test outcomes below are read from the test sources, not from a run.

## Findings

**1. Ordinary jobs (trigger_window_exemption NULL): unchanged.**

- The new predicate is one extra leading `WHEN` in the existing `CASE` at `ui2/job-engine/src/main/java/com/securityexpert/nexus/ui2/jobs/lease/ClaimStatementText.java:46-53`. For a NULL column, `trigger_window_exemption IS NOT NULL` is `false`, never `NULL`, so evaluation falls through to the resume, backup, bypass and default branches exactly as before (`:54-63`). The branch body can also never yield `NULL`: both operands are a non-null boolean (`NOT (... AND ...)` over `clock_timestamp()` and two bound timestamps) and three `COALESCE(..., false)`.
- The `SET admitted_window_end` CASE gained the same leading `WHEN` (`:34`) and is otherwise identical; the remaining `SET` columns (`:27-32`, `:42`) are untouched.
- Candidate set, capacity, device exclusion, owner fence, inventory cap, `ORDER BY` and `FOR UPDATE SKIP LOCKED LIMIT 1` are unchanged (`:64-93`).
- Row locks: the three settings reads are scalar subqueries in `WHERE`, not entries of the subquery's `FROM` list, so the row-locking clause never reaches `event_trigger_settings`. No new row lock on any table.
- Plan risk: the planner may now rank the CASE qual as more expensive and evaluate the cheap equality quals first. All quals are side-effect free and AND-combined, so the result set and order are identical. The candidate scan on `jobs` has the same shape; the three subplans execute only when the branch is taken (per-row, lazily).
- Pinned by `EventTriggerClaimColumnPostgresTest.anOrdinaryJobIsClaimedExactlyAsBeforeWhateverTheSettingsRows` (`ui2/integration-tests/.../EventTriggerClaimColumnPostgresTest.java:232-244`): same order, same window-end stamp, same `lease_epoch` for rows absent, all on, all off.

**2. Exempt jobs: fail closed; blackout day and zone are correct.**

- No rows, or any one of GLOBAL/VENDOR/EVENT_SOURCE missing or `false`: each read is `COALESCE((SELECT s.enabled ...), false)` (`ClaimStatementText.java:48-53`); a missing row or a NULL `trigger_vendor` / `trigger_event_source_id` yields `false`, so the whole branch is `false`. The `(level, setting_key)` primary key (`V291:76`) rules out the "more than one row" error. Tests: `withNoSettingsRowsAtAllAnExemptJobIsNeverClaimed` (`:211-225`, also inside an open window), the two parameterised off/missing tests (`:136-158`), and `theSeededSwitchesAreOffSoNothingIsClaimedByDefault` (`:246-254`). The seed is OFF for GLOBAL and CHECK_POINT (`V291:126-129`).
- Blackout zone: the DAO computes `today` from the claim clock in `JobWindowPolicy.ZONE_ID` (`Europe/Istanbul`, `JobWindowPolicy.java:18-21`) and builds `today 01:45` and `today 03:00` via `LocalDate.atTime(...).atZone(ZONE_ID)` (`JooqJobLeaseDao.java:155-157`). That resolves through tzdata rules; nothing assumes a fixed offset or a DST rule. Europe/Istanbul has had no DST since 2016, and if the rules ever changed, `ZonedDateTime` gap/overlap resolution still produces a valid instant. The guard's Java twin uses the same bounds and the same half-open interval (`EventTriggerWindowGuard.java:26-29`, `:89-93`).
- Midnight: the interval `[01:45, 03:00)` never spans midnight, so "today's" bounds are right at any wall-clock time: at 00:30 the blackout lies ahead, at 23:50 it lies behind. The only skew case is the JVM clock (chooses the day) versus `clock_timestamp()` (decides membership, `:47`); a wrong answer needs more than 1 h 45 min of skew between the pod and PostgreSQL. Acceptable; worth a one-line comment.
- Bindings are pinned as `2026-10-08 01:45:00+03:00` and `03:00:00+03:00` (`EventTriggerClaimBindingsTest.java:59-61`), and the e2e preview reads the bounds from the Java source rather than copying them (`tools/e2e/hosta_preview_e2e.py:1570-1581`, `:1631-1635` fails on any unresolved placeholder).
- Side effect to track, not a defect: an exempt job with switches OFF stays `REQUESTED` indefinitely, and while one exists `BYPASS_QUEUED_SQL` (`JooqJobLeaseDao.java:209-211`) returns true outside every window, so the full claim statement (advisory lock plus `owner_control FOR UPDATE`) runs on every poll instead of being skipped. Fine for the pilot; the scheduling-safeguards lane should give such jobs a terminal outcome.

**3. Concurrency: still one atomic statement; settings reads are safe.**

- `claimNext` issues exactly one `UPDATE ... RETURNING` (`JooqJobLeaseDao.java:161-166`); the only preceding statements are the isolation level, the advisory lock and the cheap queued read (`:148-152`). `ClaimIsAtomicNoReadThenWriteTest` pins one `UPDATE jobs`, one `FOR UPDATE SKIP LOCKED`, one `RETURNING`, 12 `SELECT`s and byte-for-byte parity with job-engine (`:47-65`, `:77-88`). The 12 count is correct: 9 before plus the three kill-switch reads.
- Under READ COMMITTED the statement sees one snapshot: the three settings reads and the candidate scan are consistent with each other. A `security_admin` update committed after the statement started is not seen by that one claim but by the next; "immediately without pod restart" (Q6 safeguard 4) holds to within one in-flight claim. Readers never block the single-row settings update (`JooqEventTriggerSettingsRepository.java:42-45`) and the update never blocks the claim.
- Race on one exempt job is pinned by `twoConcurrentClaimersNeverBothGetTheSameExemptJob` (`EventTriggerClaimColumnPostgresTest.java:315-341`).

**4. Migration V291: additive and safe; rollback is "forward only".**

- Four `ADD COLUMN IF NOT EXISTS`, all nullable, no default (`V291:27-30`): catalog-only, no rewrite, but each takes a brief ACCESS EXCLUSIVE lock in turn, four lock-queue entries behind any running claim transaction. One combined `ALTER TABLE jobs ADD COLUMN ..., ADD COLUMN ...` takes it once.
- Both CHECKs are `NOT VALID` (`:38-54`): no table scan, enforced on new writes only, and the fence test demands exactly this (`MigrationAdditiveFenceTest.java:323`). The scope CHECK is correctly written with `IS NOT DISTINCT FROM` so a NULL companion column fails instead of passing (`:44-54`); the refusal matrix is tested (`EventTriggerClaimColumnPostgresTest.java:343-361`).
- `CREATE INDEX IF NOT EXISTS` without `CONCURRENTLY` (`:59-60`): holds a SHARE lock on `jobs` for the scan, blocking inserts, claims and heartbeats for that duration. This matches V168 (`V168:35-37`) and V263, and Flyway's transactional run precludes `CONCURRENTLY`. Acceptable at the current jobs size; the partial predicate keeps the index tiny but the build still scans the whole table. No `lock_timeout` is set; only two earlier migrations do, so this follows precedent.
- New table, trigger, redaction rows, grants and seed are new objects (`:68-129`), all idempotent (`IF NOT EXISTS`, `DROP TRIGGER IF EXISTS`, `ON CONFLICT DO NOTHING`), and `theMigrationRunsTwiceInsideOneRolledBackTransaction` (`:363-381`) proves it. The audit trigger needs `app.actor_fingerprint`; `set_config(..., true)` at `:24-25` is transaction-local, which is right because Flyway runs the file in one transaction.
- Grants: every module role that may run the claim gets SELECT (`:99-122`), with `ui2_compliance` omitted, which is correct since no capability maps to it in `ui2_job_module`. The roles are still NOLOGIN (`deploy/ui2/10-configmap.yaml:60-71`) so production claims run as `ui2_app`, which is granted at `:95`. I could not check whether `DatabaseRoleGrantMatrixIntegrationTest` enumerates tables and would need an `event_trigger_settings` row; it contains no reference to the table, so that is UNKNOWN until the suite runs.
- Rollback: additive, so the previous image runs unaffected with the new columns present. The reverse is not true: the new image without V291 fails every claim with an unknown-column error, for every job type, because the column reference is inside the shared statement. Deploy order must be migrate first, then roll pods. A schema revert, if ever wanted, is a new forward migration dropping the index, the two constraints, the four columns and the table, applied only after the old image is live.

**5. Authority: three of four behaviours are FROZEN-backed; one gap is blocking.**

Backed by `PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md` (FROZEN, `:5`):

- Claim column, `trigger_event_id`, partial index, claim branch in both SQL constants: Q6 safeguard 1 (`:59`).
- Settings table GLOBAL/VENDOR/EVENT_SOURCE and the claim-time read halting unclaimed exemption claims: Q6 safeguard 4 (`:62`).
- Fixed 01:45–03:00 Europe/Istanbul blackout at claim: Q6 safeguard 3 (`:61`); the per-target non-terminal-backup part and the non-starvation latch are correctly left open in the backlog note (`policy_change_event_trigger__claim_column_and_settings.md:22-27`).
- Window minutes 60 asserted in the integration test: Q6 safeguard 6 (`:64`).

Gaps:

- **Blocking.** FROZEN §2 says no SQL migration is committed until the 1-day fact check settles Q1/Q9 (`:84`). The brief states the PO waived that fact check on 2026-11-30 23:45. That waiver exists nowhere in the repository: the only hits for it are the review brief itself, `project/QUEUE.md:30` still lists `policy_change_event_trigger__fact_check` as planned, and `CURRENT_STATE.md` is silent. Under the authority hierarchy, chat is never authoritative and a FROZEN clause cannot be silently reinterpreted, so as it stands V291 contradicts §2. This is a contradiction report, not a judgement on the decision: the PO may well have decided it, but the decision must be written down before the merge relies on it.
- Minor. `jobs.trigger_vendor` and `jobs.trigger_event_source_id` are not named in safeguard 1 (`:59`); they are a necessary consequence of safeguard 4 (the claim needs the vendor and source keys). The backlog note already flags this (`:34-35`); the same amendment should acknowledge them.
- Minor. The scope CHECK's literals (actor `system:event-trigger`, capability `cp_policy_collect`, vendor `CHECK_POINT`, no `EVENT_TRIGGERED_CONFIG`) are taken from the DRAFT design §6.2 (`V291:5-7`). They only narrow the FROZEN scope to Q3/Q5 Phase 1 and fail closed, so they are acceptable as tightening, but the actor identity is an implementation choice without a frozen home and should be named in the amendment too.
- "All six safeguards enforced together" (`:58`) is satisfied for now only because nothing sets the column (safeguard 2 caps, submit-path parts of 3, 5 and the live pilot are open). The CHECK makes any producer declare the actor; the producer lane must not ship before those safeguards. The seed OFF and the live switch staying OFF are consistent with this.

## Verdict

**SHIP_WITH_EDITS.** The SQL, the migration and the tests are sound; the one blocker is documentary.

1. **Before merge (authority).** Record the 2026-11-30 23:45 waiver as a ratified PO amendment, either a new `docs/design/PO_DECISION_RECORD_2026_11_30_*.md` or an amendment section appended to the 2026-11-26 record, stating: the fact check is waived for the Check Point pilot, V291 may precede it, `trigger_vendor` / `trigger_event_source_id` are accepted as safeguard-4 supporting columns, and the actor identity `system:event-trigger`. Then move the `fact_check` queue item through `tools/delivery/project_queue.py` so `project/QUEUE.md` stops contradicting the merge.
2. **Should (migration locking).** Fold the four `ADD COLUMN IF NOT EXISTS` statements in `V291:27-30` into one `ALTER TABLE jobs` so the ACCESS EXCLUSIVE lock is taken once. Repeatability is preserved by `IF NOT EXISTS` on each clause.
3. **Should (operations note).** State the deploy order (migrate, then roll pods) and the forward-only rollback in the backlog note or the build record, since a new image against an un-migrated schema fails every claim, not only exempt ones.
4. **Should (follow-up lane, not this diff).** In `policy_change_event_trigger__scheduling_safeguards`, give an exempt job that stays `REQUESTED` under an OFF switch a terminal outcome, so a stuck exempt row does not make every out-of-window poll run the full claim statement.
5. **Nice.** One comment at `JooqJobLeaseDao.java:154-157` noting that the day is chosen by the pod clock and membership by `clock_timestamp()`, with the tolerance stated.
6. **Verify on the next full run.** `DatabaseRoleGrantMatrixIntegrationTest` against `event_trigger_settings` (UNKNOWN from reading alone).

Recommended next movement: `DOCS` at a low reasoning tier for edits 1 and 3, then `VALIDATION` (full `ui2` suite plus the render harness and privacy gate are not needed since no UI file changed).
